//! One live stdio MCP child: spawn, `initialize` handshake, bounded JSON-RPC exchange, and reaping.

use std::ffi::OsString;
use std::time::Duration;

use heterarchy_runner_core::{
    BoundedPipeLineReader, ChildStdioPipes, McpServerRegistration, McpTransportConfig,
    PipeLineRead, ProcessLedgerSink, SpawnedProcessHandle, TempIsolatedCwd, WarmLedgerEvent,
    build_scrubbed_env_base_from_with_excluded, spawn_group_isolated_with_stdio,
    terminate_owned_group, validate_cli_executable_path_with_excluded,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::unix::pipe;
use uuid::Uuid;

use super::{MAX_MCP_LINE_BYTES, MCP_PROTOCOL_VERSION, McpHubError, McpHubRuntimeContext};

const MCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MCP_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const MCP_PIPE_READ_CHUNK_BYTES: usize = 8 * 1024;
const MAX_STDERR_TAIL_BYTES: usize = 16 * 1024;

pub(super) struct LiveStdioMcpChild {
    config_fingerprint: String,
    server_id: String,
    ledger_key: String,
    handle: SpawnedProcessHandle,
    temp_cwd: TempIsolatedCwd,
    stdin: pipe::Sender,
    stdout: BoundedPipeLineReader,
    stderr: pipe::Receiver,
    stderr_eof: bool,
    stderr_tail: Vec<u8>,
    initialize_result: Value,
    tools_list_changed: bool,
}

impl LiveStdioMcpChild {
    /// Spawn the registered command in its own process group and complete the MCP handshake.
    pub(super) async fn spawn(
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
    ) -> Result<Self, McpHubError> {
        let McpTransportConfig::Stdio { command, args, env } = &registration.transport else {
            return Err(McpHubError::UpstreamError {
                server_id: registration.server_id.clone(),
                detail: "expected stdio transport".to_owned(),
            });
        };
        let spawn_failed = |detail: String| McpHubError::SpawnFailed {
            server_id: registration.server_id.clone(),
            detail,
        };

        let pipes = ChildStdioPipes::allocate()
            .map_err(|err| spawn_failed(format!("failed to allocate child stdio pipes: {err}")))?;
        let command = command.clone();
        let argv: Vec<OsString> = args.iter().map(OsString::from).collect();
        let server_env = env.clone();
        let home_override = runtime.home_override.clone();
        let excluded_root = runtime.excluded_build_root.clone();

        let (handle, temp_cwd) = tokio::task::spawn_blocking(move || {
            let executable =
                validate_cli_executable_path_with_excluded(&command, excluded_root.as_deref())
                    .map_err(|err| err.to_string())?;
            let mut child_env = build_scrubbed_env_base_from_with_excluded(
                std::env::vars_os(),
                None,
                home_override.as_deref(),
                excluded_root.as_deref(),
            );
            child_env.extend(server_env.into_iter().map(|(k, v)| (k, OsString::from(v))));
            let temp_cwd = TempIsolatedCwd::new("heterarchy-mcp-hub")
                .map_err(|err| format!("failed to create isolated cwd: {err}"))?;
            let handle = spawn_group_isolated_with_stdio(
                &executable,
                &argv,
                temp_cwd.path(),
                &child_env,
                [pipes.stdin_stdio, pipes.stdout_stdio, pipes.stderr_stdio],
            )
            .map_err(|err| err.to_string())?;
            Ok::<_, String>((handle, temp_cwd))
        })
        .await
        .map_err(|err| spawn_failed(format!("spawn join error: {err}")))?
        .map_err(spawn_failed)?;

        let mut child = Self {
            config_fingerprint: registration.config_fingerprint(),
            server_id: registration.server_id.clone(),
            ledger_key: format!("mcp-hub:{}:{}", registration.server_id, Uuid::new_v4()),
            handle,
            temp_cwd,
            stdin: pipes.stdin_tx,
            stdout: BoundedPipeLineReader::new(pipes.stdout_rx, MCP_PIPE_READ_CHUNK_BYTES),
            stderr: pipes.stderr_rx,
            stderr_eof: false,
            stderr_tail: Vec::new(),
            initialize_result: Value::Null,
            tools_list_changed: false,
        };
        ledger_sink
            .emit(WarmLedgerEvent::Spawned {
                ledger_key: child.ledger_key.clone(),
                ownership: child.handle.ownership().clone(),
            })
            .await;

        if let Err(detail) = child.initialize().await {
            if let Some(ledger_key) = child.drain(runtime.termination_grace).await {
                ledger_sink
                    .emit(WarmLedgerEvent::Drained { ledger_key })
                    .await;
            }
            return Err(McpHubError::HandshakeFailed {
                server_id: registration.server_id.clone(),
                detail,
            });
        }

        tracing::info!(
            server_id = %registration.server_id,
            pid = child.pid(),
            pgid = child.handle.ownership().pgid,
            "pre-warmed stdio MCP server initialized"
        );
        Ok(child)
    }

    pub(super) const fn pid(&self) -> u32 {
        self.handle.ownership().pid
    }

    pub(super) const fn initialize_result(&self) -> &Value {
        &self.initialize_result
    }

    pub(super) fn matches_config(&self, fingerprint: &str) -> bool {
        self.config_fingerprint == fingerprint
    }

    pub(super) const fn is_stdout_closed(&self) -> bool {
        self.stdout.is_eof()
    }

    /// Report, once, whether the server announced a changed tool list since the last call.
    pub(super) const fn take_tools_list_changed(&mut self) -> bool {
        std::mem::replace(&mut self.tools_list_changed, false)
    }

    async fn initialize(&mut self) -> Result<(), String> {
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1_u64,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "heterarchy-runner-mcp-hub",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }
        });
        let mut response = self
            .exchange(1, &json_line(&request), MCP_HANDSHAKE_TIMEOUT)
            .await
            .map_err(|err| err.to_string())?;
        if let Some(error) = response.get("error") {
            return Err(format!("initialize returned JSON-RPC error: {error}"));
        }
        self.initialize_result = response
            .get_mut("result")
            .map(Value::take)
            .ok_or("initialize response missing result field")?;
        let initialized = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {},
        });
        self.notify(&json_line(&initialized))
            .await
            .map_err(|err| err.to_string())
    }

    /// Send one request line and wait for the response carrying `id`.
    pub(super) async fn request(&mut self, id: u64, line: &[u8]) -> Result<Value, McpHubError> {
        self.exchange(id, line, MCP_RPC_TIMEOUT).await
    }

    /// Send one line that has no response.
    pub(super) async fn notify(&mut self, line: &[u8]) -> Result<(), McpHubError> {
        tokio::time::timeout(MCP_RPC_TIMEOUT, self.write_line(line))
            .await
            .map_err(|_| self.timeout_error())?
    }

    /// The write is inside the deadline: a child that stops reading stdin must not hold its slot.
    async fn exchange(
        &mut self,
        id: u64,
        line: &[u8],
        timeout: Duration,
    ) -> Result<Value, McpHubError> {
        tokio::time::timeout(timeout, async {
            self.write_line(line).await?;
            self.read_response(id).await
        })
        .await
        .map_err(|_| self.timeout_error())?
    }

    async fn write_line(&mut self, line: &[u8]) -> Result<(), McpHubError> {
        self.stdin
            .write_all(line)
            .await
            .map_err(|_| broken_pipe(&self.server_id, String::new()))
    }

    async fn read_response(&mut self, id: u64) -> Result<Value, McpHubError> {
        let mut err_chunk = vec![0_u8; 4096];
        loop {
            tokio::select! {
                line = self.stdout.next_line(MAX_MCP_LINE_BYTES) => {
                    let raw = match line {
                        PipeLineRead::Line(raw) => raw,
                        PipeLineRead::Eof => {
                            return Err(broken_pipe(&self.server_id, self.stderr_suffix()));
                        }
                        PipeLineRead::LineTooLong => {
                            return Err(McpHubError::LineTooLarge {
                                server_id: self.server_id.clone(),
                            });
                        }
                    };
                    let Ok(message) = serde_json::from_str::<Value>(&String::from_utf8_lossy(&raw))
                    else {
                        continue;
                    };
                    if message.get("method").and_then(Value::as_str)
                        == Some("notifications/tools/list_changed")
                    {
                        self.tools_list_changed = true;
                    } else if message.get("method").is_none()
                        && message.get("id").and_then(Value::as_u64) == Some(id)
                    {
                        return Ok(message);
                    }
                }
                read = self.stderr.read(&mut err_chunk), if !self.stderr_eof => match read {
                    Ok(0) | Err(_) => self.stderr_eof = true,
                    Ok(n) => {
                        self.stderr_tail.extend_from_slice(&err_chunk[..n]);
                        let excess = self.stderr_tail.len().saturating_sub(MAX_STDERR_TAIL_BYTES);
                        self.stderr_tail.drain(..excess);
                    }
                },
            }
        }
    }

    fn stderr_suffix(&self) -> String {
        let text = String::from_utf8_lossy(&self.stderr_tail);
        match text.trim() {
            "" => String::new(),
            text => format!(" (stderr: {text})"),
        }
    }

    fn timeout_error(&self) -> McpHubError {
        McpHubError::Timeout {
            server_id: self.server_id.clone(),
        }
    }

    /// Terminate and reap the process group. Returns its durable ledger key only when both
    /// succeeded; otherwise the entry must stay for the orphan sweep at the next start.
    pub(super) async fn drain(self, grace: Duration) -> Option<String> {
        let Self {
            ledger_key,
            mut handle,
            temp_cwd,
            stdin,
            stdout,
            stderr,
            ..
        } = self;
        drop((stdin, stdout, stderr));
        let pid = handle.ownership().pid;
        let reaped = tokio::task::spawn_blocking(move || {
            let reaped = terminate_owned_group(&mut handle, grace).and_then(|_| handle.reap());
            if let Err(error) = &reaped {
                tracing::warn!(pid, %error, "MCP server process reclamation was not confirmed");
            }
            drop(handle);
            drop(temp_cwd);
            matches!(reaped, Ok(Some(_)))
        })
        .await
        .unwrap_or_else(|error| {
            tracing::error!(pid, %error, "MCP server process reclamation task failed");
            false
        });
        reaped.then_some(ledger_key)
    }
}

pub(super) fn broken_pipe(server_id: &str, stderr: String) -> McpHubError {
    McpHubError::BrokenPipe {
        server_id: server_id.to_owned(),
        stderr,
    }
}

pub(super) fn json_line(message: &Value) -> Vec<u8> {
    let mut line = message.to_string().into_bytes();
    line.push(b'\n');
    line
}
