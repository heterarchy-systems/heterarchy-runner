//! Pre-warmed stdio MCP child slot management, lifecycle handshake, and JSON-RPC round-trips.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use heterarchy_runner_core::{
    BoundedPipeLineReader, ChildStdioPipes, McpServerRegistration, McpTransportConfig,
    McpTurnActivationState, PipeLineRead, ProcessLedgerSink, SpawnedProcessHandle, TempIsolatedCwd,
    WarmLedgerEvent, build_scrubbed_env_base_from_with_excluded, current_system_boot_id,
    spawn_group_isolated_with_stdio, terminate_owned_group,
    validate_cli_executable_path_with_excluded,
};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::pipe;
use tokio::sync::Mutex as TokioMutex;
use uuid::Uuid;

use super::acl::{ObservedMcpTool, record_slot_tool_schemas};
use super::streamable_http::send_streamable_http_rpc;
use super::{
    MAX_MCP_LINE_BYTES, MCP_PROTOCOL_VERSION, McpBridgeReply, McpHubError, McpHubRuntimeContext,
    RunnerMcpHub, ZERO_TOOLS_RECEIPT_ERROR,
};

const MCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MCP_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const MCP_PIPE_READ_CHUNK_BYTES: usize = 8 * 1024;
const MAX_STDERR_TAIL_BYTES: usize = 16 * 1024;

#[derive(Debug, Default, Clone)]
pub(super) struct SlotTelemetry {
    pub(super) warm_running: bool,
    pub(super) initialized: bool,
    pub(super) pid: Option<u32>,
    pub(super) tools_count: Option<usize>,
    pub(super) observed_tools: Vec<ObservedMcpTool>,
    pub(super) last_error: Option<String>,
}

impl SlotTelemetry {
    pub(super) fn record_observed_tools(
        &mut self,
        observed_tools: Vec<ObservedMcpTool>,
        zero_tools_error: &str,
    ) {
        let count = observed_tools.len();
        self.tools_count = Some(count);
        self.observed_tools = observed_tools;
        if count == 0 {
            self.last_error = Some(zero_tools_error.to_owned());
        } else {
            self.last_error = None;
        }
    }
}

pub(super) struct LiveStdioMcpChild {
    pub(super) config_fingerprint: String,
    ledger_key: String,
    handle: SpawnedProcessHandle,
    temp_cwd: TempIsolatedCwd,
    stdin: pipe::Sender,
    pub(super) stdout: BoundedPipeLineReader,
    stderr: pipe::Receiver,
    stderr_eof: bool,
    stderr_tail: Vec<u8>,
    pub(super) cached_initialize_result: Value,
}

impl LiveStdioMcpChild {
    fn stderr_diagnostic_suffix(&self) -> String {
        let trimmed = String::from_utf8_lossy(&self.stderr_tail);
        let text = trimmed.trim();
        if text.is_empty() {
            String::new()
        } else {
            format!(" (stderr: {text})")
        }
    }

    fn append_stderr(&mut self, bytes: &[u8]) {
        self.stderr_tail.extend_from_slice(bytes);
        if self.stderr_tail.len() > MAX_STDERR_TAIL_BYTES {
            let excess = self.stderr_tail.len() - MAX_STDERR_TAIL_BYTES;
            self.stderr_tail.drain(..excess);
        }
    }
}

/// Explicit turn activation boundary distinguishing unbound probes from active CLI turns.
#[derive(Clone, Copy)]
pub(super) enum TurnGuard<'a> {
    UnboundProbe,
    Active(&'a McpTurnActivationState),
}

impl TurnGuard<'_> {
    fn ensure_active(self) -> Result<(), McpHubError> {
        match self {
            Self::UnboundProbe => Ok(()),
            Self::Active(turn) => {
                if turn.is_active() {
                    Ok(())
                } else {
                    Err(McpHubError::InactiveTurn)
                }
            }
        }
    }
}

pub(super) struct StdioSlotState {
    pub(super) live: Option<LiveStdioMcpChild>,
    next_rpc_id: u64,
    pub(super) removed: bool,
    pub(super) observed_tool_schemas: HashMap<String, String>,
    pub(super) observed_destructive_tools: HashSet<String>,
    pub(super) observed_non_readonly_tools: HashSet<String>,
}

impl StdioSlotState {
    pub(super) fn clear_observed_tools(&mut self) {
        self.observed_tool_schemas.clear();
        self.observed_destructive_tools.clear();
        self.observed_non_readonly_tools.clear();
    }
}

impl Default for StdioSlotState {
    fn default() -> Self {
        Self {
            live: None,
            next_rpc_id: 2,
            removed: false,
            observed_tool_schemas: HashMap::new(),
            observed_destructive_tools: HashSet::new(),
            observed_non_readonly_tools: HashSet::new(),
        }
    }
}

pub(super) struct PrewarmedStdioSlot {
    pub(super) gate: TokioMutex<StdioSlotState>,
    telemetry: StdMutex<SlotTelemetry>,
}

impl PrewarmedStdioSlot {
    pub(super) fn new() -> Self {
        Self {
            gate: TokioMutex::new(StdioSlotState::default()),
            telemetry: StdMutex::new(SlotTelemetry::default()),
        }
    }

    pub(super) fn snapshot_telemetry(&self) -> SlotTelemetry {
        self.telemetry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn update_telemetry(&self, update: impl FnOnce(&mut SlotTelemetry)) {
        let mut guard = self
            .telemetry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        update(&mut guard);
    }

    pub(super) fn clear_observed_tools(&self) {
        self.update_telemetry(|t| {
            t.tools_count = None;
            t.observed_tools.clear();
        });
    }

    pub(super) fn mark_drained(&self) {
        self.update_telemetry(|t| {
            t.warm_running = false;
            t.initialized = false;
            t.pid = None;
            t.tools_count = None;
            t.observed_tools.clear();
        });
    }
}

impl RunnerMcpHub {
    pub(super) async fn ensure_live_child(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
    ) -> Result<(), McpHubError> {
        let desired_fp = registration.config_fingerprint();
        if let Some(live) = state.live.as_ref()
            && live.config_fingerprint == desired_fp
            && !live.stdout.is_eof()
        {
            return Ok(());
        }
        if let Some(stale) = state.live.take() {
            state.clear_observed_tools();
            let drained_key = drain_live_child(stale, runtime.termination_grace).await;
            ledger_sink
                .emit(WarmLedgerEvent::Drained {
                    ledger_key: drained_key,
                })
                .await;
            slot.mark_drained();
        }

        let live = spawn_and_initialize_child(registration, desired_fp, runtime, ledger_sink).await;
        match live {
            Ok(child) => {
                let pid = child.handle.ownership().pid;
                state.live = Some(child);
                state.next_rpc_id = 2;
                slot.update_telemetry(|t| {
                    t.warm_running = true;
                    t.initialized = true;
                    t.pid = Some(pid);
                    t.tools_count = None;
                    t.observed_tools.clear();
                    t.last_error = None;
                });
                Ok(())
            }
            Err(err) => {
                slot.update_telemetry(|t| {
                    t.warm_running = false;
                    t.initialized = false;
                    t.pid = None;
                    t.tools_count = None;
                    t.observed_tools.clear();
                    t.last_error = Some(err.to_string());
                });
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn send_notification_with_retry(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        payload: &Value,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
        turn_guard: TurnGuard<'_>,
    ) -> Result<McpBridgeReply, McpHubError> {
        let mut line = serde_json::to_string(payload)
            .map_err(|err| McpHubError::InvalidPayload(err.to_string()))?;
        line.push('\n');
        let bytes = line.into_bytes();

        for attempt in 0..2 {
            turn_guard.ensure_active()?;
            let write_res = if let Some(child) = state.live.as_mut() {
                turn_guard.ensure_active()?;
                write_json_line(&mut child.stdin, &bytes, &registration.server_id).await
            } else {
                Err(McpHubError::BrokenPipe {
                    server_id: registration.server_id.clone(),
                    stderr: String::new(),
                })
            };
            match write_res {
                Ok(()) => return Ok(McpBridgeReply::Accepted),
                Err(err) => {
                    self.recover_or_fail_rpc(
                        state,
                        slot,
                        registration,
                        runtime,
                        ledger_sink,
                        attempt,
                        err,
                    )
                    .await?;
                }
            }
        }
        Err(McpHubError::BrokenPipe {
            server_id: registration.server_id.clone(),
            stderr: String::new(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn dispatch_authorized_request(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        caller_obj: &Map<String, Value>,
        caller_id: Value,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
        allow_retry: bool,
        active_turn: &McpTurnActivationState,
    ) -> Result<McpBridgeReply, McpHubError> {
        let turn_guard = TurnGuard::Active(active_turn);
        turn_guard.ensure_active()?;
        match &registration.transport {
            McpTransportConfig::Stdio { .. } => {
                self.send_request_with_retry(
                    state,
                    slot,
                    registration,
                    caller_obj,
                    caller_id,
                    runtime,
                    ledger_sink,
                    allow_retry,
                    turn_guard,
                )
                .await
            }
            McpTransportConfig::StreamableHttp { url } => {
                turn_guard.ensure_active()?;
                let mut forwarded = caller_obj.clone();
                forwarded.insert("id".to_owned(), caller_id.clone());
                let payload = Value::Object(forwarded);
                send_streamable_http_rpc(&registration.server_id, url, &payload, Some(&caller_id))
                    .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn send_request_with_retry(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        caller_obj: &Map<String, Value>,
        caller_id: Value,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
        allow_retry: bool,
        turn_guard: TurnGuard<'_>,
    ) -> Result<McpBridgeReply, McpHubError> {
        let attempts = if allow_retry { 2 } else { 1 };
        for attempt in 0..attempts {
            turn_guard.ensure_active()?;
            let hub_id = state.next_rpc_id;
            state.next_rpc_id = state.next_rpc_id.saturating_add(1).max(2);

            let mut forwarded = caller_obj.clone();
            forwarded.insert("id".to_owned(), Value::from(hub_id));
            let mut line = serde_json::to_string(&Value::Object(forwarded))
                .map_err(|err| McpHubError::InvalidPayload(err.to_string()))?;
            line.push('\n');

            let mut tools_list_changed = false;
            let rpc_res = if let Some(child) = state.live.as_mut() {
                turn_guard.ensure_active()?;
                execute_json_rpc_roundtrip(
                    child,
                    &registration.server_id,
                    hub_id,
                    line.as_bytes(),
                    MCP_RPC_TIMEOUT,
                    &mut tools_list_changed,
                )
                .await
            } else {
                Err(McpHubError::BrokenPipe {
                    server_id: registration.server_id.clone(),
                    stderr: String::new(),
                })
            };
            if tools_list_changed {
                state.clear_observed_tools();
                slot.clear_observed_tools();
            }

            match rpc_res {
                Ok(mut response) => {
                    if let Some(resp_obj) = response.as_object_mut() {
                        resp_obj.insert("id".to_owned(), caller_id);
                    }
                    return Ok(McpBridgeReply::Json(response));
                }
                Err(err) => {
                    if allow_retry {
                        self.recover_or_fail_rpc(
                            state,
                            slot,
                            registration,
                            runtime,
                            ledger_sink,
                            attempt,
                            err,
                        )
                        .await?;
                    } else {
                        self.drain_slot_child(state, slot, runtime.termination_grace, ledger_sink)
                            .await;
                        slot.update_telemetry(|t| t.last_error = Some(err.to_string()));
                        return Err(err);
                    }
                }
            }
        }
        Err(McpHubError::BrokenPipe {
            server_id: registration.server_id.clone(),
            stderr: String::new(),
        })
    }

    pub(super) async fn refresh_slot_tool_schemas(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
        active_turn: &McpTurnActivationState,
    ) -> Result<(), McpHubError> {
        let req_obj = Map::from_iter([
            ("jsonrpc".to_owned(), Value::String("2.0".to_owned())),
            ("method".to_owned(), Value::String("tools/list".to_owned())),
            ("params".to_owned(), json!({})),
        ]);
        let reply = self
            .dispatch_authorized_request(
                state,
                slot,
                registration,
                &req_obj,
                Value::String("acl-schema-refresh".to_owned()),
                runtime,
                ledger_sink,
                true,
                active_turn,
            )
            .await?;
        if let McpBridgeReply::Json(resp) = reply
            && resp.get("error").is_none()
            && let Some(raw_observed) = record_slot_tool_schemas(state, &resp)
        {
            slot.update_telemetry(|telemetry| {
                telemetry.initialized = true;
                telemetry.record_observed_tools(raw_observed, ZERO_TOOLS_RECEIPT_ERROR);
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn recover_or_fail_rpc(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
        attempt: usize,
        err: McpHubError,
    ) -> Result<(), McpHubError> {
        self.drain_slot_child(state, slot, runtime.termination_grace, ledger_sink)
            .await;
        if matches!(err, McpHubError::BrokenPipe { .. }) && attempt == 0 {
            return self
                .ensure_live_child(state, slot, registration, runtime, ledger_sink)
                .await;
        }
        slot.update_telemetry(|t| t.last_error = Some(err.to_string()));
        Err(err)
    }

    async fn drain_slot_child(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        grace: Duration,
        ledger_sink: &ProcessLedgerSink,
    ) {
        if let Some(stale) = state.live.take() {
            state.clear_observed_tools();
            let drained_key = drain_live_child(stale, grace).await;
            ledger_sink
                .emit(WarmLedgerEvent::Drained {
                    ledger_key: drained_key,
                })
                .await;
            slot.mark_drained();
        }
    }
}

async fn read_mcp_line(
    reader: &mut BoundedPipeLineReader,
    server_id: &str,
) -> Result<Option<String>, McpHubError> {
    match reader.next_line(MAX_MCP_LINE_BYTES).await {
        PipeLineRead::Line(raw) => Ok(Some(String::from_utf8_lossy(&raw).into_owned())),
        PipeLineRead::Eof => Ok(None),
        PipeLineRead::LineTooLong => Err(McpHubError::LineTooLarge {
            server_id: server_id.to_owned(),
        }),
    }
}

#[allow(clippy::too_many_lines)]
async fn spawn_and_initialize_child(
    registration: &McpServerRegistration,
    config_fingerprint: String,
    runtime: &McpHubRuntimeContext,
    ledger_sink: &ProcessLedgerSink,
) -> Result<LiveStdioMcpChild, McpHubError> {
    let McpTransportConfig::Stdio { command, args, env } = &registration.transport else {
        return Err(McpHubError::UpstreamError {
            server_id: registration.server_id.clone(),
            detail: "expected stdio transport".to_owned(),
        });
    };

    let mut child_env = build_scrubbed_env_base_from_with_excluded(
        std::env::vars_os(),
        None,
        runtime.home_override.as_deref(),
        runtime.excluded_build_root.as_deref(),
    );
    for (k, v) in env {
        child_env.insert(k.clone(), OsString::from(v));
    }

    let pipes = ChildStdioPipes::allocate().map_err(|err| McpHubError::SpawnFailed {
        server_id: registration.server_id.clone(),
        detail: format!("failed to allocate child stdio pipes: {err}"),
    })?;
    let server_id = registration.server_id.clone();
    let cmd_str = command.clone();
    let argv: Vec<OsString> = args.iter().map(OsString::from).collect();
    let excluded_root = runtime.excluded_build_root.clone();

    let (handle, temp_cwd) = tokio::task::spawn_blocking(move || {
        let executable =
            validate_cli_executable_path_with_excluded(&cmd_str, excluded_root.as_deref())
                .map_err(|err| McpHubError::SpawnFailed {
                    server_id: server_id.clone(),
                    detail: err.to_string(),
                })?;
        let temp_cwd =
            TempIsolatedCwd::new("heterarchy-mcp-hub").map_err(|err| McpHubError::SpawnFailed {
                server_id: server_id.clone(),
                detail: format!("failed to create isolated cwd: {err}"),
            })?;
        let boot_id = current_system_boot_id().map_err(|err| McpHubError::SpawnFailed {
            server_id: server_id.clone(),
            detail: err.to_string(),
        })?;
        let handle = spawn_group_isolated_with_stdio(
            &executable,
            &argv,
            temp_cwd.path(),
            &child_env,
            pipes.stdin_stdio,
            pipes.stdout_stdio,
            pipes.stderr_stdio,
            boot_id,
        )
        .map_err(|err| McpHubError::SpawnFailed {
            server_id: server_id.clone(),
            detail: err.to_string(),
        })?;
        Ok::<_, McpHubError>((handle, temp_cwd))
    })
    .await
    .map_err(|err| McpHubError::SpawnFailed {
        server_id: registration.server_id.clone(),
        detail: format!("spawn join error: {err}"),
    })??;

    let ledger_key = format!("mcp-hub:{}:{}", registration.server_id, Uuid::new_v4());
    let ownership = handle.ownership().clone();
    ledger_sink
        .emit(WarmLedgerEvent::Spawned {
            ledger_key: ledger_key.clone(),
            ownership,
        })
        .await;

    let mut child = LiveStdioMcpChild {
        config_fingerprint,
        ledger_key,
        handle,
        temp_cwd,
        stdin: pipes.stdin_tx,
        stdout: BoundedPipeLineReader::new(pipes.stdout_rx, MCP_PIPE_READ_CHUNK_BYTES),
        stderr: pipes.stderr_rx,
        stderr_eof: false,
        stderr_tail: Vec::new(),
        cached_initialize_result: Value::Null,
    };

    if let Err(err) = run_mcp_initialize_handshake(&mut child, &registration.server_id).await {
        let drained_key = drain_live_child(child, runtime.termination_grace).await;
        ledger_sink
            .emit(WarmLedgerEvent::Drained {
                ledger_key: drained_key,
            })
            .await;
        return Err(err);
    }

    tracing::info!(
        server_id = %registration.server_id,
        pid = child.handle.ownership().pid,
        pgid = child.handle.ownership().pgid,
        "pre-warmed stdio MCP server initialized"
    );
    Ok(child)
}

async fn run_mcp_initialize_handshake(
    child: &mut LiveStdioMcpChild,
    server_id: &str,
) -> Result<(), McpHubError> {
    let init_req = json!({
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
    let mut init_line =
        serde_json::to_string(&init_req).map_err(|err| McpHubError::HandshakeFailed {
            server_id: server_id.to_owned(),
            detail: err.to_string(),
        })?;
    init_line.push('\n');

    let mut dummy_tools_list_changed = false;
    let response = execute_json_rpc_roundtrip(
        child,
        server_id,
        1_u64,
        init_line.as_bytes(),
        MCP_HANDSHAKE_TIMEOUT,
        &mut dummy_tools_list_changed,
    )
    .await
    .map_err(|err| McpHubError::HandshakeFailed {
        server_id: server_id.to_owned(),
        detail: err.to_string(),
    })?;

    if let Some(error_val) = response.get("error") {
        return Err(McpHubError::HandshakeFailed {
            server_id: server_id.to_owned(),
            detail: format!("initialize returned JSON-RPC error: {error_val}"),
        });
    }
    let result_val =
        response
            .get("result")
            .cloned()
            .ok_or_else(|| McpHubError::HandshakeFailed {
                server_id: server_id.to_owned(),
                detail: "initialize response missing result field".to_owned(),
            })?;
    child.cached_initialize_result = result_val;

    let initialized_note =
        b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"params\":{}}\n";
    write_json_line(&mut child.stdin, initialized_note, server_id)
        .await
        .map_err(|err| McpHubError::HandshakeFailed {
            server_id: server_id.to_owned(),
            detail: err.to_string(),
        })
}

async fn write_json_line(
    stdin: &mut pipe::Sender,
    line: &[u8],
    server_id: &str,
) -> Result<(), McpHubError> {
    stdin
        .write_all(line)
        .await
        .map_err(|_| McpHubError::BrokenPipe {
            server_id: server_id.to_owned(),
            stderr: String::new(),
        })?;
    stdin.flush().await.map_err(|_| McpHubError::BrokenPipe {
        server_id: server_id.to_owned(),
        stderr: String::new(),
    })
}

async fn execute_json_rpc_roundtrip(
    child: &mut LiveStdioMcpChild,
    server_id: &str,
    expected_id: u64,
    request_line: &[u8],
    timeout: Duration,
    tools_list_changed: &mut bool,
) -> Result<Value, McpHubError> {
    write_json_line(&mut child.stdin, request_line, server_id).await?;
    let mut err_chunk = vec![0_u8; 4096];

    let wait_future = async {
        loop {
            tokio::select! {
                line_res = read_mcp_line(&mut child.stdout, server_id) => {
                    let Some(line) = line_res? else {
                        return Err(McpHubError::BrokenPipe {
                            server_id: server_id.to_owned(),
                            stderr: child.stderr_diagnostic_suffix(),
                        });
                    };
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(parsed) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    if parsed.get("method").and_then(Value::as_str)
                        == Some("notifications/tools/list_changed")
                    {
                        *tools_list_changed = true;
                        continue;
                    }
                    if parsed.get("id").and_then(Value::as_u64) == Some(expected_id) {
                        return Ok(parsed);
                    }
                }
                err_res = child.stderr.read(&mut err_chunk), if !child.stderr_eof => {
                    match err_res {
                        Ok(0) | Err(_) => child.stderr_eof = true,
                        Ok(n) => child.append_stderr(&err_chunk[..n]),
                    }
                }
            }
        }
    };

    tokio::time::timeout(timeout, wait_future)
        .await
        .map_err(|_| McpHubError::Timeout {
            server_id: server_id.to_owned(),
        })?
}

pub(super) async fn drain_live_child(child: LiveStdioMcpChild, grace: Duration) -> String {
    let LiveStdioMcpChild {
        ledger_key,
        mut handle,
        temp_cwd,
        stdin,
        stdout,
        stderr,
        ..
    } = child;
    drop(stdin);
    drop(stdout);
    drop(stderr);
    let _ = tokio::task::spawn_blocking(move || {
        let _ = terminate_owned_group(&mut handle, grace);
        let _ = handle.reap();
        drop(temp_cwd);
    })
    .await;
    ledger_key
}
