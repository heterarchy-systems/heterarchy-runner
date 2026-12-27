//! Live warm child: spawn, stdin framing, and process-group reclamation.

use std::path::PathBuf;
use std::process::ExitStatus;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::unix::pipe;
use uuid::Uuid;

use super::codex_rpc::{CodexInitError, CodexWarmState, initialize_codex_app_server};
use super::{TurnContext, WarmLedgerEvent};
use crate::command::build_warm_cli_argv;
use crate::parser::CliParsedOutput;
use crate::process::{
    BoundedPipeLineReader, ChildProcessMeta, ChildStdioPipes, LaunchError, LaunchFiles,
    LaunchResources, McpLaunchBinding, ProcessLedgerSink, ProcessOwnershipIdentity,
    READ_CHUNK_BYTES, SpawnedProcessHandle, append_capped, materialize_launch_files,
    reclaim_child_group, settle_parsed_turn, spawn_isolated_child, stopped_response,
};
use crate::types::{CliProvider, CliRunResponse, MAX_CLI_STDERR_BYTES};

/// Bridge identity the child was launched with; its token cannot be swapped while it lives.
pub(super) struct WarmMcpBridge {
    pub(super) session_handle_id: String,
    pub(super) token_expires_at_epoch_sec: u64,
}

pub(super) struct LiveWarmProcess {
    pub(super) ledger_key: String,
    pub(super) handle: SpawnedProcessHandle,
    stdin_tx: pipe::Sender,
    pub(super) stdout_reader: BoundedPipeLineReader,
    pub(super) stderr_rx: pipe::Receiver,
    /// What the child wrote to stderr since this turn began.
    pub(super) stderr: Vec<u8>,
    pub(super) effective_cwd: PathBuf,
    pub(super) resources: LaunchResources,
    pub(super) codex: CodexWarmState,
    pub(super) mcp_bridge: Option<WarmMcpBridge>,
    pub(super) provider_session_id: Option<String>,
}

pub(super) struct ReclaimedProcess {
    pub(super) ownership: ProcessOwnershipIdentity,
    /// `None` when the group drain or the leader reap could not be confirmed.
    pub(super) exit_status: Option<ExitStatus>,
    pub(super) reaped_event: Option<WarmLedgerEvent>,
}

impl LiveWarmProcess {
    pub(super) async fn spawn(
        turn: TurnContext<'_>,
        resume_hint: Option<&str>,
    ) -> Result<Self, Box<CliRunResponse>> {
        let mut proc = Self::launch(turn, resume_hint)
            .await
            .map_err(|err| turn.launch_failure(err))?;
        if turn.request.provider != CliProvider::Codex {
            return Ok(proc);
        }
        let init_err = match initialize_codex_app_server(&mut proc, resume_hint, turn).await {
            Ok(thread_id) => {
                proc.provider_session_id = Some(thread_id);
                proc.stderr.clear();
                return Ok(proc);
            }
            Err(err) => err,
        };
        let last_words = match init_err {
            CodexInitError::Failed(_) => turn.grace(),
            CodexInitError::Stopped(..) => Duration::ZERO,
        };
        proc.collect_stderr(last_words).await;
        let stderr = std::mem::take(&mut proc.stderr);
        let reclaimed = proc.reclaim(turn.grace(), &turn.options.ledger_sink).await;
        let meta = ChildProcessMeta::reclaimed(
            reclaimed.ownership,
            reclaimed.exit_status,
            turn.started_at,
        );
        Err(Box::new(match init_err {
            CodexInitError::Stopped(code, diagnostic) => {
                stopped_response(turn.request, &meta, (code, diagnostic.to_owned()), &stderr)
            }
            CodexInitError::Failed(diagnostic) => {
                let failed = CliParsedOutput {
                    diagnostic: Some(diagnostic),
                    has_error_event: true,
                    ..CliParsedOutput::default()
                };
                settle_parsed_turn(turn.request, &meta, Ok(failed), &stderr, None)
            }
        }))
    }

    async fn launch(turn: TurnContext<'_>, resume_hint: Option<&str>) -> Result<Self, LaunchError> {
        let TurnContext {
            request,
            spec,
            options,
            ..
        } = turn;
        let LaunchFiles {
            cwd,
            env,
            resources,
        } = materialize_launch_files(request, turn.env_ctx, options, &spec.inputs, None).await?;
        let argv = build_warm_cli_argv(&resources.command_spec(
            request,
            options,
            &spec.inputs,
            resume_hint,
        ));
        let pipes = ChildStdioPipes::allocate().map_err(|err| {
            LaunchError::failed(format!("failed to allocate warm child stdio pipes: {err}"))
        })?;
        let handle = spawn_isolated_child(
            spec.inputs.binary_path.clone(),
            argv,
            cwd.clone(),
            env,
            [pipes.stdin_stdio, pipes.stdout_stdio, pipes.stderr_stdio],
        )
        .await?;

        let ledger_key = format!("warm-session:{}", Uuid::new_v4());
        options
            .ledger_sink
            .emit(WarmLedgerEvent::Spawned {
                ledger_key: ledger_key.clone(),
                ownership: handle.ownership().clone(),
            })
            .await;
        let mcp_bridge = match &options.mcp_binding {
            McpLaunchBinding::Bridged {
                session_handle_id,
                turn_authorization,
                ..
            } => Some(WarmMcpBridge {
                session_handle_id: session_handle_id.clone(),
                token_expires_at_epoch_sec: turn_authorization.expires_at_epoch_sec,
            }),
            McpLaunchBinding::Unmounted | McpLaunchBinding::DirectHttpsOnly { .. } => None,
        };
        Ok(Self {
            ledger_key,
            handle,
            stdin_tx: pipes.stdin_tx,
            stdout_reader: BoundedPipeLineReader::new(pipes.stdout_rx, READ_CHUNK_BYTES),
            stderr_rx: pipes.stderr_rx,
            stderr: Vec::new(),
            effective_cwd: cwd,
            resources,
            codex: CodexWarmState::default(),
            mcp_bridge,
            provider_session_id: resume_hint.map(str::to_owned),
        })
    }

    pub(super) async fn write_bytes(&mut self, payload: &[u8]) -> std::io::Result<()> {
        self.stdin_tx.write_all(payload).await?;
        self.stdin_tx.flush().await
    }

    /// Take in what the child wrote to stderr but nobody has read yet. Up to `wait`, also what is
    /// still to come before it closes the pipe.
    pub(super) async fn collect_stderr(&mut self, wait: Duration) {
        let mut chunk = vec![0_u8; READ_CHUNK_BYTES];
        let read_rest = async {
            while let Ok(n @ 1..) = self.stderr_rx.read(&mut chunk).await {
                if append_capped(&mut self.stderr, &chunk[..n], MAX_CLI_STDERR_BYTES).len() < n {
                    break;
                }
            }
        };
        let _ = tokio::time::timeout(wait, read_rest).await;
    }

    /// Discard stderr left over from the previous turn so it cannot label the next one.
    pub(super) fn drain_stale_stderr(&mut self) {
        self.stderr.clear();
        let mut scratch = [0_u8; 4096];
        for _ in 0..64 {
            if !matches!(self.stderr_rx.try_read(&mut scratch), Ok(n) if n > 0) {
                break;
            }
        }
    }

    /// Kill the whole group, reap the leader, and record the confirmed reap in the ledger.
    pub(super) async fn reclaim(
        self,
        grace: Duration,
        ledger_sink: &ProcessLedgerSink,
    ) -> ReclaimedProcess {
        let Self {
            ledger_key,
            handle,
            stdin_tx,
            stdout_reader,
            stderr_rx,
            resources,
            ..
        } = self;
        drop((stdin_tx, stdout_reader, stderr_rx));

        let ownership = handle.ownership().clone();
        let exit_status = reclaim_child_group(handle, grace, resources).await;
        let reaped_event = exit_status.map(|_| WarmLedgerEvent::WarmSessionReaped {
            ledger_key,
            ownership: ownership.clone(),
        });
        if let Some(event) = &reaped_event {
            ledger_sink.emit(event.clone()).await;
        }
        ReclaimedProcess {
            ownership,
            exit_status,
            reaped_event,
        }
    }
}
