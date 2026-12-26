//! Persistent multi-turn `WarmSessionPool` keeping local `codex`, `agy`, and `claude`
//! CLI child processes and MCP connections warm across turns under strict isolation,
//! single-turn serialization, idle TTL / LRU eviction, and deterministic `-pgid` cleanup.

mod codex_rpc;
mod pool_state;
mod spawn;
mod stream_turn;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::AsyncWriteExt as _;
use tokio::net::unix::pipe;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use self::pool_state::{
    ActiveSlotDropGuard, ActiveTurnCancelGuard, SlotAcquisition, WarmPoolInner, WarmSessionSlot,
    drain_slots, emit_warm_session_turn_retained,
};
use self::spawn::{
    PreparedWarmSpec, begin_warm_turn_mcp_authorization, prepare_warm_spec, spawn_warm_process,
    warm_mcp_token_covers_turn, warm_mcp_token_expiry_response, warm_now_epoch_sec,
};
use self::stream_turn::{emit_started_event, execute_provider_turn, settle_warm_turn_outcome};
use crate::CliRunSupervisionOptions;
use crate::path_guard::{TempAgyGeminiDir, TempCodexHomeDir, TempIsolatedCwd, TempMcpConfigFile};
use crate::process::{
    BoundedPipeLineReader, ChildProcessMeta, ProcessLedgerSink, ProcessOwnershipIdentity,
    SpawnedProcessHandle, StreamOutboundEvent, TerminationReason, begin_mcp_turn_authorization,
    build_error_response, check_leader_exited_blocking, exit_code_from_status,
    format_agy_idle_stall_diagnostic, supervise_cli_run, terminate_owned_group,
};
use crate::types::{
    ApprovalMode, CliErrorCode, CliEventMetadata, CliProvider, CliRunRequest, CliRunResponse,
    DEFAULT_WARM_SESSION_IDLE_TTL_MS, DriverEpoch, EffectiveMcpIsolation, ExecutionStatus,
    ProcessReclamationOutcome, ProviderSessionReplacementReason, ProviderSessionTrace,
    ProviderSessionTraceOutcome, ValidatedEnvContext,
};

const DEFAULT_MAX_WARM_SESSIONS: usize = 16;
const MAX_SLOT_RETRY_ATTEMPTS: usize = 4;

/// Configuration bounds for [`WarmSessionPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarmSessionPoolConfig {
    pub max_sessions: usize,
    pub default_idle_ttl: Duration,
}

impl Default for WarmSessionPoolConfig {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_WARM_SESSIONS,
            default_idle_ttl: Duration::from_millis(DEFAULT_WARM_SESSION_IDLE_TTL_MS),
        }
    }
}

/// Lifecycle phase of a single warm session slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarmSessionPhase {
    Idle,
    RunningTurn,
    Draining,
}

/// Extract the logical session family (`dag:{run}:member:{m}`) before any `:ep<n>`
/// suffix so higher-epoch warm requests preempt lower-epoch slots cleanly.
#[must_use]
pub fn logical_session_family(session_key: &str) -> &str {
    session_key
        .split_once(":ep")
        .map_or(session_key, |(family, _)| family)
}

/// Strict isolation tuple governing whether an existing warm process may be reused.
/// Any mismatch in this tuple forces `-pgid` drain and a fresh process spawn.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WarmSessionIsolationKey {
    pub provider: CliProvider,
    pub model_id: String,
    pub effect: String,
    pub approval_mode: ApprovalMode,
    pub workspace_path: Option<PathBuf>,
    pub mcp_profile_hash: String,
    pub driver_epoch: Option<DriverEpoch>,
    pub mcp_isolation: Option<EffectiveMcpIsolation>,
}

/// Ledger lifecycle notifications emitted when a warm child spawns or is drained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarmLedgerEvent {
    Spawned {
        ledger_key: String,
        ownership: ProcessOwnershipIdentity,
    },
    Drained {
        ledger_key: String,
    },
    /// A warm process group was drained and its pinned leader was reaped.
    WarmSessionReaped {
        ledger_key: String,
        ownership: ProcessOwnershipIdentity,
    },
    WarmSessionTurnRetained {
        run_id: String,
        ledger_key: String,
        ownership: ProcessOwnershipIdentity,
    },
}

pub(super) struct WarmMcpBridgeHandle {
    pub(super) session_handle_id: String,
    pub(super) token_expires_at_epoch_sec: u64,
}

pub(super) struct CodexWarmState {
    pub(super) thread_id: Option<String>,
    pub(super) quota_update: Option<crate::types::CodexQuotaUpdate>,
    pub(super) pending_quota_read: Option<PendingCodexQuotaRead>,
    pub(super) quota_notification_revision: u64,
    pub(super) next_rpc_id: u64,
    pub(super) _codex_home_dir: TempCodexHomeDir,
}

pub(super) struct AgyWarmState {
    pub(super) home_dir: Option<PathBuf>,
    pub(super) gemini_dir: TempAgyGeminiDir,
    pub(super) _settings_file: Option<TempMcpConfigFile>,
}

pub(super) enum ProviderWarmState {
    Codex(Box<CodexWarmState>),
    Agy(AgyWarmState),
    Claude {
        _mcp_config: Option<TempMcpConfigFile>,
    },
}

pub(super) struct LiveWarmProcess {
    pub(super) ledger_key: String,
    pub(super) handle: SpawnedProcessHandle,
    pub(super) stdin_tx: pipe::Sender,
    pub(super) stdout_reader: BoundedPipeLineReader,
    pub(super) stderr_rx: pipe::Receiver,
    pub(super) effective_cwd: PathBuf,
    pub(super) temp_cwd_guard: Option<TempIsolatedCwd>,
    pub(super) provider_state: ProviderWarmState,
    pub(super) mcp_bridge: Option<WarmMcpBridgeHandle>,
    pub(super) provider_session_id: Option<String>,
}

#[derive(Clone, Copy)]
pub(super) struct PendingCodexQuotaRead {
    pub(super) rpc_id: u64,
    pub(super) notification_revision: u64,
}

impl LiveWarmProcess {
    pub(super) fn projector_config(&self) -> crate::parser::ProjectorProviderConfig {
        match &self.provider_state {
            ProviderWarmState::Codex(_) => crate::parser::ProjectorProviderConfig::Codex,
            ProviderWarmState::Agy(agy) => crate::parser::ProjectorProviderConfig::Agy {
                home_dir: agy.home_dir.clone(),
                gemini_dir: Some(agy.gemini_dir.path().to_path_buf()),
            },
            ProviderWarmState::Claude { .. } => crate::parser::ProjectorProviderConfig::Claude,
        }
    }

    pub(super) fn agy_gemini_dir(&self) -> Option<&Path> {
        match &self.provider_state {
            ProviderWarmState::Agy(agy) => Some(agy.gemini_dir.path()),
            ProviderWarmState::Codex(_) | ProviderWarmState::Claude { .. } => None,
        }
    }

    pub(super) fn agy_home_dir(&self) -> Option<&Path> {
        match &self.provider_state {
            ProviderWarmState::Agy(agy) => agy.home_dir.as_deref(),
            ProviderWarmState::Codex(_) | ProviderWarmState::Claude { .. } => None,
        }
    }

    pub(super) fn codex_state_mut(&mut self) -> Option<&mut CodexWarmState> {
        match &mut self.provider_state {
            ProviderWarmState::Codex(codex) => Some(codex.as_mut()),
            ProviderWarmState::Agy(_) | ProviderWarmState::Claude { .. } => None,
        }
    }

    pub(super) async fn write_bytes(&mut self, payload: &[u8]) -> std::io::Result<()> {
        self.stdin_tx.write_all(payload).await?;
        self.stdin_tx.flush().await
    }

    pub(super) async fn write_json_line(&mut self, value: &Value) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(value)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
        line.push(b'\n');
        self.write_bytes(&line).await
    }

    pub(super) fn drain_stale_stderr(&mut self) {
        let mut scratch = [0_u8; 4096];
        for _ in 0..64 {
            match self.stderr_rx.try_read(&mut scratch) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }

    pub(super) async fn drain_and_reap(
        self,
        grace: Duration,
    ) -> (bool, Option<ExitStatus>, ProcessOwnershipIdentity, String) {
        let Self {
            ledger_key,
            mut handle,
            stdin_tx,
            stdout_reader,
            stderr_rx,
            temp_cwd_guard,
            provider_state,
            ..
        } = self;
        drop(stdin_tx);
        drop(stdout_reader);
        drop(stderr_rx);

        let ownership = handle.ownership().clone();
        let leader_pid = ownership.pid;
        let group_id = ownership.pgid;
        let cleanup_result = tokio::task::spawn_blocking(move || {
            let termination = terminate_owned_group(&mut handle, grace);
            if let Err(error) = &termination {
                tracing::warn!(
                    pid = leader_pid,
                    pgid = group_id,
                    %error,
                    "warm session process group reclamation was not confirmed"
                );
            }
            let status = if termination.is_ok() {
                handle.reap().ok().flatten()
            } else {
                None
            };
            let confirmed = termination.is_ok() && status.is_some();
            drop(handle);
            drop(provider_state);
            drop(temp_cwd_guard);
            (confirmed, status)
        })
        .await;

        let (confirmed, status) = cleanup_result.unwrap_or((false, None));
        (confirmed, status, ownership, ledger_key)
    }
}

pub(super) enum WarmTurnExecution {
    CompletedWarm(Box<CliRunResponse>),
    WriteBrokenPipe(String),
    UnexpectedEof {
        diagnostic: String,
        events: Vec<CliEventMetadata>,
        reasoning_summary: Option<String>,
    },
    Poisoned {
        reason: TerminationReason,
        stdout_truncated: bool,
        stderr_truncated: bool,
    },
}

/// Process-wide pool managing persistent warm CLI sessions across multi-turn requests.
pub struct WarmSessionPool {
    config: WarmSessionPoolConfig,
    inner: Arc<Mutex<WarmPoolInner>>,
    wakeup: Arc<Notify>,
}

impl WarmSessionPool {
    /// Execute one CLI turn via `WarmSessionPool` (or fall back to cold supervision
    /// if `request.session_key` is `None` or all pool slots are simultaneously busy).
    pub async fn execute_turn(
        &self,
        request: CliRunRequest,
        validated_env_ctx: ValidatedEnvContext,
        options: CliRunSupervisionOptions,
        cancel_token: CancellationToken,
        live_tx: Option<mpsc::Sender<StreamOutboundEvent>>,
    ) -> CliRunResponse {
        let started_at = Instant::now();
        let workspace_bound = request.workspace_path.is_some();
        if cancel_token.is_cancelled() {
            return cancelled_before_launch(&request, workspace_bound, "launch", started_at);
        }

        let Some(session_key) = request.session_key.clone() else {
            return Box::pin(supervise_cli_run(
                request,
                validated_env_ctx,
                options,
                cancel_token,
                live_tx,
            ))
            .await;
        };

        let spec = match prepare_warm_spec(
            &request,
            session_key,
            &validated_env_ctx,
            &options,
            self.config.default_idle_ttl,
        )
        .await
        {
            Ok(spec) => spec,
            Err((status, code, diag)) => {
                return build_error_response(
                    &request,
                    workspace_bound,
                    status,
                    code,
                    Some(diag),
                    started_at,
                );
            }
        };

        if cancel_token.is_cancelled() {
            return cancelled_before_launch(
                &request,
                workspace_bound,
                "warm session admission",
                started_at,
            );
        }

        self.dispatch_warm_spec(
            request,
            &spec,
            validated_env_ctx,
            options,
            cancel_token,
            live_tx,
            started_at,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_warm_spec(
        &self,
        request: CliRunRequest,
        spec: &PreparedWarmSpec,
        validated_env_ctx: ValidatedEnvContext,
        options: CliRunSupervisionOptions,
        cancel_token: CancellationToken,
        live_tx: Option<mpsc::Sender<StreamOutboundEvent>>,
        started_at: Instant,
    ) -> CliRunResponse {
        for _ in 0..MAX_SLOT_RETRY_ATTEMPTS {
            match self.acquire_slot(spec) {
                SlotAcquisition::ShuttingDown => {
                    return cancelled_before_launch(
                        &request,
                        spec.workspace_bound,
                        "pool shutdown",
                        started_at,
                    );
                }
                SlotAcquisition::StaleEpoch { requested, current } => {
                    return build_error_response(
                        &request,
                        spec.workspace_bound,
                        ExecutionStatus::Failed,
                        CliErrorCode::CliCancelled,
                        Some(format!(
                            "stale driver_epoch {requested} rejected (current {current})"
                        )),
                        started_at,
                    );
                }
                SlotAcquisition::PoolBusyColdFallback { slots_to_drain } => {
                    let _ = drain_slots(
                        slots_to_drain,
                        spec.timing.termination_grace,
                        &options.ledger_sink,
                    )
                    .await;
                    return Box::pin(supervise_cli_run(
                        request,
                        validated_env_ctx,
                        options,
                        cancel_token,
                        live_tx,
                    ))
                    .await;
                }
                SlotAcquisition::UseSlot {
                    slot,
                    slots_to_drain,
                    remembered_resume_id,
                } => {
                    let _ = drain_slots(
                        slots_to_drain,
                        spec.timing.termination_grace,
                        &options.ledger_sink,
                    )
                    .await;
                    if let Some(response) = self
                        .execute_on_acquired_slot(
                            slot,
                            remembered_resume_id,
                            &request,
                            spec,
                            &validated_env_ctx,
                            &options,
                            &cancel_token,
                            live_tx.as_ref(),
                            started_at,
                        )
                        .await
                    {
                        return response;
                    }
                }
            }
        }

        build_error_response(
            &request,
            spec.workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            Some("warm session slot contention exceeded retry bound".to_owned()),
            started_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_on_acquired_slot(
        &self,
        slot: Arc<WarmSessionSlot>,
        remembered_resume_id: Option<String>,
        request: &CliRunRequest,
        spec: &PreparedWarmSpec,
        validated_env_ctx: &ValidatedEnvContext,
        options: &CliRunSupervisionOptions,
        cancel_token: &CancellationToken,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
        started_at: Instant,
    ) -> Option<CliRunResponse> {
        let maybe_guard = tokio::select! {
            biased;
            () = cancel_token.cancelled() => None,
            guard = slot.turn_lock.lock() => Some(guard),
        };
        let Some(mut proc_guard) = maybe_guard else {
            return Some(build_error_response(
                request,
                spec.workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliCancelled,
                Some("CLI run was cancelled while awaiting warm session turn lock".to_owned()),
                started_at,
            ));
        };

        if !slot.try_begin_turn() {
            drop(proc_guard);
            return None;
        }

        let mut drop_guard = ActiveSlotDropGuard {
            inner: Arc::clone(&self.inner),
            slot: Arc::clone(&slot),
            disarmed: false,
        };

        let existing_proc = proc_guard.take();
        let previous_live_session_id = slot.cached_provider_session_id();
        let resume_from_evicted_slot =
            spec.explicit_resume_id.is_none() && remembered_resume_id.is_some();
        let resume_hint = spec.explicit_resume_id.clone().or(remembered_resume_id);
        let resume_hint_for_trace = resume_hint.clone();
        slot.set_active_cancel(cancel_token.clone());
        let _active_cancel_guard = ActiveTurnCancelGuard { slot: &slot };
        let (mut response, retained_proc) = self
            .run_turn_on_slot(
                existing_proc,
                request,
                spec,
                validated_env_ctx,
                options,
                resume_hint.as_deref(),
                cancel_token,
                live_tx,
                started_at,
            )
            .await;
        response.session_trace = trace_provider_session(
            request.provider,
            response.warm_hit,
            response.provider_session_id.as_deref(),
            previous_live_session_id,
            resume_hint_for_trace,
            resume_from_evicted_slot,
        );

        if let Some(proc) = retained_proc {
            let provider_sid = proc.provider_session_id.clone();
            let usage_seq = self.inner.lock().map_or(0, |mut pool| pool.bump_seq());
            if slot.mark_idle_if_active(spec.idle_ttl, usage_seq, provider_sid) {
                *proc_guard = Some(proc);
                drop_guard.disarmed = true;
                drop(proc_guard);
                self.wakeup.notify_waiters();
            } else {
                // Slot was evicted/replaced or pool entered shutdown while this turn ran:
                // cleanly drain & reap off-thread so aborting the evictor can never leak `-pgid`.
                drop_guard.disarmed = true;
                drop(proc_guard);
                drain_existing_warm_process(
                    proc,
                    spec.timing.termination_grace,
                    &options.ledger_sink,
                )
                .await;
            }
        } else {
            slot.set_phase(WarmSessionPhase::Draining);
            self.remove_exact_slot(&slot);
            drop_guard.disarmed = true;
            drop(proc_guard);
        }
        Some(response)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn run_turn_on_slot(
        &self,
        existing_proc: Option<LiveWarmProcess>,
        request: &CliRunRequest,
        spec: &PreparedWarmSpec,
        validated_env_ctx: &ValidatedEnvContext,
        options: &CliRunSupervisionOptions,
        resume_hint: Option<&str>,
        cancel_token: &CancellationToken,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
        started_at: Instant,
    ) -> (CliRunResponse, Option<LiveWarmProcess>) {
        let (mut proc, warm_hit, mut mcp_turn_guard) = match ensure_live_warm_process(
            existing_proc,
            request,
            spec,
            validated_env_ctx,
            options,
            resume_hint,
            cancel_token,
            started_at,
        )
        .await
        {
            Ok(ready) => ready,
            Err(resp) => return (*resp, None),
        };

        emit_started_event(live_tx, options, request, spec.workspace_bound);

        let exec_outcome = execute_provider_turn(
            &mut proc,
            request,
            spec,
            cancel_token,
            live_tx,
            warm_hit,
            started_at,
        )
        .await;

        if matches!(exec_outcome, WarmTurnExecution::WriteBrokenPipe(_)) && warm_hit {
            drop(mcp_turn_guard.take());
            drain_existing_warm_process(proc, spec.timing.termination_grace, &options.ledger_sink)
                .await;
            let retry_mcp_turn_guard =
                match begin_mcp_turn_authorization(&options.mcp_binding, None).await {
                    Ok(guard) => guard,
                    Err(detail) => {
                        return (
                            build_error_response(
                                request,
                                spec.workspace_bound,
                                ExecutionStatus::Failed,
                                CliErrorCode::CliFailed,
                                Some(detail.to_owned()),
                                started_at,
                            ),
                            None,
                        );
                    }
                };
            let mut fresh = match spawn_warm_process(
                request,
                spec,
                validated_env_ctx,
                options,
                resume_hint,
                cancel_token,
                started_at,
            )
            .await
            {
                Ok(spawned) => spawned,
                Err(resp) => return (*resp, None),
            };
            let retry_outcome = execute_provider_turn(
                &mut fresh,
                request,
                spec,
                cancel_token,
                live_tx,
                false,
                started_at,
            )
            .await;
            drop(retry_mcp_turn_guard);
            let (response, retained_proc) = settle_warm_turn_outcome(
                fresh,
                retry_outcome,
                request,
                spec,
                false,
                &options.ledger_sink,
                started_at,
            )
            .await;
            emit_warm_session_turn_retained(
                request,
                &response,
                retained_proc.as_ref(),
                &options.ledger_sink,
            )
            .await;
            return (response, retained_proc);
        }

        drop(mcp_turn_guard.take());
        let (response, retained_proc) = settle_warm_turn_outcome(
            proc,
            exec_outcome,
            request,
            spec,
            warm_hit,
            &options.ledger_sink,
            started_at,
        )
        .await;
        emit_warm_session_turn_retained(
            request,
            &response,
            retained_proc.as_ref(),
            &options.ledger_sink,
        )
        .await;
        (response, retained_proc)
    }
}

fn trace_provider_session(
    provider: CliProvider,
    warm_hit: bool,
    current_session_id: Option<&str>,
    previous_live_session_id: Option<String>,
    resume_hint: Option<String>,
    resume_from_evicted_slot: bool,
) -> Option<ProviderSessionTrace> {
    let current_session_id = current_session_id?;
    let previous_provider_session_id = if warm_hit {
        previous_live_session_id
    } else {
        resume_hint
    };
    let resume_attempted = !warm_hit && previous_provider_session_id.is_some();
    let outcome = if warm_hit {
        ProviderSessionTraceOutcome::WarmProcessReused
    } else if let Some(previous_id) = previous_provider_session_id.as_deref() {
        if previous_id == current_session_id {
            ProviderSessionTraceOutcome::Resumed
        } else {
            ProviderSessionTraceOutcome::Replaced
        }
    } else {
        ProviderSessionTraceOutcome::StartedNew
    };
    let replacement_reason = (outcome == ProviderSessionTraceOutcome::Replaced).then_some(
        if provider == CliProvider::Codex && resume_from_evicted_slot {
            ProviderSessionReplacementReason::EvictedIsolatedCodexHome
        } else {
            ProviderSessionReplacementReason::ProviderReturnedDifferentSession
        },
    );
    Some(ProviderSessionTrace {
        previous_provider_session_id,
        resume_attempted,
        outcome,
        replacement_reason,
    })
}

#[allow(clippy::too_many_arguments)]
async fn ensure_live_warm_process(
    existing_proc: Option<LiveWarmProcess>,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    resume_hint: Option<&str>,
    cancel_token: &CancellationToken,
    started_at: Instant,
) -> Result<
    (
        LiveWarmProcess,
        bool,
        Option<crate::process::McpTurnActivationGuard>,
    ),
    Box<CliRunResponse>,
> {
    let requires_bridge = options.mcp_binding.is_bridged();
    let current_token_expiry = options
        .mcp_binding
        .turn_authorization()
        .map(|context| context.expires_at_epoch_sec);
    if !warm_mcp_token_covers_turn(
        current_token_expiry,
        requires_bridge,
        warm_now_epoch_sec(),
        request.effective_timeout_ms(),
    ) {
        return Err(warm_mcp_token_expiry_response(request, spec, started_at));
    }
    if let Some(mut proc) = existing_proc {
        let leader_exited = check_leader_exited_blocking(&mut proc.handle).await;
        let bridge_token_needs_refresh = !warm_mcp_token_covers_turn(
            proc.mcp_bridge
                .as_ref()
                .map(|bridge| bridge.token_expires_at_epoch_sec),
            requires_bridge,
            warm_now_epoch_sec(),
            request.effective_timeout_ms(),
        );
        if leader_exited || bridge_token_needs_refresh {
            drain_existing_warm_process(proc, spec.timing.termination_grace, &options.ledger_sink)
                .await;
            let mcp_turn_guard = begin_warm_turn_mcp_authorization(
                &options.mcp_binding,
                None,
                request,
                spec,
                started_at,
            )
            .await?;
            let spawned = spawn_warm_process(
                request,
                spec,
                validated_env_ctx,
                options,
                resume_hint,
                cancel_token,
                started_at,
            )
            .await?;
            return Ok((spawned, false, mcp_turn_guard));
        }
        proc.drain_stale_stderr();
        let existing_handle = proc
            .mcp_bridge
            .as_ref()
            .map(|bridge| bridge.session_handle_id.as_str());
        let mcp_turn_guard = begin_warm_turn_mcp_authorization(
            &options.mcp_binding,
            existing_handle,
            request,
            spec,
            started_at,
        )
        .await?;
        return Ok((proc, true, mcp_turn_guard));
    }
    let mcp_turn_guard =
        begin_warm_turn_mcp_authorization(&options.mcp_binding, None, request, spec, started_at)
            .await?;
    let spawned = spawn_warm_process(
        request,
        spec,
        validated_env_ctx,
        options,
        resume_hint,
        cancel_token,
        started_at,
    )
    .await?;
    Ok((spawned, false, mcp_turn_guard))
}

pub(super) async fn drain_existing_warm_process(
    proc: LiveWarmProcess,
    termination_grace: Duration,
    ledger_sink: &ProcessLedgerSink,
) {
    let (confirmed, _, ownership, key) = proc.drain_and_reap(termination_grace).await;
    if confirmed {
        ledger_sink
            .emit(WarmLedgerEvent::WarmSessionReaped {
                ledger_key: key,
                ownership,
            })
            .await;
    }
}

async fn drain_and_build_meta(
    proc: LiveWarmProcess,
    spec: &PreparedWarmSpec,
    ledger_sink: &ProcessLedgerSink,
    started_at: Instant,
) -> (ChildProcessMeta, Option<String>) {
    let provider_sid = proc.provider_session_id.clone();
    let (confirmed, status, ownership, key) =
        proc.drain_and_reap(spec.timing.termination_grace).await;
    if confirmed {
        ledger_sink
            .emit(WarmLedgerEvent::WarmSessionReaped {
                ledger_key: key,
                ownership: ownership.clone(),
            })
            .await;
    }
    (
        reaped_meta(
            spec.workspace_bound,
            &ownership,
            confirmed,
            status,
            started_at,
        ),
        provider_sid,
    )
}

pub(super) fn cancelled_before_launch(
    request: &CliRunRequest,
    workspace_bound: bool,
    stage: &str,
    started_at: Instant,
) -> CliRunResponse {
    build_error_response(
        request,
        workspace_bound,
        ExecutionStatus::Failed,
        CliErrorCode::CliCancelled,
        Some(format!("CLI run was cancelled before {stage}")),
        started_at,
    )
}

pub(super) fn poisoned_code_and_diag(reason: TerminationReason) -> (CliErrorCode, String) {
    match reason {
        TerminationReason::Cancelled => (
            CliErrorCode::CliCancelled,
            "CLI warm session turn was cancelled".to_owned(),
        ),
        TerminationReason::TimedOut { timeout_ms } => (
            CliErrorCode::CliTimeout,
            format!("CLI warm session turn timed out after {timeout_ms}ms"),
        ),
        TerminationReason::FirstEventTimedOut { timeout_ms } => (
            CliErrorCode::CliTimeout,
            format!(
                "CLI startup stalled: no first event received within {timeout_ms}ms after prompt delivery"
            ),
        ),
        TerminationReason::AgyBackgroundIdleStall { idle_ms } => (
            CliErrorCode::CliTimeout,
            format_agy_idle_stall_diagnostic(idle_ms, None),
        ),
        TerminationReason::OutputLimit => (
            CliErrorCode::CliOutputLimit,
            "CLI warm session output exceeded bounded capture limit".to_owned(),
        ),
    }
}

pub(super) fn reaped_meta(
    workspace_bound: bool,
    ownership: &ProcessOwnershipIdentity,
    reclamation_confirmed: bool,
    reap_status: Option<ExitStatus>,
    started_at: Instant,
) -> ChildProcessMeta {
    ChildProcessMeta {
        workspace_bound,
        exit_code: reap_status.map(exit_code_from_status),
        pid: ownership.pid,
        pgid: ownership.pgid,
        boot_id: ownership.boot_id.clone(),
        start_time: ownership.start_time.clone(),
        reclamation: if reclamation_confirmed {
            ProcessReclamationOutcome::Reaped
        } else {
            ProcessReclamationOutcome::Unconfirmed
        },
        stdout_truncated: false,
        stderr_truncated: false,
        latency_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

pub(super) fn warm_retained_meta(
    proc: &LiveWarmProcess,
    workspace_bound: bool,
    started_at: Instant,
) -> ChildProcessMeta {
    let ownership = proc.handle.ownership();
    ChildProcessMeta {
        workspace_bound,
        exit_code: None,
        pid: ownership.pid,
        pgid: ownership.pgid,
        boot_id: ownership.boot_id.clone(),
        start_time: ownership.start_time.clone(),
        reclamation: ProcessReclamationOutcome::WarmRetained,
        stdout_truncated: false,
        stderr_truncated: false,
        latency_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}
