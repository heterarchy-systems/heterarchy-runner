//! Persistent multi-turn `WarmSessionPool` keeping local `codex`, `agy`, and `claude`
//! CLI child processes and MCP connections warm across turns under strict isolation,
//! single-turn serialization, idle TTL / LRU eviction, and deterministic `-pgid` cleanup.

mod codex_rpc;
mod pool_state;
mod process;
mod spec;
mod stream_turn;
mod turn_pump;

#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use self::pool_state::{
    ActiveSlotDropGuard, SlotAcquisition, WarmPoolInner, WarmSessionSlot, drain_slots,
};
use self::process::LiveWarmProcess;
use self::spec::{PreparedWarmSpec, prepare_warm_spec};
use self::stream_turn::{WarmTurnFailure, execute_provider_turn, settle_warm_turn};
use crate::process::{
    CliRunSupervisionOptions, LaunchError, McpTurnActivationGuard, ProcessOwnershipIdentity,
    StreamOutboundEvent, begin_mcp_turn_authorization, check_leader_exited_blocking,
    emit_started_event, supervise_cli_run,
};
use crate::types::{
    ApprovalMode, CliProvider, CliRunRequest, CliRunResponse, DEFAULT_WARM_SESSION_IDLE_TTL_MS,
    DriverEpoch, EffectiveMcpIsolation, ProviderSessionReplacementReason, ProviderSessionTrace,
    ProviderSessionTraceOutcome, ValidatedEnvContext,
};

const DEFAULT_MAX_WARM_SESSIONS: usize = 16;
const MAX_SLOT_RETRY_ATTEMPTS: usize = 4;
const MCP_TOKEN_EXPIRY_SAFETY_MARGIN_SEC: u64 = 60;
const DEFAULT_WARM_TURN_TOKEN_BUDGET_SEC: u64 = 300;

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

/// Everything one warm turn borrows from its request.
#[derive(Clone, Copy)]
struct TurnContext<'a> {
    request: &'a CliRunRequest,
    spec: &'a PreparedWarmSpec,
    env_ctx: &'a ValidatedEnvContext,
    options: &'a CliRunSupervisionOptions,
    cancel_token: &'a CancellationToken,
    live_tx: Option<&'a mpsc::Sender<StreamOutboundEvent>>,
    started_at: Instant,
}

impl TurnContext<'_> {
    const fn grace(&self) -> Duration {
        self.options.timing.termination_grace
    }

    fn launch_failure(&self, err: LaunchError) -> Box<CliRunResponse> {
        Box::new(err.into_response(self.request, self.started_at))
    }
}

/// Process-wide pool managing persistent warm CLI sessions across multi-turn requests.
pub struct WarmSessionPool {
    config: WarmSessionPoolConfig,
    inner: Mutex<WarmPoolInner>,
    wakeup: Notify,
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
        let Some(session_key) = request.session_key.clone() else {
            return Box::pin(supervise_cli_run(
                &request,
                &validated_env_ctx,
                &options,
                &cancel_token,
                live_tx.as_ref(),
            ))
            .await;
        };

        let admitted = async {
            if cancel_token.is_cancelled() {
                return Err(LaunchError::cancelled("before launch"));
            }
            let spec = prepare_warm_spec(
                &request,
                session_key,
                &validated_env_ctx,
                &options,
                self.config.default_idle_ttl,
            )
            .await?;
            if cancel_token.is_cancelled() {
                return Err(LaunchError::cancelled("before warm session admission"));
            }
            Ok(spec)
        };
        let spec = match admitted.await {
            Ok(spec) => spec,
            Err(err) => return err.into_response(&request, started_at),
        };

        let turn = TurnContext {
            request: &request,
            spec: &spec,
            env_ctx: &validated_env_ctx,
            options: &options,
            cancel_token: &cancel_token,
            live_tx: live_tx.as_ref(),
            started_at,
        };
        for _ in 0..MAX_SLOT_RETRY_ATTEMPTS {
            let SlotAcquisition {
                slot,
                slots_to_drain,
                unclaimed: _unclaimed,
            } = match self.acquire_slot(&spec) {
                Ok(acquired) => acquired,
                Err(err) => return err.into_response(&request, started_at),
            };
            drain_slots(
                slots_to_drain,
                turn.grace(),
                &options.ledger_sink,
                &cancel_token,
            )
            .await;
            let Some(slot) = slot else {
                return Box::pin(supervise_cli_run(
                    &request,
                    &validated_env_ctx,
                    &options,
                    &cancel_token,
                    live_tx.as_ref(),
                ))
                .await;
            };
            if let Some(response) = self.execute_on_acquired_slot(slot, turn).await {
                return response;
            }
        }
        LaunchError::failed("warm session slot contention exceeded retry bound")
            .into_response(&request, started_at)
    }

    /// Run the turn on `slot`; `None` when the slot started draining before its lock was won.
    async fn execute_on_acquired_slot(
        &self,
        slot: Arc<WarmSessionSlot>,
        turn: TurnContext<'_>,
    ) -> Option<CliRunResponse> {
        let spec = turn.spec;
        let mut proc_guard = tokio::select! {
            biased;
            () = turn.cancel_token.cancelled() => {
                return Some(
                    LaunchError::cancelled("while awaiting warm session turn lock")
                        .into_response(turn.request, turn.started_at),
                );
            }
            guard = slot.turn_lock.lock() => guard,
        };
        let active_cancel = slot.begin_turn(turn.cancel_token)?;

        let mut drop_guard = ActiveSlotDropGuard {
            pool: self,
            slot: &slot,
            disarmed: false,
        };

        let existing_proc = proc_guard.take();
        let known_session_id = slot.cached_provider_session_id();
        // A slot without a child is new, and starts with the session its evicted predecessor had.
        let (previous_live_session_id, remembered_resume_id) = if existing_proc.is_some() {
            (known_session_id, None)
        } else {
            (None, known_session_id)
        };
        let explicit_resume_id = turn.request.resume_provider_session_id.clone();
        let resume_from_evicted_slot =
            explicit_resume_id.is_none() && remembered_resume_id.is_some();
        let resume_hint = explicit_resume_id.or(remembered_resume_id);
        let (mut response, retained_proc) =
            run_turn_on_slot(existing_proc, resume_hint.as_deref(), turn).await;
        // Still under the turn lock: the next turn stores its own token once it holds it.
        drop(active_cancel);
        let previous_provider_session_id = if response.warm_hit {
            previous_live_session_id
        } else {
            resume_hint
        };
        response.session_trace = trace_provider_session(
            &response,
            previous_provider_session_id,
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
                // Evicted, replaced, or shut down while this turn ran, so nobody else owns `proc`.
                drop_guard.disarmed = true;
                drop(proc_guard);
                proc.reclaim(turn.grace(), &turn.options.ledger_sink).await;
            }
        } else {
            slot.set_phase(WarmSessionPhase::Draining);
            self.remove_exact_slot(&slot);
            drop_guard.disarmed = true;
            drop(proc_guard);
        }
        Some(response)
    }
}

/// Run one turn, respawning once when a reused child turns out to be unwritable.
async fn run_turn_on_slot(
    mut existing_proc: Option<LiveWarmProcess>,
    resume_hint: Option<&str>,
    turn: TurnContext<'_>,
) -> (CliRunResponse, Option<LiveWarmProcess>) {
    let mut announced = false;
    loop {
        let (mut proc, warm_hit, mcp_turn_guard) =
            match ensure_live_warm_process(existing_proc.take(), resume_hint, turn).await {
                Ok(ready) => ready,
                Err(response) => return (*response, None),
            };
        if !announced {
            emit_started_event(turn.live_tx, turn.options, turn.request);
            announced = true;
        }
        let outcome = execute_provider_turn(&mut proc, turn).await;
        drop(mcp_turn_guard);
        if warm_hit && matches!(outcome, Err(WarmTurnFailure::WriteFailed(_))) {
            proc.reclaim(turn.grace(), &turn.options.ledger_sink).await;
            continue;
        }
        return settle_warm_turn(proc, outcome, warm_hit, turn).await;
    }
}

fn trace_provider_session(
    response: &CliRunResponse,
    previous_provider_session_id: Option<String>,
    resume_from_evicted_slot: bool,
) -> Option<ProviderSessionTrace> {
    let warm_hit = response.warm_hit;
    let current_session_id = response.provider_session_id.as_deref()?;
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
        if response.provider == CliProvider::Codex && resume_from_evicted_slot {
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

/// Authorize the turn on the slot's child, replacing one that exited or whose bridge token
/// expires too soon. The flag tells whether the existing child was kept.
async fn ensure_live_warm_process(
    existing_proc: Option<LiveWarmProcess>,
    resume_hint: Option<&str>,
    turn: TurnContext<'_>,
) -> Result<(LiveWarmProcess, bool, Option<McpTurnActivationGuard>), Box<CliRunResponse>> {
    let binding = &turn.options.mcp_binding;
    let ledger_sink = &turn.options.ledger_sink;
    let covers_turn = |expires_at_epoch_sec| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(u64::MAX, |elapsed| elapsed.as_secs());
        mcp_token_covers_turn(
            expires_at_epoch_sec,
            now,
            turn.request.effective_timeout_ms(),
        )
    };
    let turn_authorization = binding.turn_authorization();

    let mut reusable = None;
    if let Some(proc) = existing_proc {
        let token_valid = turn_authorization.is_none()
            || proc
                .mcp_bridge
                .as_ref()
                .is_some_and(|bridge| covers_turn(bridge.token_expires_at_epoch_sec));
        if token_valid && !check_leader_exited_blocking(&proc.handle).await {
            reusable = Some(proc);
        } else {
            proc.reclaim(turn.grace(), ledger_sink).await;
        }
    }

    let authorized = if turn_authorization.is_none_or(|ctx| covers_turn(ctx.expires_at_epoch_sec)) {
        let session_handle = reusable
            .as_ref()
            .and_then(|proc| proc.mcp_bridge.as_ref())
            .map(|bridge| bridge.session_handle_id.as_str());
        begin_mcp_turn_authorization(binding, session_handle).await
    } else {
        Err(LaunchError::failed(
            "MCP capability token does not cover the requested warm turn",
        ))
    };
    let mcp_turn_guard = match authorized {
        Ok(guard) => guard,
        Err(err) => {
            if let Some(proc) = reusable {
                proc.reclaim(turn.grace(), ledger_sink).await;
            }
            return Err(turn.launch_failure(err));
        }
    };
    if let Some(mut proc) = reusable {
        proc.drain_stale_stderr();
        return Ok((proc, true, mcp_turn_guard));
    }
    let proc = LiveWarmProcess::spawn(turn, resume_hint).await?;
    Ok((proc, false, mcp_turn_guard))
}

fn mcp_token_covers_turn(
    expires_at_epoch_sec: u64,
    now_epoch_sec: u64,
    timeout_ms: Option<u64>,
) -> bool {
    let turn_budget_sec =
        timeout_ms.map_or(DEFAULT_WARM_TURN_TOKEN_BUDGET_SEC, |ms| ms.div_ceil(1_000));
    let required_expiry = now_epoch_sec
        .saturating_add(turn_budget_sec)
        .saturating_add(MCP_TOKEN_EXPIRY_SAFETY_MARGIN_SEC);
    expires_at_epoch_sec > required_expiry
}
