//! Isolated Unix process-group supervision (`CommandExt::process_group(0)`),
//! zombie-pinned `Child` retention, `/bin/ps` ownership verification,
//! `/bin/kill` `-pgid` group cleanup, and live async CLI supervision.

mod agy_watchdog;
mod launch_plan;
mod live_feed;
mod mcp_binding;
mod pgid;
mod pipes;
mod supervise_loop;
mod turn_watch;

#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub(crate) use agy_watchdog::AgyIdleWatchdog;
pub(crate) use launch_plan::{
    LaunchFiles, LaunchResources, ValidatedLaunchInputs, materialize_launch_files,
    validate_launch_inputs,
};
pub(crate) use live_feed::LiveFeed;
pub use mcp_binding::{
    McpLaunchBinding, McpTurnActivationState, McpTurnAuthorizationContext,
    McpTurnAuthorizationEvent,
};
pub(crate) use mcp_binding::{McpTurnActivationGuard, begin_mcp_turn_authorization};
pub use pgid::{
    OrphanSweepDisposition, ProcessError, ProcessOwnershipIdentity, SpawnedProcessHandle,
    current_system_boot_id, spawn_group_isolated_with_stdio, sweep_orphaned_process_group,
    terminate_owned_group,
};
pub(crate) use pgid::{check_leader_exited_blocking, run_isolated_probe_command};
pub use pipes::{BoundedPipeLineReader, ChildStdioPipes, PipeLineRead};
pub(crate) use supervise_loop::{
    ChildProcessMeta, TurnOutput, bounded_stderr_diagnostic, emit_started_event,
    reclaim_child_group, reply_limit_response, settle_parsed_turn, spawn_isolated_child,
    stopped_response,
};
pub(crate) use turn_watch::{LeaderPoll, TurnDeadlines, append_capped, sleep_until_some};

use crate::types::{
    CliErrorCode, CliLiveEvent, CliRunRequest, CliRunResponse, CliRunStartedEvent,
    EffectiveMcpIsolation, ExecutionStatus, MAX_DIAGNOSTIC_CHARS, ModelCatalogPolicy,
    ProcessReclamationOutcome, ValidatedEnvContext, truncate_prefix_chars,
};
use crate::warm_session::WarmLedgerEvent;

pub(crate) const LEADER_POLL_INITIAL_INTERVAL: Duration = Duration::from_millis(250);
pub(crate) const LEADER_POLL_MAX_INTERVAL: Duration = Duration::from_millis(2_000);
const AGY_TRANSCRIPT_POLL_INTERVAL: Duration = Duration::from_millis(800);
const DEFAULT_TERMINATION_GRACE: Duration = Duration::from_millis(500);
const DEFAULT_AGY_IDLE_STALL: Duration = Duration::from_mins(15);
const DEFAULT_AGY_IDLE_PROBE: Duration = Duration::from_secs(10);
const DEFAULT_AGY_IDLE_CAP: Duration = Duration::from_mins(60);
pub(crate) const READ_CHUNK_BYTES: usize = 8 * 1024;
pub(crate) const MAX_LINE_BUFFER_BYTES: usize = 256 * 1024;

/// Outbound live events forwarded from a supervised run to an SSE adapter.
#[derive(Debug, Clone)]
pub enum StreamOutboundEvent {
    Started(CliRunStartedEvent),
    Live(CliLiveEvent),
}

/// Explicit process ledger sink replacing optional spawn/ledger channel plumbing.
#[derive(Debug, Clone, Default)]
pub enum ProcessLedgerSink {
    Tracked(mpsc::Sender<WarmLedgerEvent>),
    #[default]
    Untracked,
}

impl ProcessLedgerSink {
    /// Emit a ledger lifecycle event when tracking is active.
    pub async fn emit(&self, event: WarmLedgerEvent) {
        if let Self::Tracked(tx) = self {
            let _ = tx.send(event).await;
        }
    }
}

/// Canonical supervision timing durations with zero `Option<u64>` fallbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildTimingConfig {
    pub termination_grace: Duration,
    /// How long AGY stdout must be silent before the transcript is asked for a final reply, and
    /// the least time between two such looks.
    pub idle_probe: Duration,
    /// How long an idle AGY turn may go without progress.
    pub idle_stall: Duration,
    /// How long log or transcript growth may keep an AGY turn waiting, counted from when it went idle.
    pub idle_cap: Duration,
    pub first_event_timeout: Option<Duration>,
}

impl Default for ChildTimingConfig {
    fn default() -> Self {
        Self {
            termination_grace: DEFAULT_TERMINATION_GRACE,
            idle_probe: DEFAULT_AGY_IDLE_PROBE,
            idle_stall: DEFAULT_AGY_IDLE_STALL,
            idle_cap: DEFAULT_AGY_IDLE_CAP,
            first_event_timeout: None,
        }
    }
}

/// Runtime options passed to [`crate::WarmSessionPool::execute_turn`].
#[derive(Debug, Clone)]
pub struct CliRunSupervisionOptions {
    pub configured_codex: Option<String>,
    pub configured_agy: Option<String>,
    pub configured_claude: Option<String>,
    pub configured_excluded_build_root: Option<PathBuf>,
    pub catalog_policy: Option<ModelCatalogPolicy>,
    pub mcp_binding: McpLaunchBinding,
    pub verified_mcp_acl: Option<EffectiveMcpIsolation>,
    pub home_override: Option<PathBuf>,
    pub runner_instance_id: String,
    pub timing: ChildTimingConfig,
    pub ledger_sink: ProcessLedgerSink,
}

impl CliRunSupervisionOptions {
    /// Construct supervision options with explicit Runner instance identity and timing policy.
    #[must_use]
    pub const fn new(runner_instance_id: String, timing: ChildTimingConfig) -> Self {
        Self {
            configured_codex: None,
            configured_agy: None,
            configured_claude: None,
            configured_excluded_build_root: None,
            catalog_policy: None,
            mcp_binding: McpLaunchBinding::Unmounted,
            verified_mcp_acl: None,
            home_override: None,
            runner_instance_id,
            timing,
            ledger_sink: ProcessLedgerSink::Untracked,
        }
    }
}

/// Why Runner itself ended a turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminationReason {
    Cancelled,
    TimedOut { timeout_ms: u64 },
    FirstEventTimedOut { timeout_ms: u64 },
    AgyBackgroundIdleStall { idle_ms: u64 },
    OutputLimit,
}

impl TerminationReason {
    /// Diagnostic of an AGY reply that was already final at this stop; `None` when the stop
    /// allows no recovery.
    pub(crate) fn agy_recovery_note(self) -> Option<String> {
        match self {
            Self::AgyBackgroundIdleStall { idle_ms } => Some(format!(
                "agy root turn completed; terminated stalled background task(s) after {idle_ms}ms idle grace"
            )),
            Self::TimedOut { .. } => {
                Some("agy root turn completed prior to runner timeout".to_owned())
            }
            Self::Cancelled | Self::FirstEventTimedOut { .. } | Self::OutputLimit => None,
        }
    }

    /// Map to the terminal error code and diagnostic, preferring captured `stderr` text.
    pub(crate) fn failure(self, stderr: Option<String>) -> (CliErrorCode, String) {
        match self {
            Self::Cancelled => (
                CliErrorCode::CliCancelled,
                stderr.unwrap_or_else(|| "CLI run was cancelled".to_owned()),
            ),
            Self::TimedOut { timeout_ms } => (
                CliErrorCode::CliTimeout,
                stderr.unwrap_or_else(|| format!("CLI execution timed out after {timeout_ms}ms")),
            ),
            Self::FirstEventTimedOut { timeout_ms } => (
                CliErrorCode::CliTimeout,
                format!(
                    "CLI startup stalled: no first event received within {timeout_ms}ms after prompt delivery"
                ),
            ),
            Self::AgyBackgroundIdleStall { idle_ms } => {
                let detail = stderr.map(|text| format!(" ({text})")).unwrap_or_default();
                (
                    CliErrorCode::CliTimeout,
                    format!(
                        "agy halted on stalled background task(s) with no response after {idle_ms}ms{detail}"
                    ),
                )
            }
            Self::OutputLimit => (
                CliErrorCode::CliOutputLimit,
                stderr.unwrap_or_else(|| "CLI output exceeded bounded capture limit".to_owned()),
            ),
        }
    }
}

/// Failure before a child could take the turn.
#[derive(Debug)]
pub(crate) struct LaunchError {
    status: ExecutionStatus,
    code: CliErrorCode,
    diagnostic: String,
    reclamation: ProcessReclamationOutcome,
}

impl LaunchError {
    pub(crate) fn new(
        status: ExecutionStatus,
        code: CliErrorCode,
        diagnostic: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code,
            diagnostic: diagnostic.into(),
            reclamation: ProcessReclamationOutcome::NotStarted,
        }
    }

    pub(crate) fn failed(diagnostic: impl Into<String>) -> Self {
        Self::new(ExecutionStatus::Failed, CliErrorCode::CliFailed, diagnostic)
    }

    pub(crate) fn cli_not_found(diagnostic: impl Into<String>) -> Self {
        Self::new(
            ExecutionStatus::Unavailable,
            CliErrorCode::CliNotFound,
            diagnostic,
        )
    }

    pub(crate) fn cancelled(stage: &str) -> Self {
        Self::new(
            ExecutionStatus::Failed,
            CliErrorCode::CliCancelled,
            format!("CLI run was cancelled {stage}"),
        )
    }

    /// Mark that a child may have started without its cleanup being confirmed.
    pub(crate) fn unconfirmed(self) -> Self {
        Self {
            reclamation: ProcessReclamationOutcome::Unconfirmed,
            ..self
        }
    }

    pub(crate) fn into_response(
        self,
        request: &CliRunRequest,
        started_at: Instant,
    ) -> CliRunResponse {
        CliRunResponse {
            execution_status: self.status,
            error_code: Some(self.code),
            diagnostic: Some(truncate_prefix_chars(
                &self.diagnostic,
                MAX_DIAGNOSTIC_CHARS,
            )),
            process_reclamation: self.reclamation,
            latency_ms: elapsed_ms(started_at),
            ..failure_response(request)
        }
    }
}

pub(crate) fn elapsed_ms(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Failed, never-started response echoing the request identity; callers override what they know.
#[must_use]
pub fn failure_response(request: &CliRunRequest) -> CliRunResponse {
    CliRunResponse {
        run_id: request.run_id.clone(),
        provider: request.provider,
        model_id: request.model_id.clone(),
        effect: request.effect.clone(),
        workspace_bound: request.workspace_path.is_some(),
        execution_status: ExecutionStatus::Failed,
        process_reclamation: ProcessReclamationOutcome::NotStarted,
        error_code: None,
        rate_limit: None,
        diagnostic: None,
        exit_code: None,
        reply: None,
        reasoning_summary: None,
        usage_receipt: None,
        events: Vec::new(),
        pid: None,
        pgid: None,
        boot_id: None,
        process_start_time: None,
        stdout_truncated: false,
        stderr_truncated: false,
        latency_ms: 0,
        provider_session_id: None,
        warm_hit: false,
        session_trace: None,
        mcp_receipt: None,
    }
}

/// Supervise one local `codex`, `agy`, or `claude` CLI execution in an isolated
/// process group (`pgid == pid`), streaming parsed live events and deterministically
/// tearing down the entire process group on exit, timeout, output limit, or cancellation.
pub(crate) async fn supervise_cli_run(
    request: &CliRunRequest,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
) -> CliRunResponse {
    let started_at = Instant::now();
    let admitted = async {
        if cancel_token.is_cancelled() {
            return Err(LaunchError::cancelled("before launch"));
        }
        let plan = launch_plan::prepare_launch_plan(request, validated_env_ctx, options).await?;
        if cancel_token.is_cancelled() {
            return Err(LaunchError::cancelled("before process spawn"));
        }
        let turn_guard = begin_mcp_turn_authorization(&options.mcp_binding, None).await?;
        Ok((plan, turn_guard))
    };
    let (mut plan, mcp_turn_guard) = match admitted.await {
        Ok(admitted) => admitted,
        Err(err) => return err.into_response(request, started_at),
    };
    let response = Box::pin(supervise_loop::run_spawned_child(
        request,
        &mut plan,
        options,
        cancel_token,
        live_tx,
        started_at,
    ))
    .await;

    drop(mcp_turn_guard);
    // Removes directories and writes refreshed AGY tokens back to the host.
    if let Err(err) = tokio::task::spawn_blocking(move || drop(plan)).await {
        tracing::error!(run_id = %request.run_id, error = %err, "removing the run's temporary files failed");
    }
    response
}
