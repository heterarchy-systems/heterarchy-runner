//! Isolated Unix process-group supervision (`CommandExt::process_group(0)`),
//! zombie-pinned `Child` retention, `/bin/ps` ownership verification,
//! `/bin/kill` `-pgid` group cleanup, and live async CLI supervision.

mod agy_watchdog;
mod pgid;
pub mod pipes;
mod supervise_loop;
mod temp_resources;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

pub(crate) use agy_watchdog::{AgyIdleWatchdog, format_agy_idle_stall_diagnostic};
pub use pgid::{
    OrphanSweepDisposition, ProcessError, ProcessOwnershipIdentity, SpawnedProcessHandle,
    current_system_boot_id, inspect_process_ownership, is_pid_alive,
    spawn_group_isolated_with_stdio, sweep_orphaned_process_group, terminate_owned_group,
};
pub(crate) use pgid::{
    check_leader_exited_blocking, exit_code_from_status, run_isolated_probe_command,
};
pub use pipes::{BoundedPipeLineReader, ChildStdioPipes, PipeLineRead};
pub(crate) use supervise_loop::{
    ChildProcessMeta, build_bounded_stderr_diagnostic, build_child_response,
    try_recover_agy_completed_response,
};
pub(crate) use temp_resources::{
    ProviderLaunchResources, inject_mcp_bridge_env_if_needed, materialize_temp_agy_gemini_dir,
    materialize_temp_codex_home_dir, materialize_temp_mcp_config, resolve_host_codex_dir,
};

use std::path::{Path, PathBuf};

use crate::discovery::resolve_effective_cli_binary_with_excluded;
use crate::path_guard::{
    TempIsolatedCwd, is_excluded_build_path, validate_cli_executable_path_with_excluded,
    validate_codex_executable_path_with_excluded, validate_workspace_dir_with_excluded,
};
use crate::types::{
    CapabilityScope, CliErrorCode, CliLiveEvent, CliProvider, CliRunRequest, CliRunResponse,
    CliRunStartedEvent, EffectiveMcpIsolation, ExecutionStatus, MAX_DIAGNOSTIC_CHARS,
    ModelCatalogPolicy, MountedMcpReceiptItem, MountedMcpServer, ProcessReclamationOutcome,
    ValidatedEnvContext, truncate_prefix_chars,
};
use crate::warm_session::WarmLedgerEvent;

pub(crate) const LEADER_POLL_INITIAL_INTERVAL: Duration = Duration::from_millis(250);
pub(crate) const LEADER_POLL_MAX_INTERVAL: Duration = Duration::from_millis(2_000);
pub(crate) const AGY_TRANSCRIPT_POLL_INTERVAL: Duration = Duration::from_millis(800);
pub(crate) const DEFAULT_TERMINATION_GRACE_MS: u64 = 500;
pub(crate) const DEFAULT_AGY_IDLE_AFTER_RESPONSE_MS: u64 = 10_000;
pub(crate) const DEFAULT_AGY_IDLE_STALL_MS: u64 = 900_000;
pub(crate) const READ_CHUNK_BYTES: usize = 8 * 1024;
pub(crate) const MAX_LINE_BUFFER_BYTES: usize = 256 * 1024;

/// Outbound live events forwarded from [`supervise_cli_run`] to an SSE adapter.
#[derive(Debug, Clone)]
pub enum StreamOutboundEvent {
    Started(CliRunStartedEvent),
    Live(CliLiveEvent),
}

/// Explicit process ledger sink replacing optional spawn/ledger channel plumbing.
#[derive(Clone, Default)]
pub enum ProcessLedgerSink {
    Tracked(mpsc::Sender<WarmLedgerEvent>),
    #[default]
    Untracked,
}

impl std::fmt::Debug for ProcessLedgerSink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tracked(_) => formatter.write_str("ProcessLedgerSink::Tracked"),
            Self::Untracked => formatter.write_str("ProcessLedgerSink::Untracked"),
        }
    }
}

impl ProcessLedgerSink {
    /// Emit a ledger lifecycle event when tracking is active.
    pub async fn emit(&self, event: WarmLedgerEvent) {
        if let Self::Tracked(tx) = self {
            let _ = tx.send(event).await;
        }
    }
}

/// Correlated MCP launch mount and bridge-authorization binding.
#[derive(Clone, Default)]
pub enum McpLaunchBinding {
    #[default]
    Unmounted,
    DirectHttpsOnly {
        servers: Vec<MountedMcpServer>,
        receipt_items: Vec<MountedMcpReceiptItem>,
    },
    Bridged {
        servers: Vec<MountedMcpServer>,
        receipt_items: Vec<MountedMcpReceiptItem>,
        bridge_token: String,
        session_handle_id: String,
        turn_authorization: Box<McpTurnAuthorizationContext>,
        turn_authorization_tx: mpsc::UnboundedSender<McpTurnAuthorizationEvent>,
    },
}

impl McpLaunchBinding {
    /// Return all mounted MCP servers for CLI argv/config synthesis.
    #[must_use]
    pub fn mounted_servers(&self) -> &[MountedMcpServer] {
        match self {
            Self::Unmounted => &[],
            Self::DirectHttpsOnly { servers, .. } | Self::Bridged { servers, .. } => servers,
        }
    }

    /// Return the mounted MCP receipt snapshot emitted on `CliRunStartedEvent`.
    #[must_use]
    pub fn receipt_items(&self) -> &[MountedMcpReceiptItem] {
        match self {
            Self::Unmounted => &[],
            Self::DirectHttpsOnly { receipt_items, .. } | Self::Bridged { receipt_items, .. } => {
                receipt_items
            }
        }
    }

    /// Return the bearer capability token when bridge auth is active.
    #[must_use]
    pub fn bridge_token(&self) -> Option<&str> {
        match self {
            Self::Bridged { bridge_token, .. } => Some(bridge_token.as_str()),
            Self::Unmounted | Self::DirectHttpsOnly { .. } => None,
        }
    }

    /// Return the session handle ID bound to the minted bridge token.
    #[must_use]
    pub fn session_handle_id(&self) -> Option<&str> {
        match self {
            Self::Bridged {
                session_handle_id, ..
            } => Some(session_handle_id.as_str()),
            Self::Unmounted | Self::DirectHttpsOnly { .. } => None,
        }
    }

    /// Return the per-turn authorization context when bridge auth is active.
    #[must_use]
    pub fn turn_authorization(&self) -> Option<&McpTurnAuthorizationContext> {
        match self {
            Self::Bridged {
                turn_authorization, ..
            } => Some(turn_authorization.as_ref()),
            Self::Unmounted | Self::DirectHttpsOnly { .. } => None,
        }
    }

    /// Return whether this launch binding requires `RunnerMcpHub` bridge authorization.
    #[must_use]
    pub const fn is_bridged(&self) -> bool {
        matches!(self, Self::Bridged { .. })
    }
}

impl std::fmt::Debug for McpLaunchBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unmounted => formatter.write_str("McpLaunchBinding::Unmounted"),
            Self::DirectHttpsOnly {
                servers,
                receipt_items,
            } => formatter
                .debug_struct("DirectHttpsOnly")
                .field("servers", servers)
                .field("receipt_items", receipt_items)
                .finish(),
            Self::Bridged {
                servers,
                receipt_items,
                ..
            } => formatter
                .debug_struct("Bridged")
                .field("servers", servers)
                .field("receipt_items", receipt_items)
                .field("bridge_token", &"[REDACTED]")
                .field("session_handle_id", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Canonical supervision timing durations with zero `Option<u64>` fallbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildTimingConfig {
    pub termination_grace: Duration,
    pub idle_after_response: Duration,
    pub idle_stall: Duration,
    pub first_event_timeout: Option<Duration>,
}

impl Default for ChildTimingConfig {
    fn default() -> Self {
        Self {
            termination_grace: Duration::from_millis(DEFAULT_TERMINATION_GRACE_MS),
            idle_after_response: Duration::from_millis(DEFAULT_AGY_IDLE_AFTER_RESPONSE_MS),
            idle_stall: Duration::from_millis(DEFAULT_AGY_IDLE_STALL_MS),
            first_event_timeout: None,
        }
    }
}

/// Runtime options passed to [`supervise_cli_run`] and [`crate::WarmSessionPool::execute_turn`].
#[derive(Clone)]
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

impl std::fmt::Debug for CliRunSupervisionOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CliRunSupervisionOptions")
            .field("configured_codex", &self.configured_codex)
            .field("configured_agy", &self.configured_agy)
            .field("configured_claude", &self.configured_claude)
            .field(
                "configured_excluded_build_root",
                &self.configured_excluded_build_root,
            )
            .field("catalog_policy", &self.catalog_policy)
            .field("mcp_binding", &self.mcp_binding)
            .field("verified_mcp_acl", &self.verified_mcp_acl)
            .field("home_override", &self.home_override)
            .field("runner_instance_id", &self.runner_instance_id)
            .field("timing", &self.timing)
            .field("ledger_sink", &self.ledger_sink)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct McpTurnAuthorizationContext {
    pub run_id: String,
    pub scope: CapabilityScope,
    pub role: String,
    pub read_only_tools: bool,
    pub server_ids: Vec<String>,
    pub tool_acl_digest: String,
    pub server_config_fingerprints: Vec<(String, String)>,
    pub expires_at_epoch_sec: u64,
    pub nonce: String,
}

pub enum McpTurnAuthorizationEvent {
    Begin {
        session_handle_id: String,
        context: Box<McpTurnAuthorizationContext>,
        activation: Arc<McpTurnActivationState>,
        ack: oneshot::Sender<bool>,
    },
    End {
        session_handle_id: String,
        generation: u64,
    },
}

static NEXT_MCP_TURN_GENERATION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub struct McpTurnActivationState {
    generation: u64,
    state: AtomicU8,
}

const MCP_TURN_PENDING: u8 = 0;
const MCP_TURN_ACTIVE: u8 = 1;
const MCP_TURN_CLOSED: u8 = 2;

impl McpTurnActivationState {
    #[must_use]
    pub fn new() -> Self {
        let generation = NEXT_MCP_TURN_GENERATION.fetch_add(1, Ordering::Relaxed);
        Self {
            generation: generation.max(1),
            state: AtomicU8::new(MCP_TURN_PENDING),
        }
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.state.load(Ordering::Acquire) == MCP_TURN_ACTIVE
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.load(Ordering::Acquire) == MCP_TURN_CLOSED
    }

    pub fn activate(&self) -> bool {
        self.state
            .compare_exchange(
                MCP_TURN_PENDING,
                MCP_TURN_ACTIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub fn close(&self) {
        self.state.store(MCP_TURN_CLOSED, Ordering::Release);
    }
}

impl Default for McpTurnActivationState {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) struct McpTurnActivationGuard {
    activation: Arc<McpTurnActivationState>,
    session_handle_id: String,
    sender: mpsc::UnboundedSender<McpTurnAuthorizationEvent>,
}

impl Drop for McpTurnActivationGuard {
    fn drop(&mut self) {
        let generation = self.activation.generation();
        self.activation.close();
        let _ = self.sender.send(McpTurnAuthorizationEvent::End {
            session_handle_id: self.session_handle_id.clone(),
            generation,
        });
    }
}

pub(crate) async fn begin_mcp_turn_authorization(
    binding: &McpLaunchBinding,
    session_handle_override: Option<&str>,
) -> Result<Option<McpTurnActivationGuard>, &'static str> {
    let McpLaunchBinding::Bridged {
        session_handle_id,
        turn_authorization,
        turn_authorization_tx,
        ..
    } = binding
    else {
        return Ok(None);
    };
    let effective_handle = session_handle_override.unwrap_or(session_handle_id.as_str());
    if effective_handle.is_empty() {
        return Err("MCP session handle is empty");
    }
    let sender = turn_authorization_tx.clone();
    let activation = Arc::new(McpTurnActivationState::new());
    let (ack_tx, ack_rx) = oneshot::channel();
    sender
        .send(McpTurnAuthorizationEvent::Begin {
            session_handle_id: effective_handle.to_owned(),
            context: turn_authorization.clone(),
            activation: Arc::clone(&activation),
            ack: ack_tx,
        })
        .map_err(|_| "MCP turn authorization receiver is unavailable")?;
    if !ack_rx.await.unwrap_or(false) || !activation.activate() {
        activation.close();
        let _ = sender.send(McpTurnAuthorizationEvent::End {
            session_handle_id: effective_handle.to_owned(),
            generation: activation.generation(),
        });
        return Err("MCP turn authorization was rejected");
    }
    Ok(Some(McpTurnActivationGuard {
        activation,
        session_handle_id: effective_handle.to_owned(),
        sender,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminationReason {
    Cancelled,
    TimedOut { timeout_ms: u64 },
    FirstEventTimedOut { timeout_ms: u64 },
    AgyBackgroundIdleStall { idle_ms: u64 },
    OutputLimit,
}

/// Supervise one local `codex`, `agy`, or `claude` CLI execution in an isolated
/// process group (`pgid == pid`), streaming parsed live events and deterministically
/// tearing down the entire process group on exit, timeout, output limit, or cancellation.
pub async fn supervise_cli_run(
    request: CliRunRequest,
    validated_env_ctx: ValidatedEnvContext,
    options: CliRunSupervisionOptions,
    cancel_token: CancellationToken,
    live_tx: Option<mpsc::Sender<StreamOutboundEvent>>,
) -> CliRunResponse {
    let started_at = Instant::now();
    let workspace_bound = request.workspace_path.is_some();

    if cancel_token.is_cancelled() {
        return build_error_response(
            &request,
            workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliCancelled,
            Some("CLI run was cancelled before launch".to_owned()),
            started_at,
        );
    }

    let plan = match temp_resources::prepare_launch_plan(
        &request,
        &validated_env_ctx,
        &options,
        workspace_bound,
    )
    .await
    {
        Ok(plan) => plan,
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
        drop(plan);
        return build_error_response(
            &request,
            workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliCancelled,
            Some("CLI run was cancelled before process spawn".to_owned()),
            started_at,
        );
    }

    let mcp_turn_guard = match begin_mcp_turn_authorization(&options.mcp_binding, None).await {
        Ok(guard) => guard,
        Err(detail) => {
            drop(plan);
            return build_error_response(
                &request,
                workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                Some(detail.to_owned()),
                started_at,
            );
        }
    };
    let response = Box::pin(supervise_loop::run_spawned_child(
        &request,
        workspace_bound,
        &plan,
        options.timing,
        &cancel_token,
        live_tx.as_ref(),
        &options.runner_instance_id,
        options.mcp_binding.receipt_items(),
        &options.ledger_sink,
        started_at,
    ))
    .await;

    drop(mcp_turn_guard);
    drop(plan);
    response
}

pub(crate) fn resolve_effective_cwd(
    workspace_path: Option<&str>,
    configured_excluded_root: Option<&Path>,
) -> Result<(PathBuf, Option<TempIsolatedCwd>), (CliErrorCode, String)> {
    match workspace_path {
        Some(raw_ws) => validate_workspace_dir_with_excluded(raw_ws, configured_excluded_root)
            .map(|dir| (dir, None))
            .map_err(|diag| (CliErrorCode::CliInvalidWorkspace, diag)),
        None => TempIsolatedCwd::new("heterarchy-runner-cwd-")
            .map(|guard| (guard.path().to_path_buf(), Some(guard)))
            .map_err(|err| {
                (
                    CliErrorCode::CliFailed,
                    format!("failed to create isolated /tmp cwd: {err}"),
                )
            }),
    }
}

pub(crate) async fn resolve_binary_for_run(
    provider: CliProvider,
    binary_override: Option<&str>,
    configured_path: Option<&str>,
    configured_excluded_root: Option<&Path>,
    home_override: Option<&Path>,
) -> Result<PathBuf, (ExecutionStatus, CliErrorCode, String)> {
    if let Some(raw_override) = binary_override {
        let path = Path::new(raw_override.trim());
        if is_excluded_build_path(path, configured_excluded_root) {
            return Err((
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("binary_override cannot reside under excluded build root: {raw_override}"),
            ));
        }
        let validated = match provider {
            CliProvider::Codex => validate_codex_executable_path_with_excluded(
                raw_override.trim(),
                configured_excluded_root,
            ),
            CliProvider::Agy | CliProvider::Claude => validate_cli_executable_path_with_excluded(
                raw_override.trim(),
                configured_excluded_root,
            ),
        };
        return validated.map_err(|err| {
            (
                ExecutionStatus::Unavailable,
                CliErrorCode::CliNotFound,
                format!("invalid binary_override: {err}"),
            )
        });
    }

    let configured_owned = configured_path.map(str::to_owned);
    let excluded_owned = configured_excluded_root.map(Path::to_path_buf);
    let home_owned = home_override.map(Path::to_path_buf);
    let resolved = tokio::task::spawn_blocking(move || {
        resolve_effective_cli_binary_with_excluded(
            provider,
            configured_owned.as_deref(),
            excluded_owned.as_deref(),
            home_owned.as_deref(),
        )
    })
    .await
    .map_err(|err| {
        (
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            format!("CLI discovery join error: {err}"),
        )
    })?;

    resolved.ok_or_else(|| {
        (
            ExecutionStatus::Unavailable,
            CliErrorCode::CliNotFound,
            format!("{provider} CLI executable was not found or is not runnable"),
        )
    })
}

pub(crate) fn build_error_response(
    request: &CliRunRequest,
    workspace_bound: bool,
    execution_status: ExecutionStatus,
    error_code: CliErrorCode,
    diagnostic: Option<String>,
    started_at: Instant,
) -> CliRunResponse {
    CliRunResponse {
        run_id: request.run_id.clone(),
        provider: request.provider,
        model_id: request.model_id.clone(),
        effect: request.effect.clone(),
        workspace_bound,
        execution_status,
        process_reclamation: ProcessReclamationOutcome::NotStarted,
        error_code: Some(error_code),
        rate_limit: None,
        diagnostic: diagnostic.map(|d| truncate_prefix_chars(&d, MAX_DIAGNOSTIC_CHARS)),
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
        latency_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
        provider_session_id: None,
        warm_hit: false,
        session_trace: None,
        mcp_receipt: None,
    }
}
