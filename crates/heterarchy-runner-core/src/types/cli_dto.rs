//! CLI execution, configuration, quota, SSE, and protected-run wire DTOs.

mod config_and_quotas;

pub use config_and_quotas::*;

use std::fmt;
use std::net::SocketAddr;
use std::num::NonZeroI64;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::mcp_dto::{McpMountPolicy, MountedMcpReceiptItem, RunMcpExecutionReceipt};
use super::{REDACTED_SECRET_PLACEHOLDER, UNBOUNDED_EXECUTION_TIMEOUT_MS};

/// Terminal execution status of a CLI run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecutionStatus {
    Completed,
    Unavailable,
    Failed,
}

/// Stable error classification codes for CLI runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CliErrorCode {
    CliBusy,
    CliNotFound,
    CliAuthRequired,
    CliRouteUnavailable,
    CliRateLimited,
    CliQuotaExhausted,
    CliTimeout,
    CliOutputLimit,
    CliOutputMissing,
    CliCancelled,
    CliInvalidWorkspace,
    CliFailed,
}

/// Structured rate-limit or quota exhaustion detail parsed from CLI events or diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliRateLimitDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at_sec: Option<i64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "quota_window_kind"
    )]
    pub window_kind: Option<String>,
}

impl CliRateLimitDetail {
    /// Return whether no structured rate-limit fields are populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.retry_after_sec.is_none() && self.resets_at_sec.is_none() && self.window_kind.is_none()
    }
}

/// Observed model identity, token/cache counts, tool call count, and cost
/// extracted from provider JSONL streams.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CliExecutionUsageReceipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    #[serde(default)]
    pub tool_call_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_quota_update: Option<CodexQuotaUpdate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_usage: Option<CodexContextUsage>,
}

impl CliExecutionUsageReceipt {
    /// Return whether no execution telemetry fields were observed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.observed_model_id.is_none()
            && self.input_tokens.is_none()
            && self.cached_input_tokens.is_none()
            && self.output_tokens.is_none()
            && self.reasoning_tokens.is_none()
            && self.tool_call_count == 0
            && self.total_cost_usd.is_none()
            && self.codex_quota_update.is_none()
            && self.context_usage.is_none()
    }
}

/// Normalized live activity kind projected from CLI events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CliActionKind {
    Search,
    Files,
    Thinking,
    Writing,
    Tool,
    Lifecycle,
}

/// Optional non-secret Heterarchy context forwarded to child CLI environments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunEnvContext {
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub dag_run_id: Option<String>,
    #[serde(default)]
    pub dag_member_id: Option<String>,
    #[serde(default)]
    pub orchestration_backend_addr: Option<String>,
}

/// Strictly positive (`>= 1`) fencing epoch enforced across warm sessions and MCP write intents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "i64", into = "i64")]
pub struct DriverEpoch(NonZeroI64);

impl DriverEpoch {
    /// Construct a [`DriverEpoch`] when `raw >= 1`.
    #[must_use]
    pub const fn new(raw: i64) -> Option<Self> {
        if raw < 1 {
            return None;
        }
        match NonZeroI64::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Return the strictly positive `i64` epoch value.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0.get()
    }
}

impl TryFrom<i64> for DriverEpoch {
    type Error = &'static str;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        Self::new(value).ok_or("driver_epoch must be >= 1")
    }
}

impl From<DriverEpoch> for i64 {
    fn from(value: DriverEpoch) -> Self {
        value.get()
    }
}

impl fmt::Display for DriverEpoch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.get())
    }
}

/// Internal-only DAG write-intent ledger auth envelope passed from Orchestration to Runner.
/// Never forwarded to child CLI environments or printed unredacted in `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteIntentLedgerWire {
    pub orchestration_backend_addr: String,
    pub internal_token: String,
    pub dag_run_id: String,
    pub workspace_id: String,
}

impl fmt::Debug for WriteIntentLedgerWire {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WriteIntentLedgerWire")
            .field(
                "orchestration_backend_addr",
                &self.orchestration_backend_addr,
            )
            .field("internal_token", &REDACTED_SECRET_PLACEHOLDER)
            .field("dag_run_id", &self.dag_run_id)
            .field("workspace_id", &self.workspace_id)
            .finish()
    }
}

/// Explicit CLI execution deadline replacing `Option<u64>` sentinel interpretation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionDeadline {
    Bounded(Duration),
    Unbounded,
}

impl ExecutionDeadline {
    /// Return the bounded duration when finite.
    #[must_use]
    pub const fn duration(self) -> Option<Duration> {
        match self {
            Self::Bounded(dur) => Some(dur),
            Self::Unbounded => None,
        }
    }

    /// Return the bounded duration in milliseconds when finite.
    #[must_use]
    pub fn millis(self) -> Option<u64> {
        self.duration()
            .map(|dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
    }
}

/// Persistence durability mode reported by `GET /healthz`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeStateModeKind {
    Persistent,
    #[default]
    EphemeralInMemory,
}

/// Scope bound into an HMAC-signed MCP bridge capability token and active turn context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CapabilityScope {
    Interactive {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        driver_epoch: Option<DriverEpoch>,
    },
    Dag {
        workspace_id: String,
        dag_run_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        member_id: Option<String>,
        driver_epoch: DriverEpoch,
    },
}

impl CapabilityScope {
    /// Return the bound workspace ID when present.
    #[must_use]
    pub fn workspace_id(&self) -> Option<&str> {
        match self {
            Self::Interactive { workspace_id, .. } => workspace_id.as_deref(),
            Self::Dag { workspace_id, .. } => Some(workspace_id.as_str()),
        }
    }

    /// Return the bound DAG run ID when this is a DAG scope.
    #[must_use]
    pub fn dag_run_id(&self) -> Option<&str> {
        match self {
            Self::Interactive { .. } => None,
            Self::Dag { dag_run_id, .. } => Some(dag_run_id.as_str()),
        }
    }

    /// Return the bound DAG member ID when present.
    #[must_use]
    pub fn member_id(&self) -> Option<&str> {
        match self {
            Self::Interactive { .. } => None,
            Self::Dag { member_id, .. } => member_id.as_deref(),
        }
    }

    /// Return the bound fencing epoch when present.
    #[must_use]
    pub const fn driver_epoch(&self) -> Option<DriverEpoch> {
        match self {
            Self::Interactive { driver_epoch, .. } => *driver_epoch,
            Self::Dag { driver_epoch, .. } => Some(*driver_epoch),
        }
    }

    /// Return whether this capability belongs to a DAG execution.
    #[must_use]
    pub const fn is_dag(&self) -> bool {
        matches!(self, Self::Dag { .. })
    }
}

/// Explicit resolution state of a configured or queried CLI binary override path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliPathOverrideState {
    Valid(String),
    ExcludedByQuery { raw_path: String },
    Unset,
}

/// Request payload for `POST /v1/runs` and `POST /v1/runs/stream`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CliRunRequest {
    pub run_id: String,
    /// Binds discussion-owned runs to one Runner process instance. Omitted
    /// only by legacy, unprotected callers.
    #[serde(default)]
    pub target_runner_instance_id: Option<String>,
    pub provider: CliProvider,
    #[serde(default)]
    pub binary_override: Option<String>,
    pub model_id: String,
    pub effect: String,
    #[serde(default)]
    pub workspace_path: Option<String>,
    #[serde(default)]
    pub approval_mode: ApprovalMode,
    #[serde(default)]
    pub enable_web_search: bool,
    pub prompt: String,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub env_context: Option<RunEnvContext>,
    #[serde(default)]
    pub image_paths: Vec<String>,
    /// Controls whether dropping an SSE stream cancels the child process group.
    /// Defaults to `false` for protected/DAG runs and `true` for legacy unprotected runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_on_disconnect: Option<bool>,
    /// Scheduling priority lane (`interactive` vs `background_dag`).
    /// Defaults to `background_dag` when `env_context.dag_run_id` is present and
    /// `interactive` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_lane: Option<ExecutionPriorityLane>,
    /// Optional bounded queue wait budget in milliseconds when execution slots are saturated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquire_timeout_ms: Option<u64>,
    /// Optional JSON Schema object enforcing structured final output via native CLI flags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_json_schema: Option<serde_json::Value>,
    /// Optional logical session key enabling persistent multi-turn warm process reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_key: Option<String>,
    /// Optional idle TTL override in milliseconds for warm session retention.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_alive_ttl_ms: Option<u64>,
    /// Optional provider-native session/thread ID for cold fallback (`--resume` / `thread/resume`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_provider_session_id: Option<String>,
    /// Optional opaque MCP profile hash/version isolating warm sessions across mount profiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_profile_hash: Option<String>,
    /// Optional per-run pre-registered MCP mount selection and access-class constraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_mount_policy: Option<McpMountPolicy>,
    /// Optional driver fencing epoch enforced against warm sessions and MCP write intents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_epoch: Option<i64>,
    /// Internal-only Orchestration write-intent ledger auth envelope for writable DAG runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_intent_ledger: Option<WriteIntentLedgerWire>,
    /// Optional first-event startup watchdog override in milliseconds (`1..=180_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_event_timeout_ms: Option<u64>,
}

impl CliRunRequest {
    /// Resolve the optional Runner deadline while honoring Orchestration's
    /// unbounded-execution sentinel.
    #[must_use]
    pub const fn effective_timeout_ms(&self) -> Option<u64> {
        match self.timeout_ms {
            Some(UNBOUNDED_EXECUTION_TIMEOUT_MS) => None,
            timeout_ms => timeout_ms,
        }
    }

    /// Resolve the typed execution deadline for this request.
    #[must_use]
    pub const fn execution_deadline(&self) -> ExecutionDeadline {
        match self.effective_timeout_ms() {
            Some(ms) => ExecutionDeadline::Bounded(Duration::from_millis(ms)),
            None => ExecutionDeadline::Unbounded,
        }
    }

    /// Resolve whether disconnecting the initial SSE stream should cancel the run.
    #[must_use]
    pub fn effective_cancel_on_disconnect(&self) -> bool {
        if let Some(explicit) = self.cancel_on_disconnect {
            return explicit;
        }
        let is_protected = self.target_runner_instance_id.is_some();
        let is_dag = self
            .env_context
            .as_ref()
            .is_some_and(|ctx| ctx.dag_run_id.is_some());
        !(is_protected || is_dag)
    }

    /// Resolve the effective scheduling priority lane for this request.
    #[must_use]
    pub fn effective_priority_lane(&self) -> ExecutionPriorityLane {
        if let Some(explicit) = self.priority_lane {
            return explicit;
        }
        let is_dag = self
            .env_context
            .as_ref()
            .is_some_and(|ctx| ctx.dag_run_id.is_some());
        if is_dag {
            ExecutionPriorityLane::BackgroundDag
        } else {
            ExecutionPriorityLane::Interactive
        }
    }

    /// Resolve whether mounted MCP servers must satisfy read-only confinement.
    /// Fails closed: `ApprovalMode::ReadOnly` forces `true` except for bounded DAG
    /// `worker`/`helper` turns that explicitly pass `require_read_only_mcp: Some(false)`
    /// (allowing non-Git operational workers to keep local FS read-only while calling write MCPs).
    #[must_use]
    pub fn effective_require_read_only_mcp(&self) -> bool {
        if self.approval_mode == ApprovalMode::ReadOnly {
            let allow_dag_worker_domain_mcp =
                self.mcp_mount_policy.as_ref().is_some_and(|policy| {
                    policy.require_read_only_mcp == Some(false)
                        && policy.role.as_deref().is_some_and(|role| {
                            role.eq_ignore_ascii_case("worker")
                                || role.eq_ignore_ascii_case("helper")
                        })
                }) && self
                    .env_context
                    .as_ref()
                    .and_then(|ctx| ctx.dag_run_id.as_deref())
                    .is_some_and(|id| !id.trim().is_empty());
            return !allow_dag_worker_domain_mcp;
        }
        self.mcp_mount_policy
            .as_ref()
            .and_then(|policy| policy.require_read_only_mcp)
            .unwrap_or(false)
    }
}

/// Bounded event metadata returned inside [`CliRunResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliEventMetadata {
    pub sequence: u64,
    pub event_type: String,
    pub item_type: Option<String>,
    pub status: Option<String>,
}

/// Initial SSE `started` payload for `POST /v1/runs/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliRunStartedEvent {
    pub run_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_instance_id: Option<String>,
    pub provider: CliProvider,
    pub model_id: String,
    pub effect: String,
    pub workspace_bound: bool,
    pub web_search_enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounted_mcp_servers: Vec<MountedMcpReceiptItem>,
}

/// Live SSE `cli_event` payload for `POST /v1/runs/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliLiveEvent {
    pub sequence: u64,
    pub event_type: String,
    pub item_type: Option<String>,
    pub status: Option<String>,
    pub action_kind: CliActionKind,
    pub action_label: String,
    pub detail: Option<String>,
    pub reasoning_summary: Option<String>,
    pub text_preview: Option<String>,
}

/// Terminal response payload for `POST /v1/runs` and SSE `final` event.
#[allow(clippy::struct_excessive_bools)] // Closed JSON wire DTO exposing distinct boolean contract fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CliRunResponse {
    pub run_id: String,
    pub provider: CliProvider,
    pub model_id: String,
    pub effect: String,
    pub workspace_bound: bool,
    pub execution_status: ExecutionStatus,
    /// Process-tree cleanup evidence. Missing values from older Runner
    /// versions fail closed as `unconfirmed`.
    #[serde(default)]
    pub process_reclamation: ProcessReclamationOutcome,
    pub error_code: Option<CliErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<CliRateLimitDetail>,
    pub diagnostic: Option<String>,
    pub exit_code: Option<i32>,
    pub reply: Option<String>,
    pub reasoning_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_receipt: Option<CliExecutionUsageReceipt>,
    pub events: Vec<CliEventMetadata>,
    pub pid: Option<u32>,
    pub pgid: Option<u32>,
    pub boot_id: Option<String>,
    pub process_start_time: Option<String>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub latency_ms: u64,
    /// Provider-native thread/conversation/session ID captured for cold `--resume` fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_session_id: Option<String>,
    /// Whether this turn reused an existing live warm CLI process from `WarmSessionPool`.
    #[serde(default)]
    pub warm_hit: bool,
    /// Provider conversation continuity observed by the warm-session owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_trace: Option<ProviderSessionTrace>,
    /// Verified per-run MCP mount and tool-call execution receipt populated by Runner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_receipt: Option<RunMcpExecutionReceipt>,
}

/// Session continuity evidence for a warm CLI turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSessionTrace {
    /// Provider session ID available before this turn, if one existed.
    #[serde(default)]
    pub previous_provider_session_id: Option<String>,
    /// Whether Runner passed the previous ID to a newly started CLI process.
    pub resume_attempted: bool,
    pub outcome: ProviderSessionTraceOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_reason: Option<ProviderSessionReplacementReason>,
}

/// Outcome visible from the Runner's process and provider session IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSessionTraceOutcome {
    /// The existing live provider process was reused; the IDs remain separately observable.
    WarmProcessReused,
    /// A newly started process returned the same provider session ID that Runner requested.
    Resumed,
    /// No prior provider session ID was available and a new one was returned.
    StartedNew,
    /// Runner requested the prior ID but the provider returned a different one.
    Replaced,
}

/// Known reason a prior provider conversation was replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSessionReplacementReason {
    /// Codex's prior session lived in a temporary isolated home that was removed on eviction.
    EvictedIsolatedCodexHome,
    /// The provider returned a different session ID than the one Runner requested.
    ProviderReturnedDifferentSession,
}

/// Health response for `GET /healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub boot_id: String,
    /// Unique for this Runner daemon process, unlike the OS boot identifier.
    #[serde(default)]
    pub runner_instance_id: String,
    pub active_runs: usize,
    pub max_concurrent_runs: usize,
    #[serde(default)]
    pub state_mode: RuntimeStateModeKind,
    #[serde(default)]
    pub receipt_recovery_blocked: bool,
}

/// Cancel response for `POST /v1/runs/{run_id}/cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelRunResponse {
    pub run_id: String,
    pub cancelled: bool,
}

/// Process cleanup evidence attached to a run response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessReclamationOutcome {
    /// The process was not spawned; retrying with a new run ID is safe.
    NotStarted,
    /// The owned process group was drained and its pinned leader was reaped.
    Reaped,
    /// The turn settled cleanly and the persistent process remains retained in `WarmSessionPool`.
    WarmRetained,
    /// Dispatch or complete process-tree reclamation could not be confirmed.
    #[default]
    Unconfirmed,
}

/// Outcome of a protected run registration, cancellation, or receipt lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedRunOutcome {
    /// A permanent tombstone prevents this run ID from ever being dispatched
    /// by this Runner instance.
    NoDispatch,
    /// The process group was drained and its leader was reaped.
    Reaped,
    /// A registered attempt has no final reclamation proof yet.
    Pending,
    /// No retained evidence exists, or the bounded registry could not issue it.
    Unknown,
}

/// Protected Runner evidence bound to one daemon instance and run ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedRunReceipt {
    pub runner_instance_id: String,
    pub run_id: String,
    pub outcome: ProtectedRunOutcome,
    #[serde(default)]
    pub process_identity: Option<ProtectedProcessIdentity>,
}

/// OS ownership identity reported only after Runner verified it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedProcessIdentity {
    pub pid: u32,
    pub pgid: u32,
    pub boot_id: String,
    pub process_start_time: String,
}

/// Instance binding required by protected cancellation and receipt endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedRunBinding {
    pub target_runner_instance_id: String,
}

/// HTTP error payload for `INVALID_CLI_PATH` and validation failures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub code: String,
    pub message: String,
}

/// Typed validation error when checking CLI binary paths.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct InvalidCliPathError {
    message: String,
}

impl InvalidCliPathError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Typed validation error for malformed [`CliRunRequest`] payloads.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct InvalidRunRequestError {
    message: String,
}

impl InvalidRunRequestError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Validated non-secret environment context ready for child process assembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEnvContext {
    pub workspace_id: Option<String>,
    pub dag_run_id: Option<String>,
    pub dag_member_id: Option<String>,
    pub orchestration_backend_addr: Option<SocketAddr>,
}

impl ValidatedEnvContext {
    /// Construct an empty validated context with no bound Heterarchy identifiers.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            workspace_id: None,
            dag_run_id: None,
            dag_member_id: None,
            orchestration_backend_addr: None,
        }
    }
}
