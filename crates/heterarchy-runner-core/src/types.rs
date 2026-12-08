//! Core wire contracts, validated execution types, and bounded runner limits.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Environment variable configuring an excluded external build root forbidden
/// for child agent worktrees, executable targets, bearer files, and child `TMPDIR`.
pub const EXCLUDED_BUILD_ROOT_ENV: &str = "HETERARCHY_EXCLUDED_BUILD_ROOT";

/// Secondary environment variable naming the Rust external build root to exclude
/// from child agent worktrees, executable targets, bearer files, and child `TMPDIR`.
pub const RUST_BUILD_ROOT_ENV: &str = "HETERARCHY_RUST_BUILD_ROOT";

/// Maximum UTF-8 byte length permitted for one CLI prompt (`768 KiB`).
pub const MAX_CLI_PROMPT_BYTES: usize = 768 * 1024;

/// Prompt UTF-8 byte threshold above which Runner pipes the prompt over `stdin`
/// instead of `argv` (`64 KiB`, safely below Linux `MAX_ARG_STRLEN = 128 KiB`).
pub const STDIN_PROMPT_THRESHOLD_BYTES: usize = 64 * 1024;

/// Maximum retained child stdout bytes per run (`2 MiB`).
pub const MAX_CLI_STDOUT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum retained child stderr bytes per run (`256 KiB`).
pub const MAX_CLI_STDERR_BYTES: usize = 256 * 1024;

/// Maximum number of metadata events retained in [`CliRunResponse::events`].
pub const MAX_CLI_EVENTS: usize = 512;

/// Bounded capacity for live SSE projection events per run.
pub const LIVE_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Maximum assistant reply character length before `CLI_OUTPUT_LIMIT`.
pub const MAX_CLI_REPLY_CHARS: usize = 256_000;

/// Maximum retained reasoning summary characters.
pub const MAX_CLI_SUMMARY_CHARS: usize = 16_000;

/// Maximum live assistant text preview characters per SSE frame.
pub const MAX_STREAM_TEXT_PREVIEW_CHARS: usize = 16_000;

/// Maximum single-line action detail characters per SSE frame.
pub const MAX_STREAM_DETAIL_CHARS: usize = 240;

/// Maximum retained diagnostic characters in responses.
pub const MAX_DIAGNOSTIC_CHARS: usize = 16_384;

/// Maximum local image attachments permitted per CLI run.
pub const MAX_ATTACHED_IMAGES: usize = 4;

/// Maximum raw byte size permitted for a single attached image (`10 MiB`).
pub const MAX_ATTACHED_IMAGE_BYTES: u64 = 10 * 1024 * 1024;

/// Maximum combined raw byte size permitted across attached images per run (`20 MiB`).
pub const MAX_TOTAL_ATTACHED_IMAGE_BYTES: u64 = 20 * 1024 * 1024;

const MAX_RUN_ID_BYTES: usize = 160;
const MAX_RUNNER_INSTANCE_ID_BYTES: usize = 36;
const MAX_MODEL_ID_BYTES: usize = 128;
const MAX_EFFECT_BYTES: usize = 64;
const MAX_CONTEXT_ID_BYTES: usize = 128;

/// Supported local standard CLI providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CliProvider {
    Codex,
    Agy,
    Claude,
}

impl CliProvider {
    /// Canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Claude => "claude",
        }
    }

    /// Human-readable display name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Codex => "Codex CLI",
            Self::Agy => "Antigravity CLI (agy)",
            Self::Claude => "Claude Code CLI (claude)",
        }
    }

    /// Candidate binary names in discovery priority order.
    #[must_use]
    pub const fn binary_names(self) -> &'static [&'static str] {
        match self {
            Self::Codex => &["codex"],
            Self::Agy => &["agy", "antigravity"],
            Self::Claude => &["claude"],
        }
    }

    /// Description of the provider's structured JSON stream mode.
    #[must_use]
    pub const fn json_stream_mode(self) -> &'static str {
        match self {
            Self::Codex => "codex exec --json (JSONL event stream)",
            Self::Agy => {
                "agy --output-format stream-json --print=<prompt> (init / step_update / result)"
            }
            Self::Claude => {
                "claude -p --output-format stream-json --verbose (system / assistant / rate_limit_event / result)"
            }
        }
    }
}

impl fmt::Display for CliProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Execution sandbox and permission level for a CLI run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalMode {
    #[default]
    ReadOnly,
    WorkspaceWrite,
    FullAccess,
}

/// Configured executable and excluded build-root overrides managed via `/v1/cli/config`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliConfig {
    #[serde(default)]
    pub codex_path: Option<String>,
    #[serde(default)]
    pub agy_path: Option<String>,
    #[serde(default)]
    pub claude_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded_build_root: Option<String>,
}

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
    CliTimeout,
    CliOutputLimit,
    CliOutputMissing,
    CliCancelled,
    CliInvalidWorkspace,
    CliFailed,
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

/// Source used to resolve a CLI tool path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliResolutionSource {
    Configured,
    Path,
    LoginShell,
    KnownDir,
    ConfiguredInvalid,
    NotFound,
}

/// Probed login status of a CLI tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliLoginState {
    LoggedIn,
    LoggedOut,
    Unknown,
}

/// Availability of provider quota metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliQuotaState {
    Available,
    Unavailable,
    NotConfigured,
}

/// Antigravity subscription model family group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntigravityQuotaGroup {
    Gemini,
    ClaudeGptOss,
}

/// One Codex rate-limit quota window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexQuotaWindow {
    pub used_percent: u8,
    pub duration_minutes: Option<u32>,
    pub resets_at_sec: Option<i64>,
}

/// One Antigravity model-group quota window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AntigravityQuotaWindow {
    pub group: AntigravityQuotaGroup,
    pub duration_minutes: u32,
    pub remaining_fraction: Option<f64>,
    pub resets_at_sec: Option<i64>,
}

/// Antigravity quota probe summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AntigravityQuotas {
    pub state: CliQuotaState,
    pub windows: Vec<AntigravityQuotaWindow>,
}

/// Claude Code subscription quota bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaudeQuotaBucket {
    AllModels,
    Fable,
    Sonnet,
    Opus,
}

/// One Claude Code rate-limit quota window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeQuotaWindow {
    pub bucket: ClaudeQuotaBucket,
    pub duration_minutes: u32,
    pub used_percent: u8,
    pub resets_at_sec: Option<i64>,
}

/// Claude Code quota probe summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeQuotas {
    pub state: CliQuotaState,
    pub windows: Vec<ClaudeQuotaWindow>,
}

impl Default for ClaudeQuotas {
    fn default() -> Self {
        Self {
            state: CliQuotaState::NotConfigured,
            windows: Vec::new(),
        }
    }
}

/// Combined Codex, Antigravity, and Claude Code quota response (`/v1/cli/quotas`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CliQuotasResponse {
    pub codex_state: CliQuotaState,
    pub primary: Option<CodexQuotaWindow>,
    pub secondary: Option<CodexQuotaWindow>,
    pub antigravity: AntigravityQuotas,
    #[serde(default)]
    pub claude: ClaudeQuotas,
    pub observed_at_ms: u64,
}

/// Detection status of a single CLI tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliToolStatus {
    pub tool: CliProvider,
    pub display_name: String,
    pub configured_path: Option<String>,
    pub effective_path: Option<String>,
    pub source: CliResolutionSource,
    pub detected_candidates: Vec<String>,
    pub executable_valid: bool,
    pub version: Option<String>,
    pub login_state: CliLoginState,
    pub login_detail: String,
    pub json_stream_mode: String,
    pub notes: Vec<String>,
}

/// Response for `GET /v1/cli/settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliSettingsResponse {
    pub tools: Vec<CliToolStatus>,
    pub detected_at_ms: u64,
}

/// Optional non-secret Heterarchy context forwarded to child CLI environments.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunEnvContext {
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub dag_run_id: Option<String>,
    #[serde(default)]
    pub dag_member_id: Option<String>,
    #[serde(default)]
    pub orchestration_backend_addr: Option<String>,
    #[serde(default)]
    pub bearer_file: Option<String>,
}

impl fmt::Debug for RunEnvContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RunEnvContext")
            .field("workspace_id", &self.workspace_id)
            .field("dag_run_id", &self.dag_run_id)
            .field("dag_member_id", &self.dag_member_id)
            .field(
                "orchestration_backend_addr",
                &self.orchestration_backend_addr,
            )
            .field(
                "bearer_file",
                &self.bearer_file.as_ref().map(|_| "[REDACTED_PATH]"),
            )
            .finish()
    }
}

/// Request payload for `POST /v1/runs` and `POST /v1/runs/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    pub diagnostic: Option<String>,
    pub exit_code: Option<i32>,
    pub reply: Option<String>,
    pub reasoning_summary: Option<String>,
    pub events: Vec<CliEventMetadata>,
    pub pid: Option<u32>,
    pub pgid: Option<u32>,
    pub boot_id: Option<String>,
    pub process_start_time: Option<String>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub latency_ms: u64,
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
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ValidatedEnvContext {
    pub workspace_id: Option<String>,
    pub dag_run_id: Option<String>,
    pub dag_member_id: Option<String>,
    pub orchestration_backend_addr: Option<SocketAddr>,
    pub bearer_file: Option<PathBuf>,
}

impl fmt::Debug for ValidatedEnvContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedEnvContext")
            .field("workspace_id", &self.workspace_id)
            .field("dag_run_id", &self.dag_run_id)
            .field("dag_member_id", &self.dag_member_id)
            .field(
                "orchestration_backend_addr",
                &self.orchestration_backend_addr,
            )
            .field(
                "bearer_file",
                &self.bearer_file.as_ref().map(|_| "[REDACTED_PATH]"),
            )
            .finish()
    }
}

/// Validate syntactic invariants of a [`CliRunRequest`].
///
/// Workspace path validity and binary resolution are handled after concurrency
/// admission so they produce structured [`CliRunResponse`] failures when invalid.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if `run_id`, `model_id`, `effect`,
/// `prompt`, `timeout_ms`, or `env_context` violate safety bounds.
pub fn validate_run_request(
    request: &CliRunRequest,
) -> Result<ValidatedEnvContext, InvalidRunRequestError> {
    validate_run_request_with_excluded(request, None)
}

/// Validate syntactic invariants of a [`CliRunRequest`] while enforcing an
/// optional runtime-configured `excluded_build_root` alongside environment overrides.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if `run_id`, `model_id`, `effect`,
/// `prompt`, `timeout_ms`, `image_paths`, or `env_context` violate safety bounds.
pub fn validate_run_request_with_excluded(
    request: &CliRunRequest,
    configured_excluded_root: Option<&Path>,
) -> Result<ValidatedEnvContext, InvalidRunRequestError> {
    validate_run_id(&request.run_id)?;
    if let Some(instance_id) = request.target_runner_instance_id.as_deref() {
        validate_runner_instance_id(instance_id)?;
    }
    validate_model_token(&request.model_id)?;
    validate_effect_token(&request.effect)?;
    validate_prompt(&request.prompt)?;
    if request.timeout_ms == Some(0) {
        return Err(InvalidRunRequestError::new(
            "timeout_ms must be greater than zero when provided",
        ));
    }
    if !request.image_paths.is_empty() {
        crate::path_guard::validate_image_paths_with_excluded(
            &request.image_paths,
            configured_excluded_root,
        )
        .map_err(InvalidRunRequestError::new)?;
    }
    match &request.env_context {
        Some(ctx) => validate_env_context(ctx, configured_excluded_root),
        None => Ok(ValidatedEnvContext::default()),
    }
}

/// Validate the per-process Runner instance identifier.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] for malformed or nil UUID values.
pub fn validate_runner_instance_id(instance_id: &str) -> Result<(), InvalidRunRequestError> {
    if instance_id.len() > MAX_RUNNER_INSTANCE_ID_BYTES {
        return Err(InvalidRunRequestError::new(
            "target_runner_instance_id must be a non-nil UUID",
        ));
    }
    match Uuid::parse_str(instance_id) {
        Ok(parsed) if !parsed.is_nil() => Ok(()),
        _ => Err(InvalidRunRequestError::new(
            "target_runner_instance_id must be a non-nil UUID",
        )),
    }
}

/// Validate a `run_id` identifier.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if empty, oversized, or containing unsafe characters.
pub fn validate_run_id(run_id: &str) -> Result<(), InvalidRunRequestError> {
    if run_id.is_empty()
        || run_id.len() > MAX_RUN_ID_BYTES
        || run_id.trim() != run_id
        || !run_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(InvalidRunRequestError::new(
            "run_id must be a bounded identifier of [A-Za-z0-9._:-]",
        ));
    }
    Ok(())
}

/// Return whether `model_id` belongs to a retired model family (`gpt-5*`,
/// `gpt-6-sol` [excluding `gpt-6.1-sol` and `gpt-6.2-sol`], or
/// `gemini-3.8-flash*` / `gemini-3-8-flash*`).
#[must_use]
pub fn is_retired_model_id(model_id: &str) -> bool {
    let trimmed = model_id.trim();
    let after_slash = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let base = after_slash
        .split(':')
        .next()
        .unwrap_or(after_slash)
        .to_ascii_lowercase();
    base == "gpt-5"
        || base.starts_with("gpt-5.")
        || base.starts_with("gpt-5-")
        || base == "gpt-6-sol"
        || base.starts_with("gpt-6-sol-")
        || base == "gemini-3.8-flash"
        || base.starts_with("gemini-3.8-flash-")
        || base == "gemini-3-8-flash"
        || base.starts_with("gemini-3-8-flash-")
}

fn strip_provider_namespace(model_id: &str) -> &str {
    for prefix in ["agy/", "claude/"] {
        if let Some(head) = model_id.get(..prefix.len())
            && head.eq_ignore_ascii_case(prefix)
        {
            return &model_id[prefix.len()..];
        }
    }
    model_id
}

fn validate_model_token(model_id: &str) -> Result<(), InvalidRunRequestError> {
    if model_id.is_empty()
        || model_id.len() > MAX_MODEL_ID_BYTES
        || model_id.starts_with('-')
        || !model_id.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':' | b'+')
        })
    {
        return Err(InvalidRunRequestError::new(
            "model_id must be a bounded safe CLI model token",
        ));
    }
    let stripped = strip_provider_namespace(model_id);
    if stripped.is_empty() || stripped.starts_with('-') {
        return Err(InvalidRunRequestError::new(
            "model_id must remain non-empty and not start with '-' after provider prefix stripping",
        ));
    }
    if is_retired_model_id(model_id) {
        return Err(InvalidRunRequestError::new(format!(
            "model_id {model_id:?} is retired and cannot be executed"
        )));
    }
    Ok(())
}

fn validate_effect_token(effect: &str) -> Result<(), InvalidRunRequestError> {
    if effect.is_empty()
        || effect.len() > MAX_EFFECT_BYTES
        || effect.starts_with('-')
        || !effect
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(InvalidRunRequestError::new(
            "effect must be a bounded safe reasoning tier token",
        ));
    }
    Ok(())
}

fn validate_prompt(prompt: &str) -> Result<(), InvalidRunRequestError> {
    if prompt.trim().is_empty() {
        return Err(InvalidRunRequestError::new("prompt cannot be empty"));
    }
    if prompt.len() > MAX_CLI_PROMPT_BYTES {
        return Err(InvalidRunRequestError::new(format!(
            "prompt exceeds MAX_CLI_PROMPT_BYTES ({MAX_CLI_PROMPT_BYTES} bytes)"
        )));
    }
    if prompt.as_bytes().contains(&0) {
        return Err(InvalidRunRequestError::new(
            "prompt cannot contain NUL bytes",
        ));
    }
    Ok(())
}

fn validate_context_id(
    value: Option<&str>,
    field: &'static str,
) -> Result<Option<String>, InvalidRunRequestError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_CONTEXT_ID_BYTES
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(InvalidRunRequestError::new(format!(
            "env_context.{field} contains invalid characters"
        )));
    }
    if let Ok(parsed) = Uuid::parse_str(trimmed)
        && parsed.is_nil()
    {
        return Err(InvalidRunRequestError::new(format!(
            "env_context.{field} cannot be nil UUID"
        )));
    }
    Ok(Some(trimmed.to_owned()))
}

fn validate_env_context(
    context: &RunEnvContext,
    configured_excluded_root: Option<&Path>,
) -> Result<ValidatedEnvContext, InvalidRunRequestError> {
    let workspace_id = validate_context_id(context.workspace_id.as_deref(), "workspace_id")?;
    let dag_run_id = validate_context_id(context.dag_run_id.as_deref(), "dag_run_id")?;
    let dag_member_id = validate_context_id(context.dag_member_id.as_deref(), "dag_member_id")?;
    let orchestration_backend_addr = match context.orchestration_backend_addr.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let addr: SocketAddr = raw.trim().parse().map_err(|_| {
                InvalidRunRequestError::new(
                    "env_context.orchestration_backend_addr must be a valid socket address",
                )
            })?;
            if !addr.ip().is_loopback() || addr.port() == 0 {
                return Err(InvalidRunRequestError::new(
                    "env_context.orchestration_backend_addr must be a non-zero loopback address",
                ));
            }
            Some(addr)
        }
        _ => None,
    };
    let bearer_file = match context.bearer_file.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let path = PathBuf::from(raw.trim());
            crate::path_guard::validate_bearer_file_with_excluded(&path, configured_excluded_root)
                .map_err(InvalidRunRequestError::new)?;
            Some(path)
        }
        _ => None,
    };
    Ok(ValidatedEnvContext {
        workspace_id,
        dag_run_id,
        dag_member_id,
        orchestration_backend_addr,
        bearer_file,
    })
}

/// Truncate a string to at most `max_chars` leading Unicode scalar values.
#[must_use]
pub fn truncate_prefix_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    text.chars().take(max_chars).collect()
}

/// Truncate a string to at most `max_chars` trailing Unicode scalar values.
#[must_use]
pub fn truncate_suffix_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    text.chars().skip(count - max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn error_codes_serialize_in_screaming_snake_case() -> TestResult {
        let cases = [
            (CliErrorCode::CliBusy, "\"CLI_BUSY\""),
            (CliErrorCode::CliNotFound, "\"CLI_NOT_FOUND\""),
            (CliErrorCode::CliAuthRequired, "\"CLI_AUTH_REQUIRED\""),
            (
                CliErrorCode::CliRouteUnavailable,
                "\"CLI_ROUTE_UNAVAILABLE\"",
            ),
            (CliErrorCode::CliTimeout, "\"CLI_TIMEOUT\""),
            (CliErrorCode::CliOutputLimit, "\"CLI_OUTPUT_LIMIT\""),
            (CliErrorCode::CliOutputMissing, "\"CLI_OUTPUT_MISSING\""),
            (CliErrorCode::CliCancelled, "\"CLI_CANCELLED\""),
            (
                CliErrorCode::CliInvalidWorkspace,
                "\"CLI_INVALID_WORKSPACE\"",
            ),
            (CliErrorCode::CliFailed, "\"CLI_FAILED\""),
        ];
        for (code, expected) in cases {
            assert_eq!(serde_json::to_string(&code)?, expected);
        }
        Ok(())
    }

    #[test]
    fn run_request_defaults_approval_mode_and_web_search() -> TestResult {
        let json = r#"{
            "run_id": "run-123",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "hello"
        }"#;
        let parsed: CliRunRequest = serde_json::from_str(json)?;
        assert!(parsed.target_runner_instance_id.is_none());
        assert_eq!(parsed.approval_mode, ApprovalMode::ReadOnly);
        assert!(!parsed.enable_web_search);
        assert!(parsed.binary_override.is_none());
        assert!(parsed.workspace_path.is_none());
        assert!(parsed.timeout_ms.is_none());
        assert!(parsed.env_context.is_none());
        validate_run_request(&parsed)?;
        Ok(())
    }

    #[test]
    fn run_request_rejects_oversized_prompt_and_nul_bytes() {
        let base = CliRunRequest {
            run_id: "run-1".to_owned(),
            target_runner_instance_id: None,
            provider: CliProvider::Agy,
            binary_override: None,
            model_id: "gemini-4-hydrogen".to_owned(),
            effect: "high".to_owned(),
            workspace_path: None,
            approval_mode: ApprovalMode::ReadOnly,
            enable_web_search: false,
            prompt: "a".repeat(MAX_CLI_PROMPT_BYTES + 1),
            timeout_ms: None,
            env_context: None,
            image_paths: Vec::new(),
        };
        assert!(validate_run_request(&base).is_err());

        let mut nul_req = base;
        nul_req.prompt = "hello\0world".to_owned();
        assert!(validate_run_request(&nul_req).is_err());
    }

    #[test]
    fn protected_runner_instance_id_must_be_non_nil_uuid() -> TestResult {
        let valid = Uuid::new_v4().to_string();
        validate_runner_instance_id(&valid)?;
        assert!(validate_runner_instance_id("00000000-0000-0000-0000-000000000000").is_err());
        assert!(validate_runner_instance_id("runner-one").is_err());
        Ok(())
    }

    #[test]
    fn run_request_rejects_retired_models_and_allows_active_catalog() -> TestResult {
        let make_req = |provider: CliProvider, model_id: &str| CliRunRequest {
            run_id: "run-model-check".to_owned(),
            target_runner_instance_id: None,
            provider,
            binary_override: None,
            model_id: model_id.to_owned(),
            effect: "high".to_owned(),
            workspace_path: None,
            approval_mode: ApprovalMode::ReadOnly,
            enable_web_search: false,
            prompt: "check model".to_owned(),
            timeout_ms: None,
            env_context: None,
            image_paths: Vec::new(),
        };

        for (provider, retired) in [
            (CliProvider::Codex, "gpt-5"),
            (CliProvider::Codex, "gpt-5.4"),
            (CliProvider::Codex, "gpt-5.6-sol"),
            (CliProvider::Codex, "gpt-5.6-terra"),
            (CliProvider::Codex, "GPT-5.6-SOL"),
            (CliProvider::Codex, "gpt-6-sol"),
            (CliProvider::Codex, "gpt-6-sol-high"),
            (CliProvider::Codex, "gpt-6-sol:xhigh"),
            (CliProvider::Agy, "gemini-3.8-flash"),
            (CliProvider::Agy, "gemini-3.8-flash-low"),
            (CliProvider::Agy, "gemini-3-8-flash"),
            (CliProvider::Agy, "gemini-3-8-flash-high"),
        ] {
            let err = validate_run_request(&make_req(provider, retired))
                .err()
                .ok_or_else(|| format!("expected retired model {retired} to be rejected"))?;
            assert!(
                err.to_string().contains("retired"),
                "unexpected error for {retired}: {err}"
            );
        }

        for (provider, active) in [
            (CliProvider::Codex, "gpt-6.2-sol"),
            (CliProvider::Codex, "gpt-6.2-astra"),
            (CliProvider::Codex, "gpt-6.1-terra"),
            (CliProvider::Codex, "gpt-6.1-sol"),
            (CliProvider::Codex, "gpt-6-astra"),
            (CliProvider::Codex, "gpt-6-luna"),
            (CliProvider::Agy, "agy/claude-opus-5-5"),
            (CliProvider::Agy, "agy/claude-sonnet-5-5"),
            (CliProvider::Agy, "claude-opus-5-5"),
            (CliProvider::Agy, "claude-sonnet-5-5"),
            (CliProvider::Agy, "gemini-4-hydrogen"),
            (CliProvider::Agy, "gemini-4-neon"),
            (CliProvider::Agy, "gemini-4-carbon"),
            (CliProvider::Agy, "gemini-4-argon"),
            (CliProvider::Claude, "claude-fable-5-2"),
            (CliProvider::Claude, "claude-opus-5-5"),
            (CliProvider::Claude, "claude-sonnet-5-5"),
            (CliProvider::Claude, "claude-haiku-5-5"),
        ] {
            validate_run_request(&make_req(provider, active))?;
        }
        Ok(())
    }

    #[test]
    fn cli_config_denies_unknown_fields_and_skips_none_excluded_build_root() -> TestResult {
        let default_json = serde_json::to_string(&CliConfig::default())?;
        assert!(!default_json.contains("excluded_build_root"));

        let legacy: CliConfig = serde_json::from_str(r#"{"codex_path":null,"agy_path":null}"#)?;
        assert_eq!(legacy.claude_path, None);

        let with_root = CliConfig {
            codex_path: None,
            agy_path: None,
            claude_path: Some("/Users/example/.local/bin/claude".to_owned()),
            excluded_build_root: Some("/Volumes/ExternalSSD/RustBuild".to_owned()),
        };
        let encoded = serde_json::to_string(&with_root)?;
        assert!(encoded.contains("\"/Volumes/ExternalSSD/RustBuild\""));
        assert!(encoded.contains("\"/Users/example/.local/bin/claude\""));
        let decoded: CliConfig = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, with_root);

        let unknown = r#"{"codex_path":null,"agy_path":null,"unexpected":true}"#;
        assert!(serde_json::from_str::<CliConfig>(unknown).is_err());
        Ok(())
    }

    #[test]
    fn validate_run_request_rejects_flag_injection_after_provider_prefix_stripping() {
        let make_req = |provider: CliProvider, model_id: &str| CliRunRequest {
            run_id: "run-model-prefix-flag".to_owned(),
            target_runner_instance_id: None,
            provider,
            binary_override: None,
            model_id: model_id.to_owned(),
            effect: "high".to_owned(),
            workspace_path: None,
            approval_mode: ApprovalMode::ReadOnly,
            enable_web_search: false,
            prompt: "hello".to_owned(),
            timeout_ms: None,
            env_context: None,
            image_paths: Vec::new(),
        };

        for (provider, bad_model) in [
            (CliProvider::Agy, "agy/--dangerously-skip-permissions"),
            (CliProvider::Agy, "AGY/-m"),
            (CliProvider::Agy, "agy/"),
            (CliProvider::Claude, "claude/--permission-mode"),
            (CliProvider::Claude, "CLAUDE/-p"),
            (CliProvider::Claude, "claude/"),
        ] {
            assert!(
                validate_run_request(&make_req(provider, bad_model)).is_err(),
                "expected flag-injecting model_id {bad_model:?} to be rejected"
            );
        }
    }

    #[test]
    fn env_context_validates_dag_run_and_member_ids() -> TestResult {
        let valid_json = r#"{
            "run_id": "run-dag-ctx",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "hello",
            "env_context": {
                "workspace_id": "ws-1",
                "dag_run_id": "dag-run-42",
                "dag_member_id": "node:worker_1"
            }
        }"#;
        let parsed: CliRunRequest = serde_json::from_str(valid_json)?;
        let validated = validate_run_request(&parsed)?;
        assert_eq!(validated.dag_run_id.as_deref(), Some("dag-run-42"));
        assert_eq!(validated.dag_member_id.as_deref(), Some("node:worker_1"));

        let mut nil_dag_run = parsed.clone();
        nil_dag_run.env_context = Some(RunEnvContext {
            dag_run_id: Some("00000000-0000-0000-0000-000000000000".to_owned()),
            ..RunEnvContext::default()
        });
        let err = validate_run_request(&nil_dag_run)
            .err()
            .ok_or("expected nil UUID dag_run_id to fail")?;
        assert_eq!(err.to_string(), "env_context.dag_run_id cannot be nil UUID");

        let mut bad_member = parsed;
        bad_member.env_context = Some(RunEnvContext {
            dag_member_id: Some("bad/member$id".to_owned()),
            ..RunEnvContext::default()
        });
        let err = validate_run_request(&bad_member)
            .err()
            .ok_or("expected invalid dag_member_id characters to fail")?;
        assert_eq!(
            err.to_string(),
            "env_context.dag_member_id contains invalid characters"
        );
        Ok(())
    }
}
