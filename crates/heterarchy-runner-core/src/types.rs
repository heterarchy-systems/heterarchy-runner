//! Core wire contracts, validated execution types, and bounded runner limits.

mod cli_dto;
mod mcp_dto;
mod validation;

#[cfg(test)]
mod tests;

pub use cli_dto::{
    AntigravityQuotas, ApprovalMode, CancelRunResponse, CapabilityScope, CatalogModelPolicyEntry,
    ClaudeQuotas, CliActionKind, CliConfig, CliErrorCode, CliEventMetadata,
    CliExecutionUsageReceipt, CliLiveEvent, CliLoginState, CliPathOverrideState, CliProvider,
    CliQuotaState, CliQuotasResponse, CliRateLimitDetail, CliResolutionSource, CliRunRequest,
    CliRunResponse, CliRunStartedEvent, CliSettingsResponse, CliToolStatus, CodexContextUsage,
    CodexQuotaUpdate, CodexQuotaWindow, DriverEpoch, ErrorEnvelope, ExecutionDeadline,
    ExecutionPriorityLane, ExecutionStatus, HealthResponse, InvalidCliPathError,
    ModelCatalogPolicy, ProcessReclamationOutcome, ProtectedProcessIdentity, ProtectedRunBinding,
    ProtectedRunOutcome, ProtectedRunReceipt, ProviderSessionReplacementReason,
    ProviderSessionTrace, ProviderSessionTraceOutcome, RuntimeStateModeKind, ValidatedEnvContext,
    WriteIntentLedgerWire,
};
pub use mcp_dto::{
    EffectiveMcpIsolation, McpAccessClass, McpAccessPolicy, McpMountPolicy, McpProbedToolSchema,
    McpScope, McpServerProbeResponse, McpServerRegistration, McpServerSelection,
    McpServerStatusItem, McpServersListResponse, McpToolAccess, McpTransportConfig,
    McpVisibilityScope, MountedMcpExecutionSummary, MountedMcpReadToolPin, MountedMcpReceiptItem,
    MountedMcpServer, PinnedMcpTool, RunMcpExecutionReceipt, ValidatedMcpMountPolicy,
    compute_mcp_tool_acl_digest,
};
pub use validation::{
    compute_dynamic_first_event_timeout_ms, truncate_prefix_chars, truncate_suffix_chars,
    validate_mcp_server_id, validate_mcp_server_registrations, validate_model_catalog_policy,
    validate_run_id, validate_run_request_with_policy, validate_runner_instance_id,
};

pub(crate) use mcp_dto::Fnv1a128;

/// Environment variable configuring an excluded external build root forbidden
/// for child agent worktrees, executable targets, bearer files, and child `TMPDIR`.
pub const EXCLUDED_BUILD_ROOT_ENV: &str = "HETERARCHY_EXCLUDED_BUILD_ROOT";

/// Secondary environment variable naming the Rust external build root to exclude
/// from child agent worktrees, executable targets, bearer files, and child `TMPDIR`.
pub const RUST_BUILD_ROOT_ENV: &str = "HETERARCHY_RUST_BUILD_ROOT";

/// Child environment variable carrying the per-instance Runner loopback MCP bridge
/// capability token (used by Codex `bearer_token_env_var` so tokens never appear in argv).
pub const MCP_BRIDGE_TOKEN_ENV: &str = "HETERARCHY_MCP_BRIDGE_TOKEN";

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

/// Usage percentage threshold (`>= 95%`) at which a quota window is flagged
/// as nearing exhaustion.
pub const QUOTA_NEARING_EXHAUSTION_USED_PERCENT: u8 = 95;

/// Bounded capacity for live SSE projection events per run.
pub const LIVE_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Bounded per-run event replay ring buffer capacity for SSE cursor resume.
pub const MAX_REPLAY_EVENTS_PER_RUN: usize = 512;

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

/// Maximum bounded queue wait allowed via `acquire_timeout_ms` (`60s`).
pub const MAX_ACQUIRE_TIMEOUT_MS: u64 = 60_000;

/// Orchestration's disabled execution-timeout sentinel. Runner treats it as no
/// execution deadline while keeping MCP capability-token expiry enforced.
pub const UNBOUNDED_EXECUTION_TIMEOUT_MS: u64 = 86_400_000;

/// Maximum serialized UTF-8 byte length permitted for `output_json_schema` (`64 KiB`).
pub const MAX_OUTPUT_JSON_SCHEMA_BYTES: usize = 64 * 1024;

/// Default idle TTL for persistent warm CLI sessions (`15m`).
pub const DEFAULT_WARM_SESSION_IDLE_TTL_MS: u64 = 900_000;

/// Maximum explicit `keep_alive_ttl_ms` allowed on a request (`24h`).
pub const MAX_WARM_SESSION_TTL_MS: u64 = 24 * 60 * 60 * 1_000;

/// Minimum dynamic first-event watchdog budget (`45s`).
pub const MIN_FIRST_EVENT_TIMEOUT_MS: u64 = 45_000;

/// Maximum dynamic first-event watchdog budget (`180s`).
pub const MAX_FIRST_EVENT_TIMEOUT_MS: u64 = 180_000;

pub(super) const REDACTED_SECRET_PLACEHOLDER: &str = "[REDACTED]";
