//! Pure Rust local `codex`, `agy`, and `claude` CLI execution supervision, sandbox and
//! environment scrubbing, live JSONL/transcript projection, and quota probing.

mod command;
mod discovery;
mod mcp_acl;
mod parser;
mod path_guard;
mod process;
mod quota;
mod types;
mod warm_session;

pub use command::{
    build_scrubbed_env_base_from_with_excluded, build_scrubbed_env_from_with_excluded,
};
pub use discovery::inspect_cli_settings_with_excluded;
pub use mcp_acl::{
    base64url_decode_nopad, base64url_encode_nopad, canonical_json_bytes, constant_time_eq,
    hmac_sha256, is_canonical_loopback_host, is_forbidden_gateway_admin_mcp_url,
    is_mutating_tool_name, is_read_only_role, parse_authority_host_port, sha256_canonical_json_hex,
    sha256_hex,
};
pub use path_guard::{
    TempIsolatedCwd, is_excluded_build_path, parse_excluded_build_root,
    validate_cli_executable_path_with_excluded, validate_codex_executable_path_with_excluded,
};
pub use process::{
    BoundedPipeLineReader, ChildStdioPipes, ChildTimingConfig, CliRunSupervisionOptions,
    McpLaunchBinding, McpTurnActivationState, McpTurnAuthorizationContext,
    McpTurnAuthorizationEvent, OrphanSweepDisposition, PipeLineRead, ProcessError,
    ProcessLedgerSink, ProcessOwnershipIdentity, SpawnedProcessHandle, StreamOutboundEvent,
    current_system_boot_id, inspect_process_ownership, is_pid_alive,
    spawn_group_isolated_with_stdio, supervise_cli_run, sweep_orphaned_process_group,
    terminate_owned_group,
};
pub use quota::QuotaProber;
pub use types::{
    ApprovalMode, CancelRunResponse, CapabilityScope, CliActionKind, CliConfig, CliErrorCode,
    CliLiveEvent, CliLoginState, CliPathOverrideState, CliProvider, CliQuotaState,
    CliQuotasResponse, CliRunRequest, CliRunResponse, CliRunStartedEvent, CliSettingsResponse,
    DEFAULT_WARM_SESSION_IDLE_TTL_MS, DriverEpoch, EffectiveMcpIsolation, ErrorEnvelope,
    ExecutionDeadline, ExecutionPriorityLane, ExecutionStatus, HealthResponse,
    LIVE_EVENT_CHANNEL_CAPACITY, MAX_REPLAY_EVENTS_PER_RUN, MAX_WARM_SESSION_TTL_MS,
    McpAccessClass, McpAccessPolicy, McpMountPolicy, McpProbedToolSchema, McpScope,
    McpServerProbeResponse, McpServerRegistration, McpServerSelection, McpServerStatusItem,
    McpServersListResponse, McpToolAccess, McpTransportConfig, McpVisibilityScope,
    ModelCatalogPolicy, MountedMcpExecutionSummary, MountedMcpReadToolPin, MountedMcpReceiptItem,
    MountedMcpServer, PinnedMcpTool, ProcessReclamationOutcome, ProtectedProcessIdentity,
    ProtectedRunBinding, ProtectedRunOutcome, ProtectedRunReceipt,
    ProviderSessionReplacementReason, ProviderSessionTrace, ProviderSessionTraceOutcome,
    RunMcpExecutionReceipt, RuntimeStateModeKind, UNBOUNDED_EXECUTION_TIMEOUT_MS,
    ValidatedEnvContext, ValidatedMcpMountPolicy, WriteIntentLedgerWire,
    compute_dynamic_first_event_timeout_ms, compute_mcp_tool_acl_digest, validate_mcp_server_id,
    validate_mcp_server_registrations, validate_model_catalog_policy, validate_run_id,
    validate_run_request_with_policy, validate_runner_instance_id,
};
pub use warm_session::{WarmLedgerEvent, WarmSessionPool, WarmSessionPoolConfig};
