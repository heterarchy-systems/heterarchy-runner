//! Pure Rust local `codex`, `agy`, and `claude` CLI execution supervision, sandbox and
//! environment scrubbing, live JSONL/transcript projection, and quota probing.

pub mod command;
pub mod discovery;
pub mod mcp_acl;
pub mod parser;
pub mod path_guard;
pub mod process;
pub mod quota;
pub mod types;
pub mod warm_session;

pub use command::{
    ALLOWLISTED_HOST_ENV_KEYS, CliLaunchOptions, PreparedCliCommand, build_agy_mcp_config_json,
    build_agy_settings_json, build_claude_mcp_config_json, build_cli_invocation,
    build_cli_invocation_with_images, build_cli_invocation_with_timeout, build_cli_launch_command,
    build_cli_launch_command_with_options, build_warm_cli_argv, codex_sandbox_mode_str,
    format_agy_stream_json_turn, format_claude_stream_json_turn, normalize_agy_model_id,
    normalize_agy_model_id_with_policy, normalize_claude_model_id, normalize_reasoning_effect,
    normalize_reasoning_effect_with_policy,
};
pub use discovery::{
    collect_cli_candidates_with_excluded, inspect_cli_settings, inspect_cli_settings_with_excluded,
    resolve_effective_cli_binary_with_excluded,
};
pub use mcp_acl::{
    base64url_decode_nopad, base64url_encode_nopad, canonical_json_bytes, constant_time_eq,
    encode_hex_lower, hmac_sha256, is_forbidden_gateway_admin_mcp_url, is_mutating_tool_name,
    is_read_only_role, sha256, sha256_canonical_json_hex, sha256_hex,
};
pub use parser::{
    CliParsedOutput, LiveCliStreamProjector, ObservedRateLimitKind, classify_cli_failure,
    extract_rate_limit_detail_from_text, is_auth_diagnostic, is_quota_exhausted_diagnostic,
    is_rate_limited_diagnostic, is_route_diagnostic, is_timeout_diagnostic,
    merge_rate_limit_details, parse_agy_output, parse_agy_recovery_output, parse_claude_output,
    parse_codex_output, read_agy_conversation_thinking, read_agy_terminal_planner_reply,
};
pub use path_guard::{
    TempAgyGeminiDir, TempCodexHomeDir, TempIsolatedCwd, TempMcpConfigFile, TempOutputSchemaFile,
    active_excluded_build_roots, is_allowed_tmpdir, is_excluded_build_path,
    parse_excluded_build_root, validate_cli_executable_path_with_excluded,
    validate_codex_executable_path_with_excluded, validate_image_paths,
    validate_image_paths_with_excluded, validate_workspace_dir_with_excluded,
};
pub use process::{
    CliRunSupervisionOptions, McpTurnActivationState, McpTurnAuthorizationContext,
    McpTurnAuthorizationEvent, OrphanSweepDisposition, ProcessError, ProcessOwnershipIdentity,
    SpawnedProcessHandle, StreamOutboundEvent, TerminationDisposition, current_system_boot_id,
    inspect_process_ownership, is_pid_alive, spawn_group_isolated_with_stdio, supervise_cli_run,
    sweep_orphaned_process_group, terminate_owned_group,
};
pub use quota::{DEFAULT_QUOTA_CACHE_TTL, QuotaProber};
pub use types::{
    AntigravityQuotaGroup, AntigravityQuotaWindow, AntigravityQuotas, ApprovalMode,
    CancelRunResponse, CatalogModelPolicyEntry, ClaudeQuotaBucket, ClaudeQuotaWindow, ClaudeQuotas,
    CliActionKind, CliConfig, CliErrorCode, CliEventMetadata, CliExecutionUsageReceipt,
    CliLiveEvent, CliLoginState, CliProvider, CliQuotaState, CliQuotasResponse, CliRateLimitDetail,
    CliResolutionSource, CliRunRequest, CliRunResponse, CliRunStartedEvent, CliSettingsResponse,
    CliToolStatus, CodexQuotaWindow, DEFAULT_WARM_SESSION_IDLE_TTL_MS, EXCLUDED_BUILD_ROOT_ENV,
    ErrorEnvelope, ExecutionPriorityLane, ExecutionStatus, HealthResponse, InvalidCliPathError,
    InvalidRunRequestError, LIVE_EVENT_CHANNEL_CAPACITY, MAX_ACQUIRE_TIMEOUT_MS,
    MAX_ATTACHED_IMAGE_BYTES, MAX_ATTACHED_IMAGES, MAX_CLI_PROMPT_BYTES,
    MAX_FIRST_EVENT_TIMEOUT_MS, MAX_OUTPUT_JSON_SCHEMA_BYTES, MAX_REPLAY_EVENTS_PER_RUN,
    MAX_TOTAL_ATTACHED_IMAGE_BYTES, MAX_WARM_SESSION_TTL_MS, MCP_BRIDGE_TOKEN_ENV,
    MIN_FIRST_EVENT_TIMEOUT_MS, McpAccessClass, McpMountPolicy, McpProbedToolSchema, McpScope,
    McpServerProbeResponse, McpServerRegistration, McpServerStatusItem, McpServersListResponse,
    McpToolAccess, McpTransportConfig, ModelCatalogPolicy, MountedMcpReadToolPin, MountedMcpServer,
    PinnedMcpTool, ProcessReclamationOutcome, ProtectedProcessIdentity, ProtectedRunBinding,
    ProtectedRunOutcome, ProtectedRunReceipt, ProviderSessionReplacementReason,
    ProviderSessionTrace, ProviderSessionTraceOutcome, QUOTA_NEARING_EXHAUSTION_REMAINING_FRACTION,
    QUOTA_NEARING_EXHAUSTION_USED_PERCENT, RUST_BUILD_ROOT_ENV, RunEnvContext,
    STDIN_PROMPT_THRESHOLD_BYTES, UNBOUNDED_EXECUTION_TIMEOUT_MS, ValidatedEnvContext,
    compute_dynamic_first_event_timeout_ms, compute_mcp_tool_acl_digest, is_retired_model_id,
    validate_effect_token, validate_mcp_mount_policy, validate_mcp_profile_hash,
    validate_mcp_server_id, validate_mcp_server_registrations, validate_model_catalog_policy,
    validate_model_token_syntax, validate_output_json_schema, validate_resume_session_id,
    validate_run_id, validate_run_request, validate_run_request_with_excluded,
    validate_run_request_with_policy, validate_runner_instance_id, validate_session_key,
};
pub use warm_session::{
    WarmLedgerEvent, WarmSessionIsolationKey, WarmSessionPhase, WarmSessionPool,
    WarmSessionPoolConfig, logical_session_family,
};
