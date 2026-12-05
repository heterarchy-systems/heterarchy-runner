//! Pure Rust local `codex`, `agy`, and `claude` CLI execution supervision, sandbox and
//! environment scrubbing, live JSONL/transcript projection, and quota probing.

pub mod command;
pub mod discovery;
pub mod parser;
pub mod path_guard;
pub mod process;
pub mod quota;
pub mod types;

pub use command::{
    ALLOWLISTED_HOST_ENV_KEYS, PreparedCliCommand, build_cli_invocation,
    build_cli_invocation_with_images, build_cli_invocation_with_timeout, build_cli_launch_command,
    build_scrubbed_env, normalize_agy_model_id, normalize_claude_model_id,
};
pub use discovery::{
    collect_cli_candidates, collect_cli_candidates_with_excluded, inspect_cli_settings,
    inspect_cli_settings_with_excluded, resolve_effective_cli_binary,
    resolve_effective_cli_binary_with_excluded,
};
pub use parser::{
    CliParsedOutput, LiveCliStreamProjector, classify_cli_failure, is_auth_diagnostic,
    is_route_diagnostic, is_timeout_diagnostic, parse_agy_output, parse_agy_recovery_output,
    parse_claude_output, parse_codex_output, read_agy_conversation_thinking,
    read_agy_terminal_planner_reply,
};
pub use path_guard::{
    TempIsolatedCwd, active_excluded_build_roots, has_codex_runtime_companions, is_allowed_tmpdir,
    is_excluded_build_path, is_valid_cli_executable, parse_excluded_build_root,
    validate_cli_executable_path, validate_cli_executable_path_with_excluded,
    validate_codex_executable_path, validate_codex_executable_path_with_excluded,
    validate_image_paths, validate_image_paths_with_excluded, validate_workspace_dir,
    validate_workspace_dir_with_excluded,
};
pub use process::{
    CliRunSupervisionOptions, ProcessError, ProcessOwnershipIdentity, SpawnedProcessHandle,
    StreamOutboundEvent, TerminationDisposition, current_system_boot_id, is_pid_alive,
    supervise_cli_run,
};
pub use quota::QuotaProber;
pub use types::{
    AntigravityQuotaGroup, AntigravityQuotaWindow, AntigravityQuotas, ApprovalMode,
    CancelRunResponse, ClaudeQuotaBucket, ClaudeQuotaWindow, ClaudeQuotas, CliActionKind,
    CliConfig, CliErrorCode, CliEventMetadata, CliLiveEvent, CliLoginState, CliProvider,
    CliQuotaState, CliQuotasResponse, CliResolutionSource, CliRunRequest, CliRunResponse,
    CliRunStartedEvent, CliSettingsResponse, CliToolStatus, EXCLUDED_BUILD_ROOT_ENV, ErrorEnvelope,
    ExecutionStatus, HealthResponse, InvalidCliPathError, InvalidRunRequestError,
    LIVE_EVENT_CHANNEL_CAPACITY, MAX_ATTACHED_IMAGE_BYTES, MAX_ATTACHED_IMAGES,
    MAX_CLI_PROMPT_BYTES, MAX_TOTAL_ATTACHED_IMAGE_BYTES, ProcessReclamationOutcome,
    ProtectedProcessIdentity, ProtectedRunBinding, ProtectedRunOutcome, ProtectedRunReceipt,
    RUST_BUILD_ROOT_ENV, RunEnvContext, STDIN_PROMPT_THRESHOLD_BYTES, ValidatedEnvContext,
    is_retired_model_id, validate_run_id, validate_run_request, validate_run_request_with_excluded,
    validate_runner_instance_id,
};
