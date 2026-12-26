//! Warm session spec preparation, isolation hashing, temp resource materialization,
//! isolated child spawn, and Codex app-server initialization.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::codex_rpc::{CodexInitError, initialize_codex_app_server};
use super::{
    AgyWarmState, CodexWarmState, LiveWarmProcess, ProviderWarmState, WarmLedgerEvent,
    WarmMcpBridgeHandle, WarmSessionIsolationKey, reaped_meta,
};
use crate::CliRunSupervisionOptions;
use crate::command::{
    CliCommandSpec, build_scrubbed_env_from_with_excluded, build_warm_cli_argv,
    normalize_agy_model_id_with_policy, normalize_claude_model_id,
    normalize_reasoning_effect_with_policy,
};
use crate::path_guard::{TempIsolatedCwd, validate_image_paths_with_excluded};
use crate::process::{
    BoundedPipeLineReader, ChildStdioPipes, ChildTimingConfig, McpLaunchBinding,
    McpTurnActivationGuard, ProcessLedgerSink, ProviderLaunchResources, READ_CHUNK_BYTES,
    SpawnedProcessHandle, begin_mcp_turn_authorization, build_child_response, build_error_response,
    current_system_boot_id, inject_mcp_bridge_env_if_needed, materialize_temp_agy_gemini_dir,
    materialize_temp_codex_home_dir, materialize_temp_mcp_config, resolve_binary_for_run,
    resolve_effective_cwd, resolve_host_codex_dir, spawn_group_isolated_with_stdio,
};
use crate::types::{
    CliErrorCode, CliProvider, CliRunRequest, CliRunResponse, DriverEpoch, EffectiveMcpIsolation,
    ExecutionStatus, Fnv1a128, ProcessReclamationOutcome, ValidatedEnvContext,
};

const MCP_TOKEN_EXPIRY_SAFETY_MARGIN_SEC: u64 = 60;
const DEFAULT_WARM_TURN_TOKEN_BUDGET_SEC: u64 = 300;

pub(super) struct PreparedWarmSpec {
    pub(super) session_key: String,
    pub(super) isolation: WarmSessionIsolationKey,
    pub(super) canonical_model: String,
    pub(super) reasoning_effect: String,
    pub(super) binary_path: PathBuf,
    pub(super) workspace_bound: bool,
    pub(super) workspace_canonical: Option<PathBuf>,
    pub(super) validated_image_paths: Vec<PathBuf>,
    pub(super) idle_ttl: Duration,
    pub(super) timing: ChildTimingConfig,
    pub(super) explicit_resume_id: Option<String>,
}

struct WarmSpawnResources {
    effective_cwd: PathBuf,
    temp_cwd_guard: Option<TempIsolatedCwd>,
    provider_resources: ProviderLaunchResources,
    env_owned: BTreeMap<String, OsString>,
    argv: Vec<OsString>,
}

pub(super) async fn begin_warm_turn_mcp_authorization(
    binding: &McpLaunchBinding,
    session_handle_override: Option<&str>,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    started_at: Instant,
) -> Result<Option<McpTurnActivationGuard>, Box<CliRunResponse>> {
    begin_mcp_turn_authorization(binding, session_handle_override)
        .await
        .map_err(|detail| {
            Box::new(build_error_response(
                request,
                spec.workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                Some(detail.to_owned()),
                started_at,
            ))
        })
}

pub(super) fn warm_mcp_token_covers_turn(
    expires_at_epoch_sec: Option<u64>,
    requires_bridge_auth: bool,
    now_epoch_sec: u64,
    timeout_ms: Option<u64>,
) -> bool {
    if !requires_bridge_auth {
        return true;
    }
    let Some(expires_at_epoch_sec) = expires_at_epoch_sec else {
        return false;
    };
    let turn_budget_sec = timeout_ms.map_or(DEFAULT_WARM_TURN_TOKEN_BUDGET_SEC, |timeout| {
        timeout.saturating_add(999) / 1_000
    });
    let required_expiry = now_epoch_sec
        .saturating_add(turn_budget_sec)
        .saturating_add(MCP_TOKEN_EXPIRY_SAFETY_MARGIN_SEC);
    expires_at_epoch_sec > required_expiry
}

pub(super) fn warm_now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |duration| duration.as_secs())
}

pub(super) fn warm_mcp_token_expiry_response(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    started_at: Instant,
) -> Box<CliRunResponse> {
    Box::new(build_error_response(
        request,
        spec.workspace_bound,
        ExecutionStatus::Failed,
        CliErrorCode::CliFailed,
        Some("MCP capability token does not cover the requested warm turn".to_owned()),
        started_at,
    ))
}

fn map_warm_spawn_error(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    started_at: Instant,
    err: Result<Result<SpawnedProcessHandle, crate::ProcessError>, tokio::task::JoinError>,
) -> Result<SpawnedProcessHandle, Box<CliRunResponse>> {
    match err {
        Ok(Ok(handle)) => Ok(handle),
        Ok(Err(crate::ProcessError::Io(io_err)))
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            Err(Box::new(build_error_response(
                request,
                spec.workspace_bound,
                ExecutionStatus::Unavailable,
                CliErrorCode::CliNotFound,
                Some(format!(
                    "failed to spawn {}: {io_err}",
                    spec.binary_path.display()
                )),
                started_at,
            )))
        }
        Ok(Err(proc_err)) => {
            let mut resp = build_error_response(
                request,
                spec.workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                Some(format!(
                    "failed to spawn {}: {proc_err}",
                    spec.binary_path.display()
                )),
                started_at,
            );
            resp.process_reclamation = ProcessReclamationOutcome::Unconfirmed;
            Err(Box::new(resp))
        }
        Err(join_err) => {
            let mut resp = build_error_response(
                request,
                spec.workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                Some(format!("warm spawn join failure: {join_err}")),
                started_at,
            );
            resp.process_reclamation = ProcessReclamationOutcome::Unconfirmed;
            Err(Box::new(resp))
        }
    }
}

async fn init_codex_warm_process(
    mut proc: LiveWarmProcess,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    resume_hint: Option<&str>,
    cancel_token: &CancellationToken,
    ledger_sink: &ProcessLedgerSink,
    started_at: Instant,
) -> Result<LiveWarmProcess, Box<CliRunResponse>> {
    let cwd = proc.effective_cwd.clone();
    match initialize_codex_app_server(
        &mut proc,
        &spec.canonical_model,
        &cwd,
        request.approval_mode,
        resume_hint,
        request.effective_timeout_ms(),
        cancel_token,
    )
    .await
    {
        Ok(thread_id) => {
            if let Some(codex) = proc.codex_state_mut() {
                codex.thread_id = Some(thread_id.clone());
            }
            proc.provider_session_id = Some(thread_id);
            Ok(proc)
        }
        Err(init_err) => {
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
            let meta = reaped_meta(
                spec.workspace_bound,
                &ownership,
                confirmed,
                status,
                started_at,
            );
            let (code, diag) = match init_err {
                CodexInitError::Cancelled => (
                    CliErrorCode::CliCancelled,
                    "codex app-server initialization cancelled".to_owned(),
                ),
                CodexInitError::TimedOut => (
                    CliErrorCode::CliTimeout,
                    "codex app-server initialization timed out".to_owned(),
                ),
                CodexInitError::Failed(msg) => (CliErrorCode::CliFailed, msg),
            };
            Err(Box::new(build_child_response(
                request,
                &meta,
                ExecutionStatus::Failed,
                Some(code),
                None,
                Some(diag),
                None,
                None,
                None,
                Vec::new(),
                None,
                false,
            )))
        }
    }
}

fn prepare_warm_spawn_env(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    effective_cwd: &Path,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
) -> (BTreeMap<String, OsString>, Option<PathBuf>) {
    let excluded_root = options.configured_excluded_build_root.as_deref();
    let bound_workspace = spec
        .workspace_bound
        .then_some((effective_cwd, effective_cwd));
    let mut child_env = build_scrubbed_env_from_with_excluded(
        std::env::vars_os(),
        validated_env_ctx,
        bound_workspace,
        options.home_override.as_deref(),
        excluded_root,
    );
    inject_mcp_bridge_env_if_needed(&mut child_env, request.provider, &options.mcp_binding);
    let agy_home_dir = child_env.get("HOME").map(PathBuf::from);
    (child_env, agy_home_dir)
}

fn prepare_warm_spawn_argv(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    options: &CliRunSupervisionOptions,
    provider_resources: &ProviderLaunchResources,
    resume_hint: Option<&str>,
) -> Vec<OsString> {
    let excluded_root = options.configured_excluded_build_root.as_deref();
    let provider_options = provider_resources.launch_options(
        request.output_json_schema.as_ref(),
        (request.provider != CliProvider::Codex)
            .then_some(resume_hint)
            .flatten(),
    );
    let cmd_spec = CliCommandSpec {
        provider_options,
        model_id: &request.model_id,
        effect: &request.effect,
        approval_mode: request.approval_mode,
        enable_web_search: request.enable_web_search,
        has_workspace_cwd: spec.workspace_bound,
        timeout_ms: None,
        image_paths: &spec.validated_image_paths,
        configured_excluded_root: excluded_root,
        catalog_policy: options.catalog_policy.as_ref(),
        mounted_mcp_servers: options.mcp_binding.mounted_servers(),
    };
    build_warm_cli_argv(&cmd_spec)
}

async fn materialize_warm_provider_resources(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    options: &CliRunSupervisionOptions,
    env_owned: &BTreeMap<String, OsString>,
    agy_home_dir: Option<PathBuf>,
) -> Result<ProviderLaunchResources, (ExecutionStatus, CliErrorCode, String)> {
    match request.provider {
        CliProvider::Codex => {
            let host_codex_dir = resolve_host_codex_dir(env_owned);
            materialize_temp_codex_home_dir(host_codex_dir)
                .await
                .map(|codex_home| ProviderLaunchResources::Codex {
                    output_schema: None,
                    codex_home,
                })
        }
        CliProvider::Agy => {
            let settings_file = materialize_temp_mcp_config(
                request,
                &options.mcp_binding,
                spec.workspace_bound,
                &spec.validated_image_paths,
            )
            .await?;
            match materialize_temp_agy_gemini_dir(agy_home_dir.clone(), &options.mcp_binding).await
            {
                Ok(gemini_dir) => Ok(ProviderLaunchResources::Agy {
                    home_dir: agy_home_dir,
                    settings_file,
                    gemini_dir,
                }),
                Err(err) => {
                    let _ = tokio::task::spawn_blocking(move || drop(settings_file)).await;
                    Err(err)
                }
            }
        }
        CliProvider::Claude => materialize_temp_mcp_config(
            request,
            &options.mcp_binding,
            spec.workspace_bound,
            &spec.validated_image_paths,
        )
        .await
        .map(|mcp_config| ProviderLaunchResources::Claude { mcp_config }),
    }
}

async fn prepare_warm_spawn_resources(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    resume_hint: Option<&str>,
    started_at: Instant,
) -> Result<WarmSpawnResources, Box<CliRunResponse>> {
    let excluded_root = options.configured_excluded_build_root.as_deref();
    let (effective_cwd, temp_cwd_guard) = match spec.workspace_canonical.as_ref() {
        Some(ws) => (ws.clone(), None),
        None => resolve_effective_cwd(None, excluded_root).map_err(|(code, diag)| {
            Box::new(build_error_response(
                request,
                spec.workspace_bound,
                ExecutionStatus::Failed,
                code,
                Some(diag),
                started_at,
            ))
        })?,
    };
    let (mut env_owned, agy_home_dir) =
        prepare_warm_spawn_env(request, spec, &effective_cwd, validated_env_ctx, options);

    let provider_resources = match materialize_warm_provider_resources(
        request,
        spec,
        options,
        &env_owned,
        agy_home_dir.clone(),
    )
    .await
    {
        Ok(res) => res,
        Err((status, code, diag)) => {
            if let Some(guard) = temp_cwd_guard {
                let _ = tokio::task::spawn_blocking(move || drop(guard)).await;
            }
            return Err(Box::new(build_error_response(
                request,
                spec.workspace_bound,
                status,
                code,
                Some(diag),
                started_at,
            )));
        }
    };

    if let Some(codex_dir) = provider_resources.codex_home_path() {
        env_owned.insert(
            "CODEX_HOME".to_owned(),
            codex_dir.as_os_str().to_os_string(),
        );
    }
    let argv = prepare_warm_spawn_argv(request, spec, options, &provider_resources, resume_hint);
    Ok(WarmSpawnResources {
        effective_cwd,
        temp_cwd_guard,
        provider_resources,
        env_owned,
        argv,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) async fn spawn_warm_process(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    resume_hint: Option<&str>,
    cancel_token: &CancellationToken,
    started_at: Instant,
) -> Result<LiveWarmProcess, Box<CliRunResponse>> {
    let WarmSpawnResources {
        effective_cwd,
        temp_cwd_guard,
        provider_resources,
        env_owned,
        argv,
    } = prepare_warm_spawn_resources(
        request,
        spec,
        validated_env_ctx,
        options,
        resume_hint,
        started_at,
    )
    .await?;
    let pipes = ChildStdioPipes::allocate().map_err(|err| {
        Box::new(build_error_response(
            request,
            spec.workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            Some(format!("failed to allocate warm child stdio pipes: {err}")),
            started_at,
        ))
    })?;
    let boot_id = current_system_boot_id().map_err(|err| {
        Box::new(build_error_response(
            request,
            spec.workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            Some(err.to_string()),
            started_at,
        ))
    })?;
    let bin_owned = spec.binary_path.clone();
    let cwd_owned = effective_cwd.clone();
    let spawn_result = tokio::task::spawn_blocking(move || {
        spawn_group_isolated_with_stdio(
            &bin_owned,
            &argv,
            &cwd_owned,
            &env_owned,
            pipes.stdin_stdio,
            pipes.stdout_stdio,
            pipes.stderr_stdio,
            boot_id,
        )
    })
    .await;

    let handle = match map_warm_spawn_error(request, spec, started_at, spawn_result) {
        Ok(h) => h,
        Err(resp) => {
            let _ = tokio::task::spawn_blocking(move || {
                drop(provider_resources);
                drop(temp_cwd_guard);
            })
            .await;
            return Err(resp);
        }
    };

    let ledger_key = format!("warm-session:{}", Uuid::new_v4());
    let ownership = handle.ownership().clone();
    options
        .ledger_sink
        .emit(WarmLedgerEvent::Spawned {
            ledger_key: ledger_key.clone(),
            ownership,
        })
        .await;

    let provider_state = match provider_resources {
        ProviderLaunchResources::Codex { codex_home, .. } => {
            ProviderWarmState::Codex(Box::new(CodexWarmState {
                thread_id: None,
                quota_update: None,
                pending_quota_read: None,
                quota_notification_revision: 0,
                next_rpc_id: 1,
                _codex_home_dir: codex_home,
            }))
        }
        ProviderLaunchResources::Agy {
            home_dir,
            settings_file,
            gemini_dir,
        } => ProviderWarmState::Agy(AgyWarmState {
            home_dir,
            gemini_dir,
            _settings_file: settings_file,
        }),
        ProviderLaunchResources::Claude { mcp_config } => ProviderWarmState::Claude {
            _mcp_config: mcp_config,
        },
    };

    let mcp_bridge = match &options.mcp_binding {
        McpLaunchBinding::Bridged {
            session_handle_id,
            turn_authorization,
            ..
        } => Some(WarmMcpBridgeHandle {
            session_handle_id: session_handle_id.clone(),
            token_expires_at_epoch_sec: turn_authorization.expires_at_epoch_sec,
        }),
        McpLaunchBinding::Unmounted | McpLaunchBinding::DirectHttpsOnly { .. } => None,
    };

    let proc = LiveWarmProcess {
        ledger_key,
        handle,
        stdin_tx: pipes.stdin_tx,
        stdout_reader: BoundedPipeLineReader::new(pipes.stdout_rx, READ_CHUNK_BYTES),
        stderr_rx: pipes.stderr_rx,
        effective_cwd,
        temp_cwd_guard,
        provider_state,
        mcp_bridge,
        provider_session_id: resume_hint.map(str::to_owned),
    };

    if request.provider == CliProvider::Codex {
        return init_codex_warm_process(
            proc,
            request,
            spec,
            resume_hint,
            cancel_token,
            &options.ledger_sink,
            started_at,
        )
        .await;
    }

    Ok(proc)
}

pub(super) async fn prepare_warm_spec(
    request: &CliRunRequest,
    session_key: String,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    default_idle_ttl: Duration,
) -> Result<PreparedWarmSpec, (ExecutionStatus, CliErrorCode, String)> {
    let excluded_root = options.configured_excluded_build_root.as_deref();
    let validated_image_paths =
        validate_image_paths_with_excluded(&request.image_paths, excluded_root)
            .map_err(|diag| (ExecutionStatus::Failed, CliErrorCode::CliFailed, diag))?;
    let workspace_canonical = match request.workspace_path.as_deref() {
        Some(raw_ws) => {
            let (dir, _) = resolve_effective_cwd(Some(raw_ws), excluded_root)
                .map_err(|(code, diag)| (ExecutionStatus::Failed, code, diag))?;
            Some(dir)
        }
        None => None,
    };

    let configured_path = match request.provider {
        CliProvider::Codex => options.configured_codex.as_deref(),
        CliProvider::Agy => options.configured_agy.as_deref(),
        CliProvider::Claude => options.configured_claude.as_deref(),
    };
    let binary_path = resolve_binary_for_run(
        request.provider,
        request.binary_override.as_deref(),
        configured_path,
        excluded_root,
        options.home_override.as_deref(),
    )
    .await?;

    let canonical_model = match request.provider {
        CliProvider::Codex => request.model_id.trim().to_owned(),
        CliProvider::Agy => {
            normalize_agy_model_id_with_policy(&request.model_id, options.catalog_policy.as_ref())
        }
        CliProvider::Claude => normalize_claude_model_id(&request.model_id),
    };
    let reasoning_effect = normalize_reasoning_effect_with_policy(
        request.provider,
        &request.model_id,
        &request.effect,
        options.catalog_policy.as_ref(),
    );

    let mcp_profile_hash = compute_effective_mcp_profile_hash(
        request,
        &binary_path,
        validated_env_ctx,
        excluded_root,
        &validated_image_paths,
        options.mcp_binding.mounted_servers(),
    );

    let driver_epoch = match request.driver_epoch {
        Some(raw) => Some(DriverEpoch::new(raw).ok_or_else(|| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("driver_epoch {raw} must be >= 1"),
            )
        })?),
        None => None,
    };
    let mcp_isolation = options.verified_mcp_acl.clone().or_else(|| {
        options
            .mcp_binding
            .turn_authorization()
            .map(|ctx| EffectiveMcpIsolation {
                role: ctx.role.clone(),
                tool_acl_digest: ctx.tool_acl_digest.clone(),
                read_only_tools: ctx.read_only_tools,
            })
    });

    let isolation = WarmSessionIsolationKey {
        provider: request.provider,
        model_id: canonical_model.clone(),
        effect: reasoning_effect.clone(),
        approval_mode: request.approval_mode,
        workspace_path: workspace_canonical.clone(),
        mcp_profile_hash,
        driver_epoch,
        mcp_isolation,
    };
    let idle_ttl = request
        .keep_alive_ttl_ms
        .map_or(default_idle_ttl, Duration::from_millis);

    Ok(PreparedWarmSpec {
        session_key,
        isolation,
        canonical_model,
        reasoning_effect,
        binary_path,
        workspace_bound: request.workspace_path.is_some(),
        workspace_canonical,
        validated_image_paths,
        idle_ttl,
        timing: options.timing,
        explicit_resume_id: request.resume_provider_session_id.clone(),
    })
}

fn compute_effective_mcp_profile_hash(
    request: &CliRunRequest,
    binary_path: &Path,
    env_ctx: &ValidatedEnvContext,
    excluded_root: Option<&Path>,
    validated_image_paths: &[PathBuf],
    mounted_mcp_servers: &[crate::types::MountedMcpServer],
) -> String {
    let mut hasher = Fnv1a128::new();
    hasher.update_field(
        "caller_mcp_hash",
        request.mcp_profile_hash.as_deref().unwrap_or(""),
    );
    hasher.update_field(
        "mcp_ro",
        if request.effective_require_read_only_mcp() {
            "1"
        } else {
            "0"
        },
    );
    for server in mounted_mcp_servers {
        hasher.update_field("mcp_id", &server.server_id);
        hasher.update_field("mcp_url", &server.url);
        hasher.update_field("mcp_fp", &server.config_fingerprint);
        hasher.update_field("mcp_auth", if server.uses_bridge_auth { "1" } else { "0" });
        for pin in &server.read_tool_pins {
            hasher.update_field("mcp_read_tool", &pin.tool_name);
            hasher.update_field("mcp_read_schema", &pin.input_schema_hash);
        }
    }
    hasher.update_field("binary", &binary_path.to_string_lossy());
    hasher.update_field(
        "web_search",
        if request.enable_web_search { "1" } else { "0" },
    );
    hasher.update_field(
        "excluded_root",
        &excluded_root.map_or_else(String::new, |p| p.to_string_lossy().into_owned()),
    );
    hasher.update_field("ws_id", env_ctx.workspace_id.as_deref().unwrap_or(""));
    hasher.update_field("dag_run_id", env_ctx.dag_run_id.as_deref().unwrap_or(""));
    hasher.update_field(
        "dag_member_id",
        env_ctx.dag_member_id.as_deref().unwrap_or(""),
    );
    hasher.update_field(
        "orch_addr",
        &env_ctx
            .orchestration_backend_addr
            .map_or_else(String::new, |a| a.to_string()),
    );
    // AGY and Claude bind `--json-schema` and image `--add-dir` at process startup.
    if request.provider != CliProvider::Codex {
        let schema_str = request
            .output_json_schema
            .as_ref()
            .and_then(|val| serde_json::to_string(val).ok())
            .unwrap_or_default();
        hasher.update_field("startup_schema", &schema_str);
        let parent_dirs: BTreeSet<String> = validated_image_paths
            .iter()
            .filter_map(|p| p.parent())
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        for dir in parent_dirs {
            hasher.update_field("image_dir", &dir);
        }
    }
    hasher.finish_hex()
}
