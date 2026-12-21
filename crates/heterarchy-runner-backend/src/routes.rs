//! Axum HTTP and native SSE route adapters for `heterarchy-runner`.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_core::Stream;
use heterarchy_runner_core::types::{
    ProcessReclamationOutcome, ProtectedRunBinding, ProtectedRunReceipt, ValidatedEnvContext,
    validate_run_id, validate_runner_instance_id,
};
use heterarchy_runner_core::{
    CancelRunResponse, CliConfig, CliErrorCode, CliQuotasResponse, CliRunRequest, CliRunResponse,
    CliRunSupervisionOptions, CliSettingsResponse, DEFAULT_WARM_SESSION_IDLE_TTL_MS, ErrorEnvelope,
    ExecutionStatus, HealthResponse, LIVE_EVENT_CHANNEL_CAPACITY, MAX_WARM_SESSION_TTL_MS,
    McpAccessClass, McpServerProbeResponse, McpServerRegistration, McpServersListResponse,
    McpToolAccess, McpTransportConfig, McpTurnAuthorizationContext, McpTurnAuthorizationEvent,
    ModelCatalogPolicy, MountedMcpReadToolPin, MountedMcpServer, ProcessOwnershipIdentity,
    StreamOutboundEvent, UNBOUNDED_EXECUTION_TIMEOUT_MS, WarmLedgerEvent,
    compute_dynamic_first_event_timeout_ms, compute_mcp_tool_acl_digest,
    inspect_cli_settings_with_excluded, is_excluded_build_path, is_forbidden_gateway_admin_mcp_url,
    is_read_only_role, parse_excluded_build_root, supervise_cli_run,
    validate_cli_executable_path_with_excluded, validate_codex_executable_path_with_excluded,
    validate_mcp_server_id, validate_mcp_server_registrations, validate_model_catalog_policy,
    validate_run_request_with_policy,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::WatchStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::mcp_hub::{McpBridgeReply, McpHubError, find_mcp_registration};
use crate::mcp_security::{
    HubWriteIntent, McpCapabilityClaims, RunWriteContext, RunWriteFenceSummary, current_epoch_sec,
};
use crate::scheduler::{LaneAcquireError, LanePermit};
use crate::state::{
    ActiveRunGuard, ActiveRunRegistrationError, CliConfigUpdateError,
    ProtectedRunRegistrationError, RunnerState,
};
use crate::stream_hub::{ReplayStep, RunStreamJournal};

const CONFIG_BODY_LIMIT_BYTES: usize = 64 * 1024;
const RUN_BODY_LIMIT_BYTES: usize = 1536 * 1024;
const MCP_BRIDGE_BODY_LIMIT_BYTES: usize = 2 * 1024 * 1024;
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const SEC_FETCH_SITE_HEADER: HeaderName = HeaderName::from_static("sec-fetch-site");
const SEC_FETCH_MODE_HEADER: HeaderName = HeaderName::from_static("sec-fetch-mode");
const SEC_FETCH_DEST_HEADER: HeaderName = HeaderName::from_static("sec-fetch-dest");
const LAST_EVENT_ID_HEADER: HeaderName = HeaderName::from_static("last-event-id");
const MCP_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-runner-mcp-token");
const IDEMPOTENCY_KEY_HEADER: HeaderName = HeaderName::from_static("idempotency-key");
const MCP_ENV_REDACTED_SENTINEL: &str = "[REDACTED]";

#[derive(Debug, Default, Deserialize)]
pub struct CliPathQuery {
    #[serde(default)]
    pub codex_path: Option<String>,
    #[serde(default)]
    pub agy_path: Option<String>,
    #[serde(default)]
    pub claude_path: Option<String>,
    #[serde(default)]
    pub excluded_build_root: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct CliQuotasQuery {
    #[serde(default)]
    pub codex_path: Option<String>,
    #[serde(default)]
    pub agy_path: Option<String>,
    #[serde(default)]
    pub claude_path: Option<String>,
    #[serde(default)]
    pub excluded_build_root: Option<String>,
    #[serde(default)]
    pub force_refresh: bool,
}

#[derive(Debug, Default, Deserialize)]
struct RunStreamReplayQuery {
    #[serde(default)]
    since_seq: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutCliConfigRequest {
    #[serde(default)]
    codex_path: Option<String>,
    #[serde(default)]
    agy_path: Option<String>,
    #[serde(default)]
    claude_path: Option<String>,
    #[serde(default)]
    excluded_build_root: Option<String>,
    #[serde(default)]
    catalog_policy: Option<ModelCatalogPolicy>,
    #[serde(default)]
    mcp_servers: Option<Vec<McpServerRegistration>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpDiagnosticProbeQuery {
    #[serde(default)]
    workspace_id: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum McpDiagnosticProbeStatus {
    Ready,
    AuthPending,
    Unverified,
    Unavailable,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct McpDiagnosticProbeResponse {
    server_id: String,
    status: McpDiagnosticProbeStatus,
    tools_count: Option<usize>,
}

/// Construct the complete Axum router with bounded body limits and shared state.
pub fn build_router(state: RunnerState) -> Router {
    let config_routes = Router::new()
        .route("/v1/cli/config", get(get_cli_config).put(put_cli_config))
        .route(
            "/v1/mcp/servers/{server_id}/diagnostic-probe",
            post(post_mcp_server_diagnostic_probe),
        )
        .layer(DefaultBodyLimit::max(CONFIG_BODY_LIMIT_BYTES));

    let run_routes = Router::new()
        .route("/v1/runs", post(post_runs))
        .route("/v1/runs/stream", post(post_runs_stream))
        .layer(DefaultBodyLimit::max(RUN_BODY_LIMIT_BYTES));

    let mcp_bridge_routes = Router::new()
        .route("/v1/mcp/bridge/{server_id}", post(post_mcp_bridge))
        .layer(DefaultBodyLimit::max(MCP_BRIDGE_BODY_LIMIT_BYTES));

    Router::new()
        .route("/healthz", get(get_healthz))
        .route("/v1/cli/settings", get(get_cli_settings))
        .route("/v1/cli/quotas", get(get_cli_quotas))
        .route("/v1/mcp/servers", get(get_mcp_servers))
        .route(
            "/v1/mcp/servers/{server_id}/probe",
            post(post_mcp_server_probe),
        )
        .route(
            "/v1/mcp/runs/{run_id}/freeze-writes",
            post(post_mcp_freeze_writes),
        )
        .route(
            "/v1/mcp/runs/{run_id}/write-intents",
            get(get_mcp_write_intents),
        )
        .route("/v1/runs/{run_id}/stream", get(get_run_stream_replay))
        .route("/v1/runs/{run_id}/events", get(get_run_stream_replay))
        .route("/v1/runs/{run_id}/cancel", post(post_cancel_run))
        .route(
            "/v1/protected-runs/{run_id}/cancel",
            post(post_protected_cancel_run),
        )
        .route(
            "/v1/protected-runs/{run_id}/receipt",
            get(get_protected_run_receipt),
        )
        .merge(config_routes)
        .merge(run_routes)
        .merge(mcp_bridge_routes)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_local_request_guard,
        ))
        .with_state(state)
}

async fn enforce_local_request_guard(
    State(state): State<RunnerState>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    if headers.contains_key(header::ORIGIN)
        || headers.contains_key(&SEC_FETCH_SITE_HEADER)
        || headers.contains_key(&SEC_FETCH_MODE_HEADER)
        || headers.contains_key(&SEC_FETCH_DEST_HEADER)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(ErrorEnvelope {
                code: "BROWSER_ORIGIN_REJECTED".to_owned(),
                message: "Browser origin and Fetch metadata headers are rejected".to_owned(),
            }),
        )
            .into_response();
    }

    if !state.allow_non_loopback() {
        let mut host_iter = headers.get_all(header::HOST).iter();
        let host_valid = match (host_iter.next(), host_iter.next()) {
            (Some(first_host), None) => first_host.to_str().is_ok_and(is_loopback_host_header),
            _ => false,
        };
        if !host_valid {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorEnvelope {
                    code: "NON_LOOPBACK_HOST_REJECTED".to_owned(),
                    message: "Missing, duplicate, or non-loopback Host header rejected".to_owned(),
                }),
            )
                .into_response();
        }
    }

    next.run(request).await
}

fn is_loopback_host_header(raw: &str) -> bool {
    if raw.is_empty() || raw.trim() != raw || raw.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return false;
    }
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return false;
        };
        let host_part = &rest[..end_bracket];
        let tail = &rest[end_bracket + 1..];
        let port_part = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        };
        (host_part, port_part)
    } else if let Some((host_part, port_part)) = raw.rsplit_once(':') {
        if host_part.contains(':') {
            return false;
        }
        (host_part, Some(port_part))
    } else {
        (raw, None)
    };

    if let Some(port_str) = port
        && (port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.parse::<u16>().ok().is_none_or(|p| p == 0))
    {
        return false;
    }

    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        ip.to_canonical().is_loopback()
    } else {
        host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
    }
}

async fn get_healthz(State(state): State<RunnerState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "alive".to_owned(),
        service: "heterarchy-runner".to_owned(),
        boot_id: state.boot_id().to_owned(),
        runner_instance_id: state.runner_instance_id().to_owned(),
        active_runs: state.active_runs_count(),
        max_concurrent_runs: state.max_concurrent_runs(),
    })
}

async fn get_cli_config(State(state): State<RunnerState>) -> Json<CliConfig> {
    Json(state.cli_config().redacted_for_http())
}

async fn put_cli_config(
    State(state): State<RunnerState>,
    Json(req): Json<PutCliConfigRequest>,
) -> Result<Json<CliConfig>, (StatusCode, Json<ErrorEnvelope>)> {
    let state_for_persist = state.clone();
    let validated = tokio::task::spawn_blocking(move || {
        state_for_persist
            .update_cli_config_blocking(|prior| {
                let mcp_servers = match req.mcp_servers {
                    Some(mut next_servers) => {
                        restore_redacted_mcp_env_secrets(&mut next_servers, &prior.mcp_servers);
                        next_servers
                    }
                    None => prior.mcp_servers.clone(),
                };
                let catalog_policy = req.catalog_policy.or_else(|| prior.catalog_policy.clone());
                let payload = CliConfig {
                    codex_path: req.codex_path,
                    agy_path: req.agy_path,
                    claude_path: req.claude_path,
                    excluded_build_root: req.excluded_build_root,
                    catalog_policy,
                    mcp_servers,
                };
                validate_cli_config_payload(payload)
            })
            .map_err(|err| match err {
                CliConfigUpdateError::Rejected((code, message)) => (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorEnvelope {
                        code: code.to_owned(),
                        message,
                    }),
                ),
                CliConfigUpdateError::Persist(io_err) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorEnvelope {
                        code: "CONFIG_PERSIST_FAILED".to_owned(),
                        message: format!("failed to persist CLI config: {io_err}"),
                    }),
                ),
            })
    })
    .await
    .map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorEnvelope {
                code: "INTERNAL_ERROR".to_owned(),
                message: format!("path validation join error: {err}"),
            }),
        )
    })??;

    state.reconcile_mcp_hub_async().await;

    tracing::info!(
        codex_configured = validated.codex_path.is_some(),
        agy_configured = validated.agy_path.is_some(),
        claude_configured = validated.claude_path.is_some(),
        excluded_build_root_configured = validated.excluded_build_root.is_some(),
        mcp_servers_count = validated.mcp_servers.len(),
        "updated CLI executable configuration"
    );
    Ok(Json(validated.redacted_for_http()))
}

fn restore_redacted_mcp_env_secrets(
    incoming: &mut [McpServerRegistration],
    prior: &[McpServerRegistration],
) {
    for server in incoming {
        let McpTransportConfig::Stdio { env, .. } = &mut server.transport else {
            continue;
        };
        let Some(McpTransportConfig::Stdio { env: prior_env, .. }) = prior
            .iter()
            .find(|existing| existing.server_id == server.server_id)
            .map(|existing| &existing.transport)
        else {
            continue;
        };
        for (key, value) in env.iter_mut() {
            if value == MCP_ENV_REDACTED_SENTINEL
                && let Some(original) = prior_env.get(key)
            {
                value.clone_from(original);
            }
        }
    }
}

fn validate_cli_config_payload(payload: CliConfig) -> Result<CliConfig, (&'static str, String)> {
    let excluded_root_path = match payload.excluded_build_root {
        Some(raw) => {
            parse_excluded_build_root(&raw).map_err(|err| ("INVALID_CLI_PATH", err.to_string()))?
        }
        None => None,
    };
    let codex_path = match payload.codex_path {
        Some(raw) => {
            let valid =
                validate_codex_executable_path_with_excluded(&raw, excluded_root_path.as_deref())
                    .map_err(|err| ("INVALID_CLI_PATH", err.to_string()))?;
            Some(valid.to_string_lossy().into_owned())
        }
        None => None,
    };
    let agy_path = match payload.agy_path {
        Some(raw) => {
            let valid =
                validate_cli_executable_path_with_excluded(&raw, excluded_root_path.as_deref())
                    .map_err(|err| ("INVALID_CLI_PATH", err.to_string()))?;
            Some(valid.to_string_lossy().into_owned())
        }
        None => None,
    };
    let claude_path = match payload.claude_path {
        Some(raw) => {
            let valid =
                validate_cli_executable_path_with_excluded(&raw, excluded_root_path.as_deref())
                    .map_err(|err| ("INVALID_CLI_PATH", err.to_string()))?;
            Some(valid.to_string_lossy().into_owned())
        }
        None => None,
    };
    if let Some(policy) = payload.catalog_policy.as_ref() {
        validate_model_catalog_policy(policy)
            .map_err(|err| ("INVALID_CATALOG_POLICY", err.to_string()))?;
    }
    let mcp_servers =
        validate_mcp_server_registrations(&payload.mcp_servers, excluded_root_path.as_deref())
            .map_err(|err| ("INVALID_MCP_CONFIG", err.to_string()))?;
    Ok(CliConfig {
        codex_path,
        agy_path,
        claude_path,
        excluded_build_root: excluded_root_path.map(|path| path.to_string_lossy().into_owned()),
        catalog_policy: payload.catalog_policy,
        mcp_servers,
    })
}

async fn get_cli_settings(
    State(state): State<RunnerState>,
    Query(query): Query<CliPathQuery>,
) -> Json<CliSettingsResponse> {
    let configured = state.cli_config();
    let (excluded_root, extra_query_excluded) = resolve_query_excluded_roots(
        query.excluded_build_root.as_deref(),
        configured.excluded_build_root.as_deref(),
    );
    let codex_path = guard_override_against_extra_excluded(
        resolve_settings_override(query.codex_path, configured.codex_path),
        extra_query_excluded.as_deref(),
    );
    let agy_path = guard_override_against_extra_excluded(
        resolve_settings_override(query.agy_path, configured.agy_path),
        extra_query_excluded.as_deref(),
    );
    let claude_path = guard_override_against_extra_excluded(
        resolve_settings_override(query.claude_path, configured.claude_path),
        extra_query_excluded.as_deref(),
    );
    Json(
        Box::pin(inspect_cli_settings_with_excluded(
            codex_path,
            agy_path,
            claude_path,
            excluded_root,
        ))
        .await,
    )
}

fn resolve_settings_override(
    query_val: Option<String>,
    configured_val: Option<String>,
) -> Option<String> {
    match query_val {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        None => configured_val,
    }
}

/// Resolve the effective excluded build root while guaranteeing that query
/// parameters can NEVER clear or weaken the server-configured `excluded_build_root`.
///
/// Returns `(primary_root, optional_additional_query_root)` so both server and
/// stricter query exclusions are enforced monotonically.
fn resolve_query_excluded_roots(
    query_val: Option<&str>,
    configured_val: Option<&str>,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let server_root = configured_val.and_then(|raw| parse_excluded_build_root(raw).ok().flatten());
    let query_root = query_val.and_then(|raw| parse_excluded_build_root(raw).ok().flatten());

    match (server_root, query_root) {
        (Some(server), Some(query)) => {
            if server == query || query.starts_with(&server) {
                (Some(server), None)
            } else if server.starts_with(&query) {
                // Broader query root strictly subsumes server root.
                (Some(query), None)
            } else {
                (Some(server), Some(query))
            }
        }
        (Some(server), None) => (Some(server), None),
        (None, Some(query)) => (Some(query), None),
        (None, None) => (None, None),
    }
}

fn guard_override_against_extra_excluded(
    candidate: Option<String>,
    extra_excluded: Option<&std::path::Path>,
) -> Option<String> {
    let path_str = candidate?;
    if let Some(extra_root) = extra_excluded
        && is_excluded_build_path(std::path::Path::new(&path_str), Some(extra_root))
    {
        return Some("\0excluded-by-query".to_owned());
    }
    Some(path_str)
}

async fn get_cli_quotas(
    State(state): State<RunnerState>,
    Query(query): Query<CliQuotasQuery>,
) -> Json<CliQuotasResponse> {
    let configured = state.cli_config();
    let (excluded_root, extra_query_excluded) = resolve_query_excluded_roots(
        query.excluded_build_root.as_deref(),
        configured.excluded_build_root.as_deref(),
    );
    let guarded_query_codex =
        guard_override_against_extra_excluded(query.codex_path, extra_query_excluded.as_deref());
    let guarded_query_agy =
        guard_override_against_extra_excluded(query.agy_path, extra_query_excluded.as_deref());
    let guarded_query_claude =
        guard_override_against_extra_excluded(query.claude_path, extra_query_excluded.as_deref());
    let guarded_cfg_codex = guard_override_against_extra_excluded(
        configured.codex_path,
        extra_query_excluded.as_deref(),
    );
    let guarded_cfg_agy =
        guard_override_against_extra_excluded(configured.agy_path, extra_query_excluded.as_deref());
    let guarded_cfg_claude = guard_override_against_extra_excluded(
        configured.claude_path,
        extra_query_excluded.as_deref(),
    );
    let quotas = state.quota_prober().read_quotas_passive(
        guarded_query_codex.as_deref(),
        guarded_query_agy.as_deref(),
        guarded_query_claude.as_deref(),
        guarded_cfg_codex,
        guarded_cfg_agy,
        guarded_cfg_claude,
        excluded_root,
        query.force_refresh,
    );
    Json(quotas)
}

struct AdmittedRun {
    validated_ctx: ValidatedEnvContext,
    mounted_mcp_servers: Vec<MountedMcpServer>,
    protected: bool,
    permit: LanePermit,
    cancel_token: CancellationToken,
    active_guard: ActiveRunGuard,
}

enum RunAdmission {
    Busy(Box<CliRunResponse>),
    Admitted(Box<AdmittedRun>),
}

struct ProtectedPreDispatchGuard {
    state: RunnerState,
    run_id: String,
    disarmed: bool,
}

impl Drop for ProtectedPreDispatchGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.state.mark_protected_run_not_started(&self.run_id);
        }
    }
}

async fn admit_run_request(
    state: &RunnerState,
    request: &CliRunRequest,
) -> Result<RunAdmission, (StatusCode, Json<ErrorEnvelope>)> {
    let config = state.cli_config();
    let configured_excluded_root = config.excluded_build_root.map(PathBuf::from);
    let validated_ctx = validate_run_request_with_policy(
        request,
        configured_excluded_root.as_deref(),
        config.catalog_policy.as_ref(),
    )
    .map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorEnvelope {
                code: "INVALID_RUN_REQUEST".to_owned(),
                message: err.to_string(),
            }),
        )
    })?;

    validate_request_runner_instance(state, request)?;
    check_driver_epoch_for_admission(state, request)?;
    let mounted_mcp_servers = resolve_mounted_mcp_servers(state, request, &config.mcp_servers)?;

    let protected = request.target_runner_instance_id.is_some();
    let lane = request.effective_priority_lane();
    let wait_budget = state
        .scheduler()
        .effective_wait_budget(lane, request.acquire_timeout_ms);

    // Fast path for non-blocking unprotected callers: avoid registering active_runs if saturated.
    let immediate_permit = if !protected && wait_budget.is_zero() {
        match state.scheduler().try_acquire(lane, request.provider) {
            Ok(permit) => Some(permit),
            Err(reason) => {
                return Ok(RunAdmission::Busy(Box::new(busy_run_response(
                    request,
                    Some(reason),
                ))));
            }
        }
    } else {
        None
    };

    let dag_run_id = request
        .env_context
        .as_ref()
        .and_then(|ctx| ctx.dag_run_id.as_deref());
    let (cancel_token, active_guard) = register_run_for_admission(
        state,
        &request.run_id,
        protected,
        dag_run_id,
        request.driver_epoch,
    )
    .await?;

    let mut protected_guard = protected.then(|| ProtectedPreDispatchGuard {
        state: state.clone(),
        run_id: request.run_id.clone(),
        disarmed: false,
    });

    let permit = if let Some(permit) = immediate_permit {
        permit
    } else {
        match state
            .scheduler()
            .acquire(lane, request.provider, wait_budget, &cancel_token)
            .await
        {
            Ok(permit) => permit,
            Err(err) => {
                let response = match err {
                    LaneAcquireError::Busy(reason) => busy_run_response(request, Some(&reason)),
                    LaneAcquireError::Cancelled => cancelled_pre_dispatch_response(request),
                };
                if protected {
                    state.complete_protected_run(&response);
                    if let Some(guard) = protected_guard.as_mut() {
                        guard.disarmed = true;
                    }
                }
                drop(active_guard);
                return Ok(RunAdmission::Busy(Box::new(response)));
            }
        }
    };

    if let Some(guard) = protected_guard.as_mut() {
        guard.disarmed = true;
    }

    Ok(RunAdmission::Admitted(Box::new(AdmittedRun {
        validated_ctx,
        mounted_mcp_servers,
        protected,
        permit,
        cancel_token,
        active_guard,
    })))
}

fn check_driver_epoch_for_admission(
    state: &RunnerState,
    request: &CliRunRequest,
) -> Result<(), (StatusCode, Json<ErrorEnvelope>)> {
    if let Some(epoch) = request.driver_epoch {
        let run_key = request
            .env_context
            .as_ref()
            .and_then(|ctx| ctx.dag_run_id.as_deref())
            .unwrap_or(&request.run_id);
        if let Err(current) = state
            .mcp_hub()
            .check_or_advance_driver_epoch(run_key, epoch)
        {
            return Err(stale_driver_epoch_error(epoch, current));
        }
    }
    Ok(())
}

async fn register_run_for_admission(
    state: &RunnerState,
    run_id: &str,
    protected: bool,
    dag_run_id: Option<&str>,
    driver_epoch: Option<i64>,
) -> Result<(CancellationToken, ActiveRunGuard), (StatusCode, Json<ErrorEnvelope>)> {
    if protected {
        state
            .register_protected_run_async(run_id, dag_run_id, driver_epoch)
            .await
            .map_err(protected_registration_error)
    } else {
        state
            .register_active_run_with_epoch(run_id, dag_run_id, driver_epoch)
            .map_err(|error| match error {
                ActiveRunRegistrationError::Duplicate => (
                    StatusCode::CONFLICT,
                    Json(ErrorEnvelope {
                        code: "DUPLICATE_RUN_ID".to_owned(),
                        message: format!("run_id {run_id:?} is already active"),
                    }),
                ),
                ActiveRunRegistrationError::StaleDriverEpoch { requested, current } => {
                    stale_driver_epoch_error(requested, current)
                }
            })
    }
}

fn stale_driver_epoch_error(requested: i64, current: i64) -> (StatusCode, Json<ErrorEnvelope>) {
    error_envelope(
        StatusCode::CONFLICT,
        "STALE_DRIVER_EPOCH",
        format!("stale driver_epoch {requested} rejected (current {current})"),
    )
}

#[allow(clippy::too_many_lines)]
async fn supervise_with_ledger(
    state: &RunnerState,
    request: CliRunRequest,
    validated_ctx: ValidatedEnvContext,
    mut options: CliRunSupervisionOptions,
    cancel_token: CancellationToken,
    quota_config_epoch: u64,
    live_tx: Option<mpsc::Sender<StreamOutboundEvent>>,
) -> CliRunResponse {
    let (turn_tx, mut turn_rx) = mpsc::unbounded_channel();
    options.mcp_turn_authorization_tx = Some(turn_tx.clone());
    let turn_state = state.clone();
    let turn_task = tokio::spawn(async move {
        while let Some(event) = turn_rx.recv().await {
            match event {
                McpTurnAuthorizationEvent::Begin {
                    session_handle_id,
                    context,
                    activation,
                    ack,
                } => {
                    let registered = turn_state.mcp_hub().bind_active_turn(
                        session_handle_id,
                        *context,
                        activation,
                    );
                    let _ = ack.send(registered);
                }
                McpTurnAuthorizationEvent::End {
                    session_handle_id,
                    generation,
                } => {
                    turn_state
                        .mcp_hub()
                        .unbind_active_turn(&session_handle_id, generation);
                }
            }
        }
    });
    if !options.mounted_mcp_servers.is_empty()
        && (options.first_event_timeout_ms.is_some()
            || request
                .env_context
                .as_ref()
                .is_some_and(|ctx| ctx.dag_run_id.is_some()))
    {
        let cfg = state.cli_config();
        let hub_runtime = state.mcp_hub_runtime_context(cfg.excluded_build_root.map(PathBuf::from));
        let mounted_for_warm = options.mounted_mcp_servers.clone();
        with_warm_ledger(state, 8, |ledger_tx| async move {
            for mounted in &mounted_for_warm {
                if mounted.uses_bridge_auth
                    && let Some(reg) = find_mcp_registration(&cfg.mcp_servers, &mounted.server_id)
                {
                    let _ = state
                        .mcp_hub()
                        .ensure_server_warm(reg, &hub_runtime, ledger_tx.as_ref())
                        .await;
                }
            }
        })
        .await;
    }

    let response = if request.session_key.is_some() {
        state.ensure_warm_sweeper_started();
        with_warm_ledger(state, 16, |ledger_tx| {
            Box::pin(state.warm_sessions().execute_turn(
                request,
                validated_ctx,
                options,
                cancel_token,
                live_tx,
                ledger_tx,
            ))
        })
        .await
    } else if !state.has_state_dir() {
        Box::pin(supervise_cli_run(
            request,
            validated_ctx,
            options,
            cancel_token,
            live_tx,
        ))
        .await
    } else {
        let (spawn_tx, mut spawn_rx) = mpsc::channel::<ProcessOwnershipIdentity>(1);
        options.process_spawned_tx = Some(spawn_tx);
        let run_id = request.run_id.clone();
        let state_for_ledger = state.clone();
        let ledger_task = async move {
            if let Some(identity) = spawn_rx.recv().await {
                state_for_ledger
                    .record_active_process_async(run_id, identity)
                    .await;
            }
        };
        let supervise = Box::pin(supervise_cli_run(
            request,
            validated_ctx,
            options,
            cancel_token,
            live_tx,
        ));
        let (response, ()) = tokio::join!(supervise, ledger_task);
        if response.process_reclamation != ProcessReclamationOutcome::Unconfirmed {
            state.remove_active_process_async(&response.run_id).await;
        }
        response
    };

    drop(turn_tx);
    let _ = turn_task.await;
    state
        .quota_prober()
        .observe_run_response_for_epoch(&response, quota_config_epoch);
    response
}

async fn post_runs(
    State(state): State<RunnerState>,
    Json(request): Json<CliRunRequest>,
) -> Result<Json<CliRunResponse>, (StatusCode, Json<ErrorEnvelope>)> {
    let admitted = match admit_run_request(&state, &request).await? {
        RunAdmission::Busy(busy) => return Ok(Json(*busy)),
        RunAdmission::Admitted(admitted) => *admitted,
    };
    let AdmittedRun {
        validated_ctx,
        mounted_mcp_servers,
        protected,
        permit,
        cancel_token,
        active_guard,
    } = admitted;

    let quota_config_epoch = state.quota_prober().begin_run_epoch();
    let options = build_supervision_options(&state, &request, mounted_mcp_servers)?;
    tracing::info!(
        run_id = %request.run_id,
        provider = %request.provider,
        model_id = %request.model_id,
        effect = %request.effect,
        approval_mode = ?request.approval_mode,
        workspace_bound = request.workspace_path.is_some(),
        web_search = request.enable_web_search,
        mode = "blocking",
        "starting CLI run"
    );
    let state_for_task = state.clone();
    let cancel_for_task = cancel_token.clone();
    let (response_tx, response_rx) = oneshot::channel();
    state.task_tracker().spawn(async move {
        let _permit = permit;
        let _active_guard = active_guard;
        let response = Box::pin(supervise_with_ledger(
            &state_for_task,
            request,
            validated_ctx,
            options,
            cancel_for_task,
            quota_config_epoch,
            None,
        ))
        .await;
        if protected {
            state_for_task.complete_protected_run(&response);
        }
        let _ = response_tx.send(response);
    });
    // Unprotected blocking runs cancel their child process group if the HTTP
    // client drops mid-request, while the task_tracker task finishes reaping
    // and removes the active_processes.json ledger entry off the worker thread.
    let mut disconnect_guard = (!protected).then(|| StreamDropGuard {
        cancel_token,
        cancel_on_disconnect: true,
        completed: false,
    });
    let response = response_rx.await.map_err(|_| {
        if let Some(guard) = disconnect_guard.as_mut() {
            guard.completed = true;
        }
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorEnvelope {
                code: if protected {
                    "PROTECTED_RUN_UNCONFIRMED"
                } else {
                    "RUN_TASK_UNCONFIRMED"
                }
                .to_owned(),
                message: "CLI supervision task ended without a terminal response".to_owned(),
            }),
        )
    })?;
    if let Some(guard) = disconnect_guard.as_mut() {
        guard.completed = true;
    }
    tracing::info!(
        run_id = %response.run_id,
        provider = %response.provider,
        execution_status = ?response.execution_status,
        error_code = ?response.error_code,
        exit_code = response.exit_code,
        pid = response.pid,
        pgid = response.pgid,
        latency_ms = response.latency_ms,
        mode = "blocking",
        "completed CLI run"
    );

    Ok(Json(response))
}

async fn post_runs_stream(
    State(state): State<RunnerState>,
    Json(request): Json<CliRunRequest>,
) -> Result<Response, (StatusCode, Json<ErrorEnvelope>)> {
    let admitted = match admit_run_request(&state, &request).await? {
        RunAdmission::Busy(busy) => {
            return Ok(build_sse_response(SingleFinalSseStream {
                final_resp: Some(*busy),
            }));
        }
        RunAdmission::Admitted(admitted) => *admitted,
    };
    let AdmittedRun {
        validated_ctx,
        mounted_mcp_servers,
        protected,
        permit,
        cancel_token,
        active_guard,
    } = admitted;

    let cancel_on_disconnect = request.effective_cancel_on_disconnect();
    let quota_config_epoch = state.quota_prober().begin_run_epoch();
    let options = build_supervision_options(&state, &request, mounted_mcp_servers)?;
    let journal = state.create_run_stream(&request.run_id);
    let watch_rx = journal.subscribe();
    let cancel_for_task = cancel_token.clone();
    let state_for_task = state.clone();
    let journal_for_task = Arc::clone(&journal);

    state.task_tracker().spawn(async move {
        let _permit = permit;
        let _active_guard = active_guard;
        let _stream_close_guard = journal_for_task.close_guard();
        let run_id_for_completion = request.run_id.clone();
        tracing::info!(
            run_id = %request.run_id,
            provider = %request.provider,
            model_id = %request.model_id,
            effect = %request.effect,
            approval_mode = ?request.approval_mode,
            workspace_bound = request.workspace_path.is_some(),
            web_search = request.enable_web_search,
            cancel_on_disconnect,
            mode = "sse",
            "starting CLI stream run"
        );
        let (live_tx, mut live_rx) = mpsc::channel(LIVE_EVENT_CHANNEL_CAPACITY);
        let journal_for_pump = Arc::clone(&journal_for_task);
        let pump = async move {
            while let Some(outbound) = live_rx.recv().await {
                match outbound {
                    StreamOutboundEvent::Started(started) => {
                        journal_for_pump.record_started(started);
                    }
                    StreamOutboundEvent::Live(live) => {
                        journal_for_pump.record_live(live);
                    }
                }
            }
        };
        let supervise = Box::pin(supervise_with_ledger(
            &state_for_task,
            request,
            validated_ctx,
            options,
            cancel_for_task,
            quota_config_epoch,
            Some(live_tx),
        ));
        let (response, ()) = tokio::join!(supervise, pump);
        if protected {
            state_for_task.complete_protected_run(&response);
        }
        tracing::info!(
            run_id = %response.run_id,
            provider = %response.provider,
            execution_status = ?response.execution_status,
            error_code = ?response.error_code,
            exit_code = response.exit_code,
            pid = response.pid,
            pgid = response.pgid,
            latency_ms = response.latency_ms,
            mode = "sse",
            "completed CLI stream run"
        );
        journal_for_task.record_final(response);
        state_for_task.mark_run_stream_completed(&run_id_for_completion);
    });

    let stream = ReplaySseStream {
        journal,
        watch_stream: WatchStream::new(watch_rx),
        include_started: true,
        sent_started: false,
        cursor_seq: 0,
        final_sent: false,
        drop_guard: Some(StreamDropGuard {
            cancel_token,
            cancel_on_disconnect,
            completed: false,
        }),
    };
    Ok(build_sse_response(stream))
}

async fn get_run_stream_replay(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
    Query(query): Query<RunStreamReplayQuery>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, Json<ErrorEnvelope>)> {
    validate_route_run_id(&run_id)?;

    let Some(journal) = state.get_run_stream(&run_id) else {
        return Err(error_envelope(
            StatusCode::NOT_FOUND,
            "RUN_NOT_FOUND",
            format!("run_id {run_id:?} has no active or retained event stream"),
        ));
    };

    let header_last_seq = headers
        .get(&LAST_EVENT_ID_HEADER)
        .and_then(|val| val.to_str().ok())
        .and_then(|raw| raw.trim().parse::<u64>().ok());
    let since_seq = query.since_seq.or(header_last_seq).unwrap_or(0);
    let watch_rx = journal.subscribe();

    let stream = ReplaySseStream {
        journal,
        watch_stream: WatchStream::new(watch_rx),
        include_started: since_seq == 0,
        sent_started: false,
        cursor_seq: since_seq,
        final_sent: false,
        drop_guard: None,
    };
    Ok(build_sse_response(stream))
}

async fn post_cancel_run(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
) -> Json<CancelRunResponse> {
    let cancelled = state.cancel_run(&run_id);
    tracing::info!(run_id = %run_id, cancelled, "processed CLI run cancel request");
    Json(CancelRunResponse { run_id, cancelled })
}

#[derive(Debug, Default, Deserialize)]
struct ProtectedRunReceiptQuery {
    #[serde(default)]
    target_runner_instance_id: Option<String>,
}

async fn post_protected_cancel_run(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
    Json(binding): Json<ProtectedRunBinding>,
) -> Result<Json<ProtectedRunReceipt>, (StatusCode, Json<ErrorEnvelope>)> {
    validate_route_run_id(&run_id)?;
    validate_target_runner_instance_id(&state, &binding.target_runner_instance_id)?;
    Ok(Json(
        state.cancel_or_fence_protected_run_async(&run_id).await,
    ))
}

async fn get_protected_run_receipt(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
    Query(query): Query<ProtectedRunReceiptQuery>,
) -> Result<Json<ProtectedRunReceipt>, (StatusCode, Json<ErrorEnvelope>)> {
    validate_route_run_id(&run_id)?;
    let target = query.target_runner_instance_id.ok_or_else(|| {
        error_envelope(
            StatusCode::BAD_REQUEST,
            "MISSING_RUNNER_INSTANCE_ID",
            "target_runner_instance_id is required",
        )
    })?;
    validate_target_runner_instance_id(&state, &target)?;
    Ok(Json(state.protected_run_receipt_async(&run_id).await))
}

fn error_envelope(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
) -> (StatusCode, Json<ErrorEnvelope>) {
    (
        status,
        Json(ErrorEnvelope {
            code: code.to_owned(),
            message: message.into(),
        }),
    )
}

fn validate_route_run_id(run_id: &str) -> Result<(), (StatusCode, Json<ErrorEnvelope>)> {
    validate_run_id(run_id).map_err(|error| {
        error_envelope(StatusCode::BAD_REQUEST, "INVALID_RUN_ID", error.to_string())
    })
}

fn validate_request_runner_instance(
    state: &RunnerState,
    request: &CliRunRequest,
) -> Result<(), (StatusCode, Json<ErrorEnvelope>)> {
    let Some(target) = request.target_runner_instance_id.as_deref() else {
        return Ok(());
    };
    validate_target_runner_instance_id(state, target)
}

fn validate_target_runner_instance_id(
    state: &RunnerState,
    target: &str,
) -> Result<(), (StatusCode, Json<ErrorEnvelope>)> {
    validate_runner_instance_id(target).map_err(|error| {
        error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_RUNNER_INSTANCE_ID",
            error.to_string(),
        )
    })?;
    if target != state.runner_instance_id() {
        return Err(error_envelope(
            StatusCode::CONFLICT,
            "RUNNER_INSTANCE_MISMATCH",
            "target_runner_instance_id does not match this Runner process",
        ));
    }
    Ok(())
}

fn protected_registration_error(
    error: ProtectedRunRegistrationError,
) -> (StatusCode, Json<ErrorEnvelope>) {
    let (status, code) = match error {
        ProtectedRunRegistrationError::StaleDriverEpoch { requested, current } => {
            return stale_driver_epoch_error(requested, current);
        }
        ProtectedRunRegistrationError::InvalidRunId => (StatusCode::BAD_REQUEST, "INVALID_RUN_ID"),
        ProtectedRunRegistrationError::Duplicate => (StatusCode::CONFLICT, "DUPLICATE_RUN_ID"),
        ProtectedRunRegistrationError::PreCancelled => {
            (StatusCode::CONFLICT, "PROTECTED_RUN_PRE_CANCELLED")
        }
        ProtectedRunRegistrationError::Capacity => (
            StatusCode::SERVICE_UNAVAILABLE,
            "PROTECTED_RECEIPT_CAPACITY",
        ),
        ProtectedRunRegistrationError::RegistryUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "PROTECTED_REGISTRY_UNAVAILABLE",
        ),
    };
    (
        status,
        Json(ErrorEnvelope {
            code: code.to_owned(),
            message: error.to_string(),
        }),
    )
}

struct VerifiedMcpAcl {
    role: String,
    read_only_tools: bool,
    server_ids: Vec<String>,
    tool_acl_digest: String,
}

fn compute_and_verify_tool_acl_digest(
    request: &CliRunRequest,
    config: &CliConfig,
    mounted_mcp_servers: &[MountedMcpServer],
) -> Result<VerifiedMcpAcl, (StatusCode, Json<ErrorEnvelope>)> {
    let require_ro = request.effective_require_read_only_mcp();
    let role = request
        .mcp_mount_policy
        .as_ref()
        .and_then(|policy| policy.role.clone())
        .unwrap_or_else(|| {
            if require_ro {
                "read_only".to_owned()
            } else {
                "worker".to_owned()
            }
        });
    let read_only_tools = require_ro || is_read_only_role(&role);
    let mut server_ids: Vec<String> = mounted_mcp_servers
        .iter()
        .map(|srv| srv.server_id.clone())
        .collect();
    server_ids.sort();
    server_ids.dedup();
    let tool_acl_digest =
        compute_mcp_tool_acl_digest(&config.mcp_servers, &server_ids, read_only_tools);
    if let Some(expected_digest) = request
        .mcp_mount_policy
        .as_ref()
        .and_then(|policy| policy.tool_acl_digest.as_deref())
        && !expected_digest.eq_ignore_ascii_case(&tool_acl_digest)
    {
        return Err(error_envelope(
            StatusCode::CONFLICT,
            "MCP_ACL_DIGEST_MISMATCH",
            "mcp_mount_policy.tool_acl_digest does not match registered MCP catalog".to_owned(),
        ));
    }
    Ok(VerifiedMcpAcl {
        role,
        read_only_tools,
        server_ids,
        tool_acl_digest,
    })
}

const MCP_CAPABILITY_TURN_HEADROOM_MS: u64 = 120_000;

fn mcp_capability_token_ttl_sec(
    request: &CliRunRequest,
) -> Result<u64, (StatusCode, Json<ErrorEnvelope>)> {
    let turn_ttl_ms = request.timeout_ms.map_or(0, |timeout_ms| {
        if timeout_ms == UNBOUNDED_EXECUTION_TIMEOUT_MS {
            timeout_ms
        } else {
            timeout_ms.saturating_add(MCP_CAPABILITY_TURN_HEADROOM_MS)
        }
    });
    if request.timeout_ms != Some(UNBOUNDED_EXECUTION_TIMEOUT_MS)
        && turn_ttl_ms > MAX_WARM_SESSION_TTL_MS
    {
        return Err(error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_RUN_REQUEST",
            "execution timeout leaves insufficient MCP capability lifetime headroom".to_owned(),
        ));
    }
    let minimum_ttl_ms = if request.session_key.is_some() {
        3_600_000
    } else {
        DEFAULT_WARM_SESSION_IDLE_TTL_MS
    };
    let ttl_ms = request
        .keep_alive_ttl_ms
        .unwrap_or(0)
        .max(turn_ttl_ms)
        .max(minimum_ttl_ms)
        .min(MAX_WARM_SESSION_TTL_MS);
    Ok((ttl_ms / 1_000).clamp(60, MAX_WARM_SESSION_TTL_MS / 1_000))
}

fn build_mcp_bridge_token(
    state: &RunnerState,
    request: &CliRunRequest,
    config: &CliConfig,
    mounted_mcp_servers: &[MountedMcpServer],
) -> Result<(String, McpCapabilityClaims), (StatusCode, Json<ErrorEnvelope>)> {
    let VerifiedMcpAcl {
        role,
        read_only_tools,
        server_ids,
        tool_acl_digest,
    } = compute_and_verify_tool_acl_digest(request, config, mounted_mcp_servers)?;
    let ttl_sec = mcp_capability_token_ttl_sec(request)?;
    let claims = McpCapabilityClaims {
        run_id: request.run_id.clone(),
        workspace_id: request
            .env_context
            .as_ref()
            .and_then(|ctx| ctx.workspace_id.clone()),
        dag_run_id: request
            .env_context
            .as_ref()
            .and_then(|ctx| ctx.dag_run_id.clone()),
        member_id: request
            .env_context
            .as_ref()
            .and_then(|ctx| ctx.dag_member_id.clone()),
        role,
        read_only_tools,
        driver_epoch: request.driver_epoch.unwrap_or(0),
        server_ids,
        tool_acl_digest,
        exp: current_epoch_sec().saturating_add(ttl_sec),
        nonce: Uuid::new_v4().simple().to_string(),
    };
    let token = state
        .mcp_hub()
        .issue_capability_token(&claims)
        .map_err(|err| {
            error_envelope(
                StatusCode::INTERNAL_SERVER_ERROR,
                "MCP_CAPABILITY_ISSUE_FAILED",
                err.to_string(),
            )
        })?;
    Ok((token, claims))
}

fn build_supervision_options(
    state: &RunnerState,
    request: &CliRunRequest,
    mounted_mcp_servers: Vec<MountedMcpServer>,
) -> Result<CliRunSupervisionOptions, (StatusCode, Json<ErrorEnvelope>)> {
    let config = state.cli_config();
    if let Some(env_ctx) = request.env_context.as_ref() {
        let addr = env_ctx
            .orchestration_backend_addr
            .as_deref()
            .and_then(|raw| raw.trim().parse::<SocketAddr>().ok());
        state.mcp_hub().register_run_context(
            request.run_id.clone(),
            request.driver_epoch,
            RunWriteContext {
                workspace_id: env_ctx.workspace_id.clone(),
                dag_run_id: env_ctx.dag_run_id.clone(),
                orchestration_backend_addr: addr,
                bearer_file: env_ctx.bearer_file.clone(),
            },
        );
    }

    let uses_bridge = mounted_mcp_servers.iter().any(|srv| srv.uses_bridge_auth);
    let has_expected_digest = request
        .mcp_mount_policy
        .as_ref()
        .and_then(|policy| policy.tool_acl_digest.as_deref())
        .is_some();
    let (mcp_bridge_token, mcp_session_handle_id, mcp_turn_authorization) = if uses_bridge {
        let (token, claims) =
            build_mcp_bridge_token(state, request, &config, &mounted_mcp_servers)?;
        let turn_authorization = McpTurnAuthorizationContext {
            run_id: claims.run_id.clone(),
            dag_run_id: claims.dag_run_id.clone(),
            member_id: claims.member_id.clone(),
            workspace_id: claims.workspace_id.clone(),
            role: claims.role.clone(),
            read_only_tools: claims.read_only_tools,
            driver_epoch: claims.driver_epoch,
            server_ids: claims.server_ids.clone(),
            tool_acl_digest: claims.tool_acl_digest.clone(),
            server_config_fingerprints: {
                let mut fingerprints: Vec<_> = mounted_mcp_servers
                    .iter()
                    .map(|server| (server.server_id.clone(), server.config_fingerprint.clone()))
                    .collect();
                fingerprints.sort_by(|left, right| left.0.cmp(&right.0));
                fingerprints
            },
            expires_at_epoch_sec: claims.exp,
            nonce: claims.nonce.clone(),
        };
        (
            Some(token),
            Some(claims.nonce.clone()),
            Some(turn_authorization),
        )
    } else {
        if !mounted_mcp_servers.is_empty() && has_expected_digest {
            let _ = compute_and_verify_tool_acl_digest(request, &config, &mounted_mcp_servers)?;
        }
        (None, None, None)
    };

    let first_event_timeout_ms = request.first_event_timeout_ms.or_else(|| {
        Some(compute_dynamic_first_event_timeout_ms(
            request.prompt.len(),
            state.active_runs_count(),
        ))
    });

    Ok(CliRunSupervisionOptions {
        configured_codex: config.codex_path,
        configured_agy: config.agy_path,
        configured_claude: config.claude_path,
        configured_excluded_build_root: config.excluded_build_root.map(PathBuf::from),
        catalog_policy: config.catalog_policy,
        home_override: state.home_override().cloned(),
        runner_instance_id: Some(state.runner_instance_id().to_owned()),
        termination_grace_ms: state.termination_grace_ms(),
        agy_idle_after_response_ms: state.agy_idle_after_response_ms(),
        agy_idle_stall_ms: state.agy_idle_stall_ms(),
        first_event_timeout_ms,
        process_spawned_tx: None,
        mounted_mcp_servers,
        mcp_bridge_token,
        mcp_session_handle_id,
        mcp_turn_authorization,
        mcp_turn_authorization_tx: None,
    })
}

fn is_direct_unpinned_https_mcp(reg: &McpServerRegistration) -> bool {
    reg.pinned_tools.is_empty()
        && matches!(
            &reg.transport,
            McpTransportConfig::StreamableHttp { url }
                if url.trim().get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        )
}

fn build_mounted_mcp_server(state: &RunnerState, reg: &McpServerRegistration) -> MountedMcpServer {
    let (url, uses_bridge_auth) = match &reg.transport {
        McpTransportConfig::StreamableHttp { url } if is_direct_unpinned_https_mcp(reg) => {
            (url.clone(), false)
        }
        McpTransportConfig::Stdio { .. } | McpTransportConfig::StreamableHttp { .. } => {
            (state.mcp_bridge_url(&reg.server_id), true)
        }
    };
    MountedMcpServer {
        server_id: reg.server_id.clone(),
        url,
        access_class: reg.access_class,
        uses_bridge_auth,
        config_fingerprint: reg.config_fingerprint(),
        read_tool_pins: reg
            .pinned_tools
            .iter()
            .filter(|pin| pin.access == McpToolAccess::Read)
            .map(|pin| MountedMcpReadToolPin {
                tool_name: pin.tool_name.clone(),
                input_schema_hash: pin.input_schema_hash.clone(),
            })
            .collect(),
    }
}

fn resolve_mounted_mcp_servers(
    state: &RunnerState,
    request: &CliRunRequest,
    catalog: &[McpServerRegistration],
) -> Result<Vec<MountedMcpServer>, (StatusCode, Json<ErrorEnvelope>)> {
    let require_read_only = request.effective_require_read_only_mcp();
    let workspace_id = request
        .env_context
        .as_ref()
        .and_then(|ctx| ctx.workspace_id.as_deref())
        .map(str::trim)
        .filter(|raw| !raw.is_empty());

    if let Some(policy) = request.mcp_mount_policy.as_ref() {
        if policy.server_ids.is_empty() {
            return Ok(Vec::new());
        }
        let unique_ids: BTreeSet<&str> = policy.server_ids.iter().map(String::as_str).collect();
        let mut mounted = Vec::with_capacity(unique_ids.len());
        for server_id in unique_ids {
            let Some(reg) = find_mcp_registration(catalog, server_id) else {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorEnvelope {
                        code: "INVALID_RUN_REQUEST".to_owned(),
                        message: format!(
                            "mcp_mount_policy references unregistered server_id {server_id:?}"
                        ),
                    }),
                ));
            };
            if !reg.enabled {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorEnvelope {
                        code: "INVALID_RUN_REQUEST".to_owned(),
                        message: format!(
                            "mcp_mount_policy references disabled server_id {server_id:?}"
                        ),
                    }),
                ));
            }
            if matches!(
                &reg.transport,
                McpTransportConfig::StreamableHttp { url }
                    if is_forbidden_gateway_admin_mcp_url(url)
            ) {
                return Err(error_envelope(
                    StatusCode::FORBIDDEN,
                    "FORBIDDEN_MCP_SERVER",
                    format!(
                        "mcp_mount_policy server_id {server_id:?} targets internal gateway control MCP and cannot be mounted inside worker CLIs"
                    ),
                ));
            }
            if !reg.matches_workspace(workspace_id) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorEnvelope {
                        code: "INVALID_RUN_REQUEST".to_owned(),
                        message: format!(
                            "mcp_mount_policy server_id {server_id:?} is out of scope for workspace"
                        ),
                    }),
                ));
            }
            if require_read_only && reg.access_class == McpAccessClass::WriteCapable {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorEnvelope {
                        code: "INVALID_RUN_REQUEST".to_owned(),
                        message: format!(
                            "mcp_mount_policy server_id {server_id:?} is write_capable and rejected for read_only execution"
                        ),
                    }),
                ));
            }
            mounted.push(build_mounted_mcp_server(state, reg));
        }
        return Ok(mounted);
    }

    let Some(ws_id) = workspace_id else {
        return Ok(Vec::new());
    };
    let mut eligible: Vec<&McpServerRegistration> = catalog
        .iter()
        .filter(|reg| {
            reg.enabled
                && reg.matches_workspace(Some(ws_id))
                && (!require_read_only || reg.access_class == McpAccessClass::ReadOnly)
                && !matches!(
                    &reg.transport,
                    McpTransportConfig::StreamableHttp { url }
                        if is_forbidden_gateway_admin_mcp_url(url)
                )
        })
        .collect();
    eligible.sort_by(|left, right| left.server_id.cmp(&right.server_id));
    Ok(eligible
        .into_iter()
        .map(|reg| build_mounted_mcp_server(state, reg))
        .collect())
}

async fn get_mcp_servers(State(state): State<RunnerState>) -> Json<McpServersListResponse> {
    let config = state.cli_config();
    Json(
        state
            .mcp_hub()
            .list_servers(&config.mcp_servers, |id| state.mcp_bridge_url(id)),
    )
}

async fn post_mcp_server_probe(
    State(state): State<RunnerState>,
    Path(server_id): Path<String>,
) -> Result<Json<McpServerProbeResponse>, (StatusCode, Json<ErrorEnvelope>)> {
    validate_mcp_server_id(&server_id).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorEnvelope {
                code: "INVALID_MCP_SERVER_ID".to_owned(),
                message: err.to_string(),
            }),
        )
    })?;
    let config = state.cli_config();
    let Some(registration) = find_mcp_registration(&config.mcp_servers, &server_id).cloned() else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorEnvelope {
                code: "MCP_SERVER_NOT_FOUND".to_owned(),
                message: format!("MCP server {server_id:?} is not registered"),
            }),
        ));
    };
    let runtime = state.mcp_hub_runtime_context(config.excluded_build_root.map(PathBuf::from));
    let response = probe_mcp_server_with_ledger(&state, registration, runtime).await;
    Ok(Json(response))
}

async fn post_mcp_server_diagnostic_probe(
    State(state): State<RunnerState>,
    Path(server_id): Path<String>,
    Query(query): Query<McpDiagnosticProbeQuery>,
    Json(expected): Json<McpServerRegistration>,
) -> Result<Json<McpDiagnosticProbeResponse>, (StatusCode, Json<ErrorEnvelope>)> {
    let (registration, excluded_build_root) =
        resolve_mcp_diagnostic_registration(&state, &server_id, query.workspace_id, expected)?;
    let runtime = state.mcp_hub_runtime_context(excluded_build_root.map(PathBuf::from));
    let response = probe_mcp_server_with_ledger(&state, registration, runtime).await;
    Ok(Json(to_mcp_diagnostic_probe_response(response)))
}

fn resolve_mcp_diagnostic_registration(
    state: &RunnerState,
    server_id: &str,
    workspace_id: Option<Uuid>,
    expected: McpServerRegistration,
) -> Result<(McpServerRegistration, Option<String>), (StatusCode, Json<ErrorEnvelope>)> {
    validate_mcp_server_id(server_id).map_err(|error| {
        error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_MCP_SERVER_ID",
            error.to_string(),
        )
    })?;
    if expected.server_id != server_id {
        return Err(error_envelope(
            StatusCode::BAD_REQUEST,
            "MCP_SERVER_ID_MISMATCH",
            "Diagnostic MCP server ID must match its path",
        ));
    }
    if matches!(&expected.transport, McpTransportConfig::Stdio { env, .. } if !env.is_empty()) {
        return Err(error_envelope(
            StatusCode::BAD_REQUEST,
            "MCP_DIAGNOSTIC_CREDENTIALS_REJECTED",
            "Diagnostic MCP probe does not accept environment values",
        ));
    }
    let mut workspace_ids = BTreeSet::new();
    if expected
        .workspace_ids
        .iter()
        .any(|id| !workspace_ids.insert(id.trim().to_ascii_lowercase()))
    {
        return Err(error_envelope(
            StatusCode::BAD_REQUEST,
            "MCP_DIAGNOSTIC_SCOPE_REJECTED",
            "Diagnostic MCP probe rejects repeated workspace claims",
        ));
    }
    let config = state.cli_config();
    let expected = validate_mcp_server_registrations(
        &[expected],
        config
            .excluded_build_root
            .as_deref()
            .map(std::path::Path::new),
    )
    .map_err(|error| {
        error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_MCP_DIAGNOSTIC_REGISTRATION",
            error.to_string(),
        )
    })?
    .into_iter()
    .next()
    .ok_or_else(|| {
        error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_MCP_DIAGNOSTIC_REGISTRATION",
            "Diagnostic MCP probe requires one registration",
        )
    })?;
    if !expected.enabled {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "MCP_SERVER_DISABLED",
            "Diagnostic MCP probe requires an enabled registration",
        ));
    }
    let Some(registration) = find_mcp_registration(&config.mcp_servers, server_id).cloned() else {
        return Err(error_envelope(
            StatusCode::NOT_FOUND,
            "MCP_SERVER_NOT_FOUND",
            "Diagnostic MCP registration is not present in Runner",
        ));
    };
    let workspace_id = workspace_id.map(|id| id.to_string());
    if !registration.enabled
        || registration != expected
        || !registration.matches_workspace(workspace_id.as_deref())
    {
        return Err(error_envelope(
            StatusCode::CONFLICT,
            "MCP_DIAGNOSTIC_SCOPE_NOT_SYNCED",
            "Diagnostic MCP registration or workspace scope is stale",
        ));
    }
    if matches!(
        &registration.transport,
        McpTransportConfig::StreamableHttp { url } if is_forbidden_gateway_admin_mcp_url(url)
    ) {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "FORBIDDEN_MCP_SERVER",
            "Diagnostic MCP probe excludes the Gateway control server",
        ));
    }
    Ok((registration, config.excluded_build_root))
}

fn to_mcp_diagnostic_probe_response(
    response: McpServerProbeResponse,
) -> McpDiagnosticProbeResponse {
    let status = if response.healthy && response.initialized && response.tools_count.is_some() {
        McpDiagnosticProbeStatus::Ready
    } else if response
        .detail
        .as_deref()
        .is_some_and(|detail| detail.starts_with("auth_pending:"))
    {
        McpDiagnosticProbeStatus::AuthPending
    } else if response.detail.as_deref().is_some_and(|detail| {
        detail.starts_with("unverified: HTTPS")
            || detail.starts_with("unverified: non-loopback HTTP transport was not probed")
            || detail.starts_with("unsupported: MCP URL scheme was not probed")
    }) {
        McpDiagnosticProbeStatus::Unverified
    } else {
        McpDiagnosticProbeStatus::Unavailable
    };
    let tools_count = matches!(status, McpDiagnosticProbeStatus::Ready)
        .then_some(response.tools_count)
        .flatten();
    McpDiagnosticProbeResponse {
        server_id: response.server_id,
        status,
        tools_count,
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FreezeWritesRequest {
    #[serde(default)]
    min_driver_epoch: Option<i64>,
    #[serde(default)]
    expected_driver_epoch: Option<i64>,
}

#[derive(Debug, Serialize)]
struct WriteIntentsListResponse {
    summary: RunWriteFenceSummary,
    intents: Vec<HubWriteIntent>,
}

async fn post_mcp_freeze_writes(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
    body: Option<Json<FreezeWritesRequest>>,
) -> Result<Json<RunWriteFenceSummary>, (StatusCode, Json<ErrorEnvelope>)> {
    validate_route_run_id(&run_id)?;
    let request = body.map(|Json(request)| request).unwrap_or_default();
    if request.expected_driver_epoch.is_some() && request.min_driver_epoch.is_some() {
        return Err(mcp_hub_error_response(&McpHubError::InvalidPayload(
            "min_driver_epoch and expected_driver_epoch cannot be combined".to_owned(),
        )));
    }
    if let Some(expected_epoch) = request.expected_driver_epoch {
        return state
            .mcp_hub()
            .freeze_run_writes_for_epoch(&run_id, expected_epoch)
            .map(Json)
            .map_err(|error| mcp_hub_error_response(&error));
    }
    Ok(Json(
        state
            .mcp_hub()
            .freeze_run_writes(&run_id, request.min_driver_epoch),
    ))
}

async fn get_mcp_write_intents(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
) -> Result<Json<WriteIntentsListResponse>, (StatusCode, Json<ErrorEnvelope>)> {
    validate_route_run_id(&run_id)?;
    let (summary, intents) = state.mcp_hub().list_run_write_intents(&run_id);
    Ok(Json(WriteIntentsListResponse { summary, intents }))
}

async fn post_mcp_bridge(
    State(state): State<RunnerState>,
    Path(server_id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> Result<Response, (StatusCode, Json<ErrorEnvelope>)> {
    let Some(presented) = extract_mcp_bridge_token(&headers) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorEnvelope {
                code: "MCP_BRIDGE_UNAUTHORIZED".to_owned(),
                message: "missing MCP bridge capability bearer token".to_owned(),
            }),
        ));
    };
    validate_mcp_server_id(&server_id).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorEnvelope {
                code: "INVALID_MCP_SERVER_ID".to_owned(),
                message: err.to_string(),
            }),
        )
    })?;
    let handle_claims = state
        .mcp_hub()
        .verify_capability_token(presented, current_epoch_sec())
        .map_err(|err| {
            error_envelope(
                StatusCode::UNAUTHORIZED,
                "MCP_BRIDGE_UNAUTHORIZED",
                err.to_string(),
            )
        })?;
    let session_handle_id = handle_claims.nonce.as_str();
    let Some((claims, active_turn)) = state.mcp_hub().active_turn(session_handle_id) else {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "MCP_TURN_INACTIVE",
            "MCP capability is outside its active CLI turn".to_owned(),
        ));
    };
    if claims.exp < current_epoch_sec() {
        return Err(error_envelope(
            StatusCode::UNAUTHORIZED,
            "MCP_BRIDGE_UNAUTHORIZED",
            "active MCP capability expired".to_owned(),
        ));
    }
    if !claims
        .server_ids
        .iter()
        .any(|allowed| allowed == &server_id)
    {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "MCP_SERVER_NOT_AUTHORIZED",
            format!("capability token does not authorize server_id {server_id:?}"),
        ));
    }
    let config = state.cli_config();
    let registration = verify_bridge_registration(&config, &claims, &server_id)?;
    let idempotency_header = headers
        .get(&IDEMPOTENCY_KEY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let runtime = state.mcp_hub_runtime_context(config.excluded_build_root.map(PathBuf::from));
    match forward_authorized_mcp_bridge_with_ledger(
        &state,
        claims,
        active_turn,
        registration,
        payload,
        idempotency_header,
        runtime,
    )
    .await
    {
        Ok(McpBridgeReply::Json(reply)) => Ok((StatusCode::OK, Json(reply)).into_response()),
        Ok(McpBridgeReply::Accepted) => Ok(StatusCode::ACCEPTED.into_response()),
        Err(err) => Err(mcp_hub_error_response(&err)),
    }
}

fn verify_bridge_registration(
    config: &CliConfig,
    claims: &McpCapabilityClaims,
    server_id: &str,
) -> Result<McpServerRegistration, (StatusCode, Json<ErrorEnvelope>)> {
    let live_digest = compute_mcp_tool_acl_digest(
        &config.mcp_servers,
        &claims.server_ids,
        claims.read_only_tools,
    );
    if live_digest != claims.tool_acl_digest {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "MCP_ACL_DIGEST_MISMATCH",
            "capability token tool_acl_digest no longer matches registered MCP catalog".to_owned(),
        ));
    }
    let Some(registration) = find_mcp_registration(&config.mcp_servers, server_id).cloned() else {
        return Err(error_envelope(
            StatusCode::NOT_FOUND,
            "MCP_SERVER_NOT_FOUND",
            format!("MCP server {server_id:?} is not registered"),
        ));
    };
    if !registration.enabled {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "MCP_SERVER_DISABLED",
            format!("MCP server {server_id:?} is disabled"),
        ));
    }
    if matches!(
        &registration.transport,
        McpTransportConfig::StreamableHttp { url }
            if is_forbidden_gateway_admin_mcp_url(url)
    ) {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "FORBIDDEN_MCP_SERVER",
            format!(
                "MCP server {server_id:?} targets internal gateway control MCP and cannot be bridged"
            ),
        ));
    }
    Ok(registration)
}

fn extract_mcp_bridge_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth_val) = headers.get(header::AUTHORIZATION)
        && let Ok(raw) = auth_val.to_str()
    {
        let trimmed = raw.trim();
        if let Some((scheme, token)) = trimmed.split_once(' ')
            && scheme.eq_ignore_ascii_case("bearer")
        {
            let token = token.trim();
            if !token.is_empty() {
                return Some(token);
            }
        }
    }
    headers
        .get(&MCP_TOKEN_HEADER)
        .and_then(|val| val.to_str().ok())
        .map(str::trim)
        .filter(|val| !val.is_empty())
}

async fn with_warm_ledger<T, F, Fut>(state: &RunnerState, capacity: usize, work: F) -> T
where
    F: FnOnce(Option<mpsc::Sender<WarmLedgerEvent>>) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let (ledger_tx, mut ledger_rx) = mpsc::channel::<WarmLedgerEvent>(capacity);
    let state_for_ledger = state.clone();
    let ledger_task = async move {
        while let Some(event) = ledger_rx.recv().await {
            state_for_ledger.apply_warm_ledger_event(event).await;
        }
    };
    let (result, ()) = tokio::join!(work(Some(ledger_tx)), ledger_task);
    result
}

async fn probe_mcp_server_with_ledger(
    state: &RunnerState,
    registration: McpServerRegistration,
    runtime: crate::mcp_hub::McpHubRuntimeContext,
) -> McpServerProbeResponse {
    let fallback_id = registration.server_id.clone();
    let fallback_access = registration.access_class;
    let fallback_transport = match &registration.transport {
        McpTransportConfig::Stdio { .. } => "stdio",
        McpTransportConfig::StreamableHttp { .. } => "streamable_http",
    }
    .to_owned();
    let (reply_tx, reply_rx) = oneshot::channel();
    let task_state = state.clone();
    // Run on `task_tracker` so an HTTP client disconnect mid-spawn/handshake
    // never drops `LiveStdioMcpChild` on a Tokio worker thread or leaks ledger entries.
    state.task_tracker().spawn(async move {
        let work_state = task_state.clone();
        let response = with_warm_ledger(&task_state, 8, |ledger_tx| async move {
            work_state
                .mcp_hub()
                .probe_server(&registration, &runtime, ledger_tx.as_ref())
                .await
        })
        .await;
        let _ = reply_tx.send(response);
    });
    reply_rx.await.unwrap_or_else(|_| McpServerProbeResponse {
        server_id: fallback_id,
        transport: fallback_transport,
        access_class: fallback_access,
        healthy: false,
        initialized: false,
        pid: None,
        tools_count: None,
        tool_names: Vec::new(),
        tool_schemas: Vec::new(),
        detail: Some("MCP probe task ended unexpectedly".to_owned()),
    })
}

async fn forward_authorized_mcp_bridge_with_ledger(
    state: &RunnerState,
    claims: McpCapabilityClaims,
    active_turn: Arc<heterarchy_runner_core::McpTurnActivationState>,
    registration: McpServerRegistration,
    payload: serde_json::Value,
    idempotency_header: Option<String>,
    runtime: crate::mcp_hub::McpHubRuntimeContext,
) -> Result<McpBridgeReply, McpHubError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let task_state = state.clone();
    // Run on `task_tracker` so an HTTP client disconnect mid-spawn/handshake
    // completes or drains cleanly off-worker and emits `WarmLedgerEvent::Drained`.
    state.task_tracker().spawn(async move {
        let work_state = task_state.clone();
        let reply = with_warm_ledger(&task_state, 8, |ledger_tx| async move {
            work_state
                .mcp_hub()
                .forward_active_json_rpc(
                    &claims,
                    &registration,
                    payload,
                    idempotency_header.as_deref(),
                    &runtime,
                    ledger_tx.as_ref(),
                    active_turn,
                )
                .await
        })
        .await;
        let _ = reply_tx.send(reply);
    });
    reply_rx.await.unwrap_or(Err(McpHubError::ShuttingDown))
}

fn mcp_hub_error_response(error: &McpHubError) -> (StatusCode, Json<ErrorEnvelope>) {
    let (status, code) = match error {
        McpHubError::ShuttingDown => (StatusCode::SERVICE_UNAVAILABLE, "MCP_HUB_SHUTTING_DOWN"),
        McpHubError::InvalidPayload(_) => (StatusCode::BAD_REQUEST, "INVALID_MCP_PAYLOAD"),
        McpHubError::ServerDisabled { .. } => (StatusCode::FORBIDDEN, "MCP_SERVER_DISABLED"),
        McpHubError::ForbiddenUpstream { .. } => (StatusCode::FORBIDDEN, "FORBIDDEN_MCP_SERVER"),
        McpHubError::TlsNotSupported { .. } => {
            (StatusCode::NOT_IMPLEMENTED, "MCP_UPSTREAM_TLS_UNSUPPORTED")
        }
        McpHubError::UpstreamError { .. } => (StatusCode::BAD_GATEWAY, "MCP_BRIDGE_UPSTREAM_ERROR"),
        McpHubError::Timeout { .. } => (StatusCode::GATEWAY_TIMEOUT, "MCP_BRIDGE_TIMEOUT"),
        McpHubError::ToolDenied(_) => (StatusCode::FORBIDDEN, "MCP_TOOL_DENIED"),
        McpHubError::ToolSchemaMismatch { .. } => {
            (StatusCode::FORBIDDEN, "MCP_TOOL_SCHEMA_MISMATCH")
        }
        McpHubError::WriteFrozen { .. } => (StatusCode::CONFLICT, "MCP_WRITE_FROZEN"),
        McpHubError::RunIndeterminate { .. } => (StatusCode::CONFLICT, "MCP_RUN_INDETERMINATE"),
        McpHubError::StaleDriverEpoch { .. } => (StatusCode::CONFLICT, "MCP_STALE_DRIVER_EPOCH"),
        McpHubError::InactiveTurn => (StatusCode::FORBIDDEN, "MCP_TURN_INACTIVE"),
        McpHubError::DuplicateWriteIntent { .. } => {
            (StatusCode::CONFLICT, "MCP_DUPLICATE_WRITE_INTENT")
        }
        McpHubError::WriteLedgerUnavailable(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "MCP_WRITE_LEDGER_UNAVAILABLE",
        ),
        McpHubError::SpawnFailed { .. }
        | McpHubError::HandshakeFailed { .. }
        | McpHubError::BrokenPipe { .. }
        | McpHubError::LineTooLarge { .. } => {
            (StatusCode::BAD_GATEWAY, "MCP_BRIDGE_UPSTREAM_ERROR")
        }
    };
    (
        status,
        Json(ErrorEnvelope {
            code: code.to_owned(),
            message: error.to_string(),
        }),
    )
}

fn pre_dispatch_run_response(
    request: &CliRunRequest,
    execution_status: ExecutionStatus,
    error_code: CliErrorCode,
    diagnostic: String,
) -> CliRunResponse {
    CliRunResponse {
        run_id: request.run_id.clone(),
        provider: request.provider,
        model_id: request.model_id.clone(),
        effect: request.effect.clone(),
        workspace_bound: request.workspace_path.is_some(),
        execution_status,
        process_reclamation: ProcessReclamationOutcome::NotStarted,
        error_code: Some(error_code),
        rate_limit: None,
        diagnostic: Some(diagnostic),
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
    }
}

fn busy_run_response(request: &CliRunRequest, detail: Option<&str>) -> CliRunResponse {
    pre_dispatch_run_response(
        request,
        ExecutionStatus::Unavailable,
        CliErrorCode::CliBusy,
        detail
            .unwrap_or("All CLI execution slots are busy")
            .to_owned(),
    )
}

fn cancelled_pre_dispatch_response(request: &CliRunRequest) -> CliRunResponse {
    pre_dispatch_run_response(
        request,
        ExecutionStatus::Failed,
        CliErrorCode::CliCancelled,
        "CLI run was cancelled while awaiting execution slot".to_owned(),
    )
}

fn build_sse_response<S>(stream: S) -> Response
where
    S: Stream<Item = Result<Event, Infallible>> + Send + 'static,
{
    let sse = Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(SSE_KEEPALIVE_INTERVAL)
            .text("keepalive"),
    );
    let mut response = sse.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    response
}

struct StreamDropGuard {
    cancel_token: CancellationToken,
    cancel_on_disconnect: bool,
    completed: bool,
}

impl Drop for StreamDropGuard {
    fn drop(&mut self) {
        if self.cancel_on_disconnect && !self.completed {
            self.cancel_token.cancel();
        }
    }
}

struct ReplaySseStream {
    journal: Arc<RunStreamJournal>,
    watch_stream: WatchStream<u64>,
    include_started: bool,
    sent_started: bool,
    cursor_seq: u64,
    final_sent: bool,
    drop_guard: Option<StreamDropGuard>,
}

impl Stream for ReplaySseStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.final_sent {
            return Poll::Ready(None);
        }

        loop {
            let this = self.as_mut().get_mut();
            match this.journal.poll_next_frame(
                &mut this.sent_started,
                this.include_started,
                &mut this.cursor_seq,
            ) {
                ReplayStep::Started(started) => {
                    return Poll::Ready(Some(Ok(encode_json_sse_event("started", &started, None))));
                }
                ReplayStep::Live(live) => {
                    let event_id = live.sequence.to_string();
                    return Poll::Ready(Some(Ok(encode_json_sse_event(
                        "cli_event",
                        &live,
                        Some(&event_id),
                    ))));
                }
                ReplayStep::Final(final_resp) => {
                    this.final_sent = true;
                    if let Some(guard) = this.drop_guard.as_mut() {
                        guard.completed = true;
                    }
                    return Poll::Ready(Some(Ok(encode_json_sse_event(
                        "final",
                        &*final_resp,
                        None,
                    ))));
                }
                ReplayStep::Closed => {
                    this.final_sent = true;
                    if let Some(guard) = this.drop_guard.as_mut() {
                        guard.completed = true;
                    }
                    return Poll::Ready(None);
                }
                ReplayStep::Pending => match Pin::new(&mut this.watch_stream).poll_next(cx) {
                    Poll::Ready(Some(_)) => {}
                    Poll::Ready(None) => {
                        this.final_sent = true;
                        if let Some(guard) = this.drop_guard.as_mut() {
                            guard.completed = true;
                        }
                        return Poll::Ready(None);
                    }
                    Poll::Pending => return Poll::Pending,
                },
            }
        }
    }
}

struct SingleFinalSseStream {
    final_resp: Option<CliRunResponse>,
}

impl Stream for SingleFinalSseStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.final_resp.take() {
            Some(resp) => Poll::Ready(Some(Ok(encode_json_sse_event("final", &resp, None)))),
            None => Poll::Ready(None),
        }
    }
}

fn encode_json_sse_event<T: serde::Serialize>(
    event_name: &str,
    payload: &T,
    event_id: Option<&str>,
) -> Event {
    let base = match event_id {
        Some(id) => Event::default().id(id).event(event_name),
        None => Event::default().event(event_name),
    };
    match base.json_data(payload) {
        Ok(event) => event,
        Err(err) => Event::default()
            .event(event_name)
            .data(format!("{{\"serialization_error\":{:?}}}", err.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounted_codex_approval_pins_keep_only_registered_reads_and_hashes()
    -> Result<(), Box<dyn std::error::Error>> {
        let config = crate::state::RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 1)?;
        let state = RunnerState::new(&config)?;
        let registration = McpServerRegistration {
            server_id: "scope-probe-ro".to_owned(),
            transport: McpTransportConfig::Stdio {
                command: "/bin/true".to_owned(),
                args: Vec::new(),
                env: std::collections::BTreeMap::new(),
            },
            access_class: McpAccessClass::ReadOnly,
            enabled: true,
            scope: heterarchy_runner_core::McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: vec![
                heterarchy_runner_core::PinnedMcpTool {
                    tool_name: "scope.probe/read\"quoted".to_owned(),
                    input_schema_hash: "a".repeat(64),
                    access: McpToolAccess::Read,
                },
                heterarchy_runner_core::PinnedMcpTool {
                    tool_name: "write_tool".to_owned(),
                    input_schema_hash: "b".repeat(64),
                    access: McpToolAccess::Write,
                },
            ],
        };

        let mounted = build_mounted_mcp_server(&state, &registration);
        assert_eq!(mounted.read_tool_pins.len(), 1);
        assert_eq!(
            mounted.read_tool_pins[0],
            MountedMcpReadToolPin {
                tool_name: "scope.probe/read\"quoted".to_owned(),
                input_schema_hash: "a".repeat(64),
            }
        );
        assert!(mounted.uses_bridge_auth);
        Ok(())
    }

    #[test]
    fn bounded_mcp_turn_tokens_get_headroom_and_unbounded_sentinel_remains_capped()
    -> Result<(), Box<dyn std::error::Error>> {
        let bounded: CliRunRequest = serde_json::from_value(serde_json::json!({
            "run_id": "bounded-token-budget",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "bounded",
            "session_key": "warm",
            "timeout_ms": 3_600_000
        }))?;
        assert_eq!(mcp_capability_token_ttl_sec(&bounded).ok(), Some(3_720));

        let unbounded: CliRunRequest = serde_json::from_value(serde_json::json!({
            "run_id": "unbounded-token-budget",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "unbounded",
            "session_key": "warm",
            "timeout_ms": UNBOUNDED_EXECUTION_TIMEOUT_MS
        }))?;
        assert_eq!(mcp_capability_token_ttl_sec(&unbounded).ok(), Some(86_400));

        let too_long: CliRunRequest = serde_json::from_value(serde_json::json!({
            "run_id": "bounded-token-overflow",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "too long",
            "session_key": "warm",
            "timeout_ms": MAX_WARM_SESSION_TTL_MS - 1
        }))?;
        assert!(mcp_capability_token_ttl_sec(&too_long).is_err());
        Ok(())
    }
}
