//! Axum HTTP and native SSE route adapters for `heterarchy-runner`.

use std::convert::Infallible;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderName, HeaderValue};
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
    CliRunSupervisionOptions, CliSettingsResponse, ErrorEnvelope, ExecutionStatus, HealthResponse,
    LIVE_EVENT_CHANNEL_CAPACITY, StreamOutboundEvent, inspect_cli_settings_with_excluded,
    is_excluded_build_path, parse_excluded_build_root, supervise_cli_run,
    validate_cli_executable_path_with_excluded, validate_codex_executable_path_with_excluded,
    validate_run_request_with_excluded,
};
use serde::Deserialize;
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::state::{ActiveRunGuard, ProtectedRunRegistrationError, RunnerState};

const CONFIG_BODY_LIMIT_BYTES: usize = 64 * 1024;
const RUN_BODY_LIMIT_BYTES: usize = 1536 * 1024;
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const SEC_FETCH_SITE_HEADER: HeaderName = HeaderName::from_static("sec-fetch-site");
const SEC_FETCH_MODE_HEADER: HeaderName = HeaderName::from_static("sec-fetch-mode");
const SEC_FETCH_DEST_HEADER: HeaderName = HeaderName::from_static("sec-fetch-dest");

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

/// Construct the complete Axum router with bounded body limits and shared state.
pub fn build_router(state: RunnerState) -> Router {
    let config_routes = Router::new()
        .route("/v1/cli/config", get(get_cli_config).put(put_cli_config))
        .layer(DefaultBodyLimit::max(CONFIG_BODY_LIMIT_BYTES));

    let run_routes = Router::new()
        .route("/v1/runs", post(post_runs))
        .route("/v1/runs/stream", post(post_runs_stream))
        .layer(DefaultBodyLimit::max(RUN_BODY_LIMIT_BYTES));

    Router::new()
        .route("/healthz", get(get_healthz))
        .route("/v1/cli/settings", get(get_cli_settings))
        .route("/v1/cli/quotas", get(get_cli_quotas))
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
        if let Some(first_host) = host_iter.next()
            && (host_iter.next().is_some()
                || first_host
                    .to_str()
                    .ok()
                    .is_none_or(|raw| !is_loopback_host_header(raw)))
        {
            return (
                StatusCode::FORBIDDEN,
                Json(ErrorEnvelope {
                    code: "NON_LOOPBACK_HOST_REJECTED".to_owned(),
                    message: "Non-loopback Host header rejected".to_owned(),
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

    host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost")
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
    Json(state.cli_config())
}

async fn put_cli_config(
    State(state): State<RunnerState>,
    Json(payload): Json<CliConfig>,
) -> Result<Json<CliConfig>, (StatusCode, Json<ErrorEnvelope>)> {
    let validated = tokio::task::spawn_blocking(move || validate_cli_config_payload(payload))
        .await
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorEnvelope {
                    code: "INTERNAL_ERROR".to_owned(),
                    message: format!("path validation join error: {err}"),
                }),
            )
        })?
        .map_err(|message| {
            (
                StatusCode::BAD_REQUEST,
                Json(ErrorEnvelope {
                    code: "INVALID_CLI_PATH".to_owned(),
                    message,
                }),
            )
        })?;

    state.set_cli_config(validated.clone());
    tracing::info!(
        codex_configured = validated.codex_path.is_some(),
        agy_configured = validated.agy_path.is_some(),
        claude_configured = validated.claude_path.is_some(),
        excluded_build_root_configured = validated.excluded_build_root.is_some(),
        "updated CLI executable configuration"
    );
    Ok(Json(validated))
}

fn validate_cli_config_payload(payload: CliConfig) -> Result<CliConfig, String> {
    let excluded_root_path = match payload.excluded_build_root {
        Some(raw) => parse_excluded_build_root(&raw).map_err(|err| err.to_string())?,
        None => None,
    };
    let codex_path = match payload.codex_path {
        Some(raw) => {
            let valid =
                validate_codex_executable_path_with_excluded(&raw, excluded_root_path.as_deref())
                    .map_err(|err| err.to_string())?;
            Some(valid.to_string_lossy().into_owned())
        }
        None => None,
    };
    let agy_path = match payload.agy_path {
        Some(raw) => {
            let valid =
                validate_cli_executable_path_with_excluded(&raw, excluded_root_path.as_deref())
                    .map_err(|err| err.to_string())?;
            Some(valid.to_string_lossy().into_owned())
        }
        None => None,
    };
    let claude_path = match payload.claude_path {
        Some(raw) => {
            let valid =
                validate_cli_executable_path_with_excluded(&raw, excluded_root_path.as_deref())
                    .map_err(|err| err.to_string())?;
            Some(valid.to_string_lossy().into_owned())
        }
        None => None,
    };
    Ok(CliConfig {
        codex_path,
        agy_path,
        claude_path,
        excluded_build_root: excluded_root_path.map(|path| path.to_string_lossy().into_owned()),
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
    Query(query): Query<CliPathQuery>,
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
    let quotas = state
        .quota_prober()
        .probe_quotas_with_excluded(
            guarded_query_codex.as_deref(),
            guarded_query_agy.as_deref(),
            guarded_query_claude.as_deref(),
            guarded_cfg_codex,
            guarded_cfg_agy,
            guarded_cfg_claude,
            excluded_root,
        )
        .await;
    Json(quotas)
}

enum RunAdmission {
    Busy(CliRunResponse),
    Admitted {
        validated_ctx: ValidatedEnvContext,
        protected: bool,
        permit: OwnedSemaphorePermit,
        cancel_token: CancellationToken,
        active_guard: ActiveRunGuard,
    },
}

fn admit_run_request(
    state: &RunnerState,
    request: &CliRunRequest,
) -> Result<RunAdmission, (StatusCode, Json<ErrorEnvelope>)> {
    let configured_excluded_root = state.cli_config().excluded_build_root.map(PathBuf::from);
    let validated_ctx =
        validate_run_request_with_excluded(request, configured_excluded_root.as_deref()).map_err(
            |err| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorEnvelope {
                        code: "INVALID_RUN_REQUEST".to_owned(),
                        message: err.to_string(),
                    }),
                )
            },
        )?;

    validate_request_runner_instance(state, request)?;

    let protected = request.target_runner_instance_id.is_some();
    let permit = state.semaphore().try_acquire_owned().ok();
    if !protected && permit.is_none() {
        return Ok(RunAdmission::Busy(busy_run_response(request)));
    }
    let (cancel_token, active_guard) = if protected {
        match state.register_protected_run(&request.run_id) {
            Ok(registered) => registered,
            Err(error) => return Err(protected_registration_error(error)),
        }
    } else {
        state.register_active_run(&request.run_id).map_err(|_| {
            (
                StatusCode::CONFLICT,
                Json(ErrorEnvelope {
                    code: "DUPLICATE_RUN_ID".to_owned(),
                    message: format!("run_id {:?} is already active", request.run_id),
                }),
            )
        })?
    };

    let Some(permit) = permit else {
        let busy = busy_run_response(request);
        if protected {
            state.complete_protected_run(&busy);
            drop(active_guard);
        }
        return Ok(RunAdmission::Busy(busy));
    };

    Ok(RunAdmission::Admitted {
        validated_ctx,
        protected,
        permit,
        cancel_token,
        active_guard,
    })
}

async fn post_runs(
    State(state): State<RunnerState>,
    Json(request): Json<CliRunRequest>,
) -> Result<Json<CliRunResponse>, (StatusCode, Json<ErrorEnvelope>)> {
    let (validated_ctx, protected, permit, cancel_token, active_guard) =
        match admit_run_request(&state, &request)? {
            RunAdmission::Busy(busy) => return Ok(Json(busy)),
            RunAdmission::Admitted {
                validated_ctx,
                protected,
                permit,
                cancel_token,
                active_guard,
            } => (validated_ctx, protected, permit, cancel_token, active_guard),
        };

    let options = build_supervision_options(&state);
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
    let response = if protected {
        let state_for_task = state.clone();
        let (response_tx, response_rx) = oneshot::channel();
        state.task_tracker().spawn(async move {
            let _permit = permit;
            let _active_guard = active_guard;
            let response = Box::pin(supervise_cli_run(
                request,
                validated_ctx,
                options,
                cancel_token,
                None,
            ))
            .await;
            state_for_task.complete_protected_run(&response);
            let _ = response_tx.send(response);
        });
        response_rx.await.map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorEnvelope {
                    code: "PROTECTED_RUN_UNCONFIRMED".to_owned(),
                    message: "protected CLI task ended without a terminal response".to_owned(),
                }),
            )
        })?
    } else {
        let response = Box::pin(supervise_cli_run(
            request,
            validated_ctx,
            options,
            cancel_token,
            None,
        ))
        .await;
        drop(active_guard);
        drop(permit);
        response
    };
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
    let (validated_ctx, protected, permit, cancel_token, active_guard) =
        match admit_run_request(&state, &request)? {
            RunAdmission::Busy(busy) => {
                return Ok(build_sse_response(SingleFinalSseStream {
                    final_resp: Some(busy),
                }));
            }
            RunAdmission::Admitted {
                validated_ctx,
                protected,
                permit,
                cancel_token,
                active_guard,
            } => (validated_ctx, protected, permit, cancel_token, active_guard),
        };

    let options = build_supervision_options(&state);
    let (live_tx, live_rx) = mpsc::channel(LIVE_EVENT_CHANNEL_CAPACITY);
    let (final_tx, final_rx) = oneshot::channel();
    let cancel_for_task = cancel_token.clone();
    let state_for_task = state.clone();
    state.task_tracker().spawn(async move {
        let _permit = permit;
        let _active_guard = active_guard;
        tracing::info!(
            run_id = %request.run_id,
            provider = %request.provider,
            model_id = %request.model_id,
            effect = %request.effect,
            approval_mode = ?request.approval_mode,
            workspace_bound = request.workspace_path.is_some(),
            web_search = request.enable_web_search,
            mode = "sse",
            "starting CLI stream run"
        );
        let response = Box::pin(supervise_cli_run(
            request,
            validated_ctx,
            options,
            cancel_for_task,
            Some(live_tx),
        ))
        .await;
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
        let _ = final_tx.send(response);
    });

    let stream = SseRunStream {
        live_rx,
        final_rx,
        live_closed: false,
        final_sent: false,
        drop_guard: StreamDropGuard {
            cancel_token,
            completed: false,
        },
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
    validate_run_id(&run_id).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorEnvelope {
                code: "INVALID_RUN_ID".to_owned(),
                message: error.to_string(),
            }),
        )
    })?;
    validate_protected_binding(&state, &binding)?;
    Ok(Json(state.cancel_or_fence_protected_run(&run_id)))
}

async fn get_protected_run_receipt(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
    Query(query): Query<ProtectedRunReceiptQuery>,
) -> Result<Json<ProtectedRunReceipt>, (StatusCode, Json<ErrorEnvelope>)> {
    validate_run_id(&run_id).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorEnvelope {
                code: "INVALID_RUN_ID".to_owned(),
                message: error.to_string(),
            }),
        )
    })?;
    let binding = ProtectedRunBinding {
        target_runner_instance_id: query.target_runner_instance_id.ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                Json(ErrorEnvelope {
                    code: "MISSING_RUNNER_INSTANCE_ID".to_owned(),
                    message: "target_runner_instance_id is required".to_owned(),
                }),
            )
        })?,
    };
    validate_protected_binding(&state, &binding)?;
    Ok(Json(state.protected_run_receipt(&run_id)))
}

fn validate_request_runner_instance(
    state: &RunnerState,
    request: &CliRunRequest,
) -> Result<(), (StatusCode, Json<ErrorEnvelope>)> {
    let Some(target) = request.target_runner_instance_id.as_deref() else {
        return Ok(());
    };
    validate_runner_instance_id(target).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorEnvelope {
                code: "INVALID_RUNNER_INSTANCE_ID".to_owned(),
                message: error.to_string(),
            }),
        )
    })?;
    if target != state.runner_instance_id() {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorEnvelope {
                code: "RUNNER_INSTANCE_MISMATCH".to_owned(),
                message: "target_runner_instance_id does not match this Runner process".to_owned(),
            }),
        ));
    }
    Ok(())
}

fn validate_protected_binding(
    state: &RunnerState,
    binding: &ProtectedRunBinding,
) -> Result<(), (StatusCode, Json<ErrorEnvelope>)> {
    validate_runner_instance_id(&binding.target_runner_instance_id).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorEnvelope {
                code: "INVALID_RUNNER_INSTANCE_ID".to_owned(),
                message: error.to_string(),
            }),
        )
    })?;
    if binding.target_runner_instance_id != state.runner_instance_id() {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorEnvelope {
                code: "RUNNER_INSTANCE_MISMATCH".to_owned(),
                message: "target_runner_instance_id does not match this Runner process".to_owned(),
            }),
        ));
    }
    Ok(())
}

fn protected_registration_error(
    error: ProtectedRunRegistrationError,
) -> (StatusCode, Json<ErrorEnvelope>) {
    let (status, code) = match error {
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

fn build_supervision_options(state: &RunnerState) -> CliRunSupervisionOptions {
    let config = state.cli_config();
    CliRunSupervisionOptions {
        configured_codex: config.codex_path,
        configured_agy: config.agy_path,
        configured_claude: config.claude_path,
        configured_excluded_build_root: config.excluded_build_root.map(PathBuf::from),
        home_override: state.home_override().cloned(),
        runner_instance_id: Some(state.runner_instance_id().to_owned()),
        termination_grace_ms: state.termination_grace_ms(),
        agy_idle_after_response_ms: state.agy_idle_after_response_ms(),
        agy_idle_stall_ms: state.agy_idle_stall_ms(),
    }
}

fn busy_run_response(request: &CliRunRequest) -> CliRunResponse {
    CliRunResponse {
        run_id: request.run_id.clone(),
        provider: request.provider,
        model_id: request.model_id.clone(),
        effect: request.effect.clone(),
        workspace_bound: request.workspace_path.is_some(),
        execution_status: ExecutionStatus::Unavailable,
        process_reclamation: ProcessReclamationOutcome::NotStarted,
        error_code: Some(CliErrorCode::CliBusy),
        diagnostic: Some("All CLI execution slots are busy".to_owned()),
        exit_code: None,
        reply: None,
        reasoning_summary: None,
        events: Vec::new(),
        pid: None,
        pgid: None,
        boot_id: None,
        process_start_time: None,
        stdout_truncated: false,
        stderr_truncated: false,
        latency_ms: 0,
    }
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
    completed: bool,
}

impl Drop for StreamDropGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.cancel_token.cancel();
        }
    }
}

struct SseRunStream {
    live_rx: mpsc::Receiver<StreamOutboundEvent>,
    final_rx: oneshot::Receiver<CliRunResponse>,
    live_closed: bool,
    final_sent: bool,
    drop_guard: StreamDropGuard,
}

impl Stream for SseRunStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.final_sent {
            return Poll::Ready(None);
        }

        if !self.live_closed {
            match self.live_rx.poll_recv(cx) {
                Poll::Ready(Some(StreamOutboundEvent::Started(started))) => {
                    return Poll::Ready(Some(Ok(encode_json_sse_event("started", &started))));
                }
                Poll::Ready(Some(StreamOutboundEvent::Live(live))) => {
                    return Poll::Ready(Some(Ok(encode_json_sse_event("cli_event", &live))));
                }
                Poll::Ready(None) => {
                    self.live_closed = true;
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        match Pin::new(&mut self.final_rx).poll(cx) {
            Poll::Ready(Ok(final_resp)) => {
                self.final_sent = true;
                self.drop_guard.completed = true;
                Poll::Ready(Some(Ok(encode_json_sse_event("final", &final_resp))))
            }
            Poll::Ready(Err(_)) => {
                self.final_sent = true;
                self.drop_guard.completed = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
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
            Some(resp) => Poll::Ready(Some(Ok(encode_json_sse_event("final", &resp)))),
            None => Poll::Ready(None),
        }
    }
}

fn encode_json_sse_event<T: serde::Serialize>(event_name: &str, payload: &T) -> Event {
    match Event::default().event(event_name).json_data(payload) {
        Ok(event) => event,
        Err(err) => Event::default()
            .event(event_name)
            .data(format!("{{\"serialization_error\":{:?}}}", err.to_string())),
    }
}
