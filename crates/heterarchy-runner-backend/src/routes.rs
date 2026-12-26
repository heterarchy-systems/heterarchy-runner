//! Axum HTTP and native SSE route adapters for `heterarchy-runner`.

mod cli_config;
mod mcp;
mod runs;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderName};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use heterarchy_runner_core::{
    CliConfig, ErrorEnvelope, HealthResponse, is_canonical_loopback_host,
    parse_authority_host_port, validate_run_id,
};

use self::cli_config::{get_cli_config, get_cli_quotas, get_cli_settings, put_cli_config};
use self::mcp::{
    get_mcp_servers, get_mcp_write_intents, post_mcp_bridge, post_mcp_freeze_writes,
    post_mcp_server_diagnostic_probe, post_mcp_server_probe,
};
use self::runs::{
    get_protected_run_receipt, get_run_stream_replay, post_cancel_run, post_protected_cancel_run,
    post_runs, post_runs_stream,
};
use crate::state::{BackendError, RunnerState};

const CONFIG_BODY_LIMIT_BYTES: usize = 64 * 1024;
const RUN_BODY_LIMIT_BYTES: usize = 1536 * 1024;
const MCP_BRIDGE_BODY_LIMIT_BYTES: usize = 2 * 1024 * 1024;
/// Headers only a browser sends; no Runner client is a web page.
const BROWSER_HEADERS: [HeaderName; 4] = [
    header::ORIGIN,
    HeaderName::from_static("sec-fetch-site"),
    HeaderName::from_static("sec-fetch-mode"),
    HeaderName::from_static("sec-fetch-dest"),
];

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
    if BROWSER_HEADERS
        .iter()
        .any(|name| headers.contains_key(name))
    {
        return error_envelope(
            StatusCode::FORBIDDEN,
            "BROWSER_ORIGIN_REJECTED",
            "Browser origin and Fetch metadata headers are rejected",
        )
        .into_response();
    }
    if !state.allow_non_loopback() {
        let mut hosts = headers.get_all(header::HOST).iter();
        let is_single_loopback_host = hosts
            .next()
            .is_some_and(|host| host.to_str().is_ok_and(is_loopback_host_header))
            && hosts.next().is_none();
        if !is_single_loopback_host {
            return error_envelope(
                StatusCode::FORBIDDEN,
                "NON_LOOPBACK_HOST_REJECTED",
                "Missing, duplicate, or non-loopback Host header rejected",
            )
            .into_response();
        }
    }
    next.run(request).await
}

fn is_loopback_host_header(raw: &str) -> bool {
    parse_authority_host_port(raw).is_some_and(|(host, _)| is_canonical_loopback_host(host))
}

async fn get_healthz(State(state): State<RunnerState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "alive".to_owned(),
        service: "heterarchy-runner".to_owned(),
        boot_id: state.boot_id().to_owned(),
        runner_instance_id: state.runner_instance_id().to_owned(),
        active_runs: state.active_runs_count(),
        max_concurrent_runs: state.max_concurrent_runs(),
        state_mode: state.state_mode(),
        receipt_recovery_blocked: state.receipt_recovery_blocked(),
    })
}

type RouteError = (StatusCode, Json<ErrorEnvelope>);

fn state_unavailable_error(error: &BackendError) -> RouteError {
    error_envelope(
        StatusCode::SERVICE_UNAVAILABLE,
        "STATE_UNAVAILABLE",
        error.to_string(),
    )
}

fn error_envelope(status: StatusCode, code: &str, message: impl Into<String>) -> RouteError {
    (
        status,
        Json(ErrorEnvelope {
            code: code.to_owned(),
            message: message.into(),
        }),
    )
}

fn invalid_run_request(message: impl Into<String>) -> RouteError {
    error_envelope(StatusCode::BAD_REQUEST, "INVALID_RUN_REQUEST", message)
}

/// Run a handler's filesystem work off the async runtime threads.
async fn run_blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, RouteError> {
    tokio::task::spawn_blocking(work).await.map_err(|err| {
        error_envelope(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            format!("blocking request task failed: {err}"),
        )
    })
}

fn load_cli_config(state: &RunnerState) -> Result<CliConfig, RouteError> {
    state
        .cli_config()
        .map_err(|err| state_unavailable_error(&err))
}

fn validate_route_run_id(run_id: &str) -> Result<(), RouteError> {
    validate_run_id(run_id).map_err(|error| {
        error_envelope(StatusCode::BAD_REQUEST, "INVALID_RUN_ID", error.to_string())
    })
}
