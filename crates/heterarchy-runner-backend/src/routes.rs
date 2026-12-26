//! Axum HTTP and native SSE route adapters for `heterarchy-runner`.

mod cli_config;
mod mcp;
mod runs;

#[cfg(test)]
mod tests;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderName};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use heterarchy_runner_core::{
    ErrorEnvelope, HealthResponse, is_canonical_loopback_host, parse_authority_host_port,
    validate_run_id,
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

pub use self::cli_config::CliPathQuery;

const CONFIG_BODY_LIMIT_BYTES: usize = 64 * 1024;
const RUN_BODY_LIMIT_BYTES: usize = 1536 * 1024;
const MCP_BRIDGE_BODY_LIMIT_BYTES: usize = 2 * 1024 * 1024;
const SEC_FETCH_SITE_HEADER: HeaderName = HeaderName::from_static("sec-fetch-site");
const SEC_FETCH_MODE_HEADER: HeaderName = HeaderName::from_static("sec-fetch-mode");
const SEC_FETCH_DEST_HEADER: HeaderName = HeaderName::from_static("sec-fetch-dest");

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
        return error_envelope(
            StatusCode::FORBIDDEN,
            "BROWSER_ORIGIN_REJECTED",
            "Browser origin and Fetch metadata headers are rejected",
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

pub(super) type RouteError = (StatusCode, Json<ErrorEnvelope>);

fn state_unavailable_error(error: &BackendError) -> RouteError {
    error_envelope(
        StatusCode::SERVICE_UNAVAILABLE,
        "STATE_UNAVAILABLE",
        error.to_string(),
    )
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
