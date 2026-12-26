//! MCP catalog listing, probing, write fences, and the authenticated bridge into the hub.

use std::collections::BTreeSet;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderName};
use axum::response::{IntoResponse, Response};
use heterarchy_runner_core::{
    CliConfig, DriverEpoch, McpServerProbeResponse, McpServerRegistration, McpServersListResponse,
    McpTransportConfig, ProcessLedgerSink, compute_mcp_tool_acl_digest, validate_mcp_server_id,
    validate_mcp_server_registrations,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::{RouteError, error_envelope, load_cli_config, run_blocking, validate_route_run_id};
use crate::mcp_hub::{
    ActiveMcpCall, FreezeWritesCommand, McpBridgeReply, McpHubError, RunnerMcpHub,
    called_tool_name, find_mcp_registration, unhealthy_probe,
};
use crate::mcp_security::{
    HubWriteIntent, McpCapabilityClaims, RunWriteFenceSummary, current_epoch_sec,
};
use crate::state::RunnerState;

const MCP_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-runner-mcp-token");
const IDEMPOTENCY_KEY_HEADER: HeaderName = HeaderName::from_static("idempotency-key");
const LEDGER_EVENT_CAPACITY: usize = 16;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct McpDiagnosticProbeQuery {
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
pub(super) struct McpDiagnosticProbeResponse {
    server_id: String,
    status: McpDiagnosticProbeStatus,
    tools_count: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FreezeWritesRequest {
    #[serde(default)]
    min_driver_epoch: Option<i64>,
    #[serde(default)]
    expected_driver_epoch: Option<i64>,
}

#[derive(Debug, Serialize)]
pub(super) struct WriteIntentsListResponse {
    summary: RunWriteFenceSummary,
    intents: Vec<HubWriteIntent>,
}

fn validate_route_server_id(server_id: &str) -> Result<(), RouteError> {
    validate_mcp_server_id(server_id).map_err(|err| {
        error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_MCP_SERVER_ID",
            err.to_string(),
        )
    })
}

fn find_registration(
    config: &CliConfig,
    server_id: &str,
) -> Result<McpServerRegistration, RouteError> {
    find_mcp_registration(&config.mcp_servers, server_id)
        .cloned()
        .ok_or_else(|| {
            error_envelope(
                StatusCode::NOT_FOUND,
                "MCP_SERVER_NOT_FOUND",
                format!("MCP server {server_id:?} is not registered"),
            )
        })
}

pub(super) async fn get_mcp_servers(
    State(state): State<RunnerState>,
) -> Result<Json<McpServersListResponse>, RouteError> {
    let config = load_cli_config(&state)?;
    Ok(Json(
        state
            .mcp_hub()
            .list_servers(&config.mcp_servers, |id| state.mcp_bridge_url(id)),
    ))
}

pub(super) async fn post_mcp_server_probe(
    State(state): State<RunnerState>,
    Path(server_id): Path<String>,
) -> Result<Json<McpServerProbeResponse>, RouteError> {
    validate_route_server_id(&server_id)?;
    let config = load_cli_config(&state)?;
    let registration = find_registration(&config, &server_id)?;
    Ok(Json(
        probe_registration(&state, registration, config.excluded_build_root).await,
    ))
}

pub(super) async fn post_mcp_server_diagnostic_probe(
    State(state): State<RunnerState>,
    Path(server_id): Path<String>,
    Query(query): Query<McpDiagnosticProbeQuery>,
    Json(expected): Json<McpServerRegistration>,
) -> Result<Json<McpDiagnosticProbeResponse>, RouteError> {
    let config_state = state.clone();
    let (registration, excluded_build_root) = run_blocking(move || {
        resolve_mcp_diagnostic_registration(&config_state, &server_id, query.workspace_id, expected)
    })
    .await??;
    let response = probe_registration(&state, registration, excluded_build_root).await;
    Ok(Json(to_mcp_diagnostic_probe_response(response)))
}

fn resolve_mcp_diagnostic_registration(
    state: &RunnerState,
    server_id: &str,
    workspace_id: Option<Uuid>,
    expected: McpServerRegistration,
) -> Result<(McpServerRegistration, Option<String>), RouteError> {
    validate_route_server_id(server_id)?;
    let rejected =
        |code: &str, message: String| error_envelope(StatusCode::BAD_REQUEST, code, message);
    if expected.server_id != server_id {
        return Err(rejected(
            "MCP_SERVER_ID_MISMATCH",
            "Diagnostic MCP server ID must match its path".to_owned(),
        ));
    }
    if matches!(&expected.transport, McpTransportConfig::Stdio { env, .. } if !env.is_empty()) {
        return Err(rejected(
            "MCP_DIAGNOSTIC_CREDENTIALS_REJECTED",
            "Diagnostic MCP probe does not accept environment values".to_owned(),
        ));
    }
    let mut workspace_ids = BTreeSet::new();
    if !expected
        .workspace_ids
        .iter()
        .all(|id| workspace_ids.insert(id.trim().to_ascii_lowercase()))
    {
        return Err(rejected(
            "MCP_DIAGNOSTIC_SCOPE_REJECTED",
            "Diagnostic MCP probe rejects repeated workspace claims".to_owned(),
        ));
    }
    let config = load_cli_config(state)?;
    let excluded_root = config.excluded_build_root.as_deref().map(FsPath::new);
    let expected = validate_mcp_server_registrations(&[expected], excluded_root)
        .map_err(|error| rejected("INVALID_MCP_DIAGNOSTIC_REGISTRATION", error.to_string()))?;
    if expected.iter().any(|expected| !expected.enabled) {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "MCP_SERVER_DISABLED",
            "Diagnostic MCP probe requires an enabled registration",
        ));
    }
    let registration = find_registration(&config, server_id)?;
    let workspace_id = workspace_id.map(|id| id.to_string());
    if !registration.enabled
        || expected != std::slice::from_ref(&registration)
        || !registration.matches_workspace(workspace_id.as_deref())
    {
        return Err(error_envelope(
            StatusCode::CONFLICT,
            "MCP_DIAGNOSTIC_SCOPE_NOT_SYNCED",
            "Diagnostic MCP registration or workspace scope is stale",
        ));
    }
    if registration.targets_gateway_admin() {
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
    let detail = response.detail.as_deref().unwrap_or_default();
    let status = if response.healthy && response.initialized && response.tools_count.is_some() {
        McpDiagnosticProbeStatus::Ready
    } else if detail.starts_with("auth_pending:") {
        McpDiagnosticProbeStatus::AuthPending
    } else if [
        "unverified: HTTPS",
        "unverified: non-loopback HTTP transport was not probed",
        "unsupported: MCP URL scheme was not probed",
    ]
    .iter()
    .any(|prefix| detail.starts_with(prefix))
    {
        McpDiagnosticProbeStatus::Unverified
    } else {
        McpDiagnosticProbeStatus::Unavailable
    };
    McpDiagnosticProbeResponse {
        server_id: response.server_id,
        status,
        tools_count: response
            .tools_count
            .filter(|_| matches!(status, McpDiagnosticProbeStatus::Ready)),
    }
}

fn invalid_payload(message: String) -> RouteError {
    mcp_hub_error_response(&McpHubError::InvalidPayload(message))
}

pub(super) async fn post_mcp_freeze_writes(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
    body: Option<Json<FreezeWritesRequest>>,
) -> Result<Json<RunWriteFenceSummary>, RouteError> {
    validate_route_run_id(&run_id)?;
    let request = body.map(|Json(request)| request).unwrap_or_default();
    let positive = |field: &str, raw: i64| {
        DriverEpoch::new(raw).ok_or_else(|| invalid_payload(format!("{field} must be positive")))
    };
    let command = match (request.expected_driver_epoch, request.min_driver_epoch) {
        (Some(_), Some(_)) => {
            return Err(invalid_payload(
                "min_driver_epoch and expected_driver_epoch cannot be combined".to_owned(),
            ));
        }
        (Some(expected), None) => FreezeWritesCommand::AdvanceEpochFence {
            expected_driver_epoch: positive("expected_driver_epoch", expected)?,
        },
        (None, min) => FreezeWritesCommand::OperatorFreeze {
            min_driver_epoch: min
                .map(|min| positive("min_driver_epoch", min))
                .transpose()?,
        },
    };
    state
        .mcp_hub()
        .apply_freeze_command(&run_id, command)
        .map(Json)
        .map_err(|error| mcp_hub_error_response(&error))
}

pub(super) async fn get_mcp_write_intents(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
) -> Result<Json<WriteIntentsListResponse>, RouteError> {
    validate_route_run_id(&run_id)?;
    let (summary, intents) = state
        .mcp_hub()
        .list_run_write_intents(&run_id)
        .map_err(|error| mcp_hub_error_response(&error))?;
    Ok(Json(WriteIntentsListResponse { summary, intents }))
}

pub(super) async fn post_mcp_bridge(
    State(state): State<RunnerState>,
    Path(server_id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> Result<Response, RouteError> {
    let unauthorized = |message: String| {
        error_envelope(StatusCode::UNAUTHORIZED, "MCP_BRIDGE_UNAUTHORIZED", message)
    };
    let presented = extract_mcp_bridge_token(&headers)
        .ok_or_else(|| unauthorized("missing MCP bridge capability bearer token".to_owned()))?;
    validate_route_server_id(&server_id)?;
    let hub = state.mcp_hub();
    let handle = hub
        .verify_capability_token(presented, current_epoch_sec())
        .map_err(|err| unauthorized(err.to_string()))?;
    // A warm session keeps its first token, so the live turn's claims decide, not the token's.
    let Some((claims, active_turn)) = hub.active_turn(&handle.nonce) else {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "MCP_TURN_INACTIVE",
            "MCP capability is outside its active CLI turn",
        ));
    };
    let config = load_cli_config(&state)?;
    let registration = if claims.exp < current_epoch_sec() {
        Err(unauthorized("active MCP capability expired".to_owned()))
    } else {
        verify_bridge_registration(&config, &claims, &server_id)
    }
    .inspect_err(|(_, body)| {
        if let Some(tool_name) = called_tool_name(&payload) {
            hub.record_run_mcp_tool_call(
                &claims.nonce,
                &server_id,
                tool_name,
                "denied",
                Some(body.message.clone()),
            );
        }
    })?;
    let idempotency_header = headers
        .get(&IDEMPOTENCY_KEY_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let runtime = state.mcp_hub_runtime_context(config.excluded_build_root.map(PathBuf::from));
    let reply = run_tracked_with_ledger(&state, |hub, ledger_sink| async move {
        let call = ActiveMcpCall {
            claims: &claims,
            registration: &registration,
            idempotency_header: idempotency_header.as_deref(),
            runtime: &runtime,
            ledger_sink: &ledger_sink,
            active_turn: &active_turn,
        };
        hub.forward_active_json_rpc(call, &payload).await
    })
    .await
    .unwrap_or(Err(McpHubError::ShuttingDown));
    match reply {
        Ok(McpBridgeReply::Json(reply)) => Ok(Json(reply).into_response()),
        Ok(McpBridgeReply::Accepted) => Ok(StatusCode::ACCEPTED.into_response()),
        Err(err) => Err(mcp_hub_error_response(&err)),
    }
}

fn verify_bridge_registration(
    config: &CliConfig,
    claims: &McpCapabilityClaims,
    server_id: &str,
) -> Result<McpServerRegistration, RouteError> {
    if !claims.server_ids.iter().any(|allowed| allowed == server_id) {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "MCP_SERVER_NOT_AUTHORIZED",
            format!("capability token does not authorize server_id {server_id:?}"),
        ));
    }
    let live_digest = compute_mcp_tool_acl_digest(
        &config.mcp_servers,
        &claims.server_ids,
        claims.read_only_tools,
    );
    if live_digest != claims.tool_acl_digest {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "MCP_ACL_DIGEST_MISMATCH",
            "capability token tool_acl_digest no longer matches registered MCP catalog",
        ));
    }
    let registration = find_registration(config, server_id)?;
    if !registration.enabled {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "MCP_SERVER_DISABLED",
            format!("MCP server {server_id:?} is disabled"),
        ));
    }
    if registration.targets_gateway_admin() {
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

/// Prefer `Authorization: Bearer`, falling back to the header used by CLIs that reserve it.
fn extract_mcp_bridge_token(headers: &HeaderMap) -> Option<&str> {
    let header = |name: &HeaderName| Some(headers.get(name)?.to_str().ok()?.trim());
    header(&header::AUTHORIZATION)
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
        .filter(|token| !token.is_empty())
        .or_else(|| header(&MCP_TOKEN_HEADER).filter(|token| !token.is_empty()))
}

/// Run `work` while applying the process ledger events it emits.
pub(super) async fn with_warm_ledger<T, Fut>(
    state: &RunnerState,
    work: impl FnOnce(ProcessLedgerSink) -> Fut,
) -> T
where
    Fut: Future<Output = T>,
{
    let (ledger_tx, mut ledger_rx) = mpsc::channel(LEDGER_EVENT_CAPACITY);
    let apply_events = async {
        while let Some(event) = ledger_rx.recv().await {
            state.apply_warm_ledger_event(event).await;
        }
    };
    let (result, ()) = tokio::join!(work(ProcessLedgerSink::Tracked(ledger_tx)), apply_events);
    result
}

/// Finish hub work on a tracked task even when the HTTP caller disconnects, so a shared child is
/// never abandoned mid-exchange. Returns `None` if the task died.
async fn run_tracked_with_ledger<T, Fut>(
    state: &RunnerState,
    work: impl FnOnce(Arc<RunnerMcpHub>, ProcessLedgerSink) -> Fut + Send + 'static,
) -> Option<T>
where
    T: Send + 'static,
    Fut: Future<Output = T> + Send,
{
    state
        .finish_on_tracked_task(|state| async move {
            let hub = Arc::clone(state.mcp_hub());
            with_warm_ledger(&state, |ledger_sink| work(hub, ledger_sink)).await
        })
        .await
}

async fn probe_registration(
    state: &RunnerState,
    registration: McpServerRegistration,
    excluded_build_root: Option<String>,
) -> McpServerProbeResponse {
    let task_died = unhealthy_probe(
        &registration,
        Some("MCP probe task ended unexpectedly".to_owned()),
    );
    let runtime = state.mcp_hub_runtime_context(excluded_build_root.map(PathBuf::from));
    run_tracked_with_ledger(state, |hub, ledger_sink| async move {
        hub.probe_server(&registration, &runtime, &ledger_sink)
            .await
    })
    .await
    .unwrap_or(task_died)
}

pub(super) fn mcp_hub_error_response(error: &McpHubError) -> RouteError {
    let (status, code) = match error {
        McpHubError::ShuttingDown => (StatusCode::SERVICE_UNAVAILABLE, "MCP_HUB_SHUTTING_DOWN"),
        McpHubError::InvalidPayload(_) => (StatusCode::BAD_REQUEST, "INVALID_MCP_PAYLOAD"),
        McpHubError::ServerDisabled { .. } => (StatusCode::FORBIDDEN, "MCP_SERVER_DISABLED"),
        McpHubError::ForbiddenUpstream { .. } => (StatusCode::FORBIDDEN, "FORBIDDEN_MCP_SERVER"),
        McpHubError::TlsNotSupported { .. } => {
            (StatusCode::NOT_IMPLEMENTED, "MCP_UPSTREAM_TLS_UNSUPPORTED")
        }
        McpHubError::UpstreamError { .. }
        | McpHubError::SpawnFailed { .. }
        | McpHubError::HandshakeFailed { .. }
        | McpHubError::BrokenPipe { .. }
        | McpHubError::LineTooLarge { .. } => {
            (StatusCode::BAD_GATEWAY, "MCP_BRIDGE_UPSTREAM_ERROR")
        }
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
    };
    error_envelope(status, code, error.to_string())
}
