//! MCP catalog listing, probing, capability issuance, mount policy, write fences, and bridge routes.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderName};
use axum::response::{IntoResponse, Response};
use heterarchy_runner_core::{
    CapabilityScope, CliConfig, CliRunRequest, DEFAULT_WARM_SESSION_IDLE_TTL_MS, DriverEpoch,
    EffectiveMcpIsolation, ErrorEnvelope, MAX_WARM_SESSION_TTL_MS, McpAccessClass, McpAccessPolicy,
    McpServerProbeResponse, McpServerRegistration, McpServerSelection, McpServersListResponse,
    McpToolAccess, McpTransportConfig, McpTurnActivationState, McpTurnAuthorizationContext,
    MountedMcpReadToolPin, MountedMcpServer, ProcessLedgerSink, UNBOUNDED_EXECUTION_TIMEOUT_MS,
    ValidatedEnvContext, ValidatedMcpMountPolicy, WarmLedgerEvent, compute_mcp_tool_acl_digest,
    is_forbidden_gateway_admin_mcp_url, is_read_only_role, validate_mcp_server_id,
    validate_mcp_server_registrations,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use super::{error_envelope, state_unavailable_error, validate_route_run_id};
use crate::mcp_hub::{
    FreezeWritesCommand, McpBridgeReply, McpHubError, McpHubRuntimeContext,
    extract_tools_call_name_hint, find_mcp_registration,
};
use crate::mcp_security::{
    HubWriteIntent, McpCapabilityClaims, RunWriteFenceSummary, current_epoch_sec,
};
use crate::state::RunnerState;

const MCP_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-runner-mcp-token");
const IDEMPOTENCY_KEY_HEADER: HeaderName = HeaderName::from_static("idempotency-key");
const MCP_CAPABILITY_TURN_HEADROOM_MS: u64 = 120_000;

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

#[derive(Debug, Clone)]
pub(super) struct VerifiedMcpAcl {
    pub(super) role: String,
    pub(super) read_only_tools: bool,
    pub(super) server_ids: Vec<String>,
    pub(super) tool_acl_digest: String,
}

impl VerifiedMcpAcl {
    #[must_use]
    pub(super) fn to_effective_isolation(&self) -> EffectiveMcpIsolation {
        EffectiveMcpIsolation {
            role: self.role.clone(),
            tool_acl_digest: self.tool_acl_digest.clone(),
            read_only_tools: self.read_only_tools,
        }
    }
}

pub(super) fn lower_mcp_mount_policy(
    request: &CliRunRequest,
) -> Result<Option<ValidatedMcpMountPolicy>, (StatusCode, Json<ErrorEnvelope>)> {
    let Some(policy) = request.mcp_mount_policy.as_ref() else {
        return Ok(None);
    };
    if policy.scope_auto && !policy.server_ids.is_empty() {
        return Err(error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_RUN_REQUEST",
            "mcp_mount_policy.scope_auto cannot be combined with explicit server_ids",
        ));
    }
    let selection = if policy.scope_auto {
        McpServerSelection::AutoScoped
    } else {
        McpServerSelection::Explicit(policy.server_ids.clone())
    };
    let require_ro = request.effective_require_read_only_mcp();
    let trimmed_role = policy
        .role
        .as_deref()
        .map(str::trim)
        .filter(|role| !role.is_empty());
    let access_policy = if require_ro || trimmed_role.is_some_and(is_read_only_role) {
        McpAccessPolicy::ReadOnly
    } else {
        McpAccessPolicy::AllowWrite {
            role: trimmed_role.unwrap_or("worker").to_owned(),
        }
    };
    Ok(Some(ValidatedMcpMountPolicy {
        selection,
        access_policy,
        expected_tool_acl_digest: policy.tool_acl_digest.clone(),
    }))
}

pub(super) fn compute_and_verify_tool_acl_digest(
    request: &CliRunRequest,
    validated_policy: Option<&ValidatedMcpMountPolicy>,
    config: &CliConfig,
    mounted_mcp_servers: &[MountedMcpServer],
) -> Result<VerifiedMcpAcl, (StatusCode, Json<ErrorEnvelope>)> {
    let require_ro = request.effective_require_read_only_mcp();
    let role = request
        .mcp_mount_policy
        .as_ref()
        .and_then(|policy| policy.role.as_deref())
        .map(str::trim)
        .filter(|role| !role.is_empty())
        .map_or_else(
            || {
                if require_ro {
                    "read_only".to_owned()
                } else {
                    "worker".to_owned()
                }
            },
            str::to_owned,
        );
    let read_only_tools = validated_policy.map_or_else(
        || require_ro || is_read_only_role(&role),
        |policy| policy.access_policy.is_read_only(),
    );
    let mut server_ids: Vec<String> = mounted_mcp_servers
        .iter()
        .map(|srv| srv.server_id.clone())
        .collect();
    server_ids.sort();
    server_ids.dedup();
    let tool_acl_digest =
        compute_mcp_tool_acl_digest(&config.mcp_servers, &server_ids, read_only_tools);
    if let Some(expected_digest) =
        validated_policy.and_then(|policy| policy.expected_tool_acl_digest.as_deref())
        && !expected_digest.eq_ignore_ascii_case(&tool_acl_digest)
    {
        return Err(error_envelope(
            StatusCode::CONFLICT,
            "MCP_ACL_DIGEST_MISMATCH",
            "mcp_mount_policy.tool_acl_digest does not match registered MCP catalog",
        ));
    }
    Ok(VerifiedMcpAcl {
        role,
        read_only_tools,
        server_ids,
        tool_acl_digest,
    })
}

pub(super) fn mcp_capability_token_ttl_sec(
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
            "execution timeout leaves insufficient MCP capability lifetime headroom",
        ));
    }
    let (minimum_ttl_ms, keep_alive_ms) = if request.session_key.is_some() {
        (3_600_000, request.keep_alive_ttl_ms.unwrap_or(0))
    } else {
        (DEFAULT_WARM_SESSION_IDLE_TTL_MS, 0)
    };
    let ttl_ms = keep_alive_ms
        .max(turn_ttl_ms)
        .max(minimum_ttl_ms)
        .min(MAX_WARM_SESSION_TTL_MS);
    Ok((ttl_ms / 1_000).clamp(60, MAX_WARM_SESSION_TTL_MS / 1_000))
}

pub(super) struct BridgeTokenGrant {
    pub(super) token: String,
    pub(super) session_handle_id: String,
    pub(super) turn_authorization: McpTurnAuthorizationContext,
}

pub(super) fn build_mcp_bridge_token(
    state: &RunnerState,
    request: &CliRunRequest,
    validated_ctx: &ValidatedEnvContext,
    driver_epoch: Option<DriverEpoch>,
    verified_acl: &VerifiedMcpAcl,
    mounted_mcp_servers: &[MountedMcpServer],
) -> Result<BridgeTokenGrant, (StatusCode, Json<ErrorEnvelope>)> {
    let ttl_sec = mcp_capability_token_ttl_sec(request)?;
    let scope = if let Some(dag_run_id) = validated_ctx.dag_run_id.as_ref() {
        let Some(workspace_id) = validated_ctx.workspace_id.as_ref() else {
            return Err(error_envelope(
                StatusCode::BAD_REQUEST,
                "INVALID_RUN_REQUEST",
                "bridged DAG MCP runs require env_context.workspace_id",
            ));
        };
        let Some(epoch) = driver_epoch else {
            return Err(error_envelope(
                StatusCode::BAD_REQUEST,
                "INVALID_RUN_REQUEST",
                "bridged DAG MCP runs require driver_epoch >= 1",
            ));
        };
        CapabilityScope::Dag {
            workspace_id: workspace_id.clone(),
            dag_run_id: dag_run_id.clone(),
            member_id: validated_ctx.dag_member_id.clone(),
            driver_epoch: epoch,
        }
    } else {
        CapabilityScope::Interactive {
            workspace_id: validated_ctx.workspace_id.clone(),
            driver_epoch,
        }
    };
    let claims = McpCapabilityClaims {
        run_id: request.run_id.clone(),
        scope: scope.clone(),
        role: verified_acl.role.clone(),
        read_only_tools: verified_acl.read_only_tools,
        server_ids: verified_acl.server_ids.clone(),
        tool_acl_digest: verified_acl.tool_acl_digest.clone(),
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
    let mut fingerprints: Vec<_> = mounted_mcp_servers
        .iter()
        .map(|server| (server.server_id.clone(), server.config_fingerprint.clone()))
        .collect();
    fingerprints.sort_by(|left, right| left.0.cmp(&right.0));
    let turn_authorization = McpTurnAuthorizationContext {
        run_id: claims.run_id.clone(),
        scope,
        role: claims.role.clone(),
        read_only_tools: claims.read_only_tools,
        server_ids: claims.server_ids.clone(),
        tool_acl_digest: claims.tool_acl_digest.clone(),
        server_config_fingerprints: fingerprints,
        expires_at_epoch_sec: claims.exp,
        nonce: claims.nonce.clone(),
    };
    Ok(BridgeTokenGrant {
        token,
        session_handle_id: claims.nonce,
        turn_authorization,
    })
}

fn is_mcp_server_mountable(reg: &McpServerRegistration, require_read_only: bool) -> bool {
    if !reg.enabled {
        return false;
    }
    if matches!(
        &reg.transport,
        McpTransportConfig::StreamableHttp { url }
            if is_forbidden_gateway_admin_mcp_url(url)
    ) {
        return false;
    }
    !require_read_only
        || reg.access_class == McpAccessClass::ReadOnly
        || (reg.is_bridged_transport() && reg.has_read_pin())
}

fn build_mounted_mcp_server(state: &RunnerState, reg: &McpServerRegistration) -> MountedMcpServer {
    let (url, uses_bridge_auth) = match &reg.transport {
        McpTransportConfig::StreamableHttp { url } if reg.is_https_transport() => {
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

pub(super) fn resolve_mounted_mcp_servers(
    state: &RunnerState,
    validated_policy: Option<&ValidatedMcpMountPolicy>,
    workspace_id: Option<&str>,
    catalog: &[McpServerRegistration],
) -> Result<Vec<MountedMcpServer>, (StatusCode, Json<ErrorEnvelope>)> {
    let Some(policy) = validated_policy else {
        // Fail closed: omitting mcp_mount_policy always mounts zero MCP servers.
        return Ok(Vec::new());
    };
    let require_read_only = policy.access_policy.is_read_only();
    let workspace_id = workspace_id.map(str::trim).filter(|raw| !raw.is_empty());

    let explicit_ids = match &policy.selection {
        McpServerSelection::AutoScoped => {
            let mut eligible: Vec<&McpServerRegistration> = catalog
                .iter()
                .filter(|reg| {
                    reg.matches_workspace(workspace_id)
                        && is_mcp_server_mountable(reg, require_read_only)
                })
                .collect();
            eligible.sort_by(|left, right| left.server_id.cmp(&right.server_id));
            return Ok(eligible
                .into_iter()
                .map(|reg| build_mounted_mcp_server(state, reg))
                .collect());
        }
        McpServerSelection::Explicit(ids) => ids,
    };
    if explicit_ids.is_empty() {
        return Ok(Vec::new());
    }
    let unique_ids: BTreeSet<&str> = explicit_ids.iter().map(String::as_str).collect();
    let mut mounted = Vec::with_capacity(unique_ids.len());
    for server_id in unique_ids {
        let Some(reg) = find_mcp_registration(catalog, server_id) else {
            return Err(error_envelope(
                StatusCode::BAD_REQUEST,
                "INVALID_RUN_REQUEST",
                format!("mcp_mount_policy references unregistered server_id {server_id:?}"),
            ));
        };
        if !reg.enabled {
            return Err(error_envelope(
                StatusCode::BAD_REQUEST,
                "INVALID_RUN_REQUEST",
                format!("mcp_mount_policy references disabled server_id {server_id:?}"),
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
            return Err(error_envelope(
                StatusCode::BAD_REQUEST,
                "INVALID_RUN_REQUEST",
                format!("mcp_mount_policy server_id {server_id:?} is out of scope for workspace"),
            ));
        }
        if require_read_only && !is_mcp_server_mountable(reg, true) {
            return Err(error_envelope(
                StatusCode::BAD_REQUEST,
                "INVALID_RUN_REQUEST",
                format!(
                    "mcp_mount_policy server_id {server_id:?} is write_capable without bridged READ pins and rejected for read_only execution"
                ),
            ));
        }
        mounted.push(build_mounted_mcp_server(state, reg));
    }
    Ok(mounted)
}

pub(super) async fn get_mcp_servers(
    State(state): State<RunnerState>,
) -> Result<Json<McpServersListResponse>, (StatusCode, Json<ErrorEnvelope>)> {
    let config = state
        .cli_config()
        .map_err(|err| state_unavailable_error(&err))?;
    Ok(Json(
        state
            .mcp_hub()
            .list_servers(&config.mcp_servers, |id| state.mcp_bridge_url(id)),
    ))
}

pub(super) async fn post_mcp_server_probe(
    State(state): State<RunnerState>,
    Path(server_id): Path<String>,
) -> Result<Json<McpServerProbeResponse>, (StatusCode, Json<ErrorEnvelope>)> {
    validate_mcp_server_id(&server_id).map_err(|err| {
        error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_MCP_SERVER_ID",
            err.to_string(),
        )
    })?;
    let config = state
        .cli_config()
        .map_err(|err| state_unavailable_error(&err))?;
    let Some(registration) = find_mcp_registration(&config.mcp_servers, &server_id).cloned() else {
        return Err(error_envelope(
            StatusCode::NOT_FOUND,
            "MCP_SERVER_NOT_FOUND",
            format!("MCP server {server_id:?} is not registered"),
        ));
    };
    let runtime = state.mcp_hub_runtime_context(config.excluded_build_root.map(PathBuf::from));
    let response = probe_mcp_server_with_ledger(&state, registration, runtime).await;
    Ok(Json(response))
}

pub(super) async fn post_mcp_server_diagnostic_probe(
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
    let config = state
        .cli_config()
        .map_err(|err| state_unavailable_error(&err))?;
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

pub(super) async fn post_mcp_freeze_writes(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
    body: Option<Json<FreezeWritesRequest>>,
) -> Result<Json<RunWriteFenceSummary>, (StatusCode, Json<ErrorEnvelope>)> {
    validate_route_run_id(&run_id)?;
    let request = body.map(|Json(request)| request).unwrap_or_default();
    let command = match (request.expected_driver_epoch, request.min_driver_epoch) {
        (Some(_), Some(_)) => {
            return Err(mcp_hub_error_response(&McpHubError::InvalidPayload(
                "min_driver_epoch and expected_driver_epoch cannot be combined".to_owned(),
            )));
        }
        (Some(raw_expected), None) => {
            let expected_driver_epoch = DriverEpoch::new(raw_expected).ok_or_else(|| {
                mcp_hub_error_response(&McpHubError::InvalidPayload(
                    "expected_driver_epoch must be positive".to_owned(),
                ))
            })?;
            FreezeWritesCommand::AdvanceEpochFence {
                expected_driver_epoch,
            }
        }
        (None, Some(raw_min)) => {
            let min_driver_epoch = DriverEpoch::new(raw_min).ok_or_else(|| {
                mcp_hub_error_response(&McpHubError::InvalidPayload(
                    "min_driver_epoch must be positive".to_owned(),
                ))
            })?;
            FreezeWritesCommand::OperatorFreeze {
                min_driver_epoch: Some(min_driver_epoch),
            }
        }
        (None, None) => FreezeWritesCommand::OperatorFreeze {
            min_driver_epoch: None,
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
) -> Result<Json<WriteIntentsListResponse>, (StatusCode, Json<ErrorEnvelope>)> {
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
) -> Result<Response, (StatusCode, Json<ErrorEnvelope>)> {
    let Some(presented) = extract_mcp_bridge_token(&headers) else {
        return Err(error_envelope(
            StatusCode::UNAUTHORIZED,
            "MCP_BRIDGE_UNAUTHORIZED",
            "missing MCP bridge capability bearer token",
        ));
    };
    validate_mcp_server_id(&server_id).map_err(|err| {
        error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_MCP_SERVER_ID",
            err.to_string(),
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
            "MCP capability is outside its active CLI turn",
        ));
    };
    let called_tool = extract_tools_call_name_hint(&payload);
    let record_pre_forward_denial = |err: &(StatusCode, Json<ErrorEnvelope>)| {
        if let Some(tool_name) = called_tool.as_deref() {
            state.mcp_hub().record_run_mcp_tool_call(
                &claims.nonce,
                &server_id,
                tool_name,
                "denied",
                Some(err.1.0.message.clone()),
            );
        }
    };
    if claims.exp < current_epoch_sec() {
        let err = error_envelope(
            StatusCode::UNAUTHORIZED,
            "MCP_BRIDGE_UNAUTHORIZED",
            "active MCP capability expired",
        );
        record_pre_forward_denial(&err);
        return Err(err);
    }
    if !claims
        .server_ids
        .iter()
        .any(|allowed| allowed == &server_id)
    {
        let err = error_envelope(
            StatusCode::FORBIDDEN,
            "MCP_SERVER_NOT_AUTHORIZED",
            format!("capability token does not authorize server_id {server_id:?}"),
        );
        record_pre_forward_denial(&err);
        return Err(err);
    }
    let config = state
        .cli_config()
        .map_err(|err| state_unavailable_error(&err))?;
    let registration = match verify_bridge_registration(&config, &claims, &server_id) {
        Ok(reg) => reg,
        Err(err) => {
            record_pre_forward_denial(&err);
            return Err(err);
        }
    };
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
            "capability token tool_acl_digest no longer matches registered MCP catalog",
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

pub(super) async fn with_warm_ledger<T, F, Fut>(state: &RunnerState, capacity: usize, work: F) -> T
where
    F: FnOnce(ProcessLedgerSink) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let (ledger_tx, mut ledger_rx) = mpsc::channel::<WarmLedgerEvent>(capacity);
    let state_for_ledger = state.clone();
    let ledger_task = async move {
        while let Some(event) = ledger_rx.recv().await {
            state_for_ledger.apply_warm_ledger_event(event).await;
        }
    };
    let (result, ()) = tokio::join!(work(ProcessLedgerSink::Tracked(ledger_tx)), ledger_task);
    result
}

async fn probe_mcp_server_with_ledger(
    state: &RunnerState,
    registration: McpServerRegistration,
    runtime: McpHubRuntimeContext,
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
    state.task_tracker().spawn(async move {
        let work_state = task_state.clone();
        let response = with_warm_ledger(&task_state, 8, |ledger_sink| async move {
            work_state
                .mcp_hub()
                .probe_server(&registration, &runtime, &ledger_sink)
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
    active_turn: Arc<McpTurnActivationState>,
    registration: McpServerRegistration,
    payload: serde_json::Value,
    idempotency_header: Option<String>,
    runtime: McpHubRuntimeContext,
) -> Result<McpBridgeReply, McpHubError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let task_state = state.clone();
    state.task_tracker().spawn(async move {
        let work_state = task_state.clone();
        let reply = with_warm_ledger(&task_state, 8, |ledger_sink| async move {
            work_state
                .mcp_hub()
                .forward_active_json_rpc(
                    &claims,
                    &registration,
                    payload,
                    idempotency_header.as_deref(),
                    &runtime,
                    &ledger_sink,
                    active_turn,
                )
                .await
        })
        .await;
        let _ = reply_tx.send(reply);
    });
    reply_rx.await.unwrap_or(Err(McpHubError::ShuttingDown))
}

pub(super) fn mcp_hub_error_response(error: &McpHubError) -> (StatusCode, Json<ErrorEnvelope>) {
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
