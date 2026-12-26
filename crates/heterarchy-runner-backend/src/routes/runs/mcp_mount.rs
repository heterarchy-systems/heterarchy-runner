//! Resolve the MCP servers, permissions, and bridge capability one admitted run may use.

use std::collections::BTreeSet;

use axum::http::StatusCode;
use heterarchy_runner_core::{
    CapabilityScope, CliConfig, CliRunRequest, DEFAULT_WARM_SESSION_IDLE_TTL_MS,
    EffectiveMcpIsolation, MAX_WARM_SESSION_TTL_MS, McpAccessClass, McpServerRegistration,
    McpToolAccess, McpTransportConfig, McpTurnAuthorizationContext, MountedMcpReadToolPin,
    MountedMcpServer, UNBOUNDED_EXECUTION_TIMEOUT_MS, compute_mcp_tool_acl_digest,
    is_read_only_role,
};
use uuid::Uuid;

use crate::mcp_hub::find_mcp_registration;
use crate::mcp_security::{McpCapabilityClaims, current_epoch_sec};
use crate::routes::{RouteError, error_envelope, invalid_run_request};
use crate::state::RunnerState;

const MCP_CAPABILITY_TURN_HEADROOM_MS: u64 = 120_000;
const MIN_WARM_CAPABILITY_TTL_MS: u64 = 3_600_000;

/// MCP servers mounted for one run, sorted by ID, and the verified policy applied to them.
pub(super) struct McpMount {
    pub(super) servers: Vec<MountedMcpServer>,
    pub(super) isolation: EffectiveMcpIsolation,
}

impl McpMount {
    /// Lower the request's mount policy against the live catalog. No policy mounts nothing.
    pub(super) fn resolve(
        state: &RunnerState,
        request: &CliRunRequest,
        workspace_id: Option<&str>,
        config: &CliConfig,
    ) -> Result<Self, RouteError> {
        let policy = request.mcp_mount_policy.as_ref();
        if policy.is_some_and(|policy| policy.scope_auto && !policy.server_ids.is_empty()) {
            return Err(invalid_run_request(
                "mcp_mount_policy.scope_auto cannot be combined with explicit server_ids",
            ));
        }
        let require_read_only = request.effective_require_read_only_mcp();
        let role = policy
            .and_then(|policy| policy.role.as_deref())
            .map(str::trim)
            .filter(|role| !role.is_empty())
            .unwrap_or(if require_read_only {
                "read_only"
            } else {
                "worker"
            });
        let read_only_tools = require_read_only || is_read_only_role(role);

        let catalog = &config.mcp_servers;
        let registrations = match policy {
            None => Vec::new(),
            Some(policy) if policy.scope_auto => {
                let mut eligible: Vec<_> = catalog
                    .iter()
                    .filter(|registration| {
                        registration.enabled
                            && !registration.targets_gateway_admin()
                            && registration.matches_workspace(workspace_id)
                            && (!read_only_tools || is_read_only_mountable(registration))
                    })
                    .collect();
                eligible.sort_by(|left, right| left.server_id.cmp(&right.server_id));
                eligible
            }
            Some(policy) => policy
                .server_ids
                .iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(|id| resolve_explicit_server(catalog, id, workspace_id, read_only_tools))
                .collect::<Result<_, _>>()?,
        };
        let servers: Vec<_> = registrations
            .into_iter()
            .map(|registration| mounted_server(state, registration))
            .collect();

        let tool_acl_digest =
            compute_mcp_tool_acl_digest(catalog, &server_ids(&servers), read_only_tools);
        if policy
            .and_then(|policy| policy.tool_acl_digest.as_deref())
            .is_some_and(|expected| !expected.eq_ignore_ascii_case(&tool_acl_digest))
        {
            return Err(error_envelope(
                StatusCode::CONFLICT,
                "MCP_ACL_DIGEST_MISMATCH",
                "mcp_mount_policy.tool_acl_digest does not match registered MCP catalog",
            ));
        }
        Ok(Self {
            servers,
            isolation: EffectiveMcpIsolation {
                role: role.to_owned(),
                tool_acl_digest,
                read_only_tools,
            },
        })
    }

    pub(super) fn uses_bridge(&self) -> bool {
        self.servers.iter().any(|server| server.uses_bridge_auth)
    }

    pub(super) fn can_write(&self) -> bool {
        !self.isolation.read_only_tools
            && self.servers.iter().any(|server| {
                server.uses_bridge_auth || server.access_class == McpAccessClass::WriteCapable
            })
    }
}

fn server_ids(servers: &[MountedMcpServer]) -> Vec<String> {
    servers
        .iter()
        .map(|server| server.server_id.clone())
        .collect()
}

/// Direct HTTPS servers bypass the hub's tool filter, so only bridged ones can rely on READ pins.
fn is_read_only_mountable(registration: &McpServerRegistration) -> bool {
    registration.access_class == McpAccessClass::ReadOnly
        || (!registration.is_https_transport() && registration.has_read_pin())
}

fn resolve_explicit_server<'a>(
    catalog: &'a [McpServerRegistration],
    server_id: &str,
    workspace_id: Option<&str>,
    read_only_tools: bool,
) -> Result<&'a McpServerRegistration, RouteError> {
    let Some(registration) = find_mcp_registration(catalog, server_id) else {
        return Err(invalid_run_request(format!(
            "mcp_mount_policy references unregistered server_id {server_id:?}"
        )));
    };
    if !registration.enabled {
        return Err(invalid_run_request(format!(
            "mcp_mount_policy references disabled server_id {server_id:?}"
        )));
    }
    if registration.targets_gateway_admin() {
        return Err(error_envelope(
            StatusCode::FORBIDDEN,
            "FORBIDDEN_MCP_SERVER",
            format!(
                "mcp_mount_policy server_id {server_id:?} targets internal gateway control MCP and cannot be mounted inside worker CLIs"
            ),
        ));
    }
    if !registration.matches_workspace(workspace_id) {
        return Err(invalid_run_request(format!(
            "mcp_mount_policy server_id {server_id:?} is out of scope for workspace"
        )));
    }
    if read_only_tools && !is_read_only_mountable(registration) {
        return Err(invalid_run_request(format!(
            "mcp_mount_policy server_id {server_id:?} is write_capable without bridged READ pins and rejected for read_only execution"
        )));
    }
    Ok(registration)
}

fn mounted_server(state: &RunnerState, registration: &McpServerRegistration) -> MountedMcpServer {
    let direct_url = match &registration.transport {
        McpTransportConfig::StreamableHttp { url } if registration.is_https_transport() => {
            Some(url.clone())
        }
        McpTransportConfig::Stdio { .. } | McpTransportConfig::StreamableHttp { .. } => None,
    };
    MountedMcpServer {
        server_id: registration.server_id.clone(),
        uses_bridge_auth: direct_url.is_none(),
        url: direct_url.unwrap_or_else(|| state.mcp_bridge_url(&registration.server_id)),
        access_class: registration.access_class,
        config_fingerprint: registration.config_fingerprint(),
        read_tool_pins: registration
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

/// Bearer token for the hub bridge and the turn authorization registered under its nonce.
pub(super) struct BridgeGrant {
    pub(super) token: String,
    pub(super) turn_authorization: McpTurnAuthorizationContext,
}

impl BridgeGrant {
    pub(super) fn issue(
        state: &RunnerState,
        request: &CliRunRequest,
        scope: CapabilityScope,
        mount: &McpMount,
    ) -> Result<Self, RouteError> {
        let expires_at_epoch_sec =
            current_epoch_sec().saturating_add(capability_token_ttl_sec(request)?);
        let claims = McpCapabilityClaims {
            run_id: request.run_id.clone(),
            scope,
            role: mount.isolation.role.clone(),
            read_only_tools: mount.isolation.read_only_tools,
            server_ids: server_ids(&mount.servers),
            tool_acl_digest: mount.isolation.tool_acl_digest.clone(),
            exp: expires_at_epoch_sec,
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
        Ok(Self {
            token,
            turn_authorization: McpTurnAuthorizationContext {
                run_id: claims.run_id,
                scope: claims.scope,
                role: claims.role,
                read_only_tools: claims.read_only_tools,
                server_ids: claims.server_ids,
                tool_acl_digest: claims.tool_acl_digest,
                server_config_fingerprints: mount
                    .servers
                    .iter()
                    .map(|server| (server.server_id.clone(), server.config_fingerprint.clone()))
                    .collect(),
                expires_at_epoch_sec,
                nonce: claims.nonce,
            },
        })
    }
}

/// Outlive the longest use of the token: this turn, or the warm session kept for later turns.
fn capability_token_ttl_sec(request: &CliRunRequest) -> Result<u64, RouteError> {
    let turn_ttl_ms = match request.timeout_ms {
        None => 0,
        Some(UNBOUNDED_EXECUTION_TIMEOUT_MS) => MAX_WARM_SESSION_TTL_MS,
        Some(timeout_ms) => {
            let ttl_ms = timeout_ms.saturating_add(MCP_CAPABILITY_TURN_HEADROOM_MS);
            if ttl_ms > MAX_WARM_SESSION_TTL_MS {
                return Err(invalid_run_request(
                    "execution timeout leaves insufficient MCP capability lifetime headroom",
                ));
            }
            ttl_ms
        }
    };
    let session_ttl_ms = if request.session_key.is_some() {
        request
            .keep_alive_ttl_ms
            .unwrap_or(0)
            .max(MIN_WARM_CAPABILITY_TTL_MS)
    } else {
        DEFAULT_WARM_SESSION_IDLE_TTL_MS
    };
    Ok(turn_ttl_ms.max(session_ttl_ms).min(MAX_WARM_SESSION_TTL_MS) / 1_000)
}

#[cfg(test)]
mod tests {
    use heterarchy_runner_core::McpScope;
    use serde_json::{Value, json};

    use super::*;
    use crate::state::RunnerConfig;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn request(extra: Value) -> Result<CliRunRequest, serde_json::Error> {
        let mut request = json!({
            "run_id": "mount-run",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "hi",
        });
        if let (Some(request), Value::Object(extra)) = (request.as_object_mut(), extra) {
            request.extend(extra);
        }
        serde_json::from_value(request)
    }

    #[test]
    fn token_ttl_covers_the_turn_with_headroom_and_rejects_turns_that_cannot_fit() -> TestResult {
        let ttl = |timeout_ms: u64| -> Result<Option<u64>, serde_json::Error> {
            let request = request(json!({"session_key": "warm", "timeout_ms": timeout_ms}))?;
            Ok(capability_token_ttl_sec(&request).ok())
        };
        assert_eq!(ttl(3_600_000)?, Some(3_720));
        assert_eq!(ttl(UNBOUNDED_EXECUTION_TIMEOUT_MS)?, Some(86_400));
        assert_eq!(ttl(MAX_WARM_SESSION_TTL_MS - 1)?, None);
        Ok(())
    }

    #[test]
    fn mapped_ipv6_gateway_admin_url_cannot_be_mounted() -> TestResult {
        let state = RunnerState::new(&RunnerConfig::parse_from(None, None, false)?)?;
        let config = CliConfig {
            mcp_servers: vec![McpServerRegistration {
                server_id: "gateway_admin".to_owned(),
                transport: McpTransportConfig::StreamableHttp {
                    url: "http://[::ffff:127.0.0.1]:7979/mcp".to_owned(),
                },
                access_class: McpAccessClass::WriteCapable,
                enabled: true,
                scope: McpScope::Global,
                workspace_ids: Vec::new(),
                pinned_tools: Vec::new(),
            }],
            ..CliConfig::default()
        };
        let request = request(json!({
            "approval_mode": "workspace-write",
            "mcp_mount_policy": {"server_ids": ["gateway_admin"], "require_read_only_mcp": false}
        }))?;
        let (status, body) = McpMount::resolve(&state, &request, None, &config)
            .err()
            .ok_or("expected 403 FORBIDDEN_MCP_SERVER")?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body.0.code, "FORBIDDEN_MCP_SERVER");
        Ok(())
    }
}
