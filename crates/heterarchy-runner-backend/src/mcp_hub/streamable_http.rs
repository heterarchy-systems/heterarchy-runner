//! Loopback Streamable HTTP MCP transport forwarding and server diagnostic probing.

use std::net::SocketAddr;
use std::time::Duration;

use heterarchy_runner_core::{
    McpServerProbeResponse, McpServerRegistration, McpTransportConfig, ProcessLedgerSink,
    is_canonical_loopback_host, is_forbidden_gateway_admin_mcp_url, parse_authority_host_port,
};
use serde_json::{Value, json};

use super::acl::{extract_observed_tools, extract_probed_tool_schemas, extract_tool_names};
use super::{
    MAX_MCP_LINE_BYTES, MCP_PROTOCOL_VERSION, McpBridgeReply, McpHubError, McpHubRuntimeContext,
    RunnerMcpHub, ZERO_TOOLS_PROBE_DETAIL,
};
use crate::mcp_security::{HttpJsonResponse, send_http_json_post};

const MCP_HTTP_RPC_TIMEOUT: Duration = Duration::from_secs(30);

impl RunnerMcpHub {
    /// Probe an MCP server registration (`POST /v1/mcp/servers/{server_id}/probe`),
    /// pre-warming stdio servers or verifying loopback HTTP initialize/tools/list connectivity.
    #[allow(clippy::too_many_lines)]
    pub async fn probe_server(
        &self,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
    ) -> McpServerProbeResponse {
        match &registration.transport {
            McpTransportConfig::StreamableHttp { url } => {
                self.probe_streamable_http_server(registration, url).await
            }
            McpTransportConfig::Stdio { .. } => {
                let probe_payload = json!({
                    "jsonrpc": "2.0",
                    "id": "runner-probe",
                    "method": "tools/list",
                    "params": {},
                });
                match self
                    .forward_json_rpc(registration, probe_payload, runtime, ledger_sink)
                    .await
                {
                    Ok(McpBridgeReply::Json(resp)) => {
                        let slot = self.get_or_create_slot(&registration.server_id);
                        if let Some(err_obj) = resp.get("error") {
                            let detail = format!("tools/list error: {err_obj}");
                            slot.update_telemetry(|t| t.last_error = Some(detail.clone()));
                            let telemetry = slot.snapshot_telemetry();
                            return McpServerProbeResponse {
                                server_id: registration.server_id.clone(),
                                transport: "stdio".to_owned(),
                                access_class: registration.access_class,
                                healthy: false,
                                initialized: telemetry.initialized,
                                pid: telemetry.pid,
                                tools_count: None,
                                tool_names: Vec::new(),
                                tool_schemas: Vec::new(),
                                detail: Some(detail),
                            };
                        }
                        let tool_schemas = extract_probed_tool_schemas(&resp);
                        let tool_names = extract_tool_names(&resp);
                        let observed_tools = extract_observed_tools(&resp);
                        let tools_count = tool_names.len();
                        slot.update_telemetry(|t| {
                            t.record_observed_tools(observed_tools, ZERO_TOOLS_PROBE_DETAIL);
                        });
                        let telemetry = slot.snapshot_telemetry();
                        let (healthy, detail) = if tools_count == 0 {
                            (false, Some(ZERO_TOOLS_PROBE_DETAIL.to_owned()))
                        } else {
                            (true, None)
                        };
                        McpServerProbeResponse {
                            server_id: registration.server_id.clone(),
                            transport: "stdio".to_owned(),
                            access_class: registration.access_class,
                            healthy,
                            initialized: telemetry.initialized,
                            pid: telemetry.pid,
                            tools_count: Some(tools_count),
                            tool_names,
                            tool_schemas,
                            detail,
                        }
                    }
                    Ok(McpBridgeReply::Accepted) => McpServerProbeResponse {
                        server_id: registration.server_id.clone(),
                        transport: "stdio".to_owned(),
                        access_class: registration.access_class,
                        healthy: false,
                        initialized: false,
                        pid: None,
                        tools_count: None,
                        tool_names: Vec::new(),
                        tool_schemas: Vec::new(),
                        detail: Some("unexpected empty reply to tools/list probe".to_owned()),
                    },
                    Err(err) => {
                        let detail = err.to_string();
                        if let Some(slot) = self.find_slot(&registration.server_id) {
                            slot.update_telemetry(|t| t.last_error = Some(detail.clone()));
                        }
                        McpServerProbeResponse {
                            server_id: registration.server_id.clone(),
                            transport: "stdio".to_owned(),
                            access_class: registration.access_class,
                            healthy: false,
                            initialized: false,
                            pid: None,
                            tools_count: None,
                            tool_names: Vec::new(),
                            tool_schemas: Vec::new(),
                            detail: Some(detail),
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn probe_streamable_http_server(
        &self,
        registration: &McpServerRegistration,
        url: &str,
    ) -> McpServerProbeResponse {
        let response = |initialized: bool, detail: String| McpServerProbeResponse {
            server_id: registration.server_id.clone(),
            transport: "streamable_http".to_owned(),
            access_class: registration.access_class,
            healthy: false,
            initialized,
            pid: None,
            tools_count: None,
            tool_names: Vec::new(),
            tool_schemas: Vec::new(),
            detail: Some(detail),
        };
        if !registration.enabled {
            return response(false, "server is disabled".to_owned());
        }
        let trimmed = url.trim();
        if is_https_prefix(trimmed) {
            return response(
                false,
                "unverified: HTTPS provider-direct transport was not probed by Runner".to_owned(),
            );
        }
        let Some(after_scheme) = strip_http_prefix(trimmed) else {
            return response(
                false,
                "unsupported: MCP URL scheme was not probed".to_owned(),
            );
        };
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        let Some((host, _)) = parse_authority_host_port(authority) else {
            return response(false, "unverified: invalid HTTP authority".to_owned());
        };
        if !is_canonical_loopback_host(host) {
            return response(
                false,
                "unverified: non-loopback HTTP transport was not probed".to_owned(),
            );
        }

        let initialize = json!({
            "jsonrpc": "2.0",
            "id": "runner-probe-initialize",
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "heterarchy-runner-probe", "version": "0.1.0"}
            }
        });
        let initialized = match send_streamable_http_rpc(
            &registration.server_id,
            url,
            &initialize,
            initialize.get("id"),
        )
        .await
        {
            Ok(McpBridgeReply::Json(reply))
                if reply.get("error").is_none() && reply.get("result").is_some() =>
            {
                true
            }
            Ok(_) => {
                return response(
                    false,
                    "unverified: MCP initialize response was invalid".to_owned(),
                );
            }
            Err(error) => return response(false, streamable_http_probe_error_detail(&error)),
        };
        let initialized_notification = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        });
        if let Err(error) = send_streamable_http_rpc(
            &registration.server_id,
            url,
            &initialized_notification,
            None,
        )
        .await
        {
            return response(initialized, streamable_http_probe_error_detail(&error));
        }

        let tools_list = json!({
            "jsonrpc": "2.0",
            "id": "runner-probe-tools-list",
            "method": "tools/list",
            "params": {}
        });
        let tools = match send_streamable_http_rpc(
            &registration.server_id,
            url,
            &tools_list,
            tools_list.get("id"),
        )
        .await
        {
            Ok(McpBridgeReply::Json(reply))
                if reply.get("error").is_none()
                    && reply
                        .get("result")
                        .and_then(|result| result.get("tools"))
                        .and_then(Value::as_array)
                        .is_some() =>
            {
                reply
            }
            Ok(_) => {
                return response(
                    initialized,
                    "unverified: MCP tools/list response was invalid".to_owned(),
                );
            }
            Err(error) => return response(initialized, streamable_http_probe_error_detail(&error)),
        };
        let tool_names = extract_tool_names(&tools);
        let tool_schemas = extract_probed_tool_schemas(&tools);
        let observed_tools = extract_observed_tools(&tools);
        let tools_count = tool_names.len();
        let slot = self.get_or_create_slot(&registration.server_id);
        slot.update_telemetry(|t| {
            t.initialized = initialized;
            t.record_observed_tools(observed_tools, ZERO_TOOLS_PROBE_DETAIL);
        });
        let (healthy, detail) = if tools_count == 0 {
            (false, Some(ZERO_TOOLS_PROBE_DETAIL.to_owned()))
        } else {
            (true, None)
        };
        McpServerProbeResponse {
            server_id: registration.server_id.clone(),
            transport: "streamable_http".to_owned(),
            access_class: registration.access_class,
            healthy,
            initialized,
            pid: None,
            tools_count: Some(tools_count),
            tool_names,
            tool_schemas,
            detail,
        }
    }
}

fn is_https_prefix(trimmed: &str) -> bool {
    trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
}

fn strip_http_prefix(trimmed: &str) -> Option<&str> {
    trimmed
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("http://"))
        .map(|_| &trimmed[7..])
}

fn streamable_http_probe_error_detail(error: &McpHubError) -> String {
    match error {
        McpHubError::UpstreamError { detail, .. } if detail.contains("HTTP 401") => {
            "auth_pending: upstream returned HTTP 401".to_owned()
        }
        McpHubError::UpstreamError { detail, .. } if detail.contains("HTTP 403") => {
            "auth_pending: upstream returned HTTP 403".to_owned()
        }
        McpHubError::ForbiddenUpstream { .. } => {
            "unsupported: prohibited Gateway control MCP endpoint".to_owned()
        }
        McpHubError::TlsNotSupported { .. } => {
            "unverified: HTTPS transport was not probed by Runner".to_owned()
        }
        _ => "unverified: HTTP MCP initialize/tools/list probe failed".to_owned(),
    }
}

pub(super) async fn send_streamable_http_rpc(
    server_id: &str,
    url: &str,
    payload: &Value,
    caller_id: Option<&Value>,
) -> Result<McpBridgeReply, McpHubError> {
    if is_forbidden_gateway_admin_mcp_url(url) {
        return Err(McpHubError::ForbiddenUpstream {
            server_id: server_id.to_owned(),
        });
    }
    let trimmed = url.trim();
    if is_https_prefix(trimmed) {
        return Err(McpHubError::TlsNotSupported {
            server_id: server_id.to_owned(),
        });
    }
    let Some(after_scheme) = strip_http_prefix(trimmed) else {
        return Err(McpHubError::UpstreamError {
            server_id: server_id.to_owned(),
            detail: "unsupported MCP URL scheme".to_owned(),
        });
    };

    let (authority, path_and_query) = match after_scheme.find(['/', '?', '#']) {
        Some(idx) => {
            let raw_tail = &after_scheme[idx..];
            let without_frag = raw_tail.split('#').next().unwrap_or("/");
            let normalized = if without_frag.starts_with('/') {
                without_frag.to_owned()
            } else {
                format!("/{without_frag}")
            };
            (&after_scheme[..idx], normalized)
        }
        None => (after_scheme, "/".to_owned()),
    };
    let (host, port) =
        parse_authority_host_port(authority).ok_or_else(|| McpHubError::UpstreamError {
            server_id: server_id.to_owned(),
            detail: "invalid HTTP authority in MCP server URL".to_owned(),
        })?;
    let addr = resolve_loopback_http_addr(host, port.unwrap_or(80))
        .await
        .map_err(|detail| McpHubError::UpstreamError {
            server_id: server_id.to_owned(),
            detail,
        })?;
    let body =
        serde_json::to_vec(payload).map_err(|err| McpHubError::InvalidPayload(err.to_string()))?;
    let resp = send_http_json_post(
        addr,
        authority,
        &path_and_query,
        &[("Accept", "application/json, text/event-stream")],
        body,
        MCP_HTTP_RPC_TIMEOUT,
        MAX_MCP_LINE_BYTES,
    )
    .await
    .map_err(|detail| McpHubError::UpstreamError {
        server_id: server_id.to_owned(),
        detail,
    })?;
    decode_streamable_http_reply(server_id, &resp, caller_id)
}

fn decode_streamable_http_reply(
    server_id: &str,
    resp: &HttpJsonResponse,
    caller_id: Option<&Value>,
) -> Result<McpBridgeReply, McpHubError> {
    if matches!(
        resp.status,
        axum::http::StatusCode::ACCEPTED | axum::http::StatusCode::NO_CONTENT
    ) {
        return Ok(McpBridgeReply::Accepted);
    }
    if !resp.status.is_success() {
        return Err(McpHubError::UpstreamError {
            server_id: server_id.to_owned(),
            detail: format!("upstream returned HTTP {}", resp.status),
        });
    }
    if caller_id.is_none() || resp.body.iter().all(u8::is_ascii_whitespace) {
        return Ok(McpBridgeReply::Accepted);
    }
    let is_sse = resp
        .content_type
        .as_deref()
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
    let mut decoded = if is_sse {
        parse_sse_json_rpc_body(&resp.body, caller_id).ok_or_else(|| {
            McpHubError::UpstreamError {
                server_id: server_id.to_owned(),
                detail: "no valid JSON-RPC payload in upstream text/event-stream body".to_owned(),
            }
        })?
    } else {
        serde_json::from_slice::<Value>(&resp.body).map_err(|err| McpHubError::UpstreamError {
            server_id: server_id.to_owned(),
            detail: format!("invalid JSON-RPC response body: {err}"),
        })?
    };
    if let Some(id) = caller_id
        && let Some(obj) = decoded.as_object_mut()
    {
        obj.insert("id".to_owned(), id.clone());
    }
    Ok(McpBridgeReply::Json(decoded))
}

async fn resolve_loopback_http_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    if !is_canonical_loopback_host(host) {
        return Err("streamable_http plaintext endpoint must be loopback".to_owned());
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|err| err.to_string())?;
    resolved
        .into_iter()
        .find(|addr| addr.ip().to_canonical().is_loopback())
        .ok_or_else(|| "localhost resolved to no loopback address".to_owned())
}

fn parse_sse_json_rpc_body(body: &[u8], expected_id: Option<&Value>) -> Option<Value> {
    let text = std::str::from_utf8(body).ok()?;
    let mut last_json = None;
    for line in text.lines() {
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let trimmed = data.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if expected_id.is_some() && val.get("id") == expected_id {
            return Some(val);
        }
        last_json = Some(val);
    }
    last_json
}
