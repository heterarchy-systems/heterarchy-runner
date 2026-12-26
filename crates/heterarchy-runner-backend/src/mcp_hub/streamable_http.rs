//! Loopback Streamable HTTP MCP transport forwarding.

use std::net::SocketAddr;
use std::time::Duration;

use axum::http::StatusCode;
use heterarchy_runner_core::{
    is_canonical_loopback_host, is_forbidden_gateway_admin_mcp_url, parse_authority_host_port,
};
use serde_json::Value;

use super::{MAX_MCP_LINE_BYTES, McpBridgeReply, McpHubError};
use crate::loopback_http::{HttpJsonResponse, send_http_json_post};

const MCP_HTTP_RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Split an MCP URL into its scheme and the rest; both are empty without `://`.
pub(super) fn split_mcp_url(url: &str) -> (&str, &str) {
    url.trim().split_once("://").unwrap_or_default()
}

pub(super) async fn send_streamable_http_rpc(
    server_id: &str,
    url: &str,
    payload: &Value,
    caller_id: Option<&Value>,
) -> Result<McpBridgeReply, McpHubError> {
    let upstream_error = |detail: String| McpHubError::UpstreamError {
        server_id: server_id.to_owned(),
        detail,
    };
    if is_forbidden_gateway_admin_mcp_url(url) {
        return Err(McpHubError::ForbiddenUpstream {
            server_id: server_id.to_owned(),
        });
    }
    let (scheme, rest) = split_mcp_url(url);
    if scheme.eq_ignore_ascii_case("https") {
        return Err(McpHubError::TlsNotSupported {
            server_id: server_id.to_owned(),
        });
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(upstream_error("unsupported MCP URL scheme".to_owned()));
    }

    let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let mut path_and_query = tail.split('#').next().unwrap_or_default().to_owned();
    if !path_and_query.starts_with('/') {
        path_and_query.insert(0, '/');
    }
    let (host, port) = parse_authority_host_port(authority)
        .ok_or_else(|| upstream_error("invalid HTTP authority in MCP server URL".to_owned()))?;
    let addr = resolve_loopback_http_addr(host, port.unwrap_or(80))
        .await
        .map_err(upstream_error)?;
    let body =
        serde_json::to_vec(payload).map_err(|err| McpHubError::InvalidPayload(err.to_string()))?;
    let response = send_http_json_post(
        addr,
        authority,
        &path_and_query,
        &[("Accept", "application/json, text/event-stream")],
        body,
        MCP_HTTP_RPC_TIMEOUT,
        MAX_MCP_LINE_BYTES,
    )
    .await
    .map_err(upstream_error)?;
    decode_streamable_http_reply(&response, caller_id).map_err(upstream_error)
}

pub(super) fn decode_streamable_http_reply(
    response: &HttpJsonResponse,
    caller_id: Option<&Value>,
) -> Result<McpBridgeReply, String> {
    if matches!(
        response.status,
        StatusCode::ACCEPTED | StatusCode::NO_CONTENT
    ) {
        return Ok(McpBridgeReply::Accepted);
    }
    if !response.status.is_success() {
        return Err(format!("upstream returned HTTP {}", response.status));
    }
    let Some(id) = caller_id else {
        return Ok(McpBridgeReply::Accepted);
    };
    if response.body.iter().all(u8::is_ascii_whitespace) {
        return Ok(McpBridgeReply::Accepted);
    }
    let is_sse = response
        .content_type
        .as_deref()
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
    let mut decoded = if is_sse {
        parse_sse_json_rpc_body(&response.body, id)
            .ok_or("no valid JSON-RPC payload in upstream text/event-stream body")?
    } else {
        serde_json::from_slice::<Value>(&response.body)
            .map_err(|err| format!("invalid JSON-RPC response body: {err}"))?
    };
    if let Some(object) = decoded.as_object_mut() {
        object.insert("id".to_owned(), id.clone());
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
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|err| err.to_string())?
        .find(|addr| addr.ip().to_canonical().is_loopback())
        .ok_or_else(|| "localhost resolved to no loopback address".to_owned())
}

/// Return the reply event carrying `id`, else the last reply event of the body. Server requests
/// and notifications are never replies.
fn parse_sse_json_rpc_body(body: &[u8], id: &Value) -> Option<Value> {
    let mut last = None;
    for line in std::str::from_utf8(body).ok()?.lines() {
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let Ok(message) = serde_json::from_str::<Value>(data) else {
            continue;
        };
        let is_reply = message.get("method").is_none()
            && (message.get("result").is_some() || message.get("error").is_some());
        if !is_reply {
            continue;
        }
        if message.get("id") == Some(id) {
            return Some(message);
        }
        last = Some(message);
    }
    last
}
