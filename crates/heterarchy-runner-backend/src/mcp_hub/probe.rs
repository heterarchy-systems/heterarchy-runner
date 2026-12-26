//! Operator-requested MCP server probes over stdio and loopback Streamable HTTP.

use std::sync::Arc;

use heterarchy_runner_core::{
    McpServerProbeResponse, McpServerRegistration, McpTransportConfig, ProcessLedgerSink,
    is_canonical_loopback_host, parse_authority_host_port,
};
use serde_json::{Map, Value, json};

use super::acl::{ObservedMcpTool, observe_tools};
use super::stdio_slot::{SlotCall, TurnGuard};
use super::streamable_http::{send_streamable_http_rpc, split_mcp_url};
use super::{
    MCP_PROTOCOL_VERSION, McpBridgeReply, McpHubError, McpHubRuntimeContext, RunnerMcpHub,
    ZERO_TOOLS_PROBE_DETAIL,
};

/// Probe response for a server that has not proven anything yet.
pub(crate) fn unhealthy_probe(
    registration: &McpServerRegistration,
    detail: Option<String>,
) -> McpServerProbeResponse {
    McpServerProbeResponse {
        server_id: registration.server_id.clone(),
        transport: registration.transport.label().to_owned(),
        access_class: registration.access_class,
        healthy: false,
        initialized: false,
        pid: None,
        tools_count: None,
        tool_names: Vec::new(),
        tool_schemas: Vec::new(),
        detail,
    }
}

impl RunnerMcpHub {
    /// Probe an MCP server registration (`POST /v1/mcp/servers/{server_id}/probe`),
    /// pre-warming stdio servers or verifying loopback HTTP initialize/tools/list connectivity.
    pub async fn probe_server(
        &self,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
    ) -> McpServerProbeResponse {
        let mut response = unhealthy_probe(registration, None);
        let probed = match &registration.transport {
            McpTransportConfig::StreamableHttp { url } => {
                probe_streamable_http(registration, url, &mut response).await
            }
            McpTransportConfig::Stdio { .. } => {
                self.probe_stdio(registration, runtime, ledger_sink, &mut response)
                    .await
            }
        };
        match probed {
            Ok(observed) => {
                response.healthy = !observed.is_empty();
                response.tools_count = Some(observed.len());
                response.tool_names = observed.iter().map(|tool| tool.name.clone()).collect();
                response.tool_schemas = observed
                    .iter()
                    .map(ObservedMcpTool::probed_schema)
                    .collect();
                response.detail = observed
                    .is_empty()
                    .then(|| ZERO_TOOLS_PROBE_DETAIL.to_owned());
                self.get_or_create_slot(&registration.server_id)
                    .update_telemetry(|t| {
                        t.initialized = response.initialized;
                        t.record_observed_tools(observed, ZERO_TOOLS_PROBE_DETAIL);
                    });
            }
            Err(detail) => response.detail = Some(detail),
        }
        response
    }

    async fn probe_stdio(
        &self,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
        response: &mut McpServerProbeResponse,
    ) -> Result<Arc<[ObservedMcpTool]>, String> {
        let list_tools = async {
            self.ensure_accepting(registration)?;
            let slot = self.get_or_create_slot(&registration.server_id);
            let mut guard = slot.gate.lock().await;
            self.ensure_slot_open(&guard, registration)?;
            runtime.ensure_registered(registration)?;
            let call = SlotCall {
                slot: &slot,
                registration,
                runtime,
                ledger_sink,
                turn: TurnGuard::UnboundProbe,
            };
            call.ensure_live_child(&mut guard).await?;
            let request = Map::from_iter([
                ("jsonrpc".to_owned(), Value::from("2.0")),
                ("method".to_owned(), Value::from("tools/list")),
                ("params".to_owned(), json!({})),
            ]);
            let reply = call
                .send_request(&mut guard, &request, &Value::from("runner-probe"), true)
                .await?;
            drop(guard);
            Ok::<_, McpHubError>((slot, reply))
        };
        let (slot, reply) = list_tools.await.map_err(|err| err.to_string())?;
        let McpBridgeReply::Json(reply) = reply else {
            return Err("unexpected empty reply to tools/list probe".to_owned());
        };
        let telemetry = slot.snapshot_telemetry();
        response.initialized = telemetry.initialized;
        response.pid = telemetry.pid;
        if let Some(error) = reply.get("error") {
            let detail = format!("tools/list error: {error}");
            slot.update_telemetry(|t| t.last_error = Some(detail.clone()));
            return Err(detail);
        }
        Ok(observe_tools(&reply))
    }
}

async fn probe_streamable_http(
    registration: &McpServerRegistration,
    url: &str,
    response: &mut McpServerProbeResponse,
) -> Result<Arc<[ObservedMcpTool]>, String> {
    if !registration.enabled {
        return Err("server is disabled".to_owned());
    }
    let (scheme, rest) = split_mcp_url(url);
    if scheme.eq_ignore_ascii_case("https") {
        return Err(
            "unverified: HTTPS provider-direct transport was not probed by Runner".to_owned(),
        );
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return Err("unsupported: MCP URL scheme was not probed".to_owned());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, _) = parse_authority_host_port(authority)
        .ok_or("unverified: invalid HTTP authority".to_owned())?;
    if !is_canonical_loopback_host(host) {
        return Err("unverified: non-loopback HTTP transport was not probed".to_owned());
    }

    let send = async |payload: Value| {
        send_streamable_http_rpc(&registration.server_id, url, &payload, payload.get("id"))
            .await
            .map_err(|error| http_probe_error_detail(&error))
    };
    let initialized = send(json!({
        "jsonrpc": "2.0",
        "id": "runner-probe-initialize",
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "heterarchy-runner-probe", "version": "0.1.0"}
        }
    }))
    .await?;
    if !matches!(&initialized, McpBridgeReply::Json(reply)
        if reply.get("error").is_none() && reply.get("result").is_some())
    {
        return Err("unverified: MCP initialize response was invalid".to_owned());
    }
    response.initialized = true;
    send(json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    }))
    .await?;
    let listed = send(json!({
        "jsonrpc": "2.0",
        "id": "runner-probe-tools-list",
        "method": "tools/list",
        "params": {}
    }))
    .await?;
    match listed {
        McpBridgeReply::Json(reply)
            if reply.get("error").is_none() && reply["result"]["tools"].is_array() =>
        {
            Ok(observe_tools(&reply))
        }
        _ => Err("unverified: MCP tools/list response was invalid".to_owned()),
    }
}

/// Keep upstream error text out of the probe response except for the statuses callers act on.
fn http_probe_error_detail(error: &McpHubError) -> String {
    match error {
        McpHubError::UpstreamError { detail, .. } if detail.contains("HTTP 401") => {
            "auth_pending: upstream returned HTTP 401"
        }
        McpHubError::UpstreamError { detail, .. } if detail.contains("HTTP 403") => {
            "auth_pending: upstream returned HTTP 403"
        }
        McpHubError::ForbiddenUpstream { .. } => {
            "unsupported: prohibited Gateway control MCP endpoint"
        }
        _ => "unverified: HTTP MCP initialize/tools/list probe failed",
    }
    .to_owned()
}
