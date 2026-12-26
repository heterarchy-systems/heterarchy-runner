//! Authorization and routing of bridged MCP JSON-RPC messages for an active CLI turn.

use heterarchy_runner_core::{
    McpServerRegistration, McpTransportConfig, McpTurnActivationState, ProcessLedgerSink,
};
use serde_json::{Map, Value, json};

use super::acl::{
    authorize_mcp_tool_call, called_tool_name, filter_observed_tools_for_policy,
    filter_tools_list_response, handle_control_mcp_method, resolve_write_idempotency_key,
};
use super::stdio_child::LiveStdioMcpChild;
use super::stdio_slot::{SlotCall, StdioSlotState, TurnGuard};
use super::{McpBridgeReply, McpHubError, McpHubRuntimeContext, RunnerMcpHub};
use crate::mcp_security::McpCapabilityClaims;

/// One bridged message's verified capability, target server, and turn.
#[derive(Clone, Copy)]
pub struct ActiveMcpCall<'a> {
    pub claims: &'a McpCapabilityClaims,
    pub registration: &'a McpServerRegistration,
    pub idempotency_header: Option<&'a str>,
    pub runtime: &'a McpHubRuntimeContext,
    pub ledger_sink: &'a ProcessLedgerSink,
    pub active_turn: &'a McpTurnActivationState,
}

impl RunnerMcpHub {
    /// Forward an MCP request only while its exact Runner turn binding is active, recording
    /// every `tools/call` in the run's MCP receipt.
    ///
    /// # Errors
    /// Returns [`McpHubError::InactiveTurn`] if the turn ended or was revoked
    /// before dispatch, or any error from the authorized MCP bridge path.
    pub async fn forward_active_json_rpc(
        &self,
        call: ActiveMcpCall<'_>,
        payload: &Value,
    ) -> Result<McpBridgeReply, McpHubError> {
        let result = self.forward_authorized(call, payload).await;
        if let Some(tool_name) = called_tool_name(payload) {
            let (status, detail) = match &result {
                Ok(McpBridgeReply::Json(response)) => match response.get("error") {
                    Some(error) => {
                        let message = error.get("message").and_then(Value::as_str);
                        (
                            "error",
                            Some(message.unwrap_or("JSON-RPC error").to_owned()),
                        )
                    }
                    None => ("ok", None),
                },
                Ok(McpBridgeReply::Accepted) => ("ok", None),
                Err(err) if is_denied_hub_error(err) => ("denied", Some(err.to_string())),
                Err(err) => ("error", Some(err.to_string())),
            };
            self.record_run_mcp_tool_call(
                &call.claims.nonce,
                &call.registration.server_id,
                tool_name,
                status,
                detail,
            );
        }
        result
    }

    async fn forward_authorized(
        &self,
        call: ActiveMcpCall<'_>,
        payload: &Value,
    ) -> Result<McpBridgeReply, McpHubError> {
        let ActiveMcpCall {
            claims,
            registration,
            ..
        } = call;
        let turn = TurnGuard::Active(call.active_turn);
        turn.ensure_active()?;
        self.ensure_accepting(registration)?;
        self.check_driver_epoch(claims.run_key(), claims.driver_epoch())?;

        let request = payload.as_object().ok_or_else(|| {
            McpHubError::InvalidPayload("JSON-RPC payload must be a JSON object".to_owned())
        })?;
        let method = request.get("method").and_then(Value::as_str);
        let caller_id = request.get("id");
        if let Some(early) = handle_control_mcp_method(method, caller_id) {
            return Ok(early);
        }

        let slot = self.get_or_create_slot(&registration.server_id);
        let mut guard = slot.gate.lock().await;
        turn.ensure_active()?;
        self.ensure_slot_open(&guard, registration)?;
        if method == Some("notifications/tools/list_changed") {
            slot.forget_observed_tools(&mut guard);
        }
        let slot_call = SlotCall {
            slot: &slot,
            registration,
            runtime: call.runtime,
            ledger_sink: call.ledger_sink,
            turn,
        };
        slot_call.ensure_live_child(&mut guard).await?;
        turn.ensure_active()?;

        let Some(id) = caller_id else {
            if method == Some("notifications/initialized") {
                return Ok(McpBridgeReply::Accepted);
            }
            return slot_call.send_notification(&mut guard, payload).await;
        };
        match method {
            Some("initialize")
                if matches!(registration.transport, McpTransportConfig::Stdio { .. }) =>
            {
                let result = guard
                    .live
                    .as_ref()
                    .map(LiveStdioMcpChild::initialize_result);
                Ok(McpBridgeReply::Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result,
                })))
            }
            Some("tools/list") => {
                self.list_tools(slot_call, &mut guard, claims, request, id)
                    .await
            }
            Some("tools/call") => {
                if guard.observed_tools.is_empty() {
                    slot_call.refresh_observed_tools(&mut guard).await?;
                    turn.ensure_active()?;
                }
                let server_id = &registration.server_id;
                let tool_name = called_tool_name(payload).ok_or_else(|| {
                    McpHubError::ToolDenied(format!(
                        "tools/call on MCP server {server_id:?} requires a non-empty params.name"
                    ))
                })?;
                let is_write = authorize_mcp_tool_call(
                    tool_name,
                    registration,
                    claims.read_only_tools,
                    &guard.observed_tools,
                )?;
                if !is_write {
                    return slot_call.send_request(&mut guard, request, id, true).await;
                }
                let idempotency_key = resolve_write_idempotency_key(
                    &claims.run_id,
                    server_id,
                    tool_name,
                    id,
                    request,
                    call.idempotency_header,
                );
                let write =
                    self.begin_fenced_write(claims, server_id, tool_name, &idempotency_key)?;
                self.execute_fenced_write(slot_call, guard, write, request, id)
                    .await
            }
            _ => slot_call.send_request(&mut guard, request, id, true).await,
        }
    }

    /// Forward `tools/list`, remember the live schemas, and hide tools the capability may not see.
    async fn list_tools(
        &self,
        slot_call: SlotCall<'_>,
        state: &mut StdioSlotState,
        claims: &McpCapabilityClaims,
        request: &Map<String, Value>,
        id: &Value,
    ) -> Result<McpBridgeReply, McpHubError> {
        let reply = slot_call.send_request(state, request, id, true).await?;
        let mut response = match reply {
            McpBridgeReply::Json(response) => response,
            McpBridgeReply::Accepted => return Ok(McpBridgeReply::Accepted),
        };
        if let Some(error) = response.get("error") {
            slot_call.slot.update_telemetry(|telemetry| {
                telemetry.last_error = Some(format!("tools/list error: {error}"));
            });
            return Ok(McpBridgeReply::Json(response));
        }
        slot_call.record_observed_tools(state, &response);
        let observed = &state.observed_tools;
        let pinned_tools = &slot_call.registration.pinned_tools;
        filter_tools_list_response(
            &mut response,
            observed,
            pinned_tools,
            claims.read_only_tools,
        );
        self.record_run_mcp_tools_list(
            &claims.nonce,
            &slot_call.registration.server_id,
            filter_observed_tools_for_policy(observed, pinned_tools, claims.read_only_tools),
            observed.is_empty(),
        );
        Ok(McpBridgeReply::Json(response))
    }
}

const fn is_denied_hub_error(error: &McpHubError) -> bool {
    matches!(
        error,
        McpHubError::ServerDisabled { .. }
            | McpHubError::ForbiddenUpstream { .. }
            | McpHubError::ToolDenied(_)
            | McpHubError::ToolSchemaMismatch { .. }
            | McpHubError::WriteFrozen { .. }
            | McpHubError::RunIndeterminate { .. }
            | McpHubError::StaleDriverEpoch { .. }
            | McpHubError::InactiveTurn
            | McpHubError::DuplicateWriteIntent { .. }
    )
}
