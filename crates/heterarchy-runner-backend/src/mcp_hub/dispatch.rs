//! Authorized and probe MCP JSON-RPC request routing across stdio and Streamable HTTP transports.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use heterarchy_runner_core::{
    McpServerRegistration, McpTransportConfig, McpTurnActivationState, ProcessLedgerSink,
};
use serde_json::{Value, json};

use super::acl::{
    authorize_mcp_tool_call, extract_called_tool_name, extract_tool_names,
    filter_tools_list_response, handle_control_mcp_method, normalize_available_tools,
    record_slot_tool_schemas, resolve_write_idempotency_key,
};
use super::stdio_slot::TurnGuard;
use super::streamable_http::send_streamable_http_rpc;
use super::{
    McpBridgeReply, McpHubError, McpHubRuntimeContext, RunnerMcpHub, ZERO_TOOLS_RECEIPT_ERROR,
};
use crate::mcp_security::McpCapabilityClaims;

impl RunnerMcpHub {
    /// Forward one internal/probe MCP JSON-RPC message to a pre-warmed stdio or HTTP server.
    pub(super) async fn forward_json_rpc(
        &self,
        registration: &McpServerRegistration,
        payload: Value,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
    ) -> Result<McpBridgeReply, McpHubError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(McpHubError::ShuttingDown);
        }
        if !registration.enabled {
            return Err(McpHubError::ServerDisabled {
                server_id: registration.server_id.clone(),
            });
        }
        let obj = payload.as_object().ok_or_else(|| {
            McpHubError::InvalidPayload("JSON-RPC payload must be a JSON object".to_owned())
        })?;
        let method = obj.get("method").and_then(Value::as_str);
        let caller_id = obj.get("id").cloned();

        if let Some(early) = handle_control_mcp_method(method, caller_id.as_ref()) {
            return Ok(early);
        }

        let slot = self.get_or_create_slot(&registration.server_id);
        let mut guard = slot.gate.lock().await;
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(McpHubError::ShuttingDown);
        }
        if guard.removed {
            return Err(McpHubError::ServerDisabled {
                server_id: registration.server_id.clone(),
            });
        }
        if method == Some("notifications/tools/list_changed") {
            guard.clear_observed_tools();
            slot.clear_observed_tools();
        }

        if let McpTransportConfig::StreamableHttp { url } = &registration.transport {
            return send_streamable_http_rpc(
                &registration.server_id,
                url,
                &payload,
                caller_id.as_ref(),
            )
            .await;
        }

        self.ensure_live_child(&mut guard, &slot, registration, runtime, ledger_sink)
            .await?;

        if method == Some("initialize")
            && let Some(id) = caller_id
        {
            let cached = guard
                .live
                .as_ref()
                .map_or_else(|| json!({}), |child| child.cached_initialize_result.clone());
            return Ok(McpBridgeReply::Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": cached,
            })));
        }

        if method == Some("notifications/initialized") && caller_id.is_none() {
            return Ok(McpBridgeReply::Accepted);
        }

        let Some(id) = caller_id else {
            return self
                .send_notification_with_retry(
                    &mut guard,
                    &slot,
                    registration,
                    &payload,
                    runtime,
                    ledger_sink,
                    TurnGuard::UnboundProbe,
                )
                .await;
        };

        self.send_request_with_retry(
            &mut guard,
            &slot,
            registration,
            obj,
            id,
            runtime,
            ledger_sink,
            true,
            TurnGuard::UnboundProbe,
        )
        .await
    }

    /// Forward an MCP request only while its exact Runner turn binding is active.
    ///
    /// # Errors
    /// Returns [`McpHubError::InactiveTurn`] if the turn ended or was revoked
    /// before dispatch, or any error from the authorized MCP bridge path.
    #[allow(clippy::too_many_arguments)]
    pub async fn forward_active_json_rpc(
        &self,
        claims: &McpCapabilityClaims,
        registration: &McpServerRegistration,
        payload: Value,
        idempotency_header: Option<&str>,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
        active_turn: Arc<McpTurnActivationState>,
    ) -> Result<McpBridgeReply, McpHubError> {
        let called_tool = extract_tools_call_name_hint(&payload);
        let result = self
            .forward_authorized_json_rpc_inner(
                claims,
                registration,
                payload,
                idempotency_header,
                runtime,
                ledger_sink,
                &active_turn,
            )
            .await;
        if let Some(tool_name) = called_tool {
            match &result {
                Ok(McpBridgeReply::Json(resp)) if resp.get("error").is_some() => {
                    let detail = resp
                        .get("error")
                        .and_then(|err| err.get("message"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| Some("JSON-RPC error".to_owned()));
                    self.record_run_mcp_tool_call(
                        &claims.nonce,
                        &registration.server_id,
                        &tool_name,
                        "error",
                        detail,
                    );
                }
                Ok(_) => {
                    self.record_run_mcp_tool_call(
                        &claims.nonce,
                        &registration.server_id,
                        &tool_name,
                        "ok",
                        None,
                    );
                }
                Err(err) => {
                    let status = if is_denied_hub_error(err) {
                        "denied"
                    } else {
                        "error"
                    };
                    self.record_run_mcp_tool_call(
                        &claims.nonce,
                        &registration.server_id,
                        &tool_name,
                        status,
                        Some(err.to_string()),
                    );
                }
            }
        }
        result
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) async fn forward_authorized_json_rpc_inner(
        &self,
        claims: &McpCapabilityClaims,
        registration: &McpServerRegistration,
        payload: Value,
        idempotency_header: Option<&str>,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
        active_turn: &McpTurnActivationState,
    ) -> Result<McpBridgeReply, McpHubError> {
        if !active_turn.is_active() {
            return Err(McpHubError::InactiveTurn);
        }
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(McpHubError::ShuttingDown);
        }
        if !registration.enabled {
            return Err(McpHubError::ServerDisabled {
                server_id: registration.server_id.clone(),
            });
        }
        self.check_driver_epoch(claims.run_key(), claims.driver_epoch())?;

        let obj = payload.as_object().ok_or_else(|| {
            McpHubError::InvalidPayload("JSON-RPC payload must be a JSON object".to_owned())
        })?;
        let method = obj.get("method").and_then(Value::as_str);
        let caller_id = obj.get("id").cloned();

        if let Some(early) = handle_control_mcp_method(method, caller_id.as_ref()) {
            return Ok(early);
        }

        let slot = self.get_or_create_slot(&registration.server_id);
        let mut guard = slot.gate.lock().await;
        if !active_turn.is_active() {
            return Err(McpHubError::InactiveTurn);
        }
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(McpHubError::ShuttingDown);
        }
        if guard.removed {
            return Err(McpHubError::ServerDisabled {
                server_id: registration.server_id.clone(),
            });
        }
        if method == Some("notifications/tools/list_changed") {
            guard.clear_observed_tools();
            slot.clear_observed_tools();
        }

        if matches!(registration.transport, McpTransportConfig::Stdio { .. }) {
            self.ensure_live_child(&mut guard, &slot, registration, runtime, ledger_sink)
                .await?;
            if !active_turn.is_active() {
                return Err(McpHubError::InactiveTurn);
            }
            if method == Some("initialize")
                && let Some(id) = caller_id
            {
                let cached = guard
                    .live
                    .as_ref()
                    .map_or_else(|| json!({}), |child| child.cached_initialize_result.clone());
                return Ok(McpBridgeReply::Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": cached,
                })));
            }
        }

        if method == Some("notifications/initialized") && caller_id.is_none() {
            return Ok(McpBridgeReply::Accepted);
        }

        let Some(id) = caller_id else {
            if !active_turn.is_active() {
                return Err(McpHubError::InactiveTurn);
            }
            return match &registration.transport {
                McpTransportConfig::Stdio { .. } => {
                    self.send_notification_with_retry(
                        &mut guard,
                        &slot,
                        registration,
                        &payload,
                        runtime,
                        ledger_sink,
                        TurnGuard::Active(active_turn),
                    )
                    .await
                }
                McpTransportConfig::StreamableHttp { url } => {
                    send_streamable_http_rpc(&registration.server_id, url, &payload, None).await
                }
            };
        };

        if method == Some("tools/list") {
            if !active_turn.is_active() {
                return Err(McpHubError::InactiveTurn);
            }
            let reply = self
                .dispatch_authorized_request(
                    &mut guard,
                    &slot,
                    registration,
                    obj,
                    id,
                    runtime,
                    ledger_sink,
                    true,
                    active_turn,
                )
                .await?;
            if let McpBridgeReply::Json(mut resp) = reply {
                if let Some(err_obj) = resp.get("error") {
                    let detail = format!("tools/list error: {err_obj}");
                    slot.update_telemetry(|telemetry| {
                        telemetry.last_error = Some(detail);
                    });
                    return Ok(McpBridgeReply::Json(resp));
                }
                let raw_observed = record_slot_tool_schemas(&mut guard, &resp).unwrap_or_default();
                let raw_tools_zero = raw_observed.is_empty();
                slot.update_telemetry(|telemetry| {
                    telemetry.initialized = true;
                    telemetry.record_observed_tools(raw_observed, ZERO_TOOLS_RECEIPT_ERROR);
                });
                filter_tools_list_response(&mut resp, registration, claims.read_only_tools);
                let filtered_names = extract_tool_names(&resp);
                let filtered_count = filtered_names.len();
                let available_tools = normalize_available_tools(filtered_names);
                self.record_run_mcp_tools_list(
                    &claims.nonce,
                    &registration.server_id,
                    filtered_count,
                    available_tools,
                    raw_tools_zero,
                );
                return Ok(McpBridgeReply::Json(resp));
            }
            return Ok(reply);
        }

        if method == Some("tools/call") {
            if guard.observed_tool_schemas.is_empty() {
                self.refresh_slot_tool_schemas(
                    &mut guard,
                    &slot,
                    registration,
                    runtime,
                    ledger_sink,
                    active_turn,
                )
                .await?;
            }
            if !active_turn.is_active() {
                return Err(McpHubError::InactiveTurn);
            }
            let tool_name = extract_called_tool_name(obj, &registration.server_id)?;
            let is_write = authorize_mcp_tool_call(
                &tool_name,
                registration,
                claims.read_only_tools,
                guard
                    .observed_tool_schemas
                    .get(&tool_name)
                    .map(String::as_str),
                guard.observed_destructive_tools.contains(&tool_name),
                guard.observed_non_readonly_tools.contains(&tool_name),
            )?;
            if is_write {
                let idempotency_key = resolve_write_idempotency_key(
                    claims,
                    &registration.server_id,
                    &tool_name,
                    &id,
                    obj,
                    idempotency_header,
                );
                return self
                    .execute_fenced_write_tool_call(
                        guard,
                        &slot,
                        claims,
                        registration,
                        obj,
                        id,
                        &tool_name,
                        &idempotency_key,
                        runtime,
                        ledger_sink,
                        active_turn,
                    )
                    .await;
            }
        }

        if !active_turn.is_active() {
            return Err(McpHubError::InactiveTurn);
        }
        self.dispatch_authorized_request(
            &mut guard,
            &slot,
            registration,
            obj,
            id,
            runtime,
            ledger_sink,
            true,
            active_turn,
        )
        .await
    }
}

pub(crate) fn extract_tools_call_name_hint(payload: &Value) -> Option<String> {
    let obj = payload.as_object()?;
    if obj.get("method").and_then(Value::as_str) != Some("tools/call") {
        return None;
    }
    obj.get("params")
        .and_then(|params| params.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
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
