//! Per-server hub slot: locked child state, telemetry, and JSON-RPC dispatch with one safe retry.

use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use heterarchy_runner_core::{
    McpServerRegistration, McpTransportConfig, McpTurnActivationState, ProcessLedgerSink,
    WarmLedgerEvent,
};
use serde_json::{Map, Value, json};
use tokio::sync::Mutex as TokioMutex;

use super::acl::{ObservedMcpTool, observe_tools};
use super::stdio_child::{LiveStdioMcpChild, broken_pipe, json_line};
use super::streamable_http::send_streamable_http_rpc;
use super::{McpBridgeReply, McpHubError, McpHubRuntimeContext, ZERO_TOOLS_RECEIPT_ERROR};
use crate::sync::lock_or_recover;

/// Id 1 belongs to the hub's own `initialize` request.
const FIRST_RPC_ID: u64 = 2;

#[derive(Debug, Default, Clone)]
pub(super) struct SlotTelemetry {
    pub(super) warm_running: bool,
    pub(super) initialized: bool,
    pub(super) pid: Option<u32>,
    /// `None` until a `tools/list` reply was observed on the current child.
    pub(super) observed_tools: Option<Arc<[ObservedMcpTool]>>,
    pub(super) last_error: Option<String>,
}

impl SlotTelemetry {
    pub(super) fn tools_count(&self) -> Option<usize> {
        self.observed_tools.as_ref().map(|tools| tools.len())
    }

    pub(super) fn record_observed_tools(
        &mut self,
        observed: Arc<[ObservedMcpTool]>,
        zero_tools_error: &str,
    ) {
        self.last_error = observed.is_empty().then(|| zero_tools_error.to_owned());
        self.observed_tools = Some(observed);
    }
}

/// Explicit turn activation boundary distinguishing unbound probes from active CLI turns.
#[derive(Clone, Copy)]
pub(super) enum TurnGuard<'a> {
    UnboundProbe,
    Active(&'a McpTurnActivationState),
}

impl TurnGuard<'_> {
    pub(super) fn ensure_active(self) -> Result<(), McpHubError> {
        match self {
            Self::Active(turn) if !turn.is_active() => Err(McpHubError::InactiveTurn),
            Self::UnboundProbe | Self::Active(_) => Ok(()),
        }
    }
}

#[derive(Default)]
pub(super) struct StdioSlotState {
    pub(super) live: Option<LiveStdioMcpChild>,
    next_rpc_id: u64,
    pub(super) removed: bool,
    pub(super) observed_tools: Arc<[ObservedMcpTool]>,
    /// Configuration `observed_tools` was learned under.
    config_fingerprint: Option<String>,
}

#[derive(Default)]
pub(super) struct PrewarmedStdioSlot {
    pub(super) gate: TokioMutex<StdioSlotState>,
    telemetry: StdMutex<SlotTelemetry>,
}

impl PrewarmedStdioSlot {
    pub(super) fn snapshot_telemetry(&self) -> SlotTelemetry {
        lock_or_recover(&self.telemetry).clone()
    }

    pub(super) fn update_telemetry(&self, update: impl FnOnce(&mut SlotTelemetry)) {
        update(&mut lock_or_recover(&self.telemetry));
    }

    pub(super) fn forget_observed_tools(&self, state: &mut StdioSlotState) {
        state.observed_tools = Arc::default();
        self.update_telemetry(|t| t.observed_tools = None);
    }

    /// Reap the live child, if any, and return its ledger key once the reap is confirmed.
    pub(super) async fn drain(
        &self,
        state: &mut StdioSlotState,
        grace: Duration,
    ) -> Option<String> {
        let reaped_key = state.live.take()?.drain(grace).await;
        state.observed_tools = Arc::default();
        self.update_telemetry(|t| {
            *t = SlotTelemetry {
                last_error: t.last_error.take(),
                ..SlotTelemetry::default()
            };
        });
        reaped_key
    }
}

/// One caller's access to a slot: whom it serves, how to respawn the child, and where process
/// ledger events go.
#[derive(Clone, Copy)]
pub(super) struct SlotCall<'a> {
    pub(super) slot: &'a PrewarmedStdioSlot,
    pub(super) registration: &'a McpServerRegistration,
    pub(super) runtime: &'a McpHubRuntimeContext,
    pub(super) ledger_sink: &'a ProcessLedgerSink,
    pub(super) turn: TurnGuard<'a>,
}

impl SlotCall<'_> {
    /// Forget tools learned under another configuration, and make sure a stdio slot holds a child
    /// running the registered one.
    pub(super) async fn ensure_live_child(
        self,
        state: &mut StdioSlotState,
    ) -> Result<(), McpHubError> {
        let desired = self.registration.config_fingerprint();
        let previous = state.config_fingerprint.replace(desired.clone());
        if previous.is_some_and(|previous| previous != desired) {
            self.slot.forget_observed_tools(state);
        }
        if !matches!(
            self.registration.transport,
            McpTransportConfig::Stdio { .. }
        ) {
            return Ok(());
        }
        if state
            .live
            .as_ref()
            .is_some_and(|live| live.matches_config(&desired) && !live.is_stdout_closed())
        {
            return Ok(());
        }
        self.drain(state).await;
        match LiveStdioMcpChild::spawn(self.registration, self.runtime, self.ledger_sink).await {
            Ok(child) => {
                self.slot.update_telemetry(|t| {
                    *t = SlotTelemetry {
                        warm_running: true,
                        initialized: true,
                        pid: Some(child.pid()),
                        ..SlotTelemetry::default()
                    };
                });
                state.live = Some(child);
                state.next_rpc_id = FIRST_RPC_ID;
                Ok(())
            }
            Err(err) => {
                self.slot.update_telemetry(|t| {
                    *t = SlotTelemetry {
                        last_error: Some(err.to_string()),
                        ..SlotTelemetry::default()
                    };
                });
                Err(err)
            }
        }
    }

    pub(super) async fn send_notification(
        self,
        state: &mut StdioSlotState,
        payload: &Value,
    ) -> Result<McpBridgeReply, McpHubError> {
        self.turn.ensure_active()?;
        let server_id = &self.registration.server_id;
        if let McpTransportConfig::StreamableHttp { url } = &self.registration.transport {
            return send_streamable_http_rpc(server_id, url, payload, None).await;
        }
        let line = json_line(payload);
        let mut may_retry = true;
        loop {
            self.turn.ensure_active()?;
            let sent = match state.live.as_mut() {
                Some(child) => child.notify(&line).await,
                None => Err(broken_pipe(server_id, String::new())),
            };
            match sent {
                Ok(()) => return Ok(McpBridgeReply::Accepted),
                Err(err) => self.recover(state, err, may_retry).await?,
            }
            may_retry = false;
        }
    }

    /// Send one request and return its reply under the caller's own id. A broken pipe is retried
    /// once on a fresh child only when `may_retry`, which must stay `false` for writes.
    pub(super) async fn send_request(
        self,
        state: &mut StdioSlotState,
        request: &Map<String, Value>,
        caller_id: &Value,
        mut may_retry: bool,
    ) -> Result<McpBridgeReply, McpHubError> {
        self.turn.ensure_active()?;
        let server_id = &self.registration.server_id;
        let mut forwarded = Value::Object(request.clone());
        if let McpTransportConfig::StreamableHttp { url } = &self.registration.transport {
            forwarded["id"] = caller_id.clone();
            return send_streamable_http_rpc(server_id, url, &forwarded, Some(caller_id)).await;
        }
        loop {
            self.turn.ensure_active()?;
            let hub_id = state.next_rpc_id;
            state.next_rpc_id = hub_id.saturating_add(1);
            forwarded["id"] = Value::from(hub_id);

            let (reply, tools_list_changed) = match state.live.as_mut() {
                Some(child) => {
                    let reply = child.request(hub_id, &json_line(&forwarded)).await;
                    (reply, child.take_tools_list_changed())
                }
                None => (Err(broken_pipe(server_id, String::new())), false),
            };
            if tools_list_changed {
                self.slot.forget_observed_tools(state);
            }
            match reply {
                Ok(mut response) => {
                    if let Some(object) = response.as_object_mut() {
                        object.insert("id".to_owned(), caller_id.clone());
                    }
                    return Ok(McpBridgeReply::Json(response));
                }
                Err(err) => self.recover(state, err, may_retry).await?,
            }
            may_retry = false;
        }
    }

    /// Learn the live tool schemas needed to authorize a `tools/call` made before any `tools/list`.
    pub(super) async fn refresh_observed_tools(
        self,
        state: &mut StdioSlotState,
    ) -> Result<(), McpHubError> {
        let request = Map::from_iter([
            ("jsonrpc".to_owned(), Value::from("2.0")),
            ("method".to_owned(), Value::from("tools/list")),
            ("params".to_owned(), json!({})),
        ]);
        let reply = self
            .send_request(state, &request, &Value::from("acl-schema-refresh"), true)
            .await?;
        if let McpBridgeReply::Json(response) = reply
            && response.get("error").is_none()
        {
            self.record_observed_tools(state, &response);
        }
        Ok(())
    }

    /// Replace the slot's observed tools with those in a `tools/list` response.
    pub(super) fn record_observed_tools(self, state: &mut StdioSlotState, response: &Value) {
        state.observed_tools = observe_tools(response);
        self.slot.update_telemetry(|t| {
            t.initialized = true;
            t.record_observed_tools(Arc::clone(&state.observed_tools), ZERO_TOOLS_RECEIPT_ERROR);
        });
    }

    /// Drop the failed child, then respawn it if one more attempt is allowed.
    async fn recover(
        self,
        state: &mut StdioSlotState,
        err: McpHubError,
        may_retry: bool,
    ) -> Result<(), McpHubError> {
        self.drain(state).await;
        if may_retry && matches!(err, McpHubError::BrokenPipe { .. }) {
            return self.ensure_live_child(state).await;
        }
        self.slot
            .update_telemetry(|t| t.last_error = Some(err.to_string()));
        Err(err)
    }

    async fn drain(self, state: &mut StdioSlotState) {
        if let Some(ledger_key) = self.slot.drain(state, self.runtime.termination_grace).await {
            self.ledger_sink
                .emit(WarmLedgerEvent::Drained { ledger_key })
                .await;
        }
    }
}
