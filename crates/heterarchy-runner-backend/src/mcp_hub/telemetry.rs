//! Per-run MCP telemetry accumulation, live bridge event emission, and server status snapshots.

use std::sync::{Arc, Mutex as StdMutex};

use heterarchy_runner_core::{
    CliActionKind, CliLiveEvent, McpServerRegistration, McpServerStatusItem,
    McpServersListResponse, McpToolAccess, McpTransportConfig, MountedMcpExecutionSummary,
    MountedMcpReceiptItem, MountedMcpServer, PinnedMcpTool, RunMcpExecutionReceipt,
};

use super::acl::filter_observed_tools_for_policy;
use super::stdio_slot::SlotTelemetry;
use super::{
    RunnerMcpHub, ZERO_TOOLS_PROBE_DETAIL, ZERO_TOOLS_RECEIPT_ERROR, find_mcp_registration,
};
use crate::stream_hub::RunStreamJournal;

const MAX_TOOLS_CALLED_PER_SERVER: usize = 64;

pub(super) struct PerServerRunTelemetry {
    item: MountedMcpReceiptItem,
    pinned_tools: Vec<PinnedMcpTool>,
    observed_tools_list_in_run: bool,
    raw_tools_zero: bool,
    tool_calls_ok: u64,
    tool_calls_failed: u64,
    tools_called: Vec<String>,
}

pub(super) struct RunMcpTelemetryState {
    servers: Vec<PerServerRunTelemetry>,
    journal: Option<Arc<RunStreamJournal>>,
}

impl RunnerMcpHub {
    /// Snapshot live mounted MCP server receipt items for `CliRunStartedEvent`.
    #[must_use]
    pub(crate) fn snapshot_mounted_receipt_items(
        &self,
        mounted: &[MountedMcpServer],
        registrations: &[McpServerRegistration],
        read_only_tools: bool,
    ) -> Vec<MountedMcpReceiptItem> {
        let slot_map = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        mounted
            .iter()
            .map(|srv| {
                let registration = find_mcp_registration(registrations, &srv.server_id);
                let transport = registration.map_or_else(
                    || {
                        if srv.uses_bridge_auth {
                            "stdio".to_owned()
                        } else {
                            "streamable_http".to_owned()
                        }
                    },
                    |reg| match &reg.transport {
                        McpTransportConfig::Stdio { .. } => "stdio".to_owned(),
                        McpTransportConfig::StreamableHttp { .. } => "streamable_http".to_owned(),
                    },
                );
                let telemetry = if srv.uses_bridge_auth {
                    slot_map
                        .get(&srv.server_id)
                        .map(|slot| slot.snapshot_telemetry())
                        .unwrap_or_default()
                } else {
                    SlotTelemetry::default()
                };
                let (tools_count, available_tools) = if telemetry.tools_count.is_some() {
                    let fallback_pins: Vec<PinnedMcpTool>;
                    let pinned_tools: &[PinnedMcpTool] = if let Some(reg) = registration {
                        reg.pinned_tools.as_slice()
                    } else if read_only_tools {
                        fallback_pins = srv
                            .read_tool_pins
                            .iter()
                            .map(|pin| PinnedMcpTool {
                                tool_name: pin.tool_name.clone(),
                                input_schema_hash: pin.input_schema_hash.clone(),
                                access: McpToolAccess::Read,
                            })
                            .collect();
                        fallback_pins.as_slice()
                    } else {
                        &[]
                    };
                    let (filtered_count, filtered_names) = filter_observed_tools_for_policy(
                        &telemetry.observed_tools,
                        pinned_tools,
                        read_only_tools,
                    );
                    (Some(filtered_count), filtered_names)
                } else {
                    (None, Vec::new())
                };
                let last_error = if srv.uses_bridge_auth
                    && telemetry.warm_running
                    && telemetry.initialized
                    && telemetry.tools_count == Some(0)
                {
                    telemetry
                        .last_error
                        .or_else(|| Some(ZERO_TOOLS_RECEIPT_ERROR.to_owned()))
                } else {
                    telemetry.last_error
                };
                MountedMcpReceiptItem {
                    server_id: srv.server_id.clone(),
                    transport,
                    access_class: srv.access_class,
                    read_only_tools,
                    bridged: srv.uses_bridge_auth,
                    warm_running: telemetry.warm_running,
                    initialized: telemetry.initialized,
                    tools_count,
                    available_tools,
                    last_error,
                }
            })
            .collect()
    }

    /// Attach per-run MCP telemetry tracking for a turn keyed by `telemetry_key`.
    pub(crate) fn attach_run_telemetry(
        &self,
        telemetry_key: String,
        items: Vec<MountedMcpReceiptItem>,
        registrations: &[McpServerRegistration],
        journal: Option<Arc<RunStreamJournal>>,
    ) {
        if items.is_empty() {
            return;
        }
        let servers = items
            .into_iter()
            .map(|item| {
                let pinned_tools = find_mcp_registration(registrations, &item.server_id)
                    .map_or_else(Vec::new, |reg| reg.pinned_tools.clone());
                PerServerRunTelemetry {
                    item,
                    pinned_tools,
                    observed_tools_list_in_run: false,
                    raw_tools_zero: false,
                    tool_calls_ok: 0,
                    tool_calls_failed: 0,
                    tools_called: Vec::new(),
                }
            })
            .collect();
        let entry = Arc::new(StdMutex::new(RunMcpTelemetryState { servers, journal }));
        let mut map = self
            .run_telemetry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.insert(telemetry_key, entry);
    }

    /// Update observed tool count and ACL-filtered tool names for a mounted server during an active turn.
    pub(crate) fn record_run_mcp_tools_list(
        &self,
        turn_nonce: &str,
        server_id: &str,
        tools_count: usize,
        available_tools: Vec<String>,
        raw_tools_zero: bool,
    ) {
        let Some(handle) = self
            .run_telemetry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(turn_nonce)
            .cloned()
        else {
            return;
        };
        let mut telemetry = handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = telemetry
            .servers
            .iter_mut()
            .find(|srv| srv.item.server_id == server_id)
        {
            entry.item.initialized = true;
            entry.item.tools_count = Some(tools_count);
            entry.item.available_tools = available_tools;
            entry.observed_tools_list_in_run = true;
            entry.raw_tools_zero = raw_tools_zero;
            if raw_tools_zero {
                if entry.item.last_error.is_none() {
                    entry.item.last_error = Some(ZERO_TOOLS_RECEIPT_ERROR.to_owned());
                }
            } else if entry.tool_calls_failed == 0 {
                entry.item.last_error = None;
            }
        }
    }

    /// Record one bridged MCP `tools/call` attempt in per-run receipts and push a live
    /// `mcp_bridge` event into the run's SSE replay journal when attached.
    pub(crate) fn record_run_mcp_tool_call(
        &self,
        turn_nonce: &str,
        server_id: &str,
        tool_name: &str,
        status: &str,
        detail: Option<String>,
    ) {
        let Some(handle) = self
            .run_telemetry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(turn_nonce)
            .cloned()
        else {
            return;
        };
        let journal = {
            let mut telemetry = handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = telemetry
                .servers
                .iter_mut()
                .find(|srv| srv.item.server_id == server_id)
            {
                if status == "ok" {
                    entry.tool_calls_ok = entry.tool_calls_ok.saturating_add(1);
                } else {
                    entry.tool_calls_failed = entry.tool_calls_failed.saturating_add(1);
                    if let Some(err_detail) = detail.as_ref() {
                        entry.item.last_error = Some(err_detail.clone());
                    }
                }
                if !entry.tools_called.iter().any(|name| name == tool_name)
                    && entry.tools_called.len() < MAX_TOOLS_CALLED_PER_SERVER
                {
                    entry.tools_called.push(tool_name.to_owned());
                }
            }
            telemetry.journal.clone()
        };
        if let Some(journal) = journal {
            let action_label = match status {
                "ok" => "MCP 도구 호출 완료",
                "denied" => "MCP 도구 호출 거부",
                _ => "MCP 도구 호출 오류",
            }
            .to_owned();
            journal.record_live(CliLiveEvent {
                sequence: 0,
                event_type: "mcp_bridge".to_owned(),
                item_type: Some(format!("mcp__{server_id}__{tool_name}")),
                status: Some(status.to_owned()),
                action_kind: CliActionKind::Tool,
                action_label,
                detail,
                reasoning_summary: None,
                text_preview: None,
            });
        }
    }

    /// Detach per-run MCP telemetry and assemble the verified [`RunMcpExecutionReceipt`].
    #[must_use]
    pub(crate) fn finalize_run_telemetry(
        &self,
        telemetry_key: &str,
    ) -> Option<RunMcpExecutionReceipt> {
        let handle = self
            .run_telemetry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(telemetry_key)?;
        let slot_map = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let telemetry = handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let servers: Vec<MountedMcpExecutionSummary> = telemetry
            .servers
            .iter()
            .map(|entry| {
                let mut item = entry.item.clone();
                let mut raw_tools_zero = entry.raw_tools_zero;
                if item.bridged
                    && let Some(slot) = slot_map.get(&item.server_id)
                {
                    let live = slot.snapshot_telemetry();
                    item.warm_running = live.warm_running;
                    item.initialized = item.initialized || live.initialized;
                    if !entry.observed_tools_list_in_run && live.tools_count.is_some() {
                        raw_tools_zero = live.tools_count == Some(0);
                        let (filtered_count, filtered_names) = filter_observed_tools_for_policy(
                            &live.observed_tools,
                            &entry.pinned_tools,
                            item.read_only_tools,
                        );
                        item.tools_count = Some(filtered_count);
                        item.available_tools = filtered_names;
                        if entry.tool_calls_failed == 0
                            && !raw_tools_zero
                            && item.last_error.as_deref().is_some_and(|err| {
                                err == ZERO_TOOLS_PROBE_DETAIL || err == ZERO_TOOLS_RECEIPT_ERROR
                            })
                        {
                            item.last_error = None;
                        }
                    }
                    if item.last_error.is_none() {
                        item.last_error = live.last_error;
                    }
                }
                if item.bridged
                    && item.warm_running
                    && item.initialized
                    && item.tools_count == Some(0)
                    && raw_tools_zero
                    && item.last_error.is_none()
                {
                    item.last_error = Some(ZERO_TOOLS_RECEIPT_ERROR.to_owned());
                }
                MountedMcpExecutionSummary {
                    server_id: item.server_id,
                    transport: item.transport,
                    access_class: item.access_class,
                    read_only_tools: item.read_only_tools,
                    bridged: item.bridged,
                    warm_running: item.warm_running,
                    initialized: item.initialized,
                    tools_count: item.tools_count,
                    available_tools: item.available_tools,
                    last_error: item.last_error,
                    tool_calls_ok: entry.tool_calls_ok,
                    tool_calls_failed: entry.tool_calls_failed,
                    tools_called: entry.tools_called.clone(),
                }
            })
            .collect();
        (!servers.is_empty()).then_some(RunMcpExecutionReceipt { servers })
    }

    /// Build a redacted status snapshot of all configured MCP servers (`GET /v1/mcp/servers`).
    #[must_use]
    pub fn list_servers(
        &self,
        registrations: &[McpServerRegistration],
        bridge_url_for: impl Fn(&str) -> String,
    ) -> McpServersListResponse {
        let slot_map = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut servers = Vec::with_capacity(registrations.len());
        for reg in registrations {
            let telemetry = slot_map
                .get(&reg.server_id)
                .map(|slot| slot.snapshot_telemetry())
                .unwrap_or_default();
            let (transport, command, args, env_keys, url, bridge_url) = match &reg.transport {
                McpTransportConfig::Stdio { command, args, .. } => (
                    "stdio".to_owned(),
                    Some(command.clone()),
                    args.clone(),
                    reg.env_keys(),
                    None,
                    Some(bridge_url_for(&reg.server_id)),
                ),
                McpTransportConfig::StreamableHttp { url } => (
                    "streamable_http".to_owned(),
                    None,
                    Vec::new(),
                    Vec::new(),
                    Some(url.clone()),
                    Some(bridge_url_for(&reg.server_id)),
                ),
            };
            servers.push(McpServerStatusItem {
                server_id: reg.server_id.clone(),
                transport,
                access_class: reg.access_class,
                enabled: reg.enabled,
                command,
                args,
                env_keys,
                url,
                bridge_url,
                warm_running: telemetry.warm_running,
                initialized: telemetry.initialized,
                pid: telemetry.pid,
                tools_count: telemetry.tools_count,
                last_error: telemetry.last_error,
            });
        }
        McpServersListResponse { servers }
    }
}
