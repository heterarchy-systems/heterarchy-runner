//! Per-run MCP telemetry accumulation, live bridge event emission, and server status snapshots.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};

use heterarchy_runner_core::{
    CliActionKind, CliLiveEvent, McpServerRegistration, McpServerStatusItem,
    McpServersListResponse, McpTransportConfig, MountedMcpExecutionSummary, MountedMcpReceiptItem,
    MountedMcpServer, PinnedMcpTool, RunMcpExecutionReceipt,
};

use super::acl::filter_observed_tools_for_policy;
use super::stdio_slot::{PrewarmedStdioSlot, SlotTelemetry};
use super::{
    RunnerMcpHub, ZERO_TOOLS_PROBE_DETAIL, ZERO_TOOLS_RECEIPT_ERROR, find_mcp_registration,
};
use crate::stream_hub::RunStreamJournal;
use crate::sync::lock_or_recover;

const MAX_TOOLS_CALLED_PER_SERVER: usize = 64;

struct PerServerRunTelemetry {
    item: MountedMcpReceiptItem,
    pinned_tools: Vec<PinnedMcpTool>,
    observed_tools_list_in_run: bool,
    tool_calls_ok: u64,
    tool_calls_failed: u64,
    tools_called: Vec<String>,
}

pub(super) struct RunMcpTelemetryState {
    servers: Vec<PerServerRunTelemetry>,
    journal: Option<Arc<RunStreamJournal>>,
}

impl RunMcpTelemetryState {
    fn server_mut(&mut self, server_id: &str) -> Option<&mut PerServerRunTelemetry> {
        self.servers
            .iter_mut()
            .find(|server| server.item.server_id == server_id)
    }
}

impl RunnerMcpHub {
    fn slots_snapshot(&self) -> HashMap<String, Arc<PrewarmedStdioSlot>> {
        lock_or_recover(&self.slots).clone()
    }

    fn run_telemetry(&self, key: &str) -> Option<Arc<StdMutex<RunMcpTelemetryState>>> {
        lock_or_recover(&self.run_telemetry).get(key).cloned()
    }

    /// Snapshot live mounted MCP server receipt items for `CliRunStartedEvent`. `mounted` must
    /// have been resolved from `registrations`.
    #[must_use]
    pub(crate) fn snapshot_mounted_receipt_items(
        &self,
        mounted: &[MountedMcpServer],
        registrations: &[McpServerRegistration],
        read_only_tools: bool,
    ) -> Vec<MountedMcpReceiptItem> {
        let slots = self.slots_snapshot();
        mounted
            .iter()
            .filter_map(|server| {
                let registration = find_mcp_registration(registrations, &server.server_id)?;
                let telemetry = if server.uses_bridge_auth {
                    slots
                        .get(&server.server_id)
                        .map(|slot| slot.snapshot_telemetry())
                        .unwrap_or_default()
                } else {
                    SlotTelemetry::default()
                };
                let (tools_count, available_tools) = telemetry
                    .observed_tools
                    .map(|observed| {
                        filter_observed_tools_for_policy(
                            &observed,
                            &registration.pinned_tools,
                            read_only_tools,
                        )
                    })
                    .unzip();
                Some(MountedMcpReceiptItem {
                    server_id: server.server_id.clone(),
                    transport: registration.transport.label().to_owned(),
                    access_class: server.access_class,
                    read_only_tools,
                    bridged: server.uses_bridge_auth,
                    warm_running: telemetry.warm_running,
                    initialized: telemetry.initialized,
                    tools_count,
                    available_tools: available_tools.unwrap_or_default(),
                    last_error: telemetry.last_error,
                })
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
            .map(|item| PerServerRunTelemetry {
                pinned_tools: find_mcp_registration(registrations, &item.server_id)
                    .map_or_else(Vec::new, |registration| registration.pinned_tools.clone()),
                item,
                observed_tools_list_in_run: false,
                tool_calls_ok: 0,
                tool_calls_failed: 0,
                tools_called: Vec::new(),
            })
            .collect();
        lock_or_recover(&self.run_telemetry).insert(
            telemetry_key,
            Arc::new(StdMutex::new(RunMcpTelemetryState { servers, journal })),
        );
    }

    /// Record the policy-filtered tool count and names one `tools/list` returned during a turn.
    pub(super) fn record_run_mcp_tools_list(
        &self,
        turn_nonce: &str,
        server_id: &str,
        (tools_count, available_tools): (usize, Vec<String>),
        server_has_no_tools: bool,
    ) {
        let Some(run) = self.run_telemetry(turn_nonce) else {
            return;
        };
        let mut run = lock_or_recover(&run);
        let Some(entry) = run.server_mut(server_id) else {
            return;
        };
        entry.observed_tools_list_in_run = true;
        entry.item.initialized = true;
        entry.item.tools_count = Some(tools_count);
        entry.item.available_tools = available_tools;
        if server_has_no_tools {
            entry
                .item
                .last_error
                .get_or_insert_with(|| ZERO_TOOLS_RECEIPT_ERROR.to_owned());
        } else if entry.tool_calls_failed == 0 {
            entry.item.last_error = None;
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
        let Some(run) = self.run_telemetry(turn_nonce) else {
            return;
        };
        let journal = {
            let mut run = lock_or_recover(&run);
            if let Some(entry) = run.server_mut(server_id) {
                if status == "ok" {
                    entry.tool_calls_ok += 1;
                } else {
                    entry.tool_calls_failed += 1;
                    if detail.is_some() {
                        entry.item.last_error.clone_from(&detail);
                    }
                }
                if entry.tools_called.len() < MAX_TOOLS_CALLED_PER_SERVER
                    && !entry.tools_called.iter().any(|name| name == tool_name)
                {
                    entry.tools_called.push(tool_name.to_owned());
                }
            }
            run.journal.clone()
        };
        if let Some(journal) = journal {
            let action_label = match status {
                "ok" => "MCP 도구 호출 완료",
                "denied" => "MCP 도구 호출 거부",
                _ => "MCP 도구 호출 오류",
            };
            journal.record_live(CliLiveEvent {
                sequence: 0,
                event_type: "mcp_bridge".to_owned(),
                item_type: Some(format!("mcp__{server_id}__{tool_name}")),
                status: Some(status.to_owned()),
                action_kind: CliActionKind::Tool,
                action_label: action_label.to_owned(),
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
        let run = lock_or_recover(&self.run_telemetry).remove(telemetry_key)?;
        let entries = std::mem::take(&mut lock_or_recover(&run).servers);
        let slots = self.slots_snapshot();
        let servers = entries
            .into_iter()
            .map(|entry| {
                let live = slots
                    .get(&entry.item.server_id)
                    .filter(|_| entry.item.bridged)
                    .map(|slot| slot.snapshot_telemetry());
                summarize_server(entry, live)
            })
            .collect();
        Some(RunMcpExecutionReceipt { servers })
    }

    /// Build a redacted status snapshot of all configured MCP servers (`GET /v1/mcp/servers`).
    #[must_use]
    pub fn list_servers(
        &self,
        registrations: &[McpServerRegistration],
        bridge_url_for: impl Fn(&str) -> String,
    ) -> McpServersListResponse {
        let slots = self.slots_snapshot();
        let servers = registrations
            .iter()
            .map(|reg| {
                let telemetry = slots
                    .get(&reg.server_id)
                    .map(|slot| slot.snapshot_telemetry())
                    .unwrap_or_default();
                let (command, args, url) = match &reg.transport {
                    McpTransportConfig::Stdio { command, args, .. } => {
                        (Some(command.clone()), args.clone(), None)
                    }
                    McpTransportConfig::StreamableHttp { url } => {
                        (None, Vec::new(), Some(url.clone()))
                    }
                };
                McpServerStatusItem {
                    server_id: reg.server_id.clone(),
                    transport: reg.transport.label().to_owned(),
                    access_class: reg.access_class,
                    enabled: reg.enabled,
                    command,
                    args,
                    env_keys: reg.env_keys(),
                    url,
                    bridge_url: Some(bridge_url_for(&reg.server_id)),
                    warm_running: telemetry.warm_running,
                    initialized: telemetry.initialized,
                    pid: telemetry.pid,
                    tools_count: telemetry.tools_count(),
                    last_error: telemetry.last_error,
                }
            })
            .collect();
        McpServersListResponse { servers }
    }
}

/// Merge what a run recorded with the bridged slot's final state.
fn summarize_server(
    entry: PerServerRunTelemetry,
    live: Option<SlotTelemetry>,
) -> MountedMcpExecutionSummary {
    let mut item = entry.item;
    if let Some(live) = live {
        item.warm_running = live.warm_running;
        item.initialized |= live.initialized;
        if !entry.observed_tools_list_in_run
            && let Some(observed) = &live.observed_tools
        {
            let (count, names) = filter_observed_tools_for_policy(
                observed,
                &entry.pinned_tools,
                item.read_only_tools,
            );
            item.tools_count = Some(count);
            item.available_tools = names;
            if entry.tool_calls_failed == 0 && !observed.is_empty() {
                item.last_error = item.last_error.filter(|err| {
                    err != ZERO_TOOLS_PROBE_DETAIL && err != ZERO_TOOLS_RECEIPT_ERROR
                });
            }
        }
        item.last_error = item.last_error.or(live.last_error);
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
        tools_called: entry.tools_called,
    }
}
