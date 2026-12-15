//! Local pre-warmed stdio MCP server supervision and loopback Streamable HTTP
//! JSON-RPC multiplexing hub (`R2`).
//!
//! Each enabled `stdio` [`McpServerRegistration`] is spawned at most once in an
//! isolated OS process group (`pgid == pid`), initialized once via the MCP
//! `initialize` -> `notifications/initialized` handshake, tracked in
//! `active_processes.json`, and multiplexed across concurrent `codex`, `claude`,
//! and `agy` runs behind a per-instance 256-bit capability bearer token.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use heterarchy_runner_core::command::build_scrubbed_env_from_with_excluded;
use heterarchy_runner_core::{
    McpServerProbeResponse, McpServerRegistration, McpServerStatusItem, McpServersListResponse,
    McpTransportConfig, SpawnedProcessHandle, TempIsolatedCwd, ValidatedEnvContext,
    WarmLedgerEvent, current_system_boot_id, spawn_group_isolated_with_stdio,
    terminate_owned_group, validate_cli_executable_path_with_excluded,
};
use serde_json::{Map, Value, json};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::pipe;
use tokio::sync::{Mutex as TokioMutex, mpsc};
use uuid::Uuid;

const MCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MCP_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const MCP_PIPE_READ_CHUNK_BYTES: usize = 8 * 1024;
const MAX_MCP_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_STDERR_TAIL_BYTES: usize = 16 * 1024;
const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Result returned by [`RunnerMcpHub::forward_json_rpc`].
#[derive(Debug, Clone)]
pub enum McpBridgeReply {
    /// JSON-RPC response object returned as HTTP `200 application/json`.
    Json(Value),
    /// JSON-RPC notification acknowledged as HTTP `202 Accepted`.
    Accepted,
}

/// Errors produced by [`RunnerMcpHub`] while supervising or multiplexing MCP traffic.
#[derive(Debug, Error)]
pub enum McpHubError {
    #[error("MCP hub is shutting down")]
    ShuttingDown,
    #[error("invalid MCP JSON-RPC payload: {0}")]
    InvalidPayload(String),
    #[error("MCP server {server_id:?} is not a stdio server")]
    NotStdioServer { server_id: String },
    #[error("MCP server {server_id:?} is disabled")]
    ServerDisabled { server_id: String },
    #[error("failed to spawn stdio MCP server {server_id:?}: {detail}")]
    SpawnFailed { server_id: String, detail: String },
    #[error("stdio MCP server {server_id:?} handshake failed: {detail}")]
    HandshakeFailed { server_id: String, detail: String },
    #[error("stdio MCP server {server_id:?} closed stdout unexpectedly{stderr}")]
    BrokenPipe { server_id: String, stderr: String },
    #[error("stdio MCP server {server_id:?} exceeded response timeout")]
    Timeout { server_id: String },
    #[error("stdio MCP server {server_id:?} emitted line exceeding {MAX_MCP_LINE_BYTES} bytes")]
    LineTooLarge { server_id: String },
}

/// Runtime context passed into hub operations for environment scrubbing and ledger tracking.
#[derive(Debug, Clone)]
pub struct McpHubRuntimeContext {
    pub excluded_build_root: Option<PathBuf>,
    pub home_override: Option<PathBuf>,
    pub termination_grace: Duration,
}

#[derive(Debug, Default, Clone)]
struct SlotTelemetry {
    warm_running: bool,
    initialized: bool,
    pid: Option<u32>,
    tools_count: Option<usize>,
    last_error: Option<String>,
}

struct McpPipeLineReader {
    rx: pipe::Receiver,
    pending: Vec<u8>,
    read_buf: Vec<u8>,
    eof: bool,
}

impl McpPipeLineReader {
    fn new(rx: pipe::Receiver) -> Self {
        Self {
            rx,
            pending: Vec::with_capacity(4096),
            read_buf: vec![0_u8; MCP_PIPE_READ_CHUNK_BYTES],
            eof: false,
        }
    }

    async fn next_line(&mut self, server_id: &str) -> Result<Option<String>, McpHubError> {
        loop {
            if let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
                let mut raw = self.pending.drain(..=pos).collect::<Vec<u8>>();
                if raw.last() == Some(&b'\n') {
                    raw.pop();
                }
                if raw.last() == Some(&b'\r') {
                    raw.pop();
                }
                return Ok(Some(String::from_utf8_lossy(&raw).into_owned()));
            }
            if self.eof {
                if self.pending.is_empty() {
                    return Ok(None);
                }
                let raw = std::mem::take(&mut self.pending);
                return Ok(Some(String::from_utf8_lossy(&raw).into_owned()));
            }
            match self.rx.read(&mut self.read_buf).await {
                Ok(0) | Err(_) => self.eof = true,
                Ok(n) => {
                    if self.pending.len().saturating_add(n) > MAX_MCP_LINE_BYTES {
                        return Err(McpHubError::LineTooLarge {
                            server_id: server_id.to_owned(),
                        });
                    }
                    self.pending.extend_from_slice(&self.read_buf[..n]);
                }
            }
        }
    }
}

struct LiveStdioMcpChild {
    config_fingerprint: String,
    ledger_key: String,
    handle: SpawnedProcessHandle,
    temp_cwd: TempIsolatedCwd,
    stdin: pipe::Sender,
    stdout: McpPipeLineReader,
    stderr: pipe::Receiver,
    stderr_eof: bool,
    stderr_tail: Vec<u8>,
    cached_initialize_result: Value,
}

impl LiveStdioMcpChild {
    fn stderr_diagnostic_suffix(&self) -> String {
        let trimmed = String::from_utf8_lossy(&self.stderr_tail);
        let text = trimmed.trim();
        if text.is_empty() {
            String::new()
        } else {
            format!(" (stderr: {text})")
        }
    }

    fn append_stderr(&mut self, bytes: &[u8]) {
        self.stderr_tail.extend_from_slice(bytes);
        if self.stderr_tail.len() > MAX_STDERR_TAIL_BYTES {
            let excess = self.stderr_tail.len() - MAX_STDERR_TAIL_BYTES;
            self.stderr_tail.drain(..excess);
        }
    }
}

struct StdioSlotState {
    live: Option<LiveStdioMcpChild>,
    next_rpc_id: u64,
    removed: bool,
}

impl Default for StdioSlotState {
    fn default() -> Self {
        Self {
            live: None,
            next_rpc_id: 2,
            removed: false,
        }
    }
}

struct PrewarmedStdioSlot {
    gate: TokioMutex<StdioSlotState>,
    telemetry: StdMutex<SlotTelemetry>,
}

impl PrewarmedStdioSlot {
    fn new() -> Self {
        Self {
            gate: TokioMutex::new(StdioSlotState::default()),
            telemetry: StdMutex::new(SlotTelemetry::default()),
        }
    }

    fn snapshot_telemetry(&self) -> SlotTelemetry {
        self.telemetry
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn update_telemetry(&self, update: impl FnOnce(&mut SlotTelemetry)) {
        if let Ok(mut guard) = self.telemetry.lock() {
            update(&mut guard);
        }
    }

    fn mark_drained(&self) {
        self.update_telemetry(|t| {
            t.warm_running = false;
            t.initialized = false;
            t.pid = None;
            t.tools_count = None;
        });
    }
}

/// Process-wide supervisor and Streamable HTTP multiplexer for pre-warmed stdio MCP servers.
pub struct RunnerMcpHub {
    bridge_token: String,
    slots: StdMutex<HashMap<String, Arc<PrewarmedStdioSlot>>>,
    shutting_down: AtomicBool,
}

impl fmt::Debug for RunnerMcpHub {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let slot_count = self.slots.lock().map_or(0, |map| map.len());
        formatter
            .debug_struct("RunnerMcpHub")
            .field("bridge_token", &"[REDACTED]")
            .field("slot_count", &slot_count)
            .field("shutting_down", &self.shutting_down.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for RunnerMcpHub {
    fn default() -> Self {
        Self::new()
    }
}

impl RunnerMcpHub {
    /// Construct a new hub with a freshly generated >=256-bit CSPRNG capability bearer token.
    #[must_use]
    pub fn new() -> Self {
        let bridge_token = format!(
            "{}{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        Self {
            bridge_token,
            slots: StdMutex::new(HashMap::new()),
            shutting_down: AtomicBool::new(false),
        }
    }

    /// Return the per-instance capability bearer token for child bridge authentication.
    #[must_use]
    pub fn bridge_token(&self) -> &str {
        &self.bridge_token
    }

    /// Constant-time comparison verifying a presented loopback bridge bearer token.
    #[must_use]
    pub fn verify_bridge_token(&self, presented: &str) -> bool {
        let expected = self.bridge_token.as_bytes();
        let candidate = presented.as_bytes();
        let mut diff = expected.len() ^ candidate.len();
        for (idx, &exp_byte) in expected.iter().enumerate() {
            let cand_byte = candidate.get(idx).copied().unwrap_or(0);
            diff |= usize::from(exp_byte ^ cand_byte);
        }
        diff == 0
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
            .map(|guard| guard.clone())
            .unwrap_or_default();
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
                    None,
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

    /// Forward one MCP JSON-RPC message to a pre-warmed stdio server, returning
    /// `-32601` for non-standard `server/discover`, multiplexing `initialize`,
    /// swallowing `notifications/initialized` and `notifications/roots/list_changed`,
    /// and remapping caller JSON-RPC `id`s cleanly.
    ///
    /// # Errors
    /// Returns [`McpHubError`] if the hub is shutting down, payload is malformed,
    /// spawning/handshake fails, or the stdio child times out or exits unexpectedly.
    pub async fn forward_json_rpc(
        &self,
        registration: &McpServerRegistration,
        payload: Value,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    ) -> Result<McpBridgeReply, McpHubError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(McpHubError::ShuttingDown);
        }
        if !registration.enabled {
            return Err(McpHubError::ServerDisabled {
                server_id: registration.server_id.clone(),
            });
        }
        if !matches!(registration.transport, McpTransportConfig::Stdio { .. }) {
            return Err(McpHubError::NotStdioServer {
                server_id: registration.server_id.clone(),
            });
        }
        let obj = payload.as_object().ok_or_else(|| {
            McpHubError::InvalidPayload("JSON-RPC payload must be a JSON object".to_owned())
        })?;
        let method = obj.get("method").and_then(Value::as_str);
        let caller_id = obj.get("id").cloned();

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

        if method == Some("server/discover")
            && let Some(id) = caller_id
        {
            return Ok(McpBridgeReply::Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": "Method not found",
                }
            })));
        }

        if method == Some("notifications/roots/list_changed") && caller_id.is_none() {
            return Ok(McpBridgeReply::Accepted);
        }

        self.ensure_live_child(&mut guard, &slot, registration, runtime, ledger_tx)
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
                    ledger_tx,
                )
                .await;
        };

        self.send_request_with_retry(&mut guard, &slot, registration, obj, id, runtime, ledger_tx)
            .await
    }

    /// Probe an MCP server registration (`POST /v1/mcp/servers/{server_id}/probe`),
    /// pre-warming stdio servers and running `tools/list` to report tool count and names.
    pub async fn probe_server(
        &self,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    ) -> McpServerProbeResponse {
        match &registration.transport {
            McpTransportConfig::StreamableHttp { url } => McpServerProbeResponse {
                server_id: registration.server_id.clone(),
                transport: "streamable_http".to_owned(),
                access_class: registration.access_class,
                healthy: registration.enabled,
                initialized: registration.enabled,
                pid: None,
                tools_count: None,
                tool_names: Vec::new(),
                detail: Some(if registration.enabled {
                    format!("streamable_http endpoint configured: {url}")
                } else {
                    "server is disabled".to_owned()
                }),
            },
            McpTransportConfig::Stdio { .. } => {
                let probe_payload = json!({
                    "jsonrpc": "2.0",
                    "id": "runner-probe",
                    "method": "tools/list",
                    "params": {},
                });
                match self
                    .forward_json_rpc(registration, probe_payload, runtime, ledger_tx)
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
                                detail: Some(detail),
                            };
                        }
                        let tool_names = extract_tool_names(&resp);
                        let tools_count = tool_names.len();
                        slot.update_telemetry(|t| {
                            t.tools_count = Some(tools_count);
                            t.last_error = None;
                        });
                        let telemetry = slot.snapshot_telemetry();
                        McpServerProbeResponse {
                            server_id: registration.server_id.clone(),
                            transport: "stdio".to_owned(),
                            access_class: registration.access_class,
                            healthy: true,
                            initialized: telemetry.initialized,
                            pid: telemetry.pid,
                            tools_count: Some(tools_count),
                            tool_names,
                            detail: None,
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
                            detail: Some(detail),
                        }
                    }
                }
            }
        }
    }

    /// Reconcile pre-warmed stdio children against a newly updated `mcp_servers`
    /// catalog, draining any removed, disabled, non-stdio, or fingerprint-changed
    /// children and returning their drained `active_processes.json` ledger keys.
    pub async fn reconcile_config(
        &self,
        registrations: &[McpServerRegistration],
        grace: Duration,
    ) -> Vec<String> {
        let desired: HashMap<&str, String> = registrations
            .iter()
            .filter(|reg| reg.enabled && matches!(reg.transport, McpTransportConfig::Stdio { .. }))
            .map(|reg| (reg.server_id.as_str(), reg.config_fingerprint()))
            .collect();

        let existing_slots: Vec<(String, Arc<PrewarmedStdioSlot>)> = self
            .slots
            .lock()
            .map(|guard| {
                guard
                    .iter()
                    .map(|(k, v)| (k.clone(), Arc::clone(v)))
                    .collect()
            })
            .unwrap_or_default();

        let mut drained_keys = Vec::new();
        let mut stale_slots: Vec<(String, Arc<PrewarmedStdioSlot>)> = Vec::new();
        for (server_id, slot) in existing_slots {
            let expected_fp = desired.get(server_id.as_str()).map(String::as_str);
            let mut guard = slot.gate.lock().await;
            let should_drain = match (&guard.live, expected_fp) {
                (Some(child), Some(fp)) => child.config_fingerprint != fp,
                (Some(_), None) => true,
                (None, _) => false,
            };
            if should_drain && let Some(live) = guard.live.take() {
                let key = drain_live_child(live, grace).await;
                slot.mark_drained();
                drained_keys.push(key);
            }
            if expected_fp.is_none() {
                guard.removed = true;
                stale_slots.push((server_id, Arc::clone(&slot)));
            }
        }

        if !stale_slots.is_empty()
            && let Ok(mut map) = self.slots.lock()
        {
            for (id, stale_slot) in stale_slots {
                if map
                    .get(&id)
                    .is_some_and(|current| Arc::ptr_eq(current, &stale_slot))
                {
                    map.remove(&id);
                }
            }
        }
        drained_keys
    }

    /// Gracefully shut down the hub, terminating and reaping all pre-warmed stdio
    /// `-pgid` process groups and returning their drained ledger keys.
    pub async fn shutdown(&self, grace: Duration) -> Vec<String> {
        self.shutting_down.store(true, Ordering::Release);
        let slots: Vec<(String, Arc<PrewarmedStdioSlot>)> = self
            .slots
            .lock()
            .map(|mut guard| guard.drain().collect())
            .unwrap_or_default();
        let mut drained_keys = Vec::new();
        for (_, slot) in slots {
            let mut guard = slot.gate.lock().await;
            guard.removed = true;
            if let Some(live) = guard.live.take() {
                let key = drain_live_child(live, grace).await;
                slot.mark_drained();
                drained_keys.push(key);
            }
        }
        drained_keys
    }

    fn get_or_create_slot(&self, server_id: &str) -> Arc<PrewarmedStdioSlot> {
        let mut guard = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(server_id.to_owned())
                .or_insert_with(|| Arc::new(PrewarmedStdioSlot::new())),
        )
    }

    fn find_slot(&self, server_id: &str) -> Option<Arc<PrewarmedStdioSlot>> {
        self.slots
            .lock()
            .ok()
            .and_then(|guard| guard.get(server_id).cloned())
    }

    async fn ensure_live_child(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    ) -> Result<(), McpHubError> {
        let desired_fp = registration.config_fingerprint();
        if let Some(live) = state.live.as_ref()
            && live.config_fingerprint == desired_fp
            && !live.stdout.eof
        {
            return Ok(());
        }
        if let Some(stale) = state.live.take() {
            let drained_key = drain_live_child(stale, runtime.termination_grace).await;
            emit_ledger(
                ledger_tx,
                WarmLedgerEvent::Drained {
                    ledger_key: drained_key,
                },
            )
            .await;
            slot.mark_drained();
        }

        let live = spawn_and_initialize_child(registration, desired_fp, runtime, ledger_tx).await;
        match live {
            Ok(child) => {
                let pid = child.handle.ownership().pid;
                state.live = Some(child);
                state.next_rpc_id = 2;
                slot.update_telemetry(|t| {
                    t.warm_running = true;
                    t.initialized = true;
                    t.pid = Some(pid);
                    t.last_error = None;
                });
                Ok(())
            }
            Err(err) => {
                slot.update_telemetry(|t| {
                    t.warm_running = false;
                    t.initialized = false;
                    t.pid = None;
                    t.last_error = Some(err.to_string());
                });
                Err(err)
            }
        }
    }

    async fn send_notification_with_retry(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        payload: &Value,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    ) -> Result<McpBridgeReply, McpHubError> {
        let mut line = serde_json::to_string(payload)
            .map_err(|err| McpHubError::InvalidPayload(err.to_string()))?;
        line.push('\n');
        let bytes = line.into_bytes();

        for attempt in 0..2 {
            let write_res = if let Some(child) = state.live.as_mut() {
                write_json_line(&mut child.stdin, &bytes, &registration.server_id).await
            } else {
                Err(McpHubError::BrokenPipe {
                    server_id: registration.server_id.clone(),
                    stderr: String::new(),
                })
            };
            match write_res {
                Ok(()) => return Ok(McpBridgeReply::Accepted),
                Err(err) => {
                    self.recover_or_fail_rpc(
                        state,
                        slot,
                        registration,
                        runtime,
                        ledger_tx,
                        attempt,
                        err,
                    )
                    .await?;
                }
            }
        }
        Err(McpHubError::BrokenPipe {
            server_id: registration.server_id.clone(),
            stderr: String::new(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_request_with_retry(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        caller_obj: &Map<String, Value>,
        caller_id: Value,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    ) -> Result<McpBridgeReply, McpHubError> {
        for attempt in 0..2 {
            let hub_id = state.next_rpc_id;
            state.next_rpc_id = state.next_rpc_id.saturating_add(1).max(2);

            let mut forwarded = caller_obj.clone();
            forwarded.insert("id".to_owned(), Value::from(hub_id));
            let mut line = serde_json::to_string(&Value::Object(forwarded))
                .map_err(|err| McpHubError::InvalidPayload(err.to_string()))?;
            line.push('\n');

            let rpc_res = if let Some(child) = state.live.as_mut() {
                execute_json_rpc_roundtrip(
                    child,
                    &registration.server_id,
                    hub_id,
                    line.as_bytes(),
                    MCP_RPC_TIMEOUT,
                )
                .await
            } else {
                Err(McpHubError::BrokenPipe {
                    server_id: registration.server_id.clone(),
                    stderr: String::new(),
                })
            };

            match rpc_res {
                Ok(mut response) => {
                    if let Some(resp_obj) = response.as_object_mut() {
                        resp_obj.insert("id".to_owned(), caller_id);
                    }
                    return Ok(McpBridgeReply::Json(response));
                }
                Err(err) => {
                    self.recover_or_fail_rpc(
                        state,
                        slot,
                        registration,
                        runtime,
                        ledger_tx,
                        attempt,
                        err,
                    )
                    .await?;
                }
            }
        }
        Err(McpHubError::BrokenPipe {
            server_id: registration.server_id.clone(),
            stderr: String::new(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn recover_or_fail_rpc(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
        attempt: usize,
        err: McpHubError,
    ) -> Result<(), McpHubError> {
        self.drain_slot_child(state, slot, runtime.termination_grace, ledger_tx)
            .await;
        if matches!(err, McpHubError::BrokenPipe { .. }) && attempt == 0 {
            return self
                .ensure_live_child(state, slot, registration, runtime, ledger_tx)
                .await;
        }
        slot.update_telemetry(|t| t.last_error = Some(err.to_string()));
        Err(err)
    }

    async fn drain_slot_child(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        grace: Duration,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    ) {
        if let Some(stale) = state.live.take() {
            let drained_key = drain_live_child(stale, grace).await;
            emit_ledger(
                ledger_tx,
                WarmLedgerEvent::Drained {
                    ledger_key: drained_key,
                },
            )
            .await;
            slot.mark_drained();
        }
    }
}

struct McpChildPipes {
    stdin_tx: pipe::Sender,
    stdout_rx: pipe::Receiver,
    stderr_rx: pipe::Receiver,
    stdin_stdio: Stdio,
    stdout_stdio: Stdio,
    stderr_stdio: Stdio,
}

fn allocate_mcp_child_pipes(server_id: &str) -> Result<McpChildPipes, McpHubError> {
    let map_err = |detail: String| McpHubError::SpawnFailed {
        server_id: server_id.to_owned(),
        detail,
    };
    let (stdin_tx, stdin_rx) =
        pipe::pipe().map_err(|err| map_err(format!("failed to allocate stdin pipe: {err}")))?;
    let (stdout_tx, stdout_rx) =
        pipe::pipe().map_err(|err| map_err(format!("failed to allocate stdout pipe: {err}")))?;
    let (stderr_tx, stderr_rx) =
        pipe::pipe().map_err(|err| map_err(format!("failed to allocate stderr pipe: {err}")))?;
    let stdin_stdio = Stdio::from(
        stdin_rx
            .into_blocking_fd()
            .map_err(|err| map_err(format!("stdin fd conversion failed: {err}")))?,
    );
    let stdout_stdio = Stdio::from(
        stdout_tx
            .into_blocking_fd()
            .map_err(|err| map_err(format!("stdout fd conversion failed: {err}")))?,
    );
    let stderr_stdio = Stdio::from(
        stderr_tx
            .into_blocking_fd()
            .map_err(|err| map_err(format!("stderr fd conversion failed: {err}")))?,
    );
    Ok(McpChildPipes {
        stdin_tx,
        stdout_rx,
        stderr_rx,
        stdin_stdio,
        stdout_stdio,
        stderr_stdio,
    })
}

async fn spawn_and_initialize_child(
    registration: &McpServerRegistration,
    config_fingerprint: String,
    runtime: &McpHubRuntimeContext,
    ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
) -> Result<LiveStdioMcpChild, McpHubError> {
    let McpTransportConfig::Stdio { command, args, env } = &registration.transport else {
        return Err(McpHubError::NotStdioServer {
            server_id: registration.server_id.clone(),
        });
    };

    let mut child_env = build_scrubbed_env_from_with_excluded(
        std::env::vars_os(),
        &ValidatedEnvContext::default(),
        None,
        runtime.home_override.as_deref(),
        runtime.excluded_build_root.as_deref(),
    );
    for (k, v) in env {
        child_env.insert(k.clone(), OsString::from(v));
    }

    let pipes = allocate_mcp_child_pipes(&registration.server_id)?;
    let server_id = registration.server_id.clone();
    let cmd_str = command.clone();
    let argv: Vec<OsString> = args.iter().map(OsString::from).collect();
    let excluded_root = runtime.excluded_build_root.clone();

    let (handle, temp_cwd) = tokio::task::spawn_blocking(move || {
        let executable =
            validate_cli_executable_path_with_excluded(&cmd_str, excluded_root.as_deref())
                .map_err(|err| McpHubError::SpawnFailed {
                    server_id: server_id.clone(),
                    detail: err.to_string(),
                })?;
        let temp_cwd =
            TempIsolatedCwd::new("heterarchy-mcp-hub").map_err(|err| McpHubError::SpawnFailed {
                server_id: server_id.clone(),
                detail: format!("failed to create isolated cwd: {err}"),
            })?;
        let boot_id = current_system_boot_id().map_err(|err| McpHubError::SpawnFailed {
            server_id: server_id.clone(),
            detail: err.to_string(),
        })?;
        let handle = spawn_group_isolated_with_stdio(
            &executable,
            &argv,
            temp_cwd.path(),
            &child_env,
            pipes.stdin_stdio,
            pipes.stdout_stdio,
            pipes.stderr_stdio,
            boot_id,
        )
        .map_err(|err| McpHubError::SpawnFailed {
            server_id: server_id.clone(),
            detail: err.to_string(),
        })?;
        Ok::<_, McpHubError>((handle, temp_cwd))
    })
    .await
    .map_err(|err| McpHubError::SpawnFailed {
        server_id: registration.server_id.clone(),
        detail: format!("spawn join error: {err}"),
    })??;

    let ledger_key = format!("mcp-hub:{}:{}", registration.server_id, Uuid::new_v4());
    let ownership = handle.ownership().clone();
    emit_ledger(
        ledger_tx,
        WarmLedgerEvent::Spawned {
            ledger_key: ledger_key.clone(),
            ownership,
        },
    )
    .await;

    let mut child = LiveStdioMcpChild {
        config_fingerprint,
        ledger_key,
        handle,
        temp_cwd,
        stdin: pipes.stdin_tx,
        stdout: McpPipeLineReader::new(pipes.stdout_rx),
        stderr: pipes.stderr_rx,
        stderr_eof: false,
        stderr_tail: Vec::new(),
        cached_initialize_result: Value::Null,
    };

    if let Err(err) = run_mcp_initialize_handshake(&mut child, &registration.server_id).await {
        let drained_key = drain_live_child(child, runtime.termination_grace).await;
        emit_ledger(
            ledger_tx,
            WarmLedgerEvent::Drained {
                ledger_key: drained_key,
            },
        )
        .await;
        return Err(err);
    }

    tracing::info!(
        server_id = %registration.server_id,
        pid = child.handle.ownership().pid,
        pgid = child.handle.ownership().pgid,
        "pre-warmed stdio MCP server initialized"
    );
    Ok(child)
}

async fn run_mcp_initialize_handshake(
    child: &mut LiveStdioMcpChild,
    server_id: &str,
) -> Result<(), McpHubError> {
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1_u64,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "heterarchy-runner-mcp-hub",
                "version": env!("CARGO_PKG_VERSION"),
            }
        }
    });
    let mut init_line =
        serde_json::to_string(&init_req).map_err(|err| McpHubError::HandshakeFailed {
            server_id: server_id.to_owned(),
            detail: err.to_string(),
        })?;
    init_line.push('\n');

    let response = execute_json_rpc_roundtrip(
        child,
        server_id,
        1_u64,
        init_line.as_bytes(),
        MCP_HANDSHAKE_TIMEOUT,
    )
    .await
    .map_err(|err| McpHubError::HandshakeFailed {
        server_id: server_id.to_owned(),
        detail: err.to_string(),
    })?;

    if let Some(error_val) = response.get("error") {
        return Err(McpHubError::HandshakeFailed {
            server_id: server_id.to_owned(),
            detail: format!("initialize returned JSON-RPC error: {error_val}"),
        });
    }
    let result_val =
        response
            .get("result")
            .cloned()
            .ok_or_else(|| McpHubError::HandshakeFailed {
                server_id: server_id.to_owned(),
                detail: "initialize response missing result field".to_owned(),
            })?;
    child.cached_initialize_result = result_val;

    let initialized_note =
        b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"params\":{}}\n";
    write_json_line(&mut child.stdin, initialized_note, server_id)
        .await
        .map_err(|err| McpHubError::HandshakeFailed {
            server_id: server_id.to_owned(),
            detail: err.to_string(),
        })
}

async fn write_json_line(
    stdin: &mut pipe::Sender,
    line: &[u8],
    server_id: &str,
) -> Result<(), McpHubError> {
    stdin
        .write_all(line)
        .await
        .map_err(|_| McpHubError::BrokenPipe {
            server_id: server_id.to_owned(),
            stderr: String::new(),
        })?;
    stdin.flush().await.map_err(|_| McpHubError::BrokenPipe {
        server_id: server_id.to_owned(),
        stderr: String::new(),
    })
}

async fn execute_json_rpc_roundtrip(
    child: &mut LiveStdioMcpChild,
    server_id: &str,
    expected_id: u64,
    request_line: &[u8],
    timeout: Duration,
) -> Result<Value, McpHubError> {
    write_json_line(&mut child.stdin, request_line, server_id).await?;
    let mut err_chunk = vec![0_u8; 4096];

    let wait_future = async {
        loop {
            tokio::select! {
                line_res = child.stdout.next_line(server_id) => {
                    let Some(line) = line_res? else {
                        return Err(McpHubError::BrokenPipe {
                            server_id: server_id.to_owned(),
                            stderr: child.stderr_diagnostic_suffix(),
                        });
                    };
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(parsed) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    if parsed.get("id").and_then(Value::as_u64) == Some(expected_id) {
                        return Ok(parsed);
                    }
                }
                err_res = child.stderr.read(&mut err_chunk), if !child.stderr_eof => {
                    match err_res {
                        Ok(0) | Err(_) => child.stderr_eof = true,
                        Ok(n) => child.append_stderr(&err_chunk[..n]),
                    }
                }
            }
        }
    };

    tokio::time::timeout(timeout, wait_future)
        .await
        .map_err(|_| McpHubError::Timeout {
            server_id: server_id.to_owned(),
        })?
}

async fn drain_live_child(child: LiveStdioMcpChild, grace: Duration) -> String {
    let LiveStdioMcpChild {
        ledger_key,
        mut handle,
        temp_cwd,
        stdin,
        stdout,
        stderr,
        ..
    } = child;
    drop(stdin);
    drop(stdout);
    drop(stderr);
    let _ = tokio::task::spawn_blocking(move || {
        let _ = terminate_owned_group(&mut handle, grace);
        let _ = handle.reap();
        drop(temp_cwd);
    })
    .await;
    ledger_key
}

async fn emit_ledger(tx: Option<&mpsc::Sender<WarmLedgerEvent>>, event: WarmLedgerEvent) {
    if let Some(sender) = tx {
        let _ = sender.send(event).await;
    }
}

fn extract_tool_names(response: &Value) -> Vec<String> {
    response
        .get("result")
        .and_then(|res| res.get("tools"))
        .and_then(Value::as_array)
        .map(|tools| {
            tools
                .iter()
                .filter_map(|item| item.get("name").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Format the local Streamable HTTP bridge URL for a `stdio` MCP server ID.
#[must_use]
pub fn format_bridge_url(bound_addr: std::net::SocketAddr, server_id: &str) -> String {
    match bound_addr.ip() {
        std::net::IpAddr::V6(v6) => {
            let host = if v6.is_unspecified() {
                std::net::Ipv6Addr::LOCALHOST
            } else {
                v6
            };
            format!(
                "http://[{host}]:{}/v1/mcp/bridge/{server_id}",
                bound_addr.port()
            )
        }
        std::net::IpAddr::V4(v4) => {
            let host = if v4.is_unspecified() {
                std::net::Ipv4Addr::LOCALHOST
            } else {
                v4
            };
            format!(
                "http://{host}:{}/v1/mcp/bridge/{server_id}",
                bound_addr.port()
            )
        }
    }
}

/// Resolve an MCP server ID against a slice of registrations.
#[must_use]
pub fn find_mcp_registration<'a>(
    registrations: &'a [McpServerRegistration],
    server_id: &str,
) -> Option<&'a McpServerRegistration> {
    registrations.iter().find(|reg| reg.server_id == server_id)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use heterarchy_runner_core::{McpAccessClass, McpScope};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn write_strict_agy_mcp_fixture(
        dir: &std::path::Path,
    ) -> Result<(PathBuf, McpServerRegistration), Box<dyn std::error::Error>> {
        let stdin_log = dir.join("child_stdin.log");
        let script = dir.join("strict-stdio-mcp");
        fs::write(
            &script,
            format!(
                r#"#!/bin/sh
LOG="{}"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG"
  case "$line" in
    *'"method":"server/discover"'*|*'"method":"notifications/roots/list_changed"'*)
      printf 'unexpected non-standard agy method on stdio pipe\n' >&2
      exit 9
      ;;
  esac
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":"2025-03-26","capabilities":{{}}}}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"tools":[{{"name":"search_notes"}}]}}}}\n' "$id"
      ;;
  esac
done
"#,
                stdin_log.display()
            ),
        )?;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
        let registration = McpServerRegistration {
            server_id: "alexandria".to_owned(),
            transport: McpTransportConfig::Stdio {
                command: script.to_string_lossy().into_owned(),
                args: Vec::new(),
                env: BTreeMap::new(),
            },
            access_class: McpAccessClass::ReadOnly,
            scope: McpScope::Global,
            workspace_ids: Vec::new(),
            enabled: true,
        };
        Ok((stdin_log, registration))
    }

    #[tokio::test]
    async fn forward_json_rpc_short_circuits_agy_discover_and_roots_list_changed() -> TestResult {
        let dir = TempIsolatedCwd::new("heterarchy-mcp-hub-agy-")?;
        let (stdin_log, registration) = write_strict_agy_mcp_fixture(dir.path())?;
        let hub = RunnerMcpHub::new();
        let runtime = McpHubRuntimeContext {
            excluded_build_root: None,
            home_override: None,
            termination_grace: Duration::from_secs(2),
        };

        // 1. Pre-initialize `server/discover` returns JSON-RPC -32601 without spawning or touching child stdin.
        let discover = hub
            .forward_json_rpc(
                &registration,
                json!({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}}),
                &runtime,
                None,
            )
            .await?;
        let McpBridgeReply::Json(discover_body) = discover else {
            return Err("expected JSON-RPC -32601 reply for server/discover".into());
        };
        assert_eq!(discover_body["jsonrpc"], "2.0");
        assert_eq!(discover_body["id"], 1);
        assert_eq!(discover_body["error"]["code"], -32601);
        assert_eq!(discover_body["error"]["message"], "Method not found");
        assert!(!stdin_log.exists());

        // 2. Normal AGY sequence: initialize -> tools/list -> notifications/roots/list_changed -> tools/list.
        let init = hub
            .forward_json_rpc(
                &registration,
                json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}}),
                &runtime,
                None,
            )
            .await?;
        assert!(
            matches!(init, McpBridgeReply::Json(ref v) if v["id"] == 2 && v.get("result").is_some())
        );

        let tools_before = hub
            .forward_json_rpc(
                &registration,
                json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}),
                &runtime,
                None,
            )
            .await?;
        assert!(matches!(
            tools_before,
            McpBridgeReply::Json(ref v) if v["id"] == 3 && v["result"]["tools"][0]["name"] == "search_notes"
        ));

        let roots_changed = hub
            .forward_json_rpc(
                &registration,
                json!({"jsonrpc": "2.0", "method": "notifications/roots/list_changed"}),
                &runtime,
                None,
            )
            .await?;
        assert!(matches!(roots_changed, McpBridgeReply::Accepted));

        let tools_after = hub
            .forward_json_rpc(
                &registration,
                json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}),
                &runtime,
                None,
            )
            .await?;
        assert!(matches!(
            tools_after,
            McpBridgeReply::Json(ref v) if v["id"] == 4 && v["result"]["tools"][0]["name"] == "search_notes"
        ));

        hub.shutdown(Duration::from_secs(2)).await;

        let child_log = fs::read_to_string(&stdin_log)?;
        assert!(!child_log.contains("server/discover"));
        assert!(!child_log.contains("notifications/roots/list_changed"));
        assert!(child_log.contains("tools/list"));
        Ok(())
    }
}
