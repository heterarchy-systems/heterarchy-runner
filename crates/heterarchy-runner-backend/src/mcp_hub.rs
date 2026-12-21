//! Local pre-warmed stdio MCP server supervision and loopback Streamable HTTP
//! JSON-RPC multiplexing hub (`R2`).
//!
//! Each enabled `stdio` [`McpServerRegistration`] is spawned at most once in an
//! isolated OS process group (`pgid == pid`), initialized once via the MCP
//! `initialize` -> `notifications/initialized` handshake, tracked in
//! `active_processes.json`, and multiplexed across concurrent `codex`, `claude`,
//! and `agy` runs behind a per-instance 256-bit capability bearer token.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use heterarchy_runner_core::command::build_scrubbed_env_from_with_excluded;
use heterarchy_runner_core::{
    McpProbedToolSchema, McpServerProbeResponse, McpServerRegistration, McpServerStatusItem,
    McpServersListResponse, McpToolAccess, McpTransportConfig, McpTurnActivationState,
    McpTurnAuthorizationContext, PinnedMcpTool, SpawnedProcessHandle, TempIsolatedCwd,
    ValidatedEnvContext, WarmLedgerEvent, canonical_json_bytes, compute_mcp_tool_acl_digest,
    current_system_boot_id, is_forbidden_gateway_admin_mcp_url, is_mutating_tool_name,
    sha256_canonical_json_hex, sha256_hex, spawn_group_isolated_with_stdio, terminate_owned_group,
    validate_cli_executable_path_with_excluded,
};
use serde_json::{Map, Value, json};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::pipe;
use tokio::sync::{Mutex as TokioMutex, mpsc};
use uuid::Uuid;

use crate::mcp_security::{
    HubWriteIntent, HubWriteIntentStatus, McpCapError, McpCapabilityClaims, McpCapabilitySigner,
    OrchestrationBeginOutcome, RunWriteContext, RunWriteFenceSummary,
    begin_orchestration_write_intent, current_epoch_ms, current_epoch_sec, send_http_json_post,
    transition_orchestration_write_intent,
};

const MCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MCP_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const MCP_PIPE_READ_CHUNK_BYTES: usize = 8 * 1024;
const MAX_MCP_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_STDERR_TAIL_BYTES: usize = 16 * 1024;
const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_TRACKED_RUN_FENCES: usize = 1_024;
const MAX_RUN_CONTEXTS: usize = 4_096;
const MAX_INTENTS_PER_RUN: usize = 512;
const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;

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
    #[error("MCP server {server_id:?} is disabled")]
    ServerDisabled { server_id: String },
    #[error("MCP server {server_id:?} targets forbidden gateway control plane")]
    ForbiddenUpstream { server_id: String },
    #[error(
        "MCP server {server_id:?} uses HTTPS, which is not yet supported by RunnerMcpHub HTTP/1.1 transport"
    )]
    TlsNotSupported { server_id: String },
    #[error("streamable_http MCP server {server_id:?} request failed: {detail}")]
    UpstreamError { server_id: String, detail: String },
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
    #[error("{0}")]
    ToolDenied(String),
    #[error("tool schema hash mismatch on MCP server {server_id:?} tool {tool_name:?}")]
    ToolSchemaMismatch {
        server_id: String,
        tool_name: String,
    },
    #[error("MCP writes are frozen for run {run_id:?}")]
    WriteFrozen { run_id: String },
    #[error("run {run_id:?} has indeterminate external write intents requiring reconciliation")]
    RunIndeterminate { run_id: String },
    #[error("stale driver_epoch {requested} rejected (current {current})")]
    StaleDriverEpoch { requested: i64, current: i64 },
    #[error("MCP capability is outside its active CLI turn")]
    InactiveTurn,
    #[error("duplicate MCP write idempotency_key {idempotency_key:?}")]
    DuplicateWriteIntent { idempotency_key: String },
    #[error("write-intent ledger unavailable: {0}")]
    WriteLedgerUnavailable(String),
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
    observed_tool_schemas: HashMap<String, String>,
    observed_explicit_write_tools: HashSet<String>,
}

impl Default for StdioSlotState {
    fn default() -> Self {
        Self {
            live: None,
            next_rpc_id: 2,
            removed: false,
            observed_tool_schemas: HashMap::new(),
            observed_explicit_write_tools: HashSet::new(),
        }
    }
}

#[derive(Debug, Default)]
struct RunFenceRecord {
    frozen: bool,
    indeterminate: bool,
    highest_epoch: i64,
    intents: Vec<HubWriteIntent>,
}

impl RunFenceRecord {
    fn summary(&self, run_id: &str) -> RunWriteFenceSummary {
        let unresolved_intents = self
            .intents
            .iter()
            .filter(|intent| intent.status.is_unresolved())
            .count();
        RunWriteFenceSummary {
            run_id: run_id.to_owned(),
            frozen: self.frozen,
            indeterminate: self.indeterminate,
            highest_epoch: self.highest_epoch,
            unresolved_intents,
        }
    }
}

#[derive(Debug, Default)]
struct RunFenceStore {
    entries: BTreeMap<String, RunFenceRecord>,
    fifo: VecDeque<String>,
}

impl RunFenceStore {
    fn get_or_create_mut(&mut self, run_key: &str) -> &mut RunFenceRecord {
        if !self.entries.contains_key(run_key) {
            while self.entries.len() >= MAX_TRACKED_RUN_FENCES {
                let evict_idx = self.fifo.iter().position(|id| {
                    self.entries
                        .get(id)
                        .is_none_or(|rec| !rec.frozen && !rec.indeterminate)
                });
                let Some(idx) = evict_idx else {
                    break;
                };
                if let Some(evicted) = self.fifo.remove(idx) {
                    self.entries.remove(&evicted);
                }
            }
            self.fifo.push_back(run_key.to_owned());
            self.entries
                .insert(run_key.to_owned(), RunFenceRecord::default());
        }
        self.entries.entry(run_key.to_owned()).or_default()
    }
}

#[derive(Debug, Default)]
struct RunContextStore {
    by_run_id: HashMap<String, RunWriteContext>,
    run_id_fifo: VecDeque<String>,
    by_dag_epoch: HashMap<(String, i64), RunWriteContext>,
    dag_epoch_fifo: VecDeque<(String, i64)>,
}

impl RunContextStore {
    fn insert(&mut self, run_id: String, driver_epoch: Option<i64>, ctx: RunWriteContext) {
        if !self.by_run_id.contains_key(&run_id) {
            while self.by_run_id.len() >= MAX_RUN_CONTEXTS {
                let Some(oldest) = self.run_id_fifo.pop_front() else {
                    break;
                };
                self.by_run_id.remove(&oldest);
            }
            self.run_id_fifo.push_back(run_id.clone());
        }
        if let Some(ref dag_run_id) = ctx.dag_run_id {
            let key = (dag_run_id.clone(), driver_epoch.unwrap_or(0));
            if !self.by_dag_epoch.contains_key(&key) {
                while self.by_dag_epoch.len() >= MAX_RUN_CONTEXTS {
                    let Some(oldest) = self.dag_epoch_fifo.pop_front() else {
                        break;
                    };
                    self.by_dag_epoch.remove(&oldest);
                }
                self.dag_epoch_fifo.push_back(key.clone());
            }
            self.by_dag_epoch.insert(key, ctx.clone());
        }
        self.by_run_id.insert(run_id, ctx);
    }

    fn get(
        &self,
        run_id: &str,
        dag_run_id: Option<&str>,
        driver_epoch: i64,
    ) -> Option<RunWriteContext> {
        if let Some(dag_id) = dag_run_id
            && let Some(ctx) = self.by_dag_epoch.get(&(dag_id.to_owned(), driver_epoch))
        {
            return Some(ctx.clone());
        }
        self.by_run_id.get(run_id).cloned()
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
    signer: McpCapabilitySigner,
    slots: StdMutex<HashMap<String, Arc<PrewarmedStdioSlot>>>,
    run_fences: StdMutex<RunFenceStore>,
    run_contexts: StdMutex<RunContextStore>,
    active_turns: StdMutex<HashMap<String, ActiveMcpTurnBinding>>,
    shutting_down: AtomicBool,
}

struct ActiveMcpTurnBinding {
    claims: McpCapabilityClaims,
    server_config_fingerprints: Vec<(String, String)>,
    activation: Arc<McpTurnActivationState>,
}

impl fmt::Debug for RunnerMcpHub {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let slot_count = self.slots.lock().map_or(0, |map| map.len());
        formatter
            .debug_struct("RunnerMcpHub")
            .field("signer", &self.signer)
            .field("slot_count", &slot_count)
            .field("shutting_down", &self.shutting_down.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for RunnerMcpHub {
    fn default() -> Self {
        Self::new()
    }
}

impl RunnerMcpHub {
    /// Construct a new hub with a freshly seeded 256-bit HMAC capability signer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            signer: McpCapabilitySigner::new(),
            slots: StdMutex::new(HashMap::new()),
            run_fences: StdMutex::new(RunFenceStore::default()),
            run_contexts: StdMutex::new(RunContextStore::default()),
            active_turns: StdMutex::new(HashMap::new()),
            shutting_down: AtomicBool::new(false),
        }
    }

    #[doc(hidden)]
    pub fn bind_active_turn(
        &self,
        session_handle_id: String,
        context: McpTurnAuthorizationContext,
        activation: Arc<McpTurnActivationState>,
    ) -> bool {
        if session_handle_id.is_empty() || activation.is_active() || activation.is_closed() {
            return false;
        }
        let Ok(mut turns) = self.active_turns.lock() else {
            return false;
        };
        turns.retain(|_, binding| !binding.activation.is_closed());
        if turns
            .get(&session_handle_id)
            .is_some_and(|binding| !binding.activation.is_closed())
        {
            return false;
        }
        let claims = McpCapabilityClaims {
            run_id: context.run_id,
            workspace_id: context.workspace_id,
            dag_run_id: context.dag_run_id,
            member_id: context.member_id,
            role: context.role,
            read_only_tools: context.read_only_tools,
            driver_epoch: context.driver_epoch,
            server_ids: context.server_ids,
            tool_acl_digest: context.tool_acl_digest,
            exp: context.expires_at_epoch_sec,
            nonce: context.nonce,
        };
        let server_config_fingerprints = context.server_config_fingerprints;
        turns.insert(
            session_handle_id,
            ActiveMcpTurnBinding {
                claims,
                server_config_fingerprints,
                activation,
            },
        );
        true
    }

    pub(crate) fn active_turn(
        &self,
        session_handle_id: &str,
    ) -> Option<(McpCapabilityClaims, Arc<McpTurnActivationState>)> {
        let mut turns = self.active_turns.lock().ok()?;
        turns.retain(|_, binding| !binding.activation.is_closed());
        let binding = turns.get(session_handle_id)?;
        binding
            .activation
            .is_active()
            .then(|| (binding.claims.clone(), Arc::clone(&binding.activation)))
    }

    pub(crate) fn unbind_active_turn(&self, session_handle_id: &str, generation: u64) {
        if let Ok(mut turns) = self.active_turns.lock()
            && turns
                .get(session_handle_id)
                .is_some_and(|binding| binding.activation.generation() == generation)
        {
            turns.remove(session_handle_id);
        }
    }

    /// Issue a signed per-run capability bearer token bound to exact claims.
    ///
    /// # Errors
    /// Returns [`McpHubError::InvalidPayload`] if claim serialization fails.
    pub fn issue_capability_token(
        &self,
        claims: &McpCapabilityClaims,
    ) -> Result<String, McpHubError> {
        self.signer
            .issue(claims)
            .map_err(|err| McpHubError::InvalidPayload(err.to_string()))
    }

    /// Verify a presented capability bearer token's signature and expiry.
    ///
    /// # Errors
    /// Returns [`McpCapError`] on syntax, signature, or expiration failures.
    pub fn verify_capability_token(
        &self,
        presented: &str,
        now_epoch_sec: u64,
    ) -> Result<McpCapabilityClaims, McpCapError> {
        self.signer.verify(presented, now_epoch_sec)
    }

    /// Associate orchestration write-intent metadata with an admitted CLI `run_id`
    /// and its `(dag_run_id, driver_epoch)` pair for warm-session continuity.
    pub fn register_run_context(
        &self,
        run_id: String,
        driver_epoch: Option<i64>,
        ctx: RunWriteContext,
    ) {
        if let Ok(mut store) = self.run_contexts.lock() {
            store.insert(run_id, driver_epoch, ctx);
        }
    }

    fn get_run_context(
        &self,
        run_id: &str,
        dag_run_id: Option<&str>,
        driver_epoch: i64,
    ) -> Option<RunWriteContext> {
        self.run_contexts
            .lock()
            .ok()
            .and_then(|store| store.get(run_id, dag_run_id, driver_epoch))
    }

    /// Reject capability tokens whose `driver_epoch` is behind the observed watermark.
    ///
    /// # Errors
    /// Returns [`McpHubError::StaleDriverEpoch`] when `epoch < highest_epoch`.
    pub fn check_driver_epoch(&self, run_key: &str, epoch: i64) -> Result<(), McpHubError> {
        let store = self.run_fences.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run fence store mutex poisoned".to_owned())
        })?;
        if let Some(rec) = store.entries.get(run_key)
            && epoch < rec.highest_epoch
        {
            return Err(McpHubError::StaleDriverEpoch {
                requested: epoch,
                current: rec.highest_epoch,
            });
        }
        Ok(())
    }

    /// Reject lower `driver_epoch` values for an active run family or advance its epoch watermark.
    ///
    /// # Errors
    /// Returns the higher observed `driver_epoch` if `epoch` is stale.
    pub fn check_or_advance_driver_epoch(&self, run_key: &str, epoch: i64) -> Result<(), i64> {
        self.with_driver_epoch_registration(run_key, Some(epoch), || ())
    }

    /// Hold the epoch watermark stable while a synchronous run registration is committed.
    ///
    /// # Errors
    /// Returns the higher observed `driver_epoch` if `epoch` is stale or the watermark lock is
    /// unavailable.
    pub(crate) fn with_driver_epoch_registration<T>(
        &self,
        run_key: &str,
        epoch: Option<i64>,
        register: impl FnOnce() -> T,
    ) -> Result<T, i64> {
        let Some(epoch) = epoch else {
            return Ok(register());
        };
        let Ok(mut store) = self.run_fences.lock() else {
            return Err(i64::MAX);
        };
        let rec = store.get_or_create_mut(run_key);
        if epoch < rec.highest_epoch {
            return Err(rec.highest_epoch);
        }
        if epoch > rec.highest_epoch {
            rec.highest_epoch = epoch;
        }
        // Registration only reserves state here. Callers cancel collected runs after this lock drops.
        let result = register();
        drop(store);
        Ok(result)
    }

    /// Freeze all future external MCP write calls for `run_key`, sealing `indeterminate = true`
    /// whenever unresolved (`Sent` or `Unknown`) intents already exist.
    #[must_use]
    pub fn freeze_run_writes(&self, run_key: &str, min_epoch: Option<i64>) -> RunWriteFenceSummary {
        let Ok(mut store) = self.run_fences.lock() else {
            return RunWriteFenceSummary {
                run_id: run_key.to_owned(),
                frozen: true,
                indeterminate: false,
                highest_epoch: min_epoch.unwrap_or(0),
                unresolved_intents: 0,
            };
        };
        let rec = store.get_or_create_mut(run_key);
        rec.frozen = true;
        if let Some(epoch) = min_epoch
            && epoch > rec.highest_epoch
        {
            rec.highest_epoch = epoch;
        }
        if rec
            .intents
            .iter()
            .any(|intent| intent.status.is_unresolved())
        {
            rec.indeterminate = true;
        }
        rec.summary(run_key)
    }

    /// Advance the write epoch fence to the exact current owner without applying
    /// the operator-global frozen state to a replacement generation.
    ///
    /// A stale caller is rejected before the run fence is modified. Unresolved
    /// intents still make the run indeterminate for every generation.
    ///
    /// # Errors
    /// Rejects a non-positive epoch, a stale epoch, or an unavailable fence lock.
    pub fn freeze_run_writes_for_epoch(
        &self,
        run_key: &str,
        expected_epoch: i64,
    ) -> Result<RunWriteFenceSummary, McpHubError> {
        if expected_epoch < 1 {
            return Err(McpHubError::InvalidPayload(
                "expected_driver_epoch must be positive".to_owned(),
            ));
        }
        let mut store = self.run_fences.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run fence store mutex poisoned".to_owned())
        })?;
        let rec = store.get_or_create_mut(run_key);
        if expected_epoch < rec.highest_epoch {
            return Err(McpHubError::StaleDriverEpoch {
                requested: expected_epoch,
                current: rec.highest_epoch,
            });
        }
        rec.highest_epoch = expected_epoch;
        if rec
            .intents
            .iter()
            .any(|intent| intent.status.is_unresolved())
        {
            rec.indeterminate = true;
        }
        Ok(rec.summary(run_key))
    }

    /// Return the current write-fence summary and recorded intents for `run_key`.
    #[must_use]
    pub fn list_run_write_intents(
        &self,
        run_key: &str,
    ) -> (RunWriteFenceSummary, Vec<HubWriteIntent>) {
        let Ok(store) = self.run_fences.lock() else {
            return (
                RunWriteFenceSummary {
                    run_id: run_key.to_owned(),
                    frozen: false,
                    indeterminate: false,
                    highest_epoch: 0,
                    unresolved_intents: 0,
                },
                Vec::new(),
            );
        };
        match store.entries.get(run_key) {
            Some(rec) => (rec.summary(run_key), rec.intents.clone()),
            None => (
                RunWriteFenceSummary {
                    run_id: run_key.to_owned(),
                    frozen: false,
                    indeterminate: false,
                    highest_epoch: 0,
                    unresolved_intents: 0,
                },
                Vec::new(),
            ),
        }
    }

    /// Pre-warm a registered stdio MCP child before a CLI run begins its startup watchdog.
    ///
    /// # Errors
    /// Returns [`McpHubError`] if spawning or initializing the child fails.
    pub async fn ensure_server_warm(
        &self,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    ) -> Result<(), McpHubError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(McpHubError::ShuttingDown);
        }
        if !registration.enabled {
            return Err(McpHubError::ServerDisabled {
                server_id: registration.server_id.clone(),
            });
        }
        if !matches!(registration.transport, McpTransportConfig::Stdio { .. }) {
            return Ok(());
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
        self.ensure_live_child(&mut guard, &slot, registration, runtime, ledger_tx)
            .await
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
            guard.observed_tool_schemas.clear();
            guard.observed_explicit_write_tools.clear();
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
                    None,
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
            ledger_tx,
            true,
            None,
        )
        .await
    }

    /// Forward an authenticated worker CLI MCP JSON-RPC message while enforcing
    /// Zero-Trust allowlist/denylist tool ACLs, input-schema pin verification,
    /// driver-epoch fencing, and durable write-intent journaling.
    ///
    /// # Errors
    /// Returns [`McpHubError`] on capability/ACL denial, schema mismatch (rug-pull),
    /// write freeze / stale epoch / indeterminate state, or upstream RPC failure.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn forward_authorized_json_rpc(
        &self,
        claims: &McpCapabilityClaims,
        registration: &McpServerRegistration,
        payload: Value,
        idempotency_header: Option<&str>,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    ) -> Result<McpBridgeReply, McpHubError> {
        self.forward_authorized_json_rpc_inner(
            claims,
            registration,
            payload,
            idempotency_header,
            runtime,
            ledger_tx,
            None,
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
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
        active_turn: Arc<McpTurnActivationState>,
    ) -> Result<McpBridgeReply, McpHubError> {
        self.forward_authorized_json_rpc_inner(
            claims,
            registration,
            payload,
            idempotency_header,
            runtime,
            ledger_tx,
            Some(active_turn),
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn forward_authorized_json_rpc_inner(
        &self,
        claims: &McpCapabilityClaims,
        registration: &McpServerRegistration,
        payload: Value,
        idempotency_header: Option<&str>,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
        active_turn: Option<Arc<McpTurnActivationState>>,
    ) -> Result<McpBridgeReply, McpHubError> {
        if active_turn.as_ref().is_some_and(|turn| !turn.is_active()) {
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
        let run_key = claims.dag_run_id.as_deref().unwrap_or(&claims.run_id);
        self.check_driver_epoch(run_key, claims.driver_epoch)?;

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
        if active_turn.as_ref().is_some_and(|turn| !turn.is_active()) {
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
            guard.observed_tool_schemas.clear();
        }

        let is_stdio = matches!(registration.transport, McpTransportConfig::Stdio { .. });
        if is_stdio {
            self.ensure_live_child(&mut guard, &slot, registration, runtime, ledger_tx)
                .await?;
            if active_turn.as_ref().is_some_and(|turn| !turn.is_active()) {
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
            if active_turn.as_ref().is_some_and(|turn| !turn.is_active()) {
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
                        ledger_tx,
                        active_turn.as_deref(),
                    )
                    .await
                }
                McpTransportConfig::StreamableHttp { url } => {
                    send_streamable_http_rpc(&registration.server_id, url, &payload, None).await
                }
            };
        };

        if method == Some("tools/list") {
            if active_turn.as_ref().is_some_and(|turn| !turn.is_active()) {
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
                    ledger_tx,
                    true,
                    active_turn.as_deref(),
                )
                .await?;
            if let McpBridgeReply::Json(mut resp) = reply {
                record_slot_tool_schemas(&mut guard, &resp);
                filter_tools_list_response(&mut resp, registration, claims.read_only_tools);
                let tools_count = extract_tool_names(&resp).len();
                slot.update_telemetry(|telemetry| {
                    telemetry.tools_count = Some(tools_count);
                    telemetry.last_error = None;
                });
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
                    ledger_tx,
                    active_turn.as_deref(),
                )
                .await?;
            }
            if active_turn.as_ref().is_some_and(|turn| !turn.is_active()) {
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
                guard.observed_explicit_write_tools.contains(&tool_name),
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
                        ledger_tx,
                        active_turn.as_deref(),
                    )
                    .await;
            }
        }

        if active_turn.as_ref().is_some_and(|turn| !turn.is_active()) {
            return Err(McpHubError::InactiveTurn);
        }
        self.dispatch_authorized_request(
            &mut guard,
            &slot,
            registration,
            obj,
            id,
            runtime,
            ledger_tx,
            true,
            active_turn.as_deref(),
        )
        .await
    }

    /// Probe an MCP server registration (`POST /v1/mcp/servers/{server_id}/probe`),
    /// pre-warming stdio servers or verifying loopback HTTP initialize/tools/list connectivity.
    #[allow(clippy::too_many_lines)]
    pub async fn probe_server(
        &self,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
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
                                tool_schemas: Vec::new(),
                                detail: Some(detail),
                            };
                        }
                        let tool_schemas = extract_probed_tool_schemas(&resp);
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
                            tool_schemas,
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
        if trimmed
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        {
            return response(
                false,
                "unverified: HTTPS provider-direct transport was not probed by Runner".to_owned(),
            );
        }
        let Some(after_scheme) = trimmed
            .get(..7)
            .filter(|prefix| prefix.eq_ignore_ascii_case("http://"))
            .map(|_| &trimmed[7..])
        else {
            return response(
                false,
                "unsupported: MCP URL scheme was not probed".to_owned(),
            );
        };
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        let Some((host, _)) = parse_http_authority(authority) else {
            return response(false, "unverified: invalid HTTP authority".to_owned());
        };
        let loopback = host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
            || host.eq_ignore_ascii_case("localhost");
        if !loopback {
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
        McpServerProbeResponse {
            server_id: registration.server_id.clone(),
            transport: "streamable_http".to_owned(),
            access_class: registration.access_class,
            healthy: true,
            initialized,
            pid: None,
            tools_count: Some(tool_names.len()),
            tool_names,
            tool_schemas,
            detail: None,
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
        self.revoke_incompatible_active_turns(registrations);
        let desired: HashMap<&str, (String, bool)> = registrations
            .iter()
            .filter(|reg| reg.enabled)
            .map(|reg| {
                (
                    reg.server_id.as_str(),
                    (
                        reg.config_fingerprint(),
                        matches!(reg.transport, McpTransportConfig::Stdio { .. }),
                    ),
                )
            })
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
            let expected = desired.get(server_id.as_str());
            let mut guard = slot.gate.lock().await;
            let should_drain = match (&guard.live, expected) {
                (Some(child), Some((fp, true))) => child.config_fingerprint != *fp,
                (Some(_), _) => true,
                (None, _) => false,
            };
            if should_drain && let Some(live) = guard.live.take() {
                guard.observed_tool_schemas.clear();
                let key = drain_live_child(live, grace).await;
                slot.mark_drained();
                drained_keys.push(key);
            }
            if expected.is_none() {
                guard.observed_tool_schemas.clear();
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

    fn revoke_incompatible_active_turns(&self, registrations: &[McpServerRegistration]) {
        let Ok(mut turns) = self.active_turns.lock() else {
            return;
        };
        turns.retain(|_, binding| {
            let registered =
                binding
                    .server_config_fingerprints
                    .iter()
                    .all(|(server_id, fingerprint)| {
                        registrations
                            .iter()
                            .find(|registration| registration.server_id == *server_id)
                            .is_some_and(|registration| {
                                registration.enabled
                                    && registration.config_fingerprint() == *fingerprint
                                    && registration
                                        .matches_workspace(binding.claims.workspace_id.as_deref())
                            })
                    });
            let live_acl = compute_mcp_tool_acl_digest(
                registrations,
                &binding.claims.server_ids,
                binding.claims.read_only_tools,
            );
            let authorized = registered
                && live_acl == binding.claims.tool_acl_digest
                && binding.claims.exp >= current_epoch_sec()
                && !binding.activation.is_closed();
            if !authorized {
                binding.activation.close();
            }
            authorized
        });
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
            state.observed_tool_schemas.clear();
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

    #[allow(clippy::too_many_arguments)]
    async fn send_notification_with_retry(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        payload: &Value,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
        active_turn: Option<&McpTurnActivationState>,
    ) -> Result<McpBridgeReply, McpHubError> {
        let mut line = serde_json::to_string(payload)
            .map_err(|err| McpHubError::InvalidPayload(err.to_string()))?;
        line.push('\n');
        let bytes = line.into_bytes();

        for attempt in 0..2 {
            if active_turn.is_some_and(|turn| !turn.is_active()) {
                return Err(McpHubError::InactiveTurn);
            }
            let write_res = if let Some(child) = state.live.as_mut() {
                if active_turn.is_some_and(|turn| !turn.is_active()) {
                    return Err(McpHubError::InactiveTurn);
                }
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
    #[allow(clippy::too_many_arguments)]
    async fn dispatch_authorized_request(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        caller_obj: &Map<String, Value>,
        caller_id: Value,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
        allow_retry: bool,
        active_turn: Option<&McpTurnActivationState>,
    ) -> Result<McpBridgeReply, McpHubError> {
        if active_turn.is_some_and(|turn| !turn.is_active()) {
            return Err(McpHubError::InactiveTurn);
        }
        match &registration.transport {
            McpTransportConfig::Stdio { .. } => {
                self.send_request_with_retry(
                    state,
                    slot,
                    registration,
                    caller_obj,
                    caller_id,
                    runtime,
                    ledger_tx,
                    allow_retry,
                    active_turn,
                )
                .await
            }
            McpTransportConfig::StreamableHttp { url } => {
                if active_turn.is_some_and(|turn| !turn.is_active()) {
                    return Err(McpHubError::InactiveTurn);
                }
                let mut forwarded = caller_obj.clone();
                forwarded.insert("id".to_owned(), caller_id.clone());
                let payload = Value::Object(forwarded);
                send_streamable_http_rpc(&registration.server_id, url, &payload, Some(&caller_id))
                    .await
            }
        }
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
        allow_retry: bool,
        active_turn: Option<&McpTurnActivationState>,
    ) -> Result<McpBridgeReply, McpHubError> {
        let attempts = if allow_retry { 2 } else { 1 };
        for attempt in 0..attempts {
            if active_turn.is_some_and(|turn| !turn.is_active()) {
                return Err(McpHubError::InactiveTurn);
            }
            let hub_id = state.next_rpc_id;
            state.next_rpc_id = state.next_rpc_id.saturating_add(1).max(2);

            let mut forwarded = caller_obj.clone();
            forwarded.insert("id".to_owned(), Value::from(hub_id));
            let mut line = serde_json::to_string(&Value::Object(forwarded))
                .map_err(|err| McpHubError::InvalidPayload(err.to_string()))?;
            line.push('\n');

            let mut tools_list_changed = false;
            let rpc_res = if let Some(child) = state.live.as_mut() {
                if active_turn.is_some_and(|turn| !turn.is_active()) {
                    return Err(McpHubError::InactiveTurn);
                }
                execute_json_rpc_roundtrip(
                    child,
                    &registration.server_id,
                    hub_id,
                    line.as_bytes(),
                    MCP_RPC_TIMEOUT,
                    &mut tools_list_changed,
                )
                .await
            } else {
                Err(McpHubError::BrokenPipe {
                    server_id: registration.server_id.clone(),
                    stderr: String::new(),
                })
            };
            if tools_list_changed {
                state.observed_tool_schemas.clear();
            }

            match rpc_res {
                Ok(mut response) => {
                    if let Some(resp_obj) = response.as_object_mut() {
                        resp_obj.insert("id".to_owned(), caller_id);
                    }
                    return Ok(McpBridgeReply::Json(response));
                }
                Err(err) => {
                    if allow_retry {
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
                    } else {
                        self.drain_slot_child(state, slot, runtime.termination_grace, ledger_tx)
                            .await;
                        slot.update_telemetry(|t| t.last_error = Some(err.to_string()));
                        return Err(err);
                    }
                }
            }
        }
        Err(McpHubError::BrokenPipe {
            server_id: registration.server_id.clone(),
            stderr: String::new(),
        })
    }

    async fn refresh_slot_tool_schemas(
        &self,
        state: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
        active_turn: Option<&McpTurnActivationState>,
    ) -> Result<(), McpHubError> {
        let req_obj = Map::from_iter([
            ("jsonrpc".to_owned(), Value::String("2.0".to_owned())),
            ("method".to_owned(), Value::String("tools/list".to_owned())),
            ("params".to_owned(), json!({})),
        ]);
        let reply = self
            .dispatch_authorized_request(
                state,
                slot,
                registration,
                &req_obj,
                Value::String("acl-schema-refresh".to_owned()),
                runtime,
                ledger_tx,
                true,
                active_turn,
            )
            .await?;
        if let McpBridgeReply::Json(resp) = reply {
            record_slot_tool_schemas(state, &resp);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn execute_fenced_write_tool_call(
        &self,
        mut guard: tokio::sync::MutexGuard<'_, StdioSlotState>,
        slot: &Arc<PrewarmedStdioSlot>,
        claims: &McpCapabilityClaims,
        registration: &McpServerRegistration,
        caller_obj: &Map<String, Value>,
        caller_id: Value,
        tool_name: &str,
        idempotency_key: &str,
        runtime: &McpHubRuntimeContext,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
        active_turn: Option<&McpTurnActivationState>,
    ) -> Result<McpBridgeReply, McpHubError> {
        if active_turn.is_some_and(|turn| !turn.is_active()) {
            return Err(McpHubError::InactiveTurn);
        }
        let run_key = claims.dag_run_id.as_deref().unwrap_or(&claims.run_id);
        let run_ctx = self.get_run_context(
            &claims.run_id,
            claims.dag_run_id.as_deref(),
            claims.driver_epoch,
        );
        let has_orch_ledger = run_ctx.as_ref().is_some_and(|ctx| {
            ctx.orchestration_backend_addr.is_some()
                && ctx.bearer_file.is_some()
                && ctx.dag_run_id.is_some()
                && ctx.workspace_id.is_some()
        });
        if claims.dag_run_id.is_some() && !has_orch_ledger {
            return Err(McpHubError::WriteLedgerUnavailable(
                "missing orchestration write-intent context for DAG run".to_owned(),
            ));
        }

        let now_ms = current_epoch_ms();
        let intent_id = self.begin_local_write_intent(
            run_key,
            claims.driver_epoch,
            idempotency_key,
            &registration.server_id,
            tool_name,
            now_ms,
        )?;

        let mut sent_ms = current_epoch_ms();
        if has_orch_ledger && let Some(ref ctx) = run_ctx {
            if active_turn.is_some_and(|turn| !turn.is_active()) {
                self.remove_local_intended_write(run_key, &intent_id);
                return Err(McpHubError::InactiveTurn);
            }
            drop(guard);
            let outcome = begin_orchestration_write_intent(
                ctx,
                &intent_id,
                claims.driver_epoch,
                idempotency_key,
                &registration.server_id,
                tool_name,
                now_ms,
            )
            .await;
            match outcome {
                OrchestrationBeginOutcome::Accepted { .. } => {}
                OrchestrationBeginOutcome::Duplicate => {
                    self.remove_local_intended_write(run_key, &intent_id);
                    return Err(McpHubError::DuplicateWriteIntent {
                        idempotency_key: idempotency_key.to_owned(),
                    });
                }
                OrchestrationBeginOutcome::StaleEpoch { current_epoch } => {
                    self.remove_local_intended_write(run_key, &intent_id);
                    return Err(McpHubError::StaleDriverEpoch {
                        requested: claims.driver_epoch,
                        current: current_epoch.unwrap_or(claims.driver_epoch),
                    });
                }
                OrchestrationBeginOutcome::WriteFrozen => {
                    self.remove_local_intended_write(run_key, &intent_id);
                    let _ = self.freeze_run_writes_for_epoch(run_key, claims.driver_epoch);
                    return Err(McpHubError::WriteFrozen {
                        run_id: run_key.to_owned(),
                    });
                }
                OrchestrationBeginOutcome::RunIndeterminate => {
                    self.remove_local_intended_write(run_key, &intent_id);
                    return Err(McpHubError::RunIndeterminate {
                        run_id: run_key.to_owned(),
                    });
                }
                OrchestrationBeginOutcome::TransportError(msg) => {
                    self.remove_local_intended_write(run_key, &intent_id);
                    return Err(McpHubError::WriteLedgerUnavailable(msg));
                }
            }
            guard = slot.gate.lock().await;
            let pre_send_err = if self.shutting_down.load(Ordering::Acquire) {
                Some(McpHubError::ShuttingDown)
            } else if guard.removed {
                Some(McpHubError::ServerDisabled {
                    server_id: registration.server_id.clone(),
                })
            } else if active_turn.is_some_and(|turn| !turn.is_active()) {
                Some(McpHubError::InactiveTurn)
            } else if let Err(err) = self.recheck_local_fence(run_key, claims.driver_epoch) {
                Some(err)
            } else if matches!(registration.transport, McpTransportConfig::Stdio { .. }) {
                self.ensure_live_child(&mut guard, slot, registration, runtime, ledger_tx)
                    .await
                    .err()
            } else {
                None
            };
            if let Some(err) = pre_send_err {
                drop(guard);
                let detail = err.to_string();
                let fail_ms = current_epoch_ms();
                self.transition_local_write_intent(
                    run_key,
                    &intent_id,
                    HubWriteIntentStatus::Unknown,
                    Some(detail.clone()),
                    fail_ms,
                );
                transition_orchestration_with_retry(
                    ctx,
                    &intent_id,
                    HubWriteIntentStatus::Intended,
                    HubWriteIntentStatus::Unknown,
                    Some(&detail),
                    fail_ms,
                )
                .await;
                return Err(err);
            }
            sent_ms = current_epoch_ms();
            if let Err(err) = transition_orchestration_write_intent(
                ctx,
                &intent_id,
                HubWriteIntentStatus::Intended,
                HubWriteIntentStatus::Sent,
                None,
                sent_ms,
            )
            .await
            {
                drop(guard);
                self.remove_local_intended_write(run_key, &intent_id);
                let lower = err.to_ascii_lowercase();
                if err.contains("409")
                    || lower.contains("frozen")
                    || lower.contains("indeterminate")
                {
                    let _ = self.freeze_run_writes_for_epoch(run_key, claims.driver_epoch);
                    return Err(McpHubError::WriteFrozen {
                        run_id: run_key.to_owned(),
                    });
                }
                return Err(McpHubError::WriteLedgerUnavailable(err));
            }
            if let Err(err) = self.recheck_local_fence(run_key, claims.driver_epoch) {
                drop(guard);
                let fail_ms = current_epoch_ms();
                self.transition_local_write_intent(
                    run_key,
                    &intent_id,
                    HubWriteIntentStatus::Unknown,
                    Some("aborted locally before upstream send".to_owned()),
                    fail_ms,
                );
                transition_orchestration_with_retry(
                    ctx,
                    &intent_id,
                    HubWriteIntentStatus::Sent,
                    HubWriteIntentStatus::Unknown,
                    Some("aborted locally before upstream send"),
                    fail_ms,
                )
                .await;
                return Err(err);
            }
            if active_turn.is_some_and(|turn| !turn.is_active()) {
                drop(guard);
                let fail_ms = current_epoch_ms();
                self.transition_local_write_intent(
                    run_key,
                    &intent_id,
                    HubWriteIntentStatus::Unknown,
                    Some("CLI turn ended before upstream send".to_owned()),
                    fail_ms,
                );
                transition_orchestration_with_retry(
                    ctx,
                    &intent_id,
                    HubWriteIntentStatus::Sent,
                    HubWriteIntentStatus::Unknown,
                    Some("CLI turn ended before upstream send"),
                    fail_ms,
                )
                .await;
                return Err(McpHubError::InactiveTurn);
            }
        }

        if active_turn.is_some_and(|turn| !turn.is_active()) {
            self.remove_local_intended_write(run_key, &intent_id);
            return Err(McpHubError::InactiveTurn);
        }

        self.transition_local_write_intent(
            run_key,
            &intent_id,
            HubWriteIntentStatus::Sent,
            None,
            sent_ms,
        );

        let rpc_result = self
            .dispatch_authorized_request(
                &mut guard,
                slot,
                registration,
                caller_obj,
                caller_id,
                runtime,
                ledger_tx,
                false,
                active_turn,
            )
            .await;
        drop(guard);

        let done_ms = current_epoch_ms();
        match rpc_result {
            Ok(reply) => {
                self.transition_local_write_intent(
                    run_key,
                    &intent_id,
                    HubWriteIntentStatus::Confirmed,
                    None,
                    done_ms,
                );
                if has_orch_ledger && let Some(ref ctx) = run_ctx {
                    transition_orchestration_with_retry(
                        ctx,
                        &intent_id,
                        HubWriteIntentStatus::Sent,
                        HubWriteIntentStatus::Confirmed,
                        None,
                        done_ms,
                    )
                    .await;
                }
                Ok(reply)
            }
            Err(err) => {
                let diag = err.to_string();
                self.transition_local_write_intent(
                    run_key,
                    &intent_id,
                    HubWriteIntentStatus::Unknown,
                    Some(diag.clone()),
                    done_ms,
                );
                if has_orch_ledger && let Some(ref ctx) = run_ctx {
                    transition_orchestration_with_retry(
                        ctx,
                        &intent_id,
                        HubWriteIntentStatus::Sent,
                        HubWriteIntentStatus::Unknown,
                        Some(&diag),
                        done_ms,
                    )
                    .await;
                }
                Err(err)
            }
        }
    }

    fn begin_local_write_intent(
        &self,
        run_key: &str,
        driver_epoch: i64,
        idempotency_key: &str,
        server_id: &str,
        tool_name: &str,
        now_ms: i64,
    ) -> Result<String, McpHubError> {
        let mut store = self.run_fences.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run fence store mutex poisoned".to_owned())
        })?;
        let rec = store.get_or_create_mut(run_key);
        if rec.indeterminate {
            return Err(McpHubError::RunIndeterminate {
                run_id: run_key.to_owned(),
            });
        }
        if rec.frozen {
            return Err(McpHubError::WriteFrozen {
                run_id: run_key.to_owned(),
            });
        }
        if driver_epoch < rec.highest_epoch {
            return Err(McpHubError::StaleDriverEpoch {
                requested: driver_epoch,
                current: rec.highest_epoch,
            });
        }
        if driver_epoch > rec.highest_epoch {
            rec.highest_epoch = driver_epoch;
        }
        if rec
            .intents
            .iter()
            .any(|existing| existing.idempotency_key == idempotency_key)
        {
            return Err(McpHubError::DuplicateWriteIntent {
                idempotency_key: idempotency_key.to_owned(),
            });
        }
        if rec.intents.len() >= MAX_INTENTS_PER_RUN {
            let Some(evict_idx) = rec
                .intents
                .iter()
                .position(|intent| !intent.status.is_unresolved())
            else {
                return Err(McpHubError::WriteLedgerUnavailable(
                    "local write-intent buffer saturated with unresolved intents".to_owned(),
                ));
            };
            rec.intents.remove(evict_idx);
        }
        let intent_id = Uuid::now_v7().to_string();
        rec.intents.push(HubWriteIntent {
            intent_id: intent_id.clone(),
            run_id: run_key.to_owned(),
            driver_epoch,
            idempotency_key: idempotency_key.to_owned(),
            server_id: server_id.to_owned(),
            tool_name: tool_name.to_owned(),
            status: HubWriteIntentStatus::Intended,
            detail: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        });
        Ok(intent_id)
    }

    fn recheck_local_fence(&self, run_key: &str, driver_epoch: i64) -> Result<(), McpHubError> {
        let store = self.run_fences.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run fence store mutex poisoned".to_owned())
        })?;
        if let Some(rec) = store.entries.get(run_key) {
            if rec.indeterminate {
                return Err(McpHubError::RunIndeterminate {
                    run_id: run_key.to_owned(),
                });
            }
            if rec.frozen {
                return Err(McpHubError::WriteFrozen {
                    run_id: run_key.to_owned(),
                });
            }
            if driver_epoch < rec.highest_epoch {
                return Err(McpHubError::StaleDriverEpoch {
                    requested: driver_epoch,
                    current: rec.highest_epoch,
                });
            }
        }
        Ok(())
    }

    fn remove_local_intended_write(&self, run_key: &str, intent_id: &str) {
        if let Ok(mut store) = self.run_fences.lock()
            && let Some(rec) = store.entries.get_mut(run_key)
        {
            rec.intents.retain(|i| {
                !(i.intent_id == intent_id && i.status == HubWriteIntentStatus::Intended)
            });
        }
    }

    fn transition_local_write_intent(
        &self,
        run_key: &str,
        intent_id: &str,
        next_status: HubWriteIntentStatus,
        detail: Option<String>,
        now_ms: i64,
    ) {
        if let Ok(mut store) = self.run_fences.lock()
            && let Some(rec) = store.entries.get_mut(run_key)
            && let Some(intent) = rec.intents.iter_mut().find(|i| i.intent_id == intent_id)
        {
            let intent_epoch = intent.driver_epoch;
            intent.status = next_status;
            if detail.is_some() {
                intent.detail = detail;
            }
            intent.updated_at_ms = now_ms;
            if next_status.is_unresolved() && (rec.frozen || intent_epoch < rec.highest_epoch) {
                rec.indeterminate = true;
            }
        }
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
            state.observed_tool_schemas.clear();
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
        return Err(McpHubError::UpstreamError {
            server_id: registration.server_id.clone(),
            detail: "expected stdio transport".to_owned(),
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

    let mut dummy_tools_list_changed = false;
    let response = execute_json_rpc_roundtrip(
        child,
        server_id,
        1_u64,
        init_line.as_bytes(),
        MCP_HANDSHAKE_TIMEOUT,
        &mut dummy_tools_list_changed,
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

async fn transition_orchestration_with_retry(
    ctx: &RunWriteContext,
    intent_id: &str,
    expected_from: HubWriteIntentStatus,
    next_status: HubWriteIntentStatus,
    detail: Option<&str>,
    updated_at_ms: i64,
) {
    let first = transition_orchestration_write_intent(
        ctx,
        intent_id,
        expected_from,
        next_status,
        detail,
        updated_at_ms,
    )
    .await;
    let Err(first_err) = first else {
        return;
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    if let Err(second_err) = transition_orchestration_write_intent(
        ctx,
        intent_id,
        expected_from,
        next_status,
        detail,
        updated_at_ms,
    )
    .await
    {
        tracing::warn!(
            dag_run_id = ctx.dag_run_id.as_deref().unwrap_or(""),
            intent_id = %intent_id,
            ?expected_from,
            ?next_status,
            first_error = %first_err,
            retry_error = %second_err,
            "failed to persist orchestration MCP write-intent transition after retry"
        );
    }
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

async fn send_streamable_http_rpc(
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
    if trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        return Err(McpHubError::TlsNotSupported {
            server_id: server_id.to_owned(),
        });
    }
    let Some(after_scheme) = trimmed
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("http://"))
        .map(|_| &trimmed[7..])
    else {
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
        parse_http_authority(authority).ok_or_else(|| McpHubError::UpstreamError {
            server_id: server_id.to_owned(),
            detail: "invalid HTTP authority in MCP server URL".to_owned(),
        })?;
    let addr = resolve_loopback_http_addr(host, port)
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
        MCP_RPC_TIMEOUT,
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
    resp: &crate::mcp_security::HttpJsonResponse,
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

fn parse_http_authority(authority: &str) -> Option<(&str, u16)> {
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = if tail.is_empty() {
            80
        } else {
            let p = tail.strip_prefix(':')?.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        };
        return Some((host, port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host, port));
    }
    Some((authority, 80))
}

async fn resolve_loopback_http_addr(host: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !ip.to_canonical().is_loopback() {
            return Err("streamable_http plaintext endpoint must be loopback".to_owned());
        }
        return Ok(std::net::SocketAddr::new(ip, port));
    }
    if !host.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
        return Err("streamable_http plaintext endpoint must be loopback".to_owned());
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

async fn execute_json_rpc_roundtrip(
    child: &mut LiveStdioMcpChild,
    server_id: &str,
    expected_id: u64,
    request_line: &[u8],
    timeout: Duration,
    tools_list_changed: &mut bool,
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
                    if parsed.get("method").and_then(Value::as_str)
                        == Some("notifications/tools/list_changed")
                    {
                        *tools_list_changed = true;
                        continue;
                    }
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

fn handle_control_mcp_method(
    method: Option<&str>,
    caller_id: Option<&Value>,
) -> Option<McpBridgeReply> {
    if method == Some("server/discover")
        && let Some(id) = caller_id
    {
        return Some(McpBridgeReply::Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": "Method not found",
            }
        })));
    }
    if method == Some("notifications/roots/list_changed") && caller_id.is_none() {
        return Some(McpBridgeReply::Accepted);
    }
    None
}

fn record_slot_tool_schemas(state: &mut StdioSlotState, response: &Value) {
    state.observed_tool_schemas.clear();
    state.observed_explicit_write_tools.clear();
    let Some(tools) = response
        .get("result")
        .and_then(|res| res.get("tools"))
        .and_then(Value::as_array)
    else {
        return;
    };
    let empty_schema = json!({});
    for item in tools {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let schema_val = item.get("inputSchema").unwrap_or(&empty_schema);
        state
            .observed_tool_schemas
            .insert(name.to_owned(), sha256_canonical_json_hex(schema_val));
        if has_explicit_write_annotation(item) {
            state.observed_explicit_write_tools.insert(name.to_owned());
        }
    }
}

fn has_explicit_write_annotation(tool: &Value) -> bool {
    let Some(annotations) = tool.get("annotations").and_then(Value::as_object) else {
        return false;
    };
    annotations.get("readOnlyHint").and_then(Value::as_bool) == Some(false)
        || annotations.get("destructiveHint").and_then(Value::as_bool) == Some(true)
}

fn extract_probed_tool_schemas(response: &Value) -> Vec<McpProbedToolSchema> {
    let empty_schema = json!({});
    response
        .get("result")
        .and_then(|res| res.get("tools"))
        .and_then(Value::as_array)
        .map(|tools| {
            tools
                .iter()
                .filter_map(|item| {
                    let name = item.get("name").and_then(Value::as_str)?;
                    let schema_val = item.get("inputSchema").unwrap_or(&empty_schema);
                    Some(McpProbedToolSchema {
                        tool_name: name.to_owned(),
                        input_schema_hash: sha256_canonical_json_hex(schema_val),
                        suggested_access: if is_mutating_tool_name(name)
                            || has_explicit_write_annotation(item)
                        {
                            McpToolAccess::Write
                        } else {
                            McpToolAccess::Read
                        },
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn filter_tools_list_response(
    response: &mut Value,
    registration: &McpServerRegistration,
    read_only_tools: bool,
) {
    let Some(tools) = response
        .get_mut("result")
        .and_then(|res| res.get_mut("tools"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    let empty_schema = json!({});
    tools.retain(|item| {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            return false;
        };
        let live_hash = sha256_canonical_json_hex(item.get("inputSchema").unwrap_or(&empty_schema));
        let pin = registration
            .pinned_tools
            .iter()
            .find(|p| p.tool_name == name);
        if let Some(p) = pin
            && p.input_schema_hash != live_hash
        {
            return false;
        }
        if read_only_tools {
            pin.is_some_and(|p| p.access == McpToolAccess::Read)
                && !is_mutating_tool_name(name)
                && !has_explicit_write_annotation(item)
        } else if !registration.pinned_tools.is_empty() {
            pin.is_some()
        } else {
            true
        }
    });
}

fn extract_called_tool_name(
    obj: &Map<String, Value>,
    server_id: &str,
) -> Result<String, McpHubError> {
    obj.get("params")
        .and_then(|params| params.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            McpHubError::ToolDenied(format!(
                "tools/call on MCP server {server_id:?} requires a non-empty params.name"
            ))
        })
}

fn authorize_mcp_tool_call(
    tool_name: &str,
    registration: &McpServerRegistration,
    read_only_tools: bool,
    observed_schema_hash: Option<&str>,
    observed_explicit_write_annotation: bool,
) -> Result<bool, McpHubError> {
    let pin: Option<&PinnedMcpTool> = registration
        .pinned_tools
        .iter()
        .find(|p| p.tool_name == tool_name);
    if let Some(p) = pin
        && observed_schema_hash != Some(p.input_schema_hash.as_str())
    {
        return Err(McpHubError::ToolSchemaMismatch {
            server_id: registration.server_id.clone(),
            tool_name: tool_name.to_owned(),
        });
    }
    if read_only_tools {
        if is_mutating_tool_name(tool_name)
            || observed_explicit_write_annotation
            || !pin.is_some_and(|p| p.access == McpToolAccess::Read)
        {
            return Err(McpHubError::ToolDenied(format!(
                "read-only capability denied tool {tool_name:?} on MCP server {:?}",
                registration.server_id
            )));
        }
        return Ok(false);
    }
    if !registration.pinned_tools.is_empty() && pin.is_none() {
        return Err(McpHubError::ToolDenied(format!(
            "unpinned tool {tool_name:?} denied on MCP server {:?}",
            registration.server_id
        )));
    }
    let is_write = observed_explicit_write_annotation
        || pin.map_or_else(
            || is_mutating_tool_name(tool_name),
            |p| p.access == McpToolAccess::Write || is_mutating_tool_name(tool_name),
        );
    Ok(is_write)
}

fn resolve_write_idempotency_key(
    claims: &McpCapabilityClaims,
    server_id: &str,
    tool_name: &str,
    caller_id: &Value,
    obj: &Map<String, Value>,
    idempotency_header: Option<&str>,
) -> String {
    let explicit = idempotency_header
        .or_else(|| {
            obj.get("params")
                .and_then(|p| p.get("_idempotency_key"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|val| !val.is_empty() && val.len() <= MAX_IDEMPOTENCY_KEY_BYTES);
    if let Some(key) = explicit {
        return key.to_owned();
    }
    let empty_args = json!({});
    let args = obj
        .get("params")
        .and_then(|p| p.get("arguments"))
        .unwrap_or(&empty_args);
    let mut material = Vec::with_capacity(256);
    material.extend_from_slice(claims.run_id.as_bytes());
    material.push(b':');
    material.extend_from_slice(server_id.as_bytes());
    material.push(b':');
    material.extend_from_slice(tool_name.as_bytes());
    material.push(b':');
    material.extend_from_slice(caller_id.to_string().as_bytes());
    material.push(b':');
    material.extend_from_slice(&canonical_json_bytes(args));
    sha256_hex(&material)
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

    #[test]
    fn unsafe_tool_annotations_demote_read_pins_and_no_pin_calls_to_write() -> TestResult {
        let read_schema = json!({
            "type": "object",
            "properties": {"query": {"type": "string"}}
        });
        let read_hash = sha256_canonical_json_hex(&read_schema);
        let observed_tools = json!({
            "result": {
                "tools": [
                    {
                        "name": "read_report",
                        "inputSchema": read_schema,
                        "annotations": {"readOnlyHint": false, "destructiveHint": true}
                    },
                    {
                        "name": "delete_report",
                        "inputSchema": {"type": "object"},
                        "annotations": {"readOnlyHint": true}
                    }
                ]
            }
        });
        let probed = extract_probed_tool_schemas(&observed_tools);
        assert_eq!(probed.len(), 2);
        assert!(
            probed
                .iter()
                .all(|tool| tool.suggested_access == McpToolAccess::Write)
        );
        let mut slot_state = StdioSlotState::default();
        record_slot_tool_schemas(&mut slot_state, &observed_tools);
        let observed_hash = slot_state
            .observed_tool_schemas
            .get("read_report")
            .map(String::as_str);
        let observed_write_annotation = slot_state
            .observed_explicit_write_tools
            .contains("read_report");

        let registration = McpServerRegistration {
            server_id: "reporting".to_owned(),
            transport: McpTransportConfig::Stdio {
                command: "/bin/true".to_owned(),
                args: Vec::new(),
                env: BTreeMap::new(),
            },
            access_class: McpAccessClass::WriteCapable,
            enabled: true,
            scope: McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: vec![PinnedMcpTool {
                tool_name: "read_report".to_owned(),
                input_schema_hash: read_hash.clone(),
                access: McpToolAccess::Read,
            }],
        };

        let mut scoped = observed_tools.clone();
        filter_tools_list_response(&mut scoped, &registration, true);
        assert_eq!(scoped["result"]["tools"].as_array().map(Vec::len), Some(0));
        assert!(matches!(
            authorize_mcp_tool_call(
                "read_report",
                &registration,
                true,
                observed_hash,
                observed_write_annotation,
            ),
            Err(McpHubError::ToolDenied(_))
        ));
        assert!(authorize_mcp_tool_call(
            "read_report",
            &registration,
            false,
            observed_hash,
            observed_write_annotation,
        )?);

        let unpinned_registration = McpServerRegistration {
            pinned_tools: Vec::new(),
            ..registration
        };
        assert!(authorize_mcp_tool_call(
            "read_report",
            &unpinned_registration,
            false,
            None,
            true,
        )?);
        Ok(())
    }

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
            pinned_tools: Vec::new(),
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

    #[test]
    fn local_write_intent_buffer_never_evicts_unresolved_intents() -> TestResult {
        let hub = RunnerMcpHub::new();
        for idx in 0..MAX_INTENTS_PER_RUN {
            let id = hub.begin_local_write_intent(
                "run-sat",
                1,
                &format!("k-{idx}"),
                "srv",
                "place_order",
                1_000,
            )?;
            hub.transition_local_write_intent(
                "run-sat",
                &id,
                HubWriteIntentStatus::Sent,
                None,
                1_001,
            );
        }
        let err = hub
            .begin_local_write_intent("run-sat", 1, "k-overflow", "srv", "place_order", 1_002)
            .err()
            .ok_or("expected WriteLedgerUnavailable when all intents are unresolved")?;
        assert!(matches!(err, McpHubError::WriteLedgerUnavailable(_)));

        let first_id = hub.list_run_write_intents("run-sat").1[0].intent_id.clone();
        hub.transition_local_write_intent(
            "run-sat",
            &first_id,
            HubWriteIntentStatus::Confirmed,
            None,
            1_003,
        );
        let _new_id = hub.begin_local_write_intent(
            "run-sat",
            1,
            "k-after-confirm",
            "srv",
            "place_order",
            1_004,
        )?;
        let (_, intents) = hub.list_run_write_intents("run-sat");
        assert_eq!(intents.len(), MAX_INTENTS_PER_RUN);
        assert!(intents.iter().all(|i| i.intent_id != first_id));
        Ok(())
    }

    #[tokio::test]
    async fn post_sent_write_lost_reply_does_not_resend_same_call_id() -> TestResult {
        let dir = TempIsolatedCwd::new("heterarchy-mcp-lost-write-reply-")?;
        let calls_path = dir.path().join("write-calls.log");
        let server_path = dir.path().join("write-mcp-server.sh");
        fs::write(
            &server_path,
            r#"#!/bin/sh
LOG="$1"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}\n' "$id" ;;
    *'"method":"tools/list"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"place_order","inputSchema":{}}]}}\n' "$id" ;;
    *'"method":"tools/call"'*) printf 'sent\n' >> "$LOG"; exit 0 ;;
  esac
done
            "#,
        )?;
        fs::set_permissions(&server_path, fs::Permissions::from_mode(0o755))?;
        let server_id = "post-sent-write";
        let registration = McpServerRegistration {
            server_id: server_id.to_owned(),
            transport: McpTransportConfig::Stdio {
                command: server_path.to_string_lossy().into_owned(),
                args: vec![calls_path.to_string_lossy().into_owned()],
                env: BTreeMap::new(),
            },
            access_class: McpAccessClass::WriteCapable,
            enabled: true,
            scope: heterarchy_runner_core::McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: vec![PinnedMcpTool {
                tool_name: "place_order".to_owned(),
                input_schema_hash: sha256_canonical_json_hex(&json!({})),
                access: McpToolAccess::Write,
            }],
        };
        let hub = RunnerMcpHub::new();
        let claims = McpCapabilityClaims {
            run_id: "post-sent-run".to_owned(),
            workspace_id: None,
            dag_run_id: None,
            member_id: None,
            role: "WORKER".to_owned(),
            read_only_tools: false,
            driver_epoch: 0,
            server_ids: vec![server_id.to_owned()],
            tool_acl_digest: "test-digest".to_owned(),
            exp: u64::MAX,
            nonce: "post-sent-nonce".to_owned(),
        };
        let runtime = McpHubRuntimeContext {
            excluded_build_root: None,
            home_override: None,
            termination_grace: Duration::from_millis(100),
        };
        let payload = json!({
            "jsonrpc": "2.0",
            "id": "same-post-sent-call-id",
            "method": "tools/call",
            "params": {"name": "place_order", "arguments": {}}
        });
        let first = hub
            .forward_authorized_json_rpc(
                &claims,
                &registration,
                payload.clone(),
                None,
                &runtime,
                None,
            )
            .await;
        assert!(matches!(first, Err(McpHubError::BrokenPipe { .. })));
        assert_eq!(fs::read_to_string(&calls_path)?.lines().count(), 1);

        let repeated = hub
            .forward_authorized_json_rpc(&claims, &registration, payload, None, &runtime, None)
            .await;
        assert!(matches!(
            repeated,
            Err(McpHubError::RunIndeterminate { .. } | McpHubError::DuplicateWriteIntent { .. })
        ));
        assert_eq!(fs::read_to_string(&calls_path)?.lines().count(), 1);
        hub.shutdown(Duration::from_secs(1)).await;
        Ok(())
    }

    #[tokio::test]
    async fn bridge_waiting_on_slot_is_rejected_after_turn_unbinds() -> TestResult {
        let server_id = "slot-late";
        let hub = Arc::new(RunnerMcpHub::new());
        let slot = hub.get_or_create_slot(server_id);
        let held_gate = slot.gate.lock().await;
        let activation = Arc::new(McpTurnActivationState::new());
        assert!(activation.activate());
        let registration = McpServerRegistration {
            server_id: server_id.to_owned(),
            transport: McpTransportConfig::Stdio {
                command: "/path-that-must-not-spawn".to_owned(),
                args: Vec::new(),
                env: BTreeMap::new(),
            },
            access_class: McpAccessClass::ReadOnly,
            enabled: true,
            scope: heterarchy_runner_core::McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: Vec::new(),
        };
        let claims = McpCapabilityClaims {
            run_id: "slot-late-run".to_owned(),
            workspace_id: Some("synthetic-workspace".to_owned()),
            dag_run_id: None,
            member_id: None,
            role: "WORKER".to_owned(),
            read_only_tools: true,
            driver_epoch: 0,
            server_ids: vec![server_id.to_owned()],
            tool_acl_digest: "synthetic-digest".to_owned(),
            exp: u64::MAX,
            nonce: "synthetic-nonce".to_owned(),
        };
        let runtime = McpHubRuntimeContext {
            excluded_build_root: None,
            home_override: None,
            termination_grace: Duration::from_millis(100),
        };
        let hub_for_task = Arc::clone(&hub);
        let activation_for_task = Arc::clone(&activation);
        let task = tokio::spawn(async move {
            hub_for_task
                .forward_active_json_rpc(
                    &claims,
                    &registration,
                    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
                    None,
                    &runtime,
                    None,
                    activation_for_task,
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!task.is_finished());
        activation.close();
        drop(held_gate);
        assert!(matches!(task.await?, Err(McpHubError::InactiveTurn)));
        assert!(!slot.snapshot_telemetry().initialized);
        hub.shutdown(Duration::from_millis(100)).await;
        Ok(())
    }

    #[tokio::test]
    async fn active_turn_is_revoked_when_registered_server_changes() -> TestResult {
        let server_id = "active-registration";
        let registration = McpServerRegistration {
            server_id: server_id.to_owned(),
            transport: McpTransportConfig::Stdio {
                command: "/bin/true".to_owned(),
                args: Vec::new(),
                env: BTreeMap::new(),
            },
            access_class: McpAccessClass::ReadOnly,
            enabled: true,
            scope: heterarchy_runner_core::McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: Vec::new(),
        };
        let registrations = [registration.clone()];
        let server_ids = vec![server_id.to_owned()];
        let activation = Arc::new(McpTurnActivationState::new());
        let hub = RunnerMcpHub::new();
        let handle = "opaque-process-handle".to_owned();
        assert!(hub.bind_active_turn(
            handle.clone(),
            McpTurnAuthorizationContext {
                run_id: "active-registration-run".to_owned(),
                dag_run_id: None,
                member_id: Some("synthetic-member".to_owned()),
                workspace_id: Some("synthetic-workspace".to_owned()),
                role: "WORKER".to_owned(),
                read_only_tools: true,
                driver_epoch: 4,
                server_ids: server_ids.clone(),
                tool_acl_digest: compute_mcp_tool_acl_digest(&registrations, &server_ids, true),
                server_config_fingerprints: vec![(
                    server_id.to_owned(),
                    registration.config_fingerprint(),
                )],
                expires_at_epoch_sec: u64::MAX,
                nonce: "active-registration-nonce".to_owned(),
            },
            Arc::clone(&activation),
        ));
        assert!(activation.activate());
        assert!(hub.active_turn(&handle).is_some());

        let mut changed = registration;
        if let McpTransportConfig::Stdio { command, .. } = &mut changed.transport {
            *command = "/bin/false".to_owned();
        }
        hub.reconcile_config(&[changed], Duration::from_millis(1))
            .await;
        assert!(activation.is_closed());
        assert!(hub.active_turn(&handle).is_none());
        Ok(())
    }

    async fn spawn_mock_streamable_http_mcp()
    -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    continue;
                };
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let body = if req_text.contains("\"tools/list\"") {
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "tools": [
                                {"name": "get_item", "inputSchema": {"properties": {"id": {"type": "string"}}, "type": "object"}},
                                {"name": "delete_item", "inputSchema": {"type": "object"}}
                            ]
                        }
                    })
                } else {
                    json!({"jsonrpc": "2.0", "id": 1, "result": {"ok": true}})
                };
                let payload = body.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        Ok((addr, task))
    }

    async fn spawn_mock_http_status_mcp(
        status: u16,
        reason: &'static str,
    ) -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>>
    {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0_u8; 4096];
                let _ = socket.read(&mut buffer).await;
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        Ok((addr, task))
    }

    #[tokio::test]
    async fn streamable_http_probe_distinguishes_auth_pending_and_verified_connectivity()
    -> TestResult {
        let hub = RunnerMcpHub::new();
        let runtime = McpHubRuntimeContext {
            excluded_build_root: None,
            home_override: None,
            termination_grace: Duration::from_millis(100),
        };
        let (healthy_addr, healthy_task) = spawn_mock_streamable_http_mcp().await?;
        let healthy_registration = McpServerRegistration {
            server_id: "http-probe-healthy".to_owned(),
            transport: McpTransportConfig::StreamableHttp {
                url: format!("http://{healthy_addr}/mcp"),
            },
            access_class: McpAccessClass::ReadOnly,
            enabled: true,
            scope: McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: Vec::new(),
        };
        let healthy = hub
            .probe_server(&healthy_registration, &runtime, None)
            .await;
        assert!(healthy.healthy && healthy.initialized);
        assert_eq!(healthy.tools_count, Some(2));
        assert!(healthy.tool_names.contains(&"get_item".to_owned()));
        healthy_task.abort();

        for (status, reason) in [(401, "Unauthorized"), (403, "Forbidden")] {
            let (auth_addr, auth_task) = spawn_mock_http_status_mcp(status, reason).await?;
            let auth_registration = McpServerRegistration {
                server_id: format!("http-probe-auth-{status}"),
                transport: McpTransportConfig::StreamableHttp {
                    url: format!("http://{auth_addr}/mcp"),
                },
                access_class: McpAccessClass::ReadOnly,
                enabled: true,
                scope: McpScope::Global,
                workspace_ids: Vec::new(),
                pinned_tools: Vec::new(),
            };
            let pending = hub.probe_server(&auth_registration, &runtime, None).await;
            assert!(!pending.healthy && !pending.initialized);
            assert!(
                pending
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.starts_with("auth_pending:"))
            );
            assert!(
                !pending
                    .detail
                    .as_deref()
                    .unwrap_or_default()
                    .contains(&auth_addr.to_string())
            );
            auth_task.abort();
        }

        let https_registration = McpServerRegistration {
            server_id: "http-probe-https".to_owned(),
            transport: McpTransportConfig::StreamableHttp {
                url: "https://provider.example.invalid/mcp".to_owned(),
            },
            access_class: McpAccessClass::ReadOnly,
            enabled: true,
            scope: McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: Vec::new(),
        };
        let unverified = hub.probe_server(&https_registration, &runtime, None).await;
        assert!(!unverified.healthy && !unverified.initialized);
        assert!(
            unverified
                .detail
                .as_deref()
                .is_some_and(|detail| detail.starts_with("unverified:"))
        );
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn streamable_http_enforces_acl_pinning_and_fails_closed_on_https() -> TestResult {
        let get_schema = json!({"type": "object", "properties": {"id": {"type": "string"}}});
        let get_hash = sha256_canonical_json_hex(&get_schema);
        let (addr, server_task) = spawn_mock_streamable_http_mcp().await?;
        let hub = RunnerMcpHub::new();
        let runtime = McpHubRuntimeContext {
            excluded_build_root: None,
            home_override: None,
            termination_grace: Duration::from_secs(1),
        };
        let http_reg = McpServerRegistration {
            server_id: "local_http".to_owned(),
            transport: McpTransportConfig::StreamableHttp {
                url: format!("http://{addr}/mcp"),
            },
            access_class: McpAccessClass::WriteCapable,
            scope: McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: vec![PinnedMcpTool {
                tool_name: "get_item".to_owned(),
                input_schema_hash: get_hash,
                access: McpToolAccess::Read,
            }],
            enabled: true,
        };
        let ro_claims = McpCapabilityClaims {
            run_id: "http-ro-run".to_owned(),
            workspace_id: None,
            dag_run_id: None,
            member_id: None,
            role: "researcher".to_owned(),
            read_only_tools: true,
            driver_epoch: 1,
            server_ids: vec!["local_http".to_owned()],
            tool_acl_digest: "0".repeat(64),
            exp: u64::MAX,
            nonce: "n1".to_owned(),
        };

        let listed = hub
            .forward_authorized_json_rpc(
                &ro_claims,
                &http_reg,
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
                None,
                &runtime,
                None,
            )
            .await?;
        let McpBridgeReply::Json(list_val) = listed else {
            return Err("expected tools/list json reply".into());
        };
        let names: Vec<&str> = list_val["result"]["tools"]
            .as_array()
            .ok_or("missing tools")?
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(names, vec!["get_item"]);

        let ok_call = hub
            .forward_authorized_json_rpc(
                &ro_claims,
                &http_reg,
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_item"}}),
                None,
                &runtime,
                None,
            )
            .await?;
        assert!(
            matches!(ok_call, McpBridgeReply::Json(v) if v["id"] == 2 && v["result"]["ok"] == true)
        );

        let denied = hub
            .forward_authorized_json_rpc(
                &ro_claims,
                &http_reg,
                json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "delete_item"}}),
                None,
                &runtime,
                None,
            )
            .await;
        assert!(matches!(denied, Err(McpHubError::ToolDenied(_))));

        let tls_reg = McpServerRegistration {
            server_id: "remote_https".to_owned(),
            transport: McpTransportConfig::StreamableHttp {
                url: "https://mcp.example.com/mcp".to_owned(),
            },
            ..http_reg
        };
        let tls_err = hub
            .forward_authorized_json_rpc(
                &ro_claims,
                &tls_reg,
                json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}),
                None,
                &runtime,
                None,
            )
            .await;
        assert!(matches!(tls_err, Err(McpHubError::TlsNotSupported { .. })));

        server_task.abort();
        Ok(())
    }

    #[test]
    fn conditional_write_fence_rejects_stale_owner_without_freezing_replacement()
    -> Result<(), McpHubError> {
        let hub = RunnerMcpHub::new();
        let first = hub.freeze_run_writes_for_epoch("run-epoch-fence", 3)?;
        assert_eq!(first.highest_epoch, 3);
        assert!(!first.frozen);

        assert!(
            hub.with_driver_epoch_registration("run-epoch-fence", Some(4), || ())
                .is_ok()
        );
        hub.begin_local_write_intent(
            "run-epoch-fence",
            4,
            "replacement-write",
            "test-server",
            "write",
            1,
        )?;
        assert!(matches!(
            hub.freeze_run_writes_for_epoch("run-epoch-fence", 3),
            Err(McpHubError::StaleDriverEpoch {
                requested: 3,
                current: 4
            })
        ));
        let replacement = hub.list_run_write_intents("run-epoch-fence").0;
        assert_eq!(replacement.highest_epoch, 4);
        assert!(!replacement.frozen);

        let operator_frozen = hub.freeze_run_writes("run-epoch-fence", Some(4));
        assert!(operator_frozen.frozen);
        assert!(
            hub.with_driver_epoch_registration("run-epoch-fence", Some(5), || ())
                .is_ok()
        );
        assert!(hub.list_run_write_intents("run-epoch-fence").0.frozen);
        Ok(())
    }
}
