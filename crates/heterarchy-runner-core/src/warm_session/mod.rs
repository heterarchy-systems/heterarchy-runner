//! Persistent multi-turn `WarmSessionPool` keeping local `codex`, `agy`, and `claude`
//! CLI child processes and MCP connections warm across turns under strict isolation,
//! single-turn serialization, idle TTL / LRU eviction, and deterministic `-pgid` cleanup.

mod codex_rpc;

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::unix::pipe;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use self::codex_rpc::{CodexInitError, initialize_codex_app_server, run_codex_rpc_turn};
use crate::CliRunSupervisionOptions;
use crate::command::{
    CliLaunchOptions, build_scrubbed_env_from_with_excluded, build_warm_cli_argv,
    format_agy_stream_json_turn, format_claude_stream_json_turn,
    normalize_agy_model_id_with_policy, normalize_claude_model_id,
    normalize_reasoning_effect_with_policy,
};
use crate::parser::{
    LiveCliStreamProjector, is_timeout_diagnostic, parse_agy_output_with_gemini_dir,
    parse_claude_output, resolve_cli_failure,
};
use crate::path_guard::{
    TempAgyGeminiDir, TempCodexHomeDir, TempIsolatedCwd, TempMcpConfigFile,
    validate_image_paths_with_excluded,
};
use crate::process::{
    AGY_TRANSCRIPT_POLL_INTERVAL, AgyIdleWatchdog, ChildProcessMeta, ChildTimingConfig,
    DEFAULT_AGY_IDLE_AFTER_RESPONSE_MS, DEFAULT_AGY_IDLE_STALL_MS, DEFAULT_TERMINATION_GRACE_MS,
    LEADER_POLL_INITIAL_INTERVAL, LEADER_POLL_MAX_INTERVAL, MAX_LINE_BUFFER_BYTES,
    McpTurnActivationGuard, ProcessOwnershipIdentity, READ_CHUNK_BYTES, SpawnedProcessHandle,
    StreamOutboundEvent, TerminationReason, begin_mcp_turn_authorization,
    build_bounded_stderr_diagnostic, build_child_response, build_error_response,
    check_leader_exited_blocking, current_system_boot_id, exit_code_from_status,
    format_agy_idle_stall_diagnostic, inject_mcp_bridge_env_if_needed,
    materialize_temp_agy_gemini_dir, materialize_temp_codex_home_dir, materialize_temp_mcp_config,
    resolve_binary_for_run, resolve_effective_cwd, resolve_host_codex_dir,
    spawn_group_isolated_with_stdio, supervise_cli_run, terminate_owned_group,
    try_recover_agy_completed_response,
};
use crate::types::{
    ApprovalMode, CliErrorCode, CliEventMetadata, CliProvider, CliRunRequest, CliRunResponse,
    CliRunStartedEvent, DEFAULT_WARM_SESSION_IDLE_TTL_MS, ExecutionStatus, Fnv1a128,
    MAX_CLI_STDERR_BYTES, MAX_CLI_STDOUT_BYTES, ProcessReclamationOutcome,
    ProviderSessionReplacementReason, ProviderSessionTrace, ProviderSessionTraceOutcome,
    ValidatedEnvContext,
};

const DEFAULT_MAX_WARM_SESSIONS: usize = 16;
const MAX_EVICTED_RESUME_ENTRIES: usize = 256;
const MAX_SLOT_RETRY_ATTEMPTS: usize = 4;

/// Configuration bounds for [`WarmSessionPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarmSessionPoolConfig {
    pub max_sessions: usize,
    pub default_idle_ttl: Duration,
}

impl Default for WarmSessionPoolConfig {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_WARM_SESSIONS,
            default_idle_ttl: Duration::from_millis(DEFAULT_WARM_SESSION_IDLE_TTL_MS),
        }
    }
}

/// Lifecycle phase of a single warm session slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarmSessionPhase {
    Idle,
    RunningTurn,
    Draining,
}

const MAX_EPOCH_WATERMARKS: usize = 4_096;
const MCP_TOKEN_EXPIRY_SAFETY_MARGIN_SEC: u64 = 60;
const DEFAULT_WARM_TURN_TOKEN_BUDGET_SEC: u64 = 300;

/// Extract the logical session family (`dag:{run}:member:{m}`) before any `:ep<n>`
/// suffix so higher-epoch warm requests preempt lower-epoch slots cleanly.
#[must_use]
pub fn logical_session_family(session_key: &str) -> &str {
    session_key
        .split_once(":ep")
        .map_or(session_key, |(family, _)| family)
}

/// Strict isolation tuple governing whether an existing warm process may be reused.
/// Any mismatch in this tuple forces `-pgid` drain and a fresh process spawn.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WarmSessionIsolationKey {
    pub provider: CliProvider,
    pub model_id: String,
    pub effect: String,
    pub approval_mode: ApprovalMode,
    pub workspace_path: Option<PathBuf>,
    pub mcp_profile_hash: String,
    pub driver_epoch: Option<i64>,
    pub role: Option<String>,
    pub tool_acl_digest: Option<String>,
}

/// Ledger lifecycle notifications emitted when a warm child spawns or is drained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarmLedgerEvent {
    Spawned {
        ledger_key: String,
        ownership: ProcessOwnershipIdentity,
    },
    Drained {
        ledger_key: String,
    },
    /// A warm process group was drained and its pinned leader was reaped.
    WarmSessionReaped {
        ledger_key: String,
        ownership: ProcessOwnershipIdentity,
    },
    WarmSessionTurnRetained {
        run_id: String,
        ledger_key: String,
        ownership: ProcessOwnershipIdentity,
    },
}

pub(super) enum WarmLineRead {
    Line(Vec<u8>),
    Eof,
    LineTooLong,
}

pub(super) struct WarmPipeLineReader {
    rx: pipe::Receiver,
    read_buf: Vec<u8>,
    pending: Vec<u8>,
    eof: bool,
}

impl WarmPipeLineReader {
    fn new(rx: pipe::Receiver) -> Self {
        Self {
            rx,
            read_buf: vec![0_u8; READ_CHUNK_BYTES],
            pending: Vec::with_capacity(READ_CHUNK_BYTES),
            eof: false,
        }
    }

    pub(super) async fn next_line(&mut self, max_line_bytes: usize) -> WarmLineRead {
        loop {
            if let Some(pos) = self.pending.iter().position(|b| *b == b'\n') {
                let mut line = self.pending.drain(..=pos).collect::<Vec<u8>>();
                if line.ends_with(b"\n") {
                    line.pop();
                }
                if line.ends_with(b"\r") {
                    line.pop();
                }
                return WarmLineRead::Line(line);
            }
            if self.pending.len() > max_line_bytes {
                self.pending.clear();
                return WarmLineRead::LineTooLong;
            }
            if self.eof {
                if !self.pending.is_empty() {
                    let trailing = std::mem::take(&mut self.pending);
                    return WarmLineRead::Line(trailing);
                }
                return WarmLineRead::Eof;
            }
            match self.rx.read(&mut self.read_buf).await {
                Ok(0) | Err(_) => {
                    self.eof = true;
                }
                Ok(n) => {
                    self.pending.extend_from_slice(&self.read_buf[..n]);
                }
            }
        }
    }
}

pub(super) struct LiveWarmProcess {
    pub(super) ledger_key: String,
    pub(super) handle: SpawnedProcessHandle,
    pub(super) stdin_tx: pipe::Sender,
    pub(super) stdout_reader: WarmPipeLineReader,
    pub(super) stderr_rx: pipe::Receiver,
    pub(super) effective_cwd: PathBuf,
    pub(super) temp_cwd_guard: Option<TempIsolatedCwd>,
    pub(super) temp_mcp_config_guard: Option<TempMcpConfigFile>,
    pub(super) temp_agy_gemini_dir_guard: Option<TempAgyGeminiDir>,
    pub(super) temp_codex_home_dir_guard: Option<TempCodexHomeDir>,
    pub(super) agy_home_dir: Option<PathBuf>,
    pub(super) codex_thread_id: Option<String>,
    pub(super) codex_quota_update: Option<crate::types::CodexQuotaUpdate>,
    pub(super) pending_quota_read: Option<PendingCodexQuotaRead>,
    pub(super) quota_notification_revision: u64,
    pub(super) mcp_session_handle_id: Option<String>,
    pub(super) mcp_bridge_token_expires_at_epoch_sec: Option<u64>,
    pub(super) next_rpc_id: u64,
    pub(super) provider_session_id: Option<String>,
}

#[derive(Clone, Copy)]
pub(super) struct PendingCodexQuotaRead {
    pub(super) rpc_id: u64,
    pub(super) notification_revision: u64,
}

impl LiveWarmProcess {
    pub(super) fn agy_gemini_dir(&self) -> Option<&Path> {
        self.temp_agy_gemini_dir_guard
            .as_ref()
            .map(TempAgyGeminiDir::path)
    }

    pub(super) async fn write_bytes(&mut self, payload: &[u8]) -> std::io::Result<()> {
        self.stdin_tx.write_all(payload).await?;
        self.stdin_tx.flush().await
    }

    pub(super) async fn write_json_line(&mut self, value: &Value) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(value)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
        line.push(b'\n');
        self.write_bytes(&line).await
    }

    fn drain_stale_stderr(&mut self) {
        let mut scratch = [0_u8; 4096];
        for _ in 0..64 {
            match self.stderr_rx.try_read(&mut scratch) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }

    async fn drain_and_reap(
        self,
        grace: Duration,
    ) -> (bool, Option<ExitStatus>, ProcessOwnershipIdentity, String) {
        let Self {
            ledger_key,
            mut handle,
            stdin_tx,
            stdout_reader,
            stderr_rx,
            temp_cwd_guard,
            temp_mcp_config_guard,
            temp_agy_gemini_dir_guard,
            temp_codex_home_dir_guard,
            ..
        } = self;
        drop(stdin_tx);
        drop(stdout_reader);
        drop(stderr_rx);

        let ownership = handle.ownership().clone();
        let leader_pid = ownership.pid;
        let group_id = ownership.pgid;
        let cleanup_result = tokio::task::spawn_blocking(move || {
            let termination = terminate_owned_group(&mut handle, grace);
            if let Err(error) = &termination {
                tracing::warn!(
                    pid = leader_pid,
                    pgid = group_id,
                    %error,
                    "warm session process group reclamation was not confirmed"
                );
            }
            let status = if termination.is_ok() {
                handle.reap().ok().flatten()
            } else {
                None
            };
            let confirmed = termination.is_ok() && status.is_some();
            drop(handle);
            drop(temp_codex_home_dir_guard);
            drop(temp_agy_gemini_dir_guard);
            drop(temp_mcp_config_guard);
            drop(temp_cwd_guard);
            (confirmed, status)
        })
        .await;

        let (confirmed, status) = cleanup_result.unwrap_or((false, None));
        (confirmed, status, ownership, ledger_key)
    }
}

pub(super) enum WarmTurnExecution {
    CompletedWarm(Box<CliRunResponse>),
    WriteBrokenPipe(String),
    UnexpectedEof {
        diagnostic: String,
        events: Vec<CliEventMetadata>,
        reasoning_summary: Option<String>,
    },
    Poisoned {
        reason: TerminationReason,
        stdout_truncated: bool,
        stderr_truncated: bool,
    },
}

#[derive(Debug)]
struct WarmSlotMeta {
    phase: WarmSessionPhase,
    last_used_at: Instant,
    idle_ttl: Duration,
    usage_seq: u64,
    provider_session_id: Option<String>,
}

struct WarmSessionSlot {
    session_key: String,
    isolation: WarmSessionIsolationKey,
    meta: Mutex<WarmSlotMeta>,
    active_cancel: Mutex<Option<CancellationToken>>,
    turn_lock: Arc<tokio::sync::Mutex<Option<LiveWarmProcess>>>,
}

struct EvictedWarmSessionResume {
    isolation: WarmSessionIsolationKey,
    provider_session_id: String,
}

struct ReceiptPressureEviction {
    slot: Arc<WarmSessionSlot>,
    resume: Option<EvictedWarmSessionResume>,
}

impl WarmSessionSlot {
    fn new(
        session_key: String,
        isolation: WarmSessionIsolationKey,
        idle_ttl: Duration,
        usage_seq: u64,
    ) -> Self {
        Self {
            session_key,
            isolation,
            meta: Mutex::new(WarmSlotMeta {
                phase: WarmSessionPhase::RunningTurn,
                last_used_at: Instant::now(),
                idle_ttl,
                usage_seq,
                provider_session_id: None,
            }),
            active_cancel: Mutex::new(None),
            turn_lock: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    fn set_active_cancel(&self, token: CancellationToken) {
        if let Ok(mut guard) = self.active_cancel.lock() {
            *guard = Some(token);
        }
    }

    fn clear_active_cancel(&self) {
        if let Ok(mut guard) = self.active_cancel.lock() {
            *guard = None;
        }
    }

    fn cancel_active(&self) {
        if let Ok(mut guard) = self.active_cancel.lock()
            && let Some(token) = guard.take()
        {
            token.cancel();
        }
    }

    fn set_phase(&self, phase: WarmSessionPhase) {
        if let Ok(mut meta) = self.meta.lock() {
            meta.phase = phase;
        }
    }

    fn phase(&self) -> WarmSessionPhase {
        self.meta
            .lock()
            .map_or(WarmSessionPhase::Draining, |m| m.phase)
    }

    /// Atomically transition an active slot into [`WarmSessionPhase::RunningTurn`],
    /// returning `false` if the slot has already entered [`WarmSessionPhase::Draining`].
    fn try_begin_turn(&self) -> bool {
        let Ok(mut meta) = self.meta.lock() else {
            return false;
        };
        if meta.phase == WarmSessionPhase::Draining {
            return false;
        }
        meta.phase = WarmSessionPhase::RunningTurn;
        true
    }

    fn try_mark_draining_if_idle(&self) -> bool {
        let Ok(mut meta) = self.meta.lock() else {
            return false;
        };
        if meta.phase != WarmSessionPhase::Idle {
            return false;
        }
        meta.phase = WarmSessionPhase::Draining;
        true
    }

    fn try_mark_draining_if_expired(&self, now: Instant) -> bool {
        let Ok(mut meta) = self.meta.lock() else {
            return false;
        };
        if meta.phase != WarmSessionPhase::Idle
            || now.saturating_duration_since(meta.last_used_at) < meta.idle_ttl
        {
            return false;
        }
        meta.phase = WarmSessionPhase::Draining;
        true
    }

    fn mark_idle_if_active(
        &self,
        idle_ttl: Duration,
        usage_seq: u64,
        provider_session_id: Option<String>,
    ) -> bool {
        let Ok(mut meta) = self.meta.lock() else {
            return false;
        };
        if meta.phase == WarmSessionPhase::Draining {
            return false;
        }
        meta.phase = WarmSessionPhase::Idle;
        meta.last_used_at = Instant::now();
        meta.idle_ttl = idle_ttl;
        meta.usage_seq = usage_seq;
        if provider_session_id.is_some() {
            meta.provider_session_id = provider_session_id;
        }
        true
    }

    fn cached_provider_session_id(&self) -> Option<String> {
        self.meta
            .lock()
            .ok()
            .and_then(|m| m.provider_session_id.clone())
    }
}

struct WarmPoolInner {
    entries: HashMap<String, Arc<WarmSessionSlot>>,
    evicted_resume_ids: HashMap<String, (WarmSessionIsolationKey, String)>,
    evicted_fifo: VecDeque<String>,
    highest_seen_epoch: HashMap<String, i64>,
    epoch_fifo: VecDeque<String>,
    shutting_down: bool,
    next_usage_seq: u64,
}

impl WarmPoolInner {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            evicted_resume_ids: HashMap::new(),
            evicted_fifo: VecDeque::new(),
            highest_seen_epoch: HashMap::new(),
            epoch_fifo: VecDeque::new(),
            shutting_down: false,
            next_usage_seq: 0,
        }
    }

    fn record_or_check_epoch(&mut self, family: &str, req_epoch: i64) -> Result<(), i64> {
        if let Some(&current) = self.highest_seen_epoch.get(family) {
            if req_epoch < current {
                return Err(current);
            }
            if req_epoch > current {
                self.highest_seen_epoch.insert(family.to_owned(), req_epoch);
            }
            return Ok(());
        }
        while self.highest_seen_epoch.len() >= MAX_EPOCH_WATERMARKS {
            let Some(oldest) = self.epoch_fifo.pop_front() else {
                break;
            };
            self.highest_seen_epoch.remove(&oldest);
        }
        self.epoch_fifo.push_back(family.to_owned());
        self.highest_seen_epoch.insert(family.to_owned(), req_epoch);
        Ok(())
    }

    fn bump_seq(&mut self) -> u64 {
        self.next_usage_seq = self.next_usage_seq.saturating_add(1);
        self.next_usage_seq
    }

    fn remove_evicted_resume(
        &mut self,
        session_key: &str,
    ) -> Option<(WarmSessionIsolationKey, String)> {
        let removed = self.evicted_resume_ids.remove(session_key);
        if removed.is_some() {
            self.evicted_fifo.retain(|k| k != session_key);
        }
        removed
    }

    fn remember_evicted_resume(
        &mut self,
        session_key: &str,
        isolation: WarmSessionIsolationKey,
        provider_session_id: Option<String>,
    ) {
        let Some(resume_id) = provider_session_id else {
            return;
        };
        let _ = self.remove_evicted_resume(session_key);
        while self.evicted_resume_ids.len() >= MAX_EVICTED_RESUME_ENTRIES {
            let Some(oldest) = self.evicted_fifo.pop_front() else {
                break;
            };
            self.evicted_resume_ids.remove(&oldest);
        }
        self.evicted_fifo.push_back(session_key.to_owned());
        self.evicted_resume_ids
            .insert(session_key.to_owned(), (isolation, resume_id));
    }

    fn take_matching_resume(
        &mut self,
        session_key: &str,
        isolation: &WarmSessionIsolationKey,
    ) -> Option<String> {
        let (stored_iso, resume_id) = self.remove_evicted_resume(session_key)?;
        (&stored_iso == isolation).then_some(resume_id)
    }

    fn collect_expired_idle(&mut self, now: Instant) -> Vec<Arc<WarmSessionSlot>> {
        let expired_keys: Vec<String> = self
            .entries
            .iter()
            .filter(|&(_, slot)| slot.try_mark_draining_if_expired(now))
            .map(|(key, _)| key.clone())
            .collect();
        let mut drained = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some(slot) = self.entries.remove(&key) {
                self.remember_evicted_resume(
                    &key,
                    slot.isolation.clone(),
                    slot.cached_provider_session_id(),
                );
                drained.push(slot);
            }
        }
        drained
    }

    fn evict_lru_idle(&mut self) -> Option<Arc<WarmSessionSlot>> {
        loop {
            let candidate_key = self
                .entries
                .iter()
                .filter_map(|(key, slot)| {
                    let meta = slot.meta.lock().ok()?;
                    (meta.phase == WarmSessionPhase::Idle).then_some((meta.usage_seq, key.clone()))
                })
                .min_by_key(|(seq, _)| *seq)
                .map(|(_, key)| key)?;
            let slot = self.entries.get(&candidate_key)?.clone();
            if !slot.try_mark_draining_if_idle() {
                continue;
            }
            let removed = self.entries.remove(&candidate_key)?;
            self.remember_evicted_resume(
                &candidate_key,
                removed.isolation.clone(),
                removed.cached_provider_session_id(),
            );
            return Some(removed);
        }
    }

    fn evict_lru_idle_for_receipt_pressure(&mut self) -> Option<ReceiptPressureEviction> {
        let slot = self.evict_lru_idle()?;
        let resume = self.remove_evicted_resume(&slot.session_key).map(
            |(isolation, provider_session_id)| EvictedWarmSessionResume {
                isolation,
                provider_session_id,
            },
        );
        Some(ReceiptPressureEviction { slot, resume })
    }

    fn remember_resume_after_reap(
        &mut self,
        session_key: &str,
        resume: Option<EvictedWarmSessionResume>,
    ) {
        if self.entries.contains_key(session_key) {
            return;
        }
        if let Some(resume) = resume {
            self.remember_evicted_resume(
                session_key,
                resume.isolation,
                Some(resume.provider_session_id),
            );
        }
    }
}

/// Process-wide pool managing persistent warm CLI sessions across multi-turn requests.
pub struct WarmSessionPool {
    config: WarmSessionPoolConfig,
    inner: Arc<Mutex<WarmPoolInner>>,
    wakeup: Arc<Notify>,
}

impl std::fmt::Debug for WarmSessionPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarmSessionPool")
            .field("config", &self.config)
            .field("active_sessions", &self.active_session_count())
            .finish_non_exhaustive()
    }
}

enum SlotAcquisition {
    UseSlot {
        slot: Arc<WarmSessionSlot>,
        slots_to_drain: Vec<Arc<WarmSessionSlot>>,
        remembered_resume_id: Option<String>,
    },
    PoolBusyColdFallback {
        slots_to_drain: Vec<Arc<WarmSessionSlot>>,
    },
    StaleEpoch {
        requested: i64,
        current: i64,
    },
    ShuttingDown,
}

struct ActiveTurnCancelGuard<'a> {
    slot: &'a WarmSessionSlot,
}

impl Drop for ActiveTurnCancelGuard<'_> {
    fn drop(&mut self) {
        self.slot.clear_active_cancel();
    }
}

struct ActiveSlotDropGuard {
    inner: Arc<Mutex<WarmPoolInner>>,
    slot: Arc<WarmSessionSlot>,
    disarmed: bool,
}

impl Drop for ActiveSlotDropGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        self.slot.set_phase(WarmSessionPhase::Draining);
        if let Ok(mut pool) = self.inner.lock()
            && pool
                .entries
                .get(&self.slot.session_key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.slot))
        {
            pool.entries.remove(&self.slot.session_key);
        }
    }
}

struct PreparedWarmSpec {
    session_key: String,
    isolation: WarmSessionIsolationKey,
    canonical_model: String,
    reasoning_effect: String,
    binary_path: PathBuf,
    workspace_bound: bool,
    workspace_canonical: Option<PathBuf>,
    validated_image_paths: Vec<PathBuf>,
    idle_ttl: Duration,
    timing: ChildTimingConfig,
    explicit_resume_id: Option<String>,
}

impl WarmSessionPool {
    /// Construct a new [`WarmSessionPool`] synchronously without requiring a Tokio runtime.
    #[must_use]
    pub fn new(config: WarmSessionPoolConfig) -> Self {
        Self {
            config: WarmSessionPoolConfig {
                max_sessions: config.max_sessions.max(1),
                default_idle_ttl: config.default_idle_ttl.max(Duration::from_millis(50)),
            },
            inner: Arc::new(Mutex::new(WarmPoolInner::new())),
            wakeup: Arc::new(Notify::new()),
        }
    }

    /// Return the number of warm session slots currently tracked in the pool.
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.inner.lock().map_or(0, |pool| pool.entries.len())
    }

    /// Return the wakeup notifier triggered whenever a warm session enters `Idle`
    /// with a potentially shorter TTL.
    #[must_use]
    pub fn wakeup_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.wakeup)
    }

    /// Compute the delay until the earliest currently idle warm session expires.
    #[must_use]
    pub fn next_expiry_delay(&self) -> Option<Duration> {
        let now = Instant::now();
        let pool = self.inner.lock().ok()?;
        pool.entries
            .values()
            .filter_map(|slot| {
                let meta = slot.meta.lock().ok()?;
                if meta.phase != WarmSessionPhase::Idle {
                    return None;
                }
                let elapsed = now.saturating_duration_since(meta.last_used_at);
                Some(meta.idle_ttl.saturating_sub(elapsed))
            })
            .min()
    }

    /// Signal shutdown so no new warm sessions are created.
    pub fn begin_shutdown(&self) {
        if let Ok(mut pool) = self.inner.lock() {
            pool.shutting_down = true;
        }
        self.wakeup.notify_waiters();
    }

    /// Evict and drain all idle warm sessions whose `idle_ttl` has elapsed.
    pub async fn drain_expired(&self, grace: Duration) -> Vec<WarmLedgerEvent> {
        let expired = {
            let Ok(mut pool) = self.inner.lock() else {
                return Vec::new();
            };
            pool.collect_expired_idle(Instant::now())
        };
        drain_slots(expired, grace, None).await
    }

    /// Drain currently idle sessions when protected receipts need more reap evidence.
    pub async fn drain_idle_for_receipt_pressure(&self, grace: Duration) -> Vec<WarmLedgerEvent> {
        let ReceiptPressureEviction { slot, resume } = {
            let Ok(mut pool) = self.inner.lock() else {
                return Vec::new();
            };
            let Some(selected) = pool.evict_lru_idle_for_receipt_pressure() else {
                return Vec::new();
            };
            selected
        };
        self.wakeup.notify_waiters();
        let session_key = slot.session_key.clone();
        let events = drain_slots(vec![slot], grace, None).await;
        if !events.is_empty()
            && let Ok(mut pool) = self.inner.lock()
        {
            pool.remember_resume_after_reap(&session_key, resume);
        }
        events
    }

    /// Drain and reap every warm session in the pool during graceful daemon shutdown.
    pub async fn shutdown(&self, grace: Duration) -> Vec<WarmLedgerEvent> {
        let all_slots = {
            let Ok(mut pool) = self.inner.lock() else {
                return Vec::new();
            };
            pool.shutting_down = true;
            let slots: Vec<Arc<WarmSessionSlot>> = pool
                .entries
                .drain()
                .map(|(_, slot)| {
                    slot.set_phase(WarmSessionPhase::Draining);
                    slot
                })
                .collect();
            slots
        };
        self.wakeup.notify_waiters();
        drain_slots(all_slots, grace, None).await
    }

    /// Execute one CLI turn via `WarmSessionPool` (or fall back to cold supervision
    /// if `request.session_key` is `None` or all pool slots are simultaneously busy).
    pub async fn execute_turn(
        &self,
        request: CliRunRequest,
        validated_env_ctx: ValidatedEnvContext,
        options: CliRunSupervisionOptions,
        cancel_token: CancellationToken,
        live_tx: Option<mpsc::Sender<StreamOutboundEvent>>,
        ledger_tx: Option<mpsc::Sender<WarmLedgerEvent>>,
    ) -> CliRunResponse {
        let started_at = Instant::now();
        let workspace_bound = request.workspace_path.is_some();
        if cancel_token.is_cancelled() {
            return cancelled_before_launch(&request, workspace_bound, "launch", started_at);
        }

        let Some(session_key) = request.session_key.clone() else {
            return Box::pin(supervise_cli_run(
                request,
                validated_env_ctx,
                options,
                cancel_token,
                live_tx,
            ))
            .await;
        };

        let spec = match prepare_warm_spec(
            &request,
            session_key,
            &validated_env_ctx,
            &options,
            self.config.default_idle_ttl,
        )
        .await
        {
            Ok(spec) => spec,
            Err((status, code, diag)) => {
                return build_error_response(
                    &request,
                    workspace_bound,
                    status,
                    code,
                    Some(diag),
                    started_at,
                );
            }
        };

        if cancel_token.is_cancelled() {
            return cancelled_before_launch(
                &request,
                workspace_bound,
                "warm session admission",
                started_at,
            );
        }

        self.dispatch_warm_spec(
            request,
            &spec,
            validated_env_ctx,
            options,
            cancel_token,
            live_tx,
            ledger_tx,
            started_at,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_warm_spec(
        &self,
        request: CliRunRequest,
        spec: &PreparedWarmSpec,
        validated_env_ctx: ValidatedEnvContext,
        options: CliRunSupervisionOptions,
        cancel_token: CancellationToken,
        live_tx: Option<mpsc::Sender<StreamOutboundEvent>>,
        ledger_tx: Option<mpsc::Sender<WarmLedgerEvent>>,
        started_at: Instant,
    ) -> CliRunResponse {
        for _ in 0..MAX_SLOT_RETRY_ATTEMPTS {
            match self.acquire_slot(spec) {
                SlotAcquisition::ShuttingDown => {
                    return cancelled_before_launch(
                        &request,
                        spec.workspace_bound,
                        "pool shutdown",
                        started_at,
                    );
                }
                SlotAcquisition::StaleEpoch { requested, current } => {
                    return build_error_response(
                        &request,
                        spec.workspace_bound,
                        ExecutionStatus::Failed,
                        CliErrorCode::CliCancelled,
                        Some(format!(
                            "stale driver_epoch {requested} rejected (current {current})"
                        )),
                        started_at,
                    );
                }
                SlotAcquisition::PoolBusyColdFallback { slots_to_drain } => {
                    let _ = drain_slots(
                        slots_to_drain,
                        spec.timing.termination_grace,
                        ledger_tx.as_ref(),
                    )
                    .await;
                    return execute_cold_fallback_with_ledger(
                        request,
                        validated_env_ctx,
                        options,
                        cancel_token,
                        live_tx,
                        ledger_tx,
                    )
                    .await;
                }
                SlotAcquisition::UseSlot {
                    slot,
                    slots_to_drain,
                    remembered_resume_id,
                } => {
                    let _ = drain_slots(
                        slots_to_drain,
                        spec.timing.termination_grace,
                        ledger_tx.as_ref(),
                    )
                    .await;
                    if let Some(response) = self
                        .execute_on_acquired_slot(
                            slot,
                            remembered_resume_id,
                            &request,
                            spec,
                            &validated_env_ctx,
                            &options,
                            &cancel_token,
                            live_tx.as_ref(),
                            ledger_tx.as_ref(),
                            started_at,
                        )
                        .await
                    {
                        return response;
                    }
                }
            }
        }

        build_error_response(
            &request,
            spec.workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            Some("warm session slot contention exceeded retry bound".to_owned()),
            started_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_on_acquired_slot(
        &self,
        slot: Arc<WarmSessionSlot>,
        remembered_resume_id: Option<String>,
        request: &CliRunRequest,
        spec: &PreparedWarmSpec,
        validated_env_ctx: &ValidatedEnvContext,
        options: &CliRunSupervisionOptions,
        cancel_token: &CancellationToken,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
        started_at: Instant,
    ) -> Option<CliRunResponse> {
        let maybe_guard = tokio::select! {
            biased;
            () = cancel_token.cancelled() => None,
            guard = slot.turn_lock.lock() => Some(guard),
        };
        let Some(mut proc_guard) = maybe_guard else {
            return Some(build_error_response(
                request,
                spec.workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliCancelled,
                Some("CLI run was cancelled while awaiting warm session turn lock".to_owned()),
                started_at,
            ));
        };

        if !slot.try_begin_turn() {
            drop(proc_guard);
            return None;
        }

        let mut drop_guard = ActiveSlotDropGuard {
            inner: Arc::clone(&self.inner),
            slot: Arc::clone(&slot),
            disarmed: false,
        };

        let existing_proc = proc_guard.take();
        let previous_live_session_id = slot.cached_provider_session_id();
        let resume_from_evicted_slot =
            spec.explicit_resume_id.is_none() && remembered_resume_id.is_some();
        let resume_hint = spec.explicit_resume_id.clone().or(remembered_resume_id);
        let resume_hint_for_trace = resume_hint.clone();
        slot.set_active_cancel(cancel_token.clone());
        let _active_cancel_guard = ActiveTurnCancelGuard { slot: &slot };
        let (mut response, retained_proc) = self
            .run_turn_on_slot(
                existing_proc,
                request,
                spec,
                validated_env_ctx,
                options,
                resume_hint.as_deref(),
                cancel_token,
                live_tx,
                ledger_tx,
                started_at,
            )
            .await;
        response.session_trace = trace_provider_session(
            request.provider,
            response.warm_hit,
            response.provider_session_id.as_deref(),
            previous_live_session_id,
            resume_hint_for_trace,
            resume_from_evicted_slot,
        );

        if let Some(proc) = retained_proc {
            let provider_sid = proc.provider_session_id.clone();
            let usage_seq = self.inner.lock().map_or(0, |mut pool| pool.bump_seq());
            if slot.mark_idle_if_active(spec.idle_ttl, usage_seq, provider_sid) {
                *proc_guard = Some(proc);
                drop_guard.disarmed = true;
                drop(proc_guard);
                self.wakeup.notify_waiters();
            } else {
                // Slot was evicted/replaced or pool entered shutdown while this turn ran:
                // cleanly drain & reap off-thread so aborting the evictor can never leak `-pgid`.
                drop_guard.disarmed = true;
                drop(proc_guard);
                let (confirmed, _, ownership, key) =
                    proc.drain_and_reap(spec.timing.termination_grace).await;
                if confirmed {
                    emit_ledger_event(
                        ledger_tx,
                        WarmLedgerEvent::WarmSessionReaped {
                            ledger_key: key,
                            ownership,
                        },
                    )
                    .await;
                }
            }
        } else {
            slot.set_phase(WarmSessionPhase::Draining);
            self.remove_exact_slot(&slot);
            drop_guard.disarmed = true;
            drop(proc_guard);
        }
        Some(response)
    }

    fn acquire_slot(&self, spec: &PreparedWarmSpec) -> SlotAcquisition {
        let Ok(mut pool) = self.inner.lock() else {
            return SlotAcquisition::ShuttingDown;
        };
        if pool.shutting_down {
            return SlotAcquisition::ShuttingDown;
        }
        let mut slots_to_drain = pool.collect_expired_idle(Instant::now());

        if let Some(req_epoch) = spec.isolation.driver_epoch {
            let family = logical_session_family(&spec.session_key);
            if let Err(current) = pool.record_or_check_epoch(family, req_epoch) {
                return SlotAcquisition::StaleEpoch {
                    requested: req_epoch,
                    current,
                };
            }
            let lower_keys: Vec<String> = pool
                .entries
                .iter()
                .filter(|&(key, slot)| {
                    logical_session_family(key) == family
                        && slot.isolation.driver_epoch.unwrap_or(0) < req_epoch
                })
                .map(|(key, _)| key.clone())
                .collect();
            for old_key in lower_keys {
                if let Some(old_slot) = pool.entries.remove(&old_key) {
                    old_slot.set_phase(WarmSessionPhase::Draining);
                    old_slot.cancel_active();
                    slots_to_drain.push(old_slot);
                }
                let _ = pool.remove_evicted_resume(&old_key);
            }
        }

        if let Some(existing) = pool.entries.get(&spec.session_key).cloned() {
            if existing.isolation == spec.isolation
                && existing.phase() != WarmSessionPhase::Draining
            {
                let usage_seq = pool.bump_seq();
                if let Ok(mut meta) = existing.meta.lock() {
                    meta.last_used_at = Instant::now();
                    meta.usage_seq = usage_seq;
                    meta.idle_ttl = spec.idle_ttl;
                }
                return SlotAcquisition::UseSlot {
                    slot: existing,
                    slots_to_drain,
                    remembered_resume_id: None,
                };
            }
            // Isolation tuple mismatch (or draining slot): drain old `-pgid` and never resume old session!
            if let Some(old) = pool.entries.remove(&spec.session_key) {
                old.set_phase(WarmSessionPhase::Draining);
                slots_to_drain.push(old);
            }
            let _ = pool.remove_evicted_resume(&spec.session_key);
        }

        while pool.entries.len() >= self.config.max_sessions {
            let Some(evicted) = pool.evict_lru_idle() else {
                return SlotAcquisition::PoolBusyColdFallback { slots_to_drain };
            };
            slots_to_drain.push(evicted);
        }

        let remembered_resume_id = pool.take_matching_resume(&spec.session_key, &spec.isolation);
        let usage_seq = pool.bump_seq();
        let slot = Arc::new(WarmSessionSlot::new(
            spec.session_key.clone(),
            spec.isolation.clone(),
            spec.idle_ttl,
            usage_seq,
        ));
        pool.entries
            .insert(spec.session_key.clone(), Arc::clone(&slot));

        SlotAcquisition::UseSlot {
            slot,
            slots_to_drain,
            remembered_resume_id,
        }
    }

    fn remove_exact_slot(&self, slot: &Arc<WarmSessionSlot>) {
        if let Ok(mut pool) = self.inner.lock()
            && pool
                .entries
                .get(&slot.session_key)
                .is_some_and(|cur| Arc::ptr_eq(cur, slot))
        {
            pool.entries.remove(&slot.session_key);
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn run_turn_on_slot(
        &self,
        existing_proc: Option<LiveWarmProcess>,
        request: &CliRunRequest,
        spec: &PreparedWarmSpec,
        validated_env_ctx: &ValidatedEnvContext,
        options: &CliRunSupervisionOptions,
        resume_hint: Option<&str>,
        cancel_token: &CancellationToken,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
        ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
        started_at: Instant,
    ) -> (CliRunResponse, Option<LiveWarmProcess>) {
        let (mut proc, warm_hit, mut mcp_turn_guard) = match ensure_live_warm_process(
            existing_proc,
            request,
            spec,
            validated_env_ctx,
            options,
            resume_hint,
            cancel_token,
            ledger_tx,
            started_at,
        )
        .await
        {
            Ok(ready) => ready,
            Err(resp) => return (*resp, None),
        };

        emit_started_event(live_tx, options, request, spec.workspace_bound);

        let exec_outcome = execute_provider_turn(
            &mut proc,
            request,
            spec,
            cancel_token,
            live_tx,
            warm_hit,
            started_at,
        )
        .await;

        if matches!(exec_outcome, WarmTurnExecution::WriteBrokenPipe(_)) && warm_hit {
            drop(mcp_turn_guard.take());
            drain_existing_warm_process(proc, spec.timing.termination_grace, ledger_tx).await;
            let retry_mcp_turn_guard = match begin_mcp_turn_authorization(
                options,
                options.mcp_session_handle_id.as_deref().unwrap_or(""),
            )
            .await
            {
                Ok(guard) => guard,
                Err(detail) => {
                    return (
                        build_error_response(
                            request,
                            spec.workspace_bound,
                            ExecutionStatus::Failed,
                            CliErrorCode::CliFailed,
                            Some(detail.to_owned()),
                            started_at,
                        ),
                        None,
                    );
                }
            };
            let mut fresh = match spawn_warm_process(
                request,
                spec,
                validated_env_ctx,
                options,
                resume_hint,
                cancel_token,
                ledger_tx,
                started_at,
            )
            .await
            {
                Ok(spawned) => spawned,
                Err(resp) => return (*resp, None),
            };
            let retry_outcome = execute_provider_turn(
                &mut fresh,
                request,
                spec,
                cancel_token,
                live_tx,
                false,
                started_at,
            )
            .await;
            drop(retry_mcp_turn_guard);
            let (response, retained_proc) = settle_warm_turn_outcome(
                fresh,
                retry_outcome,
                request,
                spec,
                false,
                ledger_tx,
                started_at,
            )
            .await;
            emit_warm_session_turn_retained(request, &response, retained_proc.as_ref(), ledger_tx)
                .await;
            return (response, retained_proc);
        }

        drop(mcp_turn_guard.take());
        let (response, retained_proc) = settle_warm_turn_outcome(
            proc,
            exec_outcome,
            request,
            spec,
            warm_hit,
            ledger_tx,
            started_at,
        )
        .await;
        emit_warm_session_turn_retained(request, &response, retained_proc.as_ref(), ledger_tx)
            .await;
        (response, retained_proc)
    }
}

fn trace_provider_session(
    provider: CliProvider,
    warm_hit: bool,
    current_session_id: Option<&str>,
    previous_live_session_id: Option<String>,
    resume_hint: Option<String>,
    resume_from_evicted_slot: bool,
) -> Option<ProviderSessionTrace> {
    let current_session_id = current_session_id?;
    let previous_provider_session_id = if warm_hit {
        previous_live_session_id
    } else {
        resume_hint
    };
    let resume_attempted = !warm_hit && previous_provider_session_id.is_some();
    let outcome = if warm_hit {
        ProviderSessionTraceOutcome::WarmProcessReused
    } else if let Some(previous_id) = previous_provider_session_id.as_deref() {
        if previous_id == current_session_id {
            ProviderSessionTraceOutcome::Resumed
        } else {
            ProviderSessionTraceOutcome::Replaced
        }
    } else {
        ProviderSessionTraceOutcome::StartedNew
    };
    let replacement_reason = (outcome == ProviderSessionTraceOutcome::Replaced).then_some(
        if provider == CliProvider::Codex && resume_from_evicted_slot {
            ProviderSessionReplacementReason::EvictedIsolatedCodexHome
        } else {
            ProviderSessionReplacementReason::ProviderReturnedDifferentSession
        },
    );
    Some(ProviderSessionTrace {
        previous_provider_session_id,
        resume_attempted,
        outcome,
        replacement_reason,
    })
}

#[allow(clippy::too_many_arguments)]
async fn ensure_live_warm_process(
    existing_proc: Option<LiveWarmProcess>,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    resume_hint: Option<&str>,
    cancel_token: &CancellationToken,
    ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    started_at: Instant,
) -> Result<(LiveWarmProcess, bool, Option<McpTurnActivationGuard>), Box<CliRunResponse>> {
    let current_token_expiry = options
        .mcp_turn_authorization
        .as_ref()
        .map(|context| context.expires_at_epoch_sec);
    if !warm_mcp_token_covers_turn(
        current_token_expiry,
        options.mcp_turn_authorization.is_some(),
        warm_now_epoch_sec(),
        request.effective_timeout_ms(),
    ) {
        return Err(warm_mcp_token_expiry_response(request, spec, started_at));
    }
    if let Some(mut proc) = existing_proc {
        let leader_exited = check_leader_exited_blocking(&mut proc.handle).await;
        let bridge_token_needs_refresh = !warm_mcp_token_covers_turn(
            proc.mcp_bridge_token_expires_at_epoch_sec,
            options.mcp_turn_authorization.is_some(),
            warm_now_epoch_sec(),
            request.effective_timeout_ms(),
        );
        if leader_exited || bridge_token_needs_refresh {
            let (confirmed, _, ownership, key) =
                proc.drain_and_reap(spec.timing.termination_grace).await;
            if confirmed {
                emit_ledger_event(
                    ledger_tx,
                    WarmLedgerEvent::WarmSessionReaped {
                        ledger_key: key,
                        ownership,
                    },
                )
                .await;
            }
            // The existing provider session is handed off to the new process,
            // which receives only the current turn's freshly issued bridge token.
            let mcp_turn_guard = begin_warm_turn_mcp_authorization(
                options,
                options.mcp_session_handle_id.as_deref().unwrap_or(""),
                request,
                spec,
                started_at,
            )
            .await?;
            let spawned = spawn_warm_process(
                request,
                spec,
                validated_env_ctx,
                options,
                resume_hint,
                cancel_token,
                ledger_tx,
                started_at,
            )
            .await?;
            return Ok((spawned, false, mcp_turn_guard));
        }
        proc.drain_stale_stderr();
        let mcp_turn_guard = begin_warm_turn_mcp_authorization(
            options,
            proc.mcp_session_handle_id.as_deref().unwrap_or(""),
            request,
            spec,
            started_at,
        )
        .await?;
        return Ok((proc, true, mcp_turn_guard));
    }
    let mcp_turn_guard = begin_warm_turn_mcp_authorization(
        options,
        options.mcp_session_handle_id.as_deref().unwrap_or(""),
        request,
        spec,
        started_at,
    )
    .await?;
    let spawned = spawn_warm_process(
        request,
        spec,
        validated_env_ctx,
        options,
        resume_hint,
        cancel_token,
        ledger_tx,
        started_at,
    )
    .await?;
    Ok((spawned, false, mcp_turn_guard))
}

async fn begin_warm_turn_mcp_authorization(
    options: &CliRunSupervisionOptions,
    session_handle_id: &str,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    started_at: Instant,
) -> Result<Option<McpTurnActivationGuard>, Box<CliRunResponse>> {
    begin_mcp_turn_authorization(options, session_handle_id)
        .await
        .map_err(|detail| {
            Box::new(build_error_response(
                request,
                spec.workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                Some(detail.to_owned()),
                started_at,
            ))
        })
}

fn warm_mcp_token_covers_turn(
    expires_at_epoch_sec: Option<u64>,
    requires_bridge_auth: bool,
    now_epoch_sec: u64,
    timeout_ms: Option<u64>,
) -> bool {
    if !requires_bridge_auth {
        return true;
    }
    let Some(expires_at_epoch_sec) = expires_at_epoch_sec else {
        return false;
    };
    let turn_budget_sec = timeout_ms.map_or(DEFAULT_WARM_TURN_TOKEN_BUDGET_SEC, |timeout| {
        timeout.saturating_add(999) / 1_000
    });
    let required_expiry = now_epoch_sec
        .saturating_add(turn_budget_sec)
        .saturating_add(MCP_TOKEN_EXPIRY_SAFETY_MARGIN_SEC);
    expires_at_epoch_sec > required_expiry
}

fn warm_now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |duration| duration.as_secs())
}

async fn drain_existing_warm_process(
    proc: LiveWarmProcess,
    termination_grace: Duration,
    ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
) {
    let (confirmed, _, ownership, key) = proc.drain_and_reap(termination_grace).await;
    if confirmed {
        emit_ledger_event(
            ledger_tx,
            WarmLedgerEvent::WarmSessionReaped {
                ledger_key: key,
                ownership,
            },
        )
        .await;
    }
}

fn warm_mcp_token_expiry_response(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    started_at: Instant,
) -> Box<CliRunResponse> {
    Box::new(build_error_response(
        request,
        spec.workspace_bound,
        ExecutionStatus::Failed,
        CliErrorCode::CliFailed,
        Some("MCP capability token does not cover the requested warm turn".to_owned()),
        started_at,
    ))
}

fn emit_started_event(
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    options: &CliRunSupervisionOptions,
    request: &CliRunRequest,
    workspace_bound: bool,
) {
    if let (Some(tx), Some(runner_instance_id)) = (live_tx, options.runner_instance_id.as_ref()) {
        let _ = tx.try_send(StreamOutboundEvent::Started(CliRunStartedEvent {
            run_id: request.run_id.clone(),
            runner_instance_id: Some(runner_instance_id.clone()),
            provider: request.provider,
            model_id: request.model_id.clone(),
            effect: request.effect.clone(),
            workspace_bound,
            web_search_enabled: request.enable_web_search,
        }));
    }
}

async fn settle_warm_turn_outcome(
    mut proc: LiveWarmProcess,
    outcome: WarmTurnExecution,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    warm_hit: bool,
    ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    started_at: Instant,
) -> (CliRunResponse, Option<LiveWarmProcess>) {
    match outcome {
        WarmTurnExecution::CompletedWarm(resp) => {
            if resp.provider_session_id.is_some() {
                proc.provider_session_id
                    .clone_from(&resp.provider_session_id);
            }
            (*resp, Some(proc))
        }
        WarmTurnExecution::WriteBrokenPipe(diag) => {
            let (meta, _) = drain_and_build_meta(proc, spec, ledger_tx, started_at).await;
            let resp = build_child_response(
                request,
                &meta,
                ExecutionStatus::Failed,
                Some(CliErrorCode::CliFailed),
                None,
                Some(diag),
                None,
                None,
                None,
                Vec::new(),
                None,
                warm_hit,
            );
            (resp, None)
        }
        WarmTurnExecution::UnexpectedEof {
            diagnostic,
            events,
            reasoning_summary,
        } => {
            let (meta, provider_sid) =
                drain_and_build_meta(proc, spec, ledger_tx, started_at).await;
            let (exec_status, err_code, rate_limit) =
                resolve_cli_failure(Some(diagnostic.as_str()), None, None);
            let resp = build_child_response(
                request,
                &meta,
                exec_status,
                Some(err_code),
                rate_limit,
                Some(diagnostic),
                None,
                reasoning_summary,
                None,
                events,
                provider_sid,
                warm_hit,
            );
            (resp, None)
        }
        WarmTurnExecution::Poisoned {
            reason,
            stdout_truncated,
            stderr_truncated,
        } => {
            let (mut meta, provider_sid) =
                drain_and_build_meta(proc, spec, ledger_tx, started_at).await;
            meta.stdout_truncated = stdout_truncated;
            meta.stderr_truncated = stderr_truncated;
            let (code, diag) = poisoned_code_and_diag(reason, request.effective_timeout_ms());
            let resp = build_child_response(
                request,
                &meta,
                ExecutionStatus::Failed,
                Some(code),
                None,
                Some(diag),
                None,
                None,
                None,
                Vec::new(),
                provider_sid,
                warm_hit,
            );
            (resp, None)
        }
    }
}

async fn drain_and_build_meta(
    proc: LiveWarmProcess,
    spec: &PreparedWarmSpec,
    ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    started_at: Instant,
) -> (ChildProcessMeta, Option<String>) {
    let provider_sid = proc.provider_session_id.clone();
    let (confirmed, status, ownership, key) =
        proc.drain_and_reap(spec.timing.termination_grace).await;
    if confirmed {
        emit_ledger_event(
            ledger_tx,
            WarmLedgerEvent::WarmSessionReaped {
                ledger_key: key,
                ownership: ownership.clone(),
            },
        )
        .await;
    }
    (
        reaped_meta(
            spec.workspace_bound,
            &ownership,
            confirmed,
            status,
            started_at,
        ),
        provider_sid,
    )
}

fn poisoned_code_and_diag(
    reason: TerminationReason,
    timeout_ms: Option<u64>,
) -> (CliErrorCode, String) {
    match reason {
        TerminationReason::Cancelled => (
            CliErrorCode::CliCancelled,
            "CLI warm session turn was cancelled".to_owned(),
        ),
        TerminationReason::TimedOut => (
            CliErrorCode::CliTimeout,
            format!(
                "CLI warm session turn timed out after {}ms",
                timeout_ms.unwrap_or(0)
            ),
        ),
        TerminationReason::FirstEventTimedOut { timeout_ms } => (
            CliErrorCode::CliTimeout,
            format!(
                "CLI startup stalled: no first event received within {timeout_ms}ms after prompt delivery"
            ),
        ),
        TerminationReason::AgyBackgroundIdleStall { idle_ms } => (
            CliErrorCode::CliTimeout,
            format_agy_idle_stall_diagnostic(idle_ms, None),
        ),
        TerminationReason::OutputLimit => (
            CliErrorCode::CliOutputLimit,
            "CLI warm session output exceeded bounded capture limit".to_owned(),
        ),
    }
}

fn reaped_meta(
    workspace_bound: bool,
    ownership: &ProcessOwnershipIdentity,
    reclamation_confirmed: bool,
    reap_status: Option<ExitStatus>,
    started_at: Instant,
) -> ChildProcessMeta {
    ChildProcessMeta {
        workspace_bound,
        exit_code: reap_status.map(exit_code_from_status),
        pid: ownership.pid,
        pgid: ownership.pgid,
        boot_id: ownership.boot_id.clone(),
        start_time: ownership.start_time.clone(),
        reclamation: if reclamation_confirmed {
            ProcessReclamationOutcome::Reaped
        } else {
            ProcessReclamationOutcome::Unconfirmed
        },
        stdout_truncated: false,
        stderr_truncated: false,
        latency_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

async fn execute_provider_turn(
    proc: &mut LiveWarmProcess,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    warm_hit: bool,
    started_at: Instant,
) -> WarmTurnExecution {
    match request.provider {
        CliProvider::Codex => {
            let cwd = proc.effective_cwd.clone();
            Box::pin(run_codex_rpc_turn(
                proc,
                request,
                spec.workspace_bound,
                &cwd,
                &spec.validated_image_paths,
                &spec.reasoning_effect,
                spec.timing.first_event_timeout,
                cancel_token,
                live_tx,
                warm_hit,
                started_at,
            ))
            .await
        }
        CliProvider::Agy | CliProvider::Claude => {
            Box::pin(run_stream_json_turn(
                proc,
                request,
                spec,
                cancel_token,
                live_tx,
                warm_hit,
                started_at,
            ))
            .await
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run_stream_json_turn(
    proc: &mut LiveWarmProcess,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    warm_hit: bool,
    started_at: Instant,
) -> WarmTurnExecution {
    let payload = match request.provider {
        CliProvider::Agy => {
            format_agy_stream_json_turn(&request.prompt, &spec.validated_image_paths)
        }
        CliProvider::Claude => {
            format_claude_stream_json_turn(&request.prompt, &spec.validated_image_paths)
        }
        CliProvider::Codex => {
            return WarmTurnExecution::Poisoned {
                reason: TerminationReason::Cancelled,
                stdout_truncated: false,
                stderr_truncated: false,
            };
        }
    };
    if let Err(err) = proc.write_bytes(&payload).await {
        return WarmTurnExecution::WriteBrokenPipe(format!(
            "warm {} stdin write failed: {err}",
            request.provider
        ));
    }

    let mut turn_stdout = Vec::with_capacity(16 * 1024);
    let mut stderr_buf = Vec::new();
    let mut err_chunk = vec![0_u8; READ_CHUNK_BYTES];
    let mut stderr_eof = false;
    let mut projector = LiveCliStreamProjector::new(request.provider, proc.agy_home_dir.clone())
        .with_agy_gemini_dir(proc.agy_gemini_dir().map(Path::to_path_buf));
    let mut live_seq: u64 = 0;

    let mut timeout_sleep = request
        .effective_timeout_ms()
        .map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
    let mut first_event_sleep = spec
        .timing
        .first_event_timeout
        .map(|dur| Box::pin(tokio::time::sleep(dur)));
    let mut leader_poll_backoff = LEADER_POLL_INITIAL_INTERVAL;
    let mut leader_poll_sleep = Box::pin(tokio::time::sleep(leader_poll_backoff));
    let mut agy_watchdog = AgyIdleWatchdog::new(request.provider);
    let mut agy_poll = tokio::time::interval(AGY_TRANSCRIPT_POLL_INTERVAL);
    agy_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    agy_poll.reset();

    let mut turn_completed_line = false;
    while !turn_completed_line {
        if cancel_token.is_cancelled() {
            return WarmTurnExecution::Poisoned {
                reason: TerminationReason::Cancelled,
                stdout_truncated: false,
                stderr_truncated: false,
            };
        }
        let agy_idle_deadline = agy_watchdog.next_deadline(spec.timing);

        tokio::select! {
            biased;
            () = cancel_token.cancelled() => {
                return WarmTurnExecution::Poisoned {
                    reason: TerminationReason::Cancelled,
                    stdout_truncated: false,
                    stderr_truncated: false,
                };
            }
            () = async {
                if let Some(sleep) = first_event_sleep.as_mut() {
                    sleep.await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if first_event_sleep.is_some() => {
                let timeout_ms = spec
                    .timing
                    .first_event_timeout
                    .map_or(0, |dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX));
                return WarmTurnExecution::Poisoned {
                    reason: TerminationReason::FirstEventTimedOut { timeout_ms },
                    stdout_truncated: false,
                    stderr_truncated: false,
                };
            }
            () = async {
                if let Some(sleep) = timeout_sleep.as_mut() {
                    sleep.await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if timeout_sleep.is_some() => {
                if request.provider == CliProvider::Agy
                    && let Some(recovered) = recover_warm_agy_if_ready(
                        proc,
                        request,
                        spec,
                        &turn_stdout,
                        projector.current_reasoning_summary(),
                        "agy root turn completed prior to runner timeout".to_owned(),
                        warm_hit,
                        started_at,
                    )
                {
                    return WarmTurnExecution::CompletedWarm(Box::new(recovered));
                }
                return WarmTurnExecution::Poisoned {
                    reason: TerminationReason::TimedOut,
                    stdout_truncated: false,
                    stderr_truncated: false,
                };
            }
            () = async {
                if let Some(deadline) = agy_idle_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if agy_idle_deadline.is_some() => {
                if let Some(idle_ms) =
                    agy_watchdog.on_idle_deadline(&mut projector, &mut live_seq, live_tx)
                {
                    return WarmTurnExecution::Poisoned {
                        reason: TerminationReason::AgyBackgroundIdleStall { idle_ms },
                        stdout_truncated: false,
                        stderr_truncated: false,
                    };
                }
            }
            line = proc.stdout_reader.next_line(MAX_LINE_BUFFER_BYTES) => {
                match line {
                    WarmLineRead::Line(bytes) => {
                        first_event_sleep = None;
                        let needed = bytes.len().saturating_add(1);
                        if turn_stdout.len().saturating_add(needed) > MAX_CLI_STDOUT_BYTES {
                            return WarmTurnExecution::Poisoned {
                                reason: TerminationReason::OutputLimit,
                                stdout_truncated: true,
                                stderr_truncated: false,
                            };
                        }
                        turn_stdout.extend_from_slice(&bytes);
                        turn_stdout.push(b'\n');
                        if let Some(evt) = projector.project_line(&bytes, live_seq + 1) {
                            live_seq += 1;
                            if let Some(tx) = live_tx {
                                let _ = tx.try_send(StreamOutboundEvent::Live(evt));
                            }
                        }
                        leader_poll_backoff = LEADER_POLL_INITIAL_INTERVAL;
                        leader_poll_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + leader_poll_backoff);
                        agy_watchdog.on_stdout_bytes(&bytes);
                        if is_stream_json_turn_boundary(request.provider, &bytes) {
                            turn_completed_line = true;
                        }
                    }
                    WarmLineRead::Eof => {
                        let diag = build_bounded_stderr_diagnostic(&stderr_buf)
                            .unwrap_or_else(|| format!("warm {} closed stdout before turn result", request.provider));
                        return WarmTurnExecution::UnexpectedEof {
                            diagnostic: diag,
                            events: Vec::new(),
                            reasoning_summary: projector.current_reasoning_summary(),
                        };
                    }
                    WarmLineRead::LineTooLong => {
                        return WarmTurnExecution::Poisoned {
                            reason: TerminationReason::OutputLimit,
                            stdout_truncated: true,
                            stderr_truncated: false,
                        };
                    }
                }
            }
            res = proc.stderr_rx.read(&mut err_chunk), if !stderr_eof => {
                match res {
                    Ok(0) | Err(_) => stderr_eof = true,
                    Ok(n) => {
                        let slice = &err_chunk[..n];
                        let remaining = MAX_CLI_STDERR_BYTES.saturating_sub(stderr_buf.len());
                        let accepted = &slice[..n.min(remaining)];
                        stderr_buf.extend_from_slice(accepted);
                        agy_watchdog.on_stderr_bytes(accepted, &mut projector, &mut agy_poll);
                        if n > remaining {
                            return WarmTurnExecution::Poisoned {
                                reason: TerminationReason::OutputLimit,
                                stdout_truncated: false,
                                stderr_truncated: true,
                            };
                        }
                    }
                }
            }
            _ = agy_poll.tick(), if request.provider == CliProvider::Agy => {
                agy_watchdog.on_poll_tick(&mut projector, &mut live_seq, live_tx);
            }
            () = &mut leader_poll_sleep => {
                if check_leader_exited_blocking(&mut proc.handle).await {
                    let diag = build_bounded_stderr_diagnostic(&stderr_buf)
                        .unwrap_or_else(|| format!("warm {} exited before turn result", request.provider));
                    return WarmTurnExecution::UnexpectedEof {
                        diagnostic: diag,
                        events: Vec::new(),
                        reasoning_summary: projector.current_reasoning_summary(),
                    };
                }
                leader_poll_backoff = leader_poll_backoff
                    .saturating_mul(2)
                    .min(LEADER_POLL_MAX_INTERVAL);
                leader_poll_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + leader_poll_backoff);
            }
        }
    }

    let response = finalize_stream_json_warm_response(
        proc,
        request,
        spec,
        &turn_stdout,
        &stderr_buf,
        projector.current_reasoning_summary(),
        warm_hit,
        started_at,
    );
    WarmTurnExecution::CompletedWarm(Box::new(response))
}

fn cancelled_before_launch(
    request: &CliRunRequest,
    workspace_bound: bool,
    stage: &str,
    started_at: Instant,
) -> CliRunResponse {
    build_error_response(
        request,
        workspace_bound,
        ExecutionStatus::Failed,
        CliErrorCode::CliCancelled,
        Some(format!("CLI run was cancelled before {stage}")),
        started_at,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_stream_json_warm_response(
    proc: &LiveWarmProcess,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    turn_stdout: &[u8],
    stderr_buf: &[u8],
    projector_reasoning: Option<String>,
    warm_hit: bool,
    started_at: Instant,
) -> CliRunResponse {
    let meta = warm_retained_meta(proc, spec.workspace_bound, started_at);
    let parsed = match request.provider {
        CliProvider::Agy => parse_agy_output_with_gemini_dir(
            turn_stdout,
            proc.agy_home_dir.as_deref(),
            proc.agy_gemini_dir(),
        ),
        CliProvider::Claude => parse_claude_output(turn_stdout),
        CliProvider::Codex => {
            return build_child_response(
                request,
                &meta,
                ExecutionStatus::Failed,
                Some(CliErrorCode::CliFailed),
                None,
                Some("unexpected codex stream-json dispatch".to_owned()),
                None,
                projector_reasoning,
                None,
                Vec::new(),
                proc.provider_session_id.clone(),
                warm_hit,
            );
        }
    };
    let Ok(parsed) = parsed else {
        let mut overflow_meta = meta;
        overflow_meta.stdout_truncated = true;
        return build_child_response(
            request,
            &overflow_meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputLimit),
            None,
            Some("CLI assistant reply exceeded character limit".to_owned()),
            None,
            projector_reasoning,
            None,
            Vec::new(),
            proc.provider_session_id.clone(),
            warm_hit,
        );
    };

    let provider_sid = parsed
        .provider_session_id
        .clone()
        .or_else(|| proc.provider_session_id.clone());
    let reasoning_summary = parsed.reasoning_summary.or(projector_reasoning);
    let raw_diagnostic =
        build_bounded_stderr_diagnostic(stderr_buf).or_else(|| parsed.diagnostic.clone());

    if parsed.has_error_event {
        return finalize_stream_json_error(
            proc,
            request,
            turn_stdout,
            &meta,
            raw_diagnostic,
            parsed.rate_limit_kind,
            parsed.rate_limit,
            reasoning_summary,
            parsed.usage_receipt,
            parsed.events,
            provider_sid,
            warm_hit,
        );
    }

    if !parsed.terminal_success || parsed.reply.is_none() {
        return build_child_response(
            request,
            &meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputMissing),
            None,
            raw_diagnostic
                .or_else(|| Some("warm CLI turn completed without an assistant reply".to_owned())),
            None,
            reasoning_summary,
            parsed.usage_receipt,
            parsed.events,
            provider_sid,
            warm_hit,
        );
    }

    build_child_response(
        request,
        &meta,
        ExecutionStatus::Completed,
        None,
        None,
        parsed.diagnostic,
        parsed.reply,
        reasoning_summary,
        parsed.usage_receipt,
        parsed.events,
        provider_sid,
        warm_hit,
    )
}

pub(super) fn warm_retained_meta(
    proc: &LiveWarmProcess,
    workspace_bound: bool,
    started_at: Instant,
) -> ChildProcessMeta {
    let ownership = proc.handle.ownership();
    ChildProcessMeta {
        workspace_bound,
        exit_code: None,
        pid: ownership.pid,
        pgid: ownership.pgid,
        boot_id: ownership.boot_id.clone(),
        start_time: ownership.start_time.clone(),
        reclamation: ProcessReclamationOutcome::WarmRetained,
        stdout_truncated: false,
        stderr_truncated: false,
        latency_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_stream_json_error(
    proc: &LiveWarmProcess,
    request: &CliRunRequest,
    turn_stdout: &[u8],
    meta: &ChildProcessMeta,
    raw_diagnostic: Option<String>,
    rate_limit_kind: Option<crate::ObservedRateLimitKind>,
    parsed_rate_limit: Option<crate::CliRateLimitDetail>,
    reasoning_summary: Option<String>,
    usage_receipt: Option<crate::CliExecutionUsageReceipt>,
    events: Vec<CliEventMetadata>,
    provider_sid: Option<String>,
    warm_hit: bool,
) -> CliRunResponse {
    if request.provider == CliProvider::Agy
        && is_timeout_diagnostic(raw_diagnostic.as_deref())
        && let Some(mut recovered) = try_recover_agy_completed_response(
            request,
            turn_stdout,
            proc.agy_home_dir.as_deref(),
            proc.agy_gemini_dir(),
            reasoning_summary.clone(),
            "agy root turn completed prior to timeout".to_owned(),
            meta,
        )
    {
        recovered.warm_hit = warm_hit;
        recovered.provider_session_id = recovered.provider_session_id.or(provider_sid);
        return recovered;
    }
    let (execution_status, error_code, rate_limit) = resolve_cli_failure(
        raw_diagnostic.as_deref(),
        rate_limit_kind,
        parsed_rate_limit,
    );
    build_child_response(
        request,
        meta,
        execution_status,
        Some(error_code),
        rate_limit,
        raw_diagnostic,
        None,
        reasoning_summary,
        usage_receipt,
        events,
        provider_sid,
        warm_hit,
    )
}

#[allow(clippy::too_many_arguments)]
fn recover_warm_agy_if_ready(
    proc: &LiveWarmProcess,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    turn_stdout: &[u8],
    projector_reasoning: Option<String>,
    diag_note: String,
    warm_hit: bool,
    started_at: Instant,
) -> Option<CliRunResponse> {
    let meta = warm_retained_meta(proc, spec.workspace_bound, started_at);
    let mut recovered = try_recover_agy_completed_response(
        request,
        turn_stdout,
        proc.agy_home_dir.as_deref(),
        proc.agy_gemini_dir(),
        projector_reasoning,
        diag_note,
        &meta,
    )?;
    recovered.warm_hit = warm_hit;
    recovered.provider_session_id = recovered
        .provider_session_id
        .or_else(|| proc.provider_session_id.clone());
    Some(recovered)
}

fn is_stream_json_turn_boundary(provider: CliProvider, line: &[u8]) -> bool {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(line) else {
        return false;
    };
    match provider {
        CliProvider::Agy => {
            obj.get("event").and_then(Value::as_str) == Some("result")
                || obj.get("type").and_then(Value::as_str) == Some("result")
        }
        CliProvider::Claude => obj.get("type").and_then(Value::as_str) == Some("result"),
        CliProvider::Codex => false,
    }
}

struct WarmChildPipes {
    stdin_tx: pipe::Sender,
    stdout_rx: pipe::Receiver,
    stderr_rx: pipe::Receiver,
    stdin_stdio: Stdio,
    stdout_stdio: Stdio,
    stderr_stdio: Stdio,
}

fn allocate_warm_child_pipes(
    request: &CliRunRequest,
    workspace_bound: bool,
    started_at: Instant,
) -> Result<WarmChildPipes, Box<CliRunResponse>> {
    let fail = |msg: &str| {
        Box::new(build_error_response(
            request,
            workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            Some(msg.to_owned()),
            started_at,
        ))
    };
    let (stdin_tx, stdin_rx) =
        pipe::pipe().map_err(|_| fail("failed to allocate warm stdin pipe"))?;
    let (stdout_tx, stdout_rx) =
        pipe::pipe().map_err(|_| fail("failed to allocate warm stdout pipe"))?;
    let (stderr_tx, stderr_rx) =
        pipe::pipe().map_err(|_| fail("failed to allocate warm stderr pipe"))?;
    let (Ok(stdin_fd), Ok(stdout_fd), Ok(stderr_fd)) = (
        stdin_rx.into_blocking_fd(),
        stdout_tx.into_blocking_fd(),
        stderr_tx.into_blocking_fd(),
    ) else {
        return Err(fail("failed to configure warm child stdio descriptors"));
    };
    Ok(WarmChildPipes {
        stdin_tx,
        stdout_rx,
        stderr_rx,
        stdin_stdio: Stdio::from(stdin_fd),
        stdout_stdio: Stdio::from(stdout_fd),
        stderr_stdio: Stdio::from(stderr_fd),
    })
}

fn map_warm_spawn_error(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    started_at: Instant,
    err: Result<Result<SpawnedProcessHandle, crate::ProcessError>, tokio::task::JoinError>,
) -> Result<SpawnedProcessHandle, Box<CliRunResponse>> {
    match err {
        Ok(Ok(handle)) => Ok(handle),
        Ok(Err(crate::ProcessError::Io(io_err)))
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            Err(Box::new(build_error_response(
                request,
                spec.workspace_bound,
                ExecutionStatus::Unavailable,
                CliErrorCode::CliNotFound,
                Some(format!(
                    "failed to spawn {}: {io_err}",
                    spec.binary_path.display()
                )),
                started_at,
            )))
        }
        Ok(Err(proc_err)) => {
            let mut resp = build_error_response(
                request,
                spec.workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                Some(format!(
                    "failed to spawn {}: {proc_err}",
                    spec.binary_path.display()
                )),
                started_at,
            );
            resp.process_reclamation = ProcessReclamationOutcome::Unconfirmed;
            Err(Box::new(resp))
        }
        Err(join_err) => {
            let mut resp = build_error_response(
                request,
                spec.workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                Some(format!("warm spawn join failure: {join_err}")),
                started_at,
            );
            resp.process_reclamation = ProcessReclamationOutcome::Unconfirmed;
            Err(Box::new(resp))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn init_codex_warm_process(
    mut proc: LiveWarmProcess,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    resume_hint: Option<&str>,
    cancel_token: &CancellationToken,
    ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    started_at: Instant,
) -> Result<LiveWarmProcess, Box<CliRunResponse>> {
    let cwd = proc.effective_cwd.clone();
    match initialize_codex_app_server(
        &mut proc,
        &spec.canonical_model,
        &cwd,
        request.approval_mode,
        resume_hint,
        request.effective_timeout_ms(),
        cancel_token,
    )
    .await
    {
        Ok(thread_id) => {
            proc.codex_thread_id = Some(thread_id.clone());
            proc.provider_session_id = Some(thread_id);
            Ok(proc)
        }
        Err(init_err) => {
            let (confirmed, status, ownership, key) =
                proc.drain_and_reap(spec.timing.termination_grace).await;
            if confirmed {
                emit_ledger_event(
                    ledger_tx,
                    WarmLedgerEvent::WarmSessionReaped {
                        ledger_key: key,
                        ownership: ownership.clone(),
                    },
                )
                .await;
            }
            let meta = reaped_meta(
                spec.workspace_bound,
                &ownership,
                confirmed,
                status,
                started_at,
            );
            let (code, diag) = match init_err {
                CodexInitError::Cancelled => (
                    CliErrorCode::CliCancelled,
                    "codex app-server initialization cancelled".to_owned(),
                ),
                CodexInitError::TimedOut => (
                    CliErrorCode::CliTimeout,
                    "codex app-server initialization timed out".to_owned(),
                ),
                CodexInitError::Failed(msg) => (CliErrorCode::CliFailed, msg),
            };
            Err(Box::new(build_child_response(
                request,
                &meta,
                ExecutionStatus::Failed,
                Some(code),
                None,
                Some(diag),
                None,
                None,
                None,
                Vec::new(),
                None,
                false,
            )))
        }
    }
}

fn prepare_warm_spawn_env(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    effective_cwd: &Path,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
) -> (
    std::collections::BTreeMap<String, std::ffi::OsString>,
    Option<PathBuf>,
) {
    let excluded_root = options.configured_excluded_build_root.as_deref();
    let bound_workspace = spec
        .workspace_bound
        .then_some((effective_cwd, effective_cwd));
    let mut child_env = build_scrubbed_env_from_with_excluded(
        std::env::vars_os(),
        validated_env_ctx,
        bound_workspace,
        options.home_override.as_deref(),
        excluded_root,
    );
    inject_mcp_bridge_env_if_needed(&mut child_env, request.provider, options);
    let agy_home_dir = child_env.get("HOME").map(PathBuf::from);
    (child_env, agy_home_dir)
}

fn prepare_warm_spawn_argv(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    options: &CliRunSupervisionOptions,
    mcp_config_file: Option<&Path>,
    agy_gemini_dir: Option<&Path>,
    resume_hint: Option<&str>,
) -> Vec<std::ffi::OsString> {
    let excluded_root = options.configured_excluded_build_root.as_deref();
    let launch_opts = CliLaunchOptions {
        catalog_policy: options.catalog_policy.as_ref(),
        output_schema_file: None,
        output_json_schema: request.output_json_schema.as_ref(),
        resume_provider_session_id: (request.provider != CliProvider::Codex)
            .then_some(resume_hint)
            .flatten(),
        mounted_mcp_servers: &options.mounted_mcp_servers,
        mcp_config_file,
        agy_gemini_dir,
    };
    build_warm_cli_argv(
        request.provider,
        &request.model_id,
        &request.effect,
        request.approval_mode,
        request.enable_web_search,
        spec.workspace_bound,
        &spec.validated_image_paths,
        excluded_root,
        &launch_opts,
    )
}

async fn prepare_warm_temp_resources(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    options: &CliRunSupervisionOptions,
    started_at: Instant,
) -> Result<(PathBuf, Option<TempIsolatedCwd>, Option<TempMcpConfigFile>), Box<CliRunResponse>> {
    let excluded_root = options.configured_excluded_build_root.as_deref();
    let (effective_cwd, temp_cwd_guard) = match spec.workspace_canonical.as_ref() {
        Some(ws) => (ws.clone(), None),
        None => resolve_effective_cwd(None, excluded_root).map_err(|(code, diag)| {
            Box::new(build_error_response(
                request,
                spec.workspace_bound,
                ExecutionStatus::Failed,
                code,
                Some(diag),
                started_at,
            ))
        })?,
    };
    match materialize_temp_mcp_config(
        request,
        options,
        spec.workspace_bound,
        &spec.validated_image_paths,
    )
    .await
    {
        Ok(temp_mcp_config_guard) => Ok((effective_cwd, temp_cwd_guard, temp_mcp_config_guard)),
        Err((status, code, diag)) => {
            if let Some(guard) = temp_cwd_guard {
                let _ = tokio::task::spawn_blocking(move || drop(guard)).await;
            }
            Err(Box::new(build_error_response(
                request,
                spec.workspace_bound,
                status,
                code,
                Some(diag),
                started_at,
            )))
        }
    }
}

struct WarmSpawnResources {
    effective_cwd: PathBuf,
    temp_cwd_guard: Option<TempIsolatedCwd>,
    temp_mcp_config_guard: Option<TempMcpConfigFile>,
    temp_agy_gemini_dir_guard: Option<TempAgyGeminiDir>,
    temp_codex_home_dir_guard: Option<TempCodexHomeDir>,
    env_owned: std::collections::BTreeMap<String, std::ffi::OsString>,
    agy_home_dir: Option<PathBuf>,
    argv: Vec<std::ffi::OsString>,
}

async fn prepare_warm_spawn_resources(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    resume_hint: Option<&str>,
    started_at: Instant,
) -> Result<WarmSpawnResources, Box<CliRunResponse>> {
    let (effective_cwd, temp_cwd_guard, temp_mcp_config_guard) =
        prepare_warm_temp_resources(request, spec, options, started_at).await?;
    let (mut env_owned, agy_home_dir) =
        prepare_warm_spawn_env(request, spec, &effective_cwd, validated_env_ctx, options);
    let temp_agy_gemini_dir_guard = match materialize_temp_agy_gemini_dir(
        request.provider,
        agy_home_dir.clone(),
        options,
    )
    .await
    {
        Ok(guard) => guard,
        Err((status, code, diag)) => {
            let _ = tokio::task::spawn_blocking(move || {
                drop(temp_mcp_config_guard);
                drop(temp_cwd_guard);
            })
            .await;
            return Err(Box::new(build_error_response(
                request,
                spec.workspace_bound,
                status,
                code,
                Some(diag),
                started_at,
            )));
        }
    };
    let host_codex_dir = resolve_host_codex_dir(&env_owned);
    let temp_codex_home_dir_guard =
        match materialize_temp_codex_home_dir(request.provider, host_codex_dir).await {
            Ok(guard) => guard,
            Err((status, code, diag)) => {
                let _ = tokio::task::spawn_blocking(move || {
                    drop(temp_agy_gemini_dir_guard);
                    drop(temp_mcp_config_guard);
                    drop(temp_cwd_guard);
                })
                .await;
                return Err(Box::new(build_error_response(
                    request,
                    spec.workspace_bound,
                    status,
                    code,
                    Some(diag),
                    started_at,
                )));
            }
        };
    if let Some(codex_dir) = temp_codex_home_dir_guard.as_ref() {
        env_owned.insert(
            "CODEX_HOME".to_owned(),
            codex_dir.path().as_os_str().to_os_string(),
        );
    }
    let argv = prepare_warm_spawn_argv(
        request,
        spec,
        options,
        temp_mcp_config_guard.as_ref().map(TempMcpConfigFile::path),
        temp_agy_gemini_dir_guard
            .as_ref()
            .map(TempAgyGeminiDir::path),
        resume_hint,
    );
    Ok(WarmSpawnResources {
        effective_cwd,
        temp_cwd_guard,
        temp_mcp_config_guard,
        temp_agy_gemini_dir_guard,
        temp_codex_home_dir_guard,
        env_owned,
        agy_home_dir,
        argv,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn spawn_warm_process(
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    resume_hint: Option<&str>,
    cancel_token: &CancellationToken,
    ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    started_at: Instant,
) -> Result<LiveWarmProcess, Box<CliRunResponse>> {
    let WarmSpawnResources {
        effective_cwd,
        temp_cwd_guard,
        temp_mcp_config_guard,
        temp_agy_gemini_dir_guard,
        temp_codex_home_dir_guard,
        env_owned,
        agy_home_dir,
        argv,
    } = prepare_warm_spawn_resources(
        request,
        spec,
        validated_env_ctx,
        options,
        resume_hint,
        started_at,
    )
    .await?;
    let pipes = allocate_warm_child_pipes(request, spec.workspace_bound, started_at)?;
    let boot_id = current_system_boot_id().map_err(|err| {
        Box::new(build_error_response(
            request,
            spec.workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            Some(err.to_string()),
            started_at,
        ))
    })?;
    let bin_owned = spec.binary_path.clone();
    let cwd_owned = effective_cwd.clone();
    let spawn_result = tokio::task::spawn_blocking(move || {
        spawn_group_isolated_with_stdio(
            &bin_owned,
            &argv,
            &cwd_owned,
            &env_owned,
            pipes.stdin_stdio,
            pipes.stdout_stdio,
            pipes.stderr_stdio,
            boot_id,
        )
    })
    .await;

    let handle = match map_warm_spawn_error(request, spec, started_at, spawn_result) {
        Ok(h) => h,
        Err(resp) => {
            let _ = tokio::task::spawn_blocking(move || {
                drop(temp_codex_home_dir_guard);
                drop(temp_agy_gemini_dir_guard);
                drop(temp_mcp_config_guard);
                drop(temp_cwd_guard);
            })
            .await;
            return Err(resp);
        }
    };

    let ledger_key = format!("warm-session:{}", Uuid::new_v4());
    let ownership = handle.ownership().clone();
    emit_ledger_event(
        ledger_tx,
        WarmLedgerEvent::Spawned {
            ledger_key: ledger_key.clone(),
            ownership,
        },
    )
    .await;

    let proc = LiveWarmProcess {
        ledger_key,
        handle,
        stdin_tx: pipes.stdin_tx,
        stdout_reader: WarmPipeLineReader::new(pipes.stdout_rx),
        stderr_rx: pipes.stderr_rx,
        effective_cwd,
        temp_cwd_guard,
        temp_mcp_config_guard,
        temp_agy_gemini_dir_guard,
        temp_codex_home_dir_guard,
        agy_home_dir,
        codex_thread_id: None,
        codex_quota_update: None,
        pending_quota_read: None,
        quota_notification_revision: 0,
        mcp_session_handle_id: options.mcp_session_handle_id.clone(),
        mcp_bridge_token_expires_at_epoch_sec: options
            .mcp_turn_authorization
            .as_ref()
            .map(|context| context.expires_at_epoch_sec),
        next_rpc_id: 1,
        provider_session_id: resume_hint.map(str::to_owned),
    };

    if request.provider == CliProvider::Codex {
        return init_codex_warm_process(
            proc,
            request,
            spec,
            resume_hint,
            cancel_token,
            ledger_tx,
            started_at,
        )
        .await;
    }

    Ok(proc)
}

async fn prepare_warm_spec(
    request: &CliRunRequest,
    session_key: String,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    default_idle_ttl: Duration,
) -> Result<PreparedWarmSpec, (ExecutionStatus, CliErrorCode, String)> {
    let excluded_root = options.configured_excluded_build_root.as_deref();
    let validated_image_paths =
        validate_image_paths_with_excluded(&request.image_paths, excluded_root)
            .map_err(|diag| (ExecutionStatus::Failed, CliErrorCode::CliFailed, diag))?;
    let workspace_canonical = match request.workspace_path.as_deref() {
        Some(raw_ws) => {
            let (dir, _) = resolve_effective_cwd(Some(raw_ws), excluded_root)
                .map_err(|(code, diag)| (ExecutionStatus::Failed, code, diag))?;
            Some(dir)
        }
        None => None,
    };

    let configured_path = match request.provider {
        CliProvider::Codex => options.configured_codex.as_deref(),
        CliProvider::Agy => options.configured_agy.as_deref(),
        CliProvider::Claude => options.configured_claude.as_deref(),
    };
    let binary_path = resolve_binary_for_run(
        request.provider,
        request.binary_override.as_deref(),
        configured_path,
        excluded_root,
    )
    .await?;

    let canonical_model = match request.provider {
        CliProvider::Codex => request.model_id.trim().to_owned(),
        CliProvider::Agy => {
            normalize_agy_model_id_with_policy(&request.model_id, options.catalog_policy.as_ref())
        }
        CliProvider::Claude => normalize_claude_model_id(&request.model_id),
    };
    let reasoning_effect = normalize_reasoning_effect_with_policy(
        request.provider,
        &request.model_id,
        &request.effect,
        options.catalog_policy.as_ref(),
    );

    let mcp_profile_hash = compute_effective_mcp_profile_hash(
        request,
        &binary_path,
        validated_env_ctx,
        excluded_root,
        &validated_image_paths,
        &options.mounted_mcp_servers,
    );

    let isolation = WarmSessionIsolationKey {
        provider: request.provider,
        model_id: canonical_model.clone(),
        effect: reasoning_effect.clone(),
        approval_mode: request.approval_mode,
        workspace_path: workspace_canonical.clone(),
        mcp_profile_hash,
        driver_epoch: request.driver_epoch,
        role: request
            .mcp_mount_policy
            .as_ref()
            .and_then(|policy| policy.role.clone()),
        tool_acl_digest: request
            .mcp_mount_policy
            .as_ref()
            .and_then(|policy| policy.tool_acl_digest.clone()),
    };
    let idle_ttl = request
        .keep_alive_ttl_ms
        .map_or(default_idle_ttl, Duration::from_millis);
    let timing = ChildTimingConfig {
        termination_grace: Duration::from_millis(
            options
                .termination_grace_ms
                .unwrap_or(DEFAULT_TERMINATION_GRACE_MS),
        ),
        idle_after_response: Duration::from_millis(
            options
                .agy_idle_after_response_ms
                .unwrap_or(DEFAULT_AGY_IDLE_AFTER_RESPONSE_MS),
        ),
        idle_stall: Duration::from_millis(
            options
                .agy_idle_stall_ms
                .unwrap_or(DEFAULT_AGY_IDLE_STALL_MS),
        ),
        first_event_timeout: options.first_event_timeout_ms.map(Duration::from_millis),
    };

    Ok(PreparedWarmSpec {
        session_key,
        isolation,
        canonical_model,
        reasoning_effect,
        binary_path,
        workspace_bound: request.workspace_path.is_some(),
        workspace_canonical,
        validated_image_paths,
        idle_ttl,
        timing,
        explicit_resume_id: request.resume_provider_session_id.clone(),
    })
}

fn compute_effective_mcp_profile_hash(
    request: &CliRunRequest,
    binary_path: &Path,
    env_ctx: &ValidatedEnvContext,
    excluded_root: Option<&Path>,
    validated_image_paths: &[PathBuf],
    mounted_mcp_servers: &[crate::MountedMcpServer],
) -> String {
    let mut hasher = Fnv1a128::new();
    hasher.update_field(
        "caller_mcp_hash",
        request.mcp_profile_hash.as_deref().unwrap_or(""),
    );
    for server in mounted_mcp_servers {
        hasher.update_field("mcp_id", &server.server_id);
        hasher.update_field("mcp_url", &server.url);
        hasher.update_field("mcp_fp", &server.config_fingerprint);
        hasher.update_field("mcp_auth", if server.uses_bridge_auth { "1" } else { "0" });
        for pin in &server.read_tool_pins {
            hasher.update_field("mcp_read_tool", &pin.tool_name);
            hasher.update_field("mcp_read_schema", &pin.input_schema_hash);
        }
    }
    hasher.update_field("binary", &binary_path.to_string_lossy());
    hasher.update_field(
        "web_search",
        if request.enable_web_search { "1" } else { "0" },
    );
    hasher.update_field(
        "excluded_root",
        &excluded_root.map_or_else(String::new, |p| p.to_string_lossy().into_owned()),
    );
    hasher.update_field("ws_id", env_ctx.workspace_id.as_deref().unwrap_or(""));
    hasher.update_field("dag_run_id", env_ctx.dag_run_id.as_deref().unwrap_or(""));
    hasher.update_field(
        "dag_member_id",
        env_ctx.dag_member_id.as_deref().unwrap_or(""),
    );
    hasher.update_field(
        "orch_addr",
        &env_ctx
            .orchestration_backend_addr
            .map_or_else(String::new, |a| a.to_string()),
    );
    hasher.update_field(
        "bearer_file",
        &env_ctx
            .bearer_file
            .as_ref()
            .map_or_else(String::new, |p| p.to_string_lossy().into_owned()),
    );
    // AGY and Claude bind `--json-schema` and image `--add-dir` at process startup.
    if request.provider != CliProvider::Codex {
        let schema_str = request
            .output_json_schema
            .as_ref()
            .and_then(|val| serde_json::to_string(val).ok())
            .unwrap_or_default();
        hasher.update_field("startup_schema", &schema_str);
        let parent_dirs: BTreeSet<String> = validated_image_paths
            .iter()
            .filter_map(|p| p.parent())
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        for dir in parent_dirs {
            hasher.update_field("image_dir", &dir);
        }
    }
    hasher.finish_hex()
}

async fn drain_slots(
    slots: Vec<Arc<WarmSessionSlot>>,
    grace: Duration,
    ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
) -> Vec<WarmLedgerEvent> {
    let mut reaped_events = Vec::new();
    for slot in slots {
        let mut guard = slot.turn_lock.lock().await;
        if let Some(proc) = guard.take() {
            drop(guard);
            let (confirmed, _, ownership, ledger_key) = proc.drain_and_reap(grace).await;
            if confirmed {
                let event = WarmLedgerEvent::WarmSessionReaped {
                    ledger_key,
                    ownership,
                };
                emit_ledger_event(ledger_tx, event.clone()).await;
                reaped_events.push(event);
            }
        }
    }
    reaped_events
}

async fn emit_ledger_event(
    ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    event: WarmLedgerEvent,
) {
    if let Some(tx) = ledger_tx {
        let _ = tx.send(event).await;
    }
}

async fn emit_warm_session_turn_retained(
    request: &CliRunRequest,
    response: &CliRunResponse,
    retained_proc: Option<&LiveWarmProcess>,
    ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
) {
    if request.target_runner_instance_id.is_none()
        || response.process_reclamation != ProcessReclamationOutcome::WarmRetained
    {
        return;
    }
    let Some(proc) = retained_proc else {
        return;
    };
    emit_ledger_event(
        ledger_tx,
        WarmLedgerEvent::WarmSessionTurnRetained {
            run_id: request.run_id.clone(),
            ledger_key: proc.ledger_key.clone(),
            ownership: proc.handle.ownership().clone(),
        },
    )
    .await;
}

async fn execute_cold_fallback_with_ledger(
    request: CliRunRequest,
    validated_env_ctx: ValidatedEnvContext,
    mut options: CliRunSupervisionOptions,
    cancel_token: CancellationToken,
    live_tx: Option<mpsc::Sender<StreamOutboundEvent>>,
    ledger_tx: Option<mpsc::Sender<WarmLedgerEvent>>,
) -> CliRunResponse {
    let Some(ledger_tx) = ledger_tx else {
        return Box::pin(supervise_cli_run(
            request,
            validated_env_ctx,
            options,
            cancel_token,
            live_tx,
        ))
        .await;
    };

    let (spawn_tx, mut spawn_rx) = mpsc::channel::<ProcessOwnershipIdentity>(1);
    options.process_spawned_tx = Some(spawn_tx);
    let ledger_key = request.run_id.clone();
    let tx_for_spawn = ledger_tx.clone();
    let forward_spawn = async move {
        if let Some(ownership) = spawn_rx.recv().await {
            let _ = tx_for_spawn
                .send(WarmLedgerEvent::Spawned {
                    ledger_key,
                    ownership,
                })
                .await;
        }
    };
    let supervise = Box::pin(supervise_cli_run(
        request,
        validated_env_ctx,
        options,
        cancel_token,
        live_tx,
    ));
    let (response, ()) = tokio::join!(supervise, forward_spawn);
    if response.process_reclamation != ProcessReclamationOutcome::Unconfirmed {
        let _ = ledger_tx
            .send(WarmLedgerEvent::Drained {
                ledger_key: response.run_id.clone(),
            })
            .await;
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warm_mcp_token_must_cover_the_turn_budget_and_expiry_margin() {
        assert!(warm_mcp_token_covers_turn(None, false, 1_000, None));
        assert!(!warm_mcp_token_covers_turn(None, true, 1_000, None));
        assert!(warm_mcp_token_covers_turn(
            Some(1_066),
            true,
            1_000,
            Some(5_000)
        ));
        assert!(!warm_mcp_token_covers_turn(
            Some(1_065),
            true,
            1_000,
            Some(5_000)
        ));
        assert!(warm_mcp_token_covers_turn(Some(1_361), true, 1_000, None));
        assert!(!warm_mcp_token_covers_turn(Some(1_360), true, 1_000, None));
    }

    #[test]
    fn evicted_resume_fifo_stays_bounded_and_slot_begin_turn_rejects_draining_atomically()
    -> Result<(), std::io::Error> {
        let mut inner = WarmPoolInner::new();
        let iso = WarmSessionIsolationKey {
            provider: CliProvider::Agy,
            model_id: "gemini-4-hydrogen".to_owned(),
            effect: "high".to_owned(),
            approval_mode: ApprovalMode::ReadOnly,
            workspace_path: None,
            mcp_profile_hash: "hash-a".to_owned(),
            driver_epoch: None,
            role: None,
            tool_acl_digest: None,
        };

        // Repeated evict + resume cycles across a few keys must never grow `evicted_fifo`.
        for round in 0..1_000 {
            let key = format!("room-{}", round % 8);
            inner.remember_evicted_resume(&key, iso.clone(), Some(format!("conv-{round}")));
            assert_eq!(inner.evicted_fifo.len(), inner.evicted_resume_ids.len());
            let resumed = inner.take_matching_resume(&key, &iso);
            assert_eq!(resumed.as_deref(), Some(format!("conv-{round}").as_str()));
            assert_eq!(inner.evicted_fifo.len(), inner.evicted_resume_ids.len());
        }
        assert!(inner.evicted_fifo.is_empty());

        receipt_pressure_evicts_only_idle_and_defers_resume_until_reap(&mut inner, &iso)?;

        // Atomic `try_begin_turn` rejects a `Draining` slot without overwriting its phase.
        let slot = WarmSessionSlot::new("room-atomic".to_owned(), iso, Duration::from_secs(60), 1);
        assert!(slot.mark_idle_if_active(Duration::from_secs(60), 2, None));
        assert!(slot.try_begin_turn());
        assert_eq!(slot.phase(), WarmSessionPhase::RunningTurn);
        slot.set_phase(WarmSessionPhase::Draining);
        assert!(!slot.try_begin_turn());
        assert_eq!(slot.phase(), WarmSessionPhase::Draining);
        Ok(())
    }

    fn receipt_pressure_evicts_only_idle_and_defers_resume_until_reap(
        inner: &mut WarmPoolInner,
        iso: &WarmSessionIsolationKey,
    ) -> Result<(), std::io::Error> {
        let idle_slot = Arc::new(WarmSessionSlot::new(
            "room-pressure-idle".to_owned(),
            iso.clone(),
            Duration::from_secs(60),
            1,
        ));
        assert!(idle_slot.mark_idle_if_active(
            Duration::from_secs(60),
            2,
            Some("resume-pressure-idle".to_owned()),
        ));
        let active_slot = Arc::new(WarmSessionSlot::new(
            "room-pressure-active".to_owned(),
            iso.clone(),
            Duration::from_secs(60),
            3,
        ));
        assert!(active_slot.try_begin_turn());
        inner
            .entries
            .insert(idle_slot.session_key.clone(), Arc::clone(&idle_slot));
        inner
            .entries
            .insert(active_slot.session_key.clone(), Arc::clone(&active_slot));

        let Some(ReceiptPressureEviction {
            slot: pressure_slot,
            resume: pending_resume,
        }) = inner.evict_lru_idle_for_receipt_pressure()
        else {
            return Err(std::io::Error::other(
                "expected the idle warm slot to be selected",
            ));
        };
        assert!(Arc::ptr_eq(&pressure_slot, &idle_slot));
        assert_eq!(idle_slot.phase(), WarmSessionPhase::Draining);
        assert_eq!(active_slot.phase(), WarmSessionPhase::RunningTurn);
        assert!(!inner.entries.contains_key("room-pressure-idle"));
        assert!(inner.entries.contains_key("room-pressure-active"));
        assert!(
            inner
                .take_matching_resume("room-pressure-idle", iso)
                .is_none()
        );
        inner.remember_resume_after_reap("room-pressure-idle", pending_resume);
        assert_eq!(
            inner
                .take_matching_resume("room-pressure-idle", iso)
                .as_deref(),
            Some("resume-pressure-idle")
        );

        let unconfirmed_slot = Arc::new(WarmSessionSlot::new(
            "room-pressure-unconfirmed".to_owned(),
            iso.clone(),
            Duration::from_secs(60),
            4,
        ));
        assert!(unconfirmed_slot.mark_idle_if_active(
            Duration::from_secs(60),
            5,
            Some("resume-pressure-unconfirmed".to_owned()),
        ));
        inner.entries.insert(
            unconfirmed_slot.session_key.clone(),
            Arc::clone(&unconfirmed_slot),
        );
        let Some(ReceiptPressureEviction {
            slot: unconfirmed_slot,
            resume: pending_resume,
        }) = inner.evict_lru_idle_for_receipt_pressure()
        else {
            return Err(std::io::Error::other(
                "expected the unconfirmed slot to be selected",
            ));
        };
        assert_eq!(unconfirmed_slot.phase(), WarmSessionPhase::Draining);
        assert!(pending_resume.is_some());
        assert!(
            inner
                .take_matching_resume("room-pressure-unconfirmed", iso)
                .is_none()
        );
        Ok(())
    }
}
