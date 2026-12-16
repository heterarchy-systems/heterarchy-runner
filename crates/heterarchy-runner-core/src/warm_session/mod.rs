//! Persistent multi-turn `WarmSessionPool` keeping local `codex`, `agy`, and `claude`
//! CLI child processes and MCP connections warm across turns under strict isolation,
//! single-turn serialization, idle TTL / LRU eviction, and deterministic `-pgid` cleanup.

mod codex_rpc;

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
    ProcessOwnershipIdentity, READ_CHUNK_BYTES, SpawnedProcessHandle, StreamOutboundEvent,
    TerminationReason, build_bounded_stderr_diagnostic, build_child_response, build_error_response,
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
    MAX_CLI_STDERR_BYTES, MAX_CLI_STDOUT_BYTES, ProcessReclamationOutcome, ValidatedEnvContext,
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
    pub(super) next_rpc_id: u64,
    pub(super) provider_session_id: Option<String>,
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

    async fn drain_and_reap(self, grace: Duration) -> (bool, Option<ExitStatus>, String) {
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

        let leader_pid = handle.ownership().pid;
        let group_id = handle.ownership().pgid;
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
        (confirmed, status, ledger_key)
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
    turn_lock: Arc<tokio::sync::Mutex<Option<LiveWarmProcess>>>,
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
            turn_lock: Arc::new(tokio::sync::Mutex::new(None)),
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
    shutting_down: bool,
    next_usage_seq: u64,
}

impl WarmPoolInner {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            evicted_resume_ids: HashMap::new(),
            evicted_fifo: VecDeque::new(),
            shutting_down: false,
            next_usage_seq: 0,
        }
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
            .filter_map(|(key, slot)| {
                let meta = slot.meta.lock().ok()?;
                (meta.phase == WarmSessionPhase::Idle
                    && now.saturating_duration_since(meta.last_used_at) >= meta.idle_ttl)
                    .then(|| key.clone())
            })
            .collect();
        let mut drained = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some(slot) = self.entries.remove(&key) {
                slot.set_phase(WarmSessionPhase::Draining);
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
        let candidate_key = self
            .entries
            .iter()
            .filter_map(|(key, slot)| {
                let meta = slot.meta.lock().ok()?;
                (meta.phase == WarmSessionPhase::Idle).then_some((meta.usage_seq, key.clone()))
            })
            .min_by_key(|(seq, _)| *seq)
            .map(|(_, key)| key)?;
        let slot = self.entries.remove(&candidate_key)?;
        slot.set_phase(WarmSessionPhase::Draining);
        self.remember_evicted_resume(
            &candidate_key,
            slot.isolation.clone(),
            slot.cached_provider_session_id(),
        );
        Some(slot)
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
    ShuttingDown,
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

    /// Evict and drain all idle warm sessions whose `idle_ttl` has elapsed, returning
    /// their drained ledger keys so the caller can remove them from `active_processes.json`.
    pub async fn drain_expired(&self, grace: Duration) -> Vec<String> {
        let expired = {
            let Ok(mut pool) = self.inner.lock() else {
                return Vec::new();
            };
            pool.collect_expired_idle(Instant::now())
        };
        drain_slots(expired, grace, None).await
    }

    /// Drain and reap every warm session in the pool during graceful daemon shutdown,
    /// returning all drained ledger keys.
    pub async fn shutdown(&self, grace: Duration) -> Vec<String> {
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
        let resume_hint = spec.explicit_resume_id.clone().or(remembered_resume_id);
        let (response, retained_proc) = self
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
                let (_, _, key) = proc.drain_and_reap(spec.timing.termination_grace).await;
                emit_ledger_event(ledger_tx, WarmLedgerEvent::Drained { ledger_key: key }).await;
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

    #[allow(clippy::too_many_arguments)]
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
        let (mut proc, warm_hit) = match ensure_live_warm_process(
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
            let (_, _, key) = proc.drain_and_reap(spec.timing.termination_grace).await;
            emit_ledger_event(ledger_tx, WarmLedgerEvent::Drained { ledger_key: key }).await;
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
            return settle_warm_turn_outcome(
                fresh,
                retry_outcome,
                request,
                spec,
                false,
                ledger_tx,
                started_at,
            )
            .await;
        }

        settle_warm_turn_outcome(
            proc,
            exec_outcome,
            request,
            spec,
            warm_hit,
            ledger_tx,
            started_at,
        )
        .await
    }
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
) -> Result<(LiveWarmProcess, bool), Box<CliRunResponse>> {
    if let Some(mut proc) = existing_proc {
        if check_leader_exited_blocking(&mut proc.handle).await {
            let (_, _, key) = proc.drain_and_reap(spec.timing.termination_grace).await;
            emit_ledger_event(ledger_tx, WarmLedgerEvent::Drained { ledger_key: key }).await;
        } else {
            proc.drain_stale_stderr();
            return Ok((proc, true));
        }
    }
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
    Ok((spawned, false))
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
            let (code, diag) = poisoned_code_and_diag(reason, request.timeout_ms);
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
    let ownership = proc.handle.ownership().clone();
    let provider_sid = proc.provider_session_id.clone();
    let (confirmed, status, key) = proc.drain_and_reap(spec.timing.termination_grace).await;
    emit_ledger_event(ledger_tx, WarmLedgerEvent::Drained { ledger_key: key }).await;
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
        .timeout_ms
        .map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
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
    let ownership = proc.handle.ownership().clone();
    match initialize_codex_app_server(
        &mut proc,
        &spec.canonical_model,
        &cwd,
        request.approval_mode,
        resume_hint,
        request.timeout_ms,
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
            let (confirmed, status, key) = proc.drain_and_reap(spec.timing.termination_grace).await;
            emit_ledger_event(ledger_tx, WarmLedgerEvent::Drained { ledger_key: key }).await;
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

#[allow(clippy::too_many_arguments)]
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
) -> Vec<String> {
    let mut drained_keys = Vec::new();
    for slot in slots {
        let mut guard = slot.turn_lock.lock().await;
        if let Some(proc) = guard.take() {
            drop(guard);
            let (_, _, ledger_key) = proc.drain_and_reap(grace).await;
            emit_ledger_event(
                ledger_tx,
                WarmLedgerEvent::Drained {
                    ledger_key: ledger_key.clone(),
                },
            )
            .await;
            drained_keys.push(ledger_key);
        }
    }
    drained_keys
}

async fn emit_ledger_event(
    ledger_tx: Option<&mpsc::Sender<WarmLedgerEvent>>,
    event: WarmLedgerEvent,
) {
    if let Some(tx) = ledger_tx {
        let _ = tx.send(event).await;
    }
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
    fn evicted_resume_fifo_stays_bounded_and_slot_begin_turn_rejects_draining_atomically() {
        let mut inner = WarmPoolInner::new();
        let iso = WarmSessionIsolationKey {
            provider: CliProvider::Agy,
            model_id: "gemini-4-hydrogen".to_owned(),
            effect: "high".to_owned(),
            approval_mode: ApprovalMode::ReadOnly,
            workspace_path: None,
            mcp_profile_hash: "hash-a".to_owned(),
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

        // Atomic `try_begin_turn` rejects a `Draining` slot without overwriting its phase.
        let slot = WarmSessionSlot::new("room-atomic".to_owned(), iso, Duration::from_secs(60), 1);
        assert!(slot.mark_idle_if_active(Duration::from_secs(60), 2, None));
        assert!(slot.try_begin_turn());
        assert_eq!(slot.phase(), WarmSessionPhase::RunningTurn);
        slot.set_phase(WarmSessionPhase::Draining);
        assert!(!slot.try_begin_turn());
        assert_eq!(slot.phase(), WarmSessionPhase::Draining);
    }
}
