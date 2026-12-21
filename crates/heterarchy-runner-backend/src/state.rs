//! Shared daemon configuration, concurrency semaphore, active run cancellation
//! registry, spilled protected-run receipts, local state persistence, boot-time
//! orphan sweep, SSE replay hub, and graceful shutdown coordination.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use heterarchy_runner_core::types::{
    DEFAULT_WARM_SESSION_IDLE_TTL_MS, ProcessReclamationOutcome, ProtectedProcessIdentity,
    ProtectedRunOutcome, ProtectedRunReceipt, validate_run_id,
};
use heterarchy_runner_core::{
    CliConfig, CliRunResponse, OrphanSweepDisposition, ProcessOwnershipIdentity, QuotaProber,
    WarmLedgerEvent, WarmSessionPool, WarmSessionPoolConfig, current_system_boot_id,
    sweep_orphaned_process_group,
};
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use uuid::Uuid;

use crate::mcp_hub::{McpHubRuntimeContext, RunnerMcpHub, format_bridge_url};
use crate::persistence::{
    ActiveProcessLedgerEntry, BootSweepReport, MAX_SPILLED_REAPED_RECEIPTS,
    ProtectedReceiptSpillStore, RuntimeStateDir, SpillHandle,
};
use crate::scheduler::{
    DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS, DEFAULT_INTERACTIVE_RESERVED_SLOTS, LaneScheduler,
    LaneSchedulerConfig,
};
use crate::stream_hub::{RunStreamJournal, RunStreamRegistry};

/// Default loopback bind address for `heterarchy-runner`.
pub const DEFAULT_RUNNER_BIND_ADDR: &str = "127.0.0.1:8800";

/// Default maximum concurrent local CLI executions.
pub const DEFAULT_MAX_CONCURRENCY: usize = 8;

/// Default maximum persistent warm CLI sessions retained in `WarmSessionPool`.
pub const DEFAULT_MAX_WARM_SESSIONS: usize = 16;

/// Environment variable configuring the durable local runtime state directory.
pub const RUNNER_STATE_DIR_ENV: &str = "HETERARCHY_RUNNER_STATE_DIR";

/// Environment variable configuring reserved interactive concurrency slots.
pub const INTERACTIVE_RESERVED_SLOTS_ENV: &str = "HETERARCHY_RUNNER_INTERACTIVE_RESERVED_SLOTS";

/// Environment variable configuring optional per-provider concurrency cap.
pub const PER_PROVIDER_CAP_ENV: &str = "HETERARCHY_RUNNER_PER_PROVIDER_CAP";

/// Environment variable configuring default background queue wait in milliseconds.
pub const BACKGROUND_ACQUIRE_TIMEOUT_MS_ENV: &str =
    "HETERARCHY_RUNNER_BACKGROUND_ACQUIRE_TIMEOUT_MS";

/// Environment variable configuring maximum warm session count.
pub const MAX_WARM_SESSIONS_ENV: &str = "HETERARCHY_RUNNER_MAX_WARM_SESSIONS";

/// Environment variable configuring default warm session idle TTL in milliseconds.
pub const WARM_IDLE_TTL_MS_ENV: &str = "HETERARCHY_RUNNER_WARM_IDLE_TTL_MS";

const SHUTDOWN_DRAIN_BUDGET: Duration = Duration::from_secs(5);
const DEFAULT_BOOT_SWEEP_GRACE: Duration = Duration::from_millis(500);
const MAX_PROTECTED_RUN_RECEIPTS: usize = 4_096;
const MAX_SPILL_RETRY_ATTEMPTS: usize = 16;
const WARM_REAP_DRAIN_THRESHOLD: usize = MAX_PROTECTED_RUN_RECEIPTS * 3 / 4;
const WARM_REAP_DRAIN_RETRY_STEP: usize = 64;
const MAX_RECENT_WARM_REAPS: usize = MAX_PROTECTED_RUN_RECEIPTS;

/// Errors produced when initializing or operating the `heterarchy-runner` backend.
#[derive(Debug, Error)]
pub enum BackendError {
    #[error("invalid HETERARCHY_RUNNER_BIND_ADDR {raw:?}: {detail}")]
    InvalidBindAddr { raw: String, detail: String },
    #[error("non-loopback bind address {0} rejected unless HETERARCHY_RUNNER_ALLOW_NON_LOOPBACK=1")]
    NonLoopbackBindRejected(SocketAddr),
    #[error("invalid HETERARCHY_RUNNER_MAX_CONCURRENCY {raw:?}: must be an integer >= 1")]
    InvalidMaxConcurrency { raw: String },
    #[error("invalid {env_var} {raw:?}: {detail}")]
    InvalidConfigValue {
        env_var: &'static str,
        raw: String,
        detail: &'static str,
    },
    #[error("failed to probe host boot_id: {0}")]
    BootId(#[from] heterarchy_runner_core::ProcessError),
    #[error("HTTP server listener/serve error: {0}")]
    Io(#[from] std::io::Error),
}

/// Startup configuration for [`RunnerState`] and the Axum TCP listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerConfig {
    pub bind_addr: SocketAddr,
    pub max_concurrent_runs: usize,
    pub interactive_reserved_slots: usize,
    pub per_provider_cap: Option<usize>,
    pub default_background_acquire_timeout_ms: u64,
    pub max_warm_sessions: usize,
    pub warm_session_idle_ttl_ms: u64,
    pub allow_non_loopback: bool,
    pub home_override: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub termination_grace_ms: Option<u64>,
    pub agy_idle_after_response_ms: Option<u64>,
    pub agy_idle_stall_ms: Option<u64>,
}

impl RunnerConfig {
    /// Load configuration from `HETERARCHY_RUNNER_*` environment variables.
    ///
    /// # Errors
    /// Returns [`BackendError`] if bind address, concurrency, lane, or warm-session
    /// limits are invalid or non-loopback without explicit opt-in.
    pub fn from_env() -> Result<Self, BackendError> {
        let raw_addr = std::env::var("HETERARCHY_RUNNER_BIND_ADDR").ok();
        let raw_concurrency = std::env::var("HETERARCHY_RUNNER_MAX_CONCURRENCY").ok();
        let allow_non_loopback =
            std::env::var("HETERARCHY_RUNNER_ALLOW_NON_LOOPBACK").as_deref() == Ok("1");
        let mut config = Self::parse_from(
            raw_addr.as_deref(),
            raw_concurrency.as_deref(),
            allow_non_loopback,
        )?;
        if let Ok(raw_state_dir) = std::env::var(RUNNER_STATE_DIR_ENV) {
            let trimmed = raw_state_dir.trim();
            if !trimmed.is_empty() {
                config.state_dir = Some(PathBuf::from(trimmed));
            }
        }
        if let Some(reserved) = parse_env_bounded(
            INTERACTIVE_RESERVED_SLOTS_ENV,
            0_usize,
            "must be an integer >= 0",
        )? {
            config.interactive_reserved_slots = reserved;
        }
        if let Some(cap) =
            parse_env_bounded(PER_PROVIDER_CAP_ENV, 1_usize, "must be an integer >= 1")?
        {
            config.per_provider_cap = Some(cap);
        }
        if let Some(wait_ms) = parse_env_bounded(
            BACKGROUND_ACQUIRE_TIMEOUT_MS_ENV,
            0_u64,
            "must be an integer >= 0",
        )? {
            config.default_background_acquire_timeout_ms = wait_ms;
        }
        if let Some(max_warm) =
            parse_env_bounded(MAX_WARM_SESSIONS_ENV, 1_usize, "must be an integer >= 1")?
        {
            config.max_warm_sessions = max_warm;
        }
        if let Some(ttl_ms) =
            parse_env_bounded(WARM_IDLE_TTL_MS_ENV, 1_u64, "must be an integer >= 1")?
        {
            config.warm_session_idle_ttl_ms = ttl_ms;
        }
        Ok(config)
    }

    /// Parse configuration from explicit environment-like values.
    ///
    /// # Errors
    /// Returns [`BackendError`] if bind address or concurrency limits are invalid
    /// or non-loopback without explicit opt-in.
    pub fn parse_from(
        raw_addr: Option<&str>,
        raw_concurrency: Option<&str>,
        allow_non_loopback: bool,
    ) -> Result<Self, BackendError> {
        let addr_str = raw_addr.unwrap_or(DEFAULT_RUNNER_BIND_ADDR);
        let bind_addr: SocketAddr =
            addr_str
                .trim()
                .parse()
                .map_err(|err| BackendError::InvalidBindAddr {
                    raw: addr_str.to_owned(),
                    detail: format!("{err}"),
                })?;
        if !bind_addr.ip().is_loopback() && !allow_non_loopback {
            return Err(BackendError::NonLoopbackBindRejected(bind_addr));
        }

        let max_concurrent_runs = match raw_concurrency {
            Some(raw) => {
                let parsed = raw.trim().parse::<usize>().map_err(|_| {
                    BackendError::InvalidMaxConcurrency {
                        raw: raw.to_owned(),
                    }
                })?;
                if parsed == 0 {
                    return Err(BackendError::InvalidMaxConcurrency {
                        raw: raw.to_owned(),
                    });
                }
                parsed
            }
            None => DEFAULT_MAX_CONCURRENCY,
        };

        Ok(Self {
            bind_addr,
            max_concurrent_runs,
            interactive_reserved_slots: DEFAULT_INTERACTIVE_RESERVED_SLOTS,
            per_provider_cap: None,
            default_background_acquire_timeout_ms: DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS,
            max_warm_sessions: DEFAULT_MAX_WARM_SESSIONS,
            warm_session_idle_ttl_ms: DEFAULT_WARM_SESSION_IDLE_TTL_MS,
            allow_non_loopback,
            home_override: None,
            state_dir: None,
            termination_grace_ms: None,
            agy_idle_after_response_ms: None,
            agy_idle_stall_ms: None,
        })
    }

    /// Construct a loopback configuration for embedded or loopback tests.
    ///
    /// # Errors
    /// Returns [`BackendError::InvalidMaxConcurrency`] when `max_concurrent_runs == 0`.
    pub fn for_loopback_test(
        bind_addr: SocketAddr,
        max_concurrent_runs: usize,
    ) -> Result<Self, BackendError> {
        if max_concurrent_runs == 0 {
            return Err(BackendError::InvalidMaxConcurrency {
                raw: "0".to_owned(),
            });
        }
        Ok(Self {
            bind_addr,
            max_concurrent_runs,
            interactive_reserved_slots: DEFAULT_INTERACTIVE_RESERVED_SLOTS,
            per_provider_cap: None,
            default_background_acquire_timeout_ms: DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS,
            max_warm_sessions: DEFAULT_MAX_WARM_SESSIONS,
            warm_session_idle_ttl_ms: DEFAULT_WARM_SESSION_IDLE_TTL_MS,
            allow_non_loopback: false,
            home_override: None,
            state_dir: None,
            termination_grace_ms: None,
            agy_idle_after_response_ms: None,
            agy_idle_stall_ms: None,
        })
    }

    /// Attach a durable local runtime state directory to this configuration.
    #[must_use]
    pub fn with_state_dir(mut self, dir: PathBuf) -> Self {
        self.state_dir = Some(dir);
        self
    }

    /// Configure priority lane reservation, optional per-provider cap, and default
    /// background queue wait budget.
    #[must_use]
    pub const fn with_lane_policy(
        mut self,
        interactive_reserved_slots: usize,
        per_provider_cap: Option<usize>,
        default_background_acquire_timeout_ms: u64,
    ) -> Self {
        self.interactive_reserved_slots = interactive_reserved_slots;
        self.per_provider_cap = per_provider_cap;
        self.default_background_acquire_timeout_ms = default_background_acquire_timeout_ms;
        self
    }

    /// Configure [`WarmSessionPool`] capacity and default idle TTL.
    #[must_use]
    pub const fn with_warm_session_policy(
        mut self,
        max_warm_sessions: usize,
        warm_session_idle_ttl_ms: u64,
    ) -> Self {
        self.max_warm_sessions = max_warm_sessions;
        self.warm_session_idle_ttl_ms = warm_session_idle_ttl_ms;
        self
    }
}

/// Failure to register a cold run without violating the current DAG epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ActiveRunRegistrationError {
    #[error("run_id is already active")]
    Duplicate,
    #[error("stale driver_epoch {requested} rejected (current {current})")]
    StaleDriverEpoch { requested: i64, current: i64 },
}

/// Failure to register a protected run without weakening retained evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ProtectedRunRegistrationError {
    #[error("run_id is invalid or exceeds the protected registry bound")]
    InvalidRunId,
    #[error("run_id already has a protected attempt")]
    Duplicate,
    #[error("run_id was permanently cancelled before registration")]
    PreCancelled,
    #[error("protected run evidence capacity is exhausted")]
    Capacity,
    #[error("protected run registry lock is unavailable")]
    RegistryUnavailable,
    #[error("stale driver_epoch {requested} rejected (current {current})")]
    StaleDriverEpoch { requested: i64, current: i64 },
}

#[derive(Debug)]
struct ProtectedRunEntry {
    outcome: ProtectedRunOutcome,
    reclamation: Option<ProcessReclamationOutcome>,
    cancel_token: Option<CancellationToken>,
    process_identity: Option<ProtectedProcessIdentity>,
    warm_process_ledger_key: Option<String>,
    warm_process_identity: Option<ProcessOwnershipIdentity>,
    spilling: bool,
}

#[derive(Debug, Clone)]
struct ActiveRunEntry {
    cancel_token: CancellationToken,
    dag_run_id: Option<String>,
    driver_epoch: Option<i64>,
}

#[derive(Debug, Default)]
struct RunRegistry {
    active_runs: HashMap<String, ActiveRunEntry>,
    protected_runs: HashMap<String, ProtectedRunEntry>,
    reaped_fifo: VecDeque<String>,
    spilled_reaped: HashMap<String, SpillHandle>,
    recovered_unknown: std::collections::BTreeSet<String>,
    receipt_recovery_blocked: bool,
    recent_warm_reaps: VecDeque<String>,
    last_warm_reap_drain_count: usize,
}

struct ProtectedReceiptRecovery {
    spill_store: ProtectedReceiptSpillStore,
    recovered_unknown: BTreeSet<String>,
    blocked: bool,
}

fn recover_protected_receipts(
    state_dir: &RuntimeStateDir,
    runner_instance_id: &str,
) -> ProtectedReceiptRecovery {
    let mut spill_store =
        ProtectedReceiptSpillStore::file(state_dir.receipt_journal_path(runner_instance_id));
    let mut blocked = false;
    let recovered_unknown = match state_dir.load_previous_receipt_run_ids(runner_instance_id) {
        Ok(run_ids) => run_ids,
        Err(error) => {
            tracing::error!(
                %error,
                "protected receipt recovery blocked; previous evidence was preserved"
            );
            blocked = true;
            BTreeSet::new()
        }
    };
    if !blocked && let Err(error) = spill_store.record_unknown_run_ids(&recovered_unknown) {
        tracing::error!(
            %error,
            "protected receipt recovery blocked while copying prior unknown evidence"
        );
        blocked = true;
    }
    if !blocked && let Err(error) = state_dir.cleanup_stale_receipt_journals(runner_instance_id) {
        tracing::error!(
            %error,
            "protected receipt recovery blocked while retiring copied prior journals"
        );
        blocked = true;
    }
    ProtectedReceiptRecovery {
        spill_store,
        recovered_unknown,
        blocked,
    }
}

impl RunRegistry {
    fn collect_lower_epoch_cancellations(
        &self,
        new_run_id: &str,
        dag_run_id: Option<&str>,
        driver_epoch: Option<i64>,
    ) -> Vec<CancellationToken> {
        let (Some(dag_id), Some(new_epoch)) = (dag_run_id, driver_epoch) else {
            return Vec::new();
        };
        self.active_runs
            .iter()
            .filter(|(id, entry)| {
                id.as_str() != new_run_id
                    && entry.dag_run_id.as_deref() == Some(dag_id)
                    && entry.driver_epoch.unwrap_or(0) < new_epoch
            })
            .map(|(_, entry)| entry.cancel_token.clone())
            .collect()
    }
    fn pending_warm_retained_receipts(&self) -> usize {
        self.protected_runs
            .values()
            .filter(|entry| {
                entry.outcome == ProtectedRunOutcome::Pending
                    && entry.reclamation == Some(ProcessReclamationOutcome::WarmRetained)
                    && entry.warm_process_ledger_key.is_some()
            })
            .count()
    }

    fn should_drain_idle_warm_sessions(&mut self) -> bool {
        let pending = self.pending_warm_retained_receipts();
        if pending < WARM_REAP_DRAIN_THRESHOLD {
            self.last_warm_reap_drain_count = 0;
            return false;
        }
        if self.last_warm_reap_drain_count == 0
            || pending.saturating_sub(self.last_warm_reap_drain_count) >= WARM_REAP_DRAIN_RETRY_STEP
        {
            self.last_warm_reap_drain_count = pending;
            return true;
        }
        false
    }

    fn note_warm_reap_progress(&mut self) {
        let pending = self.pending_warm_retained_receipts();
        if pending < WARM_REAP_DRAIN_THRESHOLD {
            self.last_warm_reap_drain_count = 0;
        } else if pending < self.last_warm_reap_drain_count {
            self.last_warm_reap_drain_count = pending;
        }
    }

    fn remember_reaped_warm_process(&mut self, ledger_key: String) {
        if self
            .recent_warm_reaps
            .iter()
            .any(|recent| recent == &ledger_key)
        {
            return;
        }
        if self.recent_warm_reaps.len() >= MAX_RECENT_WARM_REAPS {
            self.recent_warm_reaps.pop_front();
        }
        self.recent_warm_reaps.push_back(ledger_key);
    }

    fn was_warm_process_reaped(&self, ledger_key: &str) -> bool {
        self.recent_warm_reaps
            .iter()
            .any(|recent| recent == ledger_key)
    }

    fn reconcile_reaped_warm_process(
        &mut self,
        ledger_key: &str,
        ownership: &ProcessOwnershipIdentity,
    ) -> usize {
        let reaped_run_ids: Vec<String> = self
            .protected_runs
            .iter()
            .filter(|(_, entry)| {
                entry.outcome == ProtectedRunOutcome::Pending
                    && entry.warm_process_ledger_key.as_deref() == Some(ledger_key)
                    && entry.warm_process_identity.as_ref() == Some(ownership)
            })
            .map(|(run_id, _)| run_id.clone())
            .collect();
        for run_id in &reaped_run_ids {
            if let Some(entry) = self.protected_runs.get_mut(run_id) {
                entry.outcome = ProtectedRunOutcome::Reaped;
                entry.reclamation = Some(ProcessReclamationOutcome::Reaped);
                entry.cancel_token = None;
                self.reaped_fifo.push_back(run_id.clone());
            }
        }
        if self.protected_runs.values().any(|entry| {
            entry.outcome == ProtectedRunOutcome::Pending && entry.warm_process_ledger_key.is_none()
        }) {
            self.remember_reaped_warm_process(ledger_key.to_owned());
        }
        self.note_warm_reap_progress();
        reaped_run_ids.len()
    }

    fn select_reaped_spill_candidate(
        &mut self,
    ) -> Option<(String, Option<ProtectedProcessIdentity>)> {
        let spilling_count = self
            .protected_runs
            .values()
            .filter(|entry| entry.spilling)
            .count();
        let available_spill_slots =
            MAX_SPILLED_REAPED_RECEIPTS.saturating_sub(self.recovered_unknown.len());
        if self.spilled_reaped.len().saturating_add(spilling_count) >= available_spill_slots {
            return None;
        }
        while let Some(candidate_id) = self.reaped_fifo.pop_front() {
            let Some(entry) = self.protected_runs.get_mut(&candidate_id) else {
                continue;
            };
            if entry.outcome != ProtectedRunOutcome::Reaped || entry.spilling {
                continue;
            }
            entry.spilling = true;
            return Some((candidate_id, entry.process_identity.clone()));
        }
        None
    }

    fn commit_spilled_reaped(&mut self, run_id: String, handle: SpillHandle) {
        if let Some(entry) = self.protected_runs.get(&run_id)
            && entry.outcome == ProtectedRunOutcome::Reaped
        {
            self.protected_runs.remove(&run_id);
            self.spilled_reaped.insert(run_id, handle);
        }
    }

    fn rollback_spilled_reaped(&mut self, run_id: String) {
        if let Some(entry) = self.protected_runs.get_mut(&run_id) {
            entry.spilling = false;
            if entry.outcome == ProtectedRunOutcome::Reaped {
                self.reaped_fifo.push_front(run_id);
            }
        }
    }
}

enum RegisterAttempt {
    Reserved((CancellationToken, ActiveRunGuard, Vec<CancellationToken>)),
    NeedSpill(String, Option<ProtectedProcessIdentity>),
}

enum FenceAttempt {
    Immediate(ProtectedRunReceipt),
    ReadSpilled(SpillHandle),
    NeedSpill(String, Option<ProtectedProcessIdentity>),
}

enum ReceiptLookup {
    Immediate(ProtectedRunReceipt),
    ReadSpilled(SpillHandle),
}

/// RAII guard removing `run_id` from the active cancellation map when a run ends.
#[derive(Debug)]
pub struct ActiveRunGuard {
    run_id: String,
    registry: Arc<Mutex<RunRegistry>>,
}

impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        if let Ok(mut registry) = self.registry.lock() {
            registry.active_runs.remove(&self.run_id);
        }
    }
}

/// Failure returned by [`RunnerState::update_cli_config_blocking`].
#[derive(Debug)]
pub enum CliConfigUpdateError<E> {
    Rejected(E),
    Persist(BackendError),
}

/// Application-global shared state for `heterarchy-runner`.
#[derive(Debug, Clone)]
pub struct RunnerState {
    bound_addr: Arc<RwLock<SocketAddr>>,
    max_concurrent_runs: usize,
    allow_non_loopback: bool,
    scheduler: LaneScheduler,
    warm_sessions: Arc<WarmSessionPool>,
    mcp_hub: Arc<RunnerMcpHub>,
    mcp_reconcile_lock: Arc<tokio::sync::Mutex<()>>,
    warm_sweeper_started: Arc<AtomicBool>,
    cli_config: Arc<RwLock<CliConfig>>,
    run_registry: Arc<Mutex<RunRegistry>>,
    receipt_spill: Arc<Mutex<ProtectedReceiptSpillStore>>,
    state_dir: Option<Arc<RuntimeStateDir>>,
    cli_config_io_lock: Arc<Mutex<()>>,
    active_process_ledger: Arc<Mutex<BTreeMap<String, ActiveProcessLedgerEntry>>>,
    ledger_io_lock: Arc<Mutex<()>>,
    boot_sweep_report: BootSweepReport,
    run_streams: Arc<Mutex<RunStreamRegistry>>,
    quota_prober: QuotaProber,
    boot_id: String,
    runner_instance_id: String,
    task_tracker: TaskTracker,
    shutdown_token: CancellationToken,
    home_override: Option<PathBuf>,
    termination_grace_ms: Option<u64>,
    agy_idle_after_response_ms: Option<u64>,
    agy_idle_stall_ms: Option<u64>,
}

impl RunnerState {
    /// Initialize [`RunnerState`], capture the host kernel `boot_id`, restore
    /// persisted `CliConfig`, and sweep any verified orphaned `-pgid` groups
    /// when `config.state_dir` is configured.
    ///
    /// # Errors
    /// Returns [`BackendError`] if concurrency is zero, OS `boot_id` fails, or
    /// the configured state directory cannot be prepared.
    pub fn new(config: &RunnerConfig) -> Result<Self, BackendError> {
        if config.max_concurrent_runs == 0 {
            return Err(BackendError::InvalidMaxConcurrency {
                raw: "0".to_owned(),
            });
        }
        let boot_id = current_system_boot_id()?;
        let runner_instance_id = Uuid::new_v4().to_string();

        let (
            state_dir,
            persisted_config,
            boot_sweep_report,
            surviving_ledger,
            spill_store,
            recovered_unknown,
            receipt_recovery_blocked,
        ) = if let Some(dir) = config.state_dir.as_deref() {
            let prepared = RuntimeStateDir::prepare(dir)?;
            let receipt_recovery = recover_protected_receipts(&prepared, &runner_instance_id);
            let restored_cfg = prepared.load_cli_config().unwrap_or_default();
            let prior_entries = prepared.load_active_processes();
            let grace = config
                .termination_grace_ms
                .map_or(DEFAULT_BOOT_SWEEP_GRACE, Duration::from_millis);
            let (report, survivors) = run_boot_orphan_sweep(prior_entries, grace);
            if let Err(err) = prepared.save_active_processes(&survivors) {
                tracing::warn!(%err, "failed to update active_processes.json after boot sweep");
            }
            let survivor_map = survivors
                .into_iter()
                .map(|entry| (entry.run_id.clone(), entry))
                .collect::<BTreeMap<_, _>>();
            (
                Some(Arc::new(prepared)),
                restored_cfg,
                report,
                survivor_map,
                receipt_recovery.spill_store,
                receipt_recovery.recovered_unknown,
                receipt_recovery.blocked,
            )
        } else {
            (
                None,
                CliConfig::default(),
                BootSweepReport::default(),
                BTreeMap::new(),
                ProtectedReceiptSpillStore::in_memory(),
                std::collections::BTreeSet::new(),
                false,
            )
        };

        let scheduler = LaneScheduler::new(LaneSchedulerConfig {
            max_concurrent_runs: config.max_concurrent_runs,
            interactive_reserved_slots: config.interactive_reserved_slots,
            per_provider_cap: config.per_provider_cap,
            default_background_acquire_timeout_ms: config.default_background_acquire_timeout_ms,
        });
        let warm_sessions = Arc::new(WarmSessionPool::new(WarmSessionPoolConfig {
            max_sessions: config.max_warm_sessions.max(1),
            default_idle_ttl: Duration::from_millis(config.warm_session_idle_ttl_ms.max(50)),
        }));
        let mcp_hub = Arc::new(RunnerMcpHub::new());

        Ok(Self {
            bound_addr: Arc::new(RwLock::new(config.bind_addr)),
            max_concurrent_runs: config.max_concurrent_runs,
            allow_non_loopback: config.allow_non_loopback,
            scheduler,
            warm_sessions,
            mcp_hub,
            mcp_reconcile_lock: Arc::new(tokio::sync::Mutex::new(())),
            warm_sweeper_started: Arc::new(AtomicBool::new(false)),
            cli_config: Arc::new(RwLock::new(persisted_config)),
            run_registry: Arc::new(Mutex::new(RunRegistry {
                recovered_unknown,
                receipt_recovery_blocked,
                ..RunRegistry::default()
            })),
            receipt_spill: Arc::new(Mutex::new(spill_store)),
            state_dir,
            cli_config_io_lock: Arc::new(Mutex::new(())),
            active_process_ledger: Arc::new(Mutex::new(surviving_ledger)),
            ledger_io_lock: Arc::new(Mutex::new(())),
            boot_sweep_report,
            run_streams: Arc::new(Mutex::new(RunStreamRegistry::default())),
            quota_prober: QuotaProber::new(),
            boot_id,
            runner_instance_id,
            task_tracker: TaskTracker::new(),
            shutdown_token: CancellationToken::new(),
            home_override: config.home_override.clone(),
            termination_grace_ms: config.termination_grace_ms,
            agy_idle_after_response_ms: config.agy_idle_after_response_ms,
            agy_idle_stall_ms: config.agy_idle_stall_ms,
        })
    }

    #[must_use]
    pub const fn max_concurrent_runs(&self) -> usize {
        self.max_concurrent_runs
    }

    #[must_use]
    pub const fn allow_non_loopback(&self) -> bool {
        self.allow_non_loopback
    }

    #[must_use]
    pub fn has_state_dir(&self) -> bool {
        self.state_dir.is_some()
    }

    #[must_use]
    pub const fn boot_sweep_report(&self) -> &BootSweepReport {
        &self.boot_sweep_report
    }

    #[must_use]
    pub fn active_runs_count(&self) -> usize {
        self.scheduler.active_total()
    }

    #[must_use]
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    #[must_use]
    pub fn runner_instance_id(&self) -> &str {
        &self.runner_instance_id
    }

    #[must_use]
    pub fn scheduler(&self) -> &LaneScheduler {
        &self.scheduler
    }

    #[must_use]
    pub fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
            .read()
            .map_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 8800)), |guard| *guard)
    }

    /// Record the actual bound listener address (important for ephemeral `:0` sockets).
    pub fn set_bound_addr(&self, addr: SocketAddr) {
        if let Ok(mut guard) = self.bound_addr.write() {
            *guard = addr;
        }
    }

    #[must_use]
    pub fn mcp_hub(&self) -> &Arc<RunnerMcpHub> {
        &self.mcp_hub
    }

    /// Format the loopback Streamable HTTP bridge URL for a `stdio` MCP server ID.
    #[must_use]
    pub fn mcp_bridge_url(&self, server_id: &str) -> String {
        format_bridge_url(self.bound_addr(), server_id)
    }

    /// Build the runtime supervision context used by [`RunnerMcpHub`].
    #[must_use]
    pub fn mcp_hub_runtime_context(
        &self,
        excluded_build_root: Option<PathBuf>,
    ) -> McpHubRuntimeContext {
        McpHubRuntimeContext {
            excluded_build_root,
            home_override: self.home_override.clone(),
            termination_grace: self
                .termination_grace_ms
                .map_or(DEFAULT_BOOT_SWEEP_GRACE, Duration::from_millis),
        }
    }

    /// Reconcile pre-warmed stdio MCP children against the current live
    /// `cli_config.mcp_servers` snapshot (serialized across overlapping config
    /// writes so an older `PUT` can never tear down a newer registration) and
    /// remove any drained process-group keys from `active_processes.json`.
    pub async fn reconcile_mcp_hub_async(&self) {
        let _reconcile_guard = self.mcp_reconcile_lock.lock().await;
        let current_servers = self.cli_config().mcp_servers;
        let grace = self
            .termination_grace_ms
            .map_or(DEFAULT_BOOT_SWEEP_GRACE, Duration::from_millis);
        let drained_keys = self.mcp_hub.reconcile_config(&current_servers, grace).await;
        for key in drained_keys {
            self.remove_active_process_async(&key).await;
        }
    }

    #[must_use]
    pub fn warm_sessions(&self) -> &Arc<WarmSessionPool> {
        &self.warm_sessions
    }

    /// Lazily start the background warm-session idle TTL sweeper task once inside
    /// an active Tokio runtime.
    pub fn ensure_warm_sweeper_started(&self) {
        if self
            .warm_sweeper_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let state = self.clone();
        let cancel = self.shutdown_token.child_token();
        let notify = self.warm_sessions.wakeup_notify();
        let grace = self
            .termination_grace_ms
            .map_or(DEFAULT_BOOT_SWEEP_GRACE, Duration::from_millis);
        self.task_tracker.spawn(async move {
            loop {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                let delay = state
                    .warm_sessions
                    .next_expiry_delay()
                    .map(|d| d.max(Duration::from_millis(15)));

                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = notified => {},
                    () = async {
                        if let Some(wait) = delay {
                            tokio::time::sleep(wait).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    }, if delay.is_some() => {
                    let events = state.warm_sessions.drain_expired(grace).await;
                    for event in events {
                        state.apply_warm_ledger_event(event).await;
                        }
                    }
                }
            }
        });
    }

    #[must_use]
    pub fn quota_prober(&self) -> &QuotaProber {
        &self.quota_prober
    }

    #[must_use]
    pub fn task_tracker(&self) -> &TaskTracker {
        &self.task_tracker
    }

    #[must_use]
    pub fn home_override(&self) -> Option<&PathBuf> {
        self.home_override.as_ref()
    }

    #[must_use]
    pub const fn termination_grace_ms(&self) -> Option<u64> {
        self.termination_grace_ms
    }

    #[must_use]
    pub const fn agy_idle_after_response_ms(&self) -> Option<u64> {
        self.agy_idle_after_response_ms
    }

    #[must_use]
    pub const fn agy_idle_stall_ms(&self) -> Option<u64> {
        self.agy_idle_stall_ms
    }

    #[must_use]
    pub fn cli_config(&self) -> CliConfig {
        self.cli_config
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn set_cli_config(&self, next: CliConfig) {
        if let Ok(mut guard) = self.cli_config.write() {
            *guard = next;
        }
        self.quota_prober.invalidate_cache();
    }

    /// Atomically transform, validate, persist (when `state_dir` is set), and
    /// commit a [`CliConfig`] update while holding `cli_config_io_lock`, so
    /// secret-restoration reads and concurrent writers never race.
    ///
    /// # Errors
    /// Returns [`CliConfigUpdateError::Rejected`] if `transform` rejects the
    /// update or [`CliConfigUpdateError::Persist`] if saving to disk fails.
    pub fn update_cli_config_blocking<E>(
        &self,
        transform: impl FnOnce(&CliConfig) -> Result<CliConfig, E>,
    ) -> Result<CliConfig, CliConfigUpdateError<E>> {
        let _io_guard = self
            .cli_config_io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prior = self.cli_config();
        let next = transform(&prior).map_err(CliConfigUpdateError::Rejected)?;
        if let Some(dir) = &self.state_dir {
            dir.save_cli_config(&next)
                .map_err(|err| CliConfigUpdateError::Persist(BackendError::Io(err)))?;
        }
        self.set_cli_config(next.clone());
        Ok(next)
    }

    /// Record a newly spawned active child process group in the durable ledger.
    pub async fn record_active_process_async(
        &self,
        run_id: String,
        identity: ProcessOwnershipIdentity,
    ) {
        let Some(state_dir) = self.state_dir.clone() else {
            return;
        };
        let entry = ActiveProcessLedgerEntry::from_ownership(run_id.clone(), identity);
        if let Ok(mut ledger) = self.active_process_ledger.lock() {
            ledger.insert(run_id, entry);
        }
        self.flush_active_process_ledger_async(state_dir).await;
    }

    /// Remove a confirmed-reaped child process group from the durable ledger.
    pub async fn remove_active_process_async(&self, run_id: &str) {
        let Some(state_dir) = self.state_dir.clone() else {
            return;
        };
        let removed = self
            .active_process_ledger
            .lock()
            .ok()
            .and_then(|mut ledger| ledger.remove(run_id))
            .is_some();
        if removed {
            self.flush_active_process_ledger_async(state_dir).await;
        }
    }

    pub(crate) async fn apply_warm_ledger_event(&self, event: WarmLedgerEvent) {
        match event {
            WarmLedgerEvent::Spawned {
                ledger_key,
                ownership,
            } => {
                self.record_active_process_async(ledger_key, ownership)
                    .await;
            }
            WarmLedgerEvent::Drained { ledger_key } => {
                self.remove_active_process_async(&ledger_key).await;
            }
            WarmLedgerEvent::WarmSessionReaped {
                ledger_key,
                ownership,
            } => {
                self.reconcile_reaped_warm_process(&ledger_key, &ownership);
                self.remove_active_process_async(&ledger_key).await;
            }
            WarmLedgerEvent::WarmSessionTurnRetained {
                run_id,
                ledger_key,
                ownership,
            } => {
                self.record_warm_session_turn_retained(&run_id, ledger_key, ownership);
            }
        }
    }

    fn reconcile_reaped_warm_process(
        &self,
        ledger_key: &str,
        ownership: &ProcessOwnershipIdentity,
    ) {
        if let Ok(mut registry) = self.run_registry.lock() {
            registry.reconcile_reaped_warm_process(ledger_key, ownership);
        }
    }

    fn record_warm_session_turn_retained(
        &self,
        run_id: &str,
        ledger_key: String,
        ownership: ProcessOwnershipIdentity,
    ) {
        let identity = protected_process_identity_from_ownership(&ownership);
        let Ok(mut registry) = self.run_registry.lock() else {
            return;
        };
        let reaped_before_event = registry.was_warm_process_reaped(&ledger_key);
        let Some(entry) = registry.protected_runs.get_mut(run_id) else {
            return;
        };
        if entry.outcome != ProtectedRunOutcome::Pending
            || entry
                .process_identity
                .as_ref()
                .is_some_and(|existing| existing != &identity)
        {
            return;
        }
        entry.warm_process_identity = Some(ownership);
        entry.warm_process_ledger_key = Some(ledger_key);
        entry
            .reclamation
            .get_or_insert(ProcessReclamationOutcome::WarmRetained);
        if reaped_before_event {
            entry.outcome = ProtectedRunOutcome::Reaped;
            entry.reclamation = Some(ProcessReclamationOutcome::Reaped);
            entry.cancel_token = None;
            registry.reaped_fifo.push_back(run_id.to_owned());
        }
        registry.note_warm_reap_progress();
    }

    async fn flush_active_process_ledger_async(&self, state_dir: Arc<RuntimeStateDir>) {
        let ledger = Arc::clone(&self.active_process_ledger);
        let io_lock = Arc::clone(&self.ledger_io_lock);
        let _ = tokio::task::spawn_blocking(move || {
            let Ok(_io_guard) = io_lock.lock() else {
                return;
            };
            let snapshot: Vec<ActiveProcessLedgerEntry> = ledger
                .lock()
                .map(|map| map.values().cloned().collect())
                .unwrap_or_default();
            if let Err(err) = state_dir.save_active_processes(&snapshot) {
                tracing::warn!(%err, "failed to persist active_processes.json");
            }
        })
        .await;
    }

    /// Register a bounded event replay journal for a streaming run.
    #[must_use]
    pub(crate) fn create_run_stream(&self, run_id: &str) -> Arc<RunStreamJournal> {
        let mut streams = self
            .run_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        streams.register(run_id)
    }

    /// Mark a run stream journal completed so it joins the bounded retention ring.
    pub(crate) fn mark_run_stream_completed(&self, run_id: &str) {
        if let Ok(mut streams) = self.run_streams.lock() {
            streams.mark_completed(run_id);
        }
    }

    /// Look up an active or recently completed run stream journal for cursor replay.
    #[must_use]
    pub(crate) fn get_run_stream(&self, run_id: &str) -> Option<Arc<RunStreamJournal>> {
        self.run_streams
            .lock()
            .ok()
            .and_then(|streams| streams.get(run_id))
    }

    /// Register a `run_id` in the active cancellation registry, cancelling any
    /// in-flight run for the same `dag_run_id` carrying a lower `driver_epoch`.
    ///
    /// # Errors
    /// Returns a registration error if `run_id` is already active or its epoch is stale.
    pub fn register_active_run(
        &self,
        run_id: &str,
    ) -> Result<(CancellationToken, ActiveRunGuard), ActiveRunRegistrationError> {
        self.register_active_run_with_epoch(run_id, None, None)
    }

    /// Register a `run_id` along with optional `(dag_run_id, driver_epoch)` fencing
    /// metadata so newer epochs immediately cancel lower-epoch cold runs.
    ///
    /// # Errors
    /// Returns a registration error if `run_id` is already active or its epoch is stale.
    pub fn register_active_run_with_epoch(
        &self,
        run_id: &str,
        dag_run_id: Option<&str>,
        driver_epoch: Option<i64>,
    ) -> Result<(CancellationToken, ActiveRunGuard), ActiveRunRegistrationError> {
        let token = self.shutdown_token.child_token();
        let registration = self
            .mcp_hub
            .with_driver_epoch_registration(dag_run_id.unwrap_or(run_id), driver_epoch, || {
                let mut registry = self
                    .run_registry
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if registry.active_runs.contains_key(run_id)
                    || registry.protected_runs.contains_key(run_id)
                    || registry.spilled_reaped.contains_key(run_id)
                {
                    return Err(ActiveRunRegistrationError::Duplicate);
                }
                let lower =
                    registry.collect_lower_epoch_cancellations(run_id, dag_run_id, driver_epoch);
                registry.active_runs.insert(
                    run_id.to_owned(),
                    ActiveRunEntry {
                        cancel_token: token.clone(),
                        dag_run_id: dag_run_id.map(str::to_owned),
                        driver_epoch,
                    },
                );
                Ok((
                    ActiveRunGuard {
                        run_id: run_id.to_owned(),
                        registry: Arc::clone(&self.run_registry),
                    },
                    lower,
                ))
            })
            .map_err(|current| ActiveRunRegistrationError::StaleDriverEpoch {
                requested: driver_epoch.unwrap_or_default(),
                current,
            })?;
        let (guard, to_cancel) = registration?;
        for stale in to_cancel {
            stale.cancel();
        }
        Ok((token, guard))
    }

    /// Atomically reserve a protected run ID and its terminal receipt slot,
    /// cancelling any lower-epoch active run for the same `dag_run_id` and
    /// offloading file-backed `Reaped` receipt spills to `tokio::task::spawn_blocking`.
    ///
    /// # Errors
    /// Returns [`ProtectedRunRegistrationError`] under the fail-closed contract.
    pub async fn register_protected_run_async(
        &self,
        run_id: &str,
        dag_run_id: Option<&str>,
        driver_epoch: Option<i64>,
    ) -> Result<(CancellationToken, ActiveRunGuard), ProtectedRunRegistrationError> {
        validate_run_id(run_id).map_err(|_| ProtectedRunRegistrationError::InvalidRunId)?;
        self.drain_idle_warm_sessions_for_receipt_pressure().await;
        for _ in 0..MAX_SPILL_RETRY_ATTEMPTS {
            match self.try_register_protected_run_step(run_id, dag_run_id, driver_epoch)? {
                RegisterAttempt::Reserved((token, guard, _)) => return Ok((token, guard)),
                RegisterAttempt::NeedSpill(cand_id, cand_identity) => {
                    self.spill_candidate_async(cand_id, cand_identity)
                        .await
                        .map_err(|()| ProtectedRunRegistrationError::Capacity)?;
                }
            }
        }
        Err(ProtectedRunRegistrationError::Capacity)
    }

    async fn drain_idle_warm_sessions_for_receipt_pressure(&self) {
        let should_drain = self
            .run_registry
            .lock()
            .is_ok_and(|mut registry| registry.should_drain_idle_warm_sessions());
        if !should_drain {
            return;
        }
        let grace = self
            .termination_grace_ms
            .map_or(DEFAULT_BOOT_SWEEP_GRACE, Duration::from_millis);
        for event in self
            .warm_sessions
            .drain_idle_for_receipt_pressure(grace)
            .await
        {
            self.apply_warm_ledger_event(event).await;
        }
    }

    fn try_register_protected_run_step(
        &self,
        run_id: &str,
        dag_run_id: Option<&str>,
        driver_epoch: Option<i64>,
    ) -> Result<RegisterAttempt, ProtectedRunRegistrationError> {
        let attempt = self
            .mcp_hub
            .with_driver_epoch_registration(dag_run_id.unwrap_or(run_id), driver_epoch, || {
                self.try_register_protected_run_state(run_id, dag_run_id, driver_epoch)
            })
            .map_err(|current| ProtectedRunRegistrationError::StaleDriverEpoch {
                requested: driver_epoch.unwrap_or_default(),
                current,
            })??;
        if let RegisterAttempt::Reserved((_, _, to_cancel)) = &attempt {
            for stale in to_cancel {
                stale.cancel();
            }
        }
        Ok(attempt)
    }

    fn try_register_protected_run_state(
        &self,
        run_id: &str,
        dag_run_id: Option<&str>,
        driver_epoch: Option<i64>,
    ) -> Result<RegisterAttempt, ProtectedRunRegistrationError> {
        let token = self.shutdown_token.child_token();
        let to_cancel = {
            let mut registry = self
                .run_registry
                .lock()
                .map_err(|_| ProtectedRunRegistrationError::RegistryUnavailable)?;

            if registry.receipt_recovery_blocked {
                return Err(ProtectedRunRegistrationError::Capacity);
            }

            if registry.active_runs.contains_key(run_id)
                || registry.spilled_reaped.contains_key(run_id)
                || registry.recovered_unknown.contains(run_id)
            {
                return Err(ProtectedRunRegistrationError::Duplicate);
            }
            if let Some(existing) = registry.protected_runs.get(run_id) {
                return Err(if existing.outcome == ProtectedRunOutcome::NoDispatch {
                    ProtectedRunRegistrationError::PreCancelled
                } else {
                    ProtectedRunRegistrationError::Duplicate
                });
            }
            if registry.protected_runs.len() >= MAX_PROTECTED_RUN_RECEIPTS {
                if let Some((cand_id, cand_identity)) = registry.select_reaped_spill_candidate() {
                    return Ok(RegisterAttempt::NeedSpill(cand_id, cand_identity));
                }
                return Err(ProtectedRunRegistrationError::Capacity);
            }

            let lower =
                registry.collect_lower_epoch_cancellations(run_id, dag_run_id, driver_epoch);
            registry.active_runs.insert(
                run_id.to_owned(),
                ActiveRunEntry {
                    cancel_token: token.clone(),
                    dag_run_id: dag_run_id.map(str::to_owned),
                    driver_epoch,
                },
            );
            registry.protected_runs.insert(
                run_id.to_owned(),
                ProtectedRunEntry {
                    outcome: ProtectedRunOutcome::Pending,
                    reclamation: None,
                    cancel_token: Some(token.clone()),
                    process_identity: None,
                    warm_process_ledger_key: None,
                    warm_process_identity: None,
                    spilling: false,
                },
            );
            lower
        };
        Ok(RegisterAttempt::Reserved((
            token,
            ActiveRunGuard {
                run_id: run_id.to_owned(),
                registry: Arc::clone(&self.run_registry),
            },
            to_cancel,
        )))
    }

    /// Record the settled process result for a previously registered run.
    /// An unconfirmed result intentionally remains `Pending`.
    pub fn complete_protected_run(&self, response: &CliRunResponse) {
        let Ok(mut registry) = self.run_registry.lock() else {
            return;
        };
        let process_identity = protected_process_identity(response);
        let reaped_by_prior_event =
            registry
                .protected_runs
                .get(&response.run_id)
                .is_some_and(|entry| {
                    entry.outcome == ProtectedRunOutcome::Reaped
                        || entry
                            .warm_process_ledger_key
                            .as_deref()
                            .is_some_and(|ledger_key| registry.was_warm_process_reaped(ledger_key))
                });
        let Some(entry) = registry.protected_runs.get_mut(&response.run_id) else {
            return;
        };

        if entry.process_identity.is_none() {
            entry.process_identity = process_identity;
        }
        entry.cancel_token = None;
        entry.outcome = match response.process_reclamation {
            ProcessReclamationOutcome::NotStarted => ProtectedRunOutcome::NoDispatch,
            ProcessReclamationOutcome::Reaped => ProtectedRunOutcome::Reaped,
            ProcessReclamationOutcome::WarmRetained | ProcessReclamationOutcome::Unconfirmed => {
                if reaped_by_prior_event {
                    ProtectedRunOutcome::Reaped
                } else {
                    ProtectedRunOutcome::Pending
                }
            }
        };
        entry.reclamation = Some(if entry.outcome == ProtectedRunOutcome::Reaped {
            ProcessReclamationOutcome::Reaped
        } else {
            response.process_reclamation
        });
        if entry.outcome == ProtectedRunOutcome::Reaped {
            registry.reaped_fifo.push_back(response.run_id.clone());
        }
        registry.note_warm_reap_progress();
    }

    /// Mark a registered protected run that never dispatched a child process
    /// (for example when disconnected while waiting in `LaneScheduler`) as `NoDispatch`.
    pub fn mark_protected_run_not_started(&self, run_id: &str) {
        let Ok(mut registry) = self.run_registry.lock() else {
            return;
        };
        if let Some(entry) = registry.protected_runs.get_mut(run_id)
            && entry.outcome == ProtectedRunOutcome::Pending
        {
            entry.cancel_token = None;
            entry.outcome = ProtectedRunOutcome::NoDispatch;
            entry.reclamation = Some(ProcessReclamationOutcome::NotStarted);
        }
    }

    /// Cancel an attempt or permanently fence a not-yet-registered run ID while
    /// offloading file-backed spill I/O to `tokio::task::spawn_blocking`.
    #[must_use]
    pub async fn cancel_or_fence_protected_run_async(&self, run_id: &str) -> ProtectedRunReceipt {
        if validate_run_id(run_id).is_err() {
            return self.unknown_protected_receipt(run_id);
        }
        for _ in 0..MAX_SPILL_RETRY_ATTEMPTS {
            match self.try_cancel_or_fence_step(run_id) {
                FenceAttempt::Immediate(receipt) => return receipt,
                FenceAttempt::ReadSpilled(handle) => {
                    return self.read_spilled_receipt_async(run_id, handle).await;
                }
                FenceAttempt::NeedSpill(cand_id, cand_identity) => {
                    if self
                        .spill_candidate_async(cand_id, cand_identity)
                        .await
                        .is_err()
                    {
                        return self.unknown_protected_receipt(run_id);
                    }
                }
            }
        }
        self.unknown_protected_receipt(run_id)
    }

    fn try_cancel_or_fence_step(&self, run_id: &str) -> FenceAttempt {
        let Ok(mut registry) = self.run_registry.lock() else {
            return FenceAttempt::Immediate(self.unknown_protected_receipt(run_id));
        };

        if registry.receipt_recovery_blocked {
            return FenceAttempt::Immediate(self.unknown_protected_receipt(run_id));
        }
        if registry.recovered_unknown.contains(run_id) {
            return FenceAttempt::Immediate(self.unknown_protected_receipt(run_id));
        }

        if let Some(entry) = registry.protected_runs.get_mut(run_id) {
            if entry.outcome == ProtectedRunOutcome::Pending
                && let Some(token) = &entry.cancel_token
            {
                token.cancel();
            }
            return FenceAttempt::Immediate(ProtectedRunReceipt {
                runner_instance_id: self.runner_instance_id.clone(),
                run_id: run_id.to_owned(),
                outcome: entry.outcome,
                process_identity: entry.process_identity.clone(),
            });
        }

        if let Some(&handle) = registry.spilled_reaped.get(run_id) {
            return FenceAttempt::ReadSpilled(handle);
        }

        if registry.active_runs.contains_key(run_id) {
            return FenceAttempt::Immediate(self.unknown_protected_receipt(run_id));
        }

        if registry.protected_runs.len() >= MAX_PROTECTED_RUN_RECEIPTS {
            if let Some((cand_id, cand_identity)) = registry.select_reaped_spill_candidate() {
                return FenceAttempt::NeedSpill(cand_id, cand_identity);
            }
            return FenceAttempt::Immediate(self.unknown_protected_receipt(run_id));
        }

        registry.protected_runs.insert(
            run_id.to_owned(),
            ProtectedRunEntry {
                outcome: ProtectedRunOutcome::NoDispatch,
                reclamation: Some(ProcessReclamationOutcome::NotStarted),
                cancel_token: None,
                process_identity: None,
                warm_process_ledger_key: None,
                warm_process_identity: None,
                spilling: false,
            },
        );
        FenceAttempt::Immediate(ProtectedRunReceipt {
            runner_instance_id: self.runner_instance_id.clone(),
            run_id: run_id.to_owned(),
            outcome: ProtectedRunOutcome::NoDispatch,
            process_identity: None,
        })
    }

    /// Read retained evidence without mutating the registry, offloading file-backed
    /// spill reads to `tokio::task::spawn_blocking`.
    #[must_use]
    pub async fn protected_run_receipt_async(&self, run_id: &str) -> ProtectedRunReceipt {
        if validate_run_id(run_id).is_err() {
            return self.unknown_protected_receipt(run_id);
        }
        match self.lookup_protected_receipt(run_id) {
            ReceiptLookup::Immediate(receipt) => receipt,
            ReceiptLookup::ReadSpilled(handle) => {
                self.read_spilled_receipt_async(run_id, handle).await
            }
        }
    }

    fn lookup_protected_receipt(&self, run_id: &str) -> ReceiptLookup {
        let Ok(registry) = self.run_registry.lock() else {
            return ReceiptLookup::Immediate(self.unknown_protected_receipt(run_id));
        };
        if let Some(entry) = registry.protected_runs.get(run_id) {
            return ReceiptLookup::Immediate(ProtectedRunReceipt {
                runner_instance_id: self.runner_instance_id.clone(),
                run_id: run_id.to_owned(),
                outcome: entry.outcome,
                process_identity: entry.process_identity.clone(),
            });
        }
        if let Some(&handle) = registry.spilled_reaped.get(run_id) {
            return ReceiptLookup::ReadSpilled(handle);
        }
        ReceiptLookup::Immediate(self.unknown_protected_receipt(run_id))
    }

    async fn spill_candidate_async(
        &self,
        cand_id: String,
        cand_identity: Option<ProtectedProcessIdentity>,
    ) -> Result<(), ()> {
        if self.has_state_dir() {
            let store = Arc::clone(&self.receipt_spill);
            let registry = Arc::clone(&self.run_registry);
            // Commit/rollback executes inside `spawn_blocking` after dropping
            // `receipt_spill`'s guard so caller cancellation cannot leak a
            // `spilling = true` slot out of `protected_runs` / `reaped_fifo`
            // and the async worker thread never blocks on `receipt_spill`.
            tokio::task::spawn_blocking(move || {
                execute_spill_and_commit(&store, &registry, cand_id, cand_identity.as_ref())
            })
            .await
            .unwrap_or(Err(()))
        } else {
            execute_spill_and_commit(
                &self.receipt_spill,
                &self.run_registry,
                cand_id,
                cand_identity.as_ref(),
            )
        }
    }

    async fn read_spilled_receipt_async(
        &self,
        run_id: &str,
        handle: SpillHandle,
    ) -> ProtectedRunReceipt {
        let result = if matches!(handle, SpillHandle::File { .. }) {
            let store = Arc::clone(&self.receipt_spill);
            tokio::task::spawn_blocking(move || {
                store
                    .lock()
                    .map_err(|_| std::io::Error::other("spill store lock poisoned"))
                    .and_then(|mut guard| guard.read(handle))
            })
            .await
            .unwrap_or_else(|err| Err(std::io::Error::other(format!("spill join error: {err}"))))
        } else {
            self.receipt_spill
                .lock()
                .map_err(|_| std::io::Error::other("spill store lock poisoned"))
                .and_then(|mut guard| guard.read(handle))
        };
        match result {
            Ok(process_identity) => ProtectedRunReceipt {
                runner_instance_id: self.runner_instance_id.clone(),
                run_id: run_id.to_owned(),
                outcome: ProtectedRunOutcome::Reaped,
                process_identity,
            },
            Err(err) => {
                tracing::warn!(run_id = %run_id, %err, "failed to read spilled protected receipt");
                self.unknown_protected_receipt(run_id)
            }
        }
    }

    fn unknown_protected_receipt(&self, run_id: &str) -> ProtectedRunReceipt {
        ProtectedRunReceipt {
            runner_instance_id: self.runner_instance_id.clone(),
            run_id: run_id.to_owned(),
            outcome: ProtectedRunOutcome::Unknown,
            process_identity: None,
        }
    }

    /// Signal immediate cancellation to an active run's process group.
    #[must_use]
    pub fn cancel_run(&self, run_id: &str) -> bool {
        let maybe_token = self.run_registry.lock().ok().and_then(|registry| {
            if registry.protected_runs.contains_key(run_id)
                || registry.spilled_reaped.contains_key(run_id)
            {
                None
            } else {
                registry
                    .active_runs
                    .get(run_id)
                    .map(|entry| entry.cancel_token.clone())
            }
        });
        if let Some(token) = maybe_token {
            token.cancel();
            true
        } else {
            false
        }
    }

    /// Cancel all active runs, wait up to 5 seconds for background tasks to
    /// terminate and reap their child process groups, and drain all idle warm
    /// sessions in `WarmSessionPool`.
    pub async fn shutdown(&self) {
        self.warm_sessions.begin_shutdown();
        self.shutdown_token.cancel();
        self.task_tracker.close();
        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_BUDGET, self.task_tracker.wait()).await;
        let grace = self
            .termination_grace_ms
            .map_or(DEFAULT_BOOT_SWEEP_GRACE, Duration::from_millis);
        let events = self.warm_sessions.shutdown(grace).await;
        for event in events {
            self.apply_warm_ledger_event(event).await;
        }
        let drained_mcp_keys = self.mcp_hub.shutdown(grace).await;
        for key in drained_mcp_keys {
            self.remove_active_process_async(&key).await;
        }
    }
}

fn parse_env_bounded<T>(
    env_var: &'static str,
    min_inclusive: T,
    detail: &'static str,
) -> Result<Option<T>, BackendError>
where
    T: std::str::FromStr + Ord + Copy,
{
    let Ok(raw) = std::env::var(env_var) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed
        .parse::<T>()
        .map_err(|_| BackendError::InvalidConfigValue {
            env_var,
            raw: raw.clone(),
            detail,
        })?;
    if parsed < min_inclusive {
        return Err(BackendError::InvalidConfigValue {
            env_var,
            raw,
            detail,
        });
    }
    Ok(Some(parsed))
}

fn execute_spill_and_commit(
    receipt_spill: &Mutex<ProtectedReceiptSpillStore>,
    run_registry: &Mutex<RunRegistry>,
    cand_id: String,
    cand_identity: Option<&ProtectedProcessIdentity>,
) -> Result<(), ()> {
    let spill_res = {
        let Ok(mut store) = receipt_spill.lock() else {
            rollback_spill_entry(run_registry, cand_id);
            return Err(());
        };
        store.spill(&cand_id, cand_identity).map_err(|_| ())
    };
    let Ok(mut registry) = run_registry.lock() else {
        return Err(());
    };
    if let Ok(handle) = spill_res {
        registry.commit_spilled_reaped(cand_id, handle);
        Ok(())
    } else {
        registry.rollback_spilled_reaped(cand_id);
        Err(())
    }
}

fn rollback_spill_entry(run_registry: &Mutex<RunRegistry>, cand_id: String) {
    if let Ok(mut registry) = run_registry.lock() {
        registry.rollback_spilled_reaped(cand_id);
    }
}

fn run_boot_orphan_sweep(
    entries: Vec<ActiveProcessLedgerEntry>,
    grace: Duration,
) -> (BootSweepReport, Vec<ActiveProcessLedgerEntry>) {
    let mut report = BootSweepReport::default();
    let mut survivors = Vec::new();
    for entry in entries {
        match sweep_orphaned_process_group(&entry.to_ownership_identity(), grace) {
            Ok(OrphanSweepDisposition::Swept(disposition)) => {
                tracing::info!(
                    run_id = %entry.run_id,
                    pid = entry.pid,
                    pgid = entry.pgid,
                    ?disposition,
                    "swept orphaned CLI process group on startup"
                );
                report.swept_run_ids.push(entry.run_id);
            }
            Ok(
                OrphanSweepDisposition::SkippedNotOwned
                | OrphanSweepDisposition::SkippedAlreadyAbsent,
            ) => {
                report.skipped_count += 1;
            }
            Err(err) => {
                tracing::warn!(
                    run_id = %entry.run_id,
                    pid = entry.pid,
                    pgid = entry.pgid,
                    %err,
                    "boot-time orphan process group sweep did not confirm termination"
                );
                report.failed_run_ids.push(entry.run_id.clone());
                survivors.push(entry);
            }
        }
    }
    (report, survivors)
}

fn protected_process_identity_from_ownership(
    ownership: &ProcessOwnershipIdentity,
) -> ProtectedProcessIdentity {
    ProtectedProcessIdentity {
        pid: ownership.pid,
        pgid: ownership.pgid,
        boot_id: ownership.boot_id.clone(),
        process_start_time: ownership.start_time.clone(),
    }
}

fn protected_process_identity(response: &CliRunResponse) -> Option<ProtectedProcessIdentity> {
    let ownership = ProcessOwnershipIdentity {
        pid: response.pid?,
        pgid: response.pgid?,
        boot_id: response.boot_id.clone()?,
        start_time: response.process_start_time.clone()?,
    };
    Some(protected_process_identity_from_ownership(&ownership))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn parse_from_accepts_defaults_and_custom_loopback() -> TestResult {
        let defaults = RunnerConfig::parse_from(None, None, false)?;
        assert_eq!(defaults.bind_addr, "127.0.0.1:8800".parse::<SocketAddr>()?);
        assert_eq!(defaults.max_concurrent_runs, DEFAULT_MAX_CONCURRENCY);

        let custom = RunnerConfig::parse_from(Some(" [::1]:9900 "), Some(" 4 "), false)?;
        assert_eq!(custom.bind_addr, "[::1]:9900".parse::<SocketAddr>()?);
        assert_eq!(custom.max_concurrent_runs, 4);
        Ok(())
    }

    #[test]
    fn parse_from_rejects_non_loopback_and_invalid_concurrency() -> TestResult {
        assert!(matches!(
            RunnerConfig::parse_from(Some("0.0.0.0:8800"), None, false),
            Err(BackendError::NonLoopbackBindRejected(_))
        ));

        let opted_in = RunnerConfig::parse_from(Some("0.0.0.0:8800"), None, true)?;
        assert_eq!(opted_in.bind_addr, "0.0.0.0:8800".parse::<SocketAddr>()?);

        assert!(matches!(
            RunnerConfig::parse_from(None, Some("0"), false),
            Err(BackendError::InvalidMaxConcurrency { .. })
        ));
        assert!(matches!(
            RunnerConfig::parse_from(None, Some("abc"), false),
            Err(BackendError::InvalidMaxConcurrency { .. })
        ));
        assert!(matches!(
            RunnerConfig::parse_from(Some("not-an-addr"), None, false),
            Err(BackendError::InvalidBindAddr { .. })
        ));
        Ok(())
    }

    #[test]
    fn active_run_registry_handles_duplicates_cancel_and_drop_cleanup() -> TestResult {
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?;
        let state = RunnerState::new(&cfg)?;

        let (tok, guard) = state.register_active_run("run-1")?;
        assert_eq!(
            state.register_active_run("run-1").err(),
            Some(ActiveRunRegistrationError::Duplicate)
        );
        assert!(state.cancel_run("run-1"));
        assert!(tok.is_cancelled());

        drop(guard);
        assert!(!state.cancel_run("run-1"));

        let (tok2, _guard2) = state.register_active_run("run-1")?;
        assert!(!tok2.is_cancelled());
        Ok(())
    }

    #[test]
    fn higher_epoch_registration_cancels_only_lower_epoch_cold_runs_for_same_dag() -> TestResult {
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 4)?;
        let state = RunnerState::new(&cfg)?;
        let (dag_ep1, _g1) =
            state.register_active_run_with_epoch("cold-ep1", Some("dag-a"), Some(1))?;
        let (other_dag, _g2) =
            state.register_active_run_with_epoch("other-ep1", Some("dag-b"), Some(1))?;
        let (dag_ep2_a, _g3) =
            state.register_active_run_with_epoch("cold-ep2-a", Some("dag-a"), Some(2))?;

        let (dag_ep2_b, _g4) =
            state.register_active_run_with_epoch("cold-ep2-b", Some("dag-a"), Some(2))?;
        assert!(dag_ep1.is_cancelled());
        assert!(!other_dag.is_cancelled());
        assert!(!dag_ep2_a.is_cancelled());
        assert!(!dag_ep2_b.is_cancelled());
        Ok(())
    }

    #[test]
    fn cold_registration_rechecks_epoch_after_a_higher_owner_registers() -> TestResult {
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 4)?;
        let state = RunnerState::new(&cfg)?;
        assert_eq!(
            state.mcp_hub().check_or_advance_driver_epoch("dag-a", 1),
            Ok(())
        );

        let (higher_token, _higher_guard) =
            state.register_active_run_with_epoch("cold-ep2", Some("dag-a"), Some(2))?;
        assert_eq!(
            state
                .register_active_run_with_epoch("late-cold-ep1", Some("dag-a"), Some(1))
                .err(),
            Some(ActiveRunRegistrationError::StaleDriverEpoch {
                requested: 1,
                current: 2,
            })
        );
        assert!(!higher_token.is_cancelled());
        assert!(state.run_registry.lock().is_ok_and(|registry| {
            !registry.active_runs.contains_key("late-cold-ep1")
                && registry.active_runs.contains_key("cold-ep2")
        }));
        Ok(())
    }

    #[tokio::test]
    async fn protected_registration_rechecks_epoch_after_a_higher_owner_registers() -> TestResult {
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 4)?;
        let state = RunnerState::new(&cfg)?;
        assert_eq!(
            state.mcp_hub().check_or_advance_driver_epoch("dag-a", 1),
            Ok(())
        );

        let (higher_token, _higher_guard) = state
            .register_protected_run_async("protected-ep2", Some("dag-a"), Some(2))
            .await?;
        assert!(matches!(
            state
                .register_protected_run_async("late-protected-ep1", Some("dag-a"), Some(1))
                .await,
            Err(ProtectedRunRegistrationError::StaleDriverEpoch {
                requested: 1,
                current: 2,
            })
        ));
        assert!(!higher_token.is_cancelled());
        assert_eq!(
            state
                .protected_run_receipt_async("late-protected-ep1")
                .await
                .outcome,
            ProtectedRunOutcome::Unknown
        );
        assert!(state.run_registry.lock().is_ok_and(|registry| {
            !registry.active_runs.contains_key("late-protected-ep1")
                && !registry.protected_runs.contains_key("late-protected-ep1")
                && registry.active_runs.contains_key("protected-ep2")
        }));
        Ok(())
    }

    #[tokio::test]
    async fn protected_registration_rechecks_epoch_after_receipt_spill() -> TestResult {
        let state_dir = heterarchy_runner_core::TempIsolatedCwd::new("heterarchy-spill-epoch-")?;
        std::fs::set_permissions(state_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?
            .with_state_dir(state_dir.path().to_path_buf());
        let state = RunnerState::new(&cfg)?;

        for index in 0..MAX_PROTECTED_RUN_RECEIPTS {
            let run_id = format!("spill-epoch-{index}");
            let (_token, guard) = state
                .register_protected_run_async(&run_id, None, None)
                .await?;
            state
                .complete_protected_run(&test_response(&run_id, ProcessReclamationOutcome::Reaped));
            drop(guard);
        }

        assert_eq!(
            state.mcp_hub().check_or_advance_driver_epoch("dag-a", 1),
            Ok(())
        );
        let RegisterAttempt::NeedSpill(cand_id, cand_identity) =
            state.try_register_protected_run_step("late-protected-ep1", Some("dag-a"), Some(1))?
        else {
            return Err(
                std::io::Error::other("expected the full receipt registry to spill").into(),
            );
        };
        assert!(
            state
                .spill_candidate_async(cand_id, cand_identity)
                .await
                .is_ok()
        );

        let (higher_token, _higher_guard) = state
            .register_protected_run_async("protected-ep2", Some("dag-a"), Some(2))
            .await?;
        assert!(matches!(
            state.try_register_protected_run_step("late-protected-ep1", Some("dag-a"), Some(1)),
            Err(ProtectedRunRegistrationError::StaleDriverEpoch {
                requested: 1,
                current: 2,
            })
        ));
        assert!(!higher_token.is_cancelled());
        assert_eq!(
            state
                .protected_run_receipt_async("late-protected-ep1")
                .await
                .outcome,
            ProtectedRunOutcome::Unknown
        );
        assert!(state.run_registry.lock().is_ok_and(|registry| {
            !registry.active_runs.contains_key("late-protected-ep1")
                && !registry.protected_runs.contains_key("late-protected-ep1")
                && registry.active_runs.contains_key("protected-ep2")
        }));
        Ok(())
    }

    #[tokio::test]
    async fn warm_retained_protected_run_is_not_reported_as_reaped() -> TestResult {
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?;
        let state = RunnerState::new(&cfg)?;
        let (_token, guard) = state
            .register_protected_run_async("warm-protected", None, None)
            .await?;
        let mut response = test_response("warm-protected", ProcessReclamationOutcome::WarmRetained);
        response.execution_status = heterarchy_runner_core::ExecutionStatus::Completed;
        response.pid = Some(42);
        response.pgid = Some(42);
        response.boot_id = Some(state.boot_id().to_owned());
        response.process_start_time = Some("warm-session-process".to_owned());
        state.complete_protected_run(&response);
        drop(guard);

        let receipt = state.protected_run_receipt_async("warm-protected").await;
        assert_eq!(receipt.outcome, ProtectedRunOutcome::Pending);
        assert!(receipt.process_identity.is_some());
        assert_eq!(
            state
                .register_protected_run_async("warm-protected", None, None)
                .await
                .err(),
            Some(ProtectedRunRegistrationError::Duplicate)
        );
        Ok(())
    }

    #[tokio::test]
    async fn reaped_warm_ledger_key_reconciles_receipts_before_or_after_completion() -> TestResult {
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 4)?;
        let state = RunnerState::new(&cfg)?;
        let ownership = ProcessOwnershipIdentity {
            pid: 42,
            pgid: 42,
            boot_id: state.boot_id().to_owned(),
            start_time: "exited-immediately".to_owned(),
        };

        let (_first_token, first_guard) = state
            .register_protected_run_async("warm-reconcile-first", None, None)
            .await?;
        let mut first = test_response(
            "warm-reconcile-first",
            ProcessReclamationOutcome::WarmRetained,
        );
        first.execution_status = heterarchy_runner_core::ExecutionStatus::Completed;
        first.pid = Some(ownership.pid);
        first.pgid = Some(ownership.pgid);
        first.boot_id = Some(ownership.boot_id.clone());
        first.process_start_time = Some(ownership.start_time.clone());
        state.complete_protected_run(&first);
        assert_eq!(
            state
                .protected_run_receipt_async("warm-reconcile-first")
                .await
                .outcome,
            ProtectedRunOutcome::Pending
        );
        state
            .apply_warm_ledger_event(WarmLedgerEvent::WarmSessionTurnRetained {
                run_id: "warm-reconcile-first".to_owned(),
                ledger_key: "warm-process-first".to_owned(),
                ownership: ownership.clone(),
            })
            .await;
        state
            .apply_warm_ledger_event(WarmLedgerEvent::WarmSessionReaped {
                ledger_key: "warm-process-first".to_owned(),
                ownership: ownership.clone(),
            })
            .await;
        assert_eq!(
            state
                .protected_run_receipt_async("warm-reconcile-first")
                .await
                .outcome,
            ProtectedRunOutcome::Reaped
        );

        let (_second_token, second_guard) = state
            .register_protected_run_async("warm-reconcile-second", None, None)
            .await?;
        state
            .apply_warm_ledger_event(WarmLedgerEvent::WarmSessionReaped {
                ledger_key: "warm-process-second".to_owned(),
                ownership: ownership.clone(),
            })
            .await;
        state
            .apply_warm_ledger_event(WarmLedgerEvent::WarmSessionTurnRetained {
                run_id: "warm-reconcile-second".to_owned(),
                ledger_key: "warm-process-second".to_owned(),
                ownership: ownership.clone(),
            })
            .await;

        let mut second = test_response(
            "warm-reconcile-second",
            ProcessReclamationOutcome::WarmRetained,
        );
        second.execution_status = heterarchy_runner_core::ExecutionStatus::Completed;
        second.pid = Some(ownership.pid);
        second.pgid = Some(ownership.pgid);
        second.boot_id = Some(ownership.boot_id.clone());
        second.process_start_time = Some(ownership.start_time.clone());
        state.complete_protected_run(&second);
        assert_eq!(
            state
                .protected_run_receipt_async("warm-reconcile-second")
                .await
                .outcome,
            ProtectedRunOutcome::Reaped
        );
        assert_eq!(
            second.process_reclamation,
            ProcessReclamationOutcome::WarmRetained
        );
        assert_eq!(
            second.execution_status,
            heterarchy_runner_core::ExecutionStatus::Completed
        );

        drop(first_guard);
        drop(second_guard);
        Ok(())
    }

    #[tokio::test]
    async fn reaped_warm_ledger_key_does_not_match_reused_pid() -> TestResult {
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?;
        let state = RunnerState::new(&cfg)?;
        let ownership = ProcessOwnershipIdentity {
            pid: 42,
            pgid: 42,
            boot_id: state.boot_id().to_owned(),
            start_time: "exited-immediately".to_owned(),
        };
        let (_token, guard) = state
            .register_protected_run_async("warm-reconcile-reused-pid", None, None)
            .await?;
        let mut response = test_response(
            "warm-reconcile-reused-pid",
            ProcessReclamationOutcome::WarmRetained,
        );
        response.execution_status = heterarchy_runner_core::ExecutionStatus::Completed;
        response.pid = Some(ownership.pid);
        response.pgid = Some(ownership.pgid);
        response.boot_id = Some(ownership.boot_id.clone());
        response.process_start_time = Some(ownership.start_time.clone());
        state.complete_protected_run(&response);
        state
            .apply_warm_ledger_event(WarmLedgerEvent::WarmSessionTurnRetained {
                run_id: "warm-reconcile-reused-pid".to_owned(),
                ledger_key: "warm-process-new".to_owned(),
                ownership: ownership.clone(),
            })
            .await;
        state
            .apply_warm_ledger_event(WarmLedgerEvent::WarmSessionReaped {
                ledger_key: "warm-process-old".to_owned(),
                ownership,
            })
            .await;

        assert_eq!(
            state
                .protected_run_receipt_async("warm-reconcile-reused-pid")
                .await
                .outcome,
            ProtectedRunOutcome::Pending
        );
        drop(guard);
        Ok(())
    }

    #[test]
    fn warm_receipt_drain_pressure_has_hysteresis_and_reaped_entries_spill() {
        let mut registry = RunRegistry::default();
        let ownership = ProcessOwnershipIdentity {
            pid: 42,
            pgid: 42,
            boot_id: "boot-a".to_owned(),
            start_time: "start-a".to_owned(),
        };
        let process_identity = protected_process_identity_from_ownership(&ownership);
        for index in 0..WARM_REAP_DRAIN_THRESHOLD {
            registry.protected_runs.insert(
                format!("warm-pressure-{index}"),
                ProtectedRunEntry {
                    outcome: ProtectedRunOutcome::Pending,
                    reclamation: Some(ProcessReclamationOutcome::WarmRetained),
                    cancel_token: None,
                    process_identity: Some(process_identity.clone()),
                    warm_process_ledger_key: Some("warm-process-pressure".to_owned()),
                    warm_process_identity: Some(ownership.clone()),
                    spilling: false,
                },
            );
        }
        assert!(registry.should_drain_idle_warm_sessions());
        assert!(!registry.should_drain_idle_warm_sessions());

        for index in 0..WARM_REAP_DRAIN_RETRY_STEP {
            let run_id = format!("warm-pressure-extra-{index}");
            registry.protected_runs.insert(
                run_id,
                ProtectedRunEntry {
                    outcome: ProtectedRunOutcome::Pending,
                    reclamation: Some(ProcessReclamationOutcome::WarmRetained),
                    cancel_token: None,
                    process_identity: Some(process_identity.clone()),
                    warm_process_ledger_key: Some("warm-process-pressure".to_owned()),
                    warm_process_identity: Some(ownership.clone()),
                    spilling: false,
                },
            );
        }
        assert!(registry.should_drain_idle_warm_sessions());

        let retained_count = registry.protected_runs.len();
        assert_eq!(
            registry.reconcile_reaped_warm_process("warm-process-pressure", &ownership),
            retained_count
        );
        assert_eq!(registry.protected_runs.len(), retained_count);
        assert_eq!(registry.pending_warm_retained_receipts(), 0);
        assert!(!registry.should_drain_idle_warm_sessions());
        assert!(registry.select_reaped_spill_candidate().is_some());
    }

    #[tokio::test]
    async fn protected_pre_cancel_receipt_is_permanent_and_capacity_fails_closed() -> TestResult {
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?;
        let state = RunnerState::new(&cfg)?;

        let first = state
            .cancel_or_fence_protected_run_async("fenced-run")
            .await;
        assert_eq!(first.outcome, ProtectedRunOutcome::NoDispatch);
        assert_eq!(
            state
                .register_protected_run_async("fenced-run", None, None)
                .await
                .err(),
            Some(ProtectedRunRegistrationError::PreCancelled)
        );

        for index in 0..(MAX_PROTECTED_RUN_RECEIPTS - 1) {
            let run_id = format!("fill-{index}");
            assert_eq!(
                state
                    .cancel_or_fence_protected_run_async(&run_id)
                    .await
                    .outcome,
                ProtectedRunOutcome::NoDispatch
            );
        }

        assert_eq!(
            state
                .protected_run_receipt_async("fenced-run")
                .await
                .outcome,
            ProtectedRunOutcome::NoDispatch
        );
        assert_eq!(
            state
                .register_protected_run_async("fenced-run", None, None)
                .await
                .err(),
            Some(ProtectedRunRegistrationError::PreCancelled)
        );
        assert_eq!(
            state
                .cancel_or_fence_protected_run_async("capacity-exhausted")
                .await
                .outcome,
            ProtectedRunOutcome::Unknown
        );
        assert_eq!(
            state
                .register_protected_run_async("capacity-exhausted", None, None)
                .await
                .err(),
            Some(ProtectedRunRegistrationError::Capacity)
        );
        Ok(())
    }

    #[tokio::test]
    async fn protected_completion_distinguishes_no_dispatch_reaped_and_unconfirmed() -> TestResult {
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?;
        let state = RunnerState::new(&cfg)?;
        let (token, guard) = state
            .register_protected_run_async("protected-1", None, None)
            .await?;
        assert!(!token.is_cancelled());
        assert!(!state.cancel_run("protected-1"));
        assert!(!token.is_cancelled());
        assert_eq!(
            state
                .cancel_or_fence_protected_run_async("protected-1")
                .await
                .outcome,
            ProtectedRunOutcome::Pending
        );
        assert!(token.is_cancelled());

        let mut response = test_response("protected-1", ProcessReclamationOutcome::NotStarted);
        state.complete_protected_run(&response);
        assert_eq!(
            state
                .protected_run_receipt_async("protected-1")
                .await
                .outcome,
            ProtectedRunOutcome::NoDispatch
        );
        drop(guard);

        let (token, guard) = state
            .register_protected_run_async("protected-2", None, None)
            .await?;
        assert!(!token.is_cancelled());
        response = test_response("protected-2", ProcessReclamationOutcome::Unconfirmed);
        state.complete_protected_run(&response);
        assert_eq!(
            state
                .protected_run_receipt_async("protected-2")
                .await
                .outcome,
            ProtectedRunOutcome::Pending
        );
        drop(guard);

        let (token, guard) = state
            .register_protected_run_async("protected-3", None, None)
            .await?;
        assert!(!token.is_cancelled());
        response = test_response("protected-3", ProcessReclamationOutcome::Reaped);
        response.pid = Some(10);
        response.pgid = Some(10);
        response.boot_id = Some(state.boot_id().to_owned());
        response.process_start_time = Some("verified-start".to_owned());
        state.complete_protected_run(&response);
        let receipt = state.protected_run_receipt_async("protected-3").await;
        assert_eq!(receipt.outcome, ProtectedRunOutcome::Reaped);
        assert_eq!(receipt.process_identity.as_ref().map(|id| id.pid), Some(10));
        drop(guard);
        Ok(())
    }

    #[tokio::test]
    async fn reaped_protected_receipts_spill_to_disk_beyond_5000_runs_while_preserving_fences()
    -> TestResult {
        let state_dir = heterarchy_runner_core::TempIsolatedCwd::new("heterarchy-receipt-spill-")?;
        std::fs::set_permissions(state_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?
            .with_state_dir(state_dir.path().to_path_buf());
        let state = RunnerState::new(&cfg)?;

        // Pin one permanent NoDispatch fence before running > 5,000 sequential Reaped runs.
        assert_eq!(
            state
                .cancel_or_fence_protected_run_async("pinned-fence")
                .await
                .outcome,
            ProtectedRunOutcome::NoDispatch
        );

        let total_runs = MAX_PROTECTED_RUN_RECEIPTS + 950;
        for index in 0..total_runs {
            let run_id = format!("seq-reaped-{index}");
            let (_tok, guard) = state
                .register_protected_run_async(&run_id, None, None)
                .await?;
            let mut resp = test_response(&run_id, ProcessReclamationOutcome::Reaped);
            let pid = u32::try_from(10_000 + index)?;
            resp.pid = Some(pid);
            resp.pgid = Some(pid);
            resp.boot_id = Some(state.boot_id().to_owned());
            resp.process_start_time = Some(format!("start-{index}"));
            state.complete_protected_run(&resp);
            drop(guard);
        }

        // Verify in-memory map stayed strictly bounded and journal file exists on disk.
        let in_memory_count = state
            .run_registry
            .lock()
            .map_err(|_| "lock poisoned")?
            .protected_runs
            .len();
        assert!(in_memory_count <= MAX_PROTECTED_RUN_RECEIPTS);
        let journal_path = state_dir.path().join(format!(
            "protected_receipts_{}.jsonl",
            state.runner_instance_id()
        ));
        assert!(journal_path.is_file());

        // Oldest spilled Reaped receipt is still readable with its full OS identity and blocks duplicates.
        let oldest = state.protected_run_receipt_async("seq-reaped-0").await;
        assert_eq!(oldest.outcome, ProtectedRunOutcome::Reaped);
        assert_eq!(
            oldest.process_identity.as_ref().map(|id| id.pid),
            Some(10_000)
        );
        assert_eq!(
            oldest
                .process_identity
                .as_ref()
                .map(|id| id.process_start_time.as_str()),
            Some("start-0")
        );
        assert_eq!(
            state
                .register_protected_run_async("seq-reaped-0", None, None)
                .await
                .err(),
            Some(ProtectedRunRegistrationError::Duplicate)
        );
        assert_eq!(
            state
                .cancel_or_fence_protected_run_async("seq-reaped-0")
                .await
                .outcome,
            ProtectedRunOutcome::Reaped
        );

        // Pinned NoDispatch fence was never evicted.
        assert_eq!(
            state
                .protected_run_receipt_async("pinned-fence")
                .await
                .outcome,
            ProtectedRunOutcome::NoDispatch
        );
        assert_eq!(
            state
                .register_protected_run_async("pinned-fence", None, None)
                .await
                .err(),
            Some(ProtectedRunRegistrationError::PreCancelled)
        );
        Ok(())
    }

    #[tokio::test]
    async fn cancelling_async_protected_registration_during_file_spill_does_not_leak_slots()
    -> TestResult {
        let state_dir = heterarchy_runner_core::TempIsolatedCwd::new("heterarchy-spill-cancel-")?;
        std::fs::set_permissions(state_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?
            .with_state_dir(state_dir.path().to_path_buf());
        let state = RunnerState::new(&cfg)?;

        for index in 0..MAX_PROTECTED_RUN_RECEIPTS {
            let run_id = format!("fill-reaped-{index}");
            let (_tok, guard) = state
                .register_protected_run_async(&run_id, None, None)
                .await?;
            let resp = test_response(&run_id, ProcessReclamationOutcome::Reaped);
            state.complete_protected_run(&resp);
            drop(guard);
        }

        // Hold `receipt_spill` on a dedicated OS thread so the spawned
        // `spawn_blocking` spill deterministically parks mid-flight while we
        // abort the awaiting async caller future (no MutexGuard across `.await`).
        let spill_lock = Arc::clone(&state.receipt_spill);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            if let Ok(_guard) = spill_lock.lock() {
                let _ = locked_tx.send(());
                let _ = release_rx.recv();
            }
        });
        locked_rx.recv()?;

        let state_clone = state.clone();
        let caller = tokio::spawn(async move {
            let _ = state_clone
                .register_protected_run_async("cancelled-caller-run", None, None)
                .await;
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let has_spilling = state
                    .run_registry
                    .lock()
                    .is_ok_and(|reg| reg.protected_runs.values().any(|e| e.spilling));
                if has_spilling {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        caller.abort();
        let _ = caller.await;
        let _ = release_tx.send(());
        let _ = holder.join();

        // Wait for the in-flight `spawn_blocking` spill commit to settle and verify
        // zero entries remain stuck with `spilling = true`.
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let (stuck, spilled) = state.run_registry.lock().map_or((1, 0), |reg| {
                    let stuck = reg.protected_runs.values().filter(|e| e.spilling).count();
                    (stuck, reg.spilled_reaped.len())
                });
                if stuck == 0 && spilled >= 1 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;

        let (_tok, guard) = state
            .register_protected_run_async("after-cancelled-spill", None, None)
            .await?;
        drop(guard);
        Ok(())
    }

    fn write_prior_reaped_receipt_journal(
        state_dir: &RuntimeStateDir,
        instance_id: &str,
        count: usize,
    ) -> TestResult {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let path = state_dir.receipt_journal_path(instance_id);
        let mut bytes = Vec::new();
        for index in 0..count {
            let run_id = format!("prior-reaped-{index}");
            let mut record = serde_json::to_vec(&serde_json::json!({
                "run_id": run_id,
                "process_identity": null,
                "outcome": "reaped"
            }))?;
            record.push(b'\n');
            bytes.extend_from_slice(&record);
        }
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    }

    fn add_reaped_test_entry(registry: &mut RunRegistry, run_id: &str) {
        registry.protected_runs.insert(
            run_id.to_owned(),
            ProtectedRunEntry {
                outcome: ProtectedRunOutcome::Reaped,
                reclamation: Some(ProcessReclamationOutcome::Reaped),
                cancel_token: None,
                process_identity: None,
                warm_process_ledger_key: None,
                warm_process_identity: None,
                spilling: false,
            },
        );
        registry.reaped_fifo.push_back(run_id.to_owned());
    }

    async fn spill_next_reaped_test_entry(state: &RunnerState, expected_id: &str) -> TestResult {
        let candidate = state
            .run_registry
            .lock()
            .map_err(|_| "receipt registry poisoned")?
            .select_reaped_spill_candidate();
        let Some((run_id, identity)) = candidate else {
            return Err("available receipt spill slot was not returned".into());
        };
        assert_eq!(run_id, expected_id);
        state
            .spill_candidate_async(run_id, identity)
            .await
            .map_err(|()| "bounded receipt spill failed")?;
        Ok(())
    }

    #[tokio::test]
    async fn receipt_recovery_keeps_prior_runs_unknown_across_bounded_restarts() -> TestResult {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = heterarchy_runner_core::TempIsolatedCwd::new("heterarchy-receipt-recovery-")?;
        let state_dir = temp.path().join("runner-state");
        let prepared = RuntimeStateDir::prepare(&state_dir)?;
        let prior_instance_id = Uuid::new_v4().to_string();
        let prior_count = crate::persistence::MAX_RECOVERED_UNKNOWN_RECEIPTS - 2;
        write_prior_reaped_receipt_journal(&prepared, &prior_instance_id, prior_count)?;

        let config = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?
            .with_state_dir(state_dir.clone());
        let first_restart = RunnerState::new(&config)?;
        assert_eq!(
            first_restart
                .protected_run_receipt_async("prior-reaped-0")
                .await
                .outcome,
            ProtectedRunOutcome::Unknown
        );
        assert_eq!(
            first_restart
                .register_protected_run_async("prior-reaped-0", None, None)
                .await
                .err(),
            Some(ProtectedRunRegistrationError::Duplicate)
        );

        {
            let mut registry = first_restart
                .run_registry
                .lock()
                .map_err(|_| "receipt registry poisoned")?;
            assert_eq!(registry.recovered_unknown.len(), prior_count);
            for run_id in ["current-reaped-1", "current-reaped-2", "current-reaped-3"] {
                add_reaped_test_entry(&mut registry, run_id);
            }
        }
        spill_next_reaped_test_entry(&first_restart, "current-reaped-1").await?;
        spill_next_reaped_test_entry(&first_restart, "current-reaped-2").await?;
        assert!(
            first_restart
                .run_registry
                .lock()
                .map_err(|_| "receipt registry poisoned")?
                .select_reaped_spill_candidate()
                .is_none()
        );

        let current_instance_id = first_restart.runner_instance_id().to_owned();
        let current_journal =
            state_dir.join(format!("protected_receipts_{current_instance_id}.jsonl"));
        assert_eq!(
            std::fs::metadata(&current_journal)?.permissions().mode() & 0o777,
            0o600
        );
        drop(first_restart);

        let second_restart = RunnerState::new(&config)?;
        {
            let registry = second_restart
                .run_registry
                .lock()
                .map_err(|_| "receipt registry poisoned")?;
            assert!(!registry.receipt_recovery_blocked);
            assert_eq!(
                registry.recovered_unknown.len(),
                crate::persistence::MAX_RECOVERED_UNKNOWN_RECEIPTS
            );
        }
        for run_id in ["prior-reaped-0", "current-reaped-1", "current-reaped-2"] {
            assert_eq!(
                second_restart
                    .protected_run_receipt_async(run_id)
                    .await
                    .outcome,
                ProtectedRunOutcome::Unknown
            );
            assert_eq!(
                second_restart
                    .register_protected_run_async(run_id, None, None)
                    .await
                    .err(),
                Some(ProtectedRunRegistrationError::Duplicate)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn corrupt_previous_receipt_journal_blocks_protected_admission_but_keeps_reads_available()
    -> TestResult {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let temp = heterarchy_runner_core::TempIsolatedCwd::new("heterarchy-receipt-corrupt-")?;
        let state_dir = temp.path().join("runner-state");
        let prepared = RuntimeStateDir::prepare(&state_dir)?;
        let prior_instance_id = Uuid::new_v4().to_string();
        let journal = prepared.receipt_journal_path(&prior_instance_id);
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&journal)?;
        file.write_all(b"{not-json}\n")?;
        file.sync_all()?;
        drop(file);

        let config = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?
            .with_state_dir(state_dir);
        let state = RunnerState::new(&config)?;
        assert!(journal.is_file());
        assert_eq!(
            state
                .protected_run_receipt_async("unrelated-read")
                .await
                .outcome,
            ProtectedRunOutcome::Unknown
        );
        assert_eq!(
            state
                .register_protected_run_async("blocked-protected-run", None, None)
                .await
                .err(),
            Some(ProtectedRunRegistrationError::Capacity)
        );
        assert_eq!(
            state
                .cancel_or_fence_protected_run_async("blocked-fence")
                .await
                .outcome,
            ProtectedRunOutcome::Unknown
        );
        Ok(())
    }

    fn test_response(
        run_id: &str,
        process_reclamation: ProcessReclamationOutcome,
    ) -> CliRunResponse {
        CliRunResponse {
            run_id: run_id.to_owned(),
            provider: heterarchy_runner_core::CliProvider::Codex,
            model_id: "test-model".to_owned(),
            effect: "high".to_owned(),
            workspace_bound: false,
            execution_status: heterarchy_runner_core::ExecutionStatus::Failed,
            process_reclamation,
            error_code: None,
            rate_limit: None,
            diagnostic: None,
            exit_code: None,
            reply: None,
            reasoning_summary: None,
            usage_receipt: None,
            events: Vec::new(),
            pid: None,
            pgid: None,
            boot_id: None,
            process_start_time: None,
            stdout_truncated: false,
            stderr_truncated: false,
            latency_ms: 0,
            provider_session_id: None,
            warm_hit: false,
            session_trace: None,
        }
    }
}
