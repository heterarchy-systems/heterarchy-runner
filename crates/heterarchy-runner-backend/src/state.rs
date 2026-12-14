//! Shared daemon configuration, concurrency semaphore, active run cancellation
//! registry, spilled protected-run receipts, local state persistence, boot-time
//! orphan sweep, SSE replay hub, and graceful shutdown coordination.

use std::collections::{BTreeMap, HashMap, VecDeque};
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
    WarmSessionPool, WarmSessionPoolConfig, current_system_boot_id, sweep_orphaned_process_group,
};
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use uuid::Uuid;

use crate::mcp_hub::{McpHubRuntimeContext, RunnerMcpHub, format_bridge_url};
use crate::persistence::{
    ActiveProcessLedgerEntry, BootSweepReport, ProtectedReceiptSpillStore, RuntimeStateDir,
    SpillHandle,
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

/// Error returned when a `run_id` is already active in [`RunnerState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("run_id is already active")]
pub struct DuplicateRunIdError;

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
}

#[derive(Debug)]
struct ProtectedRunEntry {
    outcome: ProtectedRunOutcome,
    cancel_token: Option<CancellationToken>,
    process_identity: Option<ProtectedProcessIdentity>,
    spilling: bool,
}

#[derive(Debug, Default)]
struct RunRegistry {
    active_runs: HashMap<String, CancellationToken>,
    protected_runs: HashMap<String, ProtectedRunEntry>,
    reaped_fifo: VecDeque<String>,
    spilled_reaped: HashMap<String, SpillHandle>,
}

impl RunRegistry {
    fn select_reaped_spill_candidate(
        &mut self,
    ) -> Option<(String, Option<ProtectedProcessIdentity>)> {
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
    Reserved((CancellationToken, ActiveRunGuard)),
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

        let (state_dir, persisted_config, boot_sweep_report, surviving_ledger, spill_store) =
            if let Some(dir) = config.state_dir.as_deref() {
                let prepared = RuntimeStateDir::prepare(dir)?;
                prepared.cleanup_stale_receipt_journals(&runner_instance_id);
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
                let journal_path = prepared.receipt_journal_path(&runner_instance_id);
                (
                    Some(Arc::new(prepared)),
                    restored_cfg,
                    report,
                    survivor_map,
                    ProtectedReceiptSpillStore::file(journal_path),
                )
            } else {
                (
                    None,
                    CliConfig::default(),
                    BootSweepReport::default(),
                    BTreeMap::new(),
                    ProtectedReceiptSpillStore::in_memory(),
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
            run_registry: Arc::new(Mutex::new(RunRegistry::default())),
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
                        let drained_keys = state.warm_sessions.drain_expired(grace).await;
                        for key in drained_keys {
                            state.remove_active_process_async(&key).await;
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

    /// Register a `run_id` in the active cancellation registry.
    ///
    /// # Errors
    /// Returns [`DuplicateRunIdError`] if `run_id` is already active or protected.
    pub fn register_active_run(
        &self,
        run_id: &str,
    ) -> Result<(CancellationToken, ActiveRunGuard), DuplicateRunIdError> {
        let token = self.shutdown_token.child_token();
        let mut registry = self
            .run_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if registry.active_runs.contains_key(run_id)
            || registry.protected_runs.contains_key(run_id)
            || registry.spilled_reaped.contains_key(run_id)
        {
            return Err(DuplicateRunIdError);
        }
        registry
            .active_runs
            .insert(run_id.to_owned(), token.clone());
        Ok((
            token,
            ActiveRunGuard {
                run_id: run_id.to_owned(),
                registry: Arc::clone(&self.run_registry),
            },
        ))
    }

    /// Atomically reserve a protected run ID and its terminal receipt slot.
    ///
    /// `Pending` entries and `NoDispatch` tombstones are pinned in memory and
    /// never evicted. Terminal `Reaped` receipts beyond the in-memory window
    /// spill atomically to the durable receipt store without weakening fencing.
    ///
    /// # Errors
    /// Returns a typed error for duplicate, pre-cancelled, full (all slots
    /// occupied by `Pending`/`NoDispatch` or spill I/O failure), or unavailable
    /// registry state.
    pub fn register_protected_run(
        &self,
        run_id: &str,
    ) -> Result<(CancellationToken, ActiveRunGuard), ProtectedRunRegistrationError> {
        validate_run_id(run_id).map_err(|_| ProtectedRunRegistrationError::InvalidRunId)?;
        for _ in 0..MAX_SPILL_RETRY_ATTEMPTS {
            match self.try_register_protected_run_step(run_id)? {
                RegisterAttempt::Reserved(reserved) => return Ok(reserved),
                RegisterAttempt::NeedSpill(cand_id, cand_identity) => {
                    self.spill_candidate_blocking(cand_id, cand_identity.as_ref())
                        .map_err(|()| ProtectedRunRegistrationError::Capacity)?;
                }
            }
        }
        Err(ProtectedRunRegistrationError::Capacity)
    }

    /// Async wrapper over [`Self::register_protected_run`] that offloads
    /// file-backed `Reaped` receipt spills to `tokio::task::spawn_blocking`.
    ///
    /// # Errors
    /// Returns [`ProtectedRunRegistrationError`] under the same fail-closed contract.
    pub async fn register_protected_run_async(
        &self,
        run_id: &str,
    ) -> Result<(CancellationToken, ActiveRunGuard), ProtectedRunRegistrationError> {
        validate_run_id(run_id).map_err(|_| ProtectedRunRegistrationError::InvalidRunId)?;
        for _ in 0..MAX_SPILL_RETRY_ATTEMPTS {
            match self.try_register_protected_run_step(run_id)? {
                RegisterAttempt::Reserved(reserved) => return Ok(reserved),
                RegisterAttempt::NeedSpill(cand_id, cand_identity) => {
                    self.spill_candidate_async(cand_id, cand_identity)
                        .await
                        .map_err(|()| ProtectedRunRegistrationError::Capacity)?;
                }
            }
        }
        Err(ProtectedRunRegistrationError::Capacity)
    }

    fn try_register_protected_run_step(
        &self,
        run_id: &str,
    ) -> Result<RegisterAttempt, ProtectedRunRegistrationError> {
        let token = self.shutdown_token.child_token();
        let mut registry = self
            .run_registry
            .lock()
            .map_err(|_| ProtectedRunRegistrationError::RegistryUnavailable)?;

        if registry.active_runs.contains_key(run_id) || registry.spilled_reaped.contains_key(run_id)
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

        registry
            .active_runs
            .insert(run_id.to_owned(), token.clone());
        registry.protected_runs.insert(
            run_id.to_owned(),
            ProtectedRunEntry {
                outcome: ProtectedRunOutcome::Pending,
                cancel_token: Some(token.clone()),
                process_identity: None,
                spilling: false,
            },
        );
        Ok(RegisterAttempt::Reserved((
            token,
            ActiveRunGuard {
                run_id: run_id.to_owned(),
                registry: Arc::clone(&self.run_registry),
            },
        )))
    }

    /// Record the settled process result for a previously registered run.
    /// An unconfirmed result intentionally remains `Pending`.
    pub fn complete_protected_run(&self, response: &CliRunResponse) {
        let Ok(mut registry) = self.run_registry.lock() else {
            return;
        };
        let Some(entry) = registry.protected_runs.get_mut(&response.run_id) else {
            return;
        };

        entry.process_identity = protected_process_identity(response);
        entry.cancel_token = None;
        entry.outcome = match response.process_reclamation {
            ProcessReclamationOutcome::NotStarted => ProtectedRunOutcome::NoDispatch,
            ProcessReclamationOutcome::Reaped | ProcessReclamationOutcome::WarmRetained => {
                ProtectedRunOutcome::Reaped
            }
            ProcessReclamationOutcome::Unconfirmed => ProtectedRunOutcome::Pending,
        };
        if entry.outcome == ProtectedRunOutcome::Reaped {
            registry.reaped_fifo.push_back(response.run_id.clone());
        }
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
        }
    }

    /// Cancel an attempt or permanently fence a not-yet-registered run ID.
    /// A positive `NoDispatch` tombstone is never evicted.
    #[must_use]
    pub fn cancel_or_fence_protected_run(&self, run_id: &str) -> ProtectedRunReceipt {
        if validate_run_id(run_id).is_err() {
            return self.unknown_protected_receipt(run_id);
        }
        for _ in 0..MAX_SPILL_RETRY_ATTEMPTS {
            match self.try_cancel_or_fence_step(run_id) {
                FenceAttempt::Immediate(receipt) => return receipt,
                FenceAttempt::ReadSpilled(handle) => {
                    return self.read_spilled_receipt_blocking(run_id, handle);
                }
                FenceAttempt::NeedSpill(cand_id, cand_identity) => {
                    if self
                        .spill_candidate_blocking(cand_id, cand_identity.as_ref())
                        .is_err()
                    {
                        return self.unknown_protected_receipt(run_id);
                    }
                }
            }
        }
        self.unknown_protected_receipt(run_id)
    }

    /// Async wrapper over [`Self::cancel_or_fence_protected_run`] offloading
    /// file-backed spill I/O to `tokio::task::spawn_blocking`.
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
                cancel_token: None,
                process_identity: None,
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

    /// Read retained evidence without mutating the registry.
    #[must_use]
    pub fn protected_run_receipt(&self, run_id: &str) -> ProtectedRunReceipt {
        if validate_run_id(run_id).is_err() {
            return self.unknown_protected_receipt(run_id);
        }
        match self.lookup_protected_receipt(run_id) {
            ReceiptLookup::Immediate(receipt) => receipt,
            ReceiptLookup::ReadSpilled(handle) => {
                self.read_spilled_receipt_blocking(run_id, handle)
            }
        }
    }

    /// Async wrapper over [`Self::protected_run_receipt`] offloading file-backed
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

    fn spill_candidate_blocking(
        &self,
        cand_id: String,
        cand_identity: Option<&ProtectedProcessIdentity>,
    ) -> Result<(), ()> {
        execute_spill_and_commit(
            &self.receipt_spill,
            &self.run_registry,
            cand_id,
            cand_identity,
        )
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

    fn read_spilled_receipt_blocking(
        &self,
        run_id: &str,
        handle: SpillHandle,
    ) -> ProtectedRunReceipt {
        let Ok(mut store) = self.receipt_spill.lock() else {
            return self.unknown_protected_receipt(run_id);
        };
        match store.read(handle) {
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
                registry.active_runs.get(run_id).cloned()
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
        let drained_keys = self.warm_sessions.shutdown(grace).await;
        for key in drained_keys {
            self.remove_active_process_async(&key).await;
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

fn protected_process_identity(response: &CliRunResponse) -> Option<ProtectedProcessIdentity> {
    Some(ProtectedProcessIdentity {
        pid: response.pid?,
        pgid: response.pgid?,
        boot_id: response.boot_id.clone()?,
        process_start_time: response.process_start_time.clone()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
            Some(DuplicateRunIdError)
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
    fn protected_pre_cancel_receipt_is_permanent_and_capacity_fails_closed() -> TestResult {
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?;
        let state = RunnerState::new(&cfg)?;

        let first = state.cancel_or_fence_protected_run("fenced-run");
        assert_eq!(first.outcome, ProtectedRunOutcome::NoDispatch);
        assert_eq!(
            state.register_protected_run("fenced-run").err(),
            Some(ProtectedRunRegistrationError::PreCancelled)
        );

        for index in 0..(MAX_PROTECTED_RUN_RECEIPTS - 1) {
            let run_id = format!("fill-{index}");
            assert_eq!(
                state.cancel_or_fence_protected_run(&run_id).outcome,
                ProtectedRunOutcome::NoDispatch
            );
        }

        assert_eq!(
            state.protected_run_receipt("fenced-run").outcome,
            ProtectedRunOutcome::NoDispatch
        );
        assert_eq!(
            state.register_protected_run("fenced-run").err(),
            Some(ProtectedRunRegistrationError::PreCancelled)
        );
        assert_eq!(
            state
                .cancel_or_fence_protected_run("capacity-exhausted")
                .outcome,
            ProtectedRunOutcome::Unknown
        );
        assert_eq!(
            state.register_protected_run("capacity-exhausted").err(),
            Some(ProtectedRunRegistrationError::Capacity)
        );
        Ok(())
    }

    #[test]
    fn protected_completion_distinguishes_no_dispatch_reaped_and_unconfirmed() -> TestResult {
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?;
        let state = RunnerState::new(&cfg)?;
        let (token, guard) = state.register_protected_run("protected-1")?;
        assert!(!token.is_cancelled());
        assert!(!state.cancel_run("protected-1"));
        assert!(!token.is_cancelled());
        assert_eq!(
            state.cancel_or_fence_protected_run("protected-1").outcome,
            ProtectedRunOutcome::Pending
        );
        assert!(token.is_cancelled());

        let mut response = test_response("protected-1", ProcessReclamationOutcome::NotStarted);
        state.complete_protected_run(&response);
        assert_eq!(
            state.protected_run_receipt("protected-1").outcome,
            ProtectedRunOutcome::NoDispatch
        );
        drop(guard);

        let (token, guard) = state.register_protected_run("protected-2")?;
        assert!(!token.is_cancelled());
        response = test_response("protected-2", ProcessReclamationOutcome::Unconfirmed);
        state.complete_protected_run(&response);
        assert_eq!(
            state.protected_run_receipt("protected-2").outcome,
            ProtectedRunOutcome::Pending
        );
        drop(guard);

        let (token, guard) = state.register_protected_run("protected-3")?;
        assert!(!token.is_cancelled());
        response = test_response("protected-3", ProcessReclamationOutcome::Reaped);
        response.pid = Some(10);
        response.pgid = Some(10);
        response.boot_id = Some(state.boot_id().to_owned());
        response.process_start_time = Some("verified-start".to_owned());
        state.complete_protected_run(&response);
        let receipt = state.protected_run_receipt("protected-3");
        assert_eq!(receipt.outcome, ProtectedRunOutcome::Reaped);
        assert_eq!(receipt.process_identity.as_ref().map(|id| id.pid), Some(10));
        drop(guard);
        Ok(())
    }

    #[test]
    fn reaped_protected_receipts_spill_to_disk_beyond_5000_runs_while_preserving_fences()
    -> TestResult {
        let state_dir = heterarchy_runner_core::TempIsolatedCwd::new("heterarchy-receipt-spill-")?;
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?
            .with_state_dir(state_dir.path().to_path_buf());
        let state = RunnerState::new(&cfg)?;

        // Pin one permanent NoDispatch fence before running > 5,000 sequential Reaped runs.
        assert_eq!(
            state.cancel_or_fence_protected_run("pinned-fence").outcome,
            ProtectedRunOutcome::NoDispatch
        );

        let total_runs = MAX_PROTECTED_RUN_RECEIPTS + 950;
        for index in 0..total_runs {
            let run_id = format!("seq-reaped-{index}");
            let (_tok, guard) = state.register_protected_run(&run_id)?;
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
        let oldest = state.protected_run_receipt("seq-reaped-0");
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
            state.register_protected_run("seq-reaped-0").err(),
            Some(ProtectedRunRegistrationError::Duplicate)
        );
        assert_eq!(
            state.cancel_or_fence_protected_run("seq-reaped-0").outcome,
            ProtectedRunOutcome::Reaped
        );

        // Pinned NoDispatch fence was never evicted.
        assert_eq!(
            state.protected_run_receipt("pinned-fence").outcome,
            ProtectedRunOutcome::NoDispatch
        );
        assert_eq!(
            state.register_protected_run("pinned-fence").err(),
            Some(ProtectedRunRegistrationError::PreCancelled)
        );
        Ok(())
    }

    #[tokio::test]
    async fn cancelling_async_protected_registration_during_file_spill_does_not_leak_slots()
    -> TestResult {
        let state_dir = heterarchy_runner_core::TempIsolatedCwd::new("heterarchy-spill-cancel-")?;
        let cfg = RunnerConfig::for_loopback_test("127.0.0.1:8800".parse()?, 2)?
            .with_state_dir(state_dir.path().to_path_buf());
        let state = RunnerState::new(&cfg)?;

        for index in 0..MAX_PROTECTED_RUN_RECEIPTS {
            let run_id = format!("fill-reaped-{index}");
            let (_tok, guard) = state.register_protected_run(&run_id)?;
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
                .register_protected_run_async("cancelled-caller-run")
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
            .register_protected_run_async("after-cancelled-spill")
            .await?;
        drop(guard);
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
        }
    }
}
