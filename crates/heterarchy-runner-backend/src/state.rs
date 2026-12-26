//! Shared daemon configuration, concurrency scheduler, active run cancellation
//! registry, spilled protected-run receipts, local state persistence, boot-time
//! orphan sweep, SSE replay hub, and graceful shutdown coordination.

mod config;
mod run_registry;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use heterarchy_runner_core::{
    ChildTimingConfig, CliConfig, ProcessOwnershipIdentity, QuotaProber, RuntimeStateModeKind,
    WarmLedgerEvent, WarmSessionPool, WarmSessionPoolConfig, current_system_boot_id,
};
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use uuid::Uuid;

pub use config::{RunnerConfig, RuntimeStateMode};
pub use run_registry::{ActiveRunGuard, ActiveRunRegistrationError, ProtectedRunRegistrationError};
use run_registry::{RunRegistry, run_boot_orphan_sweep};

use crate::mcp_hub::{McpHubRuntimeContext, RunnerMcpHub, format_bridge_url};
use crate::persistence::{ActiveProcessLedgerEntry, ProtectedReceiptSpillStore, RuntimeStateDir};
use crate::scheduler::{
    DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS, DEFAULT_INTERACTIVE_RESERVED_SLOTS, LaneScheduler,
    LaneSchedulerConfig,
};
use crate::stream_hub::{RunStreamGuard, RunStreamJournal, RunStreamRegistry};
use crate::sync::lock_or_recover;

/// Default loopback bind address for `heterarchy-runner`.
const DEFAULT_RUNNER_BIND_ADDR: &str = "127.0.0.1:8800";

/// Default maximum concurrent local CLI executions.
const DEFAULT_MAX_CONCURRENCY: usize = 8;

/// Default maximum persistent warm CLI sessions retained in `WarmSessionPool`.
pub const DEFAULT_MAX_WARM_SESSIONS: usize = 16;

const SHUTDOWN_DRAIN_BUDGET: Duration = Duration::from_secs(5);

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
    #[error(
        "missing HETERARCHY_RUNNER_STATE_DIR (set an absolute state directory or opt into ephemeral mode with HETERARCHY_RUNNER_EPHEMERAL_STATE=1)"
    )]
    MissingStateDir,
    #[error("internal state lock {0:?} is poisoned")]
    StateLockPoisoned(&'static str),
    #[error("failed to probe host boot_id: {0}")]
    BootId(#[from] heterarchy_runner_core::ProcessError),
    #[error("HTTP server listener/serve error: {0}")]
    Io(#[from] std::io::Error),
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
    state_mode: RuntimeStateModeKind,
    cli_config_io_lock: Arc<Mutex<()>>,
    active_process_ledger: Arc<Mutex<BTreeMap<String, ActiveProcessLedgerEntry>>>,
    ledger_io_lock: Arc<Mutex<()>>,
    run_streams: Arc<Mutex<RunStreamRegistry>>,
    quota_prober: QuotaProber,
    boot_id: Arc<str>,
    runner_instance_id: Arc<str>,
    task_tracker: TaskTracker,
    shutdown_token: CancellationToken,
    home_override: Option<PathBuf>,
    timing: ChildTimingConfig,
}

impl RunnerState {
    /// Initialize [`RunnerState`], capture the host kernel `boot_id`, restore
    /// persisted `CliConfig`, and sweep any verified orphaned `-pgid` groups
    /// when `config.state_mode` is [`RuntimeStateMode::Persistent`].
    ///
    /// # Errors
    /// Returns [`BackendError`] if concurrency is zero, OS `boot_id` fails,
    /// the configured state directory cannot be prepared, or persisted JSON
    /// state files are corrupt.
    pub fn new(config: &RunnerConfig) -> Result<Self, BackendError> {
        if config.max_concurrent_runs == 0 {
            return Err(BackendError::InvalidMaxConcurrency {
                raw: "0".to_owned(),
            });
        }
        let boot_id = current_system_boot_id()?;
        let runner_instance_id = Uuid::new_v4().to_string();

        let mut state_dir = None;
        let mut cli_config = CliConfig::default();
        let mut surviving_ledger = BTreeMap::new();
        let mut spill_store = ProtectedReceiptSpillStore::in_memory();
        let mut recovered_unknown = Some(BTreeSet::new());
        if let RuntimeStateMode::Persistent(dir) = &config.state_mode {
            let dir = RuntimeStateDir::prepare(dir, config.home_override.as_deref())?;
            spill_store =
                ProtectedReceiptSpillStore::file(dir.receipt_journal_path(&runner_instance_id));
            recovered_unknown = dir
                .recover_previous_receipts(&runner_instance_id, &mut spill_store)
                .inspect_err(|error| {
                    tracing::error!(%error, "protected receipt recovery blocked; previous evidence was preserved");
                })
                .ok();
            cli_config = dir.load_cli_config()?.unwrap_or_default();
            let survivors = run_boot_orphan_sweep(
                dir.load_active_processes()?,
                config.timing.termination_grace,
            );
            if let Err(err) = dir.save_active_processes(&survivors) {
                tracing::warn!(%err, "failed to update active_processes.json after boot sweep");
            }
            surviving_ledger = survivors
                .into_iter()
                .map(|entry| (entry.run_id.clone(), entry))
                .collect();
            state_dir = Some(Arc::new(dir));
        }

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

        Ok(Self {
            bound_addr: Arc::new(RwLock::new(config.bind_addr)),
            max_concurrent_runs: config.max_concurrent_runs,
            allow_non_loopback: config.allow_non_loopback,
            scheduler,
            warm_sessions,
            mcp_hub: Arc::new(RunnerMcpHub::default()),
            mcp_reconcile_lock: Arc::new(tokio::sync::Mutex::new(())),
            warm_sweeper_started: Arc::new(AtomicBool::new(false)),
            cli_config: Arc::new(RwLock::new(cli_config)),
            run_registry: Arc::new(Mutex::new(RunRegistry::with_recovery(recovered_unknown))),
            receipt_spill: Arc::new(Mutex::new(spill_store)),
            state_dir,
            state_mode: config.state_mode.kind(),
            cli_config_io_lock: Arc::new(Mutex::new(())),
            active_process_ledger: Arc::new(Mutex::new(surviving_ledger)),
            ledger_io_lock: Arc::new(Mutex::new(())),
            run_streams: Arc::new(Mutex::new(RunStreamRegistry::default())),
            quota_prober: QuotaProber::default(),
            boot_id: boot_id.into(),
            runner_instance_id: runner_instance_id.into(),
            task_tracker: TaskTracker::new(),
            shutdown_token: CancellationToken::new(),
            home_override: config.home_override.clone(),
            timing: config.timing,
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
    pub const fn state_mode(&self) -> RuntimeStateModeKind {
        self.state_mode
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
        *self
            .bound_addr
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Record the actual bound listener address (important for ephemeral `:0` sockets).
    pub fn set_bound_addr(&self, addr: SocketAddr) {
        let mut guard = self
            .bound_addr
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = addr;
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
            termination_grace: self.timing.termination_grace,
            live_config: Arc::clone(&self.cli_config),
        }
    }

    /// Reconcile pre-warmed stdio MCP children against the current live
    /// `cli_config.mcp_servers` snapshot (serialized across overlapping config
    /// writes so an older `PUT` can never tear down a newer registration) and
    /// remove any drained process-group keys from `active_processes.json`.
    pub async fn reconcile_mcp_hub_async(&self) {
        let _reconcile_guard = self.mcp_reconcile_lock.lock().await;
        let current_servers = match self.cli_config() {
            Ok(cfg) => cfg.mcp_servers,
            Err(err) => {
                tracing::error!(%err, "skipping MCP hub reconciliation because cli_config lock is poisoned");
                return;
            }
        };
        let grace = self.timing.termination_grace;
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
        let grace = self.timing.termination_grace;
        self.task_tracker.spawn(async move {
            loop {
                let notified = state.warm_sessions.wakeup_notify().notified();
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

    /// Run `work` to its end on a tracked task, so an HTTP caller that disconnects cannot cut it
    /// off halfway. Returns `None` if the task died.
    pub(crate) async fn finish_on_tracked_task<T, Fut>(
        &self,
        work: impl FnOnce(Self) -> Fut,
    ) -> Option<T>
    where
        T: Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
    {
        self.task_tracker
            .spawn(work(self.clone()))
            .await
            .inspect_err(|err| tracing::error!(%err, "tracked request task failed"))
            .ok()
    }

    #[must_use]
    pub fn home_override(&self) -> Option<&PathBuf> {
        self.home_override.as_ref()
    }

    #[must_use]
    pub const fn timing(&self) -> ChildTimingConfig {
        self.timing
    }

    /// Snapshot the current [`CliConfig`], failing closed if the lock is poisoned.
    ///
    /// # Errors
    /// Returns [`BackendError::StateLockPoisoned`] if `cli_config` cannot be read safely.
    pub fn cli_config(&self) -> Result<CliConfig, BackendError> {
        self.cli_config
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| BackendError::StateLockPoisoned("cli_config"))
    }

    fn set_cli_config(&self, next: CliConfig) {
        *self
            .cli_config
            .write()
            .unwrap_or_else(PoisonError::into_inner) = next;
        self.quota_prober.invalidate_cache();
    }

    /// Atomically transform, validate, persist (when `state_dir` is set), and
    /// commit a [`CliConfig`] update while holding `cli_config_io_lock`, so
    /// secret-restoration reads and concurrent writers never race.
    ///
    /// # Errors
    /// Returns [`CliConfigUpdateError::Rejected`] if `transform` rejects the
    /// update or [`CliConfigUpdateError::Persist`] if reading or saving fails.
    pub fn update_cli_config_blocking<E>(
        &self,
        transform: impl FnOnce(&CliConfig) -> Result<CliConfig, E>,
    ) -> Result<CliConfig, CliConfigUpdateError<E>> {
        let _io_guard = lock_or_recover(&self.cli_config_io_lock);
        let prior = self.cli_config().map_err(CliConfigUpdateError::Persist)?;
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
        {
            let mut ledger = lock_or_recover(&self.active_process_ledger);
            ledger.insert(run_id, entry);
        }
        self.flush_active_process_ledger_async(state_dir).await;
    }

    /// Remove a confirmed-reaped child process group from the durable ledger.
    pub async fn remove_active_process_async(&self, run_id: &str) {
        let Some(state_dir) = self.state_dir.clone() else {
            return;
        };
        let removed = {
            let mut ledger = lock_or_recover(&self.active_process_ledger);
            ledger.remove(run_id).is_some()
        };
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
                lock_or_recover(&self.run_registry)
                    .reconcile_reaped_warm_process(&ledger_key, &ownership);
                self.remove_active_process_async(&ledger_key).await;
            }
            WarmLedgerEvent::WarmSessionTurnRetained {
                run_id,
                ledger_key,
                ownership,
            } => {
                lock_or_recover(&self.run_registry)
                    .record_warm_turn_retained(&run_id, ledger_key, ownership);
            }
        }
    }

    async fn flush_active_process_ledger_async(&self, state_dir: Arc<RuntimeStateDir>) {
        let ledger = Arc::clone(&self.active_process_ledger);
        let io_lock = Arc::clone(&self.ledger_io_lock);
        let flushed = tokio::task::spawn_blocking(move || {
            let _io_guard = lock_or_recover(&io_lock);
            let snapshot: Vec<ActiveProcessLedgerEntry> =
                lock_or_recover(&ledger).values().cloned().collect();
            if let Err(err) = state_dir.save_active_processes(&snapshot) {
                tracing::warn!(%err, "failed to persist active_processes.json");
            }
        })
        .await;
        if let Err(err) = flushed {
            tracing::error!(%err, "active_processes.json write task failed");
        }
    }

    /// Register a bounded event replay journal, retained for replay after the guard is dropped.
    #[must_use]
    pub(crate) fn create_run_stream(&self, run_id: &str) -> RunStreamGuard {
        RunStreamRegistry::register(&self.run_streams, run_id)
    }

    /// Look up an active or recently completed run stream journal for cursor replay.
    ///
    /// # Errors
    /// Returns [`BackendError::StateLockPoisoned`] if the stream registry lock is poisoned.
    pub(crate) fn get_run_stream(
        &self,
        run_id: &str,
    ) -> Result<Option<Arc<RunStreamJournal>>, BackendError> {
        self.run_streams
            .lock()
            .map(|streams| streams.get(run_id))
            .map_err(|_| BackendError::StateLockPoisoned("run_streams"))
    }

    /// Cancel all active runs, wait up to 5 seconds for background tasks to
    /// terminate and reap their child process groups, and drain all idle warm
    /// sessions in `WarmSessionPool`.
    pub async fn shutdown(&self) {
        self.warm_sessions.begin_shutdown();
        self.shutdown_token.cancel();
        self.task_tracker.close();
        let drained = tokio::time::timeout(SHUTDOWN_DRAIN_BUDGET, self.task_tracker.wait()).await;
        if drained.is_err() {
            tracing::warn!(
                unfinished_tasks = self.task_tracker.len(),
                "shutdown drain budget expired before every background task ended"
            );
        }
        let grace = self.timing.termination_grace;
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
