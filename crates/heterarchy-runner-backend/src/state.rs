//! Shared daemon configuration, concurrency semaphore, active run cancellation
//! registry, and graceful shutdown coordination.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use heterarchy_runner_core::types::{
    ProcessReclamationOutcome, ProtectedProcessIdentity, ProtectedRunOutcome, ProtectedRunReceipt,
    validate_run_id,
};
use heterarchy_runner_core::{CliConfig, CliRunResponse, QuotaProber, current_system_boot_id};
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use uuid::Uuid;

/// Default loopback bind address for `heterarchy-runner`.
pub const DEFAULT_RUNNER_BIND_ADDR: &str = "127.0.0.1:8800";

/// Default maximum concurrent local CLI executions.
pub const DEFAULT_MAX_CONCURRENCY: usize = 8;

const SHUTDOWN_DRAIN_BUDGET: Duration = Duration::from_secs(5);
const MAX_PROTECTED_RUN_RECEIPTS: usize = 4_096;

/// Errors produced when initializing or operating the `heterarchy-runner` backend.
#[derive(Debug, Error)]
pub enum BackendError {
    #[error("invalid HETERARCHY_RUNNER_BIND_ADDR {raw:?}: {detail}")]
    InvalidBindAddr { raw: String, detail: String },
    #[error("non-loopback bind address {0} rejected unless HETERARCHY_RUNNER_ALLOW_NON_LOOPBACK=1")]
    NonLoopbackBindRejected(SocketAddr),
    #[error("invalid HETERARCHY_RUNNER_MAX_CONCURRENCY {raw:?}: must be an integer >= 1")]
    InvalidMaxConcurrency { raw: String },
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
    pub allow_non_loopback: bool,
    pub home_override: Option<PathBuf>,
    pub termination_grace_ms: Option<u64>,
    pub agy_idle_after_response_ms: Option<u64>,
    pub agy_idle_stall_ms: Option<u64>,
}

impl RunnerConfig {
    /// Load configuration from `HETERARCHY_RUNNER_BIND_ADDR` and
    /// `HETERARCHY_RUNNER_MAX_CONCURRENCY` environment variables.
    ///
    /// # Errors
    /// Returns [`BackendError`] if bind address or concurrency limits are invalid
    /// or non-loopback without explicit opt-in.
    pub fn from_env() -> Result<Self, BackendError> {
        let raw_addr = std::env::var("HETERARCHY_RUNNER_BIND_ADDR").ok();
        let raw_concurrency = std::env::var("HETERARCHY_RUNNER_MAX_CONCURRENCY").ok();
        let allow_non_loopback =
            std::env::var("HETERARCHY_RUNNER_ALLOW_NON_LOOPBACK").as_deref() == Ok("1");
        Self::parse_from(
            raw_addr.as_deref(),
            raw_concurrency.as_deref(),
            allow_non_loopback,
        )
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
            allow_non_loopback,
            home_override: None,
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
            allow_non_loopback: false,
            home_override: None,
            termination_grace_ms: None,
            agy_idle_after_response_ms: None,
            agy_idle_stall_ms: None,
        })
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
}

#[derive(Debug, Default)]
struct RunRegistry {
    active_runs: HashMap<String, CancellationToken>,
    protected_runs: HashMap<String, ProtectedRunEntry>,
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

/// Application-global shared state for `heterarchy-runner`.
#[derive(Debug, Clone)]
pub struct RunnerState {
    max_concurrent_runs: usize,
    allow_non_loopback: bool,
    semaphore: Arc<Semaphore>,
    cli_config: Arc<RwLock<CliConfig>>,
    run_registry: Arc<Mutex<RunRegistry>>,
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
    /// Initialize [`RunnerState`] and capture the host kernel `boot_id`.
    ///
    /// # Errors
    /// Returns [`BackendError`] if concurrency is zero or OS `boot_id` fails.
    pub fn new(config: &RunnerConfig) -> Result<Self, BackendError> {
        if config.max_concurrent_runs == 0 {
            return Err(BackendError::InvalidMaxConcurrency {
                raw: "0".to_owned(),
            });
        }
        let boot_id = current_system_boot_id()?;
        Ok(Self {
            max_concurrent_runs: config.max_concurrent_runs,
            allow_non_loopback: config.allow_non_loopback,
            semaphore: Arc::new(Semaphore::new(config.max_concurrent_runs)),
            cli_config: Arc::new(RwLock::new(CliConfig::default())),
            run_registry: Arc::new(Mutex::new(RunRegistry::default())),
            quota_prober: QuotaProber::new(),
            boot_id,
            runner_instance_id: Uuid::new_v4().to_string(),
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
    pub fn active_runs_count(&self) -> usize {
        self.max_concurrent_runs
            .saturating_sub(self.semaphore.available_permits())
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
    pub fn semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.semaphore)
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
    }

    /// Register a `run_id` in the active cancellation registry.
    ///
    /// # Errors
    /// Returns [`DuplicateRunIdError`] if `run_id` is already active.
    pub fn register_active_run(
        &self,
        run_id: &str,
    ) -> Result<(CancellationToken, ActiveRunGuard), DuplicateRunIdError> {
        let token = self.shutdown_token.child_token();
        let mut registry = self
            .run_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if registry.active_runs.contains_key(run_id) || registry.protected_runs.contains_key(run_id)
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
    /// Entries are never evicted during this Runner instance. Capacity failure
    /// therefore fails closed for every later protected registration.
    ///
    /// # Errors
    /// Returns a typed error for duplicate, pre-cancelled, full, or unavailable
    /// registry state.
    pub fn register_protected_run(
        &self,
        run_id: &str,
    ) -> Result<(CancellationToken, ActiveRunGuard), ProtectedRunRegistrationError> {
        validate_run_id(run_id).map_err(|_| ProtectedRunRegistrationError::InvalidRunId)?;
        let token = self.shutdown_token.child_token();
        let mut registry = self
            .run_registry
            .lock()
            .map_err(|_| ProtectedRunRegistrationError::RegistryUnavailable)?;

        if registry.active_runs.contains_key(run_id) {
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
            },
        );
        Ok((
            token,
            ActiveRunGuard {
                run_id: run_id.to_owned(),
                registry: Arc::clone(&self.run_registry),
            },
        ))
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
            ProcessReclamationOutcome::Reaped => ProtectedRunOutcome::Reaped,
            ProcessReclamationOutcome::Unconfirmed => ProtectedRunOutcome::Pending,
        };
    }

    /// Cancel an attempt or permanently fence a not-yet-registered run ID.
    /// A positive `NoDispatch` tombstone is never evicted.
    #[must_use]
    pub fn cancel_or_fence_protected_run(&self, run_id: &str) -> ProtectedRunReceipt {
        if validate_run_id(run_id).is_err() {
            return self.unknown_protected_receipt(run_id);
        }
        let Ok(mut registry) = self.run_registry.lock() else {
            return self.unknown_protected_receipt(run_id);
        };

        if let Some(entry) = registry.protected_runs.get_mut(run_id) {
            if entry.outcome == ProtectedRunOutcome::Pending
                && let Some(token) = &entry.cancel_token
            {
                token.cancel();
            }
            return ProtectedRunReceipt {
                runner_instance_id: self.runner_instance_id.clone(),
                run_id: run_id.to_owned(),
                outcome: entry.outcome,
                process_identity: entry.process_identity.clone(),
            };
        }

        if registry.protected_runs.len() >= MAX_PROTECTED_RUN_RECEIPTS
            || registry.active_runs.contains_key(run_id)
        {
            return self.unknown_protected_receipt(run_id);
        }

        registry.protected_runs.insert(
            run_id.to_owned(),
            ProtectedRunEntry {
                outcome: ProtectedRunOutcome::NoDispatch,
                cancel_token: None,
                process_identity: None,
            },
        );
        ProtectedRunReceipt {
            runner_instance_id: self.runner_instance_id.clone(),
            run_id: run_id.to_owned(),
            outcome: ProtectedRunOutcome::NoDispatch,
            process_identity: None,
        }
    }

    /// Read retained evidence without mutating the registry.
    #[must_use]
    pub fn protected_run_receipt(&self, run_id: &str) -> ProtectedRunReceipt {
        if validate_run_id(run_id).is_err() {
            return self.unknown_protected_receipt(run_id);
        }
        let Ok(registry) = self.run_registry.lock() else {
            return self.unknown_protected_receipt(run_id);
        };
        registry.protected_runs.get(run_id).map_or_else(
            || self.unknown_protected_receipt(run_id),
            |entry| ProtectedRunReceipt {
                runner_instance_id: self.runner_instance_id.clone(),
                run_id: run_id.to_owned(),
                outcome: entry.outcome,
                process_identity: entry.process_identity.clone(),
            },
        )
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
            if registry.protected_runs.contains_key(run_id) {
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

    /// Cancel all active runs and wait up to 5 seconds for background tasks to
    /// terminate and reap their child process groups.
    pub async fn shutdown(&self) {
        self.shutdown_token.cancel();
        self.task_tracker.close();
        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_BUDGET, self.task_tracker.wait()).await;
    }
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
            diagnostic: None,
            exit_code: None,
            reply: None,
            reasoning_summary: None,
            events: Vec::new(),
            pid: None,
            pgid: None,
            boot_id: None,
            process_start_time: None,
            stdout_truncated: false,
            stderr_truncated: false,
            latency_ms: 0,
        }
    }
}
