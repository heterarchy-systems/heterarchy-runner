//! Two-tier priority concurrency scheduler (`Interactive` vs `BackgroundDag`)
//! with interactive reserved slots, optional per-provider caps, and bounded
//! cancellation-safe queue waiting.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use heterarchy_runner_core::{CliProvider, ExecutionPriorityLane};
use thiserror::Error;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// Default slots strictly reserved for `Interactive` requests whenever total
/// concurrency permits (`effective_reserved = min(configured, max - 1)`).
pub const DEFAULT_INTERACTIVE_RESERVED_SLOTS: usize = 2;

/// Default bounded queue wait for `BackgroundDag` requests when background slots
/// are saturated (`2s`).
pub const DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS: u64 = 2_000;

/// Maximum concurrent queued waiters across all lanes to prevent unbounded waiter pile-up.
pub const MAX_QUEUED_WAITERS: usize = 64;

/// Configuration for [`LaneScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneSchedulerConfig {
    pub max_concurrent_runs: usize,
    pub interactive_reserved_slots: usize,
    pub per_provider_cap: Option<usize>,
    pub default_background_acquire_timeout_ms: u64,
}

impl LaneSchedulerConfig {
    /// Compute the effective reserved interactive slots, ensuring at least 1 slot
    /// remains available to `BackgroundDag` when `max_concurrent_runs >= 1` while
    /// preserving full reservation whenever `max_concurrent_runs > interactive_reserved_slots`.
    #[must_use]
    pub const fn effective_interactive_reserved(&self) -> usize {
        let max_reservable = self.max_concurrent_runs.saturating_sub(1);
        if self.interactive_reserved_slots < max_reservable {
            self.interactive_reserved_slots
        } else {
            max_reservable
        }
    }

    /// Maximum simultaneous `BackgroundDag` runs permitted.
    #[must_use]
    pub const fn background_cap(&self) -> usize {
        self.max_concurrent_runs
            .saturating_sub(self.effective_interactive_reserved())
    }
}

/// Reason a permit acquisition failed without starting a child process.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LaneAcquireError {
    #[error("{0}")]
    Busy(String),
    #[error("CLI run was cancelled while awaiting execution slot")]
    Cancelled,
}

#[derive(Debug)]
struct SchedulerState {
    active_total: usize,
    active_background: usize,
    active_by_provider: [usize; 3],
    queued_waiters: usize,
    waiting_interactive_by_provider: [usize; 3],
}

impl SchedulerState {
    const fn new() -> Self {
        Self {
            active_total: 0,
            active_background: 0,
            active_by_provider: [0; 3],
            queued_waiters: 0,
            waiting_interactive_by_provider: [0; 3],
        }
    }

    const fn provider_idx(provider: CliProvider) -> usize {
        match provider {
            CliProvider::Codex => 0,
            CliProvider::Agy => 1,
            CliProvider::Claude => 2,
        }
    }

    /// Return whether at least one waiting `Interactive` request can actually run right now
    /// (i.e. is NOT itself blocked purely on its own provider's `per_provider_cap`).
    fn has_runnable_waiting_interactive(&self, config: &LaneSchedulerConfig) -> bool {
        (0..self.waiting_interactive_by_provider.len()).any(|idx| {
            self.waiting_interactive_by_provider[idx] > 0
                && config
                    .per_provider_cap
                    .is_none_or(|cap| self.active_by_provider[idx] < cap)
        })
    }

    fn try_claim(
        &mut self,
        config: &LaneSchedulerConfig,
        lane: ExecutionPriorityLane,
        provider: CliProvider,
    ) -> Result<(), &'static str> {
        if self.active_total >= config.max_concurrent_runs {
            return Err("All CLI execution slots are busy");
        }
        let idx = Self::provider_idx(provider);
        if let Some(cap) = config.per_provider_cap
            && self.active_by_provider[idx] >= cap
        {
            return Err("Provider concurrency cap reached");
        }
        if lane == ExecutionPriorityLane::BackgroundDag {
            let bg_cap = config.background_cap();
            if self.active_background >= bg_cap {
                return Err(
                    "Background DAG execution lane is saturated (interactive slots reserved)",
                );
            }
            if self.has_runnable_waiting_interactive(config) {
                return Err("Yielding available slot to waiting interactive request");
            }
            self.active_background += 1;
        }
        self.active_total += 1;
        self.active_by_provider[idx] += 1;
        Ok(())
    }

    fn release(&mut self, lane: ExecutionPriorityLane, provider: CliProvider) {
        self.active_total = self.active_total.saturating_sub(1);
        if lane == ExecutionPriorityLane::BackgroundDag {
            self.active_background = self.active_background.saturating_sub(1);
        }
        let idx = Self::provider_idx(provider);
        self.active_by_provider[idx] = self.active_by_provider[idx].saturating_sub(1);
    }
}

/// RAII execution permit releasing lane, global, and per-provider capacity on drop.
#[derive(Debug)]
pub struct LanePermit {
    inner: Arc<SchedulerInner>,
    lane: ExecutionPriorityLane,
    provider: CliProvider,
}

impl Drop for LanePermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.inner.state.lock() {
            state.release(self.lane, self.provider);
        }
        self.inner.notify.notify_waiters();
    }
}

struct WaiterGuard {
    inner: Arc<SchedulerInner>,
    interactive_provider_idx: Option<usize>,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.inner.state.lock() {
            state.queued_waiters = state.queued_waiters.saturating_sub(1);
            if let Some(idx) = self.interactive_provider_idx {
                state.waiting_interactive_by_provider[idx] =
                    state.waiting_interactive_by_provider[idx].saturating_sub(1);
            }
        }
        self.inner.notify.notify_waiters();
    }
}

#[derive(Debug)]
struct SchedulerInner {
    config: LaneSchedulerConfig,
    state: Mutex<SchedulerState>,
    notify: Notify,
}

/// Priority-aware, provider-capped concurrency scheduler for `heterarchy-runner`.
#[derive(Debug, Clone)]
pub struct LaneScheduler {
    inner: Arc<SchedulerInner>,
}

impl LaneScheduler {
    /// Create a new [`LaneScheduler`].
    #[must_use]
    pub fn new(config: LaneSchedulerConfig) -> Self {
        Self {
            inner: Arc::new(SchedulerInner {
                config,
                state: Mutex::new(SchedulerState::new()),
                notify: Notify::new(),
            }),
        }
    }

    /// Return the active scheduler configuration.
    #[must_use]
    pub fn config(&self) -> LaneSchedulerConfig {
        self.inner.config
    }

    /// Return total currently executing runs across all lanes.
    #[must_use]
    pub fn active_total(&self) -> usize {
        self.inner
            .state
            .lock()
            .map_or(0, |state| state.active_total)
    }

    /// Return currently executing `BackgroundDag` runs.
    #[must_use]
    pub fn active_background(&self) -> usize {
        self.inner
            .state
            .lock()
            .map_or(0, |state| state.active_background)
    }

    /// Return currently executing runs for `provider`.
    #[must_use]
    pub fn active_for_provider(&self, provider: CliProvider) -> usize {
        let idx = SchedulerState::provider_idx(provider);
        self.inner
            .state
            .lock()
            .map_or(0, |state| state.active_by_provider[idx])
    }

    /// Resolve the effective queue wait budget for `lane` and an optional request override.
    #[must_use]
    pub fn effective_wait_budget(
        &self,
        lane: ExecutionPriorityLane,
        requested_timeout_ms: Option<u64>,
    ) -> Duration {
        if let Some(ms) = requested_timeout_ms {
            return Duration::from_millis(ms);
        }
        match lane {
            ExecutionPriorityLane::Interactive => Duration::ZERO,
            ExecutionPriorityLane::BackgroundDag => {
                Duration::from_millis(self.inner.config.default_background_acquire_timeout_ms)
            }
        }
    }

    /// Attempt an immediate non-blocking permit acquisition.
    ///
    /// # Errors
    /// Returns a static diagnostic string when slots or provider caps are saturated.
    pub fn try_acquire(
        &self,
        lane: ExecutionPriorityLane,
        provider: CliProvider,
    ) -> Result<LanePermit, &'static str> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| "scheduler state lock unavailable")?;
        state.try_claim(&self.inner.config, lane, provider)?;
        drop(state);
        Ok(LanePermit {
            inner: Arc::clone(&self.inner),
            lane,
            provider,
        })
    }

    /// Acquire an execution permit, waiting up to `wait_budget` while honoring
    /// immediate cancellation via `cancel_token`.
    ///
    /// # Errors
    /// Returns [`LaneAcquireError::Cancelled`] if `cancel_token` fires before a permit is
    /// claimed, or [`LaneAcquireError::Busy`] when the wait budget or queue capacity expires.
    pub async fn acquire(
        &self,
        lane: ExecutionPriorityLane,
        provider: CliProvider,
        wait_budget: Duration,
        cancel_token: &CancellationToken,
    ) -> Result<LanePermit, LaneAcquireError> {
        if cancel_token.is_cancelled() {
            return Err(LaneAcquireError::Cancelled);
        }

        let first_reason = match self.try_acquire(lane, provider) {
            Ok(permit) => return Ok(permit),
            Err(reason) => reason,
        };
        if wait_budget.is_zero() {
            return Err(LaneAcquireError::Busy(first_reason.to_owned()));
        }

        let interactive_provider_idx = (lane == ExecutionPriorityLane::Interactive)
            .then_some(SchedulerState::provider_idx(provider));
        let waiter_guard = {
            let mut state = self
                .inner
                .state
                .lock()
                .map_err(|_| LaneAcquireError::Busy("scheduler lock unavailable".to_owned()))?;
            if state.queued_waiters >= MAX_QUEUED_WAITERS {
                return Err(LaneAcquireError::Busy(
                    "CLI execution wait queue capacity reached".to_owned(),
                ));
            }
            state.queued_waiters += 1;
            if let Some(idx) = interactive_provider_idx {
                state.waiting_interactive_by_provider[idx] += 1;
            }
            WaiterGuard {
                inner: Arc::clone(&self.inner),
                interactive_provider_idx,
            }
        };

        let deadline = tokio::time::Instant::now() + wait_budget;

        loop {
            // Register the notification BEFORE checking scheduler state so a concurrent
            // Permit::drop cannot race between our check and `.await`.
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if cancel_token.is_cancelled() {
                drop(waiter_guard);
                return Err(LaneAcquireError::Cancelled);
            }

            let last_reason = {
                let mut state =
                    self.inner.state.lock().map_err(|_| {
                        LaneAcquireError::Busy("scheduler lock unavailable".to_owned())
                    })?;
                match state.try_claim(&self.inner.config, lane, provider) {
                    Ok(()) => {
                        drop(state);
                        drop(waiter_guard);
                        return Ok(LanePermit {
                            inner: Arc::clone(&self.inner),
                            lane,
                            provider,
                        });
                    }
                    Err(reason) => reason,
                }
            };

            let now = tokio::time::Instant::now();
            if now >= deadline {
                drop(waiter_guard);
                return Err(LaneAcquireError::Busy(last_reason.to_owned()));
            }

            tokio::select! {
                biased;
                () = cancel_token.cancelled() => {
                    drop(waiter_guard);
                    return Err(LaneAcquireError::Cancelled);
                }
                () = tokio::time::sleep_until(deadline) => {
                    drop(waiter_guard);
                    return Err(LaneAcquireError::Busy(last_reason.to_owned()));
                }
                () = notified => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn background_saturation_never_starves_reserved_interactive_slots() -> TestResult {
        let scheduler = LaneScheduler::new(LaneSchedulerConfig {
            max_concurrent_runs: 4,
            interactive_reserved_slots: 2,
            per_provider_cap: None,
            default_background_acquire_timeout_ms: 0,
        });
        assert_eq!(scheduler.config().effective_interactive_reserved(), 2);
        assert_eq!(scheduler.config().background_cap(), 2);

        let bg1 = scheduler
            .try_acquire(ExecutionPriorityLane::BackgroundDag, CliProvider::Codex)
            .map_err(|e| format!("bg1: {e}"))?;
        let bg2 = scheduler
            .try_acquire(ExecutionPriorityLane::BackgroundDag, CliProvider::Codex)
            .map_err(|e| format!("bg2: {e}"))?;

        // Background lane is now full (2/2), so a 3rd background request fails immediately.
        assert!(
            scheduler
                .try_acquire(ExecutionPriorityLane::BackgroundDag, CliProvider::Codex)
                .is_err()
        );

        // Two reserved Interactive slots pass immediately without blocking or CliBusy!
        let int1 = scheduler
            .try_acquire(ExecutionPriorityLane::Interactive, CliProvider::Codex)
            .map_err(|e| format!("int1: {e}"))?;
        let int2 = scheduler
            .try_acquire(ExecutionPriorityLane::Interactive, CliProvider::Agy)
            .map_err(|e| format!("int2: {e}"))?;
        assert_eq!(scheduler.active_total(), 4);
        assert_eq!(scheduler.active_background(), 2);

        // 5th overall request saturates global cap.
        assert!(
            scheduler
                .try_acquire(ExecutionPriorityLane::Interactive, CliProvider::Claude)
                .is_err()
        );

        drop((bg1, bg2, int1, int2));
        assert_eq!(scheduler.active_total(), 0);
        assert_eq!(scheduler.active_background(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn bounded_wait_queue_succeeds_on_release_and_honors_cancellation() -> TestResult {
        let scheduler = LaneScheduler::new(LaneSchedulerConfig {
            max_concurrent_runs: 2,
            interactive_reserved_slots: 1,
            per_provider_cap: Some(1),
            default_background_acquire_timeout_ms: 100,
        });

        let codex_permit = scheduler
            .try_acquire(ExecutionPriorityLane::BackgroundDag, CliProvider::Codex)
            .map_err(|e| format!("codex: {e}"))?;

        // Per-provider cap (1) blocks another Codex interactive request, but allows Agy immediately!
        assert!(
            scheduler
                .try_acquire(ExecutionPriorityLane::Interactive, CliProvider::Codex)
                .is_err()
        );
        let agy_permit = scheduler
            .try_acquire(ExecutionPriorityLane::Interactive, CliProvider::Agy)
            .map_err(|e| format!("agy: {e}"))?;
        assert_eq!(scheduler.active_for_provider(CliProvider::Codex), 1);
        assert_eq!(scheduler.active_for_provider(CliProvider::Agy), 1);
        drop(agy_permit);

        // Queued waiter cancelled mid-wait returns Cancelled without leaking waiter slot.
        let cancel_tok = CancellationToken::new();
        let sched_cancel = scheduler.clone();
        let tok_clone = cancel_tok.clone();
        let cancel_task = tokio::spawn(async move {
            sched_cancel
                .acquire(
                    ExecutionPriorityLane::BackgroundDag,
                    CliProvider::Codex,
                    Duration::from_secs(5),
                    &tok_clone,
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        cancel_tok.cancel();
        let cancelled = cancel_task.await?;
        assert_eq!(cancelled.err(), Some(LaneAcquireError::Cancelled));

        // Queued waiter succeeds promptly when holder drops permit within acquire_timeout_ms.
        let sched_wait = scheduler.clone();
        let wait_tok = CancellationToken::new();
        let waiter = tokio::spawn(async move {
            sched_wait
                .acquire(
                    ExecutionPriorityLane::BackgroundDag,
                    CliProvider::Codex,
                    Duration::from_secs(2),
                    &wait_tok,
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(codex_permit);
        let acquired = waiter.await??;
        assert_eq!(scheduler.active_total(), 1);
        drop(acquired);
        assert_eq!(scheduler.active_total(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn provider_capped_interactive_waiter_does_not_starve_unrelated_background_provider()
    -> TestResult {
        let scheduler = LaneScheduler::new(LaneSchedulerConfig {
            max_concurrent_runs: 4,
            interactive_reserved_slots: 1,
            per_provider_cap: Some(1),
            default_background_acquire_timeout_ms: 0,
        });

        // Saturate Codex's per-provider cap (1/1) with an interactive holder, then queue
        // a second Codex interactive waiter blocked strictly on Codex's provider cap.
        let codex_holder = scheduler
            .try_acquire(ExecutionPriorityLane::Interactive, CliProvider::Codex)
            .map_err(|e| format!("codex holder: {e}"))?;
        let cancel_waiter = CancellationToken::new();
        let sched_clone = scheduler.clone();
        let tok_clone = cancel_waiter.clone();
        let codex_int_waiter = tokio::spawn(async move {
            sched_clone
                .acquire(
                    ExecutionPriorityLane::Interactive,
                    CliProvider::Codex,
                    Duration::from_secs(5),
                    &tok_clone,
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        // BackgroundDag on unrelated provider AGY must NOT be starved by the capped Codex waiter.
        let agy_bg = scheduler
            .try_acquire(ExecutionPriorityLane::BackgroundDag, CliProvider::Agy)
            .map_err(|e| format!("agy bg starved: {e}"))?;
        assert_eq!(scheduler.active_for_provider(CliProvider::Agy), 1);

        drop(agy_bg);
        cancel_waiter.cancel();
        let _ = codex_int_waiter.await;
        drop(codex_holder);
        Ok(())
    }
}
