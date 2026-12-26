//! Warm session slot metadata, LRU/TTL eviction, epoch fencing, and pool lifecycle helpers.

#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use super::process::LiveWarmProcess;
use super::spec::PreparedWarmSpec;
use super::{
    WarmLedgerEvent, WarmSessionIsolationKey, WarmSessionPhase, WarmSessionPool,
    WarmSessionPoolConfig, logical_session_family,
};
use crate::process::{LaunchError, ProcessLedgerSink};
use crate::types::{CliErrorCode, DriverEpoch, ExecutionStatus};

const MAX_EVICTED_RESUME_ENTRIES: usize = 256;
const MAX_EPOCH_WATERMARKS: usize = 4_096;

/// Who is responsible for the child process of a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotChild {
    /// No turn has claimed the slot yet, so there is no child.
    Unclaimed,
    /// The turn holding `turn_lock`, which reclaims it when it finds the slot draining.
    WithTurn,
    /// Whoever takes `turn_lock` next: the child waits there between turns.
    Parked,
}

#[derive(Debug)]
struct WarmSlotMeta {
    phase: WarmSessionPhase,
    child: SlotChild,
    last_used_at: Instant,
    idle_ttl: Duration,
    usage_seq: u64,
    provider_session_id: Option<String>,
}

pub(super) struct WarmSessionSlot {
    session_key: String,
    isolation: WarmSessionIsolationKey,
    meta: Mutex<WarmSlotMeta>,
    active_cancel: Mutex<Option<CancellationToken>>,
    pub(super) turn_lock: tokio::sync::Mutex<Option<LiveWarmProcess>>,
}

impl WarmSessionSlot {
    fn new(
        session_key: String,
        isolation: WarmSessionIsolationKey,
        idle_ttl: Duration,
        usage_seq: u64,
        provider_session_id: Option<String>,
    ) -> Self {
        Self {
            session_key,
            isolation,
            meta: Mutex::new(WarmSlotMeta {
                phase: WarmSessionPhase::RunningTurn,
                child: SlotChild::Unclaimed,
                last_used_at: Instant::now(),
                idle_ttl,
                usage_seq,
                provider_session_id,
            }),
            active_cancel: Mutex::new(None),
            turn_lock: tokio::sync::Mutex::new(None),
        }
    }

    /// Claim the slot for a turn, or return `None` when it is already draining.
    ///
    /// The token is stored first, so whoever drains the slot after the claim can cancel the turn.
    pub(super) fn begin_turn(
        &self,
        token: &CancellationToken,
    ) -> Option<ActiveTurnCancelGuard<'_>> {
        self.set_active_cancel(token.clone());
        let guard = ActiveTurnCancelGuard { slot: self };
        self.try_begin_turn().then_some(guard)
    }

    fn set_active_cancel(&self, token: CancellationToken) {
        let mut guard = self
            .active_cancel
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = Some(token);
    }

    fn clear_active_cancel(&self) {
        let mut guard = self
            .active_cancel
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = None;
    }

    fn cancel_active(&self) {
        let mut guard = self
            .active_cancel
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(token) = guard.take() {
            token.cancel();
        }
    }

    pub(super) fn set_phase(&self, phase: WarmSessionPhase) {
        let mut meta = self.meta.lock().unwrap_or_else(PoisonError::into_inner);
        meta.phase = phase;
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
        meta.child = SlotChild::WithTurn;
        true
    }

    /// Retire a slot that no turn has claimed; `false` once one has, or when it already drains.
    fn try_abandon(&self) -> bool {
        let mut meta = self.meta.lock().unwrap_or_else(PoisonError::into_inner);
        if meta.child != SlotChild::Unclaimed || meta.phase == WarmSessionPhase::Draining {
            return false;
        }
        meta.phase = WarmSessionPhase::Draining;
        true
    }

    fn holds_parked_child(&self) -> bool {
        let meta = self.meta.lock().unwrap_or_else(PoisonError::into_inner);
        meta.child == SlotChild::Parked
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

    pub(super) fn mark_idle_if_active(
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
        meta.child = SlotChild::Parked;
        meta.last_used_at = Instant::now();
        meta.idle_ttl = idle_ttl;
        meta.usage_seq = usage_seq;
        if provider_session_id.is_some() {
            meta.provider_session_id = provider_session_id;
        }
        true
    }

    pub(super) fn cached_provider_session_id(&self) -> Option<String> {
        self.meta
            .lock()
            .ok()
            .and_then(|m| m.provider_session_id.clone())
    }
}

pub(super) struct WarmPoolInner {
    entries: HashMap<String, Arc<WarmSessionSlot>>,
    evicted_resume_ids: HashMap<String, (WarmSessionIsolationKey, String)>,
    evicted_fifo: VecDeque<String>,
    highest_seen_epoch: HashMap<String, DriverEpoch>,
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

    fn record_or_check_epoch(
        &mut self,
        family: &str,
        req_epoch: DriverEpoch,
    ) -> Result<(), DriverEpoch> {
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

    pub(super) fn bump_seq(&mut self) -> u64 {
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

    /// Keep `slot`'s provider session so its next turn can resume it in a fresh child.
    fn remember_evicted_slot(&mut self, slot: &WarmSessionSlot) {
        let Some(resume_id) = slot.cached_provider_session_id() else {
            return;
        };
        let _ = self.remove_evicted_resume(&slot.session_key);
        while self.evicted_resume_ids.len() >= MAX_EVICTED_RESUME_ENTRIES {
            let Some(oldest) = self.evicted_fifo.pop_front() else {
                break;
            };
            self.evicted_resume_ids.remove(&oldest);
        }
        self.evicted_fifo.push_back(slot.session_key.clone());
        self.evicted_resume_ids.insert(
            slot.session_key.clone(),
            (slot.isolation.clone(), resume_id),
        );
    }

    fn take_matching_resume(
        &mut self,
        session_key: &str,
        isolation: &WarmSessionIsolationKey,
    ) -> Option<String> {
        let (stored_iso, resume_id) = self.remove_evicted_resume(session_key)?;
        (&stored_iso == isolation).then_some(resume_id)
    }

    /// Remove `slot` unless its key already belongs to a newer slot.
    fn remove_exact(&mut self, slot: &Arc<WarmSessionSlot>) {
        if self
            .entries
            .get(&slot.session_key)
            .is_some_and(|current| Arc::ptr_eq(current, slot))
        {
            self.entries.remove(&slot.session_key);
        }
    }

    fn collect_expired_idle(&mut self, now: Instant) -> Vec<Arc<WarmSessionSlot>> {
        let expired: Vec<_> = self
            .entries
            .extract_if(|_, slot| slot.try_mark_draining_if_expired(now))
            .map(|(_, slot)| slot)
            .collect();
        for slot in &expired {
            self.remember_evicted_slot(slot);
        }
        expired
    }

    fn evict_lru_idle(&mut self) -> Option<Arc<WarmSessionSlot>> {
        loop {
            let candidate = self
                .entries
                .values()
                .filter_map(|slot| {
                    let meta = slot.meta.lock().ok()?;
                    (meta.phase == WarmSessionPhase::Idle).then_some((meta.usage_seq, slot))
                })
                .min_by_key(|(seq, _)| *seq)
                .map(|(_, slot)| Arc::clone(slot))?;
            // A turn may have claimed the slot since the scan; then look again.
            if candidate.try_mark_draining_if_idle() {
                self.remove_exact(&candidate);
                return Some(candidate);
            }
        }
    }

    /// Remember a receipt-pressure eviction, unless its session was already admitted again.
    fn remember_slot_after_reap(&mut self, slot: &WarmSessionSlot) {
        if !self.entries.contains_key(&slot.session_key) {
            self.remember_evicted_slot(slot);
        }
    }
}

/// Admission outcome; `slots_to_drain` were displaced and must be drained by the caller.
pub(super) struct SlotAcquisition<'a> {
    /// The slot to run on; `None` when every slot is busy.
    pub(super) slot: Option<Arc<WarmSessionSlot>>,
    pub(super) slots_to_drain: Vec<Arc<WarmSessionSlot>>,
    /// Set when `slot` is new; hold it until the turn has claimed the slot.
    pub(super) unclaimed: Option<UnclaimedSlotGuard<'a>>,
}

/// Takes a new slot out of the pool again when its turn ends before claiming it, and keeps the
/// session it was going to resume.
pub(super) struct UnclaimedSlotGuard<'a> {
    pool: &'a WarmSessionPool,
    slot: Arc<WarmSessionSlot>,
}

impl Drop for UnclaimedSlotGuard<'_> {
    fn drop(&mut self) {
        let mut pool = self
            .pool
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.slot.try_abandon() {
            pool.remove_exact(&self.slot);
            pool.remember_evicted_slot(&self.slot);
        }
    }
}

pub(super) struct ActiveTurnCancelGuard<'a> {
    slot: &'a WarmSessionSlot,
}

impl Drop for ActiveTurnCancelGuard<'_> {
    fn drop(&mut self) {
        self.slot.clear_active_cancel();
    }
}

pub(super) struct ActiveSlotDropGuard<'a> {
    pub(super) pool: &'a WarmSessionPool,
    pub(super) slot: &'a Arc<WarmSessionSlot>,
    pub(super) disarmed: bool,
}

impl Drop for ActiveSlotDropGuard<'_> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        self.slot.set_phase(WarmSessionPhase::Draining);
        self.pool.remove_exact_slot(self.slot);
    }
}

impl std::fmt::Debug for WarmSessionPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarmSessionPool")
            .field("config", &self.config)
            .field("active_sessions", &self.active_session_count())
            .finish_non_exhaustive()
    }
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
            inner: Mutex::new(WarmPoolInner::new()),
            wakeup: Notify::new(),
        }
    }

    fn active_session_count(&self) -> usize {
        self.inner.lock().map_or(0, |pool| pool.entries.len())
    }

    /// Return the wakeup notifier triggered whenever a warm session enters `Idle`
    /// with a potentially shorter TTL.
    #[must_use]
    pub const fn wakeup_notify(&self) -> &Notify {
        &self.wakeup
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
        let mut pool = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        pool.shutting_down = true;
        drop(pool);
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
        drain_slots(
            expired,
            grace,
            &ProcessLedgerSink::Untracked,
            &CancellationToken::new(),
        )
        .await
    }

    /// Drain currently idle sessions when protected receipts need more reap evidence.
    pub async fn drain_idle_for_receipt_pressure(&self, grace: Duration) -> Vec<WarmLedgerEvent> {
        let Some(slot) = self
            .inner
            .lock()
            .ok()
            .and_then(|mut pool| pool.evict_lru_idle())
        else {
            return Vec::new();
        };
        self.wakeup.notify_waiters();
        let events = drain_slots(
            vec![Arc::clone(&slot)],
            grace,
            &ProcessLedgerSink::Untracked,
            &CancellationToken::new(),
        )
        .await;
        if !events.is_empty()
            && let Ok(mut pool) = self.inner.lock()
        {
            pool.remember_slot_after_reap(&slot);
        }
        events
    }

    /// Drain and reap every warm session in the pool during graceful daemon shutdown.
    pub async fn shutdown(&self, grace: Duration) -> Vec<WarmLedgerEvent> {
        let all_slots: Vec<_> = {
            let mut pool = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            pool.shutting_down = true;
            pool.entries
                .drain()
                .map(|(_, slot)| slot)
                .inspect(|slot| slot.set_phase(WarmSessionPhase::Draining))
                .collect()
        };
        self.wakeup.notify_waiters();
        // One task per slot: a turn that is slow to end must not hold up the other children.
        let mut drains: JoinSet<_> = all_slots
            .into_iter()
            .map(|slot| async move {
                let (sink, never) = (ProcessLedgerSink::Untracked, CancellationToken::new());
                drain_slots(vec![slot], grace, &sink, &never).await
            })
            .collect();
        let mut reaped_events = Vec::new();
        while let Some(drained) = drains.join_next().await {
            match drained {
                Ok(events) => reaped_events.extend(events),
                Err(error) => tracing::error!(%error, "warm session drain task failed"),
            }
        }
        reaped_events
    }

    pub(super) fn acquire_slot(
        &self,
        spec: &PreparedWarmSpec,
    ) -> Result<SlotAcquisition<'_>, LaunchError> {
        let shutting_down = || LaunchError::cancelled("before pool shutdown");
        let mut pool = self.inner.lock().map_err(|_| shutting_down())?;
        if pool.shutting_down {
            return Err(shutting_down());
        }
        // Reject first: slots collected before an early return would never be drained.
        if let Some(requested) = spec.isolation.driver_epoch {
            pool.record_or_check_epoch(logical_session_family(&spec.session_key), requested)
                .map_err(|current| {
                    LaunchError::new(
                        ExecutionStatus::Failed,
                        CliErrorCode::CliCancelled,
                        format!("stale driver_epoch {requested} rejected (current {current})"),
                    )
                })?;
        }
        let mut slots_to_drain = pool.collect_expired_idle(Instant::now());
        if let Some(requested) = spec.isolation.driver_epoch {
            let family = logical_session_family(&spec.session_key);
            let superseded: Vec<_> = pool
                .entries
                .extract_if(|key, slot| {
                    logical_session_family(key) == family
                        && slot
                            .isolation
                            .driver_epoch
                            .is_none_or(|existing| existing < requested)
                })
                .collect();
            for (key, slot) in superseded {
                slot.set_phase(WarmSessionPhase::Draining);
                slot.cancel_active();
                slots_to_drain.push(slot);
                let _ = pool.remove_evicted_resume(&key);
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
                return Ok(SlotAcquisition {
                    slot: Some(existing),
                    slots_to_drain,
                    unclaimed: None,
                });
            }
            // A session started under other isolation must never be resumed under this one.
            pool.remove_exact(&existing);
            existing.set_phase(WarmSessionPhase::Draining);
            slots_to_drain.push(existing);
            let _ = pool.remove_evicted_resume(&spec.session_key);
        }

        while pool.entries.len() >= self.config.max_sessions {
            let Some(evicted) = pool.evict_lru_idle() else {
                return Ok(SlotAcquisition {
                    slot: None,
                    slots_to_drain,
                    unclaimed: None,
                });
            };
            pool.remember_evicted_slot(&evicted);
            slots_to_drain.push(evicted);
        }

        let remembered_resume_id = pool.take_matching_resume(&spec.session_key, &spec.isolation);
        let usage_seq = pool.bump_seq();
        let slot = Arc::new(WarmSessionSlot::new(
            spec.session_key.clone(),
            spec.isolation.clone(),
            spec.idle_ttl,
            usage_seq,
            remembered_resume_id,
        ));
        pool.entries
            .insert(spec.session_key.clone(), Arc::clone(&slot));

        Ok(SlotAcquisition {
            unclaimed: Some(UnclaimedSlotGuard {
                pool: self,
                slot: Arc::clone(&slot),
            }),
            slot: Some(slot),
            slots_to_drain,
        })
    }

    pub(super) fn remove_exact_slot(&self, slot: &Arc<WarmSessionSlot>) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove_exact(slot);
    }
}

/// Reclaim the child of each slot once its running turn releases it; returns the confirmed reaps.
/// After `cancel_token` fires, only parked children are still reclaimed here; a running turn
/// reclaims its own when it finds the slot draining.
pub(super) async fn drain_slots(
    slots: Vec<Arc<WarmSessionSlot>>,
    grace: Duration,
    ledger_sink: &ProcessLedgerSink,
    cancel_token: &CancellationToken,
) -> Vec<WarmLedgerEvent> {
    let mut reaped_events = Vec::new();
    for slot in slots {
        let proc = tokio::select! {
            biased;
            mut held = slot.turn_lock.lock() => held.take(),
            () = cancel_token.cancelled(), if !slot.holds_parked_child() => continue,
        };
        if let Some(proc) = proc {
            reaped_events.extend(proc.reclaim(grace, ledger_sink).await.reaped_event);
        }
    }
    reaped_events
}
