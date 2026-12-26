//! Warm session slot metadata, LRU/TTL eviction, epoch fencing, and pool lifecycle helpers.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::spawn::PreparedWarmSpec;
use super::{
    LiveWarmProcess, WarmLedgerEvent, WarmSessionIsolationKey, WarmSessionPhase, WarmSessionPool,
    WarmSessionPoolConfig, logical_session_family,
};
use crate::process::ProcessLedgerSink;
use crate::types::{CliRunRequest, CliRunResponse, DriverEpoch, ProcessReclamationOutcome};

const MAX_EVICTED_RESUME_ENTRIES: usize = 256;
const MAX_EPOCH_WATERMARKS: usize = 4_096;

#[derive(Debug)]
struct WarmSlotMeta {
    phase: WarmSessionPhase,
    last_used_at: Instant,
    idle_ttl: Duration,
    usage_seq: u64,
    provider_session_id: Option<String>,
}

pub(super) struct WarmSessionSlot {
    pub(super) session_key: String,
    isolation: WarmSessionIsolationKey,
    meta: Mutex<WarmSlotMeta>,
    active_cancel: Mutex<Option<CancellationToken>>,
    pub(super) turn_lock: Arc<tokio::sync::Mutex<Option<LiveWarmProcess>>>,
}

pub(super) struct EvictedWarmSessionResume {
    isolation: WarmSessionIsolationKey,
    provider_session_id: String,
}

pub(super) struct ReceiptPressureEviction {
    pub(super) slot: Arc<WarmSessionSlot>,
    pub(super) resume: Option<EvictedWarmSessionResume>,
}

impl WarmSessionSlot {
    pub(super) fn new(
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

    pub(super) fn set_active_cancel(&self, token: CancellationToken) {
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

    pub(super) fn phase(&self) -> WarmSessionPhase {
        self.meta
            .lock()
            .map_or(WarmSessionPhase::Draining, |m| m.phase)
    }

    /// Atomically transition an active slot into [`WarmSessionPhase::RunningTurn`],
    /// returning `false` if the slot has already entered [`WarmSessionPhase::Draining`].
    pub(super) fn try_begin_turn(&self) -> bool {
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
    pub(super) entries: HashMap<String, Arc<WarmSessionSlot>>,
    #[cfg(test)]
    pub(super) evicted_resume_ids: HashMap<String, (WarmSessionIsolationKey, String)>,
    #[cfg(not(test))]
    evicted_resume_ids: HashMap<String, (WarmSessionIsolationKey, String)>,
    #[cfg(test)]
    pub(super) evicted_fifo: VecDeque<String>,
    #[cfg(not(test))]
    evicted_fifo: VecDeque<String>,
    highest_seen_epoch: HashMap<String, DriverEpoch>,
    epoch_fifo: VecDeque<String>,
    shutting_down: bool,
    next_usage_seq: u64,
}

impl WarmPoolInner {
    pub(super) fn new() -> Self {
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

    pub(super) fn remember_evicted_resume(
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

    pub(super) fn take_matching_resume(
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

    pub(super) fn evict_lru_idle_for_receipt_pressure(
        &mut self,
    ) -> Option<ReceiptPressureEviction> {
        let slot = self.evict_lru_idle()?;
        let resume = self.remove_evicted_resume(&slot.session_key).map(
            |(isolation, provider_session_id)| EvictedWarmSessionResume {
                isolation,
                provider_session_id,
            },
        );
        Some(ReceiptPressureEviction { slot, resume })
    }

    pub(super) fn remember_resume_after_reap(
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

pub(super) enum SlotAcquisition {
    UseSlot {
        slot: Arc<WarmSessionSlot>,
        slots_to_drain: Vec<Arc<WarmSessionSlot>>,
        remembered_resume_id: Option<String>,
    },
    PoolBusyColdFallback {
        slots_to_drain: Vec<Arc<WarmSessionSlot>>,
    },
    StaleEpoch {
        requested: DriverEpoch,
        current: DriverEpoch,
    },
    ShuttingDown,
}

pub(super) struct ActiveTurnCancelGuard<'a> {
    pub(super) slot: &'a WarmSessionSlot,
}

impl Drop for ActiveTurnCancelGuard<'_> {
    fn drop(&mut self) {
        self.slot.clear_active_cancel();
    }
}

pub(super) struct ActiveSlotDropGuard {
    pub(super) inner: Arc<Mutex<WarmPoolInner>>,
    pub(super) slot: Arc<WarmSessionSlot>,
    pub(super) disarmed: bool,
}

impl Drop for ActiveSlotDropGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        self.slot.set_phase(WarmSessionPhase::Draining);
        let mut pool = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if pool
            .entries
            .get(&self.slot.session_key)
            .is_some_and(|cur| Arc::ptr_eq(cur, &self.slot))
        {
            pool.entries.remove(&self.slot.session_key);
        }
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
            inner: Arc::new(Mutex::new(WarmPoolInner::new())),
            wakeup: Arc::new(Notify::new()),
        }
    }

    fn active_session_count(&self) -> usize {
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
        drain_slots(expired, grace, &ProcessLedgerSink::Untracked).await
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
        let events = drain_slots(vec![slot], grace, &ProcessLedgerSink::Untracked).await;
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
            let mut pool = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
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
        drain_slots(all_slots, grace, &ProcessLedgerSink::Untracked).await
    }

    pub(super) fn acquire_slot(&self, spec: &PreparedWarmSpec) -> SlotAcquisition {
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
                        && slot
                            .isolation
                            .driver_epoch
                            .is_none_or(|existing| existing < req_epoch)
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

    pub(super) fn remove_exact_slot(&self, slot: &Arc<WarmSessionSlot>) {
        let mut pool = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if pool
            .entries
            .get(&slot.session_key)
            .is_some_and(|cur| Arc::ptr_eq(cur, slot))
        {
            pool.entries.remove(&slot.session_key);
        }
    }
}

pub(super) async fn drain_slots(
    slots: Vec<Arc<WarmSessionSlot>>,
    grace: Duration,
    ledger_sink: &ProcessLedgerSink,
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
                ledger_sink.emit(event.clone()).await;
                reaped_events.push(event);
            }
        }
    }
    reaped_events
}

pub(super) async fn emit_warm_session_turn_retained(
    request: &CliRunRequest,
    response: &CliRunResponse,
    retained_proc: Option<&LiveWarmProcess>,
    ledger_sink: &ProcessLedgerSink,
) {
    if request.target_runner_instance_id.is_none()
        || response.process_reclamation != ProcessReclamationOutcome::WarmRetained
    {
        return;
    }
    let Some(proc) = retained_proc else {
        return;
    };
    ledger_sink
        .emit(WarmLedgerEvent::WarmSessionTurnRetained {
            run_id: request.run_id.clone(),
            ledger_key: proc.ledger_key.clone(),
            ownership: proc.handle.ownership().clone(),
        })
        .await;
}
