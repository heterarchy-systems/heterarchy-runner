//! In-memory active/protected run registry state machine and RAII active-run guard.

mod lifecycle;

#[cfg(test)]
pub(super) use lifecycle::protected_process_identity_from_ownership;
pub(super) use lifecycle::{recover_protected_receipts, run_boot_orphan_sweep};

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use heterarchy_runner_core::{
    DriverEpoch, ProcessOwnershipIdentity, ProtectedProcessIdentity, ProtectedRunOutcome,
};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::persistence::{MAX_SPILLED_REAPED_RECEIPTS, SpillHandle};

pub(super) const MAX_PROTECTED_RUN_RECEIPTS: usize = 4_096;
const MAX_SPILL_RETRY_ATTEMPTS: usize = 16;
pub(super) const WARM_REAP_DRAIN_THRESHOLD: usize = MAX_PROTECTED_RUN_RECEIPTS * 3 / 4;
pub(super) const WARM_REAP_DRAIN_RETRY_STEP: usize = 64;
const MAX_RECENT_WARM_REAPS: usize = MAX_PROTECTED_RUN_RECEIPTS;

/// Failure to register a cold run without violating the current DAG epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ActiveRunRegistrationError {
    #[error("run_id is already active")]
    Duplicate,
    #[error("run registry lock is unavailable")]
    RegistryUnavailable,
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
pub(super) enum ProtectedRunEntry {
    NoDispatch,
    PendingCold {
        cancel_token: Option<CancellationToken>,
        process_identity: Option<ProtectedProcessIdentity>,
    },
    PendingWarmRetained {
        cancel_token: Option<CancellationToken>,
        process_identity: Option<ProtectedProcessIdentity>,
        ledger_key: String,
        ownership: ProcessOwnershipIdentity,
    },
    Reaped {
        process_identity: Option<ProtectedProcessIdentity>,
        spilling: bool,
    },
}

impl ProtectedRunEntry {
    pub(super) const fn outcome(&self) -> ProtectedRunOutcome {
        match self {
            Self::NoDispatch => ProtectedRunOutcome::NoDispatch,
            Self::PendingCold { .. } | Self::PendingWarmRetained { .. } => {
                ProtectedRunOutcome::Pending
            }
            Self::Reaped { .. } => ProtectedRunOutcome::Reaped,
        }
    }

    pub(super) fn process_identity(&self) -> Option<&ProtectedProcessIdentity> {
        match self {
            Self::NoDispatch => None,
            Self::PendingCold {
                process_identity, ..
            }
            | Self::PendingWarmRetained {
                process_identity, ..
            }
            | Self::Reaped {
                process_identity, ..
            } => process_identity.as_ref(),
        }
    }

    pub(super) const fn is_spilling(&self) -> bool {
        matches!(self, Self::Reaped { spilling: true, .. })
    }
}

#[derive(Debug, Clone)]
pub(super) struct DagEpochFence {
    dag_run_id: String,
    driver_epoch: DriverEpoch,
}

#[derive(Debug, Clone)]
pub(super) struct ActiveRunEntry {
    cancel_token: CancellationToken,
    fencing: Option<DagEpochFence>,
}

#[derive(Debug, Default)]
pub(super) struct RunRegistry {
    pub(super) active_runs: HashMap<String, ActiveRunEntry>,
    pub(super) protected_runs: HashMap<String, ProtectedRunEntry>,
    pub(super) reaped_fifo: VecDeque<String>,
    pub(super) spilled_reaped: HashMap<String, SpillHandle>,
    pub(super) recovered_unknown: BTreeSet<String>,
    pub(super) receipt_recovery_blocked: bool,
    recent_warm_reaps: VecDeque<String>,
    last_warm_reap_drain_count: usize,
}

impl RunRegistry {
    pub(super) fn with_recovery(
        recovered_unknown: BTreeSet<String>,
        receipt_recovery_blocked: bool,
    ) -> Self {
        Self {
            recovered_unknown,
            receipt_recovery_blocked,
            ..Self::default()
        }
    }

    fn collect_lower_epoch_cancellations(
        &self,
        new_run_id: &str,
        dag_run_id: Option<&str>,
        driver_epoch: Option<DriverEpoch>,
    ) -> Vec<CancellationToken> {
        let (Some(dag_id), Some(new_epoch)) = (dag_run_id, driver_epoch) else {
            return Vec::new();
        };
        self.active_runs
            .iter()
            .filter(|(id, entry)| {
                id.as_str() != new_run_id
                    && entry
                        .fencing
                        .as_ref()
                        .is_some_and(|f| f.dag_run_id == dag_id && f.driver_epoch < new_epoch)
            })
            .map(|(_, entry)| entry.cancel_token.clone())
            .collect()
    }

    pub(super) fn pending_warm_retained_receipts(&self) -> usize {
        self.protected_runs
            .values()
            .filter(|entry| matches!(entry, ProtectedRunEntry::PendingWarmRetained { .. }))
            .count()
    }

    pub(super) fn should_drain_idle_warm_sessions(&mut self) -> bool {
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

    pub(super) fn reconcile_reaped_warm_process(
        &mut self,
        ledger_key: &str,
        ownership: &ProcessOwnershipIdentity,
    ) -> usize {
        let reaped_run_ids: Vec<String> = self
            .protected_runs
            .iter()
            .filter(|(_, entry)| {
                matches!(
                    entry,
                    ProtectedRunEntry::PendingWarmRetained {
                        ledger_key: entry_key,
                        ownership: entry_ownership,
                        ..
                    } if entry_key == ledger_key && entry_ownership == ownership
                )
            })
            .map(|(run_id, _)| run_id.clone())
            .collect();
        for run_id in &reaped_run_ids {
            if let Some(entry) = self.protected_runs.get_mut(run_id) {
                let identity = entry.process_identity().cloned();
                *entry = ProtectedRunEntry::Reaped {
                    process_identity: identity,
                    spilling: false,
                };
                self.reaped_fifo.push_back(run_id.clone());
            }
        }
        if self
            .protected_runs
            .values()
            .any(|entry| matches!(entry, ProtectedRunEntry::PendingCold { .. }))
        {
            self.remember_reaped_warm_process(ledger_key.to_owned());
        }
        self.note_warm_reap_progress();
        reaped_run_ids.len()
    }

    pub(super) fn select_reaped_spill_candidate(
        &mut self,
    ) -> Option<(String, Option<ProtectedProcessIdentity>)> {
        let spilling_count = self
            .protected_runs
            .values()
            .filter(|entry| entry.is_spilling())
            .count();
        let available_spill_slots =
            MAX_SPILLED_REAPED_RECEIPTS.saturating_sub(self.recovered_unknown.len());
        if self.spilled_reaped.len().saturating_add(spilling_count) >= available_spill_slots {
            return None;
        }
        while let Some(candidate_id) = self.reaped_fifo.pop_front() {
            let Some(ProtectedRunEntry::Reaped {
                process_identity,
                spilling,
            }) = self.protected_runs.get_mut(&candidate_id)
            else {
                continue;
            };
            if *spilling {
                continue;
            }
            *spilling = true;
            return Some((candidate_id, process_identity.clone()));
        }
        None
    }

    fn commit_spilled_reaped(&mut self, run_id: String, handle: SpillHandle) {
        if matches!(
            self.protected_runs.get(&run_id),
            Some(ProtectedRunEntry::Reaped { .. })
        ) {
            self.protected_runs.remove(&run_id);
            self.spilled_reaped.insert(run_id, handle);
        }
    }

    fn rollback_spilled_reaped(&mut self, run_id: String) {
        if let Some(ProtectedRunEntry::Reaped { spilling, .. }) =
            self.protected_runs.get_mut(&run_id)
        {
            *spilling = false;
            self.reaped_fifo.push_front(run_id);
        }
    }
}

pub(super) enum RegisterAttempt {
    Reserved((CancellationToken, ActiveRunGuard, Vec<CancellationToken>)),
    NeedSpill(String, Option<ProtectedProcessIdentity>),
}

/// RAII guard removing `run_id` from the active cancellation map when a run ends.
#[derive(Debug)]
pub struct ActiveRunGuard {
    run_id: String,
    registry: Arc<Mutex<RunRegistry>>,
}

impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        registry.active_runs.remove(&self.run_id);
    }
}
