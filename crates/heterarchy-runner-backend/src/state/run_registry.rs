//! In-memory active/protected run registry state machine and RAII active-run guard.

mod lifecycle;

pub(super) use lifecycle::run_boot_orphan_sweep;

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use heterarchy_runner_core::{
    CliRunResponse, DriverEpoch, ProcessOwnershipIdentity, ProcessReclamationOutcome,
    ProtectedProcessIdentity, ProtectedRunOutcome,
};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::mcp_hub::DriverEpochRegistrationError;
use crate::persistence::{MAX_RECEIPT_JOURNAL_RECORDS, SpillHandle};
use crate::sync::lock_or_recover;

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

impl From<DriverEpochRegistrationError> for ActiveRunRegistrationError {
    fn from(error: DriverEpochRegistrationError) -> Self {
        match error {
            DriverEpochRegistrationError::Stale { requested, current } => {
                Self::StaleDriverEpoch { requested, current }
            }
            DriverEpochRegistrationError::LockPoisoned => Self::RegistryUnavailable,
        }
    }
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

impl From<DriverEpochRegistrationError> for ProtectedRunRegistrationError {
    fn from(error: DriverEpochRegistrationError) -> Self {
        match error {
            DriverEpochRegistrationError::Stale { requested, current } => {
                Self::StaleDriverEpoch { requested, current }
            }
            DriverEpochRegistrationError::LockPoisoned => Self::RegistryUnavailable,
        }
    }
}

/// Warm session process that outlives the turn it served.
#[derive(Debug)]
pub(super) struct RetainedWarmProcess {
    pub(super) ledger_key: String,
    pub(super) ownership: ProcessOwnershipIdentity,
}

#[derive(Debug)]
pub(super) enum ProtectedRunEntry {
    NoDispatch,
    Pending {
        cancel_token: Option<CancellationToken>,
        process_identity: Option<ProtectedProcessIdentity>,
        retained: Option<RetainedWarmProcess>,
    },
    Reaped {
        process_identity: Option<ProtectedProcessIdentity>,
        spilling: bool,
    },
}

impl ProtectedRunEntry {
    const fn outcome(&self) -> ProtectedRunOutcome {
        match self {
            Self::NoDispatch => ProtectedRunOutcome::NoDispatch,
            Self::Pending { .. } => ProtectedRunOutcome::Pending,
            Self::Reaped { .. } => ProtectedRunOutcome::Reaped,
        }
    }

    const fn process_identity(&self) -> Option<&ProtectedProcessIdentity> {
        match self {
            Self::NoDispatch => None,
            Self::Pending {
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

    const fn is_warm_retained(&self) -> bool {
        matches!(
            self,
            Self::Pending {
                retained: Some(_),
                ..
            }
        )
    }
}

#[derive(Debug)]
struct DagEpochFence {
    dag_run_id: String,
    driver_epoch: DriverEpoch,
}

#[derive(Debug)]
pub(super) struct ActiveRunEntry {
    cancel_token: CancellationToken,
    fencing: Option<DagEpochFence>,
}

/// `Reaped` receipt selected to move out of memory; its entry stays marked `spilling` until settled.
#[derive(Debug)]
pub(super) struct SpillCandidate {
    pub(super) run_id: String,
    pub(super) process_identity: Option<ProtectedProcessIdentity>,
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
    pub(super) fn with_recovery(recovered: Option<BTreeSet<String>>) -> Self {
        Self {
            receipt_recovery_blocked: recovered.is_none(),
            recovered_unknown: recovered.unwrap_or_default(),
            ..Self::default()
        }
    }

    /// Add an active run and return the tokens of older-epoch runs of the same DAG it supersedes.
    fn insert_active(
        &mut self,
        run_id: &str,
        cancel_token: CancellationToken,
        dag_run_id: Option<&str>,
        driver_epoch: Option<DriverEpoch>,
    ) -> Vec<CancellationToken> {
        let fencing = dag_run_id
            .zip(driver_epoch)
            .map(|(dag_run_id, driver_epoch)| DagEpochFence {
                dag_run_id: dag_run_id.to_owned(),
                driver_epoch,
            });
        let superseded = fencing.as_ref().map_or_else(Vec::new, |new| {
            self.active_runs
                .values()
                .filter(|entry| {
                    entry.fencing.as_ref().is_some_and(|old| {
                        old.dag_run_id == new.dag_run_id && old.driver_epoch < new.driver_epoch
                    })
                })
                .map(|entry| entry.cancel_token.clone())
                .collect()
        });
        self.active_runs.insert(
            run_id.to_owned(),
            ActiveRunEntry {
                cancel_token,
                fencing,
            },
        );
        superseded
    }

    pub(super) fn pending_warm_retained_receipts(&self) -> usize {
        self.protected_runs
            .values()
            .filter(|entry| entry.is_warm_retained())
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

    fn was_warm_process_reaped(&self, ledger_key: &str) -> bool {
        self.recent_warm_reaps
            .iter()
            .any(|recent| recent == ledger_key)
    }

    pub(super) fn reconcile_reaped_warm_process(
        &mut self,
        ledger_key: &str,
        ownership: &ProcessOwnershipIdentity,
    ) {
        let mut turn_in_flight = false;
        for (run_id, entry) in &mut self.protected_runs {
            let ProtectedRunEntry::Pending {
                process_identity,
                retained,
                ..
            } = entry
            else {
                continue;
            };
            match retained {
                None => turn_in_flight = true,
                Some(warm) if warm.ledger_key == ledger_key && warm.ownership == *ownership => {
                    *entry = ProtectedRunEntry::Reaped {
                        process_identity: process_identity.take(),
                        spilling: false,
                    };
                    self.reaped_fifo.push_back(run_id.clone());
                }
                Some(_) => {}
            }
        }
        // A turn still in flight may report this process as retained after the reap.
        if turn_in_flight && !self.was_warm_process_reaped(ledger_key) {
            if self.recent_warm_reaps.len() >= MAX_RECENT_WARM_REAPS {
                self.recent_warm_reaps.pop_front();
            }
            self.recent_warm_reaps.push_back(ledger_key.to_owned());
        }
        self.note_warm_reap_progress();
    }

    pub(super) fn record_warm_turn_retained(
        &mut self,
        run_id: &str,
        ledger_key: String,
        ownership: ProcessOwnershipIdentity,
    ) {
        let already_reaped = self.was_warm_process_reaped(&ledger_key);
        let Some(entry) = self.protected_runs.get_mut(run_id) else {
            return;
        };
        let ProtectedRunEntry::Pending {
            process_identity,
            retained,
            ..
        } = entry
        else {
            return;
        };
        if process_identity
            .as_ref()
            .is_some_and(|known| *known != protected_identity(&ownership))
        {
            return;
        }
        if already_reaped {
            *entry = ProtectedRunEntry::Reaped {
                process_identity: process_identity.take(),
                spilling: false,
            };
            self.reaped_fifo.push_back(run_id.to_owned());
        } else {
            *retained = Some(RetainedWarmProcess {
                ledger_key,
                ownership,
            });
        }
        self.note_warm_reap_progress();
    }

    fn complete_protected_run(&mut self, response: &CliRunResponse) {
        let Some(entry) = self.protected_runs.get(&response.run_id) else {
            return;
        };
        let was_reaped = matches!(entry, ProtectedRunEntry::Reaped { .. });
        let reaped = match response.process_reclamation {
            ProcessReclamationOutcome::NotStarted => {
                self.protected_runs
                    .insert(response.run_id.clone(), ProtectedRunEntry::NoDispatch);
                self.note_warm_reap_progress();
                return;
            }
            ProcessReclamationOutcome::Reaped => true,
            ProcessReclamationOutcome::WarmRetained | ProcessReclamationOutcome::Unconfirmed => {
                was_reaped
                    || matches!(
                        entry,
                        ProtectedRunEntry::Pending { retained: Some(warm), .. }
                            if self.was_warm_process_reaped(&warm.ledger_key)
                    )
            }
        };
        let identity = entry
            .process_identity()
            .cloned()
            .or_else(|| response_identity(response));
        let Some(entry) = self.protected_runs.get_mut(&response.run_id) else {
            return;
        };
        if reaped {
            *entry = ProtectedRunEntry::Reaped {
                process_identity: identity,
                spilling: entry.is_spilling(),
            };
            if !was_reaped {
                self.reaped_fifo.push_back(response.run_id.clone());
            }
        } else if let ProtectedRunEntry::Pending {
            cancel_token,
            process_identity,
            ..
        } = entry
        {
            *cancel_token = None;
            *process_identity = identity;
        }
        self.note_warm_reap_progress();
    }

    pub(super) fn select_reaped_spill_candidate(&mut self) -> Option<SpillCandidate> {
        let spilling_count = self
            .protected_runs
            .values()
            .filter(|entry| entry.is_spilling())
            .count();
        if self.recovered_unknown.len() + self.spilled_reaped.len() + spilling_count
            >= MAX_RECEIPT_JOURNAL_RECORDS
        {
            return None;
        }
        while let Some(run_id) = self.reaped_fifo.pop_front() {
            if let Some(ProtectedRunEntry::Reaped {
                process_identity,
                spilling: spilling @ false,
            }) = self.protected_runs.get_mut(&run_id)
            {
                *spilling = true;
                return Some(SpillCandidate {
                    process_identity: process_identity.clone(),
                    run_id,
                });
            }
        }
        None
    }

    /// Replace a spilled entry by its journal handle, or make it eligible again after a failure.
    fn settle_spill(&mut self, run_id: String, handle: Option<SpillHandle>) {
        let Some(ProtectedRunEntry::Reaped { spilling, .. }) = self.protected_runs.get_mut(&run_id)
        else {
            return;
        };
        if let Some(handle) = handle {
            self.protected_runs.remove(&run_id);
            self.spilled_reaped.insert(run_id, handle);
        } else {
            *spilling = false;
            self.reaped_fifo.push_front(run_id);
        }
    }
}

fn protected_identity(ownership: &ProcessOwnershipIdentity) -> ProtectedProcessIdentity {
    ProtectedProcessIdentity {
        pid: ownership.pid,
        pgid: ownership.pgid,
        boot_id: ownership.boot_id.clone(),
        process_start_time: ownership.start_time.clone(),
    }
}

fn response_identity(response: &CliRunResponse) -> Option<ProtectedProcessIdentity> {
    Some(ProtectedProcessIdentity {
        pid: response.pid?,
        pgid: response.pgid?,
        boot_id: response.boot_id.clone()?,
        process_start_time: response.process_start_time.clone()?,
    })
}

pub(super) enum RegisterAttempt {
    Reserved(CancellationToken, ActiveRunGuard),
    NeedSpill(SpillCandidate),
}

/// RAII guard removing `run_id` from the active cancellation map when a run ends.
#[derive(Debug)]
pub struct ActiveRunGuard {
    run_id: String,
    registry: Arc<Mutex<RunRegistry>>,
}

impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        lock_or_recover(&self.registry)
            .active_runs
            .remove(&self.run_id);
    }
}
