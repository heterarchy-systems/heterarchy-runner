//! `RunnerState` protected-run lifecycle, receipt spilling, and boot-time orphan sweep.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use heterarchy_runner_core::{
    CliRunResponse, DriverEpoch, OrphanSweepDisposition, ProtectedProcessIdentity,
    ProtectedRunOutcome, ProtectedRunReceipt, sweep_orphaned_process_group, validate_run_id,
};
use tokio_util::sync::CancellationToken;

use super::{
    ActiveRunGuard, ActiveRunRegistrationError, MAX_PROTECTED_RUN_RECEIPTS,
    MAX_SPILL_RETRY_ATTEMPTS, ProtectedRunEntry, ProtectedRunRegistrationError, RegisterAttempt,
    RunRegistry, SpillCandidate,
};
use crate::persistence::{ActiveProcessLedgerEntry, SpillHandle};
use crate::state::RunnerState;
use crate::sync::lock_or_recover;

enum ReceiptSource {
    Memory(ProtectedRunReceipt),
    Spilled(SpillHandle),
}

enum FenceAttempt {
    Resolved(ReceiptSource),
    NeedSpill(SpillCandidate),
}

impl RunnerState {
    #[must_use]
    pub fn receipt_recovery_blocked(&self) -> bool {
        self.run_registry
            .lock()
            .map_or(true, |registry| registry.receipt_recovery_blocked)
    }

    /// Register a `run_id` along with optional `(dag_run_id, driver_epoch)` fencing
    /// metadata so newer epochs immediately cancel lower-epoch cold runs.
    ///
    /// # Errors
    /// Returns a registration error if `run_id` is already active, its epoch is stale,
    /// or the registry/fence lock is poisoned.
    pub fn register_active_run_with_epoch(
        &self,
        run_id: &str,
        dag_run_id: Option<&str>,
        driver_epoch: Option<DriverEpoch>,
    ) -> Result<(CancellationToken, ActiveRunGuard), ActiveRunRegistrationError> {
        let token = self.shutdown_token.child_token();
        let superseded = self.mcp_hub.with_driver_epoch_registration(
            dag_run_id.unwrap_or(run_id),
            driver_epoch,
            || {
                let mut registry = self
                    .run_registry
                    .lock()
                    .map_err(|_| ActiveRunRegistrationError::RegistryUnavailable)?;
                if registry.active_runs.contains_key(run_id)
                    || registry.protected_runs.contains_key(run_id)
                    || registry.spilled_reaped.contains_key(run_id)
                {
                    return Err(ActiveRunRegistrationError::Duplicate);
                }
                Ok(registry.insert_active(run_id, token.clone(), dag_run_id, driver_epoch))
            },
        )?;
        Ok((token, self.activate_run(run_id, superseded)))
    }

    /// Cancel superseded runs, which must happen outside the registry and epoch locks.
    fn activate_run(&self, run_id: &str, superseded: Vec<CancellationToken>) -> ActiveRunGuard {
        for stale in superseded {
            stale.cancel();
        }
        ActiveRunGuard {
            run_id: run_id.to_owned(),
            registry: Arc::clone(&self.run_registry),
        }
    }

    /// Atomically reserve a protected run ID and its terminal receipt slot, cancelling any
    /// lower-epoch active run for the same `dag_run_id` and spilling old receipts when full.
    ///
    /// # Errors
    /// Returns [`ProtectedRunRegistrationError`] under the fail-closed contract.
    pub async fn register_protected_run_async(
        &self,
        run_id: &str,
        dag_run_id: Option<&str>,
        driver_epoch: Option<DriverEpoch>,
    ) -> Result<(CancellationToken, ActiveRunGuard), ProtectedRunRegistrationError> {
        validate_run_id(run_id).map_err(|_| ProtectedRunRegistrationError::InvalidRunId)?;
        self.drain_idle_warm_sessions_for_receipt_pressure().await;
        for _ in 0..MAX_SPILL_RETRY_ATTEMPTS {
            match self.try_register_protected_run_step(run_id, dag_run_id, driver_epoch)? {
                RegisterAttempt::Reserved(token, guard) => return Ok((token, guard)),
                RegisterAttempt::NeedSpill(candidate) => {
                    if !self.spill_candidate_async(candidate).await {
                        break;
                    }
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
        // A reap whose event is lost would hold its receipts in memory forever.
        self.finish_on_tracked_task(|state| async move {
            let grace = state.timing.termination_grace;
            for event in state
                .warm_sessions
                .drain_idle_for_receipt_pressure(grace)
                .await
            {
                state.apply_warm_ledger_event(event).await;
            }
        })
        .await;
    }

    pub(in crate::state) fn try_register_protected_run_step(
        &self,
        run_id: &str,
        dag_run_id: Option<&str>,
        driver_epoch: Option<DriverEpoch>,
    ) -> Result<RegisterAttempt, ProtectedRunRegistrationError> {
        let token = self.shutdown_token.child_token();
        let reserved = self.mcp_hub.with_driver_epoch_registration(
            dag_run_id.unwrap_or(run_id),
            driver_epoch,
            || self.reserve_protected_run(run_id, &token, dag_run_id, driver_epoch),
        )?;
        Ok(match reserved {
            Ok(superseded) => {
                RegisterAttempt::Reserved(token, self.activate_run(run_id, superseded))
            }
            Err(candidate) => RegisterAttempt::NeedSpill(candidate),
        })
    }

    /// Reserve the entry and return the superseded runs, or `Err` with the receipt to spill first.
    fn reserve_protected_run(
        &self,
        run_id: &str,
        token: &CancellationToken,
        dag_run_id: Option<&str>,
        driver_epoch: Option<DriverEpoch>,
    ) -> Result<Result<Vec<CancellationToken>, SpillCandidate>, ProtectedRunRegistrationError> {
        let mut registry = self
            .run_registry
            .lock()
            .map_err(|_| ProtectedRunRegistrationError::RegistryUnavailable)?;
        if registry.receipt_recovery_blocked {
            return Err(ProtectedRunRegistrationError::Capacity);
        }
        match registry.protected_runs.get(run_id) {
            Some(ProtectedRunEntry::NoDispatch) if !registry.active_runs.contains_key(run_id) => {
                return Err(ProtectedRunRegistrationError::PreCancelled);
            }
            Some(_) => return Err(ProtectedRunRegistrationError::Duplicate),
            None => {}
        }
        if registry.active_runs.contains_key(run_id)
            || registry.spilled_reaped.contains_key(run_id)
            || registry.recovered_unknown.contains(run_id)
        {
            return Err(ProtectedRunRegistrationError::Duplicate);
        }
        if registry.protected_runs.len() >= MAX_PROTECTED_RUN_RECEIPTS {
            return registry
                .select_reaped_spill_candidate()
                .map(Err)
                .ok_or(ProtectedRunRegistrationError::Capacity);
        }
        registry.protected_runs.insert(
            run_id.to_owned(),
            ProtectedRunEntry::Pending {
                cancel_token: Some(token.clone()),
                process_identity: None,
                retained: None,
            },
        );
        Ok(Ok(registry.insert_active(
            run_id,
            token.clone(),
            dag_run_id,
            driver_epoch,
        )))
    }

    /// Record the settled process result for a previously registered run.
    /// An unconfirmed result intentionally remains `Pending`.
    pub fn complete_protected_run(&self, response: &CliRunResponse) {
        lock_or_recover(&self.run_registry).complete_protected_run(response);
    }

    /// Mark a registered protected run that never dispatched a child process
    /// (for example when disconnected while waiting in `LaneScheduler`) as `NoDispatch`.
    pub fn mark_protected_run_not_started(&self, run_id: &str) {
        let mut registry = lock_or_recover(&self.run_registry);
        if let Some(entry @ ProtectedRunEntry::Pending { .. }) =
            registry.protected_runs.get_mut(run_id)
        {
            *entry = ProtectedRunEntry::NoDispatch;
        }
    }

    /// Cancel an attempt or permanently fence a not-yet-registered run ID.
    #[must_use]
    pub async fn cancel_or_fence_protected_run_async(&self, run_id: &str) -> ProtectedRunReceipt {
        if validate_run_id(run_id).is_ok() {
            for _ in 0..MAX_SPILL_RETRY_ATTEMPTS {
                match self.try_cancel_or_fence_step(run_id) {
                    FenceAttempt::Resolved(source) => {
                        return self.resolve_receipt(run_id, source).await;
                    }
                    FenceAttempt::NeedSpill(candidate) => {
                        if !self.spill_candidate_async(candidate).await {
                            break;
                        }
                    }
                }
            }
        }
        self.unknown_receipt(run_id)
    }

    fn try_cancel_or_fence_step(&self, run_id: &str) -> FenceAttempt {
        let unknown =
            || FenceAttempt::Resolved(ReceiptSource::Memory(self.unknown_receipt(run_id)));
        let Ok(mut registry) = self.run_registry.lock() else {
            return unknown();
        };
        if registry.receipt_recovery_blocked || registry.recovered_unknown.contains(run_id) {
            return unknown();
        }
        if let Some(ProtectedRunEntry::Pending {
            cancel_token: Some(token),
            ..
        }) = registry.protected_runs.get(run_id)
        {
            token.cancel();
        }
        if let Some(source) = self.find_receipt(&registry, run_id) {
            return FenceAttempt::Resolved(source);
        }
        if registry.active_runs.contains_key(run_id) {
            return unknown();
        }
        if registry.protected_runs.len() >= MAX_PROTECTED_RUN_RECEIPTS {
            return registry
                .select_reaped_spill_candidate()
                .map_or_else(unknown, FenceAttempt::NeedSpill);
        }
        registry
            .protected_runs
            .insert(run_id.to_owned(), ProtectedRunEntry::NoDispatch);
        FenceAttempt::Resolved(ReceiptSource::Memory(self.receipt(
            run_id,
            ProtectedRunOutcome::NoDispatch,
            None,
        )))
    }

    /// Read retained evidence without mutating the registry.
    #[must_use]
    pub async fn protected_run_receipt_async(&self, run_id: &str) -> ProtectedRunReceipt {
        let source = validate_run_id(run_id)
            .ok()
            .and_then(|()| self.run_registry.lock().ok())
            .and_then(|registry| self.find_receipt(&registry, run_id));
        match source {
            Some(source) => self.resolve_receipt(run_id, source).await,
            None => self.unknown_receipt(run_id),
        }
    }

    fn find_receipt(&self, registry: &RunRegistry, run_id: &str) -> Option<ReceiptSource> {
        if let Some(entry) = registry.protected_runs.get(run_id) {
            return Some(ReceiptSource::Memory(self.receipt(
                run_id,
                entry.outcome(),
                entry.process_identity().cloned(),
            )));
        }
        registry
            .spilled_reaped
            .get(run_id)
            .copied()
            .map(ReceiptSource::Spilled)
    }

    async fn resolve_receipt(&self, run_id: &str, source: ReceiptSource) -> ProtectedRunReceipt {
        let handle = match source {
            ReceiptSource::Memory(receipt) => return receipt,
            ReceiptSource::Spilled(handle) => handle,
        };
        let store = Arc::clone(&self.receipt_spill);
        let read = tokio::task::spawn_blocking(move || {
            store
                .lock()
                .map_err(|_| io::Error::other("spill store lock poisoned"))?
                .read(handle)
        });
        match read.await.unwrap_or_else(|err| Err(io::Error::other(err))) {
            Ok(process_identity) => {
                self.receipt(run_id, ProtectedRunOutcome::Reaped, process_identity)
            }
            Err(err) => {
                tracing::warn!(run_id = %run_id, %err, "failed to read spilled protected receipt");
                self.unknown_receipt(run_id)
            }
        }
    }

    /// Move one receipt to the journal; `false` means it stayed in memory.
    pub(in crate::state) async fn spill_candidate_async(&self, candidate: SpillCandidate) -> bool {
        let store = Arc::clone(&self.receipt_spill);
        let registry = Arc::clone(&self.run_registry);
        // The blocking task settles the entry itself, so a cancelled caller cannot leave it
        // marked `spilling`, and no async worker waits on the store lock.
        tokio::task::spawn_blocking(move || {
            let spilled = store
                .lock()
                .map_err(|_| io::Error::other("spill store lock poisoned"))
                .and_then(|mut store| {
                    store.spill(&candidate.run_id, candidate.process_identity.as_ref())
                })
                .inspect_err(|err| tracing::warn!(%err, "failed to spill protected receipt"))
                .ok();
            lock_or_recover(&registry).settle_spill(candidate.run_id, spilled);
            spilled.is_some()
        })
        .await
        .unwrap_or_else(|err| {
            tracing::error!(%err, "protected receipt spill task failed");
            false
        })
    }

    fn receipt(
        &self,
        run_id: &str,
        outcome: ProtectedRunOutcome,
        process_identity: Option<ProtectedProcessIdentity>,
    ) -> ProtectedRunReceipt {
        ProtectedRunReceipt {
            runner_instance_id: self.runner_instance_id().to_owned(),
            run_id: run_id.to_owned(),
            outcome,
            process_identity,
        }
    }

    fn unknown_receipt(&self, run_id: &str) -> ProtectedRunReceipt {
        self.receipt(run_id, ProtectedRunOutcome::Unknown, None)
    }

    /// Signal immediate cancellation to an active run's process group. Protected runs are only
    /// cancelled through [`Self::cancel_or_fence_protected_run_async`].
    #[must_use]
    pub fn cancel_run(&self, run_id: &str) -> bool {
        let token = {
            let registry = lock_or_recover(&self.run_registry);
            if registry.protected_runs.contains_key(run_id)
                || registry.spilled_reaped.contains_key(run_id)
            {
                return false;
            }
            registry
                .active_runs
                .get(run_id)
                .map(|entry| entry.cancel_token.clone())
        };
        token.inspect(CancellationToken::cancel).is_some()
    }
}

pub(in crate::state) fn run_boot_orphan_sweep(
    entries: Vec<ActiveProcessLedgerEntry>,
    grace: Duration,
) -> Vec<ActiveProcessLedgerEntry> {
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
            }
            Ok(OrphanSweepDisposition::SkippedNotOwned) => {
                tracing::warn!(
                    run_id = %entry.run_id,
                    pid = entry.pid,
                    pgid = entry.pgid,
                    "recorded CLI process group could not be identified on startup; \
                     leaving it alone and no longer tracking it"
                );
            }
            Ok(OrphanSweepDisposition::SkippedAlreadyAbsent) => {}
            Err(err) => {
                tracing::warn!(
                    run_id = %entry.run_id,
                    pid = entry.pid,
                    pgid = entry.pgid,
                    %err,
                    "boot-time orphan process group sweep did not confirm termination"
                );
                survivors.push(entry);
            }
        }
    }
    survivors
}
