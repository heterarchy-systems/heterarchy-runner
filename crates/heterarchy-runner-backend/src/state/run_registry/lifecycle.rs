//! `RunnerState` protected-run lifecycle, receipt spilling/recovery, and boot-time orphan sweep.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heterarchy_runner_core::{
    CliRunResponse, DriverEpoch, OrphanSweepDisposition, ProcessOwnershipIdentity,
    ProcessReclamationOutcome, ProtectedProcessIdentity, ProtectedRunOutcome, ProtectedRunReceipt,
    sweep_orphaned_process_group, validate_run_id,
};
use tokio_util::sync::CancellationToken;

use super::{
    ActiveRunEntry, ActiveRunGuard, ActiveRunRegistrationError, DagEpochFence,
    MAX_PROTECTED_RUN_RECEIPTS, MAX_SPILL_RETRY_ATTEMPTS, ProtectedRunEntry,
    ProtectedRunRegistrationError, RegisterAttempt, RunRegistry,
};
use crate::mcp_hub::DriverEpochRegistrationError;
use crate::persistence::{
    ActiveProcessLedgerEntry, ProtectedReceiptSpillStore, RuntimeStateDir, SpillHandle,
};
use crate::state::RunnerState;

pub(in crate::state) struct ProtectedReceiptRecovery {
    pub(in crate::state) spill_store: ProtectedReceiptSpillStore,
    pub(in crate::state) recovered_unknown: BTreeSet<String>,
    pub(in crate::state) blocked: bool,
}

pub(in crate::state) fn recover_protected_receipts(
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

enum FenceAttempt {
    Immediate(ProtectedRunReceipt),
    ReadSpilled(SpillHandle),
    NeedSpill(String, Option<ProtectedProcessIdentity>),
}

enum ReceiptLookup {
    Immediate(ProtectedRunReceipt),
    ReadSpilled(SpillHandle),
}

impl RunnerState {
    #[must_use]
    pub fn receipt_recovery_blocked(&self) -> bool {
        self.run_registry
            .lock()
            .map_or(true, |registry| registry.receipt_recovery_blocked)
    }

    pub(in crate::state) fn reconcile_reaped_warm_process(
        &self,
        ledger_key: &str,
        ownership: &ProcessOwnershipIdentity,
    ) {
        let mut registry = self
            .run_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        registry.reconcile_reaped_warm_process(ledger_key, ownership);
    }

    pub(in crate::state) fn record_warm_session_turn_retained(
        &self,
        run_id: &str,
        ledger_key: String,
        ownership: ProcessOwnershipIdentity,
    ) {
        let identity = protected_process_identity_from_ownership(&ownership);
        let mut registry = self
            .run_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let reaped_before_event = registry.was_warm_process_reaped(&ledger_key);
        let Some(entry) = registry.protected_runs.get_mut(run_id) else {
            return;
        };
        let (existing_cancel, existing_identity) = match entry {
            ProtectedRunEntry::PendingCold {
                cancel_token,
                process_identity,
            }
            | ProtectedRunEntry::PendingWarmRetained {
                cancel_token,
                process_identity,
                ..
            } => {
                if process_identity
                    .as_ref()
                    .is_some_and(|existing| existing != &identity)
                {
                    return;
                }
                (cancel_token.take(), process_identity.take())
            }
            ProtectedRunEntry::NoDispatch | ProtectedRunEntry::Reaped { .. } => return,
        };
        if reaped_before_event {
            *entry = ProtectedRunEntry::Reaped {
                process_identity: existing_identity,
                spilling: false,
            };
            registry.reaped_fifo.push_back(run_id.to_owned());
        } else {
            *entry = ProtectedRunEntry::PendingWarmRetained {
                cancel_token: existing_cancel,
                process_identity: existing_identity,
                ledger_key,
                ownership,
            };
        }
        registry.note_warm_reap_progress();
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
        let registration = self
            .mcp_hub
            .with_driver_epoch_registration(dag_run_id.unwrap_or(run_id), driver_epoch, || {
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
                let lower =
                    registry.collect_lower_epoch_cancellations(run_id, dag_run_id, driver_epoch);
                let fencing = dag_run_id
                    .zip(driver_epoch)
                    .map(|(dag_id, epoch)| DagEpochFence {
                        dag_run_id: dag_id.to_owned(),
                        driver_epoch: epoch,
                    });
                registry.active_runs.insert(
                    run_id.to_owned(),
                    ActiveRunEntry {
                        cancel_token: token.clone(),
                        fencing,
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
            .map_err(|err| match err {
                DriverEpochRegistrationError::Stale { current } => {
                    ActiveRunRegistrationError::StaleDriverEpoch {
                        requested: driver_epoch.map_or(0, DriverEpoch::get),
                        current,
                    }
                }
                DriverEpochRegistrationError::LockPoisoned => {
                    ActiveRunRegistrationError::RegistryUnavailable
                }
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
        driver_epoch: Option<DriverEpoch>,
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
        let grace = self.timing.termination_grace;
        for event in self
            .warm_sessions
            .drain_idle_for_receipt_pressure(grace)
            .await
        {
            self.apply_warm_ledger_event(event).await;
        }
    }

    pub(in crate::state) fn try_register_protected_run_step(
        &self,
        run_id: &str,
        dag_run_id: Option<&str>,
        driver_epoch: Option<DriverEpoch>,
    ) -> Result<RegisterAttempt, ProtectedRunRegistrationError> {
        let attempt = self
            .mcp_hub
            .with_driver_epoch_registration(dag_run_id.unwrap_or(run_id), driver_epoch, || {
                self.try_register_protected_run_state(run_id, dag_run_id, driver_epoch)
            })
            .map_err(|err| match err {
                DriverEpochRegistrationError::Stale { current } => {
                    ProtectedRunRegistrationError::StaleDriverEpoch {
                        requested: driver_epoch.map_or(0, DriverEpoch::get),
                        current,
                    }
                }
                DriverEpochRegistrationError::LockPoisoned => {
                    ProtectedRunRegistrationError::RegistryUnavailable
                }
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
        driver_epoch: Option<DriverEpoch>,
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
                return Err(if matches!(existing, ProtectedRunEntry::NoDispatch) {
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
            let fencing = dag_run_id
                .zip(driver_epoch)
                .map(|(dag_id, epoch)| DagEpochFence {
                    dag_run_id: dag_id.to_owned(),
                    driver_epoch: epoch,
                });
            registry.active_runs.insert(
                run_id.to_owned(),
                ActiveRunEntry {
                    cancel_token: token.clone(),
                    fencing,
                },
            );
            registry.protected_runs.insert(
                run_id.to_owned(),
                ProtectedRunEntry::PendingCold {
                    cancel_token: Some(token.clone()),
                    process_identity: None,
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
        let mut registry = self
            .run_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let process_identity = protected_process_identity(response);
        let already_reaped = matches!(
            registry.protected_runs.get(&response.run_id),
            Some(ProtectedRunEntry::Reaped { .. })
        );
        let reaped_by_prior_event = already_reaped
            || registry
                .protected_runs
                .get(&response.run_id)
                .is_some_and(|entry| {
                    matches!(
                        entry,
                        ProtectedRunEntry::PendingWarmRetained { ledger_key, .. }
                            if registry.was_warm_process_reaped(ledger_key)
                    )
                });
        let Some(entry) = registry.protected_runs.get_mut(&response.run_id) else {
            return;
        };

        let merged_identity = entry.process_identity().cloned().or(process_identity);
        let mut newly_reaped = false;
        match response.process_reclamation {
            ProcessReclamationOutcome::NotStarted => {
                *entry = ProtectedRunEntry::NoDispatch;
            }
            ProcessReclamationOutcome::Reaped => {
                let spilling = entry.is_spilling();
                *entry = ProtectedRunEntry::Reaped {
                    process_identity: merged_identity,
                    spilling,
                };
                newly_reaped = !already_reaped;
            }
            ProcessReclamationOutcome::WarmRetained | ProcessReclamationOutcome::Unconfirmed => {
                if reaped_by_prior_event {
                    let spilling = entry.is_spilling();
                    *entry = ProtectedRunEntry::Reaped {
                        process_identity: merged_identity,
                        spilling,
                    };
                    newly_reaped = !already_reaped;
                } else {
                    match entry {
                        ProtectedRunEntry::PendingCold {
                            cancel_token,
                            process_identity: stored_identity,
                        }
                        | ProtectedRunEntry::PendingWarmRetained {
                            cancel_token,
                            process_identity: stored_identity,
                            ..
                        } => {
                            *cancel_token = None;
                            *stored_identity = merged_identity;
                        }
                        ProtectedRunEntry::NoDispatch | ProtectedRunEntry::Reaped { .. } => {}
                    }
                }
            }
        }
        if newly_reaped {
            registry.reaped_fifo.push_back(response.run_id.clone());
        }
        registry.note_warm_reap_progress();
    }

    /// Mark a registered protected run that never dispatched a child process
    /// (for example when disconnected while waiting in `LaneScheduler`) as `NoDispatch`.
    pub fn mark_protected_run_not_started(&self, run_id: &str) {
        let mut registry = self
            .run_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = registry.protected_runs.get_mut(run_id)
            && matches!(
                entry,
                ProtectedRunEntry::PendingCold { .. }
                    | ProtectedRunEntry::PendingWarmRetained { .. }
            )
        {
            *entry = ProtectedRunEntry::NoDispatch;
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

        if registry.receipt_recovery_blocked || registry.recovered_unknown.contains(run_id) {
            return FenceAttempt::Immediate(self.unknown_protected_receipt(run_id));
        }

        if let Some(entry) = registry.protected_runs.get_mut(run_id) {
            if let ProtectedRunEntry::PendingCold {
                cancel_token: Some(token),
                ..
            }
            | ProtectedRunEntry::PendingWarmRetained {
                cancel_token: Some(token),
                ..
            } = entry
            {
                token.cancel();
            }
            return FenceAttempt::Immediate(ProtectedRunReceipt {
                runner_instance_id: self.runner_instance_id.clone(),
                run_id: run_id.to_owned(),
                outcome: entry.outcome(),
                process_identity: entry.process_identity().cloned(),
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

        registry
            .protected_runs
            .insert(run_id.to_owned(), ProtectedRunEntry::NoDispatch);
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
                outcome: entry.outcome(),
                process_identity: entry.process_identity().cloned(),
            });
        }
        if let Some(&handle) = registry.spilled_reaped.get(run_id) {
            return ReceiptLookup::ReadSpilled(handle);
        }
        ReceiptLookup::Immediate(self.unknown_protected_receipt(run_id))
    }

    pub(in crate::state) async fn spill_candidate_async(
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
        let maybe_token = {
            let registry = self
                .run_registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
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
        };
        if let Some(token) = maybe_token {
            token.cancel();
            true
        } else {
            false
        }
    }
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
            Ok(
                OrphanSweepDisposition::SkippedNotOwned
                | OrphanSweepDisposition::SkippedAlreadyAbsent,
            ) => {}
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

pub(in crate::state) fn protected_process_identity_from_ownership(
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
