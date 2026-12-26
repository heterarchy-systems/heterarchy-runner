//! DAG driver-epoch fencing, local write-intent ledger, and orchestration-synchronized write execution.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::MutexGuard as StdMutexGuard;
use std::time::Duration;

use heterarchy_runner_core::{CapabilityScope, DriverEpoch};
use hyper::StatusCode;
use serde_json::{Map, Value};
use tokio::sync::MutexGuard;
use uuid::Uuid;

use super::stdio_slot::{SlotCall, StdioSlotState};
use super::{McpBridgeReply, McpHubError, RunnerMcpHub};
use crate::mcp_security::{
    DagWriteIntentContext, HubWriteIntent, HubWriteIntentStatus, McpCapabilityClaims,
    OrchestrationBeginOutcome, RunWriteFenceSummary, TransitionError,
    begin_orchestration_write_intent, current_epoch_ms, transition_orchestration_write_intent,
};
use crate::sync::lock_or_recover;

/// Failure returned when validating or advancing the driver epoch watermark during run registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverEpochRegistrationError {
    Stale { requested: i64, current: i64 },
    LockPoisoned,
}

/// Explicit write-fence command replacing mutually exclusive freeze/epoch-advance options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreezeWritesCommand {
    /// Seal `frozen = true` for `run_key` and optionally advance its watermark to `min_driver_epoch`.
    OperatorFreeze {
        min_driver_epoch: Option<DriverEpoch>,
    },
    /// Advance the epoch watermark to the exact current owner without setting `frozen = true`.
    AdvanceEpochFence { expected_driver_epoch: DriverEpoch },
}

const MAX_TRACKED_RUN_FENCES: usize = 1_024;
const MAX_RUN_CONTEXTS: usize = 4_096;
pub(super) const MAX_INTENTS_PER_RUN: usize = 512;

#[derive(Debug, Default)]
struct RunFenceRecord {
    frozen: bool,
    indeterminate: bool,
    highest_epoch: i64,
    intents: Vec<HubWriteIntent>,
}

impl RunFenceRecord {
    fn unresolved_intents(&self) -> usize {
        self.intents
            .iter()
            .filter(|intent| intent.status.is_unresolved())
            .count()
    }

    fn summary(&self, run_id: &str) -> RunWriteFenceSummary {
        RunWriteFenceSummary {
            run_id: run_id.to_owned(),
            frozen: self.frozen,
            indeterminate: self.indeterminate,
            highest_epoch: self.highest_epoch,
            unresolved_intents: self.unresolved_intents(),
        }
    }

    const fn ensure_current_epoch(&self, requested: i64) -> Result<(), McpHubError> {
        if requested < self.highest_epoch {
            return Err(McpHubError::StaleDriverEpoch {
                requested,
                current: Some(self.highest_epoch),
            });
        }
        Ok(())
    }

    fn ensure_writable(&self, run_key: &str, driver_epoch: i64) -> Result<(), McpHubError> {
        if self.indeterminate {
            return Err(McpHubError::RunIndeterminate {
                run_id: run_key.to_owned(),
            });
        }
        if self.frozen {
            return Err(McpHubError::WriteFrozen {
                run_id: run_key.to_owned(),
            });
        }
        self.ensure_current_epoch(driver_epoch)
    }
}

#[derive(Debug, Default)]
pub(super) struct RunFenceStore {
    entries: BTreeMap<String, RunFenceRecord>,
    fifo: VecDeque<String>,
}

impl RunFenceStore {
    fn get_or_create_mut(&mut self, run_key: &str) -> &mut RunFenceRecord {
        if !self.entries.contains_key(run_key) {
            while self.entries.len() >= MAX_TRACKED_RUN_FENCES {
                let evict_idx = self.fifo.iter().position(|id| {
                    self.entries
                        .get(id)
                        .is_none_or(|rec| !rec.frozen && !rec.indeterminate)
                });
                let Some(idx) = evict_idx else {
                    break;
                };
                if let Some(evicted) = self.fifo.remove(idx) {
                    self.entries.remove(&evicted);
                }
            }
            self.fifo.push_back(run_key.to_owned());
            self.entries
                .insert(run_key.to_owned(), RunFenceRecord::default());
        }
        self.entries.entry(run_key.to_owned()).or_default()
    }
}

#[derive(Debug, Default)]
pub(super) struct RunContextStore {
    by_run_id: HashMap<String, DagWriteIntentContext>,
    run_id_fifo: VecDeque<String>,
    by_dag_epoch: HashMap<(String, DriverEpoch), DagWriteIntentContext>,
    dag_epoch_fifo: VecDeque<(String, DriverEpoch)>,
}

impl RunContextStore {
    fn insert(&mut self, run_id: String, driver_epoch: DriverEpoch, ctx: DagWriteIntentContext) {
        if !self.by_run_id.contains_key(&run_id) {
            while self.by_run_id.len() >= MAX_RUN_CONTEXTS {
                let Some(oldest) = self.run_id_fifo.pop_front() else {
                    break;
                };
                self.by_run_id.remove(&oldest);
            }
            self.run_id_fifo.push_back(run_id.clone());
        }
        let key = (ctx.dag_run_id.clone(), driver_epoch);
        if !self.by_dag_epoch.contains_key(&key) {
            while self.by_dag_epoch.len() >= MAX_RUN_CONTEXTS {
                let Some(oldest) = self.dag_epoch_fifo.pop_front() else {
                    break;
                };
                self.by_dag_epoch.remove(&oldest);
            }
            self.dag_epoch_fifo.push_back(key.clone());
        }
        self.by_dag_epoch.insert(key, ctx.clone());
        self.by_run_id.insert(run_id, ctx);
    }

    fn get(
        &self,
        run_id: &str,
        dag_run_id: &str,
        driver_epoch: DriverEpoch,
    ) -> Option<DagWriteIntentContext> {
        if let Some(ctx) = self
            .by_dag_epoch
            .get(&(dag_run_id.to_owned(), driver_epoch))
        {
            return Some(ctx.clone());
        }
        self.by_run_id.get(run_id).cloned()
    }
}

/// An admitted local intent and, for DAG runs, the durable ledger that must agree with it.
pub(super) struct FencedWrite {
    ledger: Option<DagWriteIntentContext>,
    intent: HubWriteIntent,
}

impl RunnerMcpHub {
    /// Associate validated orchestration write-intent metadata with an admitted DAG CLI `run_id`
    /// and its `(dag_run_id, driver_epoch)` pair for warm-session continuity.
    ///
    /// # Errors
    /// Returns [`McpHubError::WriteLedgerUnavailable`] if the context store mutex is poisoned.
    pub fn register_run_context(
        &self,
        run_id: String,
        driver_epoch: DriverEpoch,
        ctx: DagWriteIntentContext,
    ) -> Result<(), McpHubError> {
        self.lock_contexts()?.insert(run_id, driver_epoch, ctx);
        Ok(())
    }

    /// Fences fail closed: a poisoned store must never look like an open one.
    fn lock_fences(&self) -> Result<StdMutexGuard<'_, RunFenceStore>, McpHubError> {
        self.run_fences.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run fence store mutex poisoned".to_owned())
        })
    }

    fn lock_contexts(&self) -> Result<StdMutexGuard<'_, RunContextStore>, McpHubError> {
        self.run_contexts.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run context store mutex poisoned".to_owned())
        })
    }

    pub(super) fn check_driver_epoch(
        &self,
        run_key: &str,
        epoch: Option<DriverEpoch>,
    ) -> Result<(), McpHubError> {
        self.lock_fences()?
            .entries
            .get(run_key)
            .map_or(Ok(()), |record| {
                record.ensure_current_epoch(epoch.map_or(0, DriverEpoch::get))
            })
    }

    /// Reject lower `driver_epoch` values for an active run family or advance its epoch watermark.
    ///
    /// # Errors
    /// Returns [`DriverEpochRegistrationError`] if `epoch` is stale or the fence lock is poisoned.
    pub fn check_or_advance_driver_epoch(
        &self,
        run_key: &str,
        epoch: DriverEpoch,
    ) -> Result<(), DriverEpochRegistrationError> {
        self.with_driver_epoch_registration(run_key, Some(epoch), || Ok(()))
    }

    /// Hold the epoch watermark stable while a synchronous run registration is committed.
    ///
    /// # Errors
    /// Returns [`DriverEpochRegistrationError`] if `epoch` is stale or the watermark lock is poisoned.
    pub(crate) fn with_driver_epoch_registration<T, E: From<DriverEpochRegistrationError>>(
        &self,
        run_key: &str,
        epoch: Option<DriverEpoch>,
        register: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let Some(epoch) = epoch else {
            return register();
        };
        let mut store = self
            .run_fences
            .lock()
            .map_err(|_| DriverEpochRegistrationError::LockPoisoned)?;
        let rec = store.get_or_create_mut(run_key);
        let raw_epoch = epoch.get();
        if raw_epoch < rec.highest_epoch {
            return Err(DriverEpochRegistrationError::Stale {
                requested: raw_epoch,
                current: rec.highest_epoch,
            }
            .into());
        }
        rec.highest_epoch = raw_epoch;
        // Registration only reserves state here. Callers cancel collected runs after this lock drops.
        register()
    }

    /// Apply an explicit [`FreezeWritesCommand`] to `run_key`, failing closed if the fence lock is poisoned.
    ///
    /// # Errors
    /// Returns [`McpHubError::StaleDriverEpoch`] when advancing with a stale epoch or
    /// [`McpHubError::WriteLedgerUnavailable`] when the fence mutex is poisoned.
    pub fn apply_freeze_command(
        &self,
        run_key: &str,
        command: FreezeWritesCommand,
    ) -> Result<RunWriteFenceSummary, McpHubError> {
        let mut store = self.lock_fences()?;
        let rec = store.get_or_create_mut(run_key);
        match command {
            FreezeWritesCommand::OperatorFreeze { min_driver_epoch } => {
                rec.frozen = true;
                rec.highest_epoch = rec
                    .highest_epoch
                    .max(min_driver_epoch.map_or(0, DriverEpoch::get));
            }
            FreezeWritesCommand::AdvanceEpochFence {
                expected_driver_epoch,
            } => {
                let epoch = expected_driver_epoch.get();
                rec.ensure_current_epoch(epoch)?;
                rec.highest_epoch = epoch;
            }
        }
        rec.indeterminate |= rec.unresolved_intents() > 0;
        Ok(rec.summary(run_key))
    }

    /// Return the current write-fence summary and recorded intents for `run_key`.
    ///
    /// # Errors
    /// Returns [`McpHubError::WriteLedgerUnavailable`] if the fence store mutex is poisoned.
    pub fn list_run_write_intents(
        &self,
        run_key: &str,
    ) -> Result<(RunWriteFenceSummary, Vec<HubWriteIntent>), McpHubError> {
        let store = self.lock_fences()?;
        Ok(match store.entries.get(run_key) {
            Some(rec) => (rec.summary(run_key), rec.intents.clone()),
            None => (RunFenceRecord::default().summary(run_key), Vec::new()),
        })
    }

    /// Admit one external write locally, resolving the durable ledger a DAG run must also use.
    pub(super) fn begin_fenced_write(
        &self,
        claims: &McpCapabilityClaims,
        server_id: &str,
        tool_name: &str,
        idempotency_key: &str,
    ) -> Result<FencedWrite, McpHubError> {
        let ledger = match &claims.scope {
            CapabilityScope::Dag {
                dag_run_id,
                driver_epoch,
                ..
            } => {
                let ledger = self
                    .lock_contexts()?
                    .get(&claims.run_id, dag_run_id, *driver_epoch);
                Some(ledger.ok_or_else(|| {
                    McpHubError::WriteLedgerUnavailable(
                        "missing orchestration write-intent context for DAG run".to_owned(),
                    )
                })?)
            }
            CapabilityScope::Interactive { .. } => None,
        };
        let intent = self.begin_local_write_intent(
            claims.run_key(),
            claims.driver_epoch().map_or(0, DriverEpoch::get),
            idempotency_key,
            server_id,
            tool_name,
        )?;
        Ok(FencedWrite { ledger, intent })
    }

    /// Send an admitted write exactly once, recording `Sent` before it can reach the server.
    pub(super) async fn execute_fenced_write<'a>(
        &self,
        call: SlotCall<'a>,
        mut state: MutexGuard<'a, StdioSlotState>,
        write: FencedWrite,
        request: &Map<String, Value>,
        caller_id: &Value,
    ) -> Result<McpBridgeReply, McpHubError> {
        let FencedWrite { ledger, intent } = write;
        if let Err(err) = call.turn.ensure_active() {
            self.remove_local_intended_write(&intent);
            return Err(err);
        }
        let mut sent_ms = current_epoch_ms();
        if let Some(ledger) = &ledger {
            // The ledger round trip must not hold up other callers of this server.
            drop(state);
            self.begin_ledger_intent(ledger, &intent).await?;
            state = call.slot.gate.lock().await;
            sent_ms = self
                .commit_ledger_sent(call, &mut state, ledger, &intent)
                .await?;
        }
        self.transition_local_write_intent(&intent, HubWriteIntentStatus::Sent, None, sent_ms);
        let reply = call
            .send_request(&mut state, request, caller_id, false)
            .await;
        drop(state);

        let (outcome, detail) = match &reply {
            Ok(_) => (HubWriteIntentStatus::Confirmed, None),
            Err(err) => (HubWriteIntentStatus::Unknown, Some(err.to_string())),
        };
        self.settle_intent(
            ledger.as_ref(),
            &intent,
            HubWriteIntentStatus::Sent,
            outcome,
            detail,
        )
        .await;
        reply
    }

    async fn begin_ledger_intent(
        &self,
        ledger: &DagWriteIntentContext,
        intent: &HubWriteIntent,
    ) -> Result<(), McpHubError> {
        let run_id = intent.run_id.clone();
        let refusal = match begin_orchestration_write_intent(ledger, intent).await {
            OrchestrationBeginOutcome::Accepted => return Ok(()),
            OrchestrationBeginOutcome::Duplicate => McpHubError::DuplicateWriteIntent {
                idempotency_key: intent.idempotency_key.clone(),
            },
            OrchestrationBeginOutcome::StaleEpoch { current_epoch } => {
                McpHubError::StaleDriverEpoch {
                    requested: intent.driver_epoch,
                    current: current_epoch,
                }
            }
            OrchestrationBeginOutcome::WriteFrozen => McpHubError::WriteFrozen { run_id },
            OrchestrationBeginOutcome::RunIndeterminate => McpHubError::RunIndeterminate { run_id },
            OrchestrationBeginOutcome::TransportError(message) => {
                McpHubError::WriteLedgerUnavailable(message)
            }
        };
        self.remove_local_intended_write(intent);
        if matches!(refusal, McpHubError::WriteFrozen { .. }) {
            self.advance_epoch_fence(intent);
        }
        Err(refusal)
    }

    /// Recheck every admission condition, then persist `Sent` in the durable ledger.
    async fn commit_ledger_sent(
        &self,
        call: SlotCall<'_>,
        state: &mut StdioSlotState,
        ledger: &DagWriteIntentContext,
        intent: &HubWriteIntent,
    ) -> Result<i64, McpHubError> {
        let ready = async {
            self.ensure_slot_open(state, call.registration)?;
            call.turn.ensure_active()?;
            self.recheck_local_fence(intent)?;
            call.ensure_live_child(state).await
        };
        if let Err(err) = ready.await {
            self.abort_ledger_intent(
                ledger,
                intent,
                HubWriteIntentStatus::Intended,
                err.to_string(),
            )
            .await;
            return Err(err);
        }

        let sent_ms = current_epoch_ms();
        if let Err(err) = transition_orchestration_write_intent(
            ledger,
            &intent.intent_id,
            HubWriteIntentStatus::Intended,
            HubWriteIntentStatus::Sent,
            None,
            sent_ms,
        )
        .await
        {
            self.remove_local_intended_write(intent);
            if matches!(err, TransitionError::Rejected(StatusCode::CONFLICT)) {
                self.advance_epoch_fence(intent);
                return Err(McpHubError::WriteFrozen {
                    run_id: intent.run_id.clone(),
                });
            }
            return Err(McpHubError::WriteLedgerUnavailable(err.to_string()));
        }
        let still_valid = self
            .recheck_local_fence(intent)
            .map_err(|err| (err, "aborted locally before upstream send"))
            .and_then(|()| {
                call.turn
                    .ensure_active()
                    .map_err(|err| (err, "CLI turn ended before upstream send"))
            });
        if let Err((err, detail)) = still_valid {
            self.abort_ledger_intent(
                ledger,
                intent,
                HubWriteIntentStatus::Sent,
                detail.to_owned(),
            )
            .await;
            return Err(err);
        }
        Ok(sent_ms)
    }

    async fn abort_ledger_intent(
        &self,
        ledger: &DagWriteIntentContext,
        intent: &HubWriteIntent,
        ledger_status: HubWriteIntentStatus,
        detail: String,
    ) {
        self.settle_intent(
            Some(ledger),
            intent,
            ledger_status,
            HubWriteIntentStatus::Unknown,
            Some(detail),
        )
        .await;
    }

    async fn settle_intent(
        &self,
        ledger: Option<&DagWriteIntentContext>,
        intent: &HubWriteIntent,
        ledger_status: HubWriteIntentStatus,
        outcome: HubWriteIntentStatus,
        detail: Option<String>,
    ) {
        let now_ms = current_epoch_ms();
        self.transition_local_write_intent(intent, outcome, detail.clone(), now_ms);
        if let Some(ledger) = ledger {
            transition_orchestration_with_retry(
                ledger,
                &intent.intent_id,
                ledger_status,
                outcome,
                detail.as_deref(),
                now_ms,
            )
            .await;
        }
    }

    /// Best effort: a newer local epoch already fences the owner that orchestration rejected.
    fn advance_epoch_fence(&self, intent: &HubWriteIntent) {
        if let Some(expected_driver_epoch) = DriverEpoch::new(intent.driver_epoch) {
            let _ = self.apply_freeze_command(
                &intent.run_id,
                FreezeWritesCommand::AdvanceEpochFence {
                    expected_driver_epoch,
                },
            );
        }
    }

    pub(super) fn begin_local_write_intent(
        &self,
        run_key: &str,
        driver_epoch: i64,
        idempotency_key: &str,
        server_id: &str,
        tool_name: &str,
    ) -> Result<HubWriteIntent, McpHubError> {
        let mut store = self.lock_fences()?;
        let rec = store.get_or_create_mut(run_key);
        rec.ensure_writable(run_key, driver_epoch)?;
        rec.highest_epoch = driver_epoch;
        if rec
            .intents
            .iter()
            .any(|existing| existing.idempotency_key == idempotency_key)
        {
            return Err(McpHubError::DuplicateWriteIntent {
                idempotency_key: idempotency_key.to_owned(),
            });
        }
        if rec.intents.len() >= MAX_INTENTS_PER_RUN {
            let evict_idx = rec
                .intents
                .iter()
                .position(|intent| !intent.status.is_unresolved())
                .ok_or_else(|| {
                    McpHubError::WriteLedgerUnavailable(
                        "local write-intent buffer saturated with unresolved intents".to_owned(),
                    )
                })?;
            rec.intents.remove(evict_idx);
        }
        let now_ms = current_epoch_ms();
        let intent = HubWriteIntent {
            intent_id: Uuid::now_v7().to_string(),
            run_id: run_key.to_owned(),
            driver_epoch,
            idempotency_key: idempotency_key.to_owned(),
            server_id: server_id.to_owned(),
            tool_name: tool_name.to_owned(),
            status: HubWriteIntentStatus::Intended,
            detail: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        rec.intents.push(intent.clone());
        Ok(intent)
    }

    fn recheck_local_fence(&self, intent: &HubWriteIntent) -> Result<(), McpHubError> {
        self.lock_fences()?
            .entries
            .get(&intent.run_id)
            .map_or(Ok(()), |record| {
                record.ensure_writable(&intent.run_id, intent.driver_epoch)
            })
    }

    fn remove_local_intended_write(&self, intent: &HubWriteIntent) {
        if let Some(rec) = lock_or_recover(&self.run_fences)
            .entries
            .get_mut(&intent.run_id)
        {
            rec.intents.retain(|existing| {
                existing.intent_id != intent.intent_id
                    || existing.status != HubWriteIntentStatus::Intended
            });
        }
    }

    pub(super) fn transition_local_write_intent(
        &self,
        intent: &HubWriteIntent,
        next_status: HubWriteIntentStatus,
        detail: Option<String>,
        now_ms: i64,
    ) {
        let mut store = lock_or_recover(&self.run_fences);
        let Some(rec) = store.entries.get_mut(&intent.run_id) else {
            return;
        };
        if let Some(recorded) = rec
            .intents
            .iter_mut()
            .find(|existing| existing.intent_id == intent.intent_id)
        {
            recorded.status = next_status;
            if detail.is_some() {
                recorded.detail = detail;
            }
            recorded.updated_at_ms = now_ms;
            rec.indeterminate |= next_status.is_unresolved()
                && (rec.frozen || recorded.driver_epoch < rec.highest_epoch);
        }
    }
}

async fn transition_orchestration_with_retry(
    ctx: &DagWriteIntentContext,
    intent_id: &str,
    expected_from: HubWriteIntentStatus,
    next_status: HubWriteIntentStatus,
    detail: Option<&str>,
    updated_at_ms: i64,
) {
    let first = transition_orchestration_write_intent(
        ctx,
        intent_id,
        expected_from,
        next_status,
        detail,
        updated_at_ms,
    )
    .await;
    let Err(first_err) = first else {
        return;
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    if let Err(second_err) = transition_orchestration_write_intent(
        ctx,
        intent_id,
        expected_from,
        next_status,
        detail,
        updated_at_ms,
    )
    .await
    {
        tracing::warn!(
            dag_run_id = %ctx.dag_run_id,
            intent_id = %intent_id,
            ?expected_from,
            ?next_status,
            first_error = %first_err,
            retry_error = %second_err,
            "failed to persist orchestration MCP write-intent transition after retry"
        );
    }
}
