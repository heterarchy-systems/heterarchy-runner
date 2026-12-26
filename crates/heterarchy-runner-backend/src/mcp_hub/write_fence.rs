//! DAG driver-epoch fencing, local write-intent ledger, and orchestration-synchronized write execution.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use heterarchy_runner_core::{
    CapabilityScope, DriverEpoch, McpServerRegistration, McpTransportConfig,
    McpTurnActivationState, ProcessLedgerSink,
};
use serde_json::{Map, Value};
use tokio::sync::MutexGuard;
use uuid::Uuid;

use super::stdio_slot::{PrewarmedStdioSlot, StdioSlotState};
use super::{McpBridgeReply, McpHubError, McpHubRuntimeContext, RunnerMcpHub};
use crate::mcp_security::{
    DagWriteIntentContext, HubWriteIntent, HubWriteIntentStatus, McpCapabilityClaims,
    OrchestrationBeginOutcome, RunWriteFenceSummary, begin_orchestration_write_intent,
    current_epoch_ms, transition_orchestration_write_intent,
};

/// Failure returned when validating or advancing the driver epoch watermark during run registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverEpochRegistrationError {
    Stale { current: i64 },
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
    fn summary(&self, run_id: &str) -> RunWriteFenceSummary {
        let unresolved_intents = self
            .intents
            .iter()
            .filter(|intent| intent.status.is_unresolved())
            .count();
        RunWriteFenceSummary {
            run_id: run_id.to_owned(),
            frozen: self.frozen,
            indeterminate: self.indeterminate,
            highest_epoch: self.highest_epoch,
            unresolved_intents,
        }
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

struct WriteIntentParams<'a> {
    run_key: &'a str,
    intent_id: &'a str,
    driver_epoch: DriverEpoch,
    idempotency_key: &'a str,
    server_id: &'a str,
    tool_name: &'a str,
    now_ms: i64,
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
        let mut store = self.run_contexts.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run context store mutex poisoned".to_owned())
        })?;
        store.insert(run_id, driver_epoch, ctx);
        Ok(())
    }

    fn get_run_context(
        &self,
        run_id: &str,
        dag_run_id: &str,
        driver_epoch: DriverEpoch,
    ) -> Result<Option<DagWriteIntentContext>, McpHubError> {
        let store = self.run_contexts.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run context store mutex poisoned".to_owned())
        })?;
        Ok(store.get(run_id, dag_run_id, driver_epoch))
    }

    pub(super) fn check_driver_epoch(
        &self,
        run_key: &str,
        epoch: Option<DriverEpoch>,
    ) -> Result<(), McpHubError> {
        let store = self.run_fences.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run fence store mutex poisoned".to_owned())
        })?;
        if let Some(rec) = store.entries.get(run_key) {
            let requested = epoch.map_or(0, DriverEpoch::get);
            if requested < rec.highest_epoch {
                return Err(McpHubError::StaleDriverEpoch {
                    requested,
                    current: Some(rec.highest_epoch),
                });
            }
        }
        Ok(())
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
        self.with_driver_epoch_registration(run_key, Some(epoch), || ())
    }

    /// Hold the epoch watermark stable while a synchronous run registration is committed.
    ///
    /// # Errors
    /// Returns [`DriverEpochRegistrationError`] if `epoch` is stale or the watermark lock is poisoned.
    pub(crate) fn with_driver_epoch_registration<T>(
        &self,
        run_key: &str,
        epoch: Option<DriverEpoch>,
        register: impl FnOnce() -> T,
    ) -> Result<T, DriverEpochRegistrationError> {
        let Some(epoch) = epoch else {
            return Ok(register());
        };
        let Ok(mut store) = self.run_fences.lock() else {
            return Err(DriverEpochRegistrationError::LockPoisoned);
        };
        let rec = store.get_or_create_mut(run_key);
        let raw_epoch = epoch.get();
        if raw_epoch < rec.highest_epoch {
            return Err(DriverEpochRegistrationError::Stale {
                current: rec.highest_epoch,
            });
        }
        if raw_epoch > rec.highest_epoch {
            rec.highest_epoch = raw_epoch;
        }
        // Registration only reserves state here. Callers cancel collected runs after this lock drops.
        let result = register();
        drop(store);
        Ok(result)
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
        let mut store = self.run_fences.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run fence store mutex poisoned".to_owned())
        })?;
        let rec = store.get_or_create_mut(run_key);
        match command {
            FreezeWritesCommand::OperatorFreeze { min_driver_epoch } => {
                rec.frozen = true;
                if let Some(epoch) = min_driver_epoch
                    && epoch.get() > rec.highest_epoch
                {
                    rec.highest_epoch = epoch.get();
                }
            }
            FreezeWritesCommand::AdvanceEpochFence {
                expected_driver_epoch,
            } => {
                let raw = expected_driver_epoch.get();
                if raw < rec.highest_epoch {
                    return Err(McpHubError::StaleDriverEpoch {
                        requested: raw,
                        current: Some(rec.highest_epoch),
                    });
                }
                rec.highest_epoch = raw;
            }
        }
        if rec
            .intents
            .iter()
            .any(|intent| intent.status.is_unresolved())
        {
            rec.indeterminate = true;
        }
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
        let store = self.run_fences.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run fence store mutex poisoned".to_owned())
        })?;
        Ok(match store.entries.get(run_key) {
            Some(rec) => (rec.summary(run_key), rec.intents.clone()),
            None => (
                RunWriteFenceSummary {
                    run_id: run_key.to_owned(),
                    frozen: false,
                    indeterminate: false,
                    highest_epoch: 0,
                    unresolved_intents: 0,
                },
                Vec::new(),
            ),
        })
    }

    fn resolve_write_scope(
        &self,
        claims: &McpCapabilityClaims,
    ) -> Result<(Option<DagWriteIntentContext>, i64, Option<DriverEpoch>), McpHubError> {
        match &claims.scope {
            CapabilityScope::Dag {
                dag_run_id,
                driver_epoch,
                ..
            } => {
                let ctx = self
                    .get_run_context(&claims.run_id, dag_run_id, *driver_epoch)?
                    .ok_or_else(|| {
                        McpHubError::WriteLedgerUnavailable(
                            "missing orchestration write-intent context for DAG run".to_owned(),
                        )
                    })?;
                Ok((Some(ctx), driver_epoch.get(), Some(*driver_epoch)))
            }
            CapabilityScope::Interactive { driver_epoch, .. } => {
                Ok((None, driver_epoch.map_or(0, DriverEpoch::get), None))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_fenced_write_tool_call(
        &self,
        mut guard: MutexGuard<'_, StdioSlotState>,
        slot: &Arc<PrewarmedStdioSlot>,
        claims: &McpCapabilityClaims,
        registration: &McpServerRegistration,
        caller_obj: &Map<String, Value>,
        caller_id: Value,
        tool_name: &str,
        idempotency_key: &str,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
        active_turn: &McpTurnActivationState,
    ) -> Result<McpBridgeReply, McpHubError> {
        if !active_turn.is_active() {
            return Err(McpHubError::InactiveTurn);
        }
        let run_key = claims.run_key();
        let (orch_ctx, local_epoch_raw, dag_epoch) = self.resolve_write_scope(claims)?;

        let now_ms = current_epoch_ms();
        let intent_id = self.begin_local_write_intent(
            run_key,
            local_epoch_raw,
            idempotency_key,
            &registration.server_id,
            tool_name,
            now_ms,
        )?;

        let mut sent_ms = current_epoch_ms();
        if let (Some(ctx), Some(driver_epoch)) = (orch_ctx.as_ref(), dag_epoch) {
            let intent = WriteIntentParams {
                run_key,
                intent_id: &intent_id,
                driver_epoch,
                idempotency_key,
                server_id: &registration.server_id,
                tool_name,
                now_ms,
            };
            if !active_turn.is_active() {
                self.remove_local_intended_write(run_key, &intent_id);
                return Err(McpHubError::InactiveTurn);
            }
            drop(guard);
            self.begin_orchestration_write_phase(ctx, &intent).await?;
            guard = slot.gate.lock().await;
            sent_ms = self
                .commit_orchestration_sent_phase(
                    &mut guard,
                    slot,
                    ctx,
                    &intent,
                    registration,
                    runtime,
                    ledger_sink,
                    active_turn,
                )
                .await?;
        }

        if !active_turn.is_active() {
            if let Some(ctx) = orch_ctx.as_ref() {
                self.abort_intent_unknown(
                    ctx,
                    run_key,
                    &intent_id,
                    HubWriteIntentStatus::Sent,
                    "CLI turn ended before upstream send",
                )
                .await;
            } else {
                self.remove_local_intended_write(run_key, &intent_id);
            }
            return Err(McpHubError::InactiveTurn);
        }

        self.transition_local_write_intent(
            run_key,
            &intent_id,
            HubWriteIntentStatus::Sent,
            None,
            sent_ms,
        );

        let rpc_result = self
            .dispatch_authorized_request(
                &mut guard,
                slot,
                registration,
                caller_obj,
                caller_id,
                runtime,
                ledger_sink,
                false,
                active_turn,
            )
            .await;
        drop(guard);

        self.settle_write_intent_outcome(run_key, &intent_id, orch_ctx.as_ref(), rpc_result)
            .await
    }

    async fn begin_orchestration_write_phase(
        &self,
        ctx: &DagWriteIntentContext,
        intent: &WriteIntentParams<'_>,
    ) -> Result<(), McpHubError> {
        let outcome = begin_orchestration_write_intent(
            ctx,
            intent.intent_id,
            intent.driver_epoch,
            intent.idempotency_key,
            intent.server_id,
            intent.tool_name,
            intent.now_ms,
        )
        .await;
        match outcome {
            OrchestrationBeginOutcome::Accepted { .. } => Ok(()),
            OrchestrationBeginOutcome::Duplicate => {
                self.remove_local_intended_write(intent.run_key, intent.intent_id);
                Err(McpHubError::DuplicateWriteIntent {
                    idempotency_key: intent.idempotency_key.to_owned(),
                })
            }
            OrchestrationBeginOutcome::StaleEpoch { current_epoch } => {
                self.remove_local_intended_write(intent.run_key, intent.intent_id);
                Err(McpHubError::StaleDriverEpoch {
                    requested: intent.driver_epoch.get(),
                    current: current_epoch,
                })
            }
            OrchestrationBeginOutcome::WriteFrozen => {
                self.remove_local_intended_write(intent.run_key, intent.intent_id);
                let _ = self.apply_freeze_command(
                    intent.run_key,
                    FreezeWritesCommand::AdvanceEpochFence {
                        expected_driver_epoch: intent.driver_epoch,
                    },
                );
                Err(McpHubError::WriteFrozen {
                    run_id: intent.run_key.to_owned(),
                })
            }
            OrchestrationBeginOutcome::RunIndeterminate => {
                self.remove_local_intended_write(intent.run_key, intent.intent_id);
                Err(McpHubError::RunIndeterminate {
                    run_id: intent.run_key.to_owned(),
                })
            }
            OrchestrationBeginOutcome::TransportError(msg) => {
                self.remove_local_intended_write(intent.run_key, intent.intent_id);
                Err(McpHubError::WriteLedgerUnavailable(msg))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_orchestration_sent_phase(
        &self,
        guard: &mut StdioSlotState,
        slot: &PrewarmedStdioSlot,
        ctx: &DagWriteIntentContext,
        intent: &WriteIntentParams<'_>,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
        active_turn: &McpTurnActivationState,
    ) -> Result<i64, McpHubError> {
        let pre_send_err = if self.shutting_down.load(Ordering::Acquire) {
            Some(McpHubError::ShuttingDown)
        } else if guard.removed {
            Some(McpHubError::ServerDisabled {
                server_id: registration.server_id.clone(),
            })
        } else if !active_turn.is_active() {
            Some(McpHubError::InactiveTurn)
        } else if let Err(err) = self.recheck_local_fence(intent.run_key, intent.driver_epoch.get())
        {
            Some(err)
        } else if matches!(registration.transport, McpTransportConfig::Stdio { .. }) {
            self.ensure_live_child(guard, slot, registration, runtime, ledger_sink)
                .await
                .err()
        } else {
            None
        };
        if let Some(err) = pre_send_err {
            self.abort_intent_unknown(
                ctx,
                intent.run_key,
                intent.intent_id,
                HubWriteIntentStatus::Intended,
                &err.to_string(),
            )
            .await;
            return Err(err);
        }

        let sent_ms = current_epoch_ms();
        if let Err(err) = transition_orchestration_write_intent(
            ctx,
            intent.intent_id,
            HubWriteIntentStatus::Intended,
            HubWriteIntentStatus::Sent,
            None,
            sent_ms,
        )
        .await
        {
            self.remove_local_intended_write(intent.run_key, intent.intent_id);
            let lower = err.to_ascii_lowercase();
            if err.contains("409") || lower.contains("frozen") || lower.contains("indeterminate") {
                let _ = self.apply_freeze_command(
                    intent.run_key,
                    FreezeWritesCommand::AdvanceEpochFence {
                        expected_driver_epoch: intent.driver_epoch,
                    },
                );
                return Err(McpHubError::WriteFrozen {
                    run_id: intent.run_key.to_owned(),
                });
            }
            return Err(McpHubError::WriteLedgerUnavailable(err));
        }
        if let Err(err) = self.recheck_local_fence(intent.run_key, intent.driver_epoch.get()) {
            self.abort_intent_unknown(
                ctx,
                intent.run_key,
                intent.intent_id,
                HubWriteIntentStatus::Sent,
                "aborted locally before upstream send",
            )
            .await;
            return Err(err);
        }
        if !active_turn.is_active() {
            self.abort_intent_unknown(
                ctx,
                intent.run_key,
                intent.intent_id,
                HubWriteIntentStatus::Sent,
                "CLI turn ended before upstream send",
            )
            .await;
            return Err(McpHubError::InactiveTurn);
        }
        Ok(sent_ms)
    }

    async fn abort_intent_unknown(
        &self,
        ctx: &DagWriteIntentContext,
        run_key: &str,
        intent_id: &str,
        expected_from: HubWriteIntentStatus,
        detail: &str,
    ) {
        let fail_ms = current_epoch_ms();
        self.transition_local_write_intent(
            run_key,
            intent_id,
            HubWriteIntentStatus::Unknown,
            Some(detail.to_owned()),
            fail_ms,
        );
        transition_orchestration_with_retry(
            ctx,
            intent_id,
            expected_from,
            HubWriteIntentStatus::Unknown,
            Some(detail),
            fail_ms,
        )
        .await;
    }

    async fn settle_write_intent_outcome(
        &self,
        run_key: &str,
        intent_id: &str,
        orch_ctx: Option<&DagWriteIntentContext>,
        rpc_result: Result<McpBridgeReply, McpHubError>,
    ) -> Result<McpBridgeReply, McpHubError> {
        let done_ms = current_epoch_ms();
        match rpc_result {
            Ok(reply) => {
                self.transition_local_write_intent(
                    run_key,
                    intent_id,
                    HubWriteIntentStatus::Confirmed,
                    None,
                    done_ms,
                );
                if let Some(ctx) = orch_ctx {
                    transition_orchestration_with_retry(
                        ctx,
                        intent_id,
                        HubWriteIntentStatus::Sent,
                        HubWriteIntentStatus::Confirmed,
                        None,
                        done_ms,
                    )
                    .await;
                }
                Ok(reply)
            }
            Err(err) => {
                let diag = err.to_string();
                self.transition_local_write_intent(
                    run_key,
                    intent_id,
                    HubWriteIntentStatus::Unknown,
                    Some(diag.clone()),
                    done_ms,
                );
                if let Some(ctx) = orch_ctx {
                    transition_orchestration_with_retry(
                        ctx,
                        intent_id,
                        HubWriteIntentStatus::Sent,
                        HubWriteIntentStatus::Unknown,
                        Some(&diag),
                        done_ms,
                    )
                    .await;
                }
                Err(err)
            }
        }
    }

    pub(super) fn begin_local_write_intent(
        &self,
        run_key: &str,
        driver_epoch: i64,
        idempotency_key: &str,
        server_id: &str,
        tool_name: &str,
        now_ms: i64,
    ) -> Result<String, McpHubError> {
        let mut store = self.run_fences.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run fence store mutex poisoned".to_owned())
        })?;
        let rec = store.get_or_create_mut(run_key);
        if rec.indeterminate {
            return Err(McpHubError::RunIndeterminate {
                run_id: run_key.to_owned(),
            });
        }
        if rec.frozen {
            return Err(McpHubError::WriteFrozen {
                run_id: run_key.to_owned(),
            });
        }
        if driver_epoch < rec.highest_epoch {
            return Err(McpHubError::StaleDriverEpoch {
                requested: driver_epoch,
                current: Some(rec.highest_epoch),
            });
        }
        if driver_epoch > rec.highest_epoch {
            rec.highest_epoch = driver_epoch;
        }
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
            let Some(evict_idx) = rec
                .intents
                .iter()
                .position(|intent| !intent.status.is_unresolved())
            else {
                return Err(McpHubError::WriteLedgerUnavailable(
                    "local write-intent buffer saturated with unresolved intents".to_owned(),
                ));
            };
            rec.intents.remove(evict_idx);
        }
        let intent_id = Uuid::now_v7().to_string();
        rec.intents.push(HubWriteIntent {
            intent_id: intent_id.clone(),
            run_id: run_key.to_owned(),
            driver_epoch,
            idempotency_key: idempotency_key.to_owned(),
            server_id: server_id.to_owned(),
            tool_name: tool_name.to_owned(),
            status: HubWriteIntentStatus::Intended,
            detail: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        });
        Ok(intent_id)
    }

    fn recheck_local_fence(&self, run_key: &str, driver_epoch: i64) -> Result<(), McpHubError> {
        let store = self.run_fences.lock().map_err(|_| {
            McpHubError::WriteLedgerUnavailable("run fence store mutex poisoned".to_owned())
        })?;
        if let Some(rec) = store.entries.get(run_key) {
            if rec.indeterminate {
                return Err(McpHubError::RunIndeterminate {
                    run_id: run_key.to_owned(),
                });
            }
            if rec.frozen {
                return Err(McpHubError::WriteFrozen {
                    run_id: run_key.to_owned(),
                });
            }
            if driver_epoch < rec.highest_epoch {
                return Err(McpHubError::StaleDriverEpoch {
                    requested: driver_epoch,
                    current: Some(rec.highest_epoch),
                });
            }
        }
        Ok(())
    }

    fn remove_local_intended_write(&self, run_key: &str, intent_id: &str) {
        let mut store = self
            .run_fences
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rec) = store.entries.get_mut(run_key) {
            rec.intents.retain(|i| {
                !(i.intent_id == intent_id && i.status == HubWriteIntentStatus::Intended)
            });
        }
    }

    pub(super) fn transition_local_write_intent(
        &self,
        run_key: &str,
        intent_id: &str,
        next_status: HubWriteIntentStatus,
        detail: Option<String>,
        now_ms: i64,
    ) {
        let mut store = self
            .run_fences
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rec) = store.entries.get_mut(run_key)
            && let Some(intent) = rec.intents.iter_mut().find(|i| i.intent_id == intent_id)
        {
            let intent_epoch = intent.driver_epoch;
            intent.status = next_status;
            if detail.is_some() {
                intent.detail = detail;
            }
            intent.updated_at_ms = now_ms;
            if next_status.is_unresolved() && (rec.frozen || intent_epoch < rec.highest_epoch) {
                rec.indeterminate = true;
            }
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
