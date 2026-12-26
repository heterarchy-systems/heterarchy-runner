use std::io::Write as _;
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use heterarchy_runner_core::{
    ChildTimingConfig, CliRunRequest, CliRunResponse, CliRunSupervisionOptions, DriverEpoch,
    ExecutionStatus, ProcessLedgerSink, ProcessOwnershipIdentity, ProcessReclamationOutcome,
    ProtectedRunOutcome, TempIsolatedCwd, ValidatedEnvContext, WarmLedgerEvent, failure_response,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::run_registry::{
    MAX_PROTECTED_RUN_RECEIPTS, ProtectedRunEntry, RegisterAttempt, RetainedWarmProcess,
    RunRegistry, WARM_REAP_DRAIN_RETRY_STEP, WARM_REAP_DRAIN_THRESHOLD,
};
use super::{
    ActiveRunRegistrationError, BackendError, DEFAULT_MAX_CONCURRENCY,
    ProtectedRunRegistrationError, RunnerConfig, RunnerState, RuntimeStateMode,
};
use crate::persistence::{MAX_RECEIPT_JOURNAL_RECORDS, RuntimeStateDir};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn ep(raw: i64) -> Result<DriverEpoch, Box<dyn std::error::Error>> {
    Ok(DriverEpoch::try_from(raw)?)
}

fn test_config(state_dir: Option<PathBuf>) -> Result<RunnerConfig, BackendError> {
    Ok(RunnerConfig {
        state_mode: state_dir.map_or(
            RuntimeStateMode::EphemeralInMemory,
            RuntimeStateMode::Persistent,
        ),
        ..RunnerConfig::parse_from(None, None, false)?
    })
}

fn ephemeral_state() -> Result<RunnerState, BackendError> {
    RunnerState::new(&test_config(None)?)
}

async fn receipt_outcome(state: &RunnerState, run_id: &str) -> ProtectedRunOutcome {
    state.protected_run_receipt_async(run_id).await.outcome
}

async fn register_error(
    state: &RunnerState,
    run_id: &str,
) -> Option<ProtectedRunRegistrationError> {
    state
        .register_protected_run_async(run_id, None, None)
        .await
        .err()
}

fn persistent_state(
    prefix: &str,
) -> Result<(TempIsolatedCwd, RunnerState), Box<dyn std::error::Error>> {
    let state_dir = TempIsolatedCwd::new(prefix)?;
    std::fs::set_permissions(state_dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let state = RunnerState::new(&test_config(Some(state_dir.path().to_path_buf()))?)?;
    Ok((state_dir, state))
}

async fn seed_reaped_protected_runs(
    state: &RunnerState,
    count: usize,
    prefix: &str,
    with_identity: bool,
) -> TestResult {
    for index in 0..count {
        let run_id = format!("{prefix}-{index}");
        let (_tok, guard) = state
            .register_protected_run_async(&run_id, None, None)
            .await?;
        let mut resp = test_response(&run_id, ProcessReclamationOutcome::Reaped)?;
        if with_identity {
            let pid = u32::try_from(10_000 + index)?;
            resp.pid = Some(pid);
            resp.pgid = Some(pid);
            resp.boot_id = Some(state.boot_id().to_owned());
            resp.process_start_time = Some(format!("start-{index}"));
        }
        state.complete_protected_run(&resp);
        drop(guard);
    }
    Ok(())
}

async fn assert_stale_protected_not_admitted(
    state: &RunnerState,
    stale_id: &str,
    higher_id: &str,
    higher_token: &CancellationToken,
) {
    assert!(!higher_token.is_cancelled());
    assert_eq!(
        receipt_outcome(state, stale_id).await,
        ProtectedRunOutcome::Unknown
    );
    assert!(state.run_registry.lock().is_ok_and(|registry| {
        !registry.active_runs.contains_key(stale_id)
            && !registry.protected_runs.contains_key(stale_id)
            && registry.active_runs.contains_key(higher_id)
    }));
}

#[test]
fn parse_from_validates_loopback_and_concurrency() -> TestResult {
    let defaults = RunnerConfig::parse_from(None, None, false)?;
    assert_eq!(defaults.bind_addr, "127.0.0.1:8800".parse::<SocketAddr>()?);
    assert_eq!(defaults.max_concurrent_runs, DEFAULT_MAX_CONCURRENCY);

    let custom = RunnerConfig::parse_from(Some(" [::1]:9900 "), Some(" 4 "), false)?;
    assert_eq!(custom.bind_addr, "[::1]:9900".parse::<SocketAddr>()?);
    assert_eq!(custom.max_concurrent_runs, 4);

    assert!(matches!(
        RunnerConfig::parse_from(Some("0.0.0.0:8800"), None, false),
        Err(BackendError::NonLoopbackBindRejected(_))
    ));
    let opted_in = RunnerConfig::parse_from(Some("0.0.0.0:8800"), None, true)?;
    assert_eq!(opted_in.bind_addr, "0.0.0.0:8800".parse::<SocketAddr>()?);

    for bad_conc in ["0", "abc"] {
        assert!(matches!(
            RunnerConfig::parse_from(None, Some(bad_conc), false),
            Err(BackendError::InvalidMaxConcurrency { .. })
        ));
    }
    assert!(matches!(
        RunnerConfig::parse_from(Some("not-an-addr"), None, false),
        Err(BackendError::InvalidBindAddr { .. })
    ));
    Ok(())
}

#[test]
fn active_run_registry_handles_duplicates_cancel_and_drop_cleanup() -> TestResult {
    let state = ephemeral_state()?;

    let (tok, guard) = state.register_active_run_with_epoch("run-1", None, None)?;
    assert_eq!(
        state
            .register_active_run_with_epoch("run-1", None, None)
            .err(),
        Some(ActiveRunRegistrationError::Duplicate)
    );
    assert!(state.cancel_run("run-1") && tok.is_cancelled());

    drop(guard);
    assert!(!state.cancel_run("run-1"));

    let (tok2, _guard2) = state.register_active_run_with_epoch("run-1", None, None)?;
    assert!(!tok2.is_cancelled());
    Ok(())
}

#[test]
fn higher_epoch_registration_cancels_only_lower_epoch_cold_runs_for_same_dag() -> TestResult {
    let state = ephemeral_state()?;
    let (dag_ep1, _g1) =
        state.register_active_run_with_epoch("cold-ep1", Some("dag-a"), Some(ep(1)?))?;
    let (other_dag, _g2) =
        state.register_active_run_with_epoch("other-ep1", Some("dag-b"), Some(ep(1)?))?;
    let (dag_ep2_a, _g3) =
        state.register_active_run_with_epoch("cold-ep2-a", Some("dag-a"), Some(ep(2)?))?;
    let (dag_ep2_b, _g4) =
        state.register_active_run_with_epoch("cold-ep2-b", Some("dag-a"), Some(ep(2)?))?;
    assert!(dag_ep1.is_cancelled());
    assert!(!other_dag.is_cancelled() && !dag_ep2_a.is_cancelled() && !dag_ep2_b.is_cancelled());
    Ok(())
}

#[tokio::test]
async fn cold_and_protected_registration_recheck_epoch_after_higher_owner_registers() -> TestResult
{
    let state = ephemeral_state()?;
    assert_eq!(
        state
            .mcp_hub()
            .check_or_advance_driver_epoch("dag-a", ep(1)?),
        Ok(())
    );

    let (cold_higher, _cold_guard) =
        state.register_active_run_with_epoch("cold-ep2", Some("dag-a"), Some(ep(2)?))?;
    assert_eq!(
        state
            .register_active_run_with_epoch("late-cold-ep1", Some("dag-a"), Some(ep(1)?))
            .err(),
        Some(ActiveRunRegistrationError::StaleDriverEpoch {
            requested: 1,
            current: 2
        })
    );
    assert!(!cold_higher.is_cancelled());
    assert!(state.run_registry.lock().is_ok_and(|r| {
        !r.active_runs.contains_key("late-cold-ep1") && r.active_runs.contains_key("cold-ep2")
    }));

    assert_eq!(
        state
            .mcp_hub()
            .check_or_advance_driver_epoch("dag-b", ep(1)?),
        Ok(())
    );
    let (prot_higher, _prot_guard) = state
        .register_protected_run_async("protected-ep2", Some("dag-b"), Some(ep(2)?))
        .await?;
    assert!(matches!(
        state
            .register_protected_run_async("late-protected-ep1", Some("dag-b"), Some(ep(1)?))
            .await,
        Err(ProtectedRunRegistrationError::StaleDriverEpoch {
            requested: 1,
            current: 2
        })
    ));
    assert_stale_protected_not_admitted(
        &state,
        "late-protected-ep1",
        "protected-ep2",
        &prot_higher,
    )
    .await;
    Ok(())
}

#[tokio::test]
async fn protected_registration_rechecks_epoch_after_receipt_spill() -> TestResult {
    let (_state_dir, state) = persistent_state("heterarchy-spill-epoch-")?;
    seed_reaped_protected_runs(&state, MAX_PROTECTED_RUN_RECEIPTS, "spill-epoch", false).await?;

    assert_eq!(
        state
            .mcp_hub()
            .check_or_advance_driver_epoch("dag-a", ep(1)?),
        Ok(())
    );
    let RegisterAttempt::NeedSpill(candidate) =
        state.try_register_protected_run_step("late-protected-ep1", Some("dag-a"), Some(ep(1)?))?
    else {
        return Err(std::io::Error::other("expected the full receipt registry to spill").into());
    };
    assert!(state.spill_candidate_async(candidate).await);

    let (higher_token, _higher_guard) = state
        .register_protected_run_async("protected-ep2", Some("dag-a"), Some(ep(2)?))
        .await?;
    assert!(matches!(
        state.try_register_protected_run_step("late-protected-ep1", Some("dag-a"), Some(ep(1)?)),
        Err(ProtectedRunRegistrationError::StaleDriverEpoch {
            requested: 1,
            current: 2
        })
    ));
    assert_stale_protected_not_admitted(
        &state,
        "late-protected-ep1",
        "protected-ep2",
        &higher_token,
    )
    .await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn warm_retained_reconciliation_checks_pending_order_and_ledger_key() -> TestResult {
    let state = ephemeral_state()?;
    let ownership = ProcessOwnershipIdentity {
        pid: 42,
        pgid: 42,
        boot_id: state.boot_id().to_owned(),
        start_time: "exited-immediately".to_owned(),
    };
    let make_warm = |run_id: &str| -> serde_json::Result<CliRunResponse> {
        let mut resp = test_response(run_id, ProcessReclamationOutcome::WarmRetained)?;
        resp.execution_status = ExecutionStatus::Completed;
        resp.pid = Some(ownership.pid);
        resp.pgid = Some(ownership.pgid);
        resp.boot_id = Some(ownership.boot_id.clone());
        resp.process_start_time = Some(ownership.start_time.clone());
        Ok(resp)
    };

    // Case 1: turn retained before reap event stays Pending and rejects duplicates until reaped.
    let (_t1, g1) = state
        .register_protected_run_async("warm-reconcile-first", None, None)
        .await?;
    state.complete_protected_run(&make_warm("warm-reconcile-first")?);
    let pending = state
        .protected_run_receipt_async("warm-reconcile-first")
        .await;
    assert_eq!(pending.outcome, ProtectedRunOutcome::Pending);
    assert!(pending.process_identity.is_some());
    assert_eq!(
        register_error(&state, "warm-reconcile-first").await,
        Some(ProtectedRunRegistrationError::Duplicate)
    );
    state
        .apply_warm_ledger_event(WarmLedgerEvent::WarmSessionTurnRetained {
            run_id: "warm-reconcile-first".to_owned(),
            ledger_key: "warm-process-first".to_owned(),
            ownership: ownership.clone(),
        })
        .await;
    state
        .apply_warm_ledger_event(WarmLedgerEvent::WarmSessionReaped {
            ledger_key: "warm-process-first".to_owned(),
            ownership: ownership.clone(),
        })
        .await;
    assert_eq!(
        receipt_outcome(&state, "warm-reconcile-first").await,
        ProtectedRunOutcome::Reaped
    );
    drop(g1);

    // Case 2: reap event arriving before turn-retained/completion still reconciles cleanly.
    let (_t2, g2) = state
        .register_protected_run_async("warm-reconcile-second", None, None)
        .await?;
    state
        .apply_warm_ledger_event(WarmLedgerEvent::WarmSessionReaped {
            ledger_key: "warm-process-second".to_owned(),
            ownership: ownership.clone(),
        })
        .await;
    state
        .apply_warm_ledger_event(WarmLedgerEvent::WarmSessionTurnRetained {
            run_id: "warm-reconcile-second".to_owned(),
            ledger_key: "warm-process-second".to_owned(),
            ownership: ownership.clone(),
        })
        .await;
    let second = make_warm("warm-reconcile-second")?;
    state.complete_protected_run(&second);
    assert_eq!(
        receipt_outcome(&state, "warm-reconcile-second").await,
        ProtectedRunOutcome::Reaped
    );
    assert_eq!(
        (second.process_reclamation, second.execution_status),
        (
            ProcessReclamationOutcome::WarmRetained,
            ExecutionStatus::Completed
        )
    );
    drop(g2);

    // Case 3: a reaped ledger key for a different warm session does not match a reused PID.
    let (_t3, g3) = state
        .register_protected_run_async("warm-reconcile-reused-pid", None, None)
        .await?;
    state.complete_protected_run(&make_warm("warm-reconcile-reused-pid")?);
    state
        .apply_warm_ledger_event(WarmLedgerEvent::WarmSessionTurnRetained {
            run_id: "warm-reconcile-reused-pid".to_owned(),
            ledger_key: "warm-process-new".to_owned(),
            ownership: ownership.clone(),
        })
        .await;
    state
        .apply_warm_ledger_event(WarmLedgerEvent::WarmSessionReaped {
            ledger_key: "warm-process-old".to_owned(),
            ownership,
        })
        .await;
    assert_eq!(
        receipt_outcome(&state, "warm-reconcile-reused-pid").await,
        ProtectedRunOutcome::Pending
    );
    drop(g3);
    Ok(())
}

#[test]
fn warm_receipt_drain_pressure_has_hysteresis_and_reaped_entries_spill() {
    let mut registry = RunRegistry::default();
    let ownership = ProcessOwnershipIdentity {
        pid: 42,
        pgid: 42,
        boot_id: "boot-a".to_owned(),
        start_time: "start-a".to_owned(),
    };
    let insert_warm = |registry: &mut RunRegistry, prefix: &str, count: usize| {
        for index in 0..count {
            registry.protected_runs.insert(
                format!("{prefix}-{index}"),
                ProtectedRunEntry::Pending {
                    cancel_token: None,
                    process_identity: None,
                    retained: Some(RetainedWarmProcess {
                        ledger_key: "warm-process-pressure".to_owned(),
                        ownership: ownership.clone(),
                    }),
                },
            );
        }
    };
    insert_warm(&mut registry, "warm-pressure", WARM_REAP_DRAIN_THRESHOLD);
    assert!(registry.should_drain_idle_warm_sessions());
    assert!(!registry.should_drain_idle_warm_sessions());

    insert_warm(
        &mut registry,
        "warm-pressure-extra",
        WARM_REAP_DRAIN_RETRY_STEP,
    );
    assert!(registry.should_drain_idle_warm_sessions());

    let retained_count = registry.protected_runs.len();
    registry.reconcile_reaped_warm_process("warm-process-pressure", &ownership);
    assert_eq!(registry.protected_runs.len(), retained_count);
    assert_eq!(registry.pending_warm_retained_receipts(), 0);
    assert!(!registry.should_drain_idle_warm_sessions());
    assert!(registry.select_reaped_spill_candidate().is_some());
}

#[tokio::test]
async fn protected_pre_cancel_receipt_is_permanent_and_capacity_fails_closed() -> TestResult {
    let state = ephemeral_state()?;

    assert_eq!(
        state
            .cancel_or_fence_protected_run_async("fenced-run")
            .await
            .outcome,
        ProtectedRunOutcome::NoDispatch
    );
    assert_eq!(
        register_error(&state, "fenced-run").await,
        Some(ProtectedRunRegistrationError::PreCancelled)
    );

    for index in 0..(MAX_PROTECTED_RUN_RECEIPTS - 1) {
        assert_eq!(
            state
                .cancel_or_fence_protected_run_async(&format!("fill-{index}"))
                .await
                .outcome,
            ProtectedRunOutcome::NoDispatch
        );
    }

    assert_eq!(
        receipt_outcome(&state, "fenced-run").await,
        ProtectedRunOutcome::NoDispatch
    );
    assert_eq!(
        register_error(&state, "fenced-run").await,
        Some(ProtectedRunRegistrationError::PreCancelled)
    );
    assert_eq!(
        state
            .cancel_or_fence_protected_run_async("capacity-exhausted")
            .await
            .outcome,
        ProtectedRunOutcome::Unknown
    );
    assert_eq!(
        register_error(&state, "capacity-exhausted").await,
        Some(ProtectedRunRegistrationError::Capacity)
    );
    Ok(())
}

#[tokio::test]
async fn protected_completion_distinguishes_no_dispatch_reaped_and_unconfirmed() -> TestResult {
    let state = ephemeral_state()?;
    let (token, guard) = state
        .register_protected_run_async("protected-1", None, None)
        .await?;
    assert!(!token.is_cancelled() && !state.cancel_run("protected-1") && !token.is_cancelled());
    assert_eq!(
        state
            .cancel_or_fence_protected_run_async("protected-1")
            .await
            .outcome,
        ProtectedRunOutcome::Pending
    );
    assert!(token.is_cancelled());

    state.complete_protected_run(&test_response(
        "protected-1",
        ProcessReclamationOutcome::NotStarted,
    )?);
    assert_eq!(
        receipt_outcome(&state, "protected-1").await,
        ProtectedRunOutcome::NoDispatch
    );
    drop(guard);

    let (token, guard) = state
        .register_protected_run_async("protected-2", None, None)
        .await?;
    assert!(!token.is_cancelled());
    state.complete_protected_run(&test_response(
        "protected-2",
        ProcessReclamationOutcome::Unconfirmed,
    )?);
    assert_eq!(
        receipt_outcome(&state, "protected-2").await,
        ProtectedRunOutcome::Pending
    );
    drop(guard);

    let (token, guard) = state
        .register_protected_run_async("protected-3", None, None)
        .await?;
    assert!(!token.is_cancelled());
    let mut response = test_response("protected-3", ProcessReclamationOutcome::Reaped)?;
    response.pid = Some(10);
    response.pgid = Some(10);
    response.boot_id = Some(state.boot_id().to_owned());
    response.process_start_time = Some("verified-start".to_owned());
    state.complete_protected_run(&response);
    let receipt = state.protected_run_receipt_async("protected-3").await;
    assert_eq!(receipt.outcome, ProtectedRunOutcome::Reaped);
    assert_eq!(receipt.process_identity.as_ref().map(|id| id.pid), Some(10));
    drop(guard);
    Ok(())
}

#[tokio::test]
async fn reaped_protected_receipts_spill_to_disk_beyond_5000_runs_while_preserving_fences()
-> TestResult {
    let (state_dir, state) = persistent_state("heterarchy-receipt-spill-")?;
    assert_eq!(
        state
            .cancel_or_fence_protected_run_async("pinned-fence")
            .await
            .outcome,
        ProtectedRunOutcome::NoDispatch
    );

    seed_reaped_protected_runs(&state, MAX_PROTECTED_RUN_RECEIPTS + 950, "seq-reaped", true)
        .await?;

    let in_memory_count = state
        .run_registry
        .lock()
        .map_err(|_| "lock poisoned")?
        .protected_runs
        .len();
    assert!(in_memory_count <= MAX_PROTECTED_RUN_RECEIPTS);
    let journal_path = state_dir.path().join(format!(
        "protected_receipts_{}.jsonl",
        state.runner_instance_id()
    ));
    assert!(journal_path.is_file());

    let oldest = state.protected_run_receipt_async("seq-reaped-0").await;
    assert_eq!(oldest.outcome, ProtectedRunOutcome::Reaped);
    assert_eq!(
        oldest.process_identity.as_ref().map(|id| id.pid),
        Some(10_000)
    );
    assert_eq!(
        oldest
            .process_identity
            .as_ref()
            .map(|id| id.process_start_time.as_str()),
        Some("start-0")
    );
    assert_eq!(
        register_error(&state, "seq-reaped-0").await,
        Some(ProtectedRunRegistrationError::Duplicate)
    );
    assert_eq!(
        state
            .cancel_or_fence_protected_run_async("seq-reaped-0")
            .await
            .outcome,
        ProtectedRunOutcome::Reaped
    );
    assert_eq!(
        receipt_outcome(&state, "pinned-fence").await,
        ProtectedRunOutcome::NoDispatch
    );
    assert_eq!(
        register_error(&state, "pinned-fence").await,
        Some(ProtectedRunRegistrationError::PreCancelled)
    );
    Ok(())
}

/// Park one warm `agy` child that ignores `SIGTERM`; returns its ledger key and identity.
async fn park_stubborn_warm_child(
    state: &RunnerState,
    dir: &Path,
) -> Result<(String, ProcessOwnershipIdentity), Box<dyn std::error::Error>> {
    let agy = dir.join("mock-agy");
    std::fs::write(
        &agy,
        "#!/bin/sh\ntrap '' TERM\nwhile IFS= read -r _; do\n  printf '{\"event\":\"result\",\"conversation_id\":\"conv-1\",\"result\":{\"status\":\"SUCCESS\",\"response\":\"ok\"}}\\n'\ndone\nsleep 60\n",
    )?;
    std::fs::set_permissions(&agy, std::fs::Permissions::from_mode(0o755))?;
    let request = serde_json::from_value(serde_json::json!({
        "run_id": "warm-seed",
        "provider": "agy",
        "binary_override": agy,
        "model_id": "gemini-4-hydrogen",
        "effect": "high",
        "prompt": "hello",
        "session_key": "room",
    }))?;
    let (events, mut ledger) = mpsc::channel(8);
    let mut options =
        CliRunSupervisionOptions::new(state.runner_instance_id().to_owned(), state.timing());
    options.home_override = Some(dir.to_path_buf());
    options.ledger_sink = ProcessLedgerSink::Tracked(events);
    let response = Box::pin(state.warm_sessions().execute_turn(
        request,
        ValidatedEnvContext::empty(),
        options,
        CancellationToken::new(),
        None,
    ))
    .await;
    assert_eq!(
        response.process_reclamation,
        ProcessReclamationOutcome::WarmRetained,
        "{response:?}"
    );
    match ledger.recv().await {
        Some(WarmLedgerEvent::Spawned {
            ledger_key,
            ownership,
        }) => Ok((ledger_key, ownership)),
        other => Err(format!("expected a spawned event, got {other:?}").into()),
    }
}

#[tokio::test]
async fn caller_leaving_during_a_receipt_pressure_drain_does_not_lose_the_reap() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-pressure-drain-")?;
    let state = RunnerState::new(&RunnerConfig {
        timing: ChildTimingConfig {
            termination_grace: Duration::from_millis(300),
            ..ChildTimingConfig::default()
        },
        ..test_config(None)?
    })?;
    let (ledger_key, ownership) = park_stubborn_warm_child(&state, dir.path()).await?;
    for index in 0..WARM_REAP_DRAIN_THRESHOLD {
        crate::sync::lock_or_recover(&state.run_registry)
            .protected_runs
            .insert(
                format!("retained-{index}"),
                ProtectedRunEntry::Pending {
                    cancel_token: None,
                    process_identity: None,
                    retained: Some(RetainedWarmProcess {
                        ledger_key: ledger_key.clone(),
                        ownership: ownership.clone(),
                    }),
                },
            );
    }

    let caller_state = state.clone();
    let caller = tokio::spawn(async move {
        let _ = caller_state
            .register_protected_run_async("leaving-caller", None, None)
            .await;
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while state.warm_sessions().next_expiry_delay().is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    caller.abort();
    assert!(caller.await.is_err_and(|err| err.is_cancelled()));

    tokio::time::timeout(Duration::from_secs(5), async {
        while receipt_outcome(&state, "retained-0").await != ProtectedRunOutcome::Reaped {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn cancelling_async_protected_registration_during_file_spill_does_not_leak_slots()
-> TestResult {
    let (_state_dir, state) = persistent_state("heterarchy-spill-cancel-")?;
    seed_reaped_protected_runs(&state, MAX_PROTECTED_RUN_RECEIPTS, "fill-reaped", false).await?;

    let spill_lock = Arc::clone(&state.receipt_spill);
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        if let Ok(_guard) = spill_lock.lock() {
            let _ = locked_tx.send(());
            let _ = release_rx.recv();
        }
    });
    locked_rx.recv()?;

    let state_clone = state.clone();
    let caller = tokio::spawn(async move {
        let _ = state_clone
            .register_protected_run_async("cancelled-caller-run", None, None)
            .await;
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if state.run_registry.lock().is_ok_and(|reg| {
                reg.protected_runs
                    .values()
                    .any(ProtectedRunEntry::is_spilling)
            }) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    caller.abort();
    let _ = caller.await;
    let _ = release_tx.send(());
    let _ = holder.join();

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (stuck, spilled) = state.run_registry.lock().map_or((1, 0), |reg| {
                let stuck = reg
                    .protected_runs
                    .values()
                    .filter(|e| e.is_spilling())
                    .count();
                (stuck, reg.spilled_reaped.len())
            });
            if stuck == 0 && spilled >= 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;

    let (_tok, guard) = state
        .register_protected_run_async("after-cancelled-spill", None, None)
        .await?;
    drop(guard);
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?
        .write_all(bytes)
}

fn prior_reaped_records(count: usize) -> String {
    use std::fmt::Write as _;

    let mut records = String::new();
    for index in 0..count {
        let _ = writeln!(
            records,
            r#"{{"run_id":"prior-reaped-{index}","process_identity":null,"outcome":"reaped"}}"#
        );
    }
    records
}

async fn spill_next_reaped_test_entry(state: &RunnerState, expected_id: &str) -> TestResult {
    let candidate = state
        .run_registry
        .lock()
        .map_err(|_| "receipt registry poisoned")?
        .select_reaped_spill_candidate();
    let candidate = candidate.ok_or("available receipt spill slot was not returned")?;
    assert_eq!(candidate.run_id, expected_id);
    assert!(state.spill_candidate_async(candidate).await);
    Ok(())
}

#[tokio::test]
async fn receipt_recovery_keeps_prior_runs_unknown_across_bounded_restarts() -> TestResult {
    let temp = TempIsolatedCwd::new("heterarchy-receipt-recovery-")?;
    let state_dir = temp.path().join("runner-state");
    let prepared = RuntimeStateDir::prepare(&state_dir, None)?;
    let prior_count = MAX_RECEIPT_JOURNAL_RECORDS - 2;
    write_private_file(
        &prepared.receipt_journal_path(&Uuid::new_v4().to_string()),
        prior_reaped_records(prior_count).as_bytes(),
    )?;

    let config = test_config(Some(state_dir.clone()))?;
    let first_restart = RunnerState::new(&config)?;
    assert_eq!(
        receipt_outcome(&first_restart, "prior-reaped-0").await,
        ProtectedRunOutcome::Unknown
    );
    assert_eq!(
        register_error(&first_restart, "prior-reaped-0").await,
        Some(ProtectedRunRegistrationError::Duplicate)
    );

    {
        let mut registry = first_restart.run_registry.lock().map_err(|_| "poisoned")?;
        assert_eq!(registry.recovered_unknown.len(), prior_count);
        for run_id in ["current-reaped-1", "current-reaped-2", "current-reaped-3"] {
            registry.protected_runs.insert(
                run_id.to_owned(),
                ProtectedRunEntry::Reaped {
                    process_identity: None,
                    spilling: false,
                },
            );
            registry.reaped_fifo.push_back(run_id.to_owned());
        }
    }
    spill_next_reaped_test_entry(&first_restart, "current-reaped-1").await?;
    spill_next_reaped_test_entry(&first_restart, "current-reaped-2").await?;
    assert!(
        first_restart
            .run_registry
            .lock()
            .map_err(|_| "poisoned")?
            .select_reaped_spill_candidate()
            .is_none()
    );

    let current_journal = state_dir.join(format!(
        "protected_receipts_{}.jsonl",
        first_restart.runner_instance_id()
    ));
    assert_eq!(
        std::fs::metadata(&current_journal)?.permissions().mode() & 0o777,
        0o600
    );
    drop(first_restart);

    let second_restart = RunnerState::new(&config)?;
    {
        let registry = second_restart.run_registry.lock().map_err(|_| "poisoned")?;
        assert!(!registry.receipt_recovery_blocked);
        assert_eq!(
            registry.recovered_unknown.len(),
            MAX_RECEIPT_JOURNAL_RECORDS
        );
    }
    for run_id in ["prior-reaped-0", "current-reaped-1", "current-reaped-2"] {
        assert_eq!(
            receipt_outcome(&second_restart, run_id).await,
            ProtectedRunOutcome::Unknown
        );
        assert_eq!(
            register_error(&second_restart, run_id).await,
            Some(ProtectedRunRegistrationError::Duplicate)
        );
    }
    Ok(())
}

#[tokio::test]
async fn corrupt_previous_receipt_journal_blocks_protected_admission_but_keeps_reads_available()
-> TestResult {
    let temp = TempIsolatedCwd::new("heterarchy-receipt-corrupt-")?;
    let state_dir = temp.path().join("runner-state");
    let prepared = RuntimeStateDir::prepare(&state_dir, None)?;
    let journal = prepared.receipt_journal_path(&Uuid::new_v4().to_string());
    write_private_file(&journal, b"{not-json}\n")?;

    let state = RunnerState::new(&test_config(Some(state_dir))?)?;
    assert!(journal.is_file() && state.receipt_recovery_blocked());
    assert_eq!(
        receipt_outcome(&state, "unrelated-read").await,
        ProtectedRunOutcome::Unknown
    );
    assert_eq!(
        register_error(&state, "blocked-protected-run").await,
        Some(ProtectedRunRegistrationError::Capacity)
    );
    assert_eq!(
        state
            .cancel_or_fence_protected_run_async("blocked-fence")
            .await
            .outcome,
        ProtectedRunOutcome::Unknown
    );
    Ok(())
}

#[test]
fn corrupt_persisted_config_or_active_processes_fails_boot_closed() -> TestResult {
    let temp = TempIsolatedCwd::new("heterarchy-corrupt-boot-")?;
    for (dir_name, file_name, bytes) in [
        ("bad-cfg", "cli_config.json", b"{not-valid-json".as_slice()),
        (
            "bad-ledger",
            "active_processes.json",
            b"[corrupt-json".as_slice(),
        ),
    ] {
        let dir = temp.path().join(dir_name);
        let _ = RuntimeStateDir::prepare(&dir, None)?;
        std::fs::write(dir.join(file_name), bytes)?;
        assert!(matches!(
            RunnerState::new(&test_config(Some(dir))?),
            Err(BackendError::Io(_))
        ));
    }
    Ok(())
}

fn test_response(
    run_id: &str,
    process_reclamation: ProcessReclamationOutcome,
) -> serde_json::Result<CliRunResponse> {
    let request: CliRunRequest = serde_json::from_value(serde_json::json!({
        "run_id": run_id,
        "provider": "codex",
        "model_id": "test-model",
        "effect": "high",
        "prompt": "test"
    }))?;
    Ok(CliRunResponse {
        process_reclamation,
        ..failure_response(&request)
    })
}
