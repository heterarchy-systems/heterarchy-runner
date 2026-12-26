use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use super::{WarmPoolInner, WarmSessionSlot, drain_slots};
use crate::path_guard::TempIsolatedCwd;
use crate::process::{ChildTimingConfig, CliRunSupervisionOptions, ProcessLedgerSink};
use crate::types::{ApprovalMode, CliErrorCode, CliProvider, CliRunRequest, ValidatedEnvContext};
use crate::warm_session::spec::prepare_warm_spec;
use crate::warm_session::{
    WarmSessionIsolationKey, WarmSessionPhase, WarmSessionPool, WarmSessionPoolConfig,
};

const TTL: Duration = Duration::from_secs(60);

fn isolation() -> WarmSessionIsolationKey {
    WarmSessionIsolationKey {
        provider: CliProvider::Agy,
        model_id: "gemini-4-hydrogen".to_owned(),
        effect: "high".to_owned(),
        approval_mode: ApprovalMode::ReadOnly,
        workspace_path: None,
        mcp_profile_hash: "hash-a".to_owned(),
        driver_epoch: None,
        mcp_isolation: None,
    }
}

fn idle_slot(key: &str, session_id: &str) -> Arc<WarmSessionSlot> {
    let slot = Arc::new(WarmSessionSlot::new(
        key.to_owned(),
        isolation(),
        TTL,
        1,
        None,
    ));
    assert!(slot.mark_idle_if_active(TTL, 2, Some(session_id.to_owned())));
    slot
}

#[test]
fn evicted_resume_fifo_never_outgrows_the_remembered_sessions() {
    let mut inner = WarmPoolInner::new();
    for round in 0..1_000 {
        let key = format!("room-{}", round % 8);
        let session_id = format!("conv-{round}");
        inner.remember_evicted_slot(&idle_slot(&key, &session_id));
        assert_eq!(inner.evicted_fifo.len(), inner.evicted_resume_ids.len());
        let resumed = inner.take_matching_resume(&key, &isolation());
        assert_eq!(resumed.as_deref(), Some(session_id.as_str()));
    }
    assert!(inner.evicted_fifo.is_empty());
}

#[test]
fn begin_turn_rejects_a_draining_slot_without_reviving_it() {
    let slot = idle_slot("room-atomic", "conv-atomic");
    assert!(slot.try_begin_turn());
    assert_eq!(slot.phase(), WarmSessionPhase::RunningTurn);
    slot.set_phase(WarmSessionPhase::Draining);
    assert!(!slot.try_begin_turn());
    assert_eq!(slot.phase(), WarmSessionPhase::Draining);
}

#[test]
fn a_turn_can_be_cancelled_from_the_moment_it_claims_its_slot()
-> Result<(), Box<dyn std::error::Error>> {
    let slot = idle_slot("room-preempt", "conv-preempt");
    let token = CancellationToken::new();
    let claimed = std::thread::scope(|scope| {
        // Holding the phase stops the claiming thread exactly at its claim.
        let mut meta = slot.meta.lock().map_err(|err| err.to_string())?;
        let claim = scope.spawn(|| slot.begin_turn(&token).is_some());
        let started = Instant::now();
        while slot
            .active_cancel
            .lock()
            .is_ok_and(|active| active.is_none())
        {
            if started.elapsed() > Duration::from_secs(5) {
                return Err("the turn reached its claim without a stored token".to_owned());
            }
            std::thread::yield_now();
        }
        meta.phase = WarmSessionPhase::Draining;
        slot.cancel_active();
        drop(meta);
        claim.join().map_err(|_| "claim panicked".to_owned())
    })?;
    assert!(!claimed);
    assert!(token.is_cancelled());
    Ok(())
}

#[test]
fn pressure_eviction_takes_only_idle_slots_and_defers_resume_until_reap()
-> Result<(), Box<dyn std::error::Error>> {
    let mut inner = WarmPoolInner::new();
    let idle = idle_slot("room-idle", "conv-idle");
    let active = idle_slot("room-active", "conv-active");
    assert!(active.try_begin_turn());
    for slot in [&idle, &active] {
        inner
            .entries
            .insert(slot.session_key.clone(), Arc::clone(slot));
    }

    let evicted = inner.evict_lru_idle().ok_or("idle slot not selected")?;
    assert!(Arc::ptr_eq(&evicted, &idle));
    assert_eq!(idle.phase(), WarmSessionPhase::Draining);
    assert!(inner.evict_lru_idle().is_none());
    assert_eq!(active.phase(), WarmSessionPhase::RunningTurn);
    assert!(
        inner
            .take_matching_resume("room-idle", &isolation())
            .is_none()
    );

    inner.remember_slot_after_reap(&evicted);
    assert_eq!(
        inner
            .take_matching_resume("room-idle", &isolation())
            .as_deref(),
        Some("conv-idle")
    );

    // The session was admitted again while its old child was being reaped.
    inner
        .entries
        .insert("room-idle".to_owned(), idle_slot("room-idle", "conv-new"));
    inner.remember_slot_after_reap(&evicted);
    assert!(
        inner
            .take_matching_resume("room-idle", &isolation())
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn cancelled_drain_leaves_a_running_child_but_never_a_parked_one() {
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let sink = ProcessLedgerSink::Untracked;

    let running = idle_slot("room-running", "conv-running");
    assert!(running.try_begin_turn());
    running.set_phase(WarmSessionPhase::Draining);
    let _turn = running.turn_lock.lock().await;
    drain_slots(vec![Arc::clone(&running)], TTL, &sink, &cancelled).await;

    let parked = idle_slot("room-parked", "conv-parked");
    parked.set_phase(WarmSessionPhase::Draining);
    let turn = parked.turn_lock.lock().await;
    let mut drain = std::pin::pin!(drain_slots(
        vec![Arc::clone(&parked)],
        TTL,
        &sink,
        &cancelled
    ));
    let gave_up = tokio::select! {
        biased;
        _ = &mut drain => true,
        () = tokio::task::yield_now() => false,
    };
    assert!(!gave_up);
    drop(turn);
    drain.await;
}

#[tokio::test]
async fn a_turn_cancelled_before_it_claims_its_slot_gives_slot_and_session_back()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempIsolatedCwd::new("heterarchy-unclaimed-slot-")?;
    let agy = dir.path().join("mock-agy");
    std::fs::write(&agy, "#!/bin/sh\nexit 1\n")?;
    std::fs::set_permissions(&agy, std::fs::Permissions::from_mode(0o755))?;
    let request: CliRunRequest = serde_json::from_value(serde_json::json!({
        "run_id": "run-unclaimed",
        "provider": "agy",
        "binary_override": agy,
        "model_id": "gemini-4-hydrogen",
        "effect": "high",
        "prompt": "hello",
        "session_key": "room",
    }))?;
    let options = CliRunSupervisionOptions::new(
        "00000000-0000-4000-8000-000000000001".to_owned(),
        ChildTimingConfig::default(),
    );
    let env_ctx = ValidatedEnvContext::empty();
    let spec = prepare_warm_spec(&request, "room".to_owned(), &env_ctx, &options, TTL)
        .await
        .map_err(|_| "request was refused")?;

    let pool = WarmSessionPool::new(WarmSessionPoolConfig {
        max_sessions: 1,
        default_idle_ttl: TTL,
    });
    let evicted = Arc::new(WarmSessionSlot::new(
        "room".to_owned(),
        spec.isolation.clone(),
        TTL,
        1,
        Some("conv-room".to_owned()),
    ));
    let neighbour = idle_slot("room-neighbour", "conv-neighbour");
    {
        let mut inner = pool.inner.lock().map_err(|err| err.to_string())?;
        inner.remember_evicted_slot(&evicted);
        inner
            .entries
            .insert("room-neighbour".to_owned(), Arc::clone(&neighbour));
    }
    let has_slot = || {
        pool.inner
            .lock()
            .is_ok_and(|inner| inner.entries.contains_key("room"))
    };

    // Evicting the neighbour keeps the new turn between its slot and its turn lock.
    let neighbour_turn = neighbour.turn_lock.lock().await;
    let cancel = CancellationToken::new();
    let turn = Box::pin(pool.execute_turn(request, env_ctx, options, cancel.clone(), None));
    let cancel_once_acquired = async {
        while !has_slot() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        cancel.cancel();
        drop(neighbour_turn);
    };
    let (response, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(turn, cancel_once_acquired)
    })
    .await?;

    assert_eq!(response.error_code, Some(CliErrorCode::CliCancelled));
    assert!(!has_slot());
    let resumed = pool
        .inner
        .lock()
        .map_err(|err| err.to_string())?
        .take_matching_resume("room", &spec.isolation);
    assert_eq!(resumed.as_deref(), Some("conv-room"));
    Ok(())
}
