use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use super::{WarmPoolInner, WarmSessionSlot};
use crate::types::{ApprovalMode, CliProvider};
use crate::warm_session::{WarmSessionIsolationKey, WarmSessionPhase};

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
    let slot = Arc::new(WarmSessionSlot::new(key.to_owned(), isolation(), TTL, 1));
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
