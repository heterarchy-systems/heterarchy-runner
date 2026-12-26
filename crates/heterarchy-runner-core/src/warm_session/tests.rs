use std::sync::Arc;
use std::time::Duration;

use super::pool_state::{ReceiptPressureEviction, WarmPoolInner, WarmSessionSlot};
use super::spawn::warm_mcp_token_covers_turn;
use super::{WarmSessionIsolationKey, WarmSessionPhase};
use crate::types::{ApprovalMode, CliProvider};

#[test]
fn warm_mcp_token_must_cover_the_turn_budget_and_expiry_margin() {
    assert!(warm_mcp_token_covers_turn(None, false, 1_000, None));
    assert!(!warm_mcp_token_covers_turn(None, true, 1_000, None));
    assert!(warm_mcp_token_covers_turn(
        Some(1_066),
        true,
        1_000,
        Some(5_000)
    ));
    assert!(!warm_mcp_token_covers_turn(
        Some(1_065),
        true,
        1_000,
        Some(5_000)
    ));
    assert!(warm_mcp_token_covers_turn(Some(1_361), true, 1_000, None));
    assert!(!warm_mcp_token_covers_turn(Some(1_360), true, 1_000, None));
}

#[test]
fn evicted_resume_fifo_stays_bounded_and_slot_begin_turn_rejects_draining_atomically()
-> Result<(), std::io::Error> {
    let mut inner = WarmPoolInner::new();
    let iso = WarmSessionIsolationKey {
        provider: CliProvider::Agy,
        model_id: "gemini-4-hydrogen".to_owned(),
        effect: "high".to_owned(),
        approval_mode: ApprovalMode::ReadOnly,
        workspace_path: None,
        mcp_profile_hash: "hash-a".to_owned(),
        driver_epoch: None,
        mcp_isolation: None,
    };

    // Repeated evict + resume cycles across a few keys must never grow `evicted_fifo`.
    for round in 0..1_000 {
        let key = format!("room-{}", round % 8);
        inner.remember_evicted_resume(&key, iso.clone(), Some(format!("conv-{round}")));
        assert_eq!(inner.evicted_fifo.len(), inner.evicted_resume_ids.len());
        let resumed = inner.take_matching_resume(&key, &iso);
        assert_eq!(resumed.as_deref(), Some(format!("conv-{round}").as_str()));
        assert_eq!(inner.evicted_fifo.len(), inner.evicted_resume_ids.len());
    }
    assert!(inner.evicted_fifo.is_empty());

    receipt_pressure_evicts_only_idle_and_defers_resume_until_reap(&mut inner, &iso)?;

    // Atomic `try_begin_turn` rejects a `Draining` slot without overwriting its phase.
    let slot = WarmSessionSlot::new("room-atomic".to_owned(), iso, Duration::from_secs(60), 1);
    assert!(slot.mark_idle_if_active(Duration::from_secs(60), 2, None));
    assert!(slot.try_begin_turn());
    assert_eq!(slot.phase(), WarmSessionPhase::RunningTurn);
    slot.set_phase(WarmSessionPhase::Draining);
    assert!(!slot.try_begin_turn());
    assert_eq!(slot.phase(), WarmSessionPhase::Draining);
    Ok(())
}

fn receipt_pressure_evicts_only_idle_and_defers_resume_until_reap(
    inner: &mut WarmPoolInner,
    iso: &WarmSessionIsolationKey,
) -> Result<(), std::io::Error> {
    let idle_slot = Arc::new(WarmSessionSlot::new(
        "room-pressure-idle".to_owned(),
        iso.clone(),
        Duration::from_secs(60),
        1,
    ));
    assert!(idle_slot.mark_idle_if_active(
        Duration::from_secs(60),
        2,
        Some("resume-pressure-idle".to_owned()),
    ));
    let active_slot = Arc::new(WarmSessionSlot::new(
        "room-pressure-active".to_owned(),
        iso.clone(),
        Duration::from_secs(60),
        3,
    ));
    assert!(active_slot.try_begin_turn());
    inner
        .entries
        .insert(idle_slot.session_key.clone(), Arc::clone(&idle_slot));
    inner
        .entries
        .insert(active_slot.session_key.clone(), Arc::clone(&active_slot));

    let Some(ReceiptPressureEviction {
        slot: pressure_slot,
        resume: pending_resume,
    }) = inner.evict_lru_idle_for_receipt_pressure()
    else {
        return Err(std::io::Error::other(
            "expected the idle warm slot to be selected",
        ));
    };
    assert!(Arc::ptr_eq(&pressure_slot, &idle_slot));
    assert_eq!(idle_slot.phase(), WarmSessionPhase::Draining);
    assert_eq!(active_slot.phase(), WarmSessionPhase::RunningTurn);
    assert!(!inner.entries.contains_key("room-pressure-idle"));
    assert!(inner.entries.contains_key("room-pressure-active"));
    assert!(
        inner
            .take_matching_resume("room-pressure-idle", iso)
            .is_none()
    );
    inner.remember_resume_after_reap("room-pressure-idle", pending_resume);
    assert_eq!(
        inner
            .take_matching_resume("room-pressure-idle", iso)
            .as_deref(),
        Some("resume-pressure-idle")
    );

    let unconfirmed_slot = Arc::new(WarmSessionSlot::new(
        "room-pressure-unconfirmed".to_owned(),
        iso.clone(),
        Duration::from_secs(60),
        4,
    ));
    assert!(unconfirmed_slot.mark_idle_if_active(
        Duration::from_secs(60),
        5,
        Some("resume-pressure-unconfirmed".to_owned()),
    ));
    inner.entries.insert(
        unconfirmed_slot.session_key.clone(),
        Arc::clone(&unconfirmed_slot),
    );
    let Some(ReceiptPressureEviction {
        slot: unconfirmed_slot,
        resume: pending_resume,
    }) = inner.evict_lru_idle_for_receipt_pressure()
    else {
        return Err(std::io::Error::other(
            "expected the unconfirmed slot to be selected",
        ));
    };
    assert_eq!(unconfirmed_slot.phase(), WarmSessionPhase::Draining);
    assert!(pending_resume.is_some());
    assert!(
        inner
            .take_matching_resume("room-pressure-unconfirmed", iso)
            .is_none()
    );
    Ok(())
}
