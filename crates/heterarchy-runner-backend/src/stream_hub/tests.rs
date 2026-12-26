use std::sync::{Arc, Mutex};

use heterarchy_runner_core::{CliActionKind, CliLiveEvent};

use super::{
    MAX_REPLAY_BYTES_PER_RUN, MAX_RETAINED_COMPLETED_RUN_STREAMS, ReplayStep, RunStreamJournal,
    RunStreamRegistry,
};
use crate::sync::lock_or_recover;

#[test]
fn a_finished_run_never_evicts_the_live_journal_of_its_retry() {
    let registry = Arc::new(Mutex::new(RunStreamRegistry::default()));
    let register = |run_id: &str| RunStreamRegistry::register(&registry, run_id);

    let finished = register("retried");
    let retry = register("retried");
    drop(finished);
    for other in 0..=MAX_RETAINED_COMPLETED_RUN_STREAMS {
        drop(register(&format!("other-{other}")));
    }

    let registered = lock_or_recover(&registry).get("retried");
    assert!(registered.is_some_and(|journal| Arc::ptr_eq(&journal, retry.journal())));
    assert!(lock_or_recover(&registry).get("other-0").is_none());
}

#[test]
fn replay_keeps_the_newest_events_that_fit_the_byte_bound() {
    let journal = RunStreamJournal::default();
    for preview_bytes in [
        10,
        MAX_REPLAY_BYTES_PER_RUN / 2,
        MAX_REPLAY_BYTES_PER_RUN / 2,
    ] {
        journal.record_live(CliLiveEvent {
            sequence: 0,
            event_type: "delta".to_owned(),
            item_type: None,
            status: None,
            action_kind: CliActionKind::Writing,
            action_label: String::new(),
            detail: None,
            reasoning_summary: None,
            text_preview: Some("x".repeat(preview_bytes)),
        });
    }
    let mut cursor = 0;
    let mut replayed = Vec::new();
    while let ReplayStep::Live(event) = journal.poll_next_frame(&mut false, &mut cursor) {
        replayed.push(event.sequence);
    }
    assert_eq!(replayed, [2, 3]);
}
