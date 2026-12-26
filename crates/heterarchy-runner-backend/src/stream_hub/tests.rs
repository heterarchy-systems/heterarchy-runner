use std::sync::{Arc, Mutex};

use super::{MAX_RETAINED_COMPLETED_RUN_STREAMS, RunStreamRegistry};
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
