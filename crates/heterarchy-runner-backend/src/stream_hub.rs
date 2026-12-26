//! Bounded per-run SSE event replay ring buffer and cursor subscriber registry.
//!
//! Decouples child CLI execution lifetime from individual HTTP SSE connections
//! so reconnecting clients can resume cleanly from `since_seq`.

#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use heterarchy_runner_core::{
    CliLiveEvent, CliRunResponse, CliRunStartedEvent, MAX_REPLAY_EVENTS_PER_RUN,
};
use tokio::sync::watch;

use crate::sync::lock_or_recover;

const MAX_RETAINED_COMPLETED_RUN_STREAMS: usize = 128;

/// Every delta event repeats the whole reasoning and preview so far, up to about 100 KB each, so
/// the event count alone would let one journal keep about 50 MB.
const MAX_REPLAY_BYTES_PER_RUN: usize = 4 * 1024 * 1024;

/// Next frame yielded by [`RunStreamJournal::poll_next_frame`].
#[derive(Debug, Clone)]
pub(crate) enum ReplayStep {
    Started(CliRunStartedEvent),
    Live(CliLiveEvent),
    Final(Arc<CliRunResponse>),
    Closed,
    Pending,
}

#[derive(Debug, Default)]
struct RunStreamBuffer {
    started: Option<CliRunStartedEvent>,
    /// Sequences are contiguous, so a cursor maps to an index without a scan.
    events: VecDeque<CliLiveEvent>,
    /// Sum of [`text_bytes`] over `events`.
    event_bytes: usize,
    next_seq: u64,
    final_response: Option<Arc<CliRunResponse>>,
    closed: bool,
}

/// Size of the event texts that grow with the turn; the other fields are short.
fn text_bytes(event: &CliLiveEvent) -> usize {
    [&event.reasoning_summary, &event.text_preview, &event.detail]
        .into_iter()
        .flatten()
        .map(String::len)
        .sum()
}

/// Per-run bounded event ring buffer and change notifier shared by the
/// supervising task and any initial or reconnecting SSE subscribers.
#[derive(Debug, Default)]
pub(crate) struct RunStreamJournal {
    inner: Mutex<RunStreamBuffer>,
    changed: watch::Sender<()>,
}

impl RunStreamJournal {
    fn update(&self, change: impl FnOnce(&mut RunStreamBuffer)) {
        change(&mut lock_or_recover(&self.inner));
        self.changed.send_replace(());
    }

    pub(crate) fn record_started(&self, started: CliRunStartedEvent) {
        self.update(|buf| buf.started = Some(started));
    }

    pub(crate) fn record_live(&self, mut event: CliLiveEvent) {
        self.update(|buf| {
            buf.next_seq += 1;
            event.sequence = buf.next_seq;
            buf.event_bytes += text_bytes(&event);
            buf.events.push_back(event);
            while buf.events.len() > MAX_REPLAY_EVENTS_PER_RUN
                || (buf.events.len() > 1 && buf.event_bytes > MAX_REPLAY_BYTES_PER_RUN)
            {
                if let Some(oldest) = buf.events.pop_front() {
                    buf.event_bytes -= text_bytes(&oldest);
                }
            }
        });
    }

    pub(crate) fn record_final(&self, response: CliRunResponse) {
        self.update(|buf| {
            buf.final_response = Some(Arc::new(response));
            buf.closed = true;
        });
    }

    #[must_use]
    pub(crate) fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// Return the next frame after `cursor_seq` without blocking.
    pub(crate) fn poll_next_frame(
        &self,
        awaiting_started: &mut bool,
        cursor_seq: &mut u64,
    ) -> ReplayStep {
        let Ok(buf) = self.inner.lock() else {
            return ReplayStep::Closed;
        };

        if *awaiting_started && let Some(started) = &buf.started {
            *awaiting_started = false;
            return ReplayStep::Started(started.clone());
        }

        let first_seq = buf.events.front().map_or(0, |event| event.sequence);
        let next_index = cursor_seq.saturating_add(1).saturating_sub(first_seq);
        if let Some(event) = usize::try_from(next_index)
            .ok()
            .and_then(|index| buf.events.get(index))
        {
            *cursor_seq = event.sequence;
            return ReplayStep::Live(event.clone());
        }

        match &buf.final_response {
            Some(response) => ReplayStep::Final(Arc::clone(response)),
            None if buf.closed => ReplayStep::Closed,
            None => ReplayStep::Pending,
        }
    }
}

/// Ends a run's stream when its supervising task exits, even by panic: subscribers are closed and
/// the journal joins the bounded retention ring.
pub(crate) struct RunStreamGuard {
    run_id: String,
    journal: Arc<RunStreamJournal>,
    streams: Arc<Mutex<RunStreamRegistry>>,
}

impl RunStreamGuard {
    pub(crate) const fn journal(&self) -> &Arc<RunStreamJournal> {
        &self.journal
    }
}

impl Drop for RunStreamGuard {
    fn drop(&mut self) {
        self.journal.update(|buf| buf.closed = true);
        lock_or_recover(&self.streams).retain_completed(&self.run_id, &self.journal);
    }
}

/// Bounded registry of active and recently completed run stream journals.
#[derive(Debug, Default)]
pub(crate) struct RunStreamRegistry {
    streams: HashMap<String, Arc<RunStreamJournal>>,
    completed_order: VecDeque<String>,
}

impl RunStreamRegistry {
    pub(crate) fn register(registry: &Arc<Mutex<Self>>, run_id: &str) -> RunStreamGuard {
        let journal = Arc::new(RunStreamJournal::default());
        let mut this = lock_or_recover(registry);
        this.streams.insert(run_id.to_owned(), Arc::clone(&journal));
        this.completed_order.retain(|id| id != run_id);
        RunStreamGuard {
            run_id: run_id.to_owned(),
            journal,
            streams: Arc::clone(registry),
        }
    }

    /// Queue a finished journal for eviction, unless a retry already registered its own under
    /// the same run id.
    fn retain_completed(&mut self, run_id: &str, journal: &Arc<RunStreamJournal>) {
        if !self
            .streams
            .get(run_id)
            .is_some_and(|registered| Arc::ptr_eq(registered, journal))
        {
            return;
        }
        self.completed_order.retain(|id| id != run_id);
        self.completed_order.push_back(run_id.to_owned());
        if self.completed_order.len() > MAX_RETAINED_COMPLETED_RUN_STREAMS
            && let Some(oldest) = self.completed_order.pop_front()
        {
            self.streams.remove(&oldest);
        }
    }

    #[must_use]
    pub(crate) fn get(&self, run_id: &str) -> Option<Arc<RunStreamJournal>> {
        self.streams.get(run_id).cloned()
    }
}
