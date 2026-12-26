//! Bounded per-run SSE event replay ring buffer and cursor subscriber registry.
//!
//! Decouples child CLI execution lifetime from individual HTTP SSE connections
//! so reconnecting clients can resume cleanly from `since_seq`.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use heterarchy_runner_core::{
    CliLiveEvent, CliRunResponse, CliRunStartedEvent, MAX_REPLAY_EVENTS_PER_RUN,
};
use tokio::sync::watch;

const MAX_RETAINED_COMPLETED_RUN_STREAMS: usize = 128;

/// Next frame yielded by [`RunStreamJournal::poll_next_frame`].
#[derive(Debug, Clone)]
pub(crate) enum ReplayStep {
    Started(CliRunStartedEvent),
    Live(CliLiveEvent),
    Final(Box<CliRunResponse>),
    Closed,
    Pending,
}

#[derive(Debug, Default)]
struct RunStreamBuffer {
    started: Option<CliRunStartedEvent>,
    events: VecDeque<CliLiveEvent>,
    next_seq: u64,
    final_response: Option<CliRunResponse>,
    closed: bool,
}

/// Per-run bounded event ring buffer + `watch` version notifier shared by the
/// supervising task and any initial or reconnecting SSE subscribers.
#[derive(Debug)]
pub(crate) struct RunStreamJournal {
    inner: Mutex<RunStreamBuffer>,
    version_tx: watch::Sender<u64>,
}

impl RunStreamJournal {
    #[must_use]
    pub(crate) fn new() -> Self {
        let (version_tx, _rx) = watch::channel(0_u64);
        Self {
            inner: Mutex::new(RunStreamBuffer::default()),
            version_tx,
        }
    }

    pub(crate) fn record_started(&self, started: CliRunStartedEvent) {
        {
            let mut buf = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            buf.started = Some(started);
        }
        self.bump_version();
    }

    pub(crate) fn record_live(&self, mut event: CliLiveEvent) {
        {
            let mut buf = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            buf.next_seq = buf.next_seq.saturating_add(1);
            event.sequence = buf.next_seq;
            if buf.events.len() >= MAX_REPLAY_EVENTS_PER_RUN {
                buf.events.pop_front();
            }
            buf.events.push_back(event);
        }
        self.bump_version();
    }

    pub(crate) fn record_final(&self, response: CliRunResponse) {
        {
            let mut buf = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            buf.final_response = Some(response);
            buf.closed = true;
        }
        self.bump_version();
    }

    pub(crate) fn close_without_final(&self) {
        let should_notify = {
            let mut buf = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if buf.closed {
                false
            } else {
                buf.closed = true;
                true
            }
        };
        if should_notify {
            self.bump_version();
        }
    }

    #[must_use]
    pub(crate) fn close_guard(self: &Arc<Self>) -> RunStreamCloseGuard {
        RunStreamCloseGuard {
            journal: Arc::clone(self),
        }
    }

    #[must_use]
    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.version_tx.subscribe()
    }

    /// Return the next frame after `cursor_seq` without blocking.
    pub(crate) fn poll_next_frame(
        &self,
        sent_started: &mut bool,
        include_started: bool,
        cursor_seq: &mut u64,
    ) -> ReplayStep {
        let Ok(buf) = self.inner.lock() else {
            return ReplayStep::Closed;
        };

        if include_started
            && !*sent_started
            && let Some(started) = &buf.started
        {
            *sent_started = true;
            return ReplayStep::Started(started.clone());
        }

        if let Some(next_event) = buf.events.iter().find(|evt| evt.sequence > *cursor_seq) {
            *cursor_seq = next_event.sequence;
            return ReplayStep::Live(next_event.clone());
        }

        if let Some(final_response) = &buf.final_response {
            return ReplayStep::Final(Box::new(final_response.clone()));
        }

        if buf.closed {
            return ReplayStep::Closed;
        }

        ReplayStep::Pending
    }

    fn bump_version(&self) {
        self.version_tx.send_modify(|v| *v = v.wrapping_add(1));
    }
}

/// RAII guard ensuring any attached SSE replay subscribers are woken and closed
/// if the supervising task exits without calling [`RunStreamJournal::record_final`].
pub(crate) struct RunStreamCloseGuard {
    journal: Arc<RunStreamJournal>,
}

impl Drop for RunStreamCloseGuard {
    fn drop(&mut self) {
        self.journal.close_without_final();
    }
}

/// Bounded registry of active and recently completed run stream journals.
#[derive(Debug, Default)]
pub(crate) struct RunStreamRegistry {
    streams: HashMap<String, Arc<RunStreamJournal>>,
    completed_order: VecDeque<String>,
}

impl RunStreamRegistry {
    pub(crate) fn register(&mut self, run_id: &str) -> Arc<RunStreamJournal> {
        let journal = Arc::new(RunStreamJournal::new());
        self.streams.insert(run_id.to_owned(), Arc::clone(&journal));
        self.completed_order.retain(|id| id != run_id);
        journal
    }

    pub(crate) fn mark_completed(&mut self, run_id: &str) {
        if !self.streams.contains_key(run_id) {
            return;
        }
        self.completed_order.retain(|id| id != run_id);
        self.completed_order.push_back(run_id.to_owned());
        while self.completed_order.len() > MAX_RETAINED_COMPLETED_RUN_STREAMS {
            if let Some(oldest) = self.completed_order.pop_front() {
                self.streams.remove(&oldest);
            }
        }
    }

    #[must_use]
    pub(crate) fn get(&self, run_id: &str) -> Option<Arc<RunStreamJournal>> {
        self.streams.get(run_id).cloned()
    }
}
