//! Deadlines and leader-exit polling shared by the cold, stream-JSON, and app-server turn loops.

use std::pin::Pin;
use std::time::Duration;

use tokio::time::{Instant, Sleep};

use super::TerminationReason;

type Deadline = Option<(u64, Pin<Box<Sleep>>)>;

/// Overall execution deadline plus the startup watchdog retired by the first child event.
pub(crate) struct TurnDeadlines {
    overall: Deadline,
    first_event: Deadline,
}

impl TurnDeadlines {
    pub(crate) fn new(timeout_ms: Option<u64>) -> Self {
        Self {
            overall: timeout_ms
                .map(|ms| (ms, Box::pin(tokio::time::sleep(Duration::from_millis(ms))))),
            first_event: None,
        }
    }

    pub(crate) fn arm_first_event(&mut self, timeout: Option<Duration>) {
        self.first_event = timeout.map(|dur| {
            let ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX);
            (ms, Box::pin(tokio::time::sleep(dur)))
        });
    }

    pub(crate) fn first_event_seen(&mut self) {
        self.first_event = None;
    }

    /// Resolve with the reason of the first deadline to expire; pending while none is armed.
    pub(crate) async fn expired(&mut self) -> TerminationReason {
        tokio::select! {
            biased;
            timeout_ms = fire(&mut self.first_event) => {
                TerminationReason::FirstEventTimedOut { timeout_ms }
            }
            timeout_ms = fire(&mut self.overall) => TerminationReason::TimedOut { timeout_ms },
        }
    }
}

async fn fire(deadline: &mut Deadline) -> u64 {
    match deadline {
        Some((timeout_ms, sleep)) => {
            sleep.await;
            *timeout_ms
        }
        None => std::future::pending().await,
    }
}

/// Sleep until `deadline`; pending forever when there is none.
pub(crate) async fn sleep_until_some(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Append at most the remaining room under `max_bytes`, returning the accepted prefix.
pub(crate) fn append_capped<'a>(buf: &mut Vec<u8>, chunk: &'a [u8], max_bytes: usize) -> &'a [u8] {
    let accepted = &chunk[..chunk.len().min(max_bytes.saturating_sub(buf.len()))];
    buf.extend_from_slice(accepted);
    accepted
}

/// Exponentially backed-off timer pacing `/bin/ps` leader-exit probes.
pub(crate) struct LeaderPoll {
    interval: Duration,
    sleep: Pin<Box<Sleep>>,
}

impl LeaderPoll {
    pub(crate) fn new(interval: Duration) -> Self {
        Self {
            interval,
            sleep: Box::pin(tokio::time::sleep(interval)),
        }
    }

    pub(crate) fn restart(&mut self, interval: Duration) {
        self.interval = interval;
        self.sleep.as_mut().reset(Instant::now() + interval);
    }

    pub(crate) fn back_off(&mut self, max_interval: Duration) {
        self.restart(self.interval.saturating_mul(2).min(max_interval));
    }

    pub(crate) async fn tick(&mut self) {
        self.sleep.as_mut().await;
    }
}
