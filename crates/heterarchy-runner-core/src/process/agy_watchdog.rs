//! AGY background-idle watchdog. A stderr idle marker, or a final reply in the transcript behind
//! a silent stdout (a warm child prints no marker), starts the wait; stdout activity ends it and
//! transcript / task-log progress extends it. Inert for the other providers.

use tokio::time::{Instant, Interval, MissedTickBehavior};

use super::live_feed::LiveFeed;
use super::{AGY_TRANSCRIPT_POLL_INTERVAL, ChildTimingConfig, MAX_LINE_BUFFER_BYTES};
use crate::types::CliProvider;

const AGY_BACKGROUND_IDLE_MARKER: &[u8] = b"root agent idle; waiting ";

/// One idle period of the root agent.
struct IdleWait {
    since: Instant,
    last_progress: Instant,
}

impl IdleWait {
    fn start() -> Self {
        let now = Instant::now();
        Self {
            since: now,
            last_progress: now,
        }
    }
}

pub(crate) struct AgyIdleWatchdog {
    poll_interval: Option<Interval>,
    stderr_pending_line: Vec<u8>,
    idle: Option<IdleWait>,
    /// Last stdout activity or transcript probe, whichever is later.
    quiet_since: Instant,
}

impl AgyIdleWatchdog {
    pub(crate) fn for_provider(provider: CliProvider) -> Self {
        let poll_interval = (provider == CliProvider::Agy).then(|| {
            let mut interval = tokio::time::interval(AGY_TRANSCRIPT_POLL_INTERVAL);
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            interval.reset();
            interval
        });
        Self {
            poll_interval,
            stderr_pending_line: Vec::new(),
            idle: None,
            quiet_since: Instant::now(),
        }
    }

    /// Resolve at the next transcript poll tick; pending for other providers.
    pub(crate) async fn poll_tick(&mut self) {
        match self.poll_interval.as_mut() {
            Some(interval) => {
                interval.tick().await;
            }
            None => std::future::pending().await,
        }
    }

    pub(crate) fn idle_deadline(&self, timing: ChildTimingConfig) -> Option<Instant> {
        self.idle
            .as_ref()
            .map(|idle| (idle.last_progress + timing.idle_stall).min(idle.since + timing.idle_cap))
    }

    pub(crate) fn on_stdout_bytes(&mut self, bytes: &[u8]) {
        if !bytes.trim_ascii().is_empty() {
            self.idle = None;
            self.quiet_since = Instant::now();
        }
    }

    pub(crate) fn on_stderr_bytes(&mut self, accepted: &[u8]) {
        let Some(poll_interval) = self.poll_interval.as_mut() else {
            return;
        };
        if scan_stderr_for_agy_idle(accepted, &mut self.stderr_pending_line) && self.idle.is_none()
        {
            self.idle = Some(IdleWait::start());
            poll_interval.reset();
        }
    }

    pub(crate) async fn on_poll_tick(
        &mut self,
        timing: ChildTimingConfig,
        feed: &mut LiveFeed<'_>,
    ) {
        let advanced = feed.poll_transcript().await;
        if let Some(idle) = self.idle.as_mut() {
            // The final step's thinking is often read only after the idle marker, so it must not
            // clear the wait: no second marker would arm it again.
            if advanced {
                idle.last_progress = Instant::now();
            }
        } else if self.quiet_since.elapsed() >= timing.idle_probe {
            self.quiet_since = Instant::now();
            self.idle = feed.has_agy_final_reply().await.then(IdleWait::start);
        }
    }

    /// Re-check progress at the idle deadline; returns the idle milliseconds when the wait is
    /// really over.
    pub(crate) async fn on_idle_deadline(
        &mut self,
        timing: ChildTimingConfig,
        feed: &mut LiveFeed<'_>,
    ) -> Option<u64> {
        self.on_poll_tick(timing, feed).await;
        let expired = self.idle_deadline(timing)? <= Instant::now();
        let idle_for = self.idle.as_ref()?.since.elapsed();
        expired.then(|| u64::try_from(idle_for.as_millis()).unwrap_or(u64::MAX))
    }
}

fn scan_stderr_for_agy_idle(bytes: &[u8], pending_line: &mut Vec<u8>) -> bool {
    let mut detected = false;
    for piece in bytes.split_inclusive(|byte| *byte == b'\n') {
        let fits = pending_line.len() + piece.len() <= MAX_LINE_BUFFER_BYTES;
        if fits {
            // A marker split across reads starts within the last marker length of the old bytes.
            let from = pending_line
                .len()
                .saturating_sub(AGY_BACKGROUND_IDLE_MARKER.len());
            pending_line.extend_from_slice(piece);
            detected |= pending_line[from..]
                .windows(AGY_BACKGROUND_IDLE_MARKER.len())
                .any(|window| window.eq_ignore_ascii_case(AGY_BACKGROUND_IDLE_MARKER));
        }
        if !fits || piece.ends_with(b"\n") {
            pending_line.clear();
        }
    }
    detected
}
