//! AGY background-idle watchdog monitoring stderr idle markers, stdout activity resets, and
//! `transcript.jsonl` / task-log progress. Inert for the other providers.

use tokio::time::{Instant, Interval, MissedTickBehavior};

use super::live_feed::LiveFeed;
use super::{AGY_TRANSCRIPT_POLL_INTERVAL, ChildTimingConfig, MAX_LINE_BUFFER_BYTES};
use crate::types::CliProvider;

const AGY_BACKGROUND_IDLE_MARKER: &[u8] = b"root agent idle; waiting ";

pub(crate) struct AgyIdleWatchdog {
    poll_interval: Option<Interval>,
    stderr_pending_line: Vec<u8>,
    idle_since: Option<Instant>,
    reply_ready: bool,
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
            idle_since: None,
            reply_ready: false,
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
        let budget = if self.reply_ready {
            timing.idle_after_response
        } else {
            timing.idle_stall
        };
        self.idle_since.map(|since| since + budget)
    }

    pub(crate) fn on_stdout_bytes(&mut self, bytes: &[u8]) {
        if !bytes.trim_ascii().is_empty() {
            self.mark_active();
        }
    }

    pub(crate) async fn on_stderr_bytes(&mut self, accepted: &[u8], feed: &mut LiveFeed<'_>) {
        let Some(poll_interval) = self.poll_interval.as_mut() else {
            return;
        };
        if scan_stderr_for_agy_idle(accepted, &mut self.stderr_pending_line)
            && self.idle_since.is_none()
        {
            self.idle_since = Some(Instant::now());
            self.reply_ready = feed.agy_reply_ready().await;
            poll_interval.reset();
        }
    }

    pub(crate) async fn on_poll_tick(&mut self, feed: &mut LiveFeed<'_>) {
        let (projected, advanced) = feed.poll_transcript().await;
        if projected {
            self.mark_active();
        } else if advanced && self.idle_since.is_some() {
            self.refresh_idle(feed).await;
        }
    }

    /// Re-check progress at the idle deadline; returns the idle milliseconds on a real stall.
    pub(crate) async fn on_idle_deadline(&mut self, feed: &mut LiveFeed<'_>) -> Option<u64> {
        let (projected, advanced) = feed.poll_transcript().await;
        if projected {
            self.mark_active();
            return None;
        }
        if advanced && !self.reply_ready {
            self.refresh_idle(feed).await;
            return None;
        }
        Some(self.idle_since.map_or(0, |since| {
            u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
        }))
    }

    fn mark_active(&mut self) {
        self.idle_since = None;
        self.reply_ready = false;
    }

    async fn refresh_idle(&mut self, feed: &mut LiveFeed<'_>) {
        self.reply_ready = feed.agy_reply_ready().await;
        if !self.reply_ready {
            self.idle_since = Some(Instant::now());
        }
    }
}

fn scan_stderr_for_agy_idle(bytes: &[u8], pending_line: &mut Vec<u8>) -> bool {
    let mut detected = false;
    for piece in bytes.split_inclusive(|byte| *byte == b'\n') {
        let fits = pending_line.len() + piece.len() <= MAX_LINE_BUFFER_BYTES;
        if fits {
            pending_line.extend_from_slice(piece);
            detected |= pending_line
                .windows(AGY_BACKGROUND_IDLE_MARKER.len())
                .any(|window| window.eq_ignore_ascii_case(AGY_BACKGROUND_IDLE_MARKER));
        }
        if !fits || piece.ends_with(b"\n") {
            pending_line.clear();
        }
    }
    detected
}
