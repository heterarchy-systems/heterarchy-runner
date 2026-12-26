//! Shared AGY background-idle watchdog monitoring stderr idle markers,
//! stdout activity resets, and `transcript.jsonl` / task-log progress.

use tokio::sync::mpsc;

use super::{
    AGY_TRANSCRIPT_POLL_INTERVAL, ChildTimingConfig, MAX_LINE_BUFFER_BYTES, StreamOutboundEvent,
};
use crate::parser::LiveCliStreamProjector;
use crate::types::CliProvider;

const AGY_BACKGROUND_IDLE_MARKER: &str = "root agent idle; waiting ";

pub(crate) struct AgyIdleWatchdog {
    stderr_pending_line: Vec<u8>,
    idle_since: Option<tokio::time::Instant>,
    reply_ready: bool,
    poll_interval: tokio::time::Interval,
}

impl AgyIdleWatchdog {
    pub(crate) fn for_provider(provider: CliProvider) -> Option<Self> {
        match provider {
            CliProvider::Agy => {
                let mut poll_interval = tokio::time::interval(AGY_TRANSCRIPT_POLL_INTERVAL);
                poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                poll_interval.reset();
                Some(Self {
                    stderr_pending_line: Vec::new(),
                    idle_since: None,
                    reply_ready: false,
                    poll_interval,
                })
            }
            CliProvider::Codex | CliProvider::Claude => None,
        }
    }

    pub(crate) async fn tick_poll(&mut self) {
        self.poll_interval.tick().await;
    }

    pub(crate) fn next_deadline(&self, timing: ChildTimingConfig) -> Option<tokio::time::Instant> {
        self.idle_since.map(|since| {
            let budget = if self.reply_ready {
                timing.idle_after_response
            } else {
                timing.idle_stall
            };
            since + budget
        })
    }

    pub(crate) fn on_stdout_bytes(&mut self, bytes: &[u8]) {
        if bytes.iter().any(|b| !b.is_ascii_whitespace()) {
            self.idle_since = None;
            self.reply_ready = false;
        }
    }

    pub(crate) fn on_stderr_bytes(
        &mut self,
        accepted: &[u8],
        projector: &mut LiveCliStreamProjector,
    ) {
        if scan_stderr_for_agy_idle(accepted, &mut self.stderr_pending_line)
            && self.idle_since.is_none()
        {
            self.idle_since = Some(tokio::time::Instant::now());
            self.reply_ready = projector.check_agy_reply_ready();
            self.poll_interval.reset();
        }
    }

    pub(crate) fn on_poll_tick(
        &mut self,
        projector: &mut LiveCliStreamProjector,
        live_seq: &mut u64,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    ) {
        let _ = self.poll_inner(projector, live_seq, live_tx, false);
    }

    pub(crate) fn on_idle_deadline(
        &mut self,
        projector: &mut LiveCliStreamProjector,
        live_seq: &mut u64,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    ) -> Option<u64> {
        self.poll_inner(projector, live_seq, live_tx, true)
    }

    fn poll_inner(
        &mut self,
        projector: &mut LiveCliStreamProjector,
        live_seq: &mut u64,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
        on_deadline: bool,
    ) -> Option<u64> {
        let (maybe_evt, transcript_advanced) =
            projector.poll_transcript_with_progress(*live_seq + 1);
        if let Some(evt) = maybe_evt {
            *live_seq += 1;
            if let Some(tx) = live_tx {
                let _ = tx.try_send(StreamOutboundEvent::Live(evt));
            }
            self.idle_since = None;
            self.reply_ready = false;
            return None;
        }
        let should_refresh = if on_deadline {
            transcript_advanced && !self.reply_ready
        } else {
            transcript_advanced && self.idle_since.is_some()
        };
        if should_refresh {
            if projector.check_agy_reply_ready() {
                self.reply_ready = true;
            } else {
                self.idle_since = Some(tokio::time::Instant::now());
                self.reply_ready = false;
            }
            return None;
        }
        if on_deadline {
            Some(self.idle_since.map_or(0, |since| {
                u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
            }))
        } else {
            None
        }
    }
}

pub(crate) fn format_agy_idle_stall_diagnostic(idle_ms: u64, stderr_diag: Option<&str>) -> String {
    match stderr_diag.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => format!(
            "agy halted on stalled background task(s) with no response after {idle_ms}ms ({raw})"
        ),
        None => {
            format!("agy halted on stalled background task(s) with no response after {idle_ms}ms")
        }
    }
}

pub(crate) fn scan_stderr_for_agy_idle(mut bytes: &[u8], pending_line: &mut Vec<u8>) -> bool {
    let mut detected = false;
    while !bytes.is_empty() {
        if let Some(newline_pos) = bytes.iter().position(|b| *b == b'\n') {
            let segment = &bytes[..newline_pos];
            if pending_line.len().saturating_add(segment.len()) <= MAX_LINE_BUFFER_BYTES {
                pending_line.extend_from_slice(segment);
                if contains_agy_background_idle_marker(pending_line) {
                    detected = true;
                }
            }
            pending_line.clear();
            bytes = &bytes[newline_pos + 1..];
        } else {
            if pending_line.len().saturating_add(bytes.len()) <= MAX_LINE_BUFFER_BYTES {
                pending_line.extend_from_slice(bytes);
                if contains_agy_background_idle_marker(pending_line) {
                    detected = true;
                }
            } else {
                pending_line.clear();
            }
            break;
        }
    }
    detected
}

fn contains_agy_background_idle_marker(line_bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(line_bytes);
    text.to_ascii_lowercase()
        .contains(AGY_BACKGROUND_IDLE_MARKER)
}
