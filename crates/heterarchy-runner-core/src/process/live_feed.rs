//! Ordered live-event feed from child stdout to the optional SSE channel.

use tokio::sync::mpsc;

use super::{MAX_LINE_BUFFER_BYTES, StreamOutboundEvent};
use crate::parser::{LiveCliStreamProjector, ProjectorProviderConfig};
use crate::types::CliLiveEvent;

/// Projects child output into sequenced live events. Events are dropped, never awaited, when
/// the consumer lags so a slow SSE client cannot stall the child.
pub(crate) struct LiveFeed<'a> {
    projector: LiveCliStreamProjector,
    sequence: u64,
    tx: Option<&'a mpsc::Sender<StreamOutboundEvent>>,
    pending_line: Vec<u8>,
}

impl<'a> LiveFeed<'a> {
    pub(crate) fn new(
        config: ProjectorProviderConfig,
        tx: Option<&'a mpsc::Sender<StreamOutboundEvent>>,
    ) -> Self {
        Self {
            projector: LiveCliStreamProjector::new(config),
            sequence: 0,
            tx,
            pending_line: Vec::new(),
        }
    }

    /// Feed raw stdout bytes, projecting each completed line and discarding oversized ones.
    pub(crate) async fn push_bytes(&mut self, bytes: &[u8]) {
        for piece in bytes.split_inclusive(|byte| *byte == b'\n') {
            let segment = piece.strip_suffix(b"\n").unwrap_or(piece);
            if self.pending_line.len() + segment.len() > MAX_LINE_BUFFER_BYTES {
                self.pending_line.clear();
                continue;
            }
            self.pending_line.extend_from_slice(segment);
            if segment.len() < piece.len() {
                self.flush().await;
            }
        }
    }

    /// Project the buffered partial line, if any.
    pub(crate) async fn flush(&mut self) {
        let mut line = std::mem::take(&mut self.pending_line);
        self.project_line(&line).await;
        line.clear();
        self.pending_line = line;
    }

    pub(crate) async fn project_line(&mut self, line: &[u8]) {
        let events = self
            .projector
            .project_line_events(line, &mut self.sequence)
            .await;
        for event in events {
            self.send(event);
        }
    }

    /// Emit one event built by the caller with the next sequence number.
    pub(crate) fn emit(&mut self, build: impl FnOnce(u64) -> CliLiveEvent) {
        if self.tx.is_some() {
            self.sequence += 1;
            self.send(build(self.sequence));
        }
    }

    /// Poll the AGY transcript; returns whether an event was projected and whether it advanced.
    pub(super) async fn poll_transcript(&mut self) -> (bool, bool) {
        let (event, advanced) = self
            .projector
            .poll_transcript_with_progress(self.sequence + 1)
            .await;
        let Some(event) = event else {
            return (false, advanced);
        };
        self.sequence += 1;
        self.send(event);
        (true, advanced)
    }

    pub(super) async fn agy_reply_ready(&mut self) -> bool {
        self.projector.check_agy_reply_ready().await
    }

    pub(crate) fn reasoning_summary(&self) -> Option<String> {
        self.projector.current_reasoning_summary()
    }

    fn send(&self, event: CliLiveEvent) {
        if let Some(tx) = self.tx {
            let _ = tx.try_send(StreamOutboundEvent::Live(event));
        }
    }
}
