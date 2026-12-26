//! Axum SSE stream adapters, disconnect cancellation guard, and JSON event encoding.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::http::header::{self, HeaderName, HeaderValue};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use heterarchy_runner_core::CliRunResponse;
use serde::Serialize;
use tokio_stream::wrappers::WatchStream;
use tokio_util::sync::DropGuard;

use crate::stream_hub::{ReplayStep, RunStreamJournal};

const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

pub(super) fn build_sse_response<S>(stream: S) -> Response
where
    S: Stream<Item = Result<Event, Infallible>> + Send + 'static,
{
    let sse = Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(SSE_KEEPALIVE_INTERVAL)
            .text("keepalive"),
    );
    let mut response = sse.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    response
}

/// Replays a run's journal from a cursor, then follows it until the terminal event.
pub(super) struct ReplaySseStream {
    journal: Arc<RunStreamJournal>,
    changes: WatchStream<()>,
    awaiting_started: bool,
    cursor_seq: u64,
    finished: bool,
    /// Cancels the run when the client disconnects before the terminal event.
    cancel_on_disconnect: Option<DropGuard>,
}

impl ReplaySseStream {
    pub(super) fn new(
        journal: Arc<RunStreamJournal>,
        since_seq: u64,
        cancel_on_disconnect: Option<DropGuard>,
    ) -> Self {
        Self {
            changes: WatchStream::new(journal.subscribe()),
            journal,
            awaiting_started: since_seq == 0,
            cursor_seq: since_seq,
            finished: false,
            cancel_on_disconnect,
        }
    }

    fn mark_finished(&mut self) {
        self.finished = true;
        self.cancel_on_disconnect.take().map(DropGuard::disarm);
    }
}

impl Stream for ReplaySseStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.finished {
            return Poll::Ready(None);
        }

        loop {
            let this = self.as_mut().get_mut();
            match this
                .journal
                .poll_next_frame(&mut this.awaiting_started, &mut this.cursor_seq)
            {
                ReplayStep::Started(started) => {
                    return Poll::Ready(Some(Ok(encode_json_sse_event("started", &started, None))));
                }
                ReplayStep::Live(live) => {
                    let event_id = live.sequence.to_string();
                    return Poll::Ready(Some(Ok(encode_json_sse_event(
                        "cli_event",
                        &live,
                        Some(&event_id),
                    ))));
                }
                ReplayStep::Final(final_resp) => {
                    this.mark_finished();
                    return Poll::Ready(Some(Ok(encode_json_sse_event(
                        "final",
                        &*final_resp,
                        None,
                    ))));
                }
                ReplayStep::Closed => {
                    this.mark_finished();
                    return Poll::Ready(None);
                }
                ReplayStep::Pending => match Pin::new(&mut this.changes).poll_next(cx) {
                    Poll::Ready(Some(())) => {}
                    Poll::Ready(None) => {
                        this.mark_finished();
                        return Poll::Ready(None);
                    }
                    Poll::Pending => return Poll::Pending,
                },
            }
        }
    }
}

pub(super) fn final_event_stream(
    response: &CliRunResponse,
) -> impl Stream<Item = Result<Event, Infallible>> + use<> {
    tokio_stream::once(Ok(encode_json_sse_event("final", response, None)))
}

fn encode_json_sse_event<T: Serialize>(
    event_name: &str,
    payload: &T,
    event_id: Option<&str>,
) -> Event {
    let mut base = Event::default().event(event_name);
    if let Some(id) = event_id {
        base = base.id(id);
    }
    match base.json_data(payload) {
        Ok(event) => event,
        Err(err) => Event::default()
            .event(event_name)
            .data(format!("{{\"serialization_error\":{:?}}}", err.to_string())),
    }
}
