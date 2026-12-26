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
use tokio_util::sync::CancellationToken;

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

pub(super) struct StreamDropGuard {
    pub(super) cancel_token: CancellationToken,
    pub(super) cancel_on_disconnect: bool,
    pub(super) completed: bool,
}

impl Drop for StreamDropGuard {
    fn drop(&mut self) {
        if self.cancel_on_disconnect && !self.completed {
            self.cancel_token.cancel();
        }
    }
}

pub(super) struct ReplaySseStream {
    pub(super) journal: Arc<RunStreamJournal>,
    pub(super) watch_stream: WatchStream<u64>,
    pub(super) include_started: bool,
    pub(super) sent_started: bool,
    pub(super) cursor_seq: u64,
    pub(super) final_sent: bool,
    pub(super) drop_guard: Option<StreamDropGuard>,
}

impl ReplaySseStream {
    fn mark_finished(&mut self) {
        self.final_sent = true;
        if let Some(guard) = self.drop_guard.as_mut() {
            guard.completed = true;
        }
    }
}

impl Stream for ReplaySseStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.final_sent {
            return Poll::Ready(None);
        }

        loop {
            let this = self.as_mut().get_mut();
            match this.journal.poll_next_frame(
                &mut this.sent_started,
                this.include_started,
                &mut this.cursor_seq,
            ) {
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
                ReplayStep::Pending => match Pin::new(&mut this.watch_stream).poll_next(cx) {
                    Poll::Ready(Some(_)) => {}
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

pub(super) struct SingleFinalSseStream {
    pub(super) final_resp: Option<CliRunResponse>,
}

impl Stream for SingleFinalSseStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.final_resp.take() {
            Some(resp) => Poll::Ready(Some(Ok(encode_json_sse_event("final", &resp, None)))),
            None => Poll::Ready(None),
        }
    }
}

fn encode_json_sse_event<T: Serialize>(
    event_name: &str,
    payload: &T,
    event_id: Option<&str>,
) -> Event {
    let base = match event_id {
        Some(id) => Event::default().id(id).event(event_name),
        None => Event::default().event(event_name),
    };
    match base.json_data(payload) {
        Ok(event) => event,
        Err(err) => Event::default()
            .event(event_name)
            .data(format!("{{\"serialization_error\":{:?}}}", err.to_string())),
    }
}
