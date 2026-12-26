//! CLI run admission, supervision, SSE streaming/replay, cancellation, and protected receipts.

mod admission;
mod mcp_mount;
mod sse;
mod supervise;

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{HeaderMap, HeaderName};
use axum::response::Response;
use heterarchy_runner_core::{
    CancelRunResponse, CliRunRequest, CliRunResponse, LIVE_EVENT_CHANNEL_CAPACITY,
    ProtectedRunBinding, ProtectedRunReceipt, StreamOutboundEvent,
};
use serde::Deserialize;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::DropGuard;

use self::admission::{
    AdmittedRun, RunAdmission, admit_run_request, validate_target_runner_instance_id,
};
use self::sse::{ReplaySseStream, build_sse_response, final_event_stream};
use self::supervise::{LiveSink, supervise_run};
use super::{RouteError, error_envelope, state_unavailable_error, validate_route_run_id};
use crate::state::RunnerState;

const LAST_EVENT_ID_HEADER: HeaderName = HeaderName::from_static("last-event-id");

#[derive(Deserialize)]
pub(super) struct RunStreamReplayQuery {
    since_seq: Option<u64>,
}

#[derive(Deserialize)]
pub(super) struct ProtectedRunReceiptQuery {
    target_runner_instance_id: Option<String>,
}

pub(super) async fn post_runs(
    State(state): State<RunnerState>,
    Json(request): Json<CliRunRequest>,
) -> Result<Json<CliRunResponse>, RouteError> {
    let AdmittedRun {
        request,
        spec,
        protected,
        permit,
        cancel_token,
        active_guard,
    } = match admit_run_request(&state, request).await? {
        RunAdmission::Refused(refused) => return Ok(Json(*refused)),
        RunAdmission::Admitted(admitted) => *admitted,
    };
    let cancel_on_disconnect = (!protected).then(|| cancel_token.clone().drop_guard());
    let (response_tx, response_rx) = oneshot::channel();
    state.task_tracker().clone().spawn(async move {
        let held = (active_guard, permit);
        let response = Box::pin(supervise_run(&state, request, spec, cancel_token, None)).await;
        if protected {
            state.complete_protected_run(&response);
        }
        // Before the reply, so a client may reuse the run id and the permit at once.
        drop(held);
        let _ = response_tx.send(response);
    });
    let received = response_rx.await;
    cancel_on_disconnect.map(DropGuard::disarm);
    received.map(Json).map_err(|_| {
        error_envelope(
            StatusCode::INTERNAL_SERVER_ERROR,
            if protected {
                "PROTECTED_RUN_UNCONFIRMED"
            } else {
                "RUN_TASK_UNCONFIRMED"
            },
            "CLI supervision task ended without a terminal response",
        )
    })
}

pub(super) async fn post_runs_stream(
    State(state): State<RunnerState>,
    Json(request): Json<CliRunRequest>,
) -> Result<Response, RouteError> {
    let AdmittedRun {
        request,
        spec,
        protected,
        permit,
        cancel_token,
        active_guard,
    } = match admit_run_request(&state, request).await? {
        RunAdmission::Refused(refused) => {
            return Ok(build_sse_response(final_event_stream(&refused)));
        }
        RunAdmission::Admitted(admitted) => *admitted,
    };
    let cancel_on_disconnect = request
        .effective_cancel_on_disconnect()
        .then(|| cancel_token.clone().drop_guard());
    let stream_guard = state.create_run_stream(&request.run_id);
    let stream = ReplaySseStream::new(Arc::clone(stream_guard.journal()), 0, cancel_on_disconnect);

    state.task_tracker().clone().spawn(async move {
        let journal = stream_guard.journal();
        // A local drops before the captured `stream_guard`, so a panic also releases the run
        // before its stream closes.
        let held = (active_guard, permit);
        let (events, mut live_events) = mpsc::channel(LIVE_EVENT_CHANNEL_CAPACITY);
        let record_events = async {
            while let Some(event) = live_events.recv().await {
                match event {
                    StreamOutboundEvent::Started(started) => journal.record_started(started),
                    StreamOutboundEvent::Live(live) => journal.record_live(live),
                }
            }
        };
        let live = LiveSink {
            events,
            journal: Arc::clone(journal),
        };
        let supervise = Box::pin(supervise_run(
            &state,
            request,
            spec,
            cancel_token,
            Some(live),
        ));
        let (response, ()) = tokio::join!(supervise, record_events);
        if protected {
            state.complete_protected_run(&response);
        }
        // Before the reply, so a client may reuse the run id and the permit at once.
        drop(held);
        journal.record_final(response);
    });
    Ok(build_sse_response(stream))
}

pub(super) async fn get_run_stream_replay(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
    Query(query): Query<RunStreamReplayQuery>,
    headers: HeaderMap,
) -> Result<Response, RouteError> {
    validate_route_run_id(&run_id)?;
    let last_event_id = parse_last_event_id(&headers)?;
    let journal = state
        .get_run_stream(&run_id)
        .map_err(|err| state_unavailable_error(&err))?
        .ok_or_else(|| {
            error_envelope(
                StatusCode::NOT_FOUND,
                "RUN_NOT_FOUND",
                format!("run_id {run_id:?} has no active or retained event stream"),
            )
        })?;
    let since_seq = query.since_seq.or(last_event_id).unwrap_or(0);
    Ok(build_sse_response(ReplaySseStream::new(
        journal, since_seq, None,
    )))
}

fn parse_last_event_id(headers: &HeaderMap) -> Result<Option<u64>, RouteError> {
    let Some(value) = headers.get(&LAST_EVENT_ID_HEADER) else {
        return Ok(None);
    };
    let invalid =
        |message: String| error_envelope(StatusCode::BAD_REQUEST, "INVALID_LAST_EVENT_ID", message);
    let raw = value
        .to_str()
        .map_err(|_| invalid("Last-Event-ID header must be valid UTF-8".to_owned()))?
        .trim();
    if raw.is_empty() {
        return Ok(None);
    }
    raw.parse().map(Some).map_err(|_| {
        invalid(format!(
            "Last-Event-ID header {raw:?} must be an unsigned integer"
        ))
    })
}

pub(super) async fn post_cancel_run(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
) -> Json<CancelRunResponse> {
    let cancelled = state.cancel_run(&run_id);
    tracing::info!(run_id = %run_id, cancelled, "processed CLI run cancel request");
    Json(CancelRunResponse { run_id, cancelled })
}

pub(super) async fn post_protected_cancel_run(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
    Json(binding): Json<ProtectedRunBinding>,
) -> Result<Json<ProtectedRunReceipt>, RouteError> {
    validate_route_run_id(&run_id)?;
    validate_target_runner_instance_id(&state, &binding.target_runner_instance_id)?;
    Ok(Json(
        state.cancel_or_fence_protected_run_async(&run_id).await,
    ))
}

pub(super) async fn get_protected_run_receipt(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
    Query(query): Query<ProtectedRunReceiptQuery>,
) -> Result<Json<ProtectedRunReceipt>, RouteError> {
    validate_route_run_id(&run_id)?;
    let target = query.target_runner_instance_id.ok_or_else(|| {
        error_envelope(
            StatusCode::BAD_REQUEST,
            "MISSING_RUNNER_INSTANCE_ID",
            "target_runner_instance_id is required",
        )
    })?;
    validate_target_runner_instance_id(&state, &target)?;
    Ok(Json(state.protected_run_receipt_async(&run_id).await))
}
