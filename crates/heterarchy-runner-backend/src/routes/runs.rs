//! CLI run admission, supervision, SSE streaming/replay, cancellation, and protected receipts.

mod admission;
mod sse;

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{HeaderMap, HeaderName};
use axum::response::Response;
use heterarchy_runner_core::{
    CancelRunResponse, CliRunRequest, CliRunResponse, CliRunSupervisionOptions, ErrorEnvelope,
    LIVE_EVENT_CHANNEL_CAPACITY, McpLaunchBinding, McpTurnAuthorizationEvent,
    ProcessReclamationOutcome, ProtectedRunBinding, ProtectedRunReceipt, StreamOutboundEvent,
    compute_dynamic_first_event_timeout_ms, supervise_cli_run,
};
use serde::Deserialize;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::WatchStream;
use tokio_util::sync::CancellationToken;

use self::admission::{
    AdmittedRun, AdmittedRunSpec, RunAdmission, admit_run_request,
    validate_target_runner_instance_id,
};
use self::sse::{ReplaySseStream, SingleFinalSseStream, StreamDropGuard, build_sse_response};
use super::mcp::with_warm_ledger;
use super::{error_envelope, state_unavailable_error, validate_route_run_id};
use crate::mcp_hub::find_mcp_registration;
use crate::state::RunnerState;
use crate::stream_hub::RunStreamJournal;

const LAST_EVENT_ID_HEADER: HeaderName = HeaderName::from_static("last-event-id");

#[derive(Debug, Default, Deserialize)]
pub(super) struct RunStreamReplayQuery {
    #[serde(default)]
    since_seq: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct ProtectedRunReceiptQuery {
    #[serde(default)]
    target_runner_instance_id: Option<String>,
}

#[allow(clippy::too_many_lines)]
async fn supervise_with_ledger(
    state: &RunnerState,
    request: CliRunRequest,
    spec: AdmittedRunSpec,
    cancel_token: CancellationToken,
    quota_config_epoch: u64,
    live_tx: Option<mpsc::Sender<StreamOutboundEvent>>,
    journal: Option<Arc<RunStreamJournal>>,
) -> CliRunResponse {
    let AdmittedRunSpec {
        validated_ctx,
        config,
        mounted_mcp_servers,
        verified_acl,
        bridge_grant,
    } = spec;

    if mounted_mcp_servers.iter().any(|srv| srv.uses_bridge_auth) {
        let hub_runtime = state.mcp_hub_runtime_context(
            config
                .excluded_build_root
                .as_deref()
                .map(std::path::PathBuf::from),
        );
        let mounted_for_warm = mounted_mcp_servers.clone();
        let catalog_for_warm = config.mcp_servers.clone();
        let run_id_for_warm = request.run_id.clone();
        with_warm_ledger(state, 8, |ledger_sink| async move {
            for mounted in &mounted_for_warm {
                if mounted.uses_bridge_auth
                    && let Some(reg) = find_mcp_registration(&catalog_for_warm, &mounted.server_id)
                    && let Err(err) = state
                        .mcp_hub()
                        .ensure_server_warm(reg, &hub_runtime, &ledger_sink)
                        .await
                {
                    tracing::warn!(
                        run_id = %run_id_for_warm,
                        server_id = %mounted.server_id,
                        %err,
                        "MCP server pre-warm failed; continuing with degraded telemetry"
                    );
                }
            }
        })
        .await;
    }

    let receipt_items = state.mcp_hub().snapshot_mounted_receipt_items(
        &mounted_mcp_servers,
        &config.mcp_servers,
        verified_acl.read_only_tools,
    );
    let telemetry_key = bridge_grant
        .as_ref()
        .map(|grant| grant.turn_authorization.nonce.clone())
        .or_else(|| (!receipt_items.is_empty()).then(|| format!("unbridged:{}", request.run_id)));
    if let Some(key) = telemetry_key.as_ref() {
        state.mcp_hub().attach_run_telemetry(
            key.clone(),
            receipt_items.clone(),
            &config.mcp_servers,
            journal,
        );
    }

    let mut turn_task = None;
    let mcp_binding = if let Some(grant) = bridge_grant {
        let (turn_tx, mut turn_rx) = mpsc::unbounded_channel();
        let turn_state = state.clone();
        turn_task = Some(tokio::spawn(async move {
            while let Some(event) = turn_rx.recv().await {
                match event {
                    McpTurnAuthorizationEvent::Begin {
                        session_handle_id,
                        context,
                        activation,
                        ack,
                    } => {
                        let registered = turn_state.mcp_hub().bind_active_turn(
                            session_handle_id,
                            *context,
                            activation,
                        );
                        let _ = ack.send(registered);
                    }
                    McpTurnAuthorizationEvent::End {
                        session_handle_id,
                        generation,
                    } => {
                        turn_state
                            .mcp_hub()
                            .unbind_active_turn(&session_handle_id, generation);
                    }
                }
            }
        }));
        McpLaunchBinding::Bridged {
            servers: mounted_mcp_servers,
            receipt_items,
            bridge_token: grant.token,
            session_handle_id: grant.session_handle_id,
            turn_authorization: Box::new(grant.turn_authorization),
            turn_authorization_tx: turn_tx,
        }
    } else if !mounted_mcp_servers.is_empty() {
        McpLaunchBinding::DirectHttpsOnly {
            servers: mounted_mcp_servers,
            receipt_items,
        }
    } else {
        McpLaunchBinding::Unmounted
    };

    let mut timing = state.timing();
    timing.first_event_timeout = Some(Duration::from_millis(
        request.first_event_timeout_ms.unwrap_or_else(|| {
            compute_dynamic_first_event_timeout_ms(request.prompt.len(), state.active_runs_count())
        }),
    ));
    let mut options = CliRunSupervisionOptions::new(state.runner_instance_id().to_owned(), timing);
    options.configured_codex = config.codex_path;
    options.configured_agy = config.agy_path;
    options.configured_claude = config.claude_path;
    options.configured_excluded_build_root =
        config.excluded_build_root.map(std::path::PathBuf::from);
    options.catalog_policy = config.catalog_policy;
    options.home_override = state.home_override().cloned();
    options.mcp_binding = mcp_binding;
    options.verified_mcp_acl = Some(verified_acl.to_effective_isolation());

    let mut response = if request.session_key.is_some() {
        state.ensure_warm_sweeper_started();
        with_warm_ledger(state, 16, |ledger_sink| {
            options.ledger_sink = ledger_sink;
            Box::pin(state.warm_sessions().execute_turn(
                request,
                validated_ctx,
                options,
                cancel_token,
                live_tx,
            ))
        })
        .await
    } else if !state.has_state_dir() {
        Box::pin(supervise_cli_run(
            request,
            validated_ctx,
            options,
            cancel_token,
            live_tx,
        ))
        .await
    } else {
        let response = with_warm_ledger(state, 8, |ledger_sink| {
            options.ledger_sink = ledger_sink;
            Box::pin(supervise_cli_run(
                request,
                validated_ctx,
                options,
                cancel_token,
                live_tx,
            ))
        })
        .await;
        if response.process_reclamation != ProcessReclamationOutcome::Unconfirmed {
            state.remove_active_process_async(&response.run_id).await;
        }
        response
    };

    if let Some(task) = turn_task {
        let _ = task.await;
    }
    if let Some(key) = telemetry_key.as_deref() {
        response.mcp_receipt = state.mcp_hub().finalize_run_telemetry(key);
    }
    state
        .quota_prober()
        .observe_run_response_for_epoch(&response, quota_config_epoch);
    response
}

pub(super) async fn post_runs(
    State(state): State<RunnerState>,
    Json(request): Json<CliRunRequest>,
) -> Result<Json<CliRunResponse>, (StatusCode, Json<ErrorEnvelope>)> {
    let admitted = match admit_run_request(&state, &request).await? {
        RunAdmission::Busy(busy) => return Ok(Json(*busy)),
        RunAdmission::Admitted(admitted) => *admitted,
    };
    let AdmittedRun {
        spec,
        protected,
        permit,
        cancel_token,
        active_guard,
    } = admitted;

    let quota_config_epoch = state.quota_prober().begin_run_epoch();
    tracing::info!(
        run_id = %request.run_id,
        provider = %request.provider,
        model_id = %request.model_id,
        effect = %request.effect,
        approval_mode = ?request.approval_mode,
        workspace_bound = request.workspace_path.is_some(),
        web_search = request.enable_web_search,
        mode = "blocking",
        "starting CLI run"
    );
    let state_for_task = state.clone();
    let cancel_for_task = cancel_token.clone();
    let (response_tx, response_rx) = oneshot::channel();
    state.task_tracker().spawn(async move {
        let _permit = permit;
        let _active_guard = active_guard;
        let response = Box::pin(supervise_with_ledger(
            &state_for_task,
            request,
            spec,
            cancel_for_task,
            quota_config_epoch,
            None,
            None,
        ))
        .await;
        if protected {
            state_for_task.complete_protected_run(&response);
        }
        let _ = response_tx.send(response);
    });
    let mut disconnect_guard = (!protected).then(|| StreamDropGuard {
        cancel_token,
        cancel_on_disconnect: true,
        completed: false,
    });
    let response = response_rx.await.map_err(|_| {
        if let Some(guard) = disconnect_guard.as_mut() {
            guard.completed = true;
        }
        error_envelope(
            StatusCode::INTERNAL_SERVER_ERROR,
            if protected {
                "PROTECTED_RUN_UNCONFIRMED"
            } else {
                "RUN_TASK_UNCONFIRMED"
            },
            "CLI supervision task ended without a terminal response",
        )
    })?;
    if let Some(guard) = disconnect_guard.as_mut() {
        guard.completed = true;
    }
    tracing::info!(
        run_id = %response.run_id,
        provider = %response.provider,
        execution_status = ?response.execution_status,
        error_code = ?response.error_code,
        exit_code = response.exit_code,
        pid = response.pid,
        pgid = response.pgid,
        latency_ms = response.latency_ms,
        mode = "blocking",
        "completed CLI run"
    );

    Ok(Json(response))
}

pub(super) async fn post_runs_stream(
    State(state): State<RunnerState>,
    Json(request): Json<CliRunRequest>,
) -> Result<Response, (StatusCode, Json<ErrorEnvelope>)> {
    let admitted = match admit_run_request(&state, &request).await? {
        RunAdmission::Busy(busy) => {
            return Ok(build_sse_response(SingleFinalSseStream {
                final_resp: Some(*busy),
            }));
        }
        RunAdmission::Admitted(admitted) => *admitted,
    };
    let AdmittedRun {
        spec,
        protected,
        permit,
        cancel_token,
        active_guard,
    } = admitted;

    let cancel_on_disconnect = request.effective_cancel_on_disconnect();
    let quota_config_epoch = state.quota_prober().begin_run_epoch();
    let journal = state.create_run_stream(&request.run_id);
    let watch_rx = journal.subscribe();
    let cancel_for_task = cancel_token.clone();
    let state_for_task = state.clone();
    let journal_for_task = Arc::clone(&journal);

    state.task_tracker().spawn(async move {
        let _permit = permit;
        let _active_guard = active_guard;
        let _stream_close_guard = journal_for_task.close_guard();
        let run_id_for_completion = request.run_id.clone();
        tracing::info!(
            run_id = %request.run_id,
            provider = %request.provider,
            model_id = %request.model_id,
            effect = %request.effect,
            approval_mode = ?request.approval_mode,
            workspace_bound = request.workspace_path.is_some(),
            web_search = request.enable_web_search,
            cancel_on_disconnect,
            mode = "sse",
            "starting CLI stream run"
        );
        let (live_tx, mut live_rx) = mpsc::channel(LIVE_EVENT_CHANNEL_CAPACITY);
        let journal_for_pump = Arc::clone(&journal_for_task);
        let pump = async move {
            while let Some(outbound) = live_rx.recv().await {
                match outbound {
                    StreamOutboundEvent::Started(started) => {
                        journal_for_pump.record_started(started);
                    }
                    StreamOutboundEvent::Live(live) => {
                        journal_for_pump.record_live(live);
                    }
                }
            }
        };
        let supervise = Box::pin(supervise_with_ledger(
            &state_for_task,
            request,
            spec,
            cancel_for_task,
            quota_config_epoch,
            Some(live_tx),
            Some(Arc::clone(&journal_for_task)),
        ));
        let (response, ()) = tokio::join!(supervise, pump);
        if protected {
            state_for_task.complete_protected_run(&response);
        }
        tracing::info!(
            run_id = %response.run_id,
            provider = %response.provider,
            execution_status = ?response.execution_status,
            error_code = ?response.error_code,
            exit_code = response.exit_code,
            pid = response.pid,
            pgid = response.pgid,
            latency_ms = response.latency_ms,
            mode = "sse",
            "completed CLI stream run"
        );
        journal_for_task.record_final(response);
        state_for_task.mark_run_stream_completed(&run_id_for_completion);
    });

    let stream = ReplaySseStream {
        journal,
        watch_stream: WatchStream::new(watch_rx),
        include_started: true,
        sent_started: false,
        cursor_seq: 0,
        final_sent: false,
        drop_guard: Some(StreamDropGuard {
            cancel_token,
            cancel_on_disconnect,
            completed: false,
        }),
    };
    Ok(build_sse_response(stream))
}

pub(super) async fn get_run_stream_replay(
    State(state): State<RunnerState>,
    Path(run_id): Path<String>,
    Query(query): Query<RunStreamReplayQuery>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, Json<ErrorEnvelope>)> {
    validate_route_run_id(&run_id)?;

    let header_last_seq = match headers.get(&LAST_EVENT_ID_HEADER) {
        None => None,
        Some(val) => {
            let raw = val.to_str().map_err(|_| {
                error_envelope(
                    StatusCode::BAD_REQUEST,
                    "INVALID_LAST_EVENT_ID",
                    "Last-Event-ID header must be valid UTF-8",
                )
            })?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                let parsed = trimmed.parse::<u64>().map_err(|_| {
                    error_envelope(
                        StatusCode::BAD_REQUEST,
                        "INVALID_LAST_EVENT_ID",
                        format!("Last-Event-ID header {trimmed:?} must be an unsigned integer"),
                    )
                })?;
                Some(parsed)
            }
        }
    };

    let Some(journal) = state
        .get_run_stream(&run_id)
        .map_err(|err| state_unavailable_error(&err))?
    else {
        return Err(error_envelope(
            StatusCode::NOT_FOUND,
            "RUN_NOT_FOUND",
            format!("run_id {run_id:?} has no active or retained event stream"),
        ));
    };

    let since_seq = query.since_seq.or(header_last_seq).unwrap_or(0);
    let watch_rx = journal.subscribe();

    let stream = ReplaySseStream {
        journal,
        watch_stream: WatchStream::new(watch_rx),
        include_started: since_seq == 0,
        sent_started: false,
        cursor_seq: since_seq,
        final_sent: false,
        drop_guard: None,
    };
    Ok(build_sse_response(stream))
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
) -> Result<Json<ProtectedRunReceipt>, (StatusCode, Json<ErrorEnvelope>)> {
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
) -> Result<Json<ProtectedRunReceipt>, (StatusCode, Json<ErrorEnvelope>)> {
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
