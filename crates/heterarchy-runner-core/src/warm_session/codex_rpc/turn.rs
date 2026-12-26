//! Codex `app-server` per-turn JSON-RPC streaming loop and response settlement.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use tokio::io::AsyncReadExt as _;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::state::{CodexTurnState, account_rate_limits_update, merge_codex_quota_update};
use super::{decline_server_request, extract_rpc_error_message, is_server_request};
use crate::parser::{ObservedRateLimitKind, resolve_cli_failure};
use crate::process::{
    ChildProcessMeta, LEADER_POLL_INITIAL_INTERVAL, LEADER_POLL_MAX_INTERVAL,
    MAX_LINE_BUFFER_BYTES, PipeLineRead, READ_CHUNK_BYTES, StreamOutboundEvent, TerminationReason,
    build_bounded_stderr_diagnostic, build_child_response, check_leader_exited_blocking,
};
use crate::types::{
    CliErrorCode, CliEventMetadata, CliExecutionUsageReceipt, CliRateLimitDetail, CliRunRequest,
    CliRunResponse, ExecutionDeadline, ExecutionStatus, MAX_CLI_REPLY_CHARS, MAX_CLI_STDERR_BYTES,
    MAX_CLI_STDOUT_BYTES,
};
use crate::warm_session::{LiveWarmProcess, WarmTurnExecution, warm_retained_meta};

fn build_turn_start_request(
    rpc_id: u64,
    thread_id: &str,
    request: &CliRunRequest,
    effective_cwd: &Path,
    validated_image_paths: &[PathBuf],
    reasoning_effect: &str,
) -> Value {
    let mut input_items = vec![serde_json::json!({
        "type": "text",
        "text": request.prompt,
    })];
    for path in validated_image_paths {
        input_items.push(serde_json::json!({
            "type": "localImage",
            "path": path.to_string_lossy(),
        }));
    }
    let mut params = Map::new();
    params.insert("threadId".to_owned(), Value::String(thread_id.to_owned()));
    params.insert("input".to_owned(), Value::Array(input_items));
    params.insert("model".to_owned(), Value::String(request.model_id.clone()));
    params.insert(
        "effort".to_owned(),
        Value::String(reasoning_effect.to_owned()),
    );
    params.insert(
        "cwd".to_owned(),
        Value::String(effective_cwd.to_string_lossy().into_owned()),
    );
    if let Some(schema) = request.output_json_schema.as_ref() {
        params.insert("outputSchema".to_owned(), schema.clone());
    }
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "turn/start",
        "params": Value::Object(params),
    })
}

async fn process_codex_rpc_line(
    proc: &mut LiveWarmProcess,
    bytes: &[u8],
    rpc_id: u64,
    turn_state: &mut CodexTurnState,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
) {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(bytes) else {
        return;
    };
    if is_server_request(&obj) {
        let _ = decline_server_request(proc, &obj).await;
        return;
    }
    if let Some(codex) = proc.codex_state_mut()
        && let Some(pending) = codex.pending_quota_read
        && obj.get("id").and_then(Value::as_u64) == Some(pending.rpc_id)
    {
        codex.pending_quota_read = None;
        if codex.quota_notification_revision == pending.notification_revision
            && let Some(update) = account_rate_limits_update(&obj)
        {
            merge_codex_quota_update(&mut codex.quota_update, update.clone());
            merge_codex_quota_update(&mut turn_state.usage.codex_quota_update, update);
        }
        return;
    }
    if obj.get("id").and_then(Value::as_u64) == Some(rpc_id) {
        if let Some(err_msg) = extract_rpc_error_message(&obj) {
            turn_state.has_error = true;
            turn_state.diagnostic = Some(err_msg);
            turn_state.turn_finished = true;
        }
        return;
    }
    if let Some(method) = obj.get("method").and_then(Value::as_str) {
        let empty = Map::new();
        let params = obj
            .get("params")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        turn_state.fold_notification(method, params, live_tx);
        if matches!(method, "account/rateLimits/updated" | "account/updated")
            && let Some(codex) = proc.codex_state_mut()
        {
            codex.quota_notification_revision = codex.quota_notification_revision.saturating_add(1);
            codex
                .quota_update
                .clone_from(&turn_state.usage.codex_quota_update);
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(in crate::warm_session) async fn run_codex_rpc_turn(
    proc: &mut LiveWarmProcess,
    request: &CliRunRequest,
    workspace_bound: bool,
    effective_cwd: &Path,
    validated_image_paths: &[PathBuf],
    reasoning_effect: &str,
    first_event_timeout: Option<Duration>,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    warm_hit: bool,
    started_at: Instant,
) -> WarmTurnExecution {
    let (thread_id, rpc_id, initial_quota_update) = {
        let Some(codex) = proc.codex_state_mut() else {
            return poisoned_codex(TerminationReason::Cancelled, false, false);
        };
        let Some(thread_id) = codex.thread_id.clone() else {
            return poisoned_codex(TerminationReason::Cancelled, false, false);
        };
        let rpc_id = codex.next_rpc_id;
        codex.next_rpc_id += 1;
        (thread_id, rpc_id, codex.quota_update.clone())
    };
    let start_turn_req = build_turn_start_request(
        rpc_id,
        &thread_id,
        request,
        effective_cwd,
        validated_image_paths,
        reasoning_effect,
    );
    if let Err(err) = proc.write_json_line(&start_turn_req).await {
        return WarmTurnExecution::WriteBrokenPipe(format!("codex turn/start write failed: {err}"));
    }

    let mut turn_state = CodexTurnState::default();
    turn_state.usage.observed_model_id = Some(request.model_id.clone());
    turn_state.usage.codex_quota_update = initial_quota_update;
    let mut stderr_buf = Vec::new();
    let mut err_chunk = vec![0_u8; READ_CHUNK_BYTES];
    let mut stdout_bytes_seen: usize = 0;
    let mut timeout_sleep = match request.execution_deadline() {
        ExecutionDeadline::Bounded(dur) => {
            let ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX);
            Some((ms, Box::pin(tokio::time::sleep(dur))))
        }
        ExecutionDeadline::Unbounded => None,
    };
    let mut first_event_sleep = first_event_timeout.map(|dur| Box::pin(tokio::time::sleep(dur)));
    let mut leader_poll_backoff = LEADER_POLL_INITIAL_INTERVAL;
    let mut leader_poll_sleep = Box::pin(tokio::time::sleep(leader_poll_backoff));
    let mut stderr_eof = false;

    while !turn_state.turn_finished {
        if cancel_token.is_cancelled() {
            return poisoned_codex(TerminationReason::Cancelled, false, false);
        }
        tokio::select! {
            biased;
            () = cancel_token.cancelled() => {
                return poisoned_codex(TerminationReason::Cancelled, false, false);
            }
            () = async {
                if let Some(sleep) = first_event_sleep.as_mut() {
                    sleep.await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if first_event_sleep.is_some() => {
                let timeout_ms = first_event_timeout
                    .map_or(0, |dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX));
                return poisoned_codex(
                    TerminationReason::FirstEventTimedOut { timeout_ms },
                    false,
                    false,
                );
            }
            timeout_ms = async {
                if let Some((ms, sleep)) = timeout_sleep.as_mut() {
                    sleep.await;
                    *ms
                } else {
                    std::future::pending::<u64>().await
                }
            }, if timeout_sleep.is_some() => {
                return poisoned_codex(TerminationReason::TimedOut { timeout_ms }, false, false);
            }
            line = proc.stdout_reader.next_line(MAX_LINE_BUFFER_BYTES) => match line {
                PipeLineRead::Line(bytes) => {
                    first_event_sleep = None;
                    stdout_bytes_seen = stdout_bytes_seen.saturating_add(bytes.len());
                    if stdout_bytes_seen > MAX_CLI_STDOUT_BYTES {
                        return poisoned_codex(TerminationReason::OutputLimit, true, false);
                    }
                    leader_poll_backoff = LEADER_POLL_INITIAL_INTERVAL;
                    leader_poll_sleep.as_mut().reset(tokio::time::Instant::now() + leader_poll_backoff);
                    process_codex_rpc_line(proc, &bytes, rpc_id, &mut turn_state, live_tx).await;
                }
                PipeLineRead::Eof => return unexpected_codex_eof(turn_state, &stderr_buf, "closed stdout"),
                PipeLineRead::LineTooLong => {
                    return poisoned_codex(TerminationReason::OutputLimit, true, false);
                }
            },
            res = proc.stderr_rx.read(&mut err_chunk), if !stderr_eof => match res {
                Ok(0) | Err(_) => stderr_eof = true,
                Ok(n) => {
                    let remaining = MAX_CLI_STDERR_BYTES.saturating_sub(stderr_buf.len());
                    stderr_buf.extend_from_slice(&err_chunk[..n.min(remaining)]);
                    if n > remaining {
                        return poisoned_codex(TerminationReason::OutputLimit, false, true);
                    }
                }
            },
            () = &mut leader_poll_sleep => {
                if check_leader_exited_blocking(&mut proc.handle).await {
                    return unexpected_codex_eof(turn_state, &stderr_buf, "exited");
                }
                leader_poll_backoff = leader_poll_backoff.saturating_mul(2).min(LEADER_POLL_MAX_INTERVAL);
                leader_poll_sleep.as_mut().reset(tokio::time::Instant::now() + leader_poll_backoff);
            }
        }
    }

    if let Some(codex) = proc.codex_state_mut() {
        codex.quota_update = None;
    }
    WarmTurnExecution::CompletedWarm(Box::new(finalize_codex_rpc_response(
        proc,
        request,
        workspace_bound,
        &thread_id,
        turn_state,
        &stderr_buf,
        warm_hit,
        started_at,
    )))
}

const fn poisoned_codex(
    reason: TerminationReason,
    stdout_truncated: bool,
    stderr_truncated: bool,
) -> WarmTurnExecution {
    WarmTurnExecution::Poisoned {
        reason,
        stdout_truncated,
        stderr_truncated,
    }
}

fn unexpected_codex_eof(
    turn_state: CodexTurnState,
    stderr_buf: &[u8],
    verb: &str,
) -> WarmTurnExecution {
    let reasoning_summary = turn_state.current_reasoning_summary();
    let diag = build_bounded_stderr_diagnostic(stderr_buf)
        .or(turn_state.diagnostic)
        .unwrap_or_else(|| format!("codex app-server {verb} before turn/completed"));
    WarmTurnExecution::UnexpectedEof {
        diagnostic: diag,
        events: turn_state.events,
        reasoning_summary,
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_codex_rpc_response(
    proc: &LiveWarmProcess,
    request: &CliRunRequest,
    workspace_bound: bool,
    thread_id: &str,
    turn_state: CodexTurnState,
    stderr_buf: &[u8],
    warm_hit: bool,
    started_at: Instant,
) -> CliRunResponse {
    let meta = warm_retained_meta(proc, workspace_bound, started_at);

    let reasoning_summary = turn_state.current_reasoning_summary();
    let usage_receipt = (!turn_state.usage.is_empty()).then_some(turn_state.usage);
    let reply = if !turn_state.completed_replies.is_empty() {
        Some(turn_state.completed_replies.join("\n\n"))
    } else if !turn_state.delta_reply.trim().is_empty() {
        Some(turn_state.delta_reply.trim().to_owned())
    } else {
        None
    };

    if reply
        .as_ref()
        .is_some_and(|text| text.chars().count() > MAX_CLI_REPLY_CHARS)
    {
        let mut overflow_meta = meta;
        overflow_meta.stdout_truncated = true;
        return build_child_response(
            request,
            &overflow_meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputLimit),
            None,
            Some("CLI assistant reply exceeded character limit".to_owned()),
            None,
            reasoning_summary,
            usage_receipt,
            turn_state.events,
            Some(thread_id.to_owned()),
            warm_hit,
        );
    }

    let raw_diagnostic = turn_state
        .diagnostic
        .or_else(|| build_bounded_stderr_diagnostic(stderr_buf));
    if turn_state.has_error {
        return build_codex_error_response(
            request,
            &meta,
            raw_diagnostic,
            turn_state.rate_limit_kind,
            turn_state.rate_limit_detail,
            reasoning_summary,
            usage_receipt,
            turn_state.events,
            thread_id,
            warm_hit,
        );
    }

    if !turn_state.terminal_success || reply.is_none() {
        return build_child_response(
            request,
            &meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputMissing),
            None,
            raw_diagnostic
                .or_else(|| Some("codex app-server completed without a reply".to_owned())),
            None,
            reasoning_summary,
            usage_receipt,
            turn_state.events,
            Some(thread_id.to_owned()),
            warm_hit,
        );
    }

    build_child_response(
        request,
        &meta,
        ExecutionStatus::Completed,
        None,
        None,
        raw_diagnostic,
        reply,
        reasoning_summary,
        usage_receipt,
        turn_state.events,
        Some(thread_id.to_owned()),
        warm_hit,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_codex_error_response(
    request: &CliRunRequest,
    meta: &ChildProcessMeta,
    raw_diagnostic: Option<String>,
    rate_limit_kind: Option<ObservedRateLimitKind>,
    rate_limit_detail: Option<CliRateLimitDetail>,
    reasoning_summary: Option<String>,
    usage_receipt: Option<CliExecutionUsageReceipt>,
    events: Vec<CliEventMetadata>,
    thread_id: &str,
    warm_hit: bool,
) -> CliRunResponse {
    let (execution_status, error_code, rate_limit) = resolve_cli_failure(
        raw_diagnostic.as_deref(),
        rate_limit_kind,
        rate_limit_detail,
    );
    build_child_response(
        request,
        meta,
        execution_status,
        Some(error_code),
        rate_limit,
        raw_diagnostic,
        None,
        reasoning_summary,
        usage_receipt,
        events,
        Some(thread_id.to_owned()),
        warm_hit,
    )
}
