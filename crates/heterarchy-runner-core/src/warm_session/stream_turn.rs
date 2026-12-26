//! Stream-JSON multi-turn execution loop, settlement, and AGY recovery for warm sessions.

use std::time::Instant;

use serde_json::Value;
use tokio::io::AsyncReadExt as _;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::codex_rpc::run_codex_rpc_turn;
use super::spawn::PreparedWarmSpec;
use super::{
    LiveWarmProcess, WarmTurnExecution, drain_and_build_meta, poisoned_code_and_diag,
    warm_retained_meta,
};
use crate::CliRunSupervisionOptions;
use crate::command::{format_agy_stream_json_turn, format_claude_stream_json_turn};
use crate::parser::{
    LiveCliStreamProjector, ObservedRateLimitKind, is_timeout_diagnostic,
    parse_agy_output_with_gemini_dir, parse_claude_output, resolve_cli_failure,
};
use crate::process::{
    AgyIdleWatchdog, ChildProcessMeta, LEADER_POLL_INITIAL_INTERVAL, LEADER_POLL_MAX_INTERVAL,
    MAX_LINE_BUFFER_BYTES, PipeLineRead, ProcessLedgerSink, READ_CHUNK_BYTES, StreamOutboundEvent,
    TerminationReason, build_bounded_stderr_diagnostic, build_child_response,
    check_leader_exited_blocking, try_recover_agy_completed_response,
};
use crate::types::{
    CliErrorCode, CliEventMetadata, CliExecutionUsageReceipt, CliProvider, CliRateLimitDetail,
    CliRunRequest, CliRunResponse, CliRunStartedEvent, ExecutionDeadline, ExecutionStatus,
    MAX_CLI_STDERR_BYTES, MAX_CLI_STDOUT_BYTES,
};

pub(super) fn emit_started_event(
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    options: &CliRunSupervisionOptions,
    request: &CliRunRequest,
    workspace_bound: bool,
) {
    if let Some(tx) = live_tx {
        let _ = tx.try_send(StreamOutboundEvent::Started(CliRunStartedEvent {
            run_id: request.run_id.clone(),
            runner_instance_id: Some(options.runner_instance_id.clone()),
            provider: request.provider,
            model_id: request.model_id.clone(),
            effect: request.effect.clone(),
            workspace_bound,
            web_search_enabled: request.enable_web_search,
            mounted_mcp_servers: options.mcp_binding.receipt_items().to_vec(),
        }));
    }
}

pub(super) async fn settle_warm_turn_outcome(
    mut proc: LiveWarmProcess,
    outcome: WarmTurnExecution,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    warm_hit: bool,
    ledger_sink: &ProcessLedgerSink,
    started_at: Instant,
) -> (CliRunResponse, Option<LiveWarmProcess>) {
    match outcome {
        WarmTurnExecution::CompletedWarm(resp) => {
            if resp.provider_session_id.is_some() {
                proc.provider_session_id
                    .clone_from(&resp.provider_session_id);
            }
            (*resp, Some(proc))
        }
        WarmTurnExecution::WriteBrokenPipe(diag) => {
            let (meta, _) = drain_and_build_meta(proc, spec, ledger_sink, started_at).await;
            let resp = build_child_response(
                request,
                &meta,
                ExecutionStatus::Failed,
                Some(CliErrorCode::CliFailed),
                None,
                Some(diag),
                None,
                None,
                None,
                Vec::new(),
                None,
                warm_hit,
            );
            (resp, None)
        }
        WarmTurnExecution::UnexpectedEof {
            diagnostic,
            events,
            reasoning_summary,
        } => {
            let (meta, provider_sid) =
                drain_and_build_meta(proc, spec, ledger_sink, started_at).await;
            let (exec_status, err_code, rate_limit) =
                resolve_cli_failure(Some(diagnostic.as_str()), None, None);
            let resp = build_child_response(
                request,
                &meta,
                exec_status,
                Some(err_code),
                rate_limit,
                Some(diagnostic),
                None,
                reasoning_summary,
                None,
                events,
                provider_sid,
                warm_hit,
            );
            (resp, None)
        }
        WarmTurnExecution::Poisoned {
            reason,
            stdout_truncated,
            stderr_truncated,
        } => {
            let (mut meta, provider_sid) =
                drain_and_build_meta(proc, spec, ledger_sink, started_at).await;
            meta.stdout_truncated = stdout_truncated;
            meta.stderr_truncated = stderr_truncated;
            let (code, diag) = poisoned_code_and_diag(reason);
            let resp = build_child_response(
                request,
                &meta,
                ExecutionStatus::Failed,
                Some(code),
                None,
                Some(diag),
                None,
                None,
                None,
                Vec::new(),
                provider_sid,
                warm_hit,
            );
            (resp, None)
        }
    }
}

pub(super) async fn execute_provider_turn(
    proc: &mut LiveWarmProcess,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    warm_hit: bool,
    started_at: Instant,
) -> WarmTurnExecution {
    match request.provider {
        CliProvider::Codex => {
            let cwd = proc.effective_cwd.clone();
            Box::pin(run_codex_rpc_turn(
                proc,
                request,
                spec.workspace_bound,
                &cwd,
                &spec.validated_image_paths,
                &spec.reasoning_effect,
                spec.timing.first_event_timeout,
                cancel_token,
                live_tx,
                warm_hit,
                started_at,
            ))
            .await
        }
        CliProvider::Agy | CliProvider::Claude => {
            Box::pin(run_stream_json_turn(
                proc,
                request,
                spec,
                cancel_token,
                live_tx,
                warm_hit,
                started_at,
            ))
            .await
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run_stream_json_turn(
    proc: &mut LiveWarmProcess,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    warm_hit: bool,
    started_at: Instant,
) -> WarmTurnExecution {
    let payload = match request.provider {
        CliProvider::Agy => {
            format_agy_stream_json_turn(&request.prompt, &spec.validated_image_paths)
        }
        CliProvider::Claude => {
            format_claude_stream_json_turn(&request.prompt, &spec.validated_image_paths)
        }
        CliProvider::Codex => {
            return WarmTurnExecution::Poisoned {
                reason: TerminationReason::Cancelled,
                stdout_truncated: false,
                stderr_truncated: false,
            };
        }
    };
    if let Err(err) = proc.write_bytes(&payload).await {
        return WarmTurnExecution::WriteBrokenPipe(format!(
            "warm {} stdin write failed: {err}",
            request.provider
        ));
    }

    let mut turn_stdout = Vec::with_capacity(16 * 1024);
    let mut stderr_buf = Vec::new();
    let mut err_chunk = vec![0_u8; READ_CHUNK_BYTES];
    let mut stderr_eof = false;
    let mut projector = LiveCliStreamProjector::new(proc.projector_config());
    let mut live_seq: u64 = 0;

    let mut timeout_sleep = match request.execution_deadline() {
        ExecutionDeadline::Bounded(dur) => {
            let ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX);
            Some((ms, Box::pin(tokio::time::sleep(dur))))
        }
        ExecutionDeadline::Unbounded => None,
    };
    let mut first_event_sleep = spec
        .timing
        .first_event_timeout
        .map(|dur| Box::pin(tokio::time::sleep(dur)));
    let mut leader_poll_backoff = LEADER_POLL_INITIAL_INTERVAL;
    let mut leader_poll_sleep = Box::pin(tokio::time::sleep(leader_poll_backoff));
    let mut agy_watchdog = AgyIdleWatchdog::for_provider(request.provider);

    let mut turn_completed_line = false;
    while !turn_completed_line {
        if cancel_token.is_cancelled() {
            return WarmTurnExecution::Poisoned {
                reason: TerminationReason::Cancelled,
                stdout_truncated: false,
                stderr_truncated: false,
            };
        }
        let agy_idle_deadline = agy_watchdog
            .as_ref()
            .and_then(|wd| wd.next_deadline(spec.timing));

        tokio::select! {
            biased;
            () = cancel_token.cancelled() => {
                return WarmTurnExecution::Poisoned {
                    reason: TerminationReason::Cancelled,
                    stdout_truncated: false,
                    stderr_truncated: false,
                };
            }
            () = async {
                if let Some(sleep) = first_event_sleep.as_mut() {
                    sleep.await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if first_event_sleep.is_some() => {
                let timeout_ms = spec
                    .timing
                    .first_event_timeout
                    .map_or(0, |dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX));
                return WarmTurnExecution::Poisoned {
                    reason: TerminationReason::FirstEventTimedOut { timeout_ms },
                    stdout_truncated: false,
                    stderr_truncated: false,
                };
            }
            timeout_ms = async {
                if let Some((ms, sleep)) = timeout_sleep.as_mut() {
                    sleep.await;
                    *ms
                } else {
                    std::future::pending::<u64>().await
                }
            }, if timeout_sleep.is_some() => {
                if request.provider == CliProvider::Agy
                    && let Some(recovered) = recover_warm_agy_if_ready(
                        proc,
                        request,
                        spec,
                        &turn_stdout,
                        projector.current_reasoning_summary(),
                        "agy root turn completed prior to runner timeout".to_owned(),
                        warm_hit,
                        started_at,
                    )
                {
                    return WarmTurnExecution::CompletedWarm(Box::new(recovered));
                }
                return WarmTurnExecution::Poisoned {
                    reason: TerminationReason::TimedOut { timeout_ms },
                    stdout_truncated: false,
                    stderr_truncated: false,
                };
            }
            () = async {
                if let Some(deadline) = agy_idle_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if agy_idle_deadline.is_some() => {
                if let Some(wd) = agy_watchdog.as_mut()
                    && let Some(idle_ms) =
                        wd.on_idle_deadline(&mut projector, &mut live_seq, live_tx)
                {
                    return WarmTurnExecution::Poisoned {
                        reason: TerminationReason::AgyBackgroundIdleStall { idle_ms },
                        stdout_truncated: false,
                        stderr_truncated: false,
                    };
                }
            }
            line = proc.stdout_reader.next_line(MAX_LINE_BUFFER_BYTES) => {
                match line {
                    PipeLineRead::Line(bytes) => {
                        first_event_sleep = None;
                        let needed = bytes.len().saturating_add(1);
                        if turn_stdout.len().saturating_add(needed) > MAX_CLI_STDOUT_BYTES {
                            return WarmTurnExecution::Poisoned {
                                reason: TerminationReason::OutputLimit,
                                stdout_truncated: true,
                                stderr_truncated: false,
                            };
                        }
                        turn_stdout.extend_from_slice(&bytes);
                        turn_stdout.push(b'\n');
                        for evt in projector.project_line_events(&bytes, &mut live_seq) {
                            if let Some(tx) = live_tx {
                                let _ = tx.try_send(StreamOutboundEvent::Live(evt));
                            }
                        }
                        leader_poll_backoff = LEADER_POLL_INITIAL_INTERVAL;
                        leader_poll_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + leader_poll_backoff);
                        if let Some(wd) = agy_watchdog.as_mut() {
                            wd.on_stdout_bytes(&bytes);
                        }
                        if is_stream_json_turn_boundary(request.provider, &bytes) {
                            turn_completed_line = true;
                        }
                    }
                    PipeLineRead::Eof => {
                        let diag = build_bounded_stderr_diagnostic(&stderr_buf)
                            .unwrap_or_else(|| format!("warm {} closed stdout before turn result", request.provider));
                        return WarmTurnExecution::UnexpectedEof {
                            diagnostic: diag,
                            events: Vec::new(),
                            reasoning_summary: projector.current_reasoning_summary(),
                        };
                    }
                    PipeLineRead::LineTooLong => {
                        return WarmTurnExecution::Poisoned {
                            reason: TerminationReason::OutputLimit,
                            stdout_truncated: true,
                            stderr_truncated: false,
                        };
                    }
                }
            }
            res = proc.stderr_rx.read(&mut err_chunk), if !stderr_eof => {
                match res {
                    Ok(0) | Err(_) => stderr_eof = true,
                    Ok(n) => {
                        let slice = &err_chunk[..n];
                        let remaining = MAX_CLI_STDERR_BYTES.saturating_sub(stderr_buf.len());
                        let accepted = &slice[..n.min(remaining)];
                        stderr_buf.extend_from_slice(accepted);
                        if let Some(wd) = agy_watchdog.as_mut() {
                            wd.on_stderr_bytes(accepted, &mut projector);
                        }
                        if n > remaining {
                            return WarmTurnExecution::Poisoned {
                                reason: TerminationReason::OutputLimit,
                                stdout_truncated: false,
                                stderr_truncated: true,
                            };
                        }
                    }
                }
            }
            () = async {
                if let Some(wd) = agy_watchdog.as_mut() {
                    wd.tick_poll().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if agy_watchdog.is_some() => {
                if let Some(wd) = agy_watchdog.as_mut() {
                    wd.on_poll_tick(&mut projector, &mut live_seq, live_tx);
                }
            }
            () = &mut leader_poll_sleep => {
                if check_leader_exited_blocking(&mut proc.handle).await {
                    let diag = build_bounded_stderr_diagnostic(&stderr_buf)
                        .unwrap_or_else(|| format!("warm {} exited before turn result", request.provider));
                    return WarmTurnExecution::UnexpectedEof {
                        diagnostic: diag,
                        events: Vec::new(),
                        reasoning_summary: projector.current_reasoning_summary(),
                    };
                }
                leader_poll_backoff = leader_poll_backoff
                    .saturating_mul(2)
                    .min(LEADER_POLL_MAX_INTERVAL);
                leader_poll_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + leader_poll_backoff);
            }
        }
    }

    let response = finalize_stream_json_warm_response(
        proc,
        request,
        spec,
        &turn_stdout,
        &stderr_buf,
        projector.current_reasoning_summary(),
        warm_hit,
        started_at,
    );
    WarmTurnExecution::CompletedWarm(Box::new(response))
}

#[allow(clippy::too_many_arguments)]
fn finalize_stream_json_warm_response(
    proc: &LiveWarmProcess,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    turn_stdout: &[u8],
    stderr_buf: &[u8],
    projector_reasoning: Option<String>,
    warm_hit: bool,
    started_at: Instant,
) -> CliRunResponse {
    let meta = warm_retained_meta(proc, spec.workspace_bound, started_at);
    let parsed = match request.provider {
        CliProvider::Agy => parse_agy_output_with_gemini_dir(
            turn_stdout,
            proc.agy_home_dir(),
            proc.agy_gemini_dir(),
        ),
        CliProvider::Claude => parse_claude_output(turn_stdout),
        CliProvider::Codex => {
            return build_child_response(
                request,
                &meta,
                ExecutionStatus::Failed,
                Some(CliErrorCode::CliFailed),
                None,
                Some("unexpected codex stream-json dispatch".to_owned()),
                None,
                projector_reasoning,
                None,
                Vec::new(),
                proc.provider_session_id.clone(),
                warm_hit,
            );
        }
    };
    let Ok(parsed) = parsed else {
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
            projector_reasoning,
            None,
            Vec::new(),
            proc.provider_session_id.clone(),
            warm_hit,
        );
    };

    let provider_sid = parsed
        .provider_session_id
        .clone()
        .or_else(|| proc.provider_session_id.clone());
    let reasoning_summary = parsed.reasoning_summary.or(projector_reasoning);
    let raw_diagnostic =
        build_bounded_stderr_diagnostic(stderr_buf).or_else(|| parsed.diagnostic.clone());

    if parsed.has_error_event {
        return finalize_stream_json_error(
            proc,
            request,
            turn_stdout,
            &meta,
            raw_diagnostic,
            parsed.rate_limit_kind,
            parsed.rate_limit,
            reasoning_summary,
            parsed.usage_receipt,
            parsed.events,
            provider_sid,
            warm_hit,
        );
    }

    if !parsed.terminal_success || parsed.reply.is_none() {
        return build_child_response(
            request,
            &meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputMissing),
            None,
            raw_diagnostic
                .or_else(|| Some("warm CLI turn completed without an assistant reply".to_owned())),
            None,
            reasoning_summary,
            parsed.usage_receipt,
            parsed.events,
            provider_sid,
            warm_hit,
        );
    }

    build_child_response(
        request,
        &meta,
        ExecutionStatus::Completed,
        None,
        None,
        parsed.diagnostic,
        parsed.reply,
        reasoning_summary,
        parsed.usage_receipt,
        parsed.events,
        provider_sid,
        warm_hit,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_stream_json_error(
    proc: &LiveWarmProcess,
    request: &CliRunRequest,
    turn_stdout: &[u8],
    meta: &ChildProcessMeta,
    raw_diagnostic: Option<String>,
    rate_limit_kind: Option<ObservedRateLimitKind>,
    parsed_rate_limit: Option<CliRateLimitDetail>,
    reasoning_summary: Option<String>,
    usage_receipt: Option<CliExecutionUsageReceipt>,
    events: Vec<CliEventMetadata>,
    provider_sid: Option<String>,
    warm_hit: bool,
) -> CliRunResponse {
    if request.provider == CliProvider::Agy
        && is_timeout_diagnostic(raw_diagnostic.as_deref())
        && let Some(mut recovered) = try_recover_agy_completed_response(
            request,
            turn_stdout,
            proc.agy_home_dir(),
            proc.agy_gemini_dir(),
            reasoning_summary.clone(),
            "agy root turn completed prior to timeout".to_owned(),
            meta,
        )
    {
        recovered.warm_hit = warm_hit;
        recovered.provider_session_id = recovered.provider_session_id.or(provider_sid);
        return recovered;
    }
    let (execution_status, error_code, rate_limit) = resolve_cli_failure(
        raw_diagnostic.as_deref(),
        rate_limit_kind,
        parsed_rate_limit,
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
        provider_sid,
        warm_hit,
    )
}

#[allow(clippy::too_many_arguments)]
fn recover_warm_agy_if_ready(
    proc: &LiveWarmProcess,
    request: &CliRunRequest,
    spec: &PreparedWarmSpec,
    turn_stdout: &[u8],
    projector_reasoning: Option<String>,
    diag_note: String,
    warm_hit: bool,
    started_at: Instant,
) -> Option<CliRunResponse> {
    let meta = warm_retained_meta(proc, spec.workspace_bound, started_at);
    let mut recovered = try_recover_agy_completed_response(
        request,
        turn_stdout,
        proc.agy_home_dir(),
        proc.agy_gemini_dir(),
        projector_reasoning,
        diag_note,
        &meta,
    )?;
    recovered.warm_hit = warm_hit;
    recovered.provider_session_id = recovered
        .provider_session_id
        .or_else(|| proc.provider_session_id.clone());
    Some(recovered)
}

fn is_stream_json_turn_boundary(provider: CliProvider, line: &[u8]) -> bool {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(line) else {
        return false;
    };
    match provider {
        CliProvider::Agy => {
            obj.get("event").and_then(Value::as_str) == Some("result")
                || obj.get("type").and_then(Value::as_str) == Some("result")
        }
        CliProvider::Claude => obj.get("type").and_then(Value::as_str) == Some("result"),
        CliProvider::Codex => false,
    }
}
