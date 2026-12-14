//! Codex `app-server --listen stdio://` JSON-RPC v2 persistent multi-turn driver.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use tokio::io::AsyncReadExt as _;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{LiveWarmProcess, WarmLineRead, WarmTurnExecution, warm_retained_meta};
use crate::command::codex_sandbox_mode_str;
use crate::parser::{ObservedRateLimitKind, resolve_cli_failure};
use crate::process::{
    ChildProcessMeta, LEADER_POLL_INITIAL_INTERVAL, LEADER_POLL_MAX_INTERVAL,
    MAX_LINE_BUFFER_BYTES, READ_CHUNK_BYTES, StreamOutboundEvent, TerminationReason,
    build_bounded_stderr_diagnostic, build_child_response, check_leader_exited_blocking,
};
use crate::types::{
    ApprovalMode, CliActionKind, CliErrorCode, CliEventMetadata, CliExecutionUsageReceipt,
    CliLiveEvent, CliRateLimitDetail, CliRunRequest, CliRunResponse, ExecutionStatus,
    MAX_CLI_EVENTS, MAX_CLI_REPLY_CHARS, MAX_CLI_STDERR_BYTES, MAX_CLI_STDOUT_BYTES,
    MAX_CLI_SUMMARY_CHARS, MAX_STREAM_TEXT_PREVIEW_CHARS, truncate_prefix_chars,
};

const CODEX_RPC_INIT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug)]
pub(super) enum CodexInitError {
    Cancelled,
    TimedOut,
    Failed(String),
}

pub(super) async fn initialize_codex_app_server(
    proc: &mut LiveWarmProcess,
    model_id: &str,
    cwd: &Path,
    approval_mode: ApprovalMode,
    resume_session_id: Option<&str>,
    timeout_ms: Option<u64>,
    cancel_token: &CancellationToken,
) -> Result<String, CodexInitError> {
    let budget = timeout_ms.map_or(CODEX_RPC_INIT_TIMEOUT, |ms| {
        Duration::from_millis(ms).min(CODEX_RPC_INIT_TIMEOUT)
    });
    let deadline = tokio::time::Instant::now() + budget;

    let init_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1_u64,
        "method": "initialize",
        "params": {
            "clientInfo": {
                "name": "heterarchy-runner",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    });
    proc.write_json_line(&init_req)
        .await
        .map_err(|err| CodexInitError::Failed(format!("codex initialize write failed: {err}")))?;
    let init_resp = wait_for_rpc_response(proc, 1, deadline, cancel_token).await?;
    if let Some(err_msg) = extract_rpc_error_message(&init_resp) {
        return Err(CodexInitError::Failed(format!(
            "codex initialize error: {err_msg}"
        )));
    }

    let initialized_notif = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "initialized"
    });
    proc.write_json_line(&initialized_notif)
        .await
        .map_err(|err| CodexInitError::Failed(format!("codex initialized write failed: {err}")))?;

    proc.next_rpc_id = 3;
    let cwd_str = cwd.to_string_lossy();
    let sandbox = codex_sandbox_mode_str(approval_mode);
    if let Some(resume_id) = resume_session_id {
        let resume_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2_u64,
            "method": "thread/resume",
            "params": {
                "threadId": resume_id,
                "model": model_id,
                "cwd": cwd_str.as_ref(),
                "sandbox": sandbox,
                "approvalPolicy": "never"
            }
        });
        proc.write_json_line(&resume_req).await.map_err(|err| {
            CodexInitError::Failed(format!("codex thread/resume write failed: {err}"))
        })?;
        let resume_resp = wait_for_rpc_response(proc, 2, deadline, cancel_token).await?;
        if extract_rpc_error_message(&resume_resp).is_none()
            && let Some(thread_id) = extract_thread_id(&resume_resp)
        {
            return Ok(thread_id);
        }
        // Fall back to starting a fresh thread if the persisted thread no longer exists.
        let start_id = proc.next_rpc_id;
        proc.next_rpc_id += 1;
        return start_codex_thread(
            proc,
            start_id,
            model_id,
            cwd_str.as_ref(),
            sandbox,
            deadline,
            cancel_token,
        )
        .await;
    }

    start_codex_thread(
        proc,
        2,
        model_id,
        cwd_str.as_ref(),
        sandbox,
        deadline,
        cancel_token,
    )
    .await
}

async fn start_codex_thread(
    proc: &mut LiveWarmProcess,
    rpc_id: u64,
    model_id: &str,
    cwd_str: &str,
    sandbox: &str,
    deadline: tokio::time::Instant,
    cancel_token: &CancellationToken,
) -> Result<String, CodexInitError> {
    let start_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "thread/start",
        "params": {
            "model": model_id,
            "cwd": cwd_str,
            "sandbox": sandbox,
            "approvalPolicy": "never",
            "ephemeral": false
        }
    });
    proc.write_json_line(&start_req)
        .await
        .map_err(|err| CodexInitError::Failed(format!("codex thread/start write failed: {err}")))?;
    let resp = wait_for_rpc_response(proc, rpc_id, deadline, cancel_token).await?;
    if let Some(err_msg) = extract_rpc_error_message(&resp) {
        return Err(CodexInitError::Failed(format!(
            "codex thread/start error: {err_msg}"
        )));
    }
    extract_thread_id(&resp).ok_or_else(|| {
        CodexInitError::Failed("codex thread/start response omitted thread.id".to_owned())
    })
}

async fn wait_for_rpc_response(
    proc: &mut LiveWarmProcess,
    expected_id: u64,
    deadline: tokio::time::Instant,
    cancel_token: &CancellationToken,
) -> Result<Map<String, Value>, CodexInitError> {
    let mut observed_thread_id: Option<String> = None;
    let mut err_chunk = vec![0_u8; READ_CHUNK_BYTES];
    let mut stderr_eof = false;
    loop {
        tokio::select! {
            biased;
            () = cancel_token.cancelled() => return Err(CodexInitError::Cancelled),
            () = tokio::time::sleep_until(deadline) => return Err(CodexInitError::TimedOut),
            line = proc.stdout_reader.next_line(MAX_LINE_BUFFER_BYTES) => {
                match line {
                    WarmLineRead::Line(bytes) => {
                        let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&bytes) else {
                            continue;
                        };
                        if let Some(tid) = extract_thread_id(&obj) {
                            observed_thread_id = Some(tid);
                        }
                        if is_server_request(&obj) {
                            let _ = decline_server_request(proc, &obj).await;
                            continue;
                        }
                        if obj.get("id").and_then(Value::as_u64) == Some(expected_id) {
                            let mut response = obj;
                            if extract_thread_id(&response).is_none()
                                && let Some(tid) = observed_thread_id
                            {
                                response.insert(
                                    "fallback_thread_id".to_owned(),
                                    Value::String(tid),
                                );
                            }
                            return Ok(response);
                        }
                    }
                    WarmLineRead::Eof => {
                        return Err(CodexInitError::Failed(
                            "codex app-server exited before completing handshake".to_owned(),
                        ));
                    }
                    WarmLineRead::LineTooLong => {
                        return Err(CodexInitError::Failed(
                            "codex app-server exceeded line buffer during handshake".to_owned(),
                        ));
                    }
                }
            }
            res = proc.stderr_rx.read(&mut err_chunk), if !stderr_eof => {
                if !matches!(res, Ok(n) if n > 0) {
                    stderr_eof = true;
                }
            }
        }
    }
}

#[derive(Default)]
struct CodexTurnState {
    completed_replies: Vec<String>,
    delta_reply: String,
    summary_parts: Vec<String>,
    delta_reasoning: String,
    events: Vec<CliEventMetadata>,
    diagnostic: Option<String>,
    has_error: bool,
    terminal_success: bool,
    turn_finished: bool,
    rate_limit_kind: Option<ObservedRateLimitKind>,
    rate_limit_detail: Option<CliRateLimitDetail>,
    usage: CliExecutionUsageReceipt,
    live_seq: u64,
}

impl CodexTurnState {
    fn record_event(&mut self, event_type: &str, item_type: Option<&str>, status: Option<&str>) {
        if self.events.len() < MAX_CLI_EVENTS {
            self.events.push(CliEventMetadata {
                sequence: u64::try_from(self.events.len() + 1).unwrap_or(u64::MAX),
                event_type: truncate_prefix_chars(event_type, 120),
                item_type: item_type.map(|s| truncate_prefix_chars(s, 120)),
                status: status.map(|s| truncate_prefix_chars(s, 80)),
            });
        }
    }

    fn emit_live(
        &mut self,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
        event_type: &str,
        item_type: Option<&str>,
        status: Option<&str>,
        action: (CliActionKind, &str),
        text_preview: Option<String>,
    ) {
        let Some(tx) = live_tx else {
            return;
        };
        let (action_kind, action_label) = action;
        self.live_seq += 1;
        let _ = tx.try_send(StreamOutboundEvent::Live(CliLiveEvent {
            sequence: self.live_seq,
            event_type: truncate_prefix_chars(event_type, 120),
            item_type: item_type.map(|s| truncate_prefix_chars(s, 120)),
            status: status.map(|s| truncate_prefix_chars(s, 80)),
            action_kind,
            action_label: action_label.to_owned(),
            detail: None,
            reasoning_summary: self.current_reasoning_summary(),
            text_preview: text_preview
                .map(|t| truncate_prefix_chars(&t, MAX_STREAM_TEXT_PREVIEW_CHARS)),
        }));
    }

    fn current_reasoning_summary(&self) -> Option<String> {
        let mut combined = self.summary_parts.clone();
        if !self.delta_reasoning.trim().is_empty() {
            combined.push(self.delta_reasoning.trim().to_owned());
        }
        if combined.is_empty() {
            None
        } else {
            Some(truncate_prefix_chars(
                &combined.join("\n"),
                MAX_CLI_SUMMARY_CHARS,
            ))
        }
    }

    fn fold_notification(
        &mut self,
        method: &str,
        params: &Map<String, Value>,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    ) {
        match method {
            "turn/started" => {
                self.record_event("turn.started", None, None);
                self.emit_live(
                    live_tx,
                    "turn.started",
                    None,
                    None,
                    (CliActionKind::Lifecycle, "CLI 실행 시작"),
                    None,
                );
            }
            "item/agentMessage/delta" => {
                if let Some(delta) = params.get("delta").and_then(Value::as_str) {
                    self.delta_reply.push_str(delta);
                    let preview = self.delta_reply.clone();
                    self.emit_live(
                        live_tx,
                        "item.updated",
                        Some("agent_message"),
                        None,
                        (CliActionKind::Writing, "발언 작성 중"),
                        Some(preview),
                    );
                }
            }
            "item/reasoning/summaryTextDelta" | "item/reasoning/textDelta" => {
                if let Some(delta) = params.get("delta").and_then(Value::as_str) {
                    self.delta_reasoning.push_str(delta);
                    self.emit_live(
                        live_tx,
                        "item.updated",
                        Some("reasoning"),
                        None,
                        (CliActionKind::Thinking, "추론 정리 중"),
                        None,
                    );
                }
            }
            "item/started" => {
                let item_type = params
                    .get("item")
                    .and_then(Value::as_object)
                    .and_then(|item| item.get("type"))
                    .and_then(Value::as_str);
                self.record_event("item.started", item_type, Some("in_progress"));
                self.emit_live(
                    live_tx,
                    "item.started",
                    item_type,
                    Some("in_progress"),
                    codex_item_action(item_type),
                    None,
                );
            }
            "item/completed" => self.fold_item_completed(params, live_tx),
            "thread/tokenUsage/updated" => self.fold_token_usage(params),
            "error" => {
                self.has_error = true;
                self.record_event("error", None, Some("error"));
                if let Some(msg) = extract_error_string(params) {
                    self.diagnostic = Some(msg);
                }
                self.classify_codex_error_info(params);
            }
            "turn/completed" => self.fold_turn_completed(params, live_tx),
            _ => {}
        }
    }

    fn fold_item_completed(
        &mut self,
        params: &Map<String, Value>,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    ) {
        let Some(item) = params.get("item").and_then(Value::as_object) else {
            return;
        };
        let item_type = item.get("type").and_then(Value::as_str);
        self.record_event("item.completed", item_type, Some("completed"));
        match item_type {
            Some("agentMessage" | "agent_message") => {
                if let Some(text) = item
                    .get("text")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    self.completed_replies.push(text.to_owned());
                    self.emit_live(
                        live_tx,
                        "item.completed",
                        Some("agent_message"),
                        Some("completed"),
                        (CliActionKind::Writing, "발언 작성 중"),
                        Some(text.to_owned()),
                    );
                }
            }
            Some("reasoning") => {
                if let Some(arr) = item.get("summary").and_then(Value::as_array) {
                    for part in arr.iter().filter_map(Value::as_str) {
                        let trimmed = part.trim();
                        if !trimmed.is_empty() {
                            self.summary_parts.push(trimmed.to_owned());
                        }
                    }
                } else if let Some(s) = item.get("summary").and_then(Value::as_str)
                    && !s.trim().is_empty()
                {
                    self.summary_parts.push(s.trim().to_owned());
                }
            }
            Some(
                "commandExecution" | "mcpToolCall" | "fileChange" | "webSearch" | "dynamicToolCall",
            ) => {
                self.usage.tool_call_count = self.usage.tool_call_count.saturating_add(1);
                self.emit_live(
                    live_tx,
                    "item.completed",
                    item_type,
                    Some("completed"),
                    codex_item_action(item_type),
                    None,
                );
            }
            _ => {}
        }
    }

    fn fold_token_usage(&mut self, params: &Map<String, Value>) {
        let breakdown = params
            .get("tokenUsage")
            .and_then(Value::as_object)
            .and_then(|tu| {
                tu.get("last")
                    .and_then(Value::as_object)
                    .or_else(|| tu.get("total").and_then(Value::as_object))
            });
        let Some(b) = breakdown else {
            return;
        };
        if let Some(v) = b.get("inputTokens").and_then(Value::as_u64) {
            self.usage.input_tokens = Some(v);
        }
        if let Some(v) = b.get("cachedInputTokens").and_then(Value::as_u64) {
            self.usage.cached_input_tokens = Some(v);
        }
        if let Some(v) = b.get("outputTokens").and_then(Value::as_u64) {
            self.usage.output_tokens = Some(v);
        }
        if let Some(v) = b.get("reasoningOutputTokens").and_then(Value::as_u64) {
            self.usage.reasoning_tokens = Some(v);
        }
    }

    fn fold_turn_completed(
        &mut self,
        params: &Map<String, Value>,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    ) {
        self.turn_finished = true;
        let turn = params.get("turn").and_then(Value::as_object);
        let status = turn
            .and_then(|t| t.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("completed");
        self.record_event("turn.completed", None, Some(status));
        if let Some(items) = turn.and_then(|t| t.get("items")).and_then(Value::as_array)
            && self.completed_replies.is_empty()
        {
            for item in items.iter().filter_map(Value::as_object) {
                if matches!(
                    item.get("type").and_then(Value::as_str),
                    Some("agentMessage" | "agent_message")
                ) && let Some(text) = item
                    .get("text")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    self.completed_replies.push(text.to_owned());
                }
            }
        }
        if matches!(status, "failed" | "interrupted" | "error") {
            self.has_error = true;
            if let Some(err_obj) = turn.and_then(|t| t.get("error")).and_then(Value::as_object) {
                self.diagnostic = extract_error_string(err_obj).or_else(|| self.diagnostic.take());
                self.classify_codex_error_info(err_obj);
            }
        } else {
            self.terminal_success = true;
        }
        self.emit_live(
            live_tx,
            "turn.completed",
            None,
            Some(status),
            (CliActionKind::Lifecycle, "발언 완료"),
            None,
        );
    }

    fn classify_codex_error_info(&mut self, obj: &Map<String, Value>) {
        let info = obj
            .get("codexErrorInfo")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match info {
            "rateLimitExceeded" => {
                self.rate_limit_kind = Some(ObservedRateLimitKind::RateLimited);
            }
            "usageLimitExceeded" | "sessionBudgetExceeded" => {
                self.rate_limit_kind = Some(ObservedRateLimitKind::QuotaExhausted);
            }
            _ => {}
        }
    }
}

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
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_codex_rpc_turn(
    proc: &mut LiveWarmProcess,
    request: &CliRunRequest,
    workspace_bound: bool,
    effective_cwd: &Path,
    validated_image_paths: &[PathBuf],
    reasoning_effect: &str,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    warm_hit: bool,
    started_at: Instant,
) -> WarmTurnExecution {
    let Some(thread_id) = proc.codex_thread_id.clone() else {
        return WarmTurnExecution::Poisoned {
            reason: TerminationReason::Cancelled,
            stdout_truncated: false,
            stderr_truncated: false,
        };
    };
    let rpc_id = proc.next_rpc_id;
    proc.next_rpc_id += 1;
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
    let mut stderr_buf = Vec::new();
    let mut err_chunk = vec![0_u8; READ_CHUNK_BYTES];
    let mut stdout_bytes_seen: usize = 0;
    let mut timeout_sleep = request
        .timeout_ms
        .map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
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
                if let Some(sleep) = timeout_sleep.as_mut() {
                    sleep.await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if timeout_sleep.is_some() => {
                return poisoned_codex(TerminationReason::TimedOut, false, false);
            }
            line = proc.stdout_reader.next_line(MAX_LINE_BUFFER_BYTES) => match line {
                WarmLineRead::Line(bytes) => {
                    stdout_bytes_seen = stdout_bytes_seen.saturating_add(bytes.len());
                    if stdout_bytes_seen > MAX_CLI_STDOUT_BYTES {
                        return poisoned_codex(TerminationReason::OutputLimit, true, false);
                    }
                    leader_poll_backoff = LEADER_POLL_INITIAL_INTERVAL;
                    leader_poll_sleep.as_mut().reset(tokio::time::Instant::now() + leader_poll_backoff);
                    process_codex_rpc_line(proc, &bytes, rpc_id, &mut turn_state, live_tx).await;
                }
                WarmLineRead::Eof => return unexpected_codex_eof(turn_state, &stderr_buf, "closed stdout"),
                WarmLineRead::LineTooLong => {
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

fn is_server_request(obj: &Map<String, Value>) -> bool {
    obj.contains_key("id") && obj.get("method").and_then(Value::as_str).is_some()
}

async fn decline_server_request(
    proc: &mut LiveWarmProcess,
    obj: &Map<String, Value>,
) -> std::io::Result<()> {
    let Some(req_id) = obj.get("id") else {
        return Ok(());
    };
    let reply = serde_json::json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": -32601_i64,
            "message": "headless heterarchy-runner does not support interactive prompts"
        }
    });
    proc.write_json_line(&reply).await
}

fn extract_rpc_error_message(obj: &Map<String, Value>) -> Option<String> {
    let err = obj.get("error")?;
    if let Some(msg) = err
        .as_object()
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
    {
        return Some(msg.to_owned());
    }
    err.as_str().map(str::to_owned)
}

fn extract_error_string(obj: &Map<String, Value>) -> Option<String> {
    obj.get("message")
        .and_then(Value::as_str)
        .or_else(|| {
            obj.get("error")
                .and_then(Value::as_object)
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
        })
        .or_else(|| obj.get("additionalDetails").and_then(Value::as_str))
        .map(str::to_owned)
}

fn extract_thread_id(obj: &Map<String, Value>) -> Option<String> {
    let from_result = obj
        .get("result")
        .and_then(Value::as_object)
        .and_then(|res| {
            res.get("thread")
                .and_then(Value::as_object)
                .and_then(|t| t.get("id"))
                .and_then(Value::as_str)
                .or_else(|| res.get("threadId").and_then(Value::as_str))
        });
    let from_params = obj
        .get("params")
        .and_then(Value::as_object)
        .and_then(|params| {
            params
                .get("thread")
                .and_then(Value::as_object)
                .and_then(|t| t.get("id"))
                .and_then(Value::as_str)
                .or_else(|| params.get("threadId").and_then(Value::as_str))
        });
    let fallback = obj.get("fallback_thread_id").and_then(Value::as_str);
    from_result
        .or(from_params)
        .or(fallback)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn codex_item_action(item_type: Option<&str>) -> (CliActionKind, &'static str) {
    match item_type {
        Some("agentMessage" | "agent_message") => (CliActionKind::Writing, "발언 작성 중"),
        Some("reasoning") => (CliActionKind::Thinking, "추론 정리 중"),
        Some("webSearch") => (CliActionKind::Search, "웹 검색 중"),
        Some("commandExecution" | "fileChange") => (CliActionKind::Files, "프로젝트 파일 확인 중"),
        Some("mcpToolCall" | "dynamicToolCall") => (CliActionKind::Tool, "외부 도구 호출 중"),
        _ => (CliActionKind::Lifecycle, "세션 진행 중"),
    }
}
