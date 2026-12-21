//! Output parsers, live SSE event projection (`LiveCliStreamProjector`),
//! `agy` `transcript.jsonl` thinking tailing, and failure diagnostics.

mod telemetry;

pub use telemetry::{
    ObservedRateLimitKind, extract_rate_limit_detail_from_text, is_quota_exhausted_diagnostic,
    is_rate_limited_diagnostic, merge_rate_limit_details,
};

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use uuid::Uuid;

pub(crate) use self::telemetry::resolve_cli_failure;
use self::telemetry::{
    ObservedRateLimitSignal, UsageReceiptAccumulator, classify_failure_detailed,
    observe_rate_limit_json,
};
use crate::types::{
    CliActionKind, CliErrorCode, CliEventMetadata, CliExecutionUsageReceipt, CliLiveEvent,
    CliProvider, CliRateLimitDetail, ExecutionStatus, MAX_CLI_EVENTS, MAX_CLI_REPLY_CHARS,
    MAX_CLI_STDOUT_BYTES, MAX_CLI_SUMMARY_CHARS, MAX_STREAM_DETAIL_CHARS,
    MAX_STREAM_TEXT_PREVIEW_CHARS, truncate_prefix_chars, truncate_suffix_chars,
};

const EXACT_ACTION_MAP: [(&str, CliActionKind, &str); 38] = [
    ("web_search", CliActionKind::Search, "웹 검색 중"),
    ("web_search_call", CliActionKind::Search, "웹 검색 중"),
    ("websearch", CliActionKind::Search, "웹 검색 중"),
    ("search_web", CliActionKind::Search, "웹 검색 중"),
    ("webfetch", CliActionKind::Search, "웹 페이지 열람 중"),
    (
        "read_url_content",
        CliActionKind::Search,
        "웹 페이지 열람 중",
    ),
    (
        "command_execution",
        CliActionKind::Files,
        "프로젝트 파일 확인 중",
    ),
    ("local_shell_call", CliActionKind::Files, "명령 실행 중"),
    ("bash", CliActionKind::Files, "명령 실행 중"),
    ("run_command", CliActionKind::Files, "프로젝트 파일 확인 중"),
    ("file_change", CliActionKind::Files, "프로젝트 파일 수정 중"),
    ("edit", CliActionKind::Files, "프로젝트 파일 수정 중"),
    ("write", CliActionKind::Files, "프로젝트 파일 수정 중"),
    (
        "notebookedit",
        CliActionKind::Files,
        "프로젝트 파일 수정 중",
    ),
    ("file_read", CliActionKind::Files, "프로젝트 파일 읽는 중"),
    ("read", CliActionKind::Files, "프로젝트 파일 읽는 중"),
    ("read_file", CliActionKind::Files, "프로젝트 파일 읽는 중"),
    ("view_file", CliActionKind::Files, "프로젝트 파일 읽는 중"),
    ("grep", CliActionKind::Files, "프로젝트 코드 검색 중"),
    ("grep_search", CliActionKind::Files, "프로젝트 코드 검색 중"),
    ("glob", CliActionKind::Files, "프로젝트 구조 탐색 중"),
    (
        "find_by_name",
        CliActionKind::Files,
        "프로젝트 구조 탐색 중",
    ),
    ("list_dir", CliActionKind::Files, "프로젝트 폴더 확인 중"),
    ("reasoning", CliActionKind::Thinking, "추론 정리 중"),
    ("thinking", CliActionKind::Thinking, "추론 정리 중"),
    ("agent_message", CliActionKind::Writing, "발언 작성 중"),
    ("agent_response", CliActionKind::Writing, "발언 작성 중"),
    ("result", CliActionKind::Writing, "최종 발언 정리 중"),
    ("mcp_tool_call", CliActionKind::Tool, "외부 도구 호출 중"),
    ("custom_tool_call", CliActionKind::Tool, "도구 호출 중"),
    ("code_mode", CliActionKind::Tool, "코드 도구 실행 중"),
    ("js_repl", CliActionKind::Tool, "스크립트 실행 중"),
    ("tool_call", CliActionKind::Tool, "도구 호출 중"),
    ("function_call", CliActionKind::Tool, "도구 호출 중"),
    ("turn.started", CliActionKind::Lifecycle, "CLI 실행 시작"),
    ("thread.started", CliActionKind::Lifecycle, "세션 준비 중"),
    ("turn.completed", CliActionKind::Lifecycle, "발언 완료"),
    ("init", CliActionKind::Lifecycle, "세션 준비 중"),
];

const AUTH_MARKERS: [&str; 13] = [
    "not logged in",
    "login required",
    "please log in",
    "please login",
    "please run /login",
    "run /login",
    "invalid api key",
    "oauth token",
    "authentication required",
    "not authenticated",
    "unauthorized",
    "401",
    "missing credentials",
];

const ROUTE_MARKERS: [&str; 9] = [
    "offline",
    "network",
    "fetch failed",
    "connection refused",
    "econn",
    "could not resolve",
    "model not found",
    "unknown model",
    "route unavailable",
];

const TIMEOUT_MARKERS: [&str; 3] = ["print timeout", "timed out", "timeout exceeded"];

/// Error returned when a parsed CLI response exceeds [`MAX_CLI_REPLY_CHARS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyLimitExceeded;

/// Parsed final summary extracted from captured CLI stdout and `agy` transcript.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CliParsedOutput {
    pub reply: Option<String>,
    pub reasoning_summary: Option<String>,
    pub events: Vec<CliEventMetadata>,
    pub diagnostic: Option<String>,
    pub has_error_event: bool,
    pub terminal_success: bool,
    pub rate_limit: Option<CliRateLimitDetail>,
    pub rate_limit_kind: Option<ObservedRateLimitKind>,
    pub usage_receipt: Option<CliExecutionUsageReceipt>,
    pub provider_session_id: Option<String>,
}

/// Extract non-empty `codex` final reply, reasoning summary, usage receipt,
/// rate-limit detail, and event metadata.
///
/// # Errors
/// Returns [`ReplyLimitExceeded`] if the assembled assistant reply exceeds
/// [`MAX_CLI_REPLY_CHARS`].
pub fn parse_codex_output(stdout: &[u8]) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    let mut replies = Vec::new();
    let mut updated_reply: Option<String> = None;
    let mut summary_parts = Vec::new();
    let mut diagnostic: Option<String> = None;
    let mut events = Vec::new();
    let mut has_error_event = false;
    let mut terminal_success = false;
    let mut rate_limit_signal = ObservedRateLimitSignal::default();
    let mut usage = UsageReceiptAccumulator::default();
    let mut provider_session_id: Option<String> = None;

    for event in json_objects(stdout) {
        let Some(event_type) = event.get("type").and_then(Value::as_str) else {
            continue;
        };
        if event_type == "thread.started" || provider_session_id.is_none() {
            provider_session_id =
                string_field(&event, &["thread_id", "session_id"]).or(provider_session_id);
        }
        let empty = Map::new();
        let item = event
            .get("item")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        let item_type = item.get("type").and_then(Value::as_str);

        usage.fold_codex_event(&event, event_type);

        if events.len() < MAX_CLI_EVENTS {
            let status = event
                .get("status")
                .and_then(Value::as_str)
                .map(|s| truncate_prefix_chars(s, 80));
            events.push(CliEventMetadata {
                sequence: u64::try_from(events.len() + 1).unwrap_or(u64::MAX),
                event_type: truncate_prefix_chars(event_type, 120),
                item_type: item_type.map(|s| truncate_prefix_chars(s, 120)),
                status,
            });
        }

        if matches!(event_type, "error" | "turn.failed") {
            has_error_event = true;
            diagnostic = extract_diagnostic_str(&event).or(diagnostic);
            rate_limit_signal.merge(observe_rate_limit_json(&event));
        }
        if event_type == "turn.completed" {
            let terminal_status = string_field(&event, &["status"]);
            if matches!(
                terminal_status.as_deref(),
                Some("failed" | "error" | "cancelled" | "incomplete")
            ) {
                has_error_event = true;
                diagnostic = extract_diagnostic_str(&event).or(diagnostic);
                rate_limit_signal.merge(observe_rate_limit_json(&event));
            } else {
                terminal_success = true;
            }
        }
        if item_type == Some("reasoning") {
            let thought = extract_reasoning_summary(item, true)
                .or_else(|| extract_reasoning_summary(&event, false));
            append_unique_thought(&mut summary_parts, thought);
        }
        if item_type == Some("agent_message")
            && let Some(text_value) = string_field(item, &["text", "response"])
        {
            if event_type == "item.completed" {
                replies.push(text_value);
                terminal_success = true;
            } else if event_type == "item.updated" {
                updated_reply = Some(text_value);
            }
        }
    }

    let reply = if !replies.is_empty() {
        Some(replies.join("\n\n"))
    } else if terminal_success {
        updated_reply
    } else {
        None
    };

    if reply
        .as_ref()
        .is_some_and(|text| text.chars().count() > MAX_CLI_REPLY_CHARS)
    {
        return Err(ReplyLimitExceeded);
    }

    Ok(CliParsedOutput {
        reply,
        reasoning_summary: join_bounded_summaries(&summary_parts),
        events,
        diagnostic,
        has_error_event,
        terminal_success,
        rate_limit: rate_limit_signal.detail,
        rate_limit_kind: rate_limit_signal.kind,
        usage_receipt: usage.finish(),
        provider_session_id,
    })
}

#[derive(Default)]
struct AgyParseState {
    reply: Option<String>,
    step_reply: Option<String>,
    delta_chunks: Vec<String>,
    summary_parts: Vec<String>,
    conversation_id: Option<String>,
    diagnostic: Option<String>,
    events: Vec<CliEventMetadata>,
    has_error_event: bool,
    terminal_success: bool,
    rate_limit_signal: ObservedRateLimitSignal,
    usage: UsageReceiptAccumulator,
}

impl AgyParseState {
    fn fold_event(&mut self, event: &Map<String, Value>) {
        let Some(event_type) = string_field(event, &["event", "type"]) else {
            return;
        };
        let step_update = event
            .get("step_update")
            .and_then(Value::as_object)
            .unwrap_or(event);
        let result_obj = event
            .get("result")
            .and_then(Value::as_object)
            .unwrap_or(event);

        self.usage
            .fold_agy_event(event, &event_type, step_update, result_obj);

        self.conversation_id = string_field(event, &["conversation_id"])
            .or_else(|| string_field(step_update, &["conversation_id"]))
            .or_else(|| string_field(result_obj, &["conversation_id"]))
            .or_else(|| self.conversation_id.take());

        let step_type = step_update.get("step_type").and_then(Value::as_str);
        let event_status = event.get("status").and_then(Value::as_str).or_else(|| {
            if event_type == "result" {
                result_obj.get("status").and_then(Value::as_str)
            } else {
                step_update.get("status").and_then(Value::as_str)
            }
        });

        if self.events.len() < MAX_CLI_EVENTS {
            self.events.push(CliEventMetadata {
                sequence: u64::try_from(self.events.len() + 1).unwrap_or(u64::MAX),
                event_type: truncate_prefix_chars(&event_type, 120),
                item_type: step_type.map(|s| truncate_prefix_chars(s, 120)),
                status: event_status.map(|s| truncate_prefix_chars(s, 80)),
            });
        }

        if matches!(event_type.as_str(), "error" | "turn.failed") {
            self.has_error_event = true;
            self.diagnostic = extract_diagnostic_str(event).or_else(|| self.diagnostic.take());
            self.rate_limit_signal.merge(observe_rate_limit_json(event));
        }
        if event_type == "step_update" && step_type == Some("thinking") {
            append_unique_thought(
                &mut self.summary_parts,
                extract_reasoning_summary(step_update, true),
            );
        }
        if event_type == "step_update" && step_type == Some("agent_response") {
            self.step_reply = string_field(step_update, &["response", "text", "content"])
                .or_else(|| self.step_reply.take());
            if let Some(delta) = step_update.get("text_delta").and_then(Value::as_str) {
                self.delta_chunks.push(delta.to_owned());
            }
        }
        if event_type == "result" {
            self.fold_result_event(event, result_obj);
        }
    }

    fn fold_result_event(&mut self, event: &Map<String, Value>, result_obj: &Map<String, Value>) {
        self.reply = string_field(result_obj, &["response"]).or_else(|| self.reply.take());
        append_unique_thought(
            &mut self.summary_parts,
            extract_reasoning_summary(result_obj, false),
        );
        let result_status = string_field(result_obj, &["status"])
            .unwrap_or_default()
            .to_ascii_lowercase();
        let error_text = extract_diagnostic_str(result_obj);
        let denied_note = denied_actions_diagnostic(result_obj);
        if error_text.is_some()
            || matches!(
                result_status.as_str(),
                "failed" | "error" | "cancelled" | "incomplete"
            )
        {
            self.has_error_event = true;
            self.diagnostic = error_text.or_else(|| self.diagnostic.take());
            self.rate_limit_signal.merge(observe_rate_limit_json(event));
        } else if self.reply.is_some()
            || (result_status == "success"
                && (self.step_reply.is_some() || !self.delta_chunks.is_empty()))
        {
            self.terminal_success = true;
        } else if let Some(note) = denied_note {
            self.diagnostic = Some(note);
        }
    }
}

/// Extract `agy` final reply, thinking summary (including `transcript.jsonl` fallback),
/// and event metadata.
///
/// # Errors
/// Returns [`ReplyLimitExceeded`] if the assembled assistant reply exceeds
/// [`MAX_CLI_REPLY_CHARS`].
pub fn parse_agy_output(
    stdout: &[u8],
    agy_home_dir: Option<&Path>,
) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    parse_agy_output_inner(stdout, agy_home_dir, None, false)
}

pub(crate) fn parse_agy_output_with_gemini_dir(
    stdout: &[u8],
    agy_home_dir: Option<&Path>,
    agy_gemini_dir: Option<&Path>,
) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    parse_agy_output_inner(stdout, agy_home_dir, agy_gemini_dir, false)
}

/// Extract `agy` output after timeout or background-idle interruption, recovering any
/// already-completed assistant `agent_response` or terminal `PLANNER_RESPONSE.content`
/// from `transcript.jsonl` if `agy` stalled before printing its final `result` event.
///
/// # Errors
/// Returns [`ReplyLimitExceeded`] if the recovered assistant reply exceeds
/// [`MAX_CLI_REPLY_CHARS`].
pub fn parse_agy_recovery_output(
    stdout: &[u8],
    agy_home_dir: Option<&Path>,
) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    parse_agy_output_inner(stdout, agy_home_dir, None, true)
}

pub(crate) fn parse_agy_recovery_output_with_gemini_dir(
    stdout: &[u8],
    agy_home_dir: Option<&Path>,
    agy_gemini_dir: Option<&Path>,
) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    parse_agy_output_inner(stdout, agy_home_dir, agy_gemini_dir, true)
}

fn parse_agy_output_inner(
    stdout: &[u8],
    agy_home_dir: Option<&Path>,
    agy_gemini_dir: Option<&Path>,
    recover_transcript_reply: bool,
) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    let mut state = AgyParseState::default();
    for event in json_objects(stdout) {
        state.fold_event(&event);
    }

    if state.summary_parts.is_empty() {
        let (transcript_thoughts, _) = read_agy_conversation_thinking_with_gemini_dir(
            state.conversation_id.as_deref(),
            0,
            agy_home_dir,
            agy_gemini_dir,
        );
        for thought in transcript_thoughts {
            append_unique_thought(&mut state.summary_parts, Some(thought));
        }
    }

    let delta_reply = {
        let joined = state.delta_chunks.concat();
        if joined.trim().is_empty() {
            None
        } else {
            Some(joined)
        }
    };
    let mut final_reply = state.reply.or(state.step_reply).or(delta_reply);
    if recover_transcript_reply && final_reply.is_none() {
        final_reply = read_agy_terminal_planner_reply_with_gemini_dir(
            state.conversation_id.as_deref(),
            agy_home_dir,
            agy_gemini_dir,
        );
    }

    if final_reply
        .as_ref()
        .is_some_and(|text| text.chars().count() > MAX_CLI_REPLY_CHARS)
    {
        return Err(ReplyLimitExceeded);
    }

    Ok(CliParsedOutput {
        reply: final_reply,
        reasoning_summary: join_bounded_summaries(&state.summary_parts),
        events: state.events,
        diagnostic: state.diagnostic,
        has_error_event: state.has_error_event,
        terminal_success: state.terminal_success,
        rate_limit: state.rate_limit_signal.detail,
        rate_limit_kind: state.rate_limit_signal.kind,
        usage_receipt: state.usage.finish_for_agy(
            state.conversation_id.as_deref(),
            crate::discovery::epoch_ms(),
        ),
        provider_session_id: state.conversation_id,
    })
}

#[derive(Default)]
struct ClaudeParseState {
    final_result: Option<String>,
    assistant_texts: Vec<String>,
    summary_parts: Vec<String>,
    diagnostic: Option<String>,
    events: Vec<CliEventMetadata>,
    has_error_event: bool,
    terminal_success: bool,
    rate_limit_signal: ObservedRateLimitSignal,
    usage: UsageReceiptAccumulator,
    session_id: Option<String>,
}

impl ClaudeParseState {
    fn fold_event(&mut self, event: &Map<String, Value>) {
        let Some(event_type) = event.get("type").and_then(Value::as_str) else {
            return;
        };
        let subtype = event.get("subtype").and_then(Value::as_str);

        self.usage.fold_claude_event(event, event_type);
        self.session_id = string_field(event, &["session_id"]).or_else(|| self.session_id.take());

        if self.events.len() < MAX_CLI_EVENTS {
            let item_type = subtype.map(str::to_owned).or_else(|| {
                (event_type == "assistant").then(|| primary_claude_assistant_block_type(event))?
            });
            let status = claude_event_status(event, subtype);
            self.events.push(CliEventMetadata {
                sequence: u64::try_from(self.events.len() + 1).unwrap_or(u64::MAX),
                event_type: truncate_prefix_chars(event_type, 120),
                item_type: item_type.map(|s| truncate_prefix_chars(&s, 120)),
                status: status.map(|s| truncate_prefix_chars(&s, 80)),
            });
        }

        match event_type {
            "error" => {
                self.has_error_event = true;
                self.diagnostic = extract_diagnostic_str(event).or_else(|| self.diagnostic.take());
                self.rate_limit_signal.merge(observe_rate_limit_json(event));
            }
            "rate_limit_event" => {
                self.rate_limit_signal.merge(observe_rate_limit_json(event));
            }
            "assistant" => self.fold_assistant_event(event),
            "result" => self.fold_result_event(event, subtype),
            _ => {}
        }
    }

    fn fold_assistant_event(&mut self, event: &Map<String, Value>) {
        if let Some(err_text) = extract_diagnostic_str(event) {
            self.has_error_event = true;
            self.diagnostic = Some(err_text);
        }
        let Some(blocks) = claude_content_blocks(event) else {
            return;
        };
        for block in blocks {
            match block.get("type").and_then(Value::as_str) {
                Some("thinking") => {
                    let thought = string_field(block, &["thinking", "text"])
                        .map(|s| truncate_prefix_chars(&s, MAX_CLI_SUMMARY_CHARS));
                    append_unique_thought(&mut self.summary_parts, thought);
                }
                Some("text") => {
                    if let Some(text) = string_field(block, &["text"]) {
                        self.assistant_texts.push(text);
                    }
                }
                _ => {}
            }
        }
    }

    fn fold_result_event(&mut self, event: &Map<String, Value>, subtype: Option<&str>) {
        let is_error = event
            .get("is_error")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let result_text = string_field(event, &["result"]).or_else(|| {
            event
                .get("structured_output")
                .filter(|val| !val.is_null())
                .and_then(|val| serde_json::to_string(val).ok())
        });
        let errors_diag = extract_claude_errors_array(event);
        let subtype_is_error =
            subtype.is_some_and(|s| s.starts_with("error") || matches!(s, "failed" | "cancelled"));
        if is_error || subtype_is_error {
            self.has_error_event = true;
            self.diagnostic = errors_diag
                .or_else(|| extract_diagnostic_str(event))
                .or(result_text)
                .or_else(|| self.diagnostic.take());
            self.rate_limit_signal.merge(observe_rate_limit_json(event));
        } else if let Some(text) = result_text {
            self.final_result = Some(text);
            self.terminal_success = true;
        } else if subtype == Some("success") && !self.assistant_texts.is_empty() {
            self.terminal_success = true;
        }
    }
}

/// Extract non-empty Claude Code (`claude -p --output-format stream-json --verbose`)
/// final reply, thinking summary, and event metadata.
///
/// # Errors
/// Returns [`ReplyLimitExceeded`] if the assembled assistant reply exceeds
/// [`MAX_CLI_REPLY_CHARS`].
pub fn parse_claude_output(stdout: &[u8]) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    let mut state = ClaudeParseState::default();
    for event in json_objects(stdout) {
        state.fold_event(&event);
    }

    let reply = state.final_result.or_else(|| {
        if state.terminal_success && !state.assistant_texts.is_empty() {
            Some(state.assistant_texts.join("\n\n"))
        } else {
            None
        }
    });

    if reply
        .as_ref()
        .is_some_and(|text| text.chars().count() > MAX_CLI_REPLY_CHARS)
    {
        return Err(ReplyLimitExceeded);
    }

    let rejected_without_success =
        !state.terminal_success && state.rate_limit_signal.kind.is_some();
    let has_error_event = state.has_error_event || rejected_without_success;

    Ok(CliParsedOutput {
        reply,
        reasoning_summary: join_bounded_summaries(&state.summary_parts),
        events: state.events,
        diagnostic: state.diagnostic,
        has_error_event,
        terminal_success: state.terminal_success,
        rate_limit: state.rate_limit_signal.detail,
        rate_limit_kind: state.rate_limit_signal.kind,
        usage_receipt: state.usage.finish(),
        provider_session_id: state.session_id,
    })
}

fn claude_content_blocks(event: &Map<String, Value>) -> Option<Vec<&Map<String, Value>>> {
    let arr = event
        .get("message")
        .and_then(Value::as_object)
        .and_then(|msg| msg.get("content"))
        .and_then(Value::as_array)?;
    Some(arr.iter().filter_map(Value::as_object).collect())
}

fn primary_claude_assistant_block_type(event: &Map<String, Value>) -> Option<String> {
    let blocks = claude_content_blocks(event)?;
    for block in &blocks {
        if block.get("type").and_then(Value::as_str) == Some("tool_use") {
            return string_field(block, &["name"]).or_else(|| Some("tool_use".to_owned()));
        }
    }
    for block in &blocks {
        if block.get("type").and_then(Value::as_str) == Some("text")
            && string_field(block, &["text"]).is_some()
        {
            return Some("text".to_owned());
        }
    }
    for block in &blocks {
        if block.get("type").and_then(Value::as_str) == Some("thinking") {
            return Some("thinking".to_owned());
        }
    }
    None
}

fn claude_event_status(event: &Map<String, Value>, subtype: Option<&str>) -> Option<String> {
    if let Some(status) = string_field(event, &["status"]) {
        return Some(status);
    }
    if let Some(rl_status) = event
        .get("rate_limit_info")
        .and_then(Value::as_object)
        .and_then(|info| string_field(info, &["status"]))
    {
        return Some(rl_status);
    }
    subtype.map(str::to_owned)
}

fn extract_claude_errors_array(event: &Map<String, Value>) -> Option<String> {
    let arr = event.get("errors")?.as_array()?;
    let parts: Vec<String> = arr
        .iter()
        .filter_map(|entry| match entry {
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
            Value::Object(obj) => string_field(obj, &["message", "error", "detail"]),
            _ => None,
        })
        .take(4)
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

/// Stateful per-run projector turning CLI JSONL lines and `agy` transcript
/// updates into live [`CliLiveEvent`] payloads.
#[derive(Debug)]
pub struct LiveCliStreamProjector {
    provider: CliProvider,
    agy_home_dir: Option<PathBuf>,
    agy_gemini_dir: Option<PathBuf>,
    agy_conversation_id: Option<String>,
    agy_transcript_offset: u64,
    agy_task_log_bytes: u64,
    seen_agy_tool_steps: HashSet<i64>,
    thinking_blocks: Vec<String>,
    agy_text_chunks: Vec<String>,
    agy_has_stdout_reply: bool,
    agy_has_terminal_transcript_reply: bool,
}

impl LiveCliStreamProjector {
    /// Initialize a live projector for the given CLI provider.
    #[must_use]
    pub fn new(provider: CliProvider, agy_home_dir: Option<PathBuf>) -> Self {
        Self {
            provider,
            agy_home_dir,
            agy_gemini_dir: None,
            agy_conversation_id: None,
            agy_transcript_offset: 0,
            agy_task_log_bytes: 0,
            seen_agy_tool_steps: HashSet::new(),
            thinking_blocks: Vec::new(),
            agy_text_chunks: Vec::new(),
            agy_has_stdout_reply: false,
            agy_has_terminal_transcript_reply: false,
        }
    }

    /// Attach an isolated AGY `--gemini_dir` root checked ahead of `agy_home_dir/.gemini`
    /// when tailing `transcript.jsonl` and task logs.
    #[must_use]
    pub fn with_agy_gemini_dir(mut self, agy_gemini_dir: Option<PathBuf>) -> Self {
        self.agy_gemini_dir = agy_gemini_dir;
        self
    }

    /// Decode and project one raw stdout JSONL line using accumulated stream state.
    pub fn project_line(&mut self, raw_line: &[u8], sequence: u64) -> Option<CliLiveEvent> {
        let trimmed = raw_line.trim_ascii();
        if trimmed.is_empty() {
            return None;
        }
        let Ok(Value::Object(event)) = serde_json::from_slice::<Value>(trimmed) else {
            return None;
        };
        match self.provider {
            CliProvider::Codex => self.project_codex(&event, sequence),
            CliProvider::Agy => self.project_agy(&event, sequence),
            CliProvider::Claude => self.project_claude(&event, sequence),
        }
    }

    /// Poll `agy`'s `transcript.jsonl` for newly appended `PLANNER_RESPONSE.thinking`
    /// paragraphs between stdout lines.
    pub fn poll_transcript_event(&mut self, sequence: u64) -> Option<CliLiveEvent> {
        self.poll_transcript_with_progress(sequence).0
    }

    /// Poll `agy`'s `transcript.jsonl` for new entries, returning both an optional
    /// thinking event and whether the transcript byte offset advanced.
    pub fn poll_transcript_with_progress(&mut self, sequence: u64) -> (Option<CliLiveEvent>, bool) {
        if self.provider != CliProvider::Agy || self.agy_conversation_id.is_none() {
            return (None, false);
        }
        let empty = Map::new();
        let (thinking_changed, offset_advanced) = self.sync_agy_transcript(&empty, &empty);
        if !thinking_changed {
            return (None, offset_advanced);
        }
        (
            Some(CliLiveEvent {
                sequence,
                event_type: "step_update".to_owned(),
                item_type: Some("thinking".to_owned()),
                status: Some("ACTIVE".to_owned()),
                action_kind: CliActionKind::Thinking,
                action_label: "추론 정리 중".to_owned(),
                detail: None,
                reasoning_summary: join_bounded_summaries(&self.thinking_blocks),
                text_preview: None,
            }),
            offset_advanced,
        )
    }

    /// Return whether an `agy` run already produced a substantive assistant reply
    /// via stdout events or a terminal `PLANNER_RESPONSE` in `transcript.jsonl`.
    pub fn check_agy_reply_ready(&mut self) -> bool {
        if self.provider != CliProvider::Agy {
            return false;
        }
        if self.agy_has_stdout_reply
            || !self.agy_text_chunks.is_empty()
            || self.agy_has_terminal_transcript_reply
        {
            return true;
        }
        if read_agy_terminal_planner_reply_with_gemini_dir(
            self.agy_conversation_id.as_deref(),
            self.agy_home_dir.as_deref(),
            self.agy_gemini_dir.as_deref(),
        )
        .is_some()
        {
            self.agy_has_terminal_transcript_reply = true;
            return true;
        }
        false
    }

    /// Return the accumulated reasoning summary collected during live streaming.
    #[must_use]
    pub fn current_reasoning_summary(&self) -> Option<String> {
        join_bounded_summaries(&self.thinking_blocks)
    }

    fn sync_agy_transcript(
        &mut self,
        event: &Map<String, Value>,
        nested: &Map<String, Value>,
    ) -> (bool, bool) {
        let cid = string_field(event, &["conversation_id"])
            .or_else(|| string_field(nested, &["conversation_id"]))
            .or_else(|| self.agy_conversation_id.clone());
        self.agy_conversation_id.clone_from(&cid);
        let prev_offset = self.agy_transcript_offset;
        let (new_thoughts, next_offset) = read_agy_conversation_thinking_with_gemini_dir(
            cid.as_deref(),
            self.agy_transcript_offset,
            self.agy_home_dir.as_deref(),
            self.agy_gemini_dir.as_deref(),
        );
        self.agy_transcript_offset = next_offset;
        let next_task_bytes = measure_agy_task_log_bytes_with_gemini_dir(
            cid.as_deref(),
            self.agy_home_dir.as_deref(),
            self.agy_gemini_dir.as_deref(),
        );
        let task_bytes_advanced = next_task_bytes > self.agy_task_log_bytes;
        self.agy_task_log_bytes = self.agy_task_log_bytes.max(next_task_bytes);
        let offset_advanced = (next_offset > prev_offset) || task_bytes_advanced;
        let thinking_changed = append_distinct_blocks(&mut self.thinking_blocks, new_thoughts);
        (thinking_changed, offset_advanced)
    }

    fn project_codex(&mut self, event: &Map<String, Value>, sequence: u64) -> Option<CliLiveEvent> {
        let event_type = string_field(event, &["type"])?;
        let empty = Map::new();
        let item = event
            .get("item")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        let item_type = string_field(item, &["type"]);
        let status_val =
            string_field(event, &["status"]).or_else(|| string_field(item, &["status"]));
        let (action_kind, action_label) = classify_live_action(&event_type, item_type.as_deref());

        if action_kind == CliActionKind::Thinking {
            let thought = extract_reasoning_summary(item, true)
                .or_else(|| extract_reasoning_summary(event, false));
            if let Some(text) = thought {
                append_distinct_blocks(&mut self.thinking_blocks, vec![text]);
            }
        }
        let text_preview = if action_kind == CliActionKind::Writing {
            extract_raw_writing_text(item)
        } else {
            None
        };

        Some(CliLiveEvent {
            sequence,
            event_type: truncate_prefix_chars(&event_type, 120),
            item_type: item_type.map(|s| truncate_prefix_chars(&s, 120)),
            status: status_val.map(|s| truncate_prefix_chars(&s, 80)),
            action_kind,
            action_label: action_label.to_owned(),
            detail: extract_action_detail(item, action_kind),
            reasoning_summary: join_bounded_summaries(&self.thinking_blocks),
            text_preview,
        })
    }

    fn project_agy(&mut self, event: &Map<String, Value>, sequence: u64) -> Option<CliLiveEvent> {
        let event_type = string_field(event, &["event", "type"])?;
        let nested = if event_type == "result" {
            event.get("result")
        } else {
            event.get("step_update")
        }
        .and_then(Value::as_object)
        .unwrap_or(event);

        let (has_new_transcript_thought, _) = self.sync_agy_transcript(event, nested);
        let raw_step_type = string_field(nested, &["step_type", "type"]);
        let step_index = nested.get("step_index").and_then(Value::as_i64);
        let status_val =
            string_field(event, &["status"]).or_else(|| string_field(nested, &["status", "state"]));
        let state_upper = status_val
            .as_deref()
            .unwrap_or_default()
            .to_ascii_uppercase();

        if should_skip_duplicate_agy_tool(
            raw_step_type.as_deref(),
            step_index,
            &state_upper,
            &mut self.seen_agy_tool_steps,
        ) && !has_new_transcript_thought
        {
            return None;
        }

        let (step_type, detail_payload) = resolve_agy_step_target(nested);
        let (action_kind, action_label) = classify_live_action(&event_type, step_type.as_deref());

        if let Some(inline_thought) =
            extract_reasoning_summary(nested, action_kind == CliActionKind::Thinking)
                .or_else(|| extract_reasoning_summary(event, false))
        {
            append_distinct_blocks(&mut self.thinking_blocks, vec![inline_thought]);
        }

        let text_preview = if action_kind == CliActionKind::Writing {
            if string_field(nested, &["response", "text", "content", "text_delta"]).is_some() {
                self.agy_has_stdout_reply = true;
            }
            accumulate_agy_writing_text(nested, &mut self.agy_text_chunks)
        } else {
            None
        };
        let (effective_kind, effective_label) =
            if action_kind == CliActionKind::Writing && text_preview.is_none() {
                (CliActionKind::Thinking, "추론 정리 중")
            } else {
                (action_kind, action_label)
            };

        Some(CliLiveEvent {
            sequence,
            event_type: truncate_prefix_chars(&event_type, 120),
            item_type: step_type.map(|s| truncate_prefix_chars(&s, 120)),
            status: status_val.map(|s| truncate_prefix_chars(&s, 80)),
            action_kind: effective_kind,
            action_label: effective_label.to_owned(),
            detail: extract_action_detail(detail_payload, effective_kind),
            reasoning_summary: join_bounded_summaries(&self.thinking_blocks),
            text_preview,
        })
    }

    fn project_claude(
        &mut self,
        event: &Map<String, Value>,
        sequence: u64,
    ) -> Option<CliLiveEvent> {
        let event_type = string_field(event, &["type"])?;
        let subtype = string_field(event, &["subtype"]);
        match event_type.as_str() {
            "system" => {
                if !matches!(subtype.as_deref(), Some("init" | "status")) {
                    return None;
                }
                let (action_kind, action_label) =
                    classify_live_action(&event_type, subtype.as_deref());
                Some(CliLiveEvent {
                    sequence,
                    event_type: truncate_prefix_chars(&event_type, 120),
                    item_type: subtype.as_deref().map(|s| truncate_prefix_chars(s, 120)),
                    status: subtype.map(|s| truncate_prefix_chars(&s, 80)),
                    action_kind,
                    action_label: action_label.to_owned(),
                    detail: None,
                    reasoning_summary: join_bounded_summaries(&self.thinking_blocks),
                    text_preview: None,
                })
            }
            "assistant" => self.project_claude_assistant(event, sequence),
            "result" => {
                let is_error = event
                    .get("is_error")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let (action_kind, action_label, text_preview) = if is_error {
                    (CliActionKind::Lifecycle, "CLI 작업 진행 중", None)
                } else {
                    let preview = event
                        .get("result")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| truncate_suffix_chars(s, MAX_STREAM_TEXT_PREVIEW_CHARS));
                    (CliActionKind::Writing, "최종 발언 정리 중", preview)
                };
                Some(CliLiveEvent {
                    sequence,
                    event_type: "result".to_owned(),
                    item_type: subtype.as_deref().map(|s| truncate_prefix_chars(s, 120)),
                    status: subtype.map(|s| truncate_prefix_chars(&s, 80)),
                    action_kind,
                    action_label: action_label.to_owned(),
                    detail: None,
                    reasoning_summary: join_bounded_summaries(&self.thinking_blocks),
                    text_preview,
                })
            }
            "rate_limit_event" => {
                let rl_status = event
                    .get("rate_limit_info")
                    .and_then(Value::as_object)
                    .and_then(|info| string_field(info, &["status"]))?;
                if !rl_status.eq_ignore_ascii_case("rejected") {
                    return None;
                }
                Some(CliLiveEvent {
                    sequence,
                    event_type: "rate_limit_event".to_owned(),
                    item_type: Some("rate_limit".to_owned()),
                    status: Some(truncate_prefix_chars(&rl_status, 80)),
                    action_kind: CliActionKind::Lifecycle,
                    action_label: "CLI 작업 진행 중".to_owned(),
                    detail: None,
                    reasoning_summary: join_bounded_summaries(&self.thinking_blocks),
                    text_preview: None,
                })
            }
            _ => None,
        }
    }

    fn project_claude_assistant(
        &mut self,
        event: &Map<String, Value>,
        sequence: u64,
    ) -> Option<CliLiveEvent> {
        let blocks = claude_content_blocks(event)?;
        let mut saw_thinking = false;
        let mut first_tool: Option<(String, &Map<String, Value>)> = None;
        let mut text_parts: Vec<String> = Vec::new();
        let empty = Map::new();

        for block in blocks {
            let Some(block_type) = block.get("type").and_then(Value::as_str) else {
                continue;
            };
            match block_type {
                "thinking" => {
                    if let Some(thought) = string_field(block, &["thinking", "text"]) {
                        let bounded = truncate_prefix_chars(&thought, MAX_CLI_SUMMARY_CHARS);
                        append_distinct_blocks(&mut self.thinking_blocks, vec![bounded]);
                        saw_thinking = true;
                    }
                }
                "tool_use" => {
                    if first_tool.is_none() {
                        let name =
                            string_field(block, &["name"]).unwrap_or_else(|| "tool_use".to_owned());
                        let input = block
                            .get("input")
                            .and_then(Value::as_object)
                            .unwrap_or(&empty);
                        first_tool = Some((name, input));
                    }
                }
                "text" => {
                    if let Some(text) = block.get("text").and_then(Value::as_str)
                        && !text.trim().is_empty()
                    {
                        text_parts.push(text.to_owned());
                    }
                }
                _ => {}
            }
        }

        if let Some((tool_name, input)) = first_tool {
            let (action_kind, action_label) = classify_live_action("assistant", Some(&tool_name));
            return Some(CliLiveEvent {
                sequence,
                event_type: "assistant".to_owned(),
                item_type: Some(truncate_prefix_chars(&tool_name, 120)),
                status: None,
                action_kind,
                action_label: action_label.to_owned(),
                detail: extract_action_detail(input, action_kind),
                reasoning_summary: join_bounded_summaries(&self.thinking_blocks),
                text_preview: None,
            });
        }
        if !text_parts.is_empty() {
            let joined = text_parts.join("\n\n");
            return Some(CliLiveEvent {
                sequence,
                event_type: "assistant".to_owned(),
                item_type: Some("text".to_owned()),
                status: None,
                action_kind: CliActionKind::Writing,
                action_label: "발언 작성 중".to_owned(),
                detail: None,
                reasoning_summary: join_bounded_summaries(&self.thinking_blocks),
                text_preview: Some(truncate_suffix_chars(
                    &joined,
                    MAX_STREAM_TEXT_PREVIEW_CHARS,
                )),
            });
        }
        if saw_thinking {
            return Some(CliLiveEvent {
                sequence,
                event_type: "assistant".to_owned(),
                item_type: Some("thinking".to_owned()),
                status: None,
                action_kind: CliActionKind::Thinking,
                action_label: "추론 정리 중".to_owned(),
                detail: None,
                reasoning_summary: join_bounded_summaries(&self.thinking_blocks),
                text_preview: None,
            });
        }
        None
    }
}

/// Read newly appended `PLANNER_RESPONSE.thinking` paragraphs from an `agy`
/// conversation `transcript.jsonl` starting at `byte_offset`.
#[must_use]
pub fn read_agy_conversation_thinking(
    conversation_id: Option<&str>,
    byte_offset: u64,
    home_dir: Option<&Path>,
) -> (Vec<String>, u64) {
    read_agy_conversation_thinking_with_gemini_dir(conversation_id, byte_offset, home_dir, None)
}

fn read_agy_conversation_thinking_with_gemini_dir(
    conversation_id: Option<&str>,
    byte_offset: u64,
    home_dir: Option<&Path>,
    gemini_dir: Option<&Path>,
) -> (Vec<String>, u64) {
    let Some(raw_cid) = conversation_id else {
        return (Vec::new(), byte_offset);
    };
    let Some(transcript_path) =
        resolve_agy_transcript_path_with_gemini_dir(raw_cid, home_dir, gemini_dir)
    else {
        return (Vec::new(), byte_offset);
    };
    let Ok(mut file) = File::open(transcript_path) else {
        return (Vec::new(), byte_offset);
    };
    if file.seek(SeekFrom::Start(byte_offset)).is_err() {
        return (Vec::new(), byte_offset);
    }
    let mut chunk = Vec::new();
    let mut bounded = file.take(u64::try_from(MAX_CLI_STDOUT_BYTES).unwrap_or(u64::MAX));
    if bounded.read_to_end(&mut chunk).is_err() {
        return (Vec::new(), byte_offset);
    }
    let Some(last_newline) = chunk.iter().rposition(|b| *b == b'\n') else {
        return (Vec::new(), byte_offset);
    };
    let complete_bytes = &chunk[..=last_newline];
    let thoughts = parse_transcript_thinking_lines(complete_bytes);
    let next_offset = byte_offset.saturating_add(u64::try_from(complete_bytes.len()).unwrap_or(0));
    (thoughts, next_offset)
}

fn resolve_agy_transcript_path_with_gemini_dir(
    conversation_id: &str,
    home_dir: Option<&Path>,
    gemini_dir: Option<&Path>,
) -> Option<PathBuf> {
    let parsed = Uuid::parse_str(conversation_id.trim()).ok()?;
    let canonical_id = parsed.hyphenated().to_string();
    let mut candidates = Vec::with_capacity(4);
    if let Some(gdir) = gemini_dir {
        for sub in ["antigravity-cli", "antigravity"] {
            candidates.push(
                gdir.join(sub)
                    .join("brain")
                    .join(&canonical_id)
                    .join(".system_generated")
                    .join("logs")
                    .join("transcript.jsonl"),
            );
        }
    }
    let env_home;
    let base_home = if let Some(dir) = home_dir {
        Some(dir)
    } else {
        env_home = std::env::var_os("HOME").map(PathBuf::from);
        env_home.as_deref()
    };
    if let Some(base_home) = base_home {
        for sub in ["antigravity-cli", "antigravity"] {
            candidates.push(
                base_home
                    .join(".gemini")
                    .join(sub)
                    .join("brain")
                    .join(&canonical_id)
                    .join(".system_generated")
                    .join("logs")
                    .join("transcript.jsonl"),
            );
        }
    }
    candidates.into_iter().find(|candidate| candidate.is_file())
}

fn measure_agy_task_log_bytes_with_gemini_dir(
    conversation_id: Option<&str>,
    home_dir: Option<&Path>,
    gemini_dir: Option<&Path>,
) -> u64 {
    const MAX_SCANNED_TASK_LOGS: usize = 64;
    let Some(raw_cid) = conversation_id else {
        return 0;
    };
    let Ok(parsed) = Uuid::parse_str(raw_cid.trim()) else {
        return 0;
    };
    let canonical_id = parsed.hyphenated().to_string();
    let mut task_dirs = Vec::with_capacity(4);
    if let Some(gdir) = gemini_dir {
        for sub in ["antigravity-cli", "antigravity"] {
            task_dirs.push(
                gdir.join(sub)
                    .join("brain")
                    .join(&canonical_id)
                    .join(".system_generated")
                    .join("tasks"),
            );
        }
    }
    let env_home;
    let base_home = if let Some(dir) = home_dir {
        Some(dir)
    } else {
        env_home = std::env::var_os("HOME").map(PathBuf::from);
        env_home.as_deref()
    };
    if let Some(base_home) = base_home {
        for sub in ["antigravity-cli", "antigravity"] {
            task_dirs.push(
                base_home
                    .join(".gemini")
                    .join(sub)
                    .join("brain")
                    .join(&canonical_id)
                    .join(".system_generated")
                    .join("tasks"),
            );
        }
    }
    let mut total: u64 = 0;
    for dir in task_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten().take(MAX_SCANNED_TASK_LOGS) {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            if entry.path().extension().and_then(|ext| ext.to_str()) != Some("log") {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Read the latest completed terminal `PLANNER_RESPONSE.content` from an `agy`
/// `transcript.jsonl`, returning `Some` only if the most recent `PLANNER_RESPONSE`
/// ended cleanly (`status == "DONE"`, empty `tool_calls`) after any `USER_INPUT`.
#[must_use]
pub fn read_agy_terminal_planner_reply(
    conversation_id: Option<&str>,
    home_dir: Option<&Path>,
) -> Option<String> {
    read_agy_terminal_planner_reply_with_gemini_dir(conversation_id, home_dir, None)
}

fn read_agy_terminal_planner_reply_with_gemini_dir(
    conversation_id: Option<&str>,
    home_dir: Option<&Path>,
    gemini_dir: Option<&Path>,
) -> Option<String> {
    let raw_cid = conversation_id?;
    let transcript_path =
        resolve_agy_transcript_path_with_gemini_dir(raw_cid, home_dir, gemini_dir)?;
    let mut file = File::open(transcript_path).ok()?;
    let cap = u64::try_from(MAX_CLI_STDOUT_BYTES).unwrap_or(u64::MAX);
    let len = file.metadata().map_or(0, |meta| meta.len());
    let seek_from = len.saturating_sub(cap);
    if seek_from > 0 && file.seek(SeekFrom::Start(seek_from)).is_err() {
        return None;
    }
    let mut chunk = Vec::new();
    let mut bounded = file.take(cap);
    if bounded.read_to_end(&mut chunk).is_err() {
        return None;
    }
    let tail_slice = if seek_from > 0 {
        chunk
            .iter()
            .position(|b| *b == b'\n')
            .map_or(&[][..], |idx| &chunk[idx + 1..])
    } else {
        &chunk[..]
    };
    parse_transcript_terminal_reply(tail_slice)
}

fn parse_transcript_terminal_reply(raw_chunk: &[u8]) -> Option<String> {
    let mut latest_reply: Option<String> = None;
    for raw_line in raw_chunk.split(|b| *b == b'\n') {
        let trimmed = raw_line.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(trimmed) else {
            continue;
        };
        let Some(step_type) = obj.get("type").and_then(Value::as_str) else {
            continue;
        };
        if step_type == "USER_INPUT" {
            latest_reply = None;
            continue;
        }
        if step_type != "PLANNER_RESPONSE" {
            continue;
        }
        let status_done = obj
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("DONE"));
        let has_tool_calls = matches!(
            obj.get("tool_calls"),
            Some(Value::Array(calls)) if !calls.is_empty()
        );
        if status_done && !has_tool_calls {
            latest_reply = string_field(&obj, &["content", "response", "text"]);
        } else {
            latest_reply = None;
        }
    }
    latest_reply
}

fn parse_transcript_thinking_lines(raw_chunk: &[u8]) -> Vec<String> {
    let mut extracted = Vec::new();
    for raw_line in raw_chunk.split(|b| *b == b'\n') {
        let trimmed = raw_line.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(trimmed) else {
            continue;
        };
        if let Some(step_type) = obj.get("type").and_then(Value::as_str)
            && step_type != "PLANNER_RESPONSE"
        {
            continue;
        }
        if let Some(thinking) = obj.get("thinking").and_then(Value::as_str) {
            let cleaned = thinking.trim();
            if !cleaned.is_empty() {
                extracted.push(cleaned.to_owned());
            }
        }
    }
    extracted
}

/// Identify CLI login/authentication errors from diagnostic output.
#[must_use]
pub fn is_auth_diagnostic(diagnostic: Option<&str>) -> bool {
    let Some(text) = diagnostic else {
        return false;
    };
    let lowered = text.to_ascii_lowercase();
    AUTH_MARKERS.iter().any(|marker| lowered.contains(marker))
}

/// Identify offline or unreachable model-route errors from diagnostic output.
#[must_use]
pub fn is_route_diagnostic(diagnostic: Option<&str>) -> bool {
    let Some(text) = diagnostic else {
        return false;
    };
    let lowered = text.to_ascii_lowercase();
    ROUTE_MARKERS.iter().any(|marker| lowered.contains(marker))
}

/// Identify CLI timeout errors (e.g. `agy --print-timeout`) from diagnostic output.
#[must_use]
pub fn is_timeout_diagnostic(diagnostic: Option<&str>) -> bool {
    let Some(text) = diagnostic else {
        return false;
    };
    let lowered = text.to_ascii_lowercase();
    TIMEOUT_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker))
}

/// Map raw CLI failure diagnostics to `(ExecutionStatus, CliErrorCode)`.
#[must_use]
pub fn classify_cli_failure(diagnostic: Option<&str>) -> (ExecutionStatus, CliErrorCode) {
    classify_failure_detailed(diagnostic, None)
}

fn json_objects(stdout: &[u8]) -> impl Iterator<Item = Map<String, Value>> + '_ {
    let text = String::from_utf8_lossy(stdout);
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    lines.into_iter().filter_map(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(map)) => Some(map),
            _ => None,
        }
    })
}

fn string_field(obj: &Map<String, Value>, fields: &[&str]) -> Option<String> {
    for field in fields {
        if let Some(Value::String(s)) = obj.get(*field) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn extract_diagnostic_str(obj: &Map<String, Value>) -> Option<String> {
    for field in ["message", "error"] {
        match obj.get(field) {
            Some(Value::String(s)) if !s.trim().is_empty() => return Some(s.trim().to_owned()),
            Some(Value::Object(nested)) => {
                if let Some(msg) = string_field(nested, &["message", "error", "detail"]) {
                    return Some(msg);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_reasoning_summary(obj: &Map<String, Value>, include_body: bool) -> Option<String> {
    let summary = if include_body {
        string_field(
            obj,
            &[
                "reasoning_summary",
                "thinking_summary",
                "summary",
                "thinking",
                "thinking_delta",
                "text",
            ],
        )
    } else {
        string_field(obj, &["reasoning_summary", "thinking_summary", "summary"])
    };
    summary.map(|s| truncate_prefix_chars(&s, MAX_CLI_SUMMARY_CHARS))
}

fn append_unique_thought(parts: &mut Vec<String>, candidate: Option<String>) {
    let Some(text) = candidate else {
        return;
    };
    let cleaned = text.trim();
    if cleaned.is_empty() {
        return;
    }
    if parts.last().map(String::as_str) != Some(cleaned) {
        parts.push(cleaned.to_owned());
    }
}

fn append_distinct_blocks(target: &mut Vec<String>, candidates: Vec<String>) -> bool {
    let mut changed = false;
    for item in candidates {
        let cleaned = item.trim();
        if !cleaned.is_empty() && target.last().map(String::as_str) != Some(cleaned) {
            target.push(cleaned.to_owned());
            changed = true;
        }
    }
    changed
}

fn join_bounded_summaries(parts: &[String]) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join("\n\n");
    Some(truncate_suffix_chars(&joined, MAX_CLI_SUMMARY_CHARS))
}

fn denied_actions_diagnostic(result_obj: &Map<String, Value>) -> Option<String> {
    let raw = result_obj.get("denied_actions")?.as_array()?;
    if raw.is_empty() {
        return None;
    }
    let names: Vec<String> = raw
        .iter()
        .filter_map(Value::as_object)
        .take(4)
        .map(|entry| {
            string_field(entry, &["display_name", "action"]).unwrap_or_else(|| "tool".to_owned())
        })
        .collect();
    if names.is_empty() {
        return None;
    }
    Some(format!("denied_actions: {}", names.join(", ")))
}

fn classify_live_action(
    event_type: &str,
    item_type: Option<&str>,
) -> (CliActionKind, &'static str) {
    let token = item_type.unwrap_or(event_type).trim().to_ascii_lowercase();
    for (exact, kind, label) in EXACT_ACTION_MAP {
        if token == exact {
            return (kind, label);
        }
    }
    if ["search", "web", "browser", "fetch", "url"]
        .iter()
        .any(|kw| token.contains(kw))
    {
        return (CliActionKind::Search, "웹 검색 중");
    }
    if [
        "file", "read", "grep", "find", "command", "shell", "list_dir", "view",
    ]
    .iter()
    .any(|kw| token.contains(kw))
    {
        return (CliActionKind::Files, "프로젝트 파일 확인 중");
    }
    if ["reason", "think"].iter().any(|kw| token.contains(kw)) {
        return (CliActionKind::Thinking, "추론 정리 중");
    }
    if ["message", "response", "reply"]
        .iter()
        .any(|kw| token.contains(kw))
    {
        return (CliActionKind::Writing, "발언 작성 중");
    }
    if ["tool", "mcp", "skill"].iter().any(|kw| token.contains(kw)) {
        return (CliActionKind::Tool, "도구 호출 중");
    }
    (CliActionKind::Lifecycle, "CLI 작업 진행 중")
}

fn extract_action_detail(
    payload: &Map<String, Value>,
    action_kind: CliActionKind,
) -> Option<String> {
    let raw = match action_kind {
        CliActionKind::Search => {
            string_field(payload, &["query", "Query", "search_query", "url", "Url"]).or_else(|| {
                payload
                    .get("action")
                    .and_then(Value::as_object)
                    .and_then(|action| string_field(action, &["query", "search_query", "url"]))
            })
        }
        CliActionKind::Files => string_field(
            payload,
            &[
                "Path",
                "path",
                "file_path",
                "notebook_path",
                "pattern",
                "DirectoryPath",
                "CommandLine",
                "command",
                "cmd",
            ],
        )
        .or_else(|| extract_command_array(payload.get("command")))
        .or_else(|| extract_file_change_paths(payload))
        .or_else(|| {
            payload
                .get("action")
                .and_then(Value::as_object)
                .and_then(|action| {
                    string_field(action, &["command", "cmd", "path", "file_path"])
                        .or_else(|| extract_command_array(action.get("command")))
                })
        }),
        CliActionKind::Tool => extract_tool_detail(payload),
        CliActionKind::Thinking | CliActionKind::Writing | CliActionKind::Lifecycle => return None,
    }?;
    let single_line: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.is_empty() {
        return None;
    }
    Some(truncate_prefix_chars(&single_line, MAX_STREAM_DETAIL_CHARS))
}

fn extract_command_array(value: Option<&Value>) -> Option<String> {
    let parts: Vec<&str> = value?
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn extract_file_change_paths(payload: &Map<String, Value>) -> Option<String> {
    let paths: Vec<String> = payload
        .get("changes")?
        .as_array()?
        .iter()
        .filter_map(Value::as_object)
        .filter_map(|entry| string_field(entry, &["path", "file_path"]))
        .take(4)
        .collect();
    if paths.is_empty() {
        None
    } else {
        Some(paths.join(", "))
    }
}

fn extract_tool_detail(payload: &Map<String, Value>) -> Option<String> {
    let server = string_field(payload, &["server", "server_name"]);
    let tool = string_field(payload, &["tool", "tool_name", "name"]);
    match (server, tool) {
        (Some(srv), Some(name)) => Some(format!("{srv}.{name}")),
        (_, Some(name)) => Some(name),
        (Some(srv), None) => Some(srv),
        (None, None) => string_field(payload, &["code", "input", "summary", "text"]),
    }
}

fn extract_raw_writing_text(payload: &Map<String, Value>) -> Option<String> {
    for field in ["text", "response", "content", "text_delta"] {
        if let Some(Value::String(candidate)) = payload.get(field)
            && !candidate.is_empty()
        {
            return Some(truncate_suffix_chars(
                candidate,
                MAX_STREAM_TEXT_PREVIEW_CHARS,
            ));
        }
    }
    None
}

fn accumulate_agy_writing_text(
    nested: &Map<String, Value>,
    chunks: &mut Vec<String>,
) -> Option<String> {
    if let Some(Value::String(delta)) = nested.get("text_delta")
        && !delta.is_empty()
    {
        chunks.push(delta.clone());
    }
    let snapshot = if chunks.is_empty() {
        extract_raw_writing_text(nested)
    } else {
        Some(chunks.concat())
    }?;
    if snapshot.trim().is_empty() {
        return None;
    }
    Some(truncate_suffix_chars(
        &snapshot,
        MAX_STREAM_TEXT_PREVIEW_CHARS,
    ))
}

fn resolve_agy_step_target(nested: &Map<String, Value>) -> (Option<String>, &Map<String, Value>) {
    let step_type = string_field(nested, &["step_type", "type"]);
    let tool_name = string_field(nested, &["tool_name"]);
    if let Some(tool_info) = nested.get("tool_info").and_then(Value::as_object) {
        let detail_payload = tool_info
            .get("parameters")
            .and_then(Value::as_object)
            .unwrap_or(tool_info);
        return (tool_name.or(step_type), detail_payload);
    }
    (tool_name.or(step_type), nested)
}

fn should_skip_duplicate_agy_tool(
    raw_step_type: Option<&str>,
    step_index: Option<i64>,
    state_upper: &str,
    seen_tool_steps: &mut HashSet<i64>,
) -> bool {
    let (Some("tool"), Some(idx)) = (raw_step_type, step_index) else {
        return false;
    };
    if state_upper == "ACTIVE" {
        seen_tool_steps.insert(idx);
        return false;
    }
    state_upper == "DONE" && seen_tool_steps.contains(&idx)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::path_guard::TempIsolatedCwd;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn parse_codex_output_extracts_reply_reasoning_and_error_diagnostics() -> TestResult {
        let sample = concat!(
            r#"{"type":"thread.started","thread_id":"t-1"}"#,
            "\n",
            r#"{"type":"item.completed","item":{"type":"reasoning","text":"checking crates"}}"#,
            "\n",
            r#"{"type":"item.completed","item":{"type":"agent_message","text":"All good."}}"#,
            "\n",
            r#"{"type":"turn.completed"}"#,
            "\n",
        );
        let parsed = parse_codex_output(sample.as_bytes()).map_err(|_| "reply limit")?;
        assert!(parsed.terminal_success);
        assert!(!parsed.has_error_event);
        assert_eq!(parsed.reply.as_deref(), Some("All good."));
        assert_eq!(parsed.reasoning_summary.as_deref(), Some("checking crates"));
        assert_eq!(parsed.events.len(), 4);

        let err_sample = r#"{"type":"turn.failed","error":{"message":"401 Unauthorized"}}"#;
        let err_parsed = parse_codex_output(err_sample.as_bytes()).map_err(|_| "reply limit")?;
        assert!(err_parsed.has_error_event);
        assert_eq!(
            classify_cli_failure(err_parsed.diagnostic.as_deref()),
            (ExecutionStatus::Unavailable, CliErrorCode::CliAuthRequired)
        );
        Ok(())
    }

    #[test]
    fn project_codex_surfaces_file_change_web_search_mcp_and_code_mode_tools() -> TestResult {
        let mut projector = LiveCliStreamProjector::new(CliProvider::Codex, None);
        let cases: [(&str, CliActionKind, &str); 7] = [
            (
                r#"{"type":"item.completed","item":{"type":"file_change","changes":[{"path":"crates/a.rs","kind":"update"},{"path":"crates/b.rs","kind":"create"}]}}"#,
                CliActionKind::Files,
                "crates/a.rs, crates/b.rs",
            ),
            (
                r#"{"type":"item.started","item":{"type":"web_search","query":"rust 1.98 release"}}"#,
                CliActionKind::Search,
                "rust 1.98 release",
            ),
            (
                r#"{"type":"item.started","item":{"type":"web_search_call","action":{"query":"codex features list"}}}"#,
                CliActionKind::Search,
                "codex features list",
            ),
            (
                r#"{"type":"item.started","item":{"type":"mcp_tool_call","server":"codegraph","tool":"callers"}}"#,
                CliActionKind::Tool,
                "codegraph.callers",
            ),
            (
                r#"{"type":"item.started","item":{"type":"code_mode","code":"const x = 1;\nconsole.log(x);"}}"#,
                CliActionKind::Tool,
                "const x = 1; console.log(x);",
            ),
            (
                r#"{"type":"item.started","item":{"type":"js_repl","input":"2 + 2"}}"#,
                CliActionKind::Tool,
                "2 + 2",
            ),
            (
                r#"{"type":"item.started","item":{"type":"custom_tool_call","name":"apply_patch"}}"#,
                CliActionKind::Tool,
                "apply_patch",
            ),
        ];

        for (idx, (line, expected_kind, expected_detail)) in cases.iter().enumerate() {
            let evt = projector
                .project_line(line.as_bytes(), u64::try_from(idx + 1)?)
                .ok_or("expected projected Codex event")?;
            assert_eq!(evt.action_kind, *expected_kind);
            assert_eq!(evt.detail.as_deref(), Some(*expected_detail));
        }

        let shell_evt = projector
            .project_line(
                br#"{"type":"item.started","item":{"type":"local_shell_call","action":{"command":["cargo","test","-p","heterarchy-runner-core"]}}}"#,
                8,
            )
            .ok_or("expected local_shell_call event")?;
        assert_eq!(shell_evt.action_kind, CliActionKind::Files);
        assert_eq!(
            shell_evt.detail.as_deref(),
            Some("cargo test -p heterarchy-runner-core")
        );
        Ok(())
    }

    #[test]
    fn parse_agy_output_and_projector_tail_transcript_thinking() -> TestResult {
        let home = TempIsolatedCwd::new("heterarchy-agy-home-")?;
        let cid = "11111111-2222-4333-8444-555555555555";
        let logs_dir = home
            .path()
            .join(".gemini")
            .join("antigravity")
            .join("brain")
            .join(cid)
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&logs_dir)?;
        let transcript = logs_dir.join("transcript.jsonl");
        fs::write(
            &transcript,
            concat!(
                r#"{"type":"USER_INPUT","content":"hello"}"#,
                "\n",
                r#"{"type":"PLANNER_RESPONSE","thinking":"First thought from transcript"}"#,
                "\n",
            ),
        )?;

        let mut projector =
            LiveCliStreamProjector::new(CliProvider::Agy, Some(home.path().to_path_buf()));
        let init_line = format!(
            r#"{{"event":"init","conversation_id":"{cid}","init":{{"model":"gemini-4-hydrogen"}}}}"#
        );
        let first_evt = projector
            .project_line(init_line.as_bytes(), 1)
            .ok_or("expected init event")?;
        assert_eq!(
            first_evt.reasoning_summary.as_deref(),
            Some("First thought from transcript")
        );

        // Append a second thinking block and poll between stdout lines.
        let mut content = fs::read_to_string(&transcript)?;
        content
            .push_str(r#"{"type":"PLANNER_RESPONSE","thinking":"Second thought while running"}"#);
        content.push('\n');
        fs::write(&transcript, content)?;

        let polled = projector
            .poll_transcript_event(2)
            .ok_or("expected polled thinking event")?;
        assert_eq!(polled.action_kind, CliActionKind::Thinking);
        assert_eq!(
            polled.reasoning_summary.as_deref(),
            Some("First thought from transcript\n\nSecond thought while running")
        );

        // Duplicate DONE tool step suppression.
        let tool_active = r#"{"event":"step_update","step_update":{"step_type":"tool","step_index":3,"status":"ACTIVE","tool_name":"read_file","tool_info":{"parameters":{"path":"src/lib.rs"}}}}"#;
        let tool_done = r#"{"event":"step_update","step_update":{"step_type":"tool","step_index":3,"status":"DONE","tool_name":"read_file"}}"#;
        let active_evt = projector
            .project_line(tool_active.as_bytes(), 3)
            .ok_or("expected active tool")?;
        assert_eq!(active_evt.action_kind, CliActionKind::Files);
        assert_eq!(active_evt.detail.as_deref(), Some("src/lib.rs"));
        assert!(projector.project_line(tool_done.as_bytes(), 4).is_none());

        let stdout = format!(
            "{init_line}\n{{\"event\":\"result\",\"conversation_id\":\"{cid}\",\"result\":{{\"status\":\"SUCCESS\",\"response\":\"Done!\"}}}}\n"
        );
        let parsed =
            parse_agy_output(stdout.as_bytes(), Some(home.path())).map_err(|_| "reply limit")?;
        assert!(parsed.terminal_success);
        assert_eq!(parsed.reply.as_deref(), Some("Done!"));
        assert_eq!(
            parsed.reasoning_summary.as_deref(),
            Some("First thought from transcript\n\nSecond thought while running")
        );
        Ok(())
    }

    #[test]
    fn failure_classifier_distinguishes_auth_route_timeout_and_generic() {
        assert_eq!(
            classify_cli_failure(Some("Error: Please login first")),
            (ExecutionStatus::Unavailable, CliErrorCode::CliAuthRequired)
        );
        assert_eq!(
            classify_cli_failure(Some("fetch failed: ECONNREFUSED 127.0.0.1")),
            (ExecutionStatus::Failed, CliErrorCode::CliRouteUnavailable)
        );
        assert_eq!(
            classify_cli_failure(Some("[agy] print timeout after 5m0s")),
            (ExecutionStatus::Failed, CliErrorCode::CliTimeout)
        );
        assert_eq!(
            classify_cli_failure(Some("syntax error")),
            (ExecutionStatus::Failed, CliErrorCode::CliFailed)
        );
    }

    #[test]
    fn parse_agy_recovery_output_distinguishes_terminal_reply_from_pending_tool_step() -> TestResult
    {
        let home = TempIsolatedCwd::new("heterarchy-agy-recover-")?;
        let cid = "22222222-3333-4444-8555-666666666666";
        let logs_dir = home
            .path()
            .join(".gemini")
            .join("antigravity-cli")
            .join("brain")
            .join(cid)
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&logs_dir)?;
        let transcript = logs_dir.join("transcript.jsonl");
        let init_line = format!(r#"{{"event":"init","conversation_id":"{cid}"}}"#);

        // Case 1: Latest PLANNER_RESPONSE still has pending tool_calls -> must NOT recover intermediate text.
        fs::write(
            &transcript,
            concat!(
                r#"{"type":"PLANNER_RESPONSE","status":"DONE","content":"Interim preamble","tool_calls":[{"name":"run_command"}]}"#,
                "\n",
            ),
        )?;
        let no_reply = parse_agy_recovery_output(init_line.as_bytes(), Some(home.path()))
            .map_err(|_| "reply limit")?;
        assert_eq!(no_reply.reply, None);

        // Case 2: Subsequent DONE PLANNER_RESPONSE with no tool_calls -> recovers final answer cleanly.
        let mut content = fs::read_to_string(&transcript)?;
        content.push_str(
            r#"{"type":"PLANNER_RESPONSE","status":"DONE","thinking":"Final synthesis","content":"Recovered final answer"}"#,
        );
        content.push('\n');
        fs::write(&transcript, content)?;
        let recovered = parse_agy_recovery_output(init_line.as_bytes(), Some(home.path()))
            .map_err(|_| "reply limit")?;
        assert_eq!(recovered.reply.as_deref(), Some("Recovered final answer"));
        assert_eq!(
            recovered.reasoning_summary.as_deref(),
            Some("Final synthesis")
        );
        Ok(())
    }

    #[test]
    fn parse_claude_output_and_live_projector_handle_blocks_errors_and_limits() -> TestResult {
        let lines = [
            r#"{"type":"system","subtype":"init","session_id":"s-1","model":"claude-sonnet-5-5","tools":["Read","WebSearch"]}"#,
            r#"{"type":"assistant","message":{"content":[{"type":"thinking","thinking":"Inspecting src/lib.rs"},{"type":"tool_use","id":"tu-1","name":"Read","input":{"file_path":"src/lib.rs"}}]}}"#,
            r#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"tu-1","content":"fn main() {}"}]}}"#,
            r#"{"type":"assistant","message":{"content":[{"type":"tool_use","id":"tu-2","name":"WebSearch","input":{"query":"rust edition 2024"}}]}}"#,
            r#"{"type":"assistant","message":{"content":[{"type":"text","text":"Draft answer"}]}}"#,
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed"}}"#,
            r#"{"type":"result","subtype":"success","is_error":false,"result":"Final Claude answer."}"#,
        ];
        let joined = format!("{}\n", lines.join("\n"));
        let parsed = parse_claude_output(joined.as_bytes()).map_err(|_| "reply limit")?;
        assert!(parsed.terminal_success);
        assert!(!parsed.has_error_event);
        assert_eq!(parsed.reply.as_deref(), Some("Final Claude answer."));
        assert_eq!(
            parsed.reasoning_summary.as_deref(),
            Some("Inspecting src/lib.rs")
        );
        assert_eq!(parsed.events.len(), 7);

        let mut projector = LiveCliStreamProjector::new(CliProvider::Claude, None);
        let projected: Vec<CliLiveEvent> = lines
            .iter()
            .enumerate()
            .filter_map(|(idx, line)| projector.project_line(line.as_bytes(), (idx + 1) as u64))
            .collect();
        assert_eq!(projected.len(), 5);
        assert_eq!(projected[0].action_kind, CliActionKind::Lifecycle);
        assert_eq!(projected[1].action_kind, CliActionKind::Files);
        assert_eq!(projected[1].detail.as_deref(), Some("src/lib.rs"));
        assert_eq!(
            projected[1].reasoning_summary.as_deref(),
            Some("Inspecting src/lib.rs")
        );
        assert_eq!(projected[2].action_kind, CliActionKind::Search);
        assert_eq!(projected[2].detail.as_deref(), Some("rust edition 2024"));
        assert_eq!(projected[3].action_kind, CliActionKind::Writing);
        assert_eq!(projected[3].text_preview.as_deref(), Some("Draft answer"));
        assert_eq!(projected[4].event_type, "result");
        assert_eq!(
            projected[4].text_preview.as_deref(),
            Some("Final Claude answer.")
        );

        let err_sample = r#"{"type":"result","subtype":"error_during_execution","is_error":true,"result":"Invalid API key · Please run /login"}"#;
        let err_parsed = parse_claude_output(err_sample.as_bytes()).map_err(|_| "reply limit")?;
        assert!(err_parsed.has_error_event);
        assert_eq!(
            classify_cli_failure(err_parsed.diagnostic.as_deref()),
            (ExecutionStatus::Unavailable, CliErrorCode::CliAuthRequired)
        );

        let oversized = serde_json::json!({
            "type": "result",
            "subtype": "success",
            "is_error": false,
            "result": "x".repeat(MAX_CLI_REPLY_CHARS + 1),
        })
        .to_string();
        assert_eq!(
            parse_claude_output(oversized.as_bytes()),
            Err(ReplyLimitExceeded)
        );
        Ok(())
    }

    #[test]
    fn r4_rate_limit_and_quota_exhaustion_parsers_cover_codex_claude_and_agy() -> TestResult {
        // Codex structured usage_limit_reached + resets_at + resets_in_seconds.
        let codex_quota = concat!(
            r#"{"type":"error","error":{"type":"usage_limit_reached","message":"You have hit your 5-hour usage limit.","resets_at":1795305600,"resets_in_seconds":3600,"window_kind":"five_hour"}}"#,
            "\n"
        );
        let parsed_codex = parse_codex_output(codex_quota.as_bytes()).map_err(|_| "reply limit")?;
        assert_eq!(
            parsed_codex.rate_limit,
            Some(CliRateLimitDetail {
                retry_after_sec: Some(3_600),
                resets_at_sec: Some(1_795_305_600),
                window_kind: Some("five_hour".to_owned()),
            })
        );
        assert_eq!(
            classify_failure_detailed(
                parsed_codex.diagnostic.as_deref(),
                parsed_codex.rate_limit_kind
            ),
            (
                ExecutionStatus::Unavailable,
                CliErrorCode::CliQuotaExhausted
            )
        );

        // Textual 429 rate-limit boundary vs false-positive numeric substrings ("14290").
        assert_eq!(
            classify_cli_failure(Some(
                "HTTP 429 Too Many Requests; Retry-After: 45s (requests per minute)"
            )),
            (ExecutionStatus::Unavailable, CliErrorCode::CliRateLimited)
        );
        assert_eq!(
            extract_rate_limit_detail_from_text(Some(
                "HTTP 429 Too Many Requests; try again in 2m 30s (requests per minute)"
            )),
            Some(CliRateLimitDetail {
                retry_after_sec: Some(150),
                resets_at_sec: None,
                window_kind: Some("requests_per_minute".to_owned()),
            })
        );
        assert_eq!(
            classify_cli_failure(Some("compilation error at line 14290")),
            (ExecutionStatus::Failed, CliErrorCode::CliFailed)
        );

        assert_claude_and_agy_rate_limit_fixtures()
    }

    fn assert_claude_and_agy_rate_limit_fixtures() -> TestResult {
        // Claude rejected rate_limit_event upgrades generic error result to CliQuotaExhausted.
        let claude_rejected = concat!(
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","resetsAt":1795309200,"rateLimitType":"five_hour"}}"#,
            "\n",
            r#"{"type":"result","subtype":"error_during_execution","is_error":true,"result":"Request blocked"}"#,
            "\n"
        );
        let parsed_claude =
            parse_claude_output(claude_rejected.as_bytes()).map_err(|_| "reply limit")?;
        assert!(parsed_claude.has_error_event);
        assert_eq!(
            parsed_claude.rate_limit,
            Some(CliRateLimitDetail {
                retry_after_sec: None,
                resets_at_sec: Some(1_795_309_200),
                window_kind: Some("five_hour".to_owned()),
            })
        );
        assert_eq!(
            classify_failure_detailed(
                parsed_claude.diagnostic.as_deref(),
                parsed_claude.rate_limit_kind
            ),
            (
                ExecutionStatus::Unavailable,
                CliErrorCode::CliQuotaExhausted
            )
        );

        // Claude allowed rate_limit_event must NOT taint unrelated failures.
        let claude_allowed_fail = concat!(
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","resetsAt":1795309200,"rateLimitType":"five_hour"}}"#,
            "\n",
            r#"{"type":"result","subtype":"error_during_execution","is_error":true,"result":"syntax error"}"#,
            "\n"
        );
        let parsed_allowed =
            parse_claude_output(claude_allowed_fail.as_bytes()).map_err(|_| "reply limit")?;
        assert_eq!(parsed_allowed.rate_limit, None);
        assert_eq!(parsed_allowed.rate_limit_kind, None);

        // AGY RESOURCE_EXHAUSTED with RFC3339 reset_time and quota_bucket.
        let agy_exhausted = concat!(
            r#"{"event":"result","result":{"status":"ERROR","error_code":"RESOURCE_EXHAUSTED","error":"Model quota exhausted; resets at 2026-11-22T00:00:00Z","retry_after_seconds":90,"quota_bucket":"gemini-5h"}}"#,
            "\n"
        );
        let parsed_agy =
            parse_agy_output(agy_exhausted.as_bytes(), None).map_err(|_| "reply limit")?;
        let merged_agy = merge_rate_limit_details(
            parsed_agy.rate_limit.clone(),
            extract_rate_limit_detail_from_text(parsed_agy.diagnostic.as_deref()),
        );
        assert_eq!(
            merged_agy,
            Some(CliRateLimitDetail {
                retry_after_sec: Some(90),
                resets_at_sec: Some(1_795_305_600),
                window_kind: Some("gemini-5h".to_owned()),
            })
        );
        assert_eq!(
            classify_failure_detailed(parsed_agy.diagnostic.as_deref(), parsed_agy.rate_limit_kind),
            (
                ExecutionStatus::Unavailable,
                CliErrorCode::CliQuotaExhausted
            )
        );
        Ok(())
    }

    #[test]
    fn r4_usage_receipt_parsers_extract_model_tokens_cache_tools_and_cost_for_all_providers()
    -> TestResult {
        // Codex: accumulates multi-turn usage and counts only non-message/non-reasoning completed items.
        let codex_stream = concat!(
            r#"{"type":"thread.started","thread_id":"t-1","model":"gpt-6.2-astra"}"#,
            "\n",
            r#"{"type":"item.completed","item":{"id":"i-1","type":"command_execution","command":"ls"}}"#,
            "\n",
            r#"{"type":"item.completed","item":{"id":"i-2","type":"reasoning","text":"checking"}}"#,
            "\n",
            r#"{"type":"turn.completed","usage":{"input_tokens":1000,"cached_input_tokens":600,"output_tokens":200,"reasoning_tokens":80}}"#,
            "\n",
            r#"{"type":"item.completed","item":{"id":"i-3","type":"file_change","path":"src/lib.rs"}}"#,
            "\n",
            r#"{"type":"item.completed","item":{"id":"i-4","type":"agent_message","text":"All done"}}"#,
            "\n",
            r#"{"type":"turn.completed","usage":{"input_tokens":500,"input_tokens_details":{"cached_tokens":400},"output_tokens":150,"output_tokens_details":{"reasoning_tokens":40}}}"#,
            "\n"
        );
        let codex = parse_codex_output(codex_stream.as_bytes()).map_err(|_| "reply limit")?;
        assert_eq!(
            codex.usage_receipt,
            Some(CliExecutionUsageReceipt {
                observed_model_id: Some("gpt-6.2-astra".to_owned()),
                input_tokens: Some(1_500),
                cached_input_tokens: Some(1_000),
                output_tokens: Some(350),
                reasoning_tokens: Some(120),
                tool_call_count: 2,
                total_cost_usd: None,
                codex_quota_update: None,
                context_usage: None,
            })
        );

        // Claude: assistant message overrides init model, deduplicates tool_use IDs, and uses authoritative result.usage.
        let claude_stream = concat!(
            r#"{"type":"system","subtype":"init","model":"claude-sonnet-5-5"}"#,
            "\n",
            r#"{"type":"assistant","message":{"id":"msg-1","model":"claude-opus-5-5","usage":{"input_tokens":400,"cache_read_input_tokens":1000,"output_tokens":50},"content":[{"type":"tool_use","id":"tu-1","name":"Read"}]}}"#,
            "\n",
            r#"{"type":"assistant","message":{"id":"msg-1","model":"claude-opus-5-5","content":[{"type":"tool_use","id":"tu-1","name":"Read"},{"type":"tool_use","id":"tu-2","name":"Bash"}]}}"#,
            "\n",
            r#"{"type":"result","subtype":"success","is_error":false,"result":"Done","total_cost_usd":0.0425,"usage":{"input_tokens":900,"cache_read_input_tokens":3200,"output_tokens":410}}"#,
            "\n"
        );
        let claude = parse_claude_output(claude_stream.as_bytes()).map_err(|_| "reply limit")?;
        assert_eq!(
            claude.usage_receipt,
            Some(CliExecutionUsageReceipt {
                observed_model_id: Some("claude-opus-5-5".to_owned()),
                input_tokens: Some(900),
                cached_input_tokens: Some(3_200),
                output_tokens: Some(410),
                reasoning_tokens: None,
                tool_call_count: 2,
                total_cost_usd: Some(0.0425),
                codex_quota_update: None,
                context_usage: None,
            })
        );

        // AGY: deduplicates ACTIVE + DONE tool step_index and extracts result usage & cost.
        let agy_stream = concat!(
            r#"{"event":"init","conversation_id":"11111111-2222-4333-8444-555555555555","init":{"model":"gemini-4-carbon"}}"#,
            "\n",
            r#"{"event":"step_update","step_update":{"step_type":"tool","step_index":3,"status":"ACTIVE","tool_name":"read_file"}}"#,
            "\n",
            r#"{"event":"step_update","step_update":{"step_type":"tool","step_index":3,"status":"DONE","tool_name":"read_file"}}"#,
            "\n",
            r#"{"event":"result","result":{"status":"SUCCESS","model":"gemini-4-hydrogen","response":"Shipped","total_cost_usd":0.015,"usage":{"promptTokenCount":2000,"cachedContentTokenCount":1500,"candidatesTokenCount":300,"thoughtsTokenCount":110}}}"#,
            "\n"
        );
        let agy = parse_agy_output(agy_stream.as_bytes(), None).map_err(|_| "reply limit")?;
        let agy_receipt = agy.usage_receipt.ok_or("missing agy usage receipt")?;
        assert_eq!(
            agy_receipt.observed_model_id.as_deref(),
            Some("gemini-4-hydrogen")
        );
        assert_eq!(agy_receipt.input_tokens, Some(2_000));
        assert_eq!(agy_receipt.cached_input_tokens, Some(1_500));
        assert_eq!(agy_receipt.output_tokens, Some(300));
        assert_eq!(agy_receipt.reasoning_tokens, Some(110));
        assert_eq!(agy_receipt.tool_call_count, 1);
        assert_eq!(agy_receipt.total_cost_usd, Some(0.015));
        assert_eq!(agy_receipt.codex_quota_update, None);
        let agy_ctx = agy_receipt
            .context_usage
            .ok_or("missing agy context_usage")?;
        assert_eq!(agy_ctx.thread_id, "11111111-2222-4333-8444-555555555555");
        assert_eq!(agy_ctx.turn_id, "agy-step-3");
        assert_eq!(agy_ctx.last_total_tokens, 2_300);
        assert_eq!(agy_ctx.model_context_window, 1_000_000);
        assert!(agy_ctx.observed_at_ms > 0);
        assert_eq!(
            agy.provider_session_id.as_deref(),
            Some("11111111-2222-4333-8444-555555555555")
        );
        Ok(())
    }

    #[test]
    fn agy_context_usage_prefers_last_step_and_fails_closed_on_unknown_or_overflow() -> TestResult {
        // Multi-step turn: context_usage uses last step_update total_tokens (not cumulative result),
        // and cached_input_tokens parses cache_read_tokens.
        let multi_step = concat!(
            r#"{"event":"init","conversation_id":"conv-multi","init":{"model":"gemini-4-carbon"}}"#,
            "\n",
            r#"{"event":"step_update","step_update":{"step_type":"agent_response","step_index":1,"state":"DONE","usage":{"input_tokens":10000,"output_tokens":100,"cache_read_tokens":400,"total_tokens":10100}}}"#,
            "\n",
            r#"{"event":"step_update","step_update":{"step_type":"agent_response","step_index":2,"state":"DONE","usage":{"input_tokens":12000,"output_tokens":50,"cache_read_tokens":800,"total_tokens":12050}}}"#,
            "\n",
            r#"{"event":"result","result":{"conversation_id":"conv-multi","status":"SUCCESS","num_turns":2,"response":"Done","usage":{"input_tokens":22000,"output_tokens":150,"cache_read_tokens":1200,"thinking_tokens":40,"total_tokens":22150}}}"#,
            "\n"
        );
        let parsed = parse_agy_output(multi_step.as_bytes(), None).map_err(|_| "reply limit")?;
        let receipt = parsed.usage_receipt.ok_or("missing multi-step receipt")?;
        assert_eq!(receipt.cached_input_tokens, Some(1_200));
        assert_eq!(receipt.reasoning_tokens, Some(40));
        let ctx = receipt.context_usage.ok_or("missing multi-step context")?;
        assert_eq!(ctx.thread_id, "conv-multi");
        assert_eq!(ctx.turn_id, "agy-step-2");
        assert_eq!(ctx.last_total_tokens, 12_050);
        assert_eq!(ctx.model_context_window, 1_000_000);
        assert!(ctx.observed_at_ms > 0);

        // Unknown model without explicit context_window fails closed.
        let unknown_model = concat!(
            r#"{"event":"init","conversation_id":"conv-unk","init":{"model":"mystery-model-x"}}"#,
            "\n",
            r#"{"event":"result","result":{"conversation_id":"conv-unk","status":"SUCCESS","response":"Ok","usage":{"input_tokens":100,"output_tokens":10,"total_tokens":110}}}"#,
            "\n"
        );
        let unk = parse_agy_output(unknown_model.as_bytes(), None).map_err(|_| "reply limit")?;
        assert!(
            unk.usage_receipt
                .as_ref()
                .is_some_and(|r| r.context_usage.is_none())
        );

        // Overflow (last_total_tokens > model_context_window) fails closed.
        let overflow = concat!(
            r#"{"event":"init","conversation_id":"conv-ovf","init":{"model":"gemini-4-carbon","context_window":1000}}"#,
            "\n",
            r#"{"event":"result","result":{"conversation_id":"conv-ovf","status":"SUCCESS","response":"Ok","usage":{"input_tokens":950,"output_tokens":100,"total_tokens":1050}}}"#,
            "\n"
        );
        let ovf = parse_agy_output(overflow.as_bytes(), None).map_err(|_| "reply limit")?;
        assert!(
            ovf.usage_receipt
                .as_ref()
                .is_some_and(|r| r.context_usage.is_none())
        );
        Ok(())
    }

    #[test]
    fn parsers_extract_provider_session_ids_and_claude_structured_output() -> TestResult {
        let codex = parse_codex_output(
            concat!(
                r#"{"type":"thread.started","thread_id":"codex-thread-77"}"#,
                "\n",
                r#"{"type":"item.completed","item":{"type":"agent_message","text":"ok"}}"#,
                "\n"
            )
            .as_bytes(),
        )
        .map_err(|_| "reply limit")?;
        assert_eq!(
            codex.provider_session_id.as_deref(),
            Some("codex-thread-77")
        );

        let claude = parse_claude_output(
            concat!(
                r#"{"type":"system","subtype":"init","session_id":"claude-sess-99"}"#,
                "\n",
                r#"{"type":"result","subtype":"success","is_error":false,"structured_output":{"verdict":"PASS","score":10}}"#,
                "\n"
            )
            .as_bytes(),
        )
        .map_err(|_| "reply limit")?;
        assert_eq!(
            claude.provider_session_id.as_deref(),
            Some("claude-sess-99")
        );
        assert!(claude.terminal_success);
        let parsed_json: serde_json::Value =
            serde_json::from_str(claude.reply.as_deref().ok_or("missing structured reply")?)?;
        assert_eq!(parsed_json["verdict"], "PASS");
        assert_eq!(parsed_json["score"], 10);
        Ok(())
    }
}
