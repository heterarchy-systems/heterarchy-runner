//! Terminal JSONL parsers for Codex, Antigravity (`agy`), and Claude Code.

use std::path::Path;

use serde_json::{Map, Value};

use super::agy_transcript::{
    read_agy_conversation_thinking_with_gemini_dir, read_agy_terminal_planner_reply_with_gemini_dir,
};
use super::telemetry::{ObservedRateLimitSignal, UsageReceiptAccumulator, observe_rate_limit_json};
use super::{
    CliParsedOutput, ReplyLimitExceeded, append_unique_thought, extract_diagnostic_str,
    extract_reasoning_summary, join_bounded_summaries, json_objects, string_field,
};
use crate::types::{
    CliEventMetadata, MAX_CLI_EVENTS, MAX_CLI_REPLY_CHARS, MAX_CLI_SUMMARY_CHARS,
    truncate_prefix_chars,
};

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
/// and event metadata, checking an optional isolated `--gemini_dir` root first.
///
/// # Errors
/// Returns [`ReplyLimitExceeded`] if the assembled assistant reply exceeds
/// [`MAX_CLI_REPLY_CHARS`].
pub fn parse_agy_output_with_gemini_dir(
    stdout: &[u8],
    agy_home_dir: Option<&Path>,
    agy_gemini_dir: Option<&Path>,
) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    parse_agy_output_inner(stdout, agy_home_dir, agy_gemini_dir, false)
}

/// Extract `agy` output after timeout or idle interruption, recovering any
/// terminal `PLANNER_RESPONSE.content` from `transcript.jsonl`.
///
/// # Errors
/// Returns [`ReplyLimitExceeded`] if the recovered assistant reply exceeds
/// [`MAX_CLI_REPLY_CHARS`].
pub fn parse_agy_recovery_output_with_gemini_dir(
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
        None
    } else {
        Some(format!("denied_actions: {}", names.join(", ")))
    }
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

pub(super) fn claude_content_blocks(
    event: &Map<String, Value>,
) -> Option<Vec<&Map<String, Value>>> {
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
