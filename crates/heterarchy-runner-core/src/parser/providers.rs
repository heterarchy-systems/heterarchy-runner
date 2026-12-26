//! Terminal JSONL parsers for Codex, Antigravity (`agy`), and Claude Code.

use serde_json::{Map, Value};

use super::agy_transcript::{
    AgyDirs, read_agy_conversation_thinking, read_agy_final_reply, read_conversation,
};
use super::telemetry::{ObservedRateLimitSignal, UsageReceiptAccumulator, observe_rate_limit_json};
use super::{
    CliParsedOutput, ReasoningLog, ReplyLimitExceeded, extract_diagnostic_str,
    extract_reasoning_summary, json_objects, string_field,
};
use crate::types::{
    CliEventMetadata, MAX_CLI_EVENTS, MAX_CLI_REPLY_CHARS, MAX_CLI_SUMMARY_CHARS,
    truncate_prefix_chars,
};

fn record_event(
    events: &mut Vec<CliEventMetadata>,
    event_type: &str,
    item_type: Option<&str>,
    status: Option<&str>,
) {
    if events.len() < MAX_CLI_EVENTS {
        events.push(CliEventMetadata {
            sequence: u64::try_from(events.len() + 1).unwrap_or(u64::MAX),
            event_type: truncate_prefix_chars(event_type, 120),
            item_type: item_type.map(|text| truncate_prefix_chars(text, 120)),
            status: status.map(|text| truncate_prefix_chars(text, 80)),
        });
    }
}

fn bounded_reply(reply: Option<String>) -> Result<Option<String>, ReplyLimitExceeded> {
    match reply {
        Some(text) if text.chars().nth(MAX_CLI_REPLY_CHARS).is_some() => Err(ReplyLimitExceeded),
        reply => Ok(reply),
    }
}

/// Extract non-empty `codex` final reply, reasoning summary, usage receipt,
/// rate-limit detail, and event metadata.
pub(crate) fn parse_codex_output(stdout: &[u8]) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    let mut replies = Vec::new();
    let mut updated_reply: Option<String> = None;
    let mut reasoning = ReasoningLog::default();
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

        let status = event.get("status").and_then(Value::as_str);
        record_event(&mut events, event_type, item_type, status);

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
            reasoning.push(&thought.unwrap_or_default());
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

    Ok(CliParsedOutput {
        reply: bounded_reply(reply)?,
        reasoning_summary: reasoning.summary(),
        events,
        diagnostic,
        has_error_event,
        print_timeout: false,
        terminal_success,
        rate_limit: rate_limit_signal.detail,
        rate_limit_kind: rate_limit_signal.kind,
        usage_receipt: usage.finish(),
        provider_session_id,
    })
}

#[derive(Default)]
struct AgyParseState {
    /// `step_index` of this turn's input; every step of this turn comes after it.
    input_step: Option<u64>,
    reply: Option<String>,
    step_reply: Option<String>,
    delta_reply: String,
    reasoning: ReasoningLog,
    conversation_id: Option<String>,
    diagnostic: Option<String>,
    events: Vec<CliEventMetadata>,
    has_error_event: bool,
    print_timeout: bool,
    terminal_success: bool,
    rate_limit_signal: ObservedRateLimitSignal,
    usage: UsageReceiptAccumulator,
}

/// Keep the `step_index` of the input a `user_input` step announces; without a usable index
/// nothing proves which steps are this turn's.
pub(super) fn note_agy_input_step(
    input_step: &mut Option<u64>,
    event_type: &str,
    step_update: &Map<String, Value>,
) {
    let step_type = step_update.get("step_type").and_then(Value::as_str);
    if event_type == "step_update" && step_type == Some("user_input") {
        *input_step = step_update.get("step_index").and_then(Value::as_u64);
    }
}

impl AgyParseState {
    /// `recovering`: Runner stopped the turn and looks for a reply that was already final.
    fn fold_event(&mut self, event: &Map<String, Value>, recovering: bool) {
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

        record_event(&mut self.events, &event_type, step_type, event_status);

        if matches!(event_type.as_str(), "error" | "turn.failed") {
            self.has_error_event = true;
            self.diagnostic = extract_diagnostic_str(event).or_else(|| self.diagnostic.take());
            self.rate_limit_signal.merge(observe_rate_limit_json(event));
        }
        if event_type == "step_update" && step_type == Some("thinking") {
            self.reasoning
                .push(&extract_reasoning_summary(step_update, true).unwrap_or_default());
        }
        note_agy_input_step(&mut self.input_step, &event_type, step_update);
        if event_type == "step_update" && step_type == Some("agent_response") {
            self.step_reply = string_field(step_update, &["response", "text", "content"])
                .or_else(|| self.step_reply.take());
            if let Some(delta) = step_update.get("text_delta").and_then(Value::as_str) {
                self.delta_reply.push_str(delta);
            }
        }
        if event_type == "result" {
            self.fold_result_event(event, result_obj, recovering);
        }
    }

    fn fold_result_event(
        &mut self,
        event: &Map<String, Value>,
        result_obj: &Map<String, Value>,
        recovering: bool,
    ) {
        let finished_reasons = [result_obj, event].map(|obj| {
            string_field(obj, &["finished_reason"])
                .unwrap_or_default()
                .to_ascii_lowercase()
        });
        // These only report the cut, by Runner or by the CLI's own limit; the transcript decides.
        if recovering
            && finished_reasons
                .iter()
                .any(|reason| matches!(reason.as_str(), "interrupted" | "print_timeout"))
        {
            return;
        }
        self.reply = string_field(result_obj, &["response"]).or_else(|| self.reply.take());
        self.reasoning
            .push(&extract_reasoning_summary(result_obj, false).unwrap_or_default());
        let result_status = string_field(result_obj, &["status"])
            .unwrap_or_default()
            .to_ascii_lowercase();
        // The reasons `agy` gives for cutting an answer off; any other one is a normal end.
        self.print_timeout |= finished_reasons
            .iter()
            .any(|reason| reason == "print_timeout");
        let cut_off = finished_reasons
            .iter()
            .find(|reason| matches!(reason.as_str(), "print_timeout" | "interrupted" | "error"))
            .map(|reason| format!("agy cut the answer off: {reason}"));
        if cut_off.is_none()
            && let Some(reason) = finished_reasons.iter().find(|reason| !reason.is_empty())
        {
            let finished_reason = truncate_prefix_chars(reason, 80);
            tracing::warn!(
                ?finished_reason,
                "agy result has an unknown finished_reason; treating it as a normal end"
            );
        }
        let error_text = extract_diagnostic_str(result_obj);
        if error_text.is_some()
            || cut_off.is_some()
            || matches!(
                result_status.as_str(),
                "failed" | "error" | "cancelled" | "incomplete"
            )
        {
            self.has_error_event = true;
            self.diagnostic = error_text.or_else(|| self.diagnostic.take()).or(cut_off);
            self.rate_limit_signal.merge(observe_rate_limit_json(event));
        } else if self.reply.is_some()
            || (result_status == "success"
                && (self.step_reply.is_some() || !self.delta_reply.is_empty()))
        {
            self.terminal_success = true;
        } else if let Some(note) = denied_actions_diagnostic(result_obj) {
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
pub(crate) async fn parse_agy_output(
    stdout: &[u8],
    dirs: &AgyDirs,
) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    parse_agy_output_inner(stdout, dirs, false).await
}

/// Extract `agy` output after timeout or idle interruption. Without a successful `result`,
/// stdout text may be interim, so the reply is the terminal `PLANNER_RESPONSE.content` of
/// `transcript_full.jsonl`. It counts only after the input step this turn's stdout announced: a
/// resumed conversation still ends with the previous turn's reply until the new one is recorded.
///
/// # Errors
/// Returns [`ReplyLimitExceeded`] if the recovered assistant reply exceeds
/// [`MAX_CLI_REPLY_CHARS`].
pub(crate) async fn parse_agy_recovery_output(
    stdout: &[u8],
    dirs: &AgyDirs,
) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    parse_agy_output_inner(stdout, dirs, true).await
}

async fn parse_agy_output_inner(
    stdout: &[u8],
    dirs: &AgyDirs,
    recovering: bool,
) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    let mut state = AgyParseState::default();
    for event in json_objects(stdout) {
        state.fold_event(&event, recovering);
    }
    let conversation_id = state.conversation_id.as_deref();

    if state.reasoning.is_empty() {
        let thoughts = read_conversation(conversation_id, dirs, |id, dirs| {
            read_agy_conversation_thinking(id, 0, dirs).0
        });
        for thought in thoughts.await.unwrap_or_default() {
            state.reasoning.push(&thought);
        }
    }

    let reply = if !recovering || state.terminal_success {
        let delta_reply = Some(state.delta_reply).filter(|text| !text.trim().is_empty());
        state.reply.or(state.step_reply).or(delta_reply)
    } else {
        read_agy_final_reply(conversation_id, state.input_step, dirs).await
    };

    Ok(CliParsedOutput {
        reply: bounded_reply(reply)?,
        reasoning_summary: state.reasoning.summary(),
        events: state.events,
        diagnostic: state.diagnostic,
        has_error_event: state.has_error_event,
        print_timeout: state.print_timeout,
        terminal_success: state.terminal_success,
        rate_limit: state.rate_limit_signal.detail,
        rate_limit_kind: state.rate_limit_signal.kind,
        usage_receipt: state
            .usage
            .finish_for_agy(conversation_id, crate::discovery::epoch_ms()),
        provider_session_id: state.conversation_id,
    })
}

fn denied_actions_diagnostic(result_obj: &Map<String, Value>) -> Option<String> {
    let raw = result_obj.get("denied_actions")?.as_array()?;
    let names: Vec<String> = raw
        .iter()
        .filter_map(Value::as_object)
        .take(4)
        .map(|entry| {
            string_field(entry, &["display_name", "action"]).unwrap_or_else(|| "tool".to_owned())
        })
        .collect();
    (!names.is_empty()).then(|| format!("denied_actions: {}", names.join(", ")))
}

#[derive(Default)]
struct ClaudeParseState {
    final_result: Option<String>,
    assistant_texts: Vec<String>,
    reasoning: ReasoningLog,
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
                (event_type == "assistant")
                    .then(|| primary_claude_assistant_block_type(event))
                    .flatten()
            });
            record_event(
                &mut self.events,
                event_type,
                item_type.as_deref(),
                claude_event_status(event, subtype).as_deref(),
            );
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
        for block in claude_content_blocks(event) {
            match block.get("type").and_then(Value::as_str) {
                Some("thinking") => {
                    let thought = string_field(block, &["thinking", "text"]).unwrap_or_default();
                    self.reasoning
                        .push(&truncate_prefix_chars(&thought, MAX_CLI_SUMMARY_CHARS));
                }
                Some("text") => {
                    self.assistant_texts.extend(string_field(block, &["text"]));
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
pub(crate) fn parse_claude_output(stdout: &[u8]) -> Result<CliParsedOutput, ReplyLimitExceeded> {
    let mut state = ClaudeParseState::default();
    for event in json_objects(stdout) {
        state.fold_event(&event);
    }

    let reply = state.final_result.or_else(|| {
        (state.terminal_success && !state.assistant_texts.is_empty())
            .then(|| state.assistant_texts.join("\n\n"))
    });
    let rejected_without_success =
        !state.terminal_success && state.rate_limit_signal.kind.is_some();
    let has_error_event = state.has_error_event || rejected_without_success;

    Ok(CliParsedOutput {
        reply: bounded_reply(reply)?,
        reasoning_summary: state.reasoning.summary(),
        events: state.events,
        diagnostic: state.diagnostic,
        has_error_event,
        print_timeout: false,
        terminal_success: state.terminal_success,
        rate_limit: state.rate_limit_signal.detail,
        rate_limit_kind: state.rate_limit_signal.kind,
        usage_receipt: state.usage.finish(),
        provider_session_id: state.session_id,
    })
}

pub(super) fn claude_content_blocks(
    event: &Map<String, Value>,
) -> impl Iterator<Item = &Map<String, Value>> {
    event
        .get("message")
        .and_then(|message| message.get("content"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
}

/// Name the most telling block of an assistant event: tool call, then text, then thinking.
fn primary_claude_assistant_block_type(event: &Map<String, Value>) -> Option<String> {
    let mut fallback = None;
    for block in claude_content_blocks(event) {
        match block.get("type").and_then(Value::as_str) {
            Some("tool_use") => {
                return string_field(block, &["name"]).or_else(|| Some("tool_use".to_owned()));
            }
            Some("text") if string_field(block, &["text"]).is_some() => fallback = Some("text"),
            Some("thinking") => fallback = fallback.or(Some("thinking")),
            _ => {}
        }
    }
    fallback.map(str::to_owned)
}

fn claude_event_status(event: &Map<String, Value>, subtype: Option<&str>) -> Option<String> {
    string_field(event, &["status"])
        .or_else(|| {
            let info = event.get("rate_limit_info")?.as_object()?;
            string_field(info, &["status"])
        })
        .or_else(|| subtype.map(str::to_owned))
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
    (!parts.is_empty()).then(|| parts.join("; "))
}
