//! Codex `app-server` turn reducer: replies, reasoning, usage, and terminal status.

use serde::Deserialize;
use serde_json::Value;

use crate::discovery::epoch_ms;
use crate::parser::ObservedRateLimitKind;
use crate::process::LiveFeed;
use crate::types::{
    CliActionKind, CliEventMetadata, CliExecutionUsageReceipt, CliLiveEvent, CodexContextUsage,
    MAX_CLI_EVENTS, MAX_CLI_SUMMARY_CHARS, MAX_STREAM_TEXT_PREVIEW_CHARS, truncate_prefix_chars,
};

/// Any char is at most 4 bytes, so text past this can never reach the truncated summary.
const MAX_REASONING_BYTES: usize = 4 * MAX_CLI_SUMMARY_CHARS;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ThreadTokenUsageUpdatedNotification {
    thread_id: String,
    turn_id: String,
    token_usage: ThreadTokenUsage,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ThreadTokenUsage {
    last: TokenUsageBreakdown,
    model_context_window: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenUsageBreakdown {
    total_tokens: u64,
}

#[derive(Default)]
pub(super) struct CodexTurnState {
    completed_replies: Vec<String>,
    delta_reply: String,
    summary: String,
    delta_reasoning: String,
    pub(super) events: Vec<CliEventMetadata>,
    pub(super) diagnostic: Option<String>,
    pub(super) has_error: bool,
    pub(super) terminal_success: bool,
    pub(super) turn_finished: bool,
    pub(super) rate_limit_kind: Option<ObservedRateLimitKind>,
    pub(super) usage: CliExecutionUsageReceipt,
    active_thread_id: Option<String>,
    active_turn_id: Option<String>,
}

impl CodexTurnState {
    /// Completed messages, or the streamed text when none was completed.
    pub(super) fn reply(&self) -> Option<String> {
        if !self.completed_replies.is_empty() {
            return Some(self.completed_replies.join("\n\n"));
        }
        let streamed = self.delta_reply.trim();
        (!streamed.is_empty()).then(|| streamed.to_owned())
    }

    pub(super) fn reasoning_summary(&self) -> Option<String> {
        let parts: Vec<&str> = [self.summary.as_str(), self.delta_reasoning.trim()]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect();
        (!parts.is_empty()).then(|| truncate_prefix_chars(&parts.join("\n"), MAX_CLI_SUMMARY_CHARS))
    }

    fn push_summary(&mut self, part: &str) {
        let part = part.trim();
        if part.is_empty() || self.summary.len() > MAX_REASONING_BYTES {
            return;
        }
        if !self.summary.is_empty() {
            self.summary.push('\n');
        }
        self.summary.push_str(part);
    }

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
        &self,
        feed: &mut LiveFeed<'_>,
        (event_type, item_type, status): (&str, Option<&str>, Option<&str>),
        (action_kind, action_label): (CliActionKind, &str),
        text_preview: Option<&str>,
    ) {
        feed.emit(|sequence| CliLiveEvent {
            sequence,
            event_type: event_type.to_owned(),
            item_type: item_type.map(|s| truncate_prefix_chars(s, 120)),
            status: status.map(|s| truncate_prefix_chars(s, 80)),
            action_kind,
            action_label: action_label.to_owned(),
            detail: None,
            reasoning_summary: self.reasoning_summary(),
            text_preview: text_preview
                .map(|text| truncate_prefix_chars(text, MAX_STREAM_TEXT_PREVIEW_CHARS)),
        });
    }

    pub(super) fn fold_notification(
        &mut self,
        method: &str,
        params: &Value,
        feed: &mut LiveFeed<'_>,
    ) {
        match method {
            "turn/started" => {
                self.active_thread_id = str_at(params, "/threadId").map(str::to_owned);
                self.active_turn_id = str_at(params, "/turn/id").map(str::to_owned);
                self.record_event("turn.started", None, None);
                self.emit_live(
                    feed,
                    ("turn.started", None, None),
                    (CliActionKind::Lifecycle, "CLI 실행 시작"),
                    None,
                );
            }
            "item/agentMessage/delta" => {
                if let Some(delta) = str_at(params, "/delta") {
                    self.delta_reply.push_str(delta);
                    let item_type = Some("agent_message");
                    self.emit_live(
                        feed,
                        ("item.updated", item_type, None),
                        item_action(item_type),
                        Some(&self.delta_reply),
                    );
                }
            }
            "item/reasoning/summaryTextDelta" | "item/reasoning/textDelta" => {
                if let Some(delta) = str_at(params, "/delta") {
                    if self.delta_reasoning.len() <= MAX_REASONING_BYTES {
                        self.delta_reasoning.push_str(delta);
                    }
                    let item_type = Some("reasoning");
                    self.emit_live(
                        feed,
                        ("item.updated", item_type, None),
                        item_action(item_type),
                        None,
                    );
                }
            }
            "item/started" => {
                let item_type = str_at(params, "/item/type");
                let status = Some("in_progress");
                self.record_event("item.started", item_type, status);
                self.emit_live(
                    feed,
                    ("item.started", item_type, status),
                    item_action(item_type),
                    None,
                );
            }
            "item/completed" => {
                if let Some(item) = params.get("item").filter(|item| item.is_object()) {
                    self.fold_item_completed(item, feed);
                }
            }
            "thread/tokenUsage/updated" => self.fold_token_usage(params),
            "error" => {
                self.has_error = true;
                self.record_event("error", None, Some("error"));
                self.fold_error(params);
            }
            "turn/completed" => self.fold_turn_completed(params, feed),
            _ => {}
        }
    }

    fn fold_item_completed(&mut self, item: &Value, feed: &mut LiveFeed<'_>) {
        let item_type = str_at(item, "/type");
        let status = Some("completed");
        self.record_event("item.completed", item_type, status);
        match item_type {
            Some("agentMessage" | "agent_message") => {
                if let Some(text) = agent_message_text(item) {
                    self.completed_replies.push(text.to_owned());
                    self.emit_live(
                        feed,
                        ("item.completed", Some("agent_message"), status),
                        item_action(item_type),
                        Some(text),
                    );
                }
            }
            Some("reasoning") => match item.get("summary") {
                Some(Value::Array(parts)) => {
                    for part in parts.iter().filter_map(Value::as_str) {
                        self.push_summary(part);
                    }
                }
                Some(Value::String(text)) => self.push_summary(text),
                _ => {}
            },
            Some(
                "commandExecution" | "mcpToolCall" | "fileChange" | "webSearch" | "dynamicToolCall",
            ) => {
                self.usage.tool_call_count = self.usage.tool_call_count.saturating_add(1);
                self.emit_live(
                    feed,
                    ("item.completed", item_type, status),
                    item_action(item_type),
                    None,
                );
            }
            _ => {}
        }
    }

    fn fold_token_usage(&mut self, params: &Value) {
        let Some(breakdown) = ["/tokenUsage/last", "/tokenUsage/total"]
            .iter()
            .find_map(|path| params.pointer(path).filter(|usage| usage.is_object()))
        else {
            return;
        };
        let usage = &mut self.usage;
        for (field, target) in [
            ("inputTokens", &mut usage.input_tokens),
            ("cachedInputTokens", &mut usage.cached_input_tokens),
            ("outputTokens", &mut usage.output_tokens),
            ("reasoningOutputTokens", &mut usage.reasoning_tokens),
        ] {
            *target = breakdown.get(field).and_then(Value::as_u64).or(*target);
        }

        let Ok(notification) = ThreadTokenUsageUpdatedNotification::deserialize(params) else {
            return;
        };
        let model_context_window = notification.token_usage.model_context_window.unwrap_or(0);
        if model_context_window == 0
            || self.active_thread_id.as_ref() != Some(&notification.thread_id)
            || self.active_turn_id.as_ref() != Some(&notification.turn_id)
        {
            return;
        }
        self.usage.context_usage = Some(CodexContextUsage {
            thread_id: notification.thread_id,
            turn_id: notification.turn_id,
            last_total_tokens: notification.token_usage.last.total_tokens,
            model_context_window,
            observed_at_ms: epoch_ms(),
        });
    }

    fn fold_turn_completed(&mut self, params: &Value, feed: &mut LiveFeed<'_>) {
        self.turn_finished = true;
        let status = str_at(params, "/turn/status").unwrap_or("completed");
        self.record_event("turn.completed", None, Some(status));
        if self.completed_replies.is_empty()
            && let Some(items) = params.pointer("/turn/items").and_then(Value::as_array)
        {
            self.completed_replies.extend(
                items
                    .iter()
                    .filter(|item| {
                        matches!(
                            str_at(item, "/type"),
                            Some("agentMessage" | "agent_message")
                        )
                    })
                    .filter_map(agent_message_text)
                    .map(str::to_owned),
            );
        }
        if matches!(status, "failed" | "interrupted" | "error") {
            self.has_error = true;
            if let Some(error) = params.pointer("/turn/error") {
                self.fold_error(error);
            }
        } else {
            self.terminal_success = true;
        }
        self.emit_live(
            feed,
            ("turn.completed", None, Some(status)),
            (CliActionKind::Lifecycle, "발언 완료"),
            None,
        );
    }

    fn fold_error(&mut self, error: &Value) {
        if let Some(message) = ["/message", "/error/message", "/additionalDetails"]
            .iter()
            .find_map(|path| str_at(error, path))
        {
            self.diagnostic = Some(message.to_owned());
        }
        match str_at(error, "/codexErrorInfo") {
            Some("rateLimitExceeded") => {
                self.rate_limit_kind = Some(ObservedRateLimitKind::RateLimited);
            }
            Some("usageLimitExceeded" | "sessionBudgetExceeded") => {
                self.rate_limit_kind = Some(ObservedRateLimitKind::QuotaExhausted);
            }
            _ => {}
        }
    }
}

fn str_at<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

fn agent_message_text(item: &Value) -> Option<&str> {
    str_at(item, "/text")
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

fn item_action(item_type: Option<&str>) -> (CliActionKind, &'static str) {
    match item_type {
        Some("agentMessage" | "agent_message") => (CliActionKind::Writing, "발언 작성 중"),
        Some("reasoning") => (CliActionKind::Thinking, "추론 정리 중"),
        Some("webSearch") => (CliActionKind::Search, "웹 검색 중"),
        Some("commandExecution" | "fileChange") => (CliActionKind::Files, "프로젝트 파일 확인 중"),
        Some("mcpToolCall" | "dynamicToolCall") => (CliActionKind::Tool, "외부 도구 호출 중"),
        _ => (CliActionKind::Lifecycle, "세션 진행 중"),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::CodexTurnState;
    use crate::parser::ProjectorProviderConfig;
    use crate::process::LiveFeed;

    #[test]
    fn context_usage_requires_matching_thread_turn_and_model_window()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut feed = LiveFeed::new(ProjectorProviderConfig::Codex, None);
        let mut state = CodexTurnState::default();
        let started = json!({"threadId": "thread-1", "turn": {"id": "turn-1"}});
        state.fold_notification("turn/started", &started, &mut feed);

        for invalid in [
            json!({
                "threadId": "thread-1",
                "turnId": "turn-1",
                "tokenUsage": {
                    "last": {"totalTokens": 150},
                    "total": {"totalTokens": 300}
                }
            }),
            json!({
                "threadId": "thread-other",
                "turnId": "turn-1",
                "tokenUsage": {
                    "last": {"totalTokens": 150},
                    "total": {"totalTokens": 300},
                    "modelContextWindow": 8192
                }
            }),
            json!({
                "threadId": "thread-1",
                "turnId": "turn-old",
                "tokenUsage": {
                    "last": {"totalTokens": 150},
                    "total": {"totalTokens": 300},
                    "modelContextWindow": 8192
                }
            }),
        ] {
            state.fold_notification("thread/tokenUsage/updated", &invalid, &mut feed);
            assert!(state.usage.context_usage.is_none());
        }

        let valid = json!({
            "threadId": "thread-1",
            "turnId": "turn-1",
            "tokenUsage": {
                "last": {"totalTokens": 150},
                "total": {"totalTokens": 300},
                "modelContextWindow": 8192
            }
        });
        state.fold_notification("thread/tokenUsage/updated", &valid, &mut feed);
        let usage = state
            .usage
            .context_usage
            .as_ref()
            .ok_or_else(|| std::io::Error::other("context usage was not recorded"))?;
        assert_eq!(usage.thread_id, "thread-1");
        assert_eq!(usage.turn_id, "turn-1");
        assert_eq!(usage.last_total_tokens, 150);
        assert_eq!(usage.model_context_window, 8192);
        Ok(())
    }
}
