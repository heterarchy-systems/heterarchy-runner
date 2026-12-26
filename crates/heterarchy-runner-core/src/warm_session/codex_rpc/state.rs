//! Codex `app-server` turn reducer state, rate-limit snapshots, and token/context tracking.

use serde::Deserialize;
use serde_json::{Map, Value};
use tokio::sync::mpsc;

use super::extract_rpc_error_message;
use crate::discovery::epoch_ms;
use crate::parser::ObservedRateLimitKind;
use crate::process::StreamOutboundEvent;
use crate::quota::codex_quota_window_from_protocol;
use crate::types::{
    CliActionKind, CliEventMetadata, CliExecutionUsageReceipt, CliLiveEvent, CliRateLimitDetail,
    CodexContextUsage, CodexQuotaUpdate, MAX_CLI_EVENTS, MAX_CLI_SUMMARY_CHARS,
    MAX_STREAM_TEXT_PREVIEW_CHARS, truncate_prefix_chars,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountRateLimitsResponse {
    rate_limits: AccountRateLimitsSnapshot,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountRateLimitsUpdatedNotification {
    rate_limits: AccountRateLimitsSnapshot,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountRateLimitsSnapshot {
    limit_id: Option<String>,
    primary: Option<ProtocolRateLimitWindow>,
    secondary: Option<ProtocolRateLimitWindow>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtocolRateLimitWindow {
    used_percent: i32,
    window_duration_mins: Option<i64>,
    resets_at: Option<i64>,
}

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

pub(super) fn account_rate_limits_update(
    response: &Map<String, Value>,
) -> Option<CodexQuotaUpdate> {
    if extract_rpc_error_message(response).is_some() {
        return None;
    }
    let result = response.get("result")?.clone();
    let parsed = serde_json::from_value::<AccountRateLimitsResponse>(result).ok()?;
    rate_limits_to_update(parsed.rate_limits, true)
}

fn rate_limits_to_update(
    snapshot: AccountRateLimitsSnapshot,
    clear_previous: bool,
) -> Option<CodexQuotaUpdate> {
    if snapshot
        .limit_id
        .as_deref()
        .is_some_and(|limit_id| limit_id != "codex")
    {
        return None;
    }
    let update = CodexQuotaUpdate {
        clear_previous,
        primary: snapshot.primary.and_then(|window| {
            codex_quota_window_from_protocol(
                window.used_percent,
                window.window_duration_mins,
                window.resets_at,
            )
        }),
        secondary: snapshot.secondary.and_then(|window| {
            codex_quota_window_from_protocol(
                window.used_percent,
                window.window_duration_mins,
                window.resets_at,
            )
        }),
        observed_at_ms: epoch_ms(),
    };
    (clear_previous || update.primary.is_some() || update.secondary.is_some()).then_some(update)
}

pub(super) fn notification_quota_update(params: &Map<String, Value>) -> Option<CodexQuotaUpdate> {
    let parsed = serde_json::from_value::<AccountRateLimitsUpdatedNotification>(Value::Object(
        params.clone(),
    ))
    .ok()?;
    rate_limits_to_update(parsed.rate_limits, false)
}

pub(super) fn merge_codex_quota_update(
    target: &mut Option<CodexQuotaUpdate>,
    update: CodexQuotaUpdate,
) {
    let current = target.get_or_insert_with(CodexQuotaUpdate::default);
    if update.clear_previous {
        current.primary = None;
        current.secondary = None;
        current.clear_previous = true;
    }
    if update.primary.is_some() {
        current.primary = update.primary;
    }
    if update.secondary.is_some() {
        current.secondary = update.secondary;
    }
    current.observed_at_ms = current.observed_at_ms.max(update.observed_at_ms);
}

#[derive(Default)]
pub(super) struct CodexTurnState {
    pub(super) completed_replies: Vec<String>,
    pub(super) delta_reply: String,
    summary_parts: Vec<String>,
    delta_reasoning: String,
    pub(super) events: Vec<CliEventMetadata>,
    pub(super) diagnostic: Option<String>,
    pub(super) has_error: bool,
    pub(super) terminal_success: bool,
    pub(super) turn_finished: bool,
    pub(super) rate_limit_kind: Option<ObservedRateLimitKind>,
    pub(super) rate_limit_detail: Option<CliRateLimitDetail>,
    pub(super) usage: CliExecutionUsageReceipt,
    active_thread_id: Option<String>,
    active_turn_id: Option<String>,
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

    pub(super) fn current_reasoning_summary(&self) -> Option<String> {
        let mut combined = self.summary_parts.clone();
        if !self.delta_reasoning.trim().is_empty() {
            combined.push(self.delta_reasoning.trim().to_owned());
        }
        (!combined.is_empty())
            .then(|| truncate_prefix_chars(&combined.join("\n"), MAX_CLI_SUMMARY_CHARS))
    }

    pub(super) fn fold_notification(
        &mut self,
        method: &str,
        params: &Map<String, Value>,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    ) {
        match method {
            "turn/started" => {
                self.active_thread_id = params
                    .get("threadId")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                self.active_turn_id = params
                    .get("turn")
                    .and_then(Value::as_object)
                    .and_then(|turn| turn.get("id"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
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
            "account/rateLimits/updated" => {
                if let Some(update) = notification_quota_update(params) {
                    merge_codex_quota_update(&mut self.usage.codex_quota_update, update);
                }
            }
            "account/updated" => merge_codex_quota_update(
                &mut self.usage.codex_quota_update,
                CodexQuotaUpdate {
                    clear_previous: true,
                    observed_at_ms: epoch_ms(),
                    ..CodexQuotaUpdate::default()
                },
            ),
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
        let Ok(notification) = serde_json::from_value::<ThreadTokenUsageUpdatedNotification>(
            Value::Object(params.clone()),
        ) else {
            return;
        };
        if self.active_thread_id.as_deref() != Some(notification.thread_id.as_str())
            || self.active_turn_id.as_deref() != Some(notification.turn_id.as_str())
        {
            return;
        }
        let Some(model_context_window) = notification
            .token_usage
            .model_context_window
            .filter(|window| *window > 0)
        else {
            return;
        };
        self.usage.context_usage = Some(CodexContextUsage {
            thread_id: notification.thread_id,
            turn_id: notification.turn_id,
            last_total_tokens: notification.token_usage.last.total_tokens,
            model_context_window,
            observed_at_ms: epoch_ms(),
        });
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
        match obj
            .get("codexErrorInfo")
            .and_then(Value::as_str)
            .unwrap_or_default()
        {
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::CodexTurnState;

    #[test]
    fn context_usage_requires_matching_thread_turn_and_model_window()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut state = CodexTurnState::default();
        let started = serde_json::from_value(json!({
            "threadId": "thread-1",
            "turn": {"id": "turn-1"}
        }))?;
        state.fold_notification("turn/started", &started, None);

        let non_primary_limit = serde_json::from_value(json!({
            "rateLimits": {
                "limitId": "other",
                "primary": {
                    "usedPercent": 99,
                    "windowDurationMins": 60,
                    "resetsAt": 1_900_000_000
                }
            }
        }))?;
        state.fold_notification("account/rateLimits/updated", &non_primary_limit, None);
        assert!(state.usage.codex_quota_update.is_none());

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
            let map = serde_json::from_value(invalid)?;
            state.fold_notification("thread/tokenUsage/updated", &map, None);
            assert!(state.usage.context_usage.is_none());
        }

        let valid = serde_json::from_value(json!({
            "threadId": "thread-1",
            "turnId": "turn-1",
            "tokenUsage": {
                "last": {"totalTokens": 150},
                "total": {"totalTokens": 300},
                "modelContextWindow": 8192
            }
        }))?;
        state.fold_notification("thread/tokenUsage/updated", &valid, None);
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
