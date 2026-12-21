//! Structured rate-limit / quota-exhaustion classification and execution usage
//! receipt extraction across Codex, Antigravity (`agy`), and Claude Code streams.

use std::collections::HashSet;

use serde_json::{Map, Value};

use crate::quota::parse_rfc3339_timestamp;
use crate::types::{
    CliErrorCode, CliExecutionUsageReceipt, CliRateLimitDetail, CodexContextUsage, ExecutionStatus,
    truncate_prefix_chars,
};

const MAX_WINDOW_KIND_CHARS: usize = 64;
const MAX_OBSERVED_MODEL_CHARS: usize = 128;
const MAX_RESET_TIMESTAMP_SEC: i64 = 253_402_300_799;
const MILLIS_EPOCH_THRESHOLD: i64 = 1_000_000_000_000;

const QUOTA_EXHAUSTED_MARKERS: [&str; 21] = [
    "usage_limit_reached",
    "usage limit",
    "quota_exhausted",
    "quota exhausted",
    "quota exceeded",
    "insufficient_quota",
    "out of quota",
    "no quota",
    "model quota",
    "credit balance",
    "billing hard limit",
    "spending limit",
    "weekly limit",
    "5-hour limit",
    "5 hour limit",
    "5h limit",
    "session limit",
    "daily limit",
    "plan limit",
    "hit your limit",
    "reached your limit",
];

const RATE_LIMIT_MARKERS: [&str; 12] = [
    "rate_limit_error",
    "rate_limit_exceeded",
    "rate limit",
    "rate-limit",
    "ratelimit",
    "too many requests",
    "retry-after",
    "retry after",
    "throttl",
    "overloaded_error",
    "529 overloaded",
    "resource_exhausted",
];

const QUOTA_EXHAUSTED_CODES: [&str; 7] = [
    "usage_limit_reached",
    "quota_exhausted",
    "quota_exceeded",
    "insufficient_quota",
    "billing_hard_limit_reached",
    "spending_limit_reached",
    "limit_reached",
];

const RATE_LIMIT_CODES: [&str; 6] = [
    "rate_limit_exceeded",
    "rate_limit_error",
    "rate_limited",
    "too_many_requests",
    "resource_exhausted",
    "overloaded_error",
];

/// Identify quota-exhaustion errors (usage/plan/credit/window exhaustion) from diagnostics.
#[must_use]
pub fn is_quota_exhausted_diagnostic(diagnostic: Option<&str>) -> bool {
    let Some(text) = diagnostic else {
        return false;
    };
    let lowered = text.to_ascii_lowercase();
    if QUOTA_EXHAUSTED_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker))
    {
        return true;
    }
    lowered.contains("limit reached")
        || lowered.contains("exceeded your current quota")
        || (lowered.contains("resource_exhausted") && lowered.contains("quota"))
}

/// Identify HTTP 429 or transient rate-limiting errors from diagnostics.
#[must_use]
pub fn is_rate_limited_diagnostic(diagnostic: Option<&str>) -> bool {
    let Some(text) = diagnostic else {
        return false;
    };
    let lowered = text.to_ascii_lowercase();
    RATE_LIMIT_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker))
        || contains_http_status_token(&lowered, "429")
}

/// Structured rate-limit vs quota-exhaustion classification from provider JSONL streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedRateLimitKind {
    RateLimited,
    QuotaExhausted,
}

/// Classify a CLI failure using both raw diagnostic text and any structured
/// rate-limit / quota signal parsed from provider JSONL streams.
#[must_use]
pub(crate) fn classify_failure_detailed(
    diagnostic: Option<&str>,
    structured_kind: Option<ObservedRateLimitKind>,
) -> (ExecutionStatus, CliErrorCode) {
    if super::is_auth_diagnostic(diagnostic) {
        return (ExecutionStatus::Unavailable, CliErrorCode::CliAuthRequired);
    }
    if structured_kind == Some(ObservedRateLimitKind::QuotaExhausted)
        || is_quota_exhausted_diagnostic(diagnostic)
    {
        return (
            ExecutionStatus::Unavailable,
            CliErrorCode::CliQuotaExhausted,
        );
    }
    if structured_kind == Some(ObservedRateLimitKind::RateLimited)
        || is_rate_limited_diagnostic(diagnostic)
    {
        return (ExecutionStatus::Unavailable, CliErrorCode::CliRateLimited);
    }
    if super::is_route_diagnostic(diagnostic) {
        return (ExecutionStatus::Failed, CliErrorCode::CliRouteUnavailable);
    }
    if super::is_timeout_diagnostic(diagnostic) {
        return (ExecutionStatus::Failed, CliErrorCode::CliTimeout);
    }
    (ExecutionStatus::Failed, CliErrorCode::CliFailed)
}

/// Classify a CLI failure and resolve any accompanying rate-limit detail from
/// structured stream signals plus raw diagnostic text fallback.
#[must_use]
pub(crate) fn resolve_cli_failure(
    raw_diagnostic: Option<&str>,
    structured_kind: Option<ObservedRateLimitKind>,
    parsed_rate_limit: Option<CliRateLimitDetail>,
) -> (ExecutionStatus, CliErrorCode, Option<CliRateLimitDetail>) {
    let (execution_status, error_code) = classify_failure_detailed(raw_diagnostic, structured_kind);
    let rate_limit = if matches!(
        error_code,
        CliErrorCode::CliRateLimited | CliErrorCode::CliQuotaExhausted
    ) {
        merge_rate_limit_details(
            parsed_rate_limit,
            extract_rate_limit_detail_from_text(raw_diagnostic),
        )
    } else {
        None
    };
    (execution_status, error_code, rate_limit)
}

/// Combine JSON-extracted rate-limit fields with textual fallback extracted
/// from stderr / diagnostic messages.
#[must_use]
pub fn merge_rate_limit_details(
    primary: Option<CliRateLimitDetail>,
    fallback: Option<CliRateLimitDetail>,
) -> Option<CliRateLimitDetail> {
    match (primary, fallback) {
        (None, None) => None,
        (Some(p), None) => (!p.is_empty()).then_some(p),
        (None, Some(f)) => (!f.is_empty()).then_some(f),
        (Some(p), Some(f)) => {
            let merged = CliRateLimitDetail {
                retry_after_sec: p.retry_after_sec.or(f.retry_after_sec),
                resets_at_sec: p.resets_at_sec.or(f.resets_at_sec),
                window_kind: p.window_kind.or(f.window_kind),
            };
            (!merged.is_empty()).then_some(merged)
        }
    }
}

/// Structured rate-limit signal observed from one JSONL event object.
#[derive(Debug, Clone, Default)]
pub(super) struct ObservedRateLimitSignal {
    pub(super) detail: Option<CliRateLimitDetail>,
    pub(super) kind: Option<ObservedRateLimitKind>,
}

impl ObservedRateLimitSignal {
    pub(super) fn merge(&mut self, other: Self) {
        self.detail = merge_rate_limit_details(other.detail, self.detail.take());
        self.kind = match (self.kind, other.kind) {
            (Some(ObservedRateLimitKind::QuotaExhausted), _)
            | (_, Some(ObservedRateLimitKind::QuotaExhausted)) => {
                Some(ObservedRateLimitKind::QuotaExhausted)
            }
            (Some(ObservedRateLimitKind::RateLimited), _)
            | (_, Some(ObservedRateLimitKind::RateLimited)) => {
                Some(ObservedRateLimitKind::RateLimited)
            }
            (None, None) => None,
        };
    }

    fn set_kind(&mut self, next: ObservedRateLimitKind) {
        if self.kind != Some(ObservedRateLimitKind::QuotaExhausted) {
            self.kind = Some(next);
        }
    }
}

/// Extract structured rate-limit / quota signal from a Codex, AGY, or Claude JSON object.
pub(super) fn observe_rate_limit_json(obj: &Map<String, Value>) -> ObservedRateLimitSignal {
    let mut signal = ObservedRateLimitSignal::default();

    // Claude `rate_limit_event` carries `rate_limit_info`.
    if let Some(info) = obj.get("rate_limit_info").and_then(Value::as_object) {
        let status = super::string_field(info, &["status"]).unwrap_or_default();
        let overage_status =
            super::string_field(info, &["overageStatus", "overage_status"]).unwrap_or_default();
        let rejected = status.eq_ignore_ascii_case("rejected")
            || overage_status.eq_ignore_ascii_case("rejected");
        if rejected {
            let detail = extract_rate_limit_fields(info);
            let is_quota_window = detail
                .as_ref()
                .and_then(|d| d.window_kind.as_deref())
                .is_some_and(is_quota_window_kind);
            if is_quota_window || overage_status.eq_ignore_ascii_case("rejected") {
                signal.set_kind(ObservedRateLimitKind::QuotaExhausted);
            } else {
                signal.set_kind(ObservedRateLimitKind::RateLimited);
            }
            signal.detail = merge_rate_limit_details(detail, signal.detail);
        }
        return signal;
    }

    let nested_error = obj.get("error").and_then(Value::as_object);
    let nested_result = obj.get("result").and_then(Value::as_object);
    let nested_details = obj
        .get("details")
        .and_then(Value::as_object)
        .or_else(|| nested_error.and_then(|e| e.get("details").and_then(Value::as_object)));

    for candidate in [Some(obj), nested_error, nested_result, nested_details]
        .into_iter()
        .flatten()
    {
        if let Some(code) = super::string_field(candidate, &["code", "error_code", "type"]) {
            let lowered = code.to_ascii_lowercase();
            if QUOTA_EXHAUSTED_CODES.iter().any(|c| lowered == *c) {
                signal.set_kind(ObservedRateLimitKind::QuotaExhausted);
            } else if RATE_LIMIT_CODES.iter().any(|c| lowered == *c) {
                signal.set_kind(ObservedRateLimitKind::RateLimited);
            }
        }
        if candidate
            .get("status_code")
            .or_else(|| candidate.get("http_status"))
            .and_then(Value::as_u64)
            == Some(429)
        {
            signal.set_kind(ObservedRateLimitKind::RateLimited);
        }
        let detail = extract_rate_limit_fields(candidate);
        signal.detail = merge_rate_limit_details(signal.detail, detail);
    }

    signal
}

/// Extract rate-limit timing and window metadata from raw diagnostic text.
#[must_use]
pub fn extract_rate_limit_detail_from_text(diagnostic: Option<&str>) -> Option<CliRateLimitDetail> {
    let text = diagnostic?.trim();
    if text.is_empty() {
        return None;
    }
    let detail = CliRateLimitDetail {
        retry_after_sec: parse_retry_after_from_text(text),
        resets_at_sec: parse_rfc3339_from_text(text),
        window_kind: infer_window_kind_from_text(text),
    };
    (!detail.is_empty()).then_some(detail)
}

fn extract_rate_limit_fields(obj: &Map<String, Value>) -> Option<CliRateLimitDetail> {
    let retry_after_sec = extract_u64_seconds(
        obj,
        &[
            "retry_after_sec",
            "retry_after_seconds",
            "retry_after",
            "retryAfter",
            "retryAfterSeconds",
            "resets_in_seconds",
            "resetsInSeconds",
        ],
    );
    let resets_at_sec = extract_reset_epoch_sec(
        obj,
        &[
            "resets_at_sec",
            "resets_at",
            "resetsAt",
            "reset_at",
            "resetAt",
            "reset_time",
            "resetTime",
        ],
    );
    let window_kind = super::string_field(
        obj,
        &[
            "window_kind",
            "quota_window_kind",
            "rateLimitType",
            "rate_limit_type",
            "quota_bucket",
            "bucket",
            "limit_type",
            "window",
        ],
    )
    .map(|raw| truncate_prefix_chars(&raw, MAX_WINDOW_KIND_CHARS));

    let detail = CliRateLimitDetail {
        retry_after_sec,
        resets_at_sec,
        window_kind,
    };
    (!detail.is_empty()).then_some(detail)
}

fn is_quota_window_kind(kind: &str) -> bool {
    let lowered = kind.to_ascii_lowercase();
    lowered.contains("five_hour")
        || lowered.contains("5h")
        || lowered.contains("seven_day")
        || lowered.contains("weekly")
        || lowered.contains("daily")
        || lowered.contains("monthly")
        || lowered.contains("session")
        || lowered.contains("overage")
        || lowered.contains("quota")
}

fn extract_u64_seconds(obj: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    for key in keys {
        let Some(val) = obj.get(*key) else {
            continue;
        };
        if let Some(secs) = value_as_u64_seconds(val) {
            return Some(secs);
        }
    }
    None
}

fn value_as_u64_seconds(val: &Value) -> Option<u64> {
    match val {
        Value::Number(num) => {
            if let Some(u) = num.as_u64() {
                return Some(u);
            }
            let f = num.as_f64()?;
            if f.is_finite() && f >= 0.0 {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let ceil = f.ceil() as u64;
                return Some(ceil);
            }
            None
        }
        Value::String(s) => s.trim().trim_end_matches('s').trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn extract_reset_epoch_sec(obj: &Map<String, Value>, keys: &[&str]) -> Option<i64> {
    for key in keys {
        let Some(val) = obj.get(*key) else {
            continue;
        };
        match val {
            Value::Number(num) => {
                if let Some(raw) = num.as_i64() {
                    let normalized = if raw >= MILLIS_EPOCH_THRESHOLD {
                        raw / 1_000
                    } else {
                        raw
                    };
                    if (1..=MAX_RESET_TIMESTAMP_SEC).contains(&normalized) {
                        return Some(normalized);
                    }
                }
            }
            Value::String(raw) => {
                let trimmed = raw.trim();
                if let Some(ts) = parse_rfc3339_timestamp(trimmed) {
                    return Some(ts);
                }
                if let Ok(parsed) = trimmed.parse::<i64>() {
                    let normalized = if parsed >= MILLIS_EPOCH_THRESHOLD {
                        parsed / 1_000
                    } else {
                        parsed
                    };
                    if (1..=MAX_RESET_TIMESTAMP_SEC).contains(&normalized) {
                        return Some(normalized);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn contains_http_status_token(lowered: &str, code: &str) -> bool {
    let bytes = lowered.as_bytes();
    let needle = code.as_bytes();
    let mut start = 0;
    while let Some(offset) = lowered[start..].find(code) {
        let idx = start + offset;
        let left_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let right_idx = idx + needle.len();
        let right_ok = right_idx == bytes.len() || !bytes[right_idx].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = idx + needle.len();
    }
    false
}

fn parse_retry_after_from_text(text: &str) -> Option<u64> {
    let lowered = text.to_ascii_lowercase();
    for marker in [
        "retry-after:",
        "retry-after ",
        "retry after ",
        "retry in ",
        "try again in ",
        "wait ",
    ] {
        if let Some(idx) = lowered.find(marker) {
            let tail = &lowered[idx + marker.len()..];
            if let Some(secs) = parse_duration_prefix_seconds(tail) {
                return Some(secs);
            }
        }
    }
    None
}

fn parse_duration_prefix_seconds(raw: &str) -> Option<u64> {
    let mut rest = raw.trim_start();
    let mut total: u64 = 0;
    let mut matched_any = false;

    for _ in 0..4 {
        let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 {
            break;
        }
        let amount = rest[..digits_len].parse::<u64>().ok()?;
        rest = rest[digits_len..].trim_start();
        let unit_len = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
        let unit = &rest[..unit_len];
        let seconds = match unit {
            "" | "s" | "sec" | "secs" | "second" | "seconds" => amount,
            "ms" | "msec" | "millisecond" | "milliseconds" => amount.div_ceil(1_000),
            "m" | "min" | "mins" | "minute" | "minutes" => amount.saturating_mul(60),
            "h" | "hr" | "hrs" | "hour" | "hours" => amount.saturating_mul(3_600),
            "d" | "day" | "days" => amount.saturating_mul(86_400),
            _ => {
                if matched_any {
                    break;
                }
                return None;
            }
        };
        total = total.saturating_add(seconds);
        matched_any = true;
        rest = rest[unit_len..].trim_start();
        if let Some(after_sep) = rest.strip_prefix("and ").or_else(|| rest.strip_prefix(',')) {
            rest = after_sep.trim_start();
        }
        if unit.is_empty() {
            break;
        }
    }

    matched_any.then_some(total)
}

fn parse_rfc3339_from_text(text: &str) -> Option<i64> {
    for raw_token in text.split_whitespace() {
        let cleaned = raw_token.trim_matches(|ch: char| {
            matches!(ch, '(' | ')' | '[' | ']' | '"' | '\'' | ',' | ';' | '.')
        });
        if cleaned.len() >= 20
            && cleaned.as_bytes().get(4) == Some(&b'-')
            && let Some(ts) = parse_rfc3339_timestamp(cleaned)
        {
            return Some(ts);
        }
    }
    None
}

fn infer_window_kind_from_text(text: &str) -> Option<String> {
    let lowered = text.to_ascii_lowercase();
    if lowered.contains("five_hour")
        || lowered.contains("5-hour")
        || lowered.contains("5 hour")
        || lowered.contains("5h ")
        || lowered.contains("-5h")
    {
        return Some("five_hour".to_owned());
    }
    if lowered.contains("seven_day")
        || lowered.contains("7-day")
        || lowered.contains("7 day")
        || lowered.contains("weekly")
    {
        return Some("weekly".to_owned());
    }
    if lowered.contains("daily") || lowered.contains("per day") {
        return Some("daily".to_owned());
    }
    if lowered.contains("session limit") || lowered.contains("current session") {
        return Some("session".to_owned());
    }
    if lowered.contains("tokens per minute") || lowered.contains("tpm") {
        return Some("tokens_per_minute".to_owned());
    }
    if lowered.contains("requests per minute") || lowered.contains("rpm") {
        return Some("requests_per_minute".to_owned());
    }
    None
}

#[derive(Debug, Clone, Default)]
struct TokenTotals {
    input: Option<u64>,
    cached_input: Option<u64>,
    output: Option<u64>,
    reasoning: Option<u64>,
    total: Option<u64>,
}

impl TokenTotals {
    fn is_empty(&self) -> bool {
        self.input.is_none()
            && self.cached_input.is_none()
            && self.output.is_none()
            && self.reasoning.is_none()
            && self.total.is_none()
    }

    fn accumulate(&mut self, next: &Self) {
        add_opt(&mut self.input, next.input);
        add_opt(&mut self.cached_input, next.cached_input);
        add_opt(&mut self.output, next.output);
        add_opt(&mut self.reasoning, next.reasoning);
        add_opt(&mut self.total, next.total);
    }

    fn fill_missing_from(&mut self, fallback: &Self) {
        if self.input.is_none() {
            self.input = fallback.input;
        }
        if self.cached_input.is_none() {
            self.cached_input = fallback.cached_input;
        }
        if self.output.is_none() {
            self.output = fallback.output;
        }
        if self.reasoning.is_none() {
            self.reasoning = fallback.reasoning;
        }
        if self.total.is_none() {
            self.total = fallback.total;
        }
    }

    fn effective_total(&self) -> Option<u64> {
        self.total
            .or_else(|| {
                self.input
                    .map(|input| input.saturating_add(self.output.unwrap_or(0)))
            })
            .filter(|total| *total > 0)
    }
}

fn add_opt(target: &mut Option<u64>, delta: Option<u64>) {
    if let Some(value) = delta {
        *target = Some(target.unwrap_or(0).saturating_add(value));
    }
}

/// Shared execution usage accumulator populated by Codex, AGY, and Claude parsers.
#[derive(Debug, Default)]
pub(super) struct UsageReceiptAccumulator {
    observed_model_id: Option<String>,
    authoritative_tokens: Option<TokenTotals>,
    accumulated_tokens: TokenTotals,
    seen_tool_keys: HashSet<String>,
    seen_message_ids: HashSet<String>,
    tool_call_count: u64,
    explicit_tool_call_count: Option<u64>,
    total_cost_usd: Option<f64>,
    observed_context_window: Option<u64>,
    last_step_total_tokens: Option<u64>,
    last_step_index: Option<i64>,
    result_total_tokens: Option<u64>,
    result_num_turns: Option<u64>,
}

impl UsageReceiptAccumulator {
    fn record_context_window(&mut self, obj: &Map<String, Value>) {
        if let Some(window) = extract_u64_field(
            obj,
            &[
                "model_context_window",
                "modelContextWindow",
                "context_window",
                "contextWindow",
            ],
        )
        .filter(|value| *value > 0)
        {
            self.observed_context_window = Some(window);
        }
    }
    pub(super) fn set_model_if_absent(&mut self, candidate: Option<String>) {
        if self.observed_model_id.is_none() {
            self.set_model(candidate);
        }
    }

    pub(super) fn set_model(&mut self, candidate: Option<String>) {
        if let Some(raw) = candidate {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                self.observed_model_id =
                    Some(truncate_prefix_chars(trimmed, MAX_OBSERVED_MODEL_CHARS));
            }
        }
    }

    pub(super) fn record_tool_call(&mut self, dedup_key: Option<&str>) {
        if let Some(key) = dedup_key
            && !key.is_empty()
            && !self.seen_tool_keys.insert(key.to_owned())
        {
            return;
        }
        self.tool_call_count = self.tool_call_count.saturating_add(1);
    }

    pub(super) fn record_explicit_tool_count(&mut self, count: Option<u64>) {
        if let Some(value) = count {
            self.explicit_tool_call_count =
                Some(self.explicit_tool_call_count.unwrap_or(0).max(value));
        }
    }

    pub(super) fn set_cost(&mut self, cost: Option<f64>) {
        if let Some(value) = cost
            && value.is_finite()
            && value >= 0.0
        {
            self.total_cost_usd = Some(value);
        }
    }

    pub(super) fn fold_codex_event(&mut self, event: &Map<String, Value>, event_type: &str) {
        self.set_model(
            super::string_field(event, &["model", "model_id"]).or_else(|| {
                event
                    .get("response")
                    .and_then(Value::as_object)
                    .and_then(|r| super::string_field(r, &["model", "model_id"]))
            }),
        );
        if let Some(item) = event.get("item").and_then(Value::as_object) {
            self.set_model_if_absent(super::string_field(item, &["model", "model_id"]));
            if event_type == "item.completed"
                && let Some(item_type) = item.get("type").and_then(Value::as_str)
                && !matches!(item_type, "agent_message" | "reasoning")
            {
                let item_id = item.get("id").and_then(Value::as_str);
                self.record_tool_call(item_id);
            }
        }
        if event_type == "turn.completed" {
            if let Some(usage) = event.get("usage").and_then(Value::as_object) {
                let parsed = parse_usage_object(usage);
                if !parsed.is_empty() {
                    self.accumulated_tokens.accumulate(&parsed);
                }
                self.set_cost(extract_cost_usd(usage));
            }
            self.set_cost(extract_cost_usd(event));
        }
    }

    pub(super) fn fold_agy_event(
        &mut self,
        event: &Map<String, Value>,
        event_type: &str,
        step_update: &Map<String, Value>,
        result_obj: &Map<String, Value>,
    ) {
        if event_type == "init" {
            let init_obj = event
                .get("init")
                .and_then(Value::as_object)
                .unwrap_or(event);
            self.set_model_if_absent(
                super::string_field(init_obj, &["model", "model_id"])
                    .or_else(|| super::string_field(event, &["model", "model_id"])),
            );
            self.record_context_window(init_obj);
            self.record_context_window(event);
        }
        if event_type == "step_update" {
            self.set_model_if_absent(super::string_field(step_update, &["model", "model_id"]));
            self.record_context_window(step_update);
            if let Some(idx) = step_update.get("step_index").and_then(Value::as_i64) {
                self.last_step_index = Some(idx);
            }
            let step_type = step_update.get("step_type").and_then(Value::as_str);
            let has_tool = step_type == Some("tool")
                || step_update
                    .get("tool_name")
                    .and_then(Value::as_str)
                    .is_some();
            if has_tool {
                let dedup = step_update
                    .get("step_index")
                    .and_then(Value::as_i64)
                    .map(|idx| format!("agy-step:{idx}"));
                self.record_tool_call(dedup.as_deref());
            }
            if let Some(usage) = find_usage_object(step_update) {
                self.record_context_window(usage);
                let parsed = parse_usage_object(usage);
                if !parsed.is_empty() {
                    if let Some(step_total) = parsed.effective_total() {
                        self.last_step_total_tokens = Some(step_total);
                    }
                    self.accumulated_tokens.accumulate(&parsed);
                }
            }
        }
        if event_type == "result" {
            self.set_model(
                super::string_field(result_obj, &["model", "model_id"])
                    .or_else(|| super::string_field(event, &["model", "model_id"])),
            );
            self.record_context_window(result_obj);
            self.record_context_window(event);
            if let Some(num_turns) = extract_u64_field(result_obj, &["num_turns", "numTurns"])
                .or_else(|| extract_u64_field(event, &["num_turns", "numTurns"]))
            {
                self.result_num_turns = Some(num_turns);
            }
            if let Some(usage) = find_usage_object(result_obj).or_else(|| find_usage_object(event))
            {
                self.record_context_window(usage);
                let parsed = parse_usage_object(usage);
                if !parsed.is_empty() {
                    if let Some(result_total) = parsed.effective_total() {
                        self.result_total_tokens = Some(result_total);
                    }
                    self.authoritative_tokens = Some(parsed);
                }
                self.set_cost(extract_cost_usd(usage));
                self.record_explicit_tool_count(extract_u64_field(
                    usage,
                    &["tool_calls", "tool_call_count", "toolCalls"],
                ));
            }
            self.set_cost(extract_cost_usd(result_obj).or_else(|| extract_cost_usd(event)));
            self.record_explicit_tool_count(
                extract_u64_field(result_obj, &["tool_calls", "tool_call_count", "toolCalls"])
                    .or_else(|| {
                        result_obj
                            .get("stats")
                            .and_then(Value::as_object)
                            .and_then(|s| {
                                extract_u64_field(
                                    s,
                                    &["tool_calls", "tool_call_count", "toolCalls"],
                                )
                            })
                    }),
            );
        }
    }

    pub(super) fn fold_claude_event(&mut self, event: &Map<String, Value>, event_type: &str) {
        match event_type {
            "system" => {
                self.set_model_if_absent(super::string_field(event, &["model", "model_id"]));
            }
            "assistant" => {
                if let Some(message) = event.get("message").and_then(Value::as_object) {
                    self.set_model(super::string_field(message, &["model"]));
                    let msg_id = message.get("id").and_then(Value::as_str);
                    let fresh_msg =
                        msg_id.is_none_or(|id| self.seen_message_ids.insert(id.to_owned()));
                    if fresh_msg
                        && let Some(usage) = message.get("usage").and_then(Value::as_object)
                    {
                        let parsed = parse_usage_object(usage);
                        if !parsed.is_empty() {
                            self.accumulated_tokens.accumulate(&parsed);
                        }
                    }
                    if let Some(blocks) = message.get("content").and_then(Value::as_array) {
                        for block in blocks.iter().filter_map(Value::as_object) {
                            if block.get("type").and_then(Value::as_str) == Some("tool_use") {
                                let id = block.get("id").and_then(Value::as_str);
                                self.record_tool_call(id);
                            }
                        }
                    }
                }
            }
            "result" => {
                self.set_cost(extract_cost_usd(event));
                if let Some(usage) = event.get("usage").and_then(Value::as_object) {
                    let parsed = parse_usage_object(usage);
                    if !parsed.is_empty() {
                        self.authoritative_tokens = Some(parsed);
                    }
                }
                if let Some(model_usage) = event.get("modelUsage").and_then(Value::as_object) {
                    let mut summed = TokenTotals::default();
                    let mut summed_cost: f64 = 0.0;
                    let mut saw_cost = false;
                    for (model_name, entry) in model_usage {
                        self.set_model_if_absent(Some(model_name.clone()));
                        if let Some(obj) = entry.as_object() {
                            let parsed = parse_usage_object(obj);
                            if !parsed.is_empty() {
                                summed.accumulate(&parsed);
                            }
                            if let Some(cost) = extract_cost_usd(obj) {
                                summed_cost += cost;
                                saw_cost = true;
                            }
                        }
                    }
                    if !summed.is_empty() {
                        match self.authoritative_tokens.as_mut() {
                            Some(existing) => existing.fill_missing_from(&summed),
                            None => self.authoritative_tokens = Some(summed),
                        }
                    }
                    if self.total_cost_usd.is_none() && saw_cost {
                        self.set_cost(Some(summed_cost));
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn finish(self) -> Option<CliExecutionUsageReceipt> {
        self.finish_with_context_usage(None)
    }

    pub(super) fn finish_for_agy(
        self,
        conversation_id: Option<&str>,
        observed_at_ms: u64,
    ) -> Option<CliExecutionUsageReceipt> {
        let thread_id = conversation_id.map(str::trim).filter(|id| !id.is_empty());
        let last_total_tokens = self
            .last_step_total_tokens
            .or(self.result_total_tokens)
            .filter(|total| *total > 0);
        let model_context_window = resolve_agy_context_window(
            self.observed_context_window,
            self.observed_model_id.as_deref(),
        )
        .filter(|window| *window > 0);
        let context_usage = match (thread_id, last_total_tokens, model_context_window) {
            (Some(tid), Some(total), Some(window)) if observed_at_ms > 0 && total <= window => {
                let turn_id = if let Some(idx) = self.last_step_index {
                    format!("agy-step-{idx}")
                } else if let Some(turns) = self.result_num_turns {
                    format!("agy-turn-{turns}")
                } else {
                    "agy-turn-result".to_owned()
                };
                Some(CodexContextUsage {
                    thread_id: tid.to_owned(),
                    turn_id,
                    last_total_tokens: total,
                    model_context_window: window,
                    observed_at_ms,
                })
            }
            _ => None,
        };
        self.finish_with_context_usage(context_usage)
    }

    fn finish_with_context_usage(
        self,
        context_usage: Option<CodexContextUsage>,
    ) -> Option<CliExecutionUsageReceipt> {
        let mut tokens = self.authoritative_tokens.unwrap_or_default();
        if !self.accumulated_tokens.is_empty() {
            tokens.fill_missing_from(&self.accumulated_tokens);
        }
        let tool_call_count = self
            .tool_call_count
            .max(self.explicit_tool_call_count.unwrap_or(0));
        let receipt = CliExecutionUsageReceipt {
            observed_model_id: self.observed_model_id,
            input_tokens: tokens.input,
            cached_input_tokens: tokens.cached_input,
            output_tokens: tokens.output,
            reasoning_tokens: tokens.reasoning,
            tool_call_count,
            total_cost_usd: self.total_cost_usd,
            codex_quota_update: None,
            context_usage,
        };
        (!receipt.is_empty()).then_some(receipt)
    }
}

fn resolve_agy_context_window(
    observed_window: Option<u64>,
    observed_model_id: Option<&str>,
) -> Option<u64> {
    if let Some(window) = observed_window.filter(|value| *value > 0) {
        return Some(window);
    }
    let model_id = observed_model_id?;
    let normalized = crate::command::normalize_agy_model_id(model_id).to_ascii_lowercase();
    if normalized.starts_with("gemini-4-")
        || normalized.starts_with("gemini-helium")
        || normalized.starts_with("gemini-pro-orchestrator")
    {
        return Some(1_000_000);
    }
    None
}

fn find_usage_object(obj: &Map<String, Value>) -> Option<&Map<String, Value>> {
    for key in ["usage", "token_usage", "tokenUsage", "stats"] {
        if let Some(map) = obj.get(key).and_then(Value::as_object) {
            if let Some(nested) = map.get("usage").and_then(Value::as_object) {
                return Some(nested);
            }
            return Some(map);
        }
    }
    None
}

fn parse_usage_object(usage: &Map<String, Value>) -> TokenTotals {
    let input_tokens = extract_u64_field(
        usage,
        &[
            "input_tokens",
            "inputTokens",
            "prompt_tokens",
            "promptTokens",
            "promptTokenCount",
        ],
    );
    let cached_input_tokens = extract_u64_field(
        usage,
        &[
            "cached_input_tokens",
            "cachedInputTokens",
            "cache_read_input_tokens",
            "cacheReadInputTokens",
            "cache_read_tokens",
            "cacheReadTokens",
            "cached_tokens",
            "cachedTokens",
            "cachedContentTokenCount",
        ],
    )
    .or_else(|| {
        usage
            .get("input_tokens_details")
            .or_else(|| usage.get("prompt_tokens_details"))
            .and_then(Value::as_object)
            .and_then(|d| extract_u64_field(d, &["cached_tokens", "cachedTokens"]))
    });
    let output_tokens = extract_u64_field(
        usage,
        &[
            "output_tokens",
            "outputTokens",
            "completion_tokens",
            "completionTokens",
            "candidatesTokenCount",
        ],
    );
    let reasoning_tokens = extract_u64_field(
        usage,
        &[
            "reasoning_tokens",
            "reasoningTokens",
            "reasoning_output_tokens",
            "thoughts_tokens",
            "thoughtsTokenCount",
            "thinking_tokens",
            "thinkingTokens",
        ],
    )
    .or_else(|| {
        usage
            .get("output_tokens_details")
            .or_else(|| usage.get("completion_tokens_details"))
            .and_then(Value::as_object)
            .and_then(|d| {
                extract_u64_field(
                    d,
                    &["reasoning_tokens", "reasoningTokens", "thoughts_tokens"],
                )
            })
    });

    let total_tokens =
        extract_u64_field(usage, &["total_tokens", "totalTokens", "totalTokenCount"]);

    TokenTotals {
        input: input_tokens,
        cached_input: cached_input_tokens,
        output: output_tokens,
        reasoning: reasoning_tokens,
        total: total_tokens,
    }
}

fn extract_u64_field(obj: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    for key in keys {
        if let Some(value) = obj.get(*key).and_then(Value::as_u64) {
            return Some(value);
        }
    }
    None
}

fn extract_cost_usd(obj: &Map<String, Value>) -> Option<f64> {
    for key in ["total_cost_usd", "cost_usd", "totalCostUsd", "costUSD"] {
        if let Some(value) = obj.get(key).and_then(Value::as_f64)
            && value.is_finite()
            && value >= 0.0
        {
            return Some(value);
        }
    }
    None
}
