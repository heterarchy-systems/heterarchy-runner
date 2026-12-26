//! Structured rate-limit / quota-exhaustion classification and execution usage
//! receipt extraction across Codex, Antigravity (`agy`), and Claude Code streams.

mod usage;

pub(super) use usage::UsageReceiptAccumulator;

use serde_json::{Map, Value};

use crate::quota::parse_rfc3339_unix_sec;
use crate::types::{CliErrorCode, CliRateLimitDetail, ExecutionStatus, truncate_prefix_chars};

const MAX_WINDOW_KIND_CHARS: usize = 64;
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

fn normalize_epoch_sec(raw: i64) -> Option<i64> {
    let normalized = if raw >= MILLIS_EPOCH_THRESHOLD {
        raw / 1_000
    } else {
        raw
    };
    (1..=MAX_RESET_TIMESTAMP_SEC)
        .contains(&normalized)
        .then_some(normalized)
}

fn extract_reset_epoch_sec(obj: &Map<String, Value>, keys: &[&str]) -> Option<i64> {
    for key in keys {
        let Some(val) = obj.get(*key) else {
            continue;
        };
        match val {
            Value::Number(num) => {
                if let Some(ts) = num.as_i64().and_then(normalize_epoch_sec) {
                    return Some(ts);
                }
            }
            Value::String(raw) => {
                let trimmed = raw.trim();
                if let Some(ts) = parse_rfc3339_unix_sec(trimmed, false)
                    .or_else(|| trimmed.parse::<i64>().ok().and_then(normalize_epoch_sec))
                {
                    return Some(ts);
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
            && let Some(ts) = parse_rfc3339_unix_sec(cleaned, false)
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
