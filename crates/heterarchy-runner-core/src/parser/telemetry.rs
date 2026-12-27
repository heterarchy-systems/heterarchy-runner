//! Structured rate-limit / quota-exhaustion classification and execution usage
//! receipt extraction across Codex, Antigravity (`agy`), and Claude Code streams.

mod usage;

pub(super) use usage::UsageReceiptAccumulator;

use serde_json::{Map, Value};

use super::{AUTH_MARKERS, ROUTE_MARKERS, contains_any, is_timeout_diagnostic};
use crate::rfc3339::{MAX_RESET_TIMESTAMP_SEC, parse_rfc3339_unix_sec};
use crate::types::{CliErrorCode, CliRateLimitDetail, ExecutionStatus, truncate_prefix_chars};

const MAX_WINDOW_KIND_CHARS: usize = 64;
const MILLIS_EPOCH_THRESHOLD: i64 = 1_000_000_000_000;

const QUOTA_EXHAUSTED_MARKERS: [&str; 34] = [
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
    "limit reached",
    "exceeded your current quota",
    "quota reached",
    "quota limit",
    "exhausted your quota",
    "exhausted your capacity",
    "out of usage credits",
    "out of extra usage",
    "out of credits",
    "out of ai credits",
    "prepaid balance is insufficient",
    "spend limit",
    "spend cap",
];

/// Phrases that hold a quota marker without naming a used-up model quota.
const NOT_A_MODEL_QUOTA: [&str; 3] = [
    "not your usage limit",
    "disk quota exceeded",
    "disc quota exceeded",
];

const RATE_LIMIT_MARKERS: [&str; 11] = [
    "rate_limit_error",
    "rate_limit_exceeded",
    "rate limit",
    "rate-limit",
    "ratelimit",
    "too many requests",
    "temporarily limiting requests",
    "retry-after",
    "retry after",
    "throttl",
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

const RATE_LIMIT_CODES: [&str; 5] = [
    "rate_limit_exceeded",
    "rate_limit_error",
    "rate_limited",
    "too_many_requests",
    "resource_exhausted",
];

fn is_auth_text(lowered: &str) -> bool {
    contains_any(lowered, &AUTH_MARKERS)
        || ["401", "403"]
            .iter()
            .any(|code| contains_http_status_error(lowered, code))
}

/// `limited`: the provider's own structured signal already reports a limit.
fn is_quota_exhausted_text(lowered: &str, limited: bool) -> bool {
    contains_any(lowered, &QUOTA_EXHAUSTED_MARKERS)
        || ((limited || lowered.contains("resource_exhausted")) && lowered.contains("quota"))
}

fn is_rate_limited_text(lowered: &str) -> bool {
    contains_any(lowered, &RATE_LIMIT_MARKERS) || contains_http_status_token(lowered, "429")
}

/// The model's route cannot serve the request: no network, no such model, or a provider outage.
fn is_route_text(lowered: &str) -> bool {
    contains_any(lowered, &ROUTE_MARKERS)
        || ["502", "503", "504", "529"]
            .iter()
            .any(|code| contains_http_status_error(lowered, code))
}

/// Structured rate-limit vs quota-exhaustion classification from provider JSONL streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedRateLimitKind {
    RateLimited,
    QuotaExhausted,
}

/// Classify a CLI failure using both raw diagnostic text and any structured
/// rate-limit / quota signal parsed from provider JSONL streams. The structured signal
/// outranks auth wording, which may come from unrelated stderr lines.
#[must_use]
pub(crate) fn classify_failure_detailed(
    diagnostic: Option<&str>,
    structured_kind: Option<ObservedRateLimitKind>,
) -> (ExecutionStatus, CliErrorCode) {
    let lowered = NOT_A_MODEL_QUOTA.iter().fold(
        diagnostic.unwrap_or_default().to_ascii_lowercase(),
        |text, phrase| text.replace(phrase, ""),
    );
    if structured_kind == Some(ObservedRateLimitKind::QuotaExhausted)
        || is_quota_exhausted_text(&lowered, structured_kind.is_some())
    {
        (
            ExecutionStatus::Unavailable,
            CliErrorCode::CliQuotaExhausted,
        )
    } else if structured_kind.is_none() && is_auth_text(&lowered) {
        (ExecutionStatus::Unavailable, CliErrorCode::CliAuthRequired)
    } else if structured_kind == Some(ObservedRateLimitKind::RateLimited)
        || is_rate_limited_text(&lowered)
    {
        (ExecutionStatus::Unavailable, CliErrorCode::CliRateLimited)
    } else if is_route_text(&lowered) {
        (ExecutionStatus::Failed, CliErrorCode::CliRouteUnavailable)
    } else if is_timeout_diagnostic(diagnostic) {
        (ExecutionStatus::Failed, CliErrorCode::CliTimeout)
    } else {
        (ExecutionStatus::Failed, CliErrorCode::CliFailed)
    }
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
fn merge_rate_limit_details(
    primary: Option<CliRateLimitDetail>,
    fallback: Option<CliRateLimitDetail>,
) -> Option<CliRateLimitDetail> {
    let primary = primary.unwrap_or_default();
    let fallback = fallback.unwrap_or_default();
    let merged = CliRateLimitDetail {
        retry_after_sec: primary.retry_after_sec.or(fallback.retry_after_sec),
        resets_at_sec: primary.resets_at_sec.or(fallback.resets_at_sec),
        window_kind: primary.window_kind.or(fallback.window_kind),
    };
    (!merged.is_empty()).then_some(merged)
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
        if let Some(kind) = other.kind {
            self.set_kind(kind);
        }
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
        // Only `status` says whether requests are refused. `overageStatus` is about paid extra usage:
        // "rejected" is normal for an account without it, "allowed*" means it carries the turn on.
        let covered_by_overage = overage_status.to_ascii_lowercase().starts_with("allowed");
        if status.eq_ignore_ascii_case("rejected") && !covered_by_overage {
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
            signal.detail = detail;
        }
        return signal;
    }

    let nested_error = obj.get("error").and_then(Value::as_object);
    let nested_result = obj.get("result").and_then(Value::as_object);
    let nested_details = obj
        .get("details")
        .and_then(Value::as_object)
        .or_else(|| nested_error.and_then(|e| e.get("details").and_then(Value::as_object)));

    for candidate in std::iter::once(obj)
        .chain(nested_error)
        .chain(nested_result)
        .chain(nested_details)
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
fn extract_rate_limit_detail_from_text(diagnostic: Option<&str>) -> Option<CliRateLimitDetail> {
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
    contains_any(
        &lowered,
        &[
            "five_hour",
            "5h",
            "seven_day",
            "weekly",
            "daily",
            "monthly",
            "session",
            "overage",
            "quota",
        ],
    )
}

fn extract_u64_seconds(obj: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|key| value_as_u64_seconds(obj.get(*key)?))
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

/// The text before each `code` that stands alone as a word.
fn status_token_prefixes<'a>(lowered: &'a str, code: &'a str) -> impl Iterator<Item = &'a str> {
    lowered.match_indices(code).filter_map(|(idx, _)| {
        let (before, after) = (&lowered[..idx], &lowered[idx + code.len()..]);
        let alone = !before.ends_with(|c: char| c.is_ascii_alphanumeric())
            && !after.starts_with(|c: char| c.is_ascii_alphanumeric());
        alone.then_some(before)
    })
}

fn contains_http_status_token(lowered: &str, code: &str) -> bool {
    status_token_prefixes(lowered, code).next().is_some()
}

/// Whether `code` is written as an HTTP status, unlike `line 401` or `cli.js:401`: after a word
/// that says so, after `HTTP/x.y`, or alone in parentheses.
fn contains_http_status_error(lowered: &str, code: &str) -> bool {
    if lowered.contains(&format!("({code})")) {
        return true;
    }
    status_token_prefixes(lowered, code).any(|before| {
        let before = before.trim_end_matches([' ', ':', '=', '(', '"', '-']);
        let last_word = before.rsplit([' ', '\n', '\t', '"']).next();
        if last_word.is_some_and(|word| word.starts_with("http/")) {
            return true;
        }
        ["http", "status", "statuscode", "error", "code", "returned"]
            .iter()
            .filter_map(|word| before.strip_suffix(word))
            .any(|rest| !rest.ends_with(|c: char| c.is_ascii_alphanumeric()))
    })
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
