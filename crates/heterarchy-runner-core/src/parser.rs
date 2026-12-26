//! Output parsers, live SSE event projection (`LiveCliStreamProjector`),
//! `agy` `transcript.jsonl` thinking tailing, and failure diagnostics.

mod agy_transcript;
mod projector;
mod providers;
mod telemetry;

#[cfg(test)]
mod tests;

pub(crate) use projector::{LiveCliStreamProjector, ProjectorProviderConfig};
pub use providers::{
    parse_agy_output_with_gemini_dir, parse_agy_recovery_output_with_gemini_dir,
    parse_claude_output, parse_codex_output,
};
pub(crate) use telemetry::{ObservedRateLimitKind, resolve_cli_failure};

use serde_json::{Map, Value};

use crate::types::{
    CliEventMetadata, CliExecutionUsageReceipt, CliRateLimitDetail, MAX_CLI_SUMMARY_CHARS,
    truncate_prefix_chars, truncate_suffix_chars,
};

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

/// Error returned when a parsed CLI response exceeds [`crate::types::MAX_CLI_REPLY_CHARS`].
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

pub(super) fn json_objects(stdout: &[u8]) -> impl Iterator<Item = Map<String, Value>> + '_ {
    stdout.split(|&b| b == b'\n').filter_map(|line| {
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() {
            return None;
        }
        match serde_json::from_slice::<Value>(trimmed) {
            Ok(Value::Object(map)) => Some(map),
            _ => None,
        }
    })
}

pub(super) fn string_field(obj: &Map<String, Value>, fields: &[&str]) -> Option<String> {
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

pub(super) fn extract_diagnostic_str(obj: &Map<String, Value>) -> Option<String> {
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

pub(super) fn extract_reasoning_summary(
    obj: &Map<String, Value>,
    include_body: bool,
) -> Option<String> {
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

pub(super) fn append_unique_thought(parts: &mut Vec<String>, candidate: Option<String>) {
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

pub(super) fn append_distinct_blocks(target: &mut Vec<String>, candidates: Vec<String>) -> bool {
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

pub(super) fn join_bounded_summaries(parts: &[String]) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join("\n\n");
    Some(truncate_suffix_chars(&joined, MAX_CLI_SUMMARY_CHARS))
}
