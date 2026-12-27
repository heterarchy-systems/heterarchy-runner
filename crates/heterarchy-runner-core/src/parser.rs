//! Output parsers, live SSE event projection (`LiveCliStreamProjector`),
//! `agy` `transcript.jsonl` thinking tailing, and failure diagnostics.

mod agy_transcript;
mod projector;
mod providers;
mod telemetry;

#[cfg(test)]
mod tests;

pub(crate) use agy_transcript::AgyDirs;
pub(crate) use projector::{LiveCliStreamProjector, ProjectorProviderConfig};
pub(crate) use providers::{
    parse_agy_output, parse_agy_recovery_output, parse_claude_output, parse_codex_output,
};
pub(crate) use telemetry::{ObservedRateLimitKind, resolve_cli_failure};

use serde_json::{Map, Value};

use crate::types::{
    CliEventMetadata, CliExecutionUsageReceipt, CliRateLimitDetail, MAX_CLI_SUMMARY_CHARS,
    truncate_prefix_chars, truncate_suffix_chars,
};

const AUTH_MARKERS: [&str; 23] = [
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
    "missing credentials",
    "failed to authenticate",
    "authentication failed",
    "authentication expired",
    "sign in again",
    "403 forbidden",
    "invalid_api_key",
    "missing api key",
    "token expired",
    "auth expired",
    "credentials expired",
    "re-authenticate",
];

const ROUTE_MARKERS: [&str; 24] = [
    "you are offline",
    "appears to be offline",
    "network error",
    "network is unreachable",
    "unable to connect to api",
    "error sending request",
    "no such host",
    "connection reset by peer",
    "fetch failed",
    "connection refused",
    "econnrefused",
    "econnreset",
    "enotfound",
    "etimedout",
    "eai_again",
    "could not resolve",
    "model not found",
    "unknown model",
    "route unavailable",
    "bad gateway",
    "service unavailable",
    "gateway timeout",
    "gateway time-out",
    "overloaded",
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
    /// The CLI reported that its own time limit cut the answer off.
    pub print_timeout: bool,
    pub terminal_success: bool,
    pub rate_limit: Option<CliRateLimitDetail>,
    pub rate_limit_kind: Option<ObservedRateLimitKind>,
    pub usage_receipt: Option<CliExecutionUsageReceipt>,
    pub provider_session_id: Option<String>,
}

/// Identify CLI timeout errors (e.g. `agy --print-timeout`) from diagnostic output.
#[must_use]
fn is_timeout_diagnostic(diagnostic: Option<&str>) -> bool {
    diagnostic.is_some_and(|text| contains_any(&text.to_ascii_lowercase(), &TIMEOUT_MARKERS))
}

fn contains_any(lowered: &str, markers: &[&str]) -> bool {
    markers.iter().any(|marker| lowered.contains(marker))
}

pub(super) fn json_objects(stdout: &[u8]) -> impl Iterator<Item = Map<String, Value>> + '_ {
    stdout.split(|&b| b == b'\n').filter_map(|line| {
        serde_json::from_slice::<Value>(line.trim_ascii())
            .ok()
            .and_then(into_object)
    })
}

fn into_object(value: Value) -> Option<Map<String, Value>> {
    match value {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

pub(super) fn string_field(obj: &Map<String, Value>, fields: &[&str]) -> Option<String> {
    fields
        .iter()
        .filter_map(|field| obj.get(*field).and_then(Value::as_str))
        .map(str::trim)
        .find(|text| !text.is_empty())
        .map(str::to_owned)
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

/// Distinct consecutive reasoning blocks, retaining only the tail a summary can show.
#[derive(Debug, Default)]
pub(super) struct ReasoningLog {
    joined: String,
    last_block: String,
}

impl ReasoningLog {
    /// Append `block` unless it is blank or repeats the previous one; returns whether it changed.
    pub(super) fn push(&mut self, block: &str) -> bool {
        let block = block.trim();
        if block.is_empty() || block == self.last_block {
            return false;
        }
        if !self.joined.is_empty() {
            self.joined.push_str("\n\n");
        }
        self.joined.push_str(block);
        block.clone_into(&mut self.last_block);
        // Any char is at most 4 bytes, so this still trims well before the log can grow.
        if self.joined.len() > 8 * MAX_CLI_SUMMARY_CHARS {
            self.joined = truncate_suffix_chars(&self.joined, MAX_CLI_SUMMARY_CHARS);
        }
        true
    }

    pub(super) fn is_empty(&self) -> bool {
        self.joined.is_empty()
    }

    pub(super) fn summary(&self) -> Option<String> {
        (!self.is_empty()).then(|| truncate_suffix_chars(&self.joined, MAX_CLI_SUMMARY_CHARS))
    }
}
