//! Pure-passive CLI quota telemetry coordinator and RFC 3339 timestamp parser.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(test)]
use std::collections::HashMap;

#[cfg(test)]
use serde_json::Value;

use crate::discovery::epoch_ms;
#[cfg(test)]
use crate::types::{
    AntigravityQuotaGroup, AntigravityQuotaWindow, ClaudeQuotaBucket, ClaudeQuotaWindow,
    CliExecutionUsageReceipt, CodexQuotaUpdate, QUOTA_NEARING_EXHAUSTION_REMAINING_FRACTION,
};
use crate::types::{
    AntigravityQuotas, ClaudeQuotas, CliErrorCode, CliProvider, CliQuotaState, CliQuotasResponse,
    CliRateLimitDetail, CliRunResponse, CodexQuotaWindow, ExecutionStatus,
    QUOTA_NEARING_EXHAUSTION_USED_PERCENT,
};

/// Default TTL retained for API compatibility with [`QuotaProber::with_cache_ttl`].
pub const DEFAULT_QUOTA_CACHE_TTL: Duration = Duration::from_secs(45);

const MAX_RESET_TIMESTAMP_SEC: i64 = 253_402_300_799;

#[cfg(test)]
const AGY_BUCKET_SPECS: [(&str, AntigravityQuotaGroup, u32); 4] = [
    ("gemini-5h", AntigravityQuotaGroup::Gemini, 300),
    ("gemini-weekly", AntigravityQuotaGroup::Gemini, 10_080),
    ("3p-5h", AntigravityQuotaGroup::ClaudeGptOss, 300),
    ("3p-weekly", AntigravityQuotaGroup::ClaudeGptOss, 10_080),
];

#[cfg(test)]
const CLAUDE_WINDOW_ORDER: [(ClaudeQuotaBucket, u32); 5] = [
    (ClaudeQuotaBucket::AllModels, 300),
    (ClaudeQuotaBucket::AllModels, 10_080),
    (ClaudeQuotaBucket::Fable, 10_080),
    (ClaudeQuotaBucket::Sonnet, 10_080),
    (ClaudeQuotaBucket::Opus, 10_080),
];

#[derive(Debug, Clone)]
struct PassiveProviderSnapshot {
    observed_at_ms: u64,
    state: CliQuotaState,
    rate_limit: Option<CliRateLimitDetail>,
    error_code: Option<CliErrorCode>,
    codex_primary: Option<CodexQuotaWindow>,
    codex_secondary: Option<CodexQuotaWindow>,
    codex_account_observed_at_ms: Option<u64>,
}

#[derive(Debug, Default)]
struct PassiveQuotaTelemetry {
    codex: Option<PassiveProviderSnapshot>,
    agy: Option<PassiveProviderSnapshot>,
    claude: Option<PassiveProviderSnapshot>,
    codex_invalidated_at_ms: Option<u64>,
    codex_config_epoch: u64,
}

/// Zero-subprocess passive CLI quota telemetry coordinator populated solely
/// from completed or rate-limited CLI run responses.
#[derive(Debug, Clone)]
pub struct QuotaProber {
    passive: Arc<Mutex<PassiveQuotaTelemetry>>,
    _cache_ttl: Duration,
}

impl Default for QuotaProber {
    fn default() -> Self {
        Self::new()
    }
}

impl QuotaProber {
    /// Create a fresh passive quota coordinator.
    #[must_use]
    pub fn new() -> Self {
        Self::with_cache_ttl(DEFAULT_QUOTA_CACHE_TTL)
    }

    /// Create a fresh passive quota coordinator accepting a TTL for API compatibility.
    #[must_use]
    pub fn with_cache_ttl(cache_ttl: Duration) -> Self {
        Self {
            passive: Arc::new(Mutex::new(PassiveQuotaTelemetry::default())),
            _cache_ttl: cache_ttl,
        }
    }

    /// Record passive rate-limit / quota telemetry observed directly from a finished CLI run.
    pub fn observe_run_response(&self, response: &CliRunResponse) {
        self.observe_run_response_with_epoch(response, None);
    }

    /// Capture the Codex configuration identity associated with a run before launch.
    #[must_use]
    pub fn begin_run_epoch(&self) -> u64 {
        self.passive
            .lock()
            .map_or(u64::MAX, |guard| guard.codex_config_epoch)
    }

    /// Record run telemetry only if it belongs to the current Codex configuration.
    pub fn observe_run_response_for_epoch(&self, response: &CliRunResponse, run_epoch: u64) {
        self.observe_run_response_with_epoch(response, Some(run_epoch));
    }

    fn observe_run_response_with_epoch(&self, response: &CliRunResponse, run_epoch: Option<u64>) {
        let limited = matches!(
            response.error_code,
            Some(CliErrorCode::CliQuotaExhausted | CliErrorCode::CliRateLimited)
        ) || (response.execution_status != ExecutionStatus::Completed
            && response.rate_limit.is_some());
        if response.execution_status != ExecutionStatus::Completed
            && response.pid.is_none()
            && !limited
        {
            return;
        }
        let Ok(mut guard) = self.passive.lock() else {
            return;
        };
        if response.provider == CliProvider::Codex
            && run_epoch.is_some_and(|epoch| epoch != guard.codex_config_epoch)
        {
            return;
        }
        let codex_invalidated_at_ms = guard.codex_invalidated_at_ms.unwrap_or(0);
        let slot = match response.provider {
            CliProvider::Codex => &mut guard.codex,
            CliProvider::Agy => &mut guard.agy,
            CliProvider::Claude => &mut guard.claude,
        };
        let previous = slot.as_ref();
        let now_sec = i64::try_from(epoch_ms() / 1_000).unwrap_or(i64::MAX);
        let mut codex_primary = previous
            .and_then(|snapshot| current_codex_window(snapshot.codex_primary.as_ref(), now_sec));
        let mut codex_secondary = previous
            .and_then(|snapshot| current_codex_window(snapshot.codex_secondary.as_ref(), now_sec));
        let mut codex_account_observed_at_ms =
            previous.and_then(|snapshot| snapshot.codex_account_observed_at_ms);
        if response.provider == CliProvider::Codex
            && let Some(update) = response
                .usage_receipt
                .as_ref()
                .and_then(|receipt| receipt.codex_quota_update.as_ref())
        {
            let prior_observation_ms = codex_account_observed_at_ms.unwrap_or(0);
            let update_is_fresh = update.observed_at_ms > codex_invalidated_at_ms;
            let update_is_not_older = update.observed_at_ms >= prior_observation_ms;
            if update_is_fresh && update_is_not_older {
                if update.clear_previous {
                    codex_primary = None;
                    codex_secondary = None;
                }
                if update.primary.is_some() {
                    codex_primary.clone_from(&update.primary);
                }
                if update.secondary.is_some() {
                    codex_secondary.clone_from(&update.secondary);
                }
                if update.clear_previous || update.primary.is_some() || update.secondary.is_some() {
                    codex_account_observed_at_ms = Some(update.observed_at_ms);
                }
            }
        }
        *slot = Some(PassiveProviderSnapshot {
            observed_at_ms: epoch_ms(),
            state: if limited {
                CliQuotaState::Limited
            } else if response.execution_status == ExecutionStatus::Completed {
                CliQuotaState::Unreported
            } else {
                CliQuotaState::Error
            },
            rate_limit: response.rate_limit.clone(),
            error_code: response.error_code,
            codex_primary,
            codex_secondary,
            codex_account_observed_at_ms,
        });
    }

    /// Read the latest passive quota snapshot without spawning any CLI subprocesses.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn read_quotas_passive(
        &self,
        _codex_override: Option<&str>,
        _agy_override: Option<&str>,
        _claude_override: Option<&str>,
        _configured_codex: Option<String>,
        _configured_agy: Option<String>,
        _configured_claude: Option<String>,
        _configured_excluded_root: Option<PathBuf>,
        _force_refresh: bool,
    ) -> CliQuotasResponse {
        build_passive_only_quotas(&self.snapshot_passive())
    }

    fn snapshot_passive(
        &self,
    ) -> (
        Option<PassiveProviderSnapshot>,
        Option<PassiveProviderSnapshot>,
        Option<PassiveProviderSnapshot>,
    ) {
        self.passive.lock().map_or((None, None, None), |guard| {
            (guard.codex.clone(), guard.agy.clone(), guard.claude.clone())
        })
    }

    /// Clear Codex account windows after CLI configuration changes may alter identity.
    pub fn invalidate_cache(&self) {
        if let Ok(mut guard) = self.passive.lock() {
            guard.codex = None;
            guard.codex_config_epoch = guard.codex_config_epoch.wrapping_add(1);
            guard.codex_invalidated_at_ms = Some(epoch_ms());
        }
    }
}

pub(crate) fn codex_quota_window_from_protocol(
    used_percent: i32,
    window_duration_mins: Option<i64>,
    resets_at: Option<i64>,
) -> Option<CodexQuotaWindow> {
    if !(0..=100).contains(&used_percent) {
        return None;
    }
    let used_percent = u8::try_from(used_percent).ok()?;
    let duration_minutes = window_duration_mins
        .filter(|mins| (1..=525_600).contains(mins))
        .and_then(|mins| u32::try_from(mins).ok());
    let resets_at_sec =
        resets_at.filter(|timestamp| (1..=MAX_RESET_TIMESTAMP_SEC).contains(timestamp));
    Some(CodexQuotaWindow {
        used_percent,
        duration_minutes,
        resets_at_sec,
        nearing_exhaustion: used_percent >= QUOTA_NEARING_EXHAUSTION_USED_PERCENT,
    })
}

fn build_passive_only_quotas(
    passive: &(
        Option<PassiveProviderSnapshot>,
        Option<PassiveProviderSnapshot>,
        Option<PassiveProviderSnapshot>,
    ),
) -> CliQuotasResponse {
    let observed_at_ms = [
        passive.0.as_ref().map(|s| s.observed_at_ms),
        passive.1.as_ref().map(|s| s.observed_at_ms),
        passive.2.as_ref().map(|s| s.observed_at_ms),
    ]
    .into_iter()
    .flatten()
    .max();
    let mut response = CliQuotasResponse {
        codex_state: CliQuotaState::Unavailable,
        primary: None,
        secondary: None,
        codex_observed_at_ms: None,
        codex_account_observed_at_ms: None,
        codex_rate_limit: None,
        codex_error_code: None,
        antigravity: AntigravityQuotas {
            state: CliQuotaState::Unavailable,
            windows: Vec::new(),
            observed_at_ms: None,
            rate_limit: None,
            error_code: None,
        },
        claude: ClaudeQuotas {
            state: CliQuotaState::Unavailable,
            windows: Vec::new(),
            observed_at_ms: None,
            rate_limit: None,
            error_code: None,
        },
        observed_at_ms,
    };
    apply_passive_telemetry(&mut response, passive);
    response
}

fn apply_passive_telemetry(
    response: &mut CliQuotasResponse,
    passive: &(
        Option<PassiveProviderSnapshot>,
        Option<PassiveProviderSnapshot>,
        Option<PassiveProviderSnapshot>,
    ),
) {
    let (codex_opt, agy_opt, claude_opt) = passive;
    if let Some(snap) = codex_opt {
        response.codex_state = snap.state;
        response.codex_observed_at_ms = Some(snap.observed_at_ms);
        response.codex_rate_limit.clone_from(&snap.rate_limit);
        response.codex_error_code = snap.error_code;
        let now_sec = i64::try_from(epoch_ms() / 1_000).unwrap_or(i64::MAX);
        response.primary = current_codex_window(snap.codex_primary.as_ref(), now_sec);
        response.secondary = current_codex_window(snap.codex_secondary.as_ref(), now_sec);
        if response.primary.is_some() || response.secondary.is_some() {
            response.codex_account_observed_at_ms = snap.codex_account_observed_at_ms;
            if !matches!(snap.state, CliQuotaState::Limited | CliQuotaState::Error) {
                response.codex_state = CliQuotaState::Available;
            }
        }
    }
    if let Some(snap) = agy_opt {
        response.antigravity.state = snap.state;
        response.antigravity.observed_at_ms = Some(snap.observed_at_ms);
        response.antigravity.rate_limit.clone_from(&snap.rate_limit);
        response.antigravity.error_code = snap.error_code;
    }
    if let Some(snap) = claude_opt {
        response.claude.state = snap.state;
        response.claude.observed_at_ms = Some(snap.observed_at_ms);
        response.claude.rate_limit.clone_from(&snap.rate_limit);
        response.claude.error_code = snap.error_code;
    }
}

fn current_codex_window(
    window: Option<&CodexQuotaWindow>,
    now_sec: i64,
) -> Option<CodexQuotaWindow> {
    window
        .filter(|window| window.resets_at_sec.is_none_or(|reset| reset > now_sec))
        .cloned()
}

#[cfg(test)]
fn parse_codex_window(val: &Value) -> Option<CodexQuotaWindow> {
    let obj = val.as_object()?;
    let used_i64 = obj.get("usedPercent")?.as_i64()?;
    let used_percent = i32::try_from(used_i64).ok()?;
    let window_duration_mins = obj.get("windowDurationMins").and_then(Value::as_i64);
    let resets_at = obj.get("resetsAt").and_then(Value::as_i64);
    codex_quota_window_from_protocol(used_percent, window_duration_mins, resets_at)
}

#[cfg(test)]
fn parse_agy_windows(reply: &Value) -> Vec<AntigravityQuotaWindow> {
    let Some(root) = reply.as_object() else {
        return Vec::new();
    };
    if root.get("status").and_then(Value::as_str) != Some("SUCCESS") {
        return Vec::new();
    }
    if root.get("num_turns").and_then(Value::as_i64) != Some(0) {
        return Vec::new();
    }
    let Some(command) = root.get("command").and_then(Value::as_object) else {
        return Vec::new();
    };
    if command.get("name").and_then(Value::as_str) != Some("usage") {
        return Vec::new();
    }
    let Some(groups) = command
        .get("data")
        .and_then(Value::as_object)
        .and_then(|d| d.get("groups"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };

    let mut windows_by_id: HashMap<&'static str, AntigravityQuotaWindow> = HashMap::new();
    for group in groups {
        let Some(buckets) = group.get("buckets").and_then(Value::as_array) else {
            continue;
        };
        for bucket in buckets {
            parse_agy_bucket(bucket, &mut windows_by_id);
        }
    }

    AGY_BUCKET_SPECS
        .iter()
        .filter_map(|(id, _, _)| windows_by_id.remove(id))
        .collect()
}

#[cfg(test)]
fn parse_agy_bucket(bucket: &Value, windows: &mut HashMap<&'static str, AntigravityQuotaWindow>) {
    let Some(obj) = bucket.as_object() else {
        return;
    };
    let Some(bucket_id) = obj.get("id").and_then(Value::as_str) else {
        return;
    };
    let Some(&(spec_id, group, duration)) =
        AGY_BUCKET_SPECS.iter().find(|&&(id, _, _)| id == bucket_id)
    else {
        return;
    };
    if windows.contains_key(spec_id) {
        return;
    }
    let disabled = match obj.get("disabled") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return,
    };
    let remaining_fraction = if disabled {
        None
    } else {
        let Some(frac) = obj.get("remaining_fraction").and_then(Value::as_f64) else {
            return;
        };
        if !frac.is_finite() || !(0.0..=1.0).contains(&frac) {
            return;
        }
        Some(frac)
    };
    let resets_at_sec = obj
        .get("reset_time")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_timestamp);

    windows.insert(
        spec_id,
        AntigravityQuotaWindow {
            group,
            duration_minutes: duration,
            remaining_fraction,
            resets_at_sec,
            nearing_exhaustion: remaining_fraction
                .is_some_and(|frac| frac <= QUOTA_NEARING_EXHAUSTION_REMAINING_FRACTION),
        },
    );
}

/// Pure-Rust RFC 3339 / ISO-8601 timestamp parser returning positive Unix epoch
/// seconds in `1..=253_402_300_799` (rejecting epoch-0 / non-positive sentinels).
#[must_use]
pub fn parse_rfc3339_timestamp(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.len() < 20 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't'))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let year: i64 = trimmed.get(0..4)?.parse().ok()?;
    let month: i64 = trimmed.get(5..7)?.parse().ok()?;
    let day: i64 = trimmed.get(8..10)?.parse().ok()?;
    let hour: i64 = trimmed.get(11..13)?.parse().ok()?;
    let minute: i64 = trimmed.get(14..16)?.parse().ok()?;
    let second: i64 = trimmed.get(17..19)?.parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }

    let mut rest = trimmed.get(19..)?;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_end = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        if frac_end == 0 {
            return None;
        }
        rest = after_dot.get(frac_end..)?;
    }

    let tz_offset_sec: i64 = if rest.eq_ignore_ascii_case("z") {
        0
    } else {
        let sign: i64 = if let Some(r) = rest.strip_prefix('+') {
            rest = r;
            1
        } else {
            let r = rest.strip_prefix('-')?;
            rest = r;
            -1
        };
        let (tz_h, tz_m) = match rest.len() {
            5 if rest.as_bytes().get(2) == Some(&b':') => (
                rest.get(0..2)?.parse::<i64>().ok()?,
                rest.get(3..5)?.parse::<i64>().ok()?,
            ),
            4 => (
                rest.get(0..2)?.parse::<i64>().ok()?,
                rest.get(2..4)?.parse::<i64>().ok()?,
            ),
            _ => return None,
        };
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return None;
        }
        sign * (tz_h * 3_600 + tz_m * 60)
    };

    let days = days_from_civil(year, month, day);
    let unix_sec = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?
        .checked_sub(tz_offset_sec)?;

    (1..=MAX_RESET_TIMESTAMP_SEC)
        .contains(&unix_sec)
        .then_some(unix_sec)
}

#[cfg(test)]
fn parse_claude_usage_response(reply: &Value, now_utc_sec: i64) -> Vec<ClaudeQuotaWindow> {
    let Some(root) = reply.as_object() else {
        return Vec::new();
    };
    if root.get("is_error").and_then(Value::as_bool) == Some(true) {
        return Vec::new();
    }
    if let Some(subtype) = root.get("subtype").and_then(Value::as_str)
        && subtype != "success"
    {
        return Vec::new();
    }
    if let Some(kind) = root.get("type").and_then(Value::as_str)
        && kind != "result"
    {
        return Vec::new();
    }
    let Some(result_text) = root.get("result").and_then(Value::as_str) else {
        return Vec::new();
    };
    parse_claude_usage_text(result_text, now_utc_sec)
}

#[cfg(test)]
fn parse_claude_usage_text(text: &str, now_utc_sec: i64) -> Vec<ClaudeQuotaWindow> {
    let mut by_key: HashMap<(ClaudeQuotaBucket, u32), ClaudeQuotaWindow> = HashMap::new();
    for line in text.lines() {
        if let Some(window) = parse_claude_usage_line(line, now_utc_sec) {
            by_key
                .entry((window.bucket, window.duration_minutes))
                .or_insert(window);
        }
    }
    CLAUDE_WINDOW_ORDER
        .iter()
        .filter_map(|key| by_key.remove(key))
        .collect()
}

#[cfg(test)]
fn parse_claude_usage_line(line: &str, now_utc_sec: i64) -> Option<ClaudeQuotaWindow> {
    let (label, rest) = line.split_once(':')?;
    let (bucket, duration_minutes) = match label.trim().to_ascii_lowercase().as_str() {
        "current session" => (ClaudeQuotaBucket::AllModels, 300),
        "current week (all models)" => (ClaudeQuotaBucket::AllModels, 10_080),
        "current week (fable)" => (ClaudeQuotaBucket::Fable, 10_080),
        "current week (sonnet)" => (ClaudeQuotaBucket::Sonnet, 10_080),
        "current week (opus)" => (ClaudeQuotaBucket::Opus, 10_080),
        _ => return None,
    };
    let used_percent = parse_percent_used(rest)?;
    let resets_at_sec = extract_reset_clause(rest)
        .and_then(|reset_raw| parse_claude_reset_utc(reset_raw, now_utc_sec));
    Some(ClaudeQuotaWindow {
        bucket,
        duration_minutes,
        used_percent,
        resets_at_sec,
        nearing_exhaustion: used_percent >= QUOTA_NEARING_EXHAUSTION_USED_PERCENT,
    })
}

#[cfg(test)]
fn parse_percent_used(rest: &str) -> Option<u8> {
    let (before_pct, _) = rest.split_once('%')?;
    let digits = before_pct.trim();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let pct: u8 = digits.parse().ok()?;
    (pct <= 100).then_some(pct)
}

#[cfg(test)]
fn extract_reset_clause(rest: &str) -> Option<&str> {
    let lowered = rest.to_ascii_lowercase();
    let idx = lowered.find("resets ")?;
    let after = rest.get(idx + "resets ".len()..)?.trim();
    if after.is_empty() { None } else { Some(after) }
}

#[cfg(test)]
fn parse_claude_reset_utc(raw: &str, now_utc_sec: i64) -> Option<i64> {
    let mut cleaned = raw.trim().trim_end_matches('.').trim();
    if cleaned.len() >= 5 && cleaned[cleaned.len() - 5..].eq_ignore_ascii_case("(utc)") {
        cleaned = cleaned[..cleaned.len() - 5].trim();
    }
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.len() >= 20
        && cleaned.as_bytes().get(4) == Some(&b'-')
        && let Some(ts) = parse_rfc3339_timestamp(cleaned)
    {
        return Some(ts);
    }

    let lowered = cleaned.to_ascii_lowercase();
    if let Some(at_idx) = lowered.find(" at ") {
        let date_part = cleaned.get(..at_idx)?.trim();
        let time_part = cleaned.get(at_idx + 4..)?.trim();
        let (hour, minute) = parse_ampm_time(time_part)?;
        let (month, day, explicit_year) = parse_month_day_optional_year(date_part)?;
        let time_of_day = hour * 3_600 + minute * 60;

        if let Some(year) = explicit_year {
            return build_valid_utc_timestamp(year, month, day, time_of_day);
        }
        if now_utc_sec <= 0 {
            return None;
        }
        let (now_year, _, _) = civil_from_days(now_utc_sec.div_euclid(86_400));
        if let Some(ts) = build_valid_utc_timestamp(now_year, month, day, time_of_day)
            && ts >= now_utc_sec.saturating_sub(48 * 3_600)
        {
            return Some(ts);
        }
        return build_valid_utc_timestamp(now_year + 1, month, day, time_of_day);
    }

    let (hour, minute) = parse_ampm_time(cleaned)?;
    if now_utc_sec <= 0 {
        return None;
    }
    let now_days = now_utc_sec.div_euclid(86_400);
    let mut candidate = now_days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60)?;
    if candidate <= now_utc_sec {
        candidate = candidate.checked_add(86_400)?;
    }
    (1..=MAX_RESET_TIMESTAMP_SEC)
        .contains(&candidate)
        .then_some(candidate)
}

#[cfg(test)]
fn build_valid_utc_timestamp(year: i64, month: i64, day: i64, time_of_day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return None;
    }
    let ts = days_from_civil(year, month, day)
        .checked_mul(86_400)?
        .checked_add(time_of_day)?;
    (1..=MAX_RESET_TIMESTAMP_SEC).contains(&ts).then_some(ts)
}

#[cfg(test)]
fn parse_ampm_time(raw: &str) -> Option<(i64, i64)> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let (clock, is_pm) = if let Some(prefix) = trimmed.strip_suffix("am") {
        (prefix.trim(), false)
    } else {
        let prefix = trimmed.strip_suffix("pm")?;
        (prefix.trim(), true)
    };
    let (hour_12, minute) = if let Some((h_str, m_str)) = clock.split_once(':') {
        if m_str.len() != 2 || !m_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        (h_str.parse::<i64>().ok()?, m_str.parse::<i64>().ok()?)
    } else {
        (clock.parse::<i64>().ok()?, 0)
    };
    if !(1..=12).contains(&hour_12) || !(0..=59).contains(&minute) {
        return None;
    }
    let hour_24 = match (hour_12, is_pm) {
        (12, false) => 0,
        (12, true) => 12,
        (h, false) => h,
        (h, true) => h + 12,
    };
    Some((hour_24, minute))
}

#[cfg(test)]
fn parse_month_day_optional_year(raw: &str) -> Option<(i64, i64, Option<i64>)> {
    let tokens: Vec<&str> = raw
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|part| !part.is_empty())
        .collect();
    if tokens.len() != 2 && tokens.len() != 3 {
        return None;
    }
    let month = parse_english_month(tokens[0])?;
    let day: i64 = tokens[1].parse().ok()?;
    let year = if let Some(year_token) = tokens.get(2) {
        let parsed: i64 = year_token.parse().ok()?;
        if !(1970..=9999).contains(&parsed) {
            return None;
        }
        Some(parsed)
    } else {
        None
    };
    Some((month, day, year))
}

#[cfg(test)]
fn parse_english_month(token: &str) -> Option<i64> {
    match token.to_ascii_lowercase().as_str() {
        "jan" | "january" => Some(1),
        "feb" | "february" => Some(2),
        "mar" | "march" => Some(3),
        "apr" | "april" => Some(4),
        "may" => Some(5),
        "jun" | "june" => Some(6),
        "jul" | "july" => Some(7),
        "aug" | "august" => Some(8),
        "sep" | "sept" | "september" => Some(9),
        "oct" | "october" => Some(10),
        "nov" | "november" => Some(11),
        "dec" | "december" => Some(12),
        _ => None,
    }
}

#[cfg(test)]
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn rfc3339_timestamp_parses_utc_and_offsets_without_dependencies() {
        assert_eq!(parse_rfc3339_timestamp("1970-01-01T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_timestamp("1970-01-01T09:00:00+09:00"), None);
        assert_eq!(parse_rfc3339_timestamp("1969-12-31T23:59:59Z"), None);
        assert_eq!(parse_rfc3339_timestamp("1970-01-01T00:00:01Z"), Some(1));
        assert_eq!(
            parse_rfc3339_timestamp("2026-11-22T09:00:00+09:00"),
            Some(1_795_305_600)
        );
        assert_eq!(
            parse_rfc3339_timestamp("2026-11-22T09:00:00+09:00"),
            parse_rfc3339_timestamp("2026-11-22T00:00:00.500Z")
        );
        assert!(parse_rfc3339_timestamp("2026-11-22T00:00:00").is_none());
        assert!(parse_rfc3339_timestamp("2026-02-29T00:00:00Z").is_none());
    }

    #[test]
    fn quota_window_parsers_normalize_epoch_zero_and_non_positive_resets_to_none() {
        let agy_reply = serde_json::json!({
            "status": "SUCCESS",
            "num_turns": 0,
            "command": {
                "name": "usage",
                "data": {
                    "groups": [{
                        "buckets": [
                            {
                                "id": "gemini-5h",
                                "remaining_fraction": 0.92,
                                "reset_time": "2026-11-22T00:00:00Z"
                            },
                            {
                                "id": "3p-5h",
                                "remaining_fraction": 1.0,
                                "reset_time": "1970-01-01T00:00:00Z"
                            },
                            {
                                "id": "3p-weekly",
                                "remaining_fraction": 1.0,
                                "reset_time": "1970-01-01T09:00:00+09:00"
                            }
                        ]
                    }]
                }
            }
        });
        let windows = parse_agy_windows(&agy_reply);
        assert_eq!(windows.len(), 3);
        assert_eq!(windows[0].group, AntigravityQuotaGroup::Gemini);
        assert_eq!(windows[0].resets_at_sec, Some(1_795_305_600));
        assert_eq!(windows[1].group, AntigravityQuotaGroup::ClaudeGptOss);
        assert_eq!(windows[1].remaining_fraction, Some(1.0));
        assert_eq!(windows[1].resets_at_sec, None);
        assert_eq!(windows[2].group, AntigravityQuotaGroup::ClaudeGptOss);
        assert_eq!(windows[2].remaining_fraction, Some(1.0));
        assert_eq!(windows[2].resets_at_sec, None);

        let codex_zero = parse_codex_window(&serde_json::json!({
            "usedPercent": 0,
            "windowDurationMins": 300,
            "resetsAt": 0
        }));
        assert_eq!(codex_zero.and_then(|w| w.resets_at_sec), None);

        let codex_neg = parse_codex_window(&serde_json::json!({
            "usedPercent": 0,
            "windowDurationMins": 300,
            "resetsAt": -10
        }));
        assert_eq!(codex_neg.and_then(|w| w.resets_at_sec), None);

        let codex_pos = parse_codex_window(&serde_json::json!({
            "usedPercent": 20,
            "windowDurationMins": 300,
            "resetsAt": 1_795_305_600
        }));
        assert_eq!(codex_pos.and_then(|w| w.resets_at_sec), Some(1_795_305_600));
    }

    #[test]
    fn passive_quotas_report_only_observed_limit_data_without_inventing_windows() {
        let prober = QuotaProber::new();
        let aged_ms = epoch_ms().saturating_sub(250);
        if let Ok(mut guard) = prober.passive.lock() {
            guard.codex = Some(PassiveProviderSnapshot {
                observed_at_ms: aged_ms,
                state: CliQuotaState::Limited,
                rate_limit: Some(CliRateLimitDetail {
                    resets_at_sec: Some(1_795_309_200),
                    retry_after_sec: None,
                    window_kind: Some("five_hour".to_owned()),
                }),
                error_code: Some(CliErrorCode::CliQuotaExhausted),
                codex_primary: None,
                codex_secondary: None,
                codex_account_observed_at_ms: None,
            });
            guard.agy = Some(PassiveProviderSnapshot {
                observed_at_ms: aged_ms.saturating_add(50),
                state: CliQuotaState::Limited,
                rate_limit: Some(CliRateLimitDetail {
                    resets_at_sec: None,
                    retry_after_sec: Some(15),
                    window_kind: Some("five_hour".to_owned()),
                }),
                error_code: Some(CliErrorCode::CliRateLimited),
                codex_primary: None,
                codex_secondary: None,
                codex_account_observed_at_ms: None,
            });
            guard.claude = Some(PassiveProviderSnapshot {
                observed_at_ms: aged_ms.saturating_sub(50),
                state: CliQuotaState::Unreported,
                rate_limit: None,
                error_code: None,
                codex_primary: None,
                codex_secondary: None,
                codex_account_observed_at_ms: None,
            });
        }

        let resp = prober.read_quotas_passive(
            Some("/nonexistent/mock-codex"),
            Some("/nonexistent/mock-agy"),
            Some("/nonexistent/mock-claude"),
            None,
            None,
            None,
            None,
            true,
        );

        assert_eq!(resp.observed_at_ms, Some(aged_ms.saturating_add(50)));
        assert_eq!(resp.codex_state, CliQuotaState::Limited);
        assert!(resp.primary.is_none());
        assert!(resp.secondary.is_none());
        assert_eq!(resp.codex_observed_at_ms, Some(aged_ms));
        assert_eq!(
            resp.codex_rate_limit
                .as_ref()
                .and_then(|detail| detail.window_kind.as_deref()),
            Some("five_hour")
        );

        assert_eq!(resp.antigravity.state, CliQuotaState::Limited);
        assert!(resp.antigravity.windows.is_empty());
        assert_eq!(
            resp.antigravity.observed_at_ms,
            Some(aged_ms.saturating_add(50))
        );
        assert_eq!(
            resp.antigravity
                .rate_limit
                .as_ref()
                .and_then(|detail| detail.retry_after_sec),
            Some(15)
        );

        assert_eq!(resp.claude.state, CliQuotaState::Unreported);
        assert!(resp.claude.windows.is_empty());
        assert_eq!(resp.claude.observed_at_ms, Some(aged_ms.saturating_sub(50)));
    }

    #[test]
    fn codex_account_windows_merge_sparse_updates_and_survive_unreported_runs() {
        let prober = QuotaProber::new();
        let now_sec = i64::try_from(epoch_ms() / 1_000).unwrap_or(i64::MAX);
        let first_update = observed_codex_quota_windows(now_sec, epoch_ms().saturating_sub(10_000));
        let mut response = run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None);
        response.usage_receipt = Some(CliExecutionUsageReceipt {
            codex_quota_update: Some(first_update),
            ..CliExecutionUsageReceipt::default()
        });
        prober.observe_run_response(&response);

        let sparse_update = CodexQuotaUpdate {
            secondary: Some(CodexQuotaWindow {
                used_percent: 19,
                duration_minutes: Some(10_080),
                resets_at_sec: Some(now_sec.saturating_add(900)),
                nearing_exhaustion: false,
            }),
            observed_at_ms: epoch_ms().saturating_add(1),
            ..CodexQuotaUpdate::default()
        };
        let mut unreported =
            run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None);
        unreported.usage_receipt = Some(CliExecutionUsageReceipt {
            codex_quota_update: Some(sparse_update),
            ..CliExecutionUsageReceipt::default()
        });
        prober.observe_run_response(&unreported);
        prober.observe_run_response(&run_response(
            CliProvider::Codex,
            ExecutionStatus::Completed,
            None,
            None,
        ));
        prober.observe_run_response(&run_response(
            CliProvider::Agy,
            ExecutionStatus::Completed,
            None,
            None,
        ));

        let response = prober.read_quotas_passive(None, None, None, None, None, None, None, true);
        assert_eq!(response.codex_state, CliQuotaState::Available);
        assert_eq!(
            response.primary.as_ref().map(|window| window.used_percent),
            Some(31)
        );
        assert_eq!(
            response
                .secondary
                .as_ref()
                .map(|window| window.used_percent),
            Some(19)
        );
        assert!(response.codex_account_observed_at_ms.is_some());
    }

    #[test]
    fn codex_account_windows_expire_and_stale_updates_cannot_restore_after_switch() {
        let prober = QuotaProber::new();
        let now_sec = i64::try_from(epoch_ms() / 1_000).unwrap_or(i64::MAX);
        let first_update = observed_codex_quota_windows(now_sec, epoch_ms().saturating_sub(10_000));
        let mut initial = run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None);
        initial.usage_receipt = Some(CliExecutionUsageReceipt {
            codex_quota_update: Some(first_update.clone()),
            ..CliExecutionUsageReceipt::default()
        });
        prober.observe_run_response(&initial);

        let expired_update = CodexQuotaUpdate {
            primary: Some(CodexQuotaWindow {
                used_percent: 99,
                duration_minutes: Some(300),
                resets_at_sec: Some(now_sec.saturating_sub(1)),
                nearing_exhaustion: true,
            }),
            observed_at_ms: epoch_ms().saturating_add(2),
            ..CodexQuotaUpdate::default()
        };
        let mut expired = run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None);
        expired.usage_receipt = Some(CliExecutionUsageReceipt {
            codex_quota_update: Some(expired_update),
            ..CliExecutionUsageReceipt::default()
        });
        prober.observe_run_response(&expired);
        let after_expiry =
            prober.read_quotas_passive(None, None, None, None, None, None, None, false);
        assert!(after_expiry.primary.is_none());
        assert_eq!(
            after_expiry
                .secondary
                .as_ref()
                .map(|window| window.used_percent),
            Some(12)
        );

        prober.invalidate_cache();
        let mut stale = run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None);
        stale.usage_receipt = Some(CliExecutionUsageReceipt {
            codex_quota_update: Some(first_update),
            ..CliExecutionUsageReceipt::default()
        });
        prober.observe_run_response(&stale);
        let after_switch =
            prober.read_quotas_passive(None, None, None, None, None, None, None, false);
        assert!(after_switch.primary.is_none());
        assert!(after_switch.secondary.is_none());
    }

    #[test]
    fn older_full_codex_quota_update_cannot_clear_a_newer_observation() {
        let prober = QuotaProber::new();
        let now_sec = i64::try_from(epoch_ms() / 1_000).unwrap_or(i64::MAX);
        let mut newer_update = observed_codex_quota_windows(now_sec, 200);
        if let Some(primary) = newer_update.primary.as_mut() {
            primary.used_percent = 74;
        }
        if let Some(secondary) = newer_update.secondary.as_mut() {
            secondary.used_percent = 64;
        }
        let mut older_update = observed_codex_quota_windows(now_sec, 100);
        if let Some(primary) = older_update.primary.as_mut() {
            primary.used_percent = 14;
        }
        if let Some(secondary) = older_update.secondary.as_mut() {
            secondary.used_percent = 24;
        }

        for update in [newer_update, older_update] {
            let mut response =
                run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None);
            response.usage_receipt = Some(CliExecutionUsageReceipt {
                codex_quota_update: Some(update),
                ..CliExecutionUsageReceipt::default()
            });
            prober.observe_run_response(&response);
        }

        let response = prober.read_quotas_passive(None, None, None, None, None, None, None, false);
        assert_eq!(
            response.primary.as_ref().map(|window| window.used_percent),
            Some(74)
        );
        assert_eq!(
            response
                .secondary
                .as_ref()
                .map(|window| window.used_percent),
            Some(64)
        );
        assert_eq!(response.codex_account_observed_at_ms, Some(200));
    }

    #[test]
    fn in_flight_response_from_invalidated_codex_config_is_ignored() {
        let prober = QuotaProber::new();
        let prior_epoch = prober.begin_run_epoch();
        prober.invalidate_cache();
        let current_epoch = prober.begin_run_epoch();
        let now_sec = i64::try_from(epoch_ms() / 1_000).unwrap_or(i64::MAX);

        let mut current_update =
            observed_codex_quota_windows(now_sec, epoch_ms().saturating_add(100));
        if let Some(primary) = current_update.primary.as_mut() {
            primary.used_percent = 51;
        }
        let mut current_response =
            run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None);
        current_response.usage_receipt = Some(CliExecutionUsageReceipt {
            codex_quota_update: Some(current_update),
            ..CliExecutionUsageReceipt::default()
        });
        prober.observe_run_response_for_epoch(&current_response, current_epoch);

        let mut stale_update =
            observed_codex_quota_windows(now_sec, epoch_ms().saturating_add(200));
        if let Some(primary) = stale_update.primary.as_mut() {
            primary.used_percent = 99;
        }
        let mut stale_response = run_response(
            CliProvider::Codex,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliRateLimited),
            None,
        );
        stale_response.usage_receipt = Some(CliExecutionUsageReceipt {
            codex_quota_update: Some(stale_update),
            ..CliExecutionUsageReceipt::default()
        });
        prober.observe_run_response_for_epoch(&stale_response, prior_epoch);

        let response = prober.read_quotas_passive(None, None, None, None, None, None, None, false);
        assert_eq!(response.codex_state, CliQuotaState::Available);
        assert_eq!(
            response.primary.as_ref().map(|window| window.used_percent),
            Some(51)
        );
    }

    fn observed_codex_quota_windows(now_sec: i64, observed_at_ms: u64) -> CodexQuotaUpdate {
        CodexQuotaUpdate {
            clear_previous: true,
            primary: Some(CodexQuotaWindow {
                used_percent: 31,
                duration_minutes: Some(300),
                resets_at_sec: Some(now_sec.saturating_add(300)),
                nearing_exhaustion: false,
            }),
            secondary: Some(CodexQuotaWindow {
                used_percent: 12,
                duration_minutes: Some(10_080),
                resets_at_sec: Some(now_sec.saturating_add(600)),
                nearing_exhaustion: false,
            }),
            observed_at_ms,
        }
    }

    fn run_response(
        provider: CliProvider,
        execution_status: ExecutionStatus,
        error_code: Option<CliErrorCode>,
        rate_limit: Option<CliRateLimitDetail>,
    ) -> CliRunResponse {
        CliRunResponse {
            run_id: "quota-observation".to_owned(),
            provider,
            model_id: "test-model".to_owned(),
            effect: "high".to_owned(),
            workspace_bound: false,
            execution_status,
            process_reclamation: crate::types::ProcessReclamationOutcome::Reaped,
            error_code,
            rate_limit,
            diagnostic: None,
            exit_code: None,
            reply: None,
            reasoning_summary: None,
            usage_receipt: None,
            events: Vec::new(),
            pid: Some(42),
            pgid: Some(42),
            boot_id: None,
            process_start_time: None,
            stdout_truncated: false,
            stderr_truncated: false,
            latency_ms: 0,
            provider_session_id: None,
            warm_hit: false,
            session_trace: None,
        }
    }

    #[test]
    fn provider_runs_report_unreported_error_and_limit_states_independently() {
        let prober = QuotaProber::new();
        prober.observe_run_response(&run_response(
            CliProvider::Codex,
            ExecutionStatus::Completed,
            None,
            None,
        ));
        prober.observe_run_response(&run_response(
            CliProvider::Agy,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliAuthRequired),
            None,
        ));
        prober.observe_run_response(&run_response(
            CliProvider::Claude,
            ExecutionStatus::Unavailable,
            Some(CliErrorCode::CliQuotaExhausted),
            Some(CliRateLimitDetail {
                retry_after_sec: Some(30),
                resets_at_sec: Some(1_795_309_200),
                window_kind: Some("five_hour".to_owned()),
            }),
        ));

        let read = |prober: &QuotaProber| {
            prober.read_quotas_passive(None, None, None, None, None, None, None, true)
        };
        let first = read(&prober);
        assert_eq!(first.codex_state, CliQuotaState::Unreported);
        assert_eq!(first.antigravity.state, CliQuotaState::Error);
        assert_eq!(
            first.antigravity.error_code,
            Some(CliErrorCode::CliAuthRequired)
        );
        assert_eq!(first.claude.state, CliQuotaState::Limited);
        assert_eq!(
            first
                .claude
                .rate_limit
                .as_ref()
                .and_then(|detail| detail.retry_after_sec),
            Some(30)
        );
        assert!(first.primary.is_none() && first.secondary.is_none());
        assert!(first.antigravity.windows.is_empty());
        assert!(first.claude.windows.is_empty());
        assert!(first.codex_observed_at_ms.is_some());
        assert!(first.antigravity.observed_at_ms.is_some());
        assert!(first.claude.observed_at_ms.is_some());

        let second = read(&prober);
        assert_eq!(second.observed_at_ms, first.observed_at_ms);
        assert_eq!(second.codex_observed_at_ms, first.codex_observed_at_ms);
        assert_eq!(
            second.antigravity.observed_at_ms,
            first.antigravity.observed_at_ms
        );
        assert_eq!(second.claude.observed_at_ms, first.claude.observed_at_ms);
    }

    #[test]
    fn claude_usage_parser_handles_utc_dates_minutes_year_rollover_and_errors() {
        let now_dec_2026 = parse_rfc3339_timestamp("2026-12-29T15:00:00Z").unwrap_or(0);
        assert_eq!(civil_from_days(days_from_civil(2028, 2, 29)), (2028, 2, 29));

        let reply = serde_json::json!({
            "type": "result",
            "subtype": "success",
            "is_error": false,
            "result": concat!(
                "Current session: 2% used · resets 8:10pm (UTC)\n",
                "Current week (all models): 7% used · resets Dec 30 at 7pm (UTC)\n",
                "Current week (Fable): 14% used · resets Jan 3 at 12am (UTC)\n",
                "Current week (Sonnet): 0% used · resets 1970-01-01T00:00:00Z\n",
                "Current week (Opus): 50% used · resets not-a-date\n",
            )
        });
        let windows = parse_claude_usage_response(&reply, now_dec_2026);
        assert_eq!(windows.len(), 5);
        assert_eq!(windows[0].bucket, ClaudeQuotaBucket::AllModels);
        assert_eq!(windows[0].duration_minutes, 300);
        assert_eq!(windows[0].used_percent, 2);
        assert_eq!(
            windows[0].resets_at_sec,
            parse_rfc3339_timestamp("2026-12-29T20:10:00Z")
        );
        assert_eq!(windows[1].bucket, ClaudeQuotaBucket::AllModels);
        assert_eq!(windows[1].duration_minutes, 10_080);
        assert_eq!(
            windows[1].resets_at_sec,
            parse_rfc3339_timestamp("2026-12-30T19:00:00Z")
        );
        assert_eq!(windows[2].bucket, ClaudeQuotaBucket::Fable);
        assert_eq!(
            windows[2].resets_at_sec,
            parse_rfc3339_timestamp("2027-01-03T00:00:00Z")
        );
        assert_eq!(windows[3].bucket, ClaudeQuotaBucket::Sonnet);
        assert_eq!(windows[3].resets_at_sec, None);
        assert_eq!(windows[4].bucket, ClaudeQuotaBucket::Opus);
        assert_eq!(windows[4].used_percent, 50);
        assert_eq!(windows[4].resets_at_sec, None);

        let err_reply = serde_json::json!({
            "type": "result",
            "subtype": "error_during_execution",
            "is_error": true,
            "result": "Current session: 2% used · resets Dec 30 at 7pm (UTC)"
        });
        assert!(parse_claude_usage_response(&err_reply, now_dec_2026).is_empty());
    }

    #[test]
    fn quota_nearing_exhaustion_threshold_boundary_for_all_providers() -> TestResult {
        let codex_94 = parse_codex_window(&serde_json::json!({
            "usedPercent": 94,
            "windowDurationMins": 300,
            "resetsAt": 1_800_000_000
        }))
        .ok_or("codex 94")?;
        let codex_95 = parse_codex_window(&serde_json::json!({
            "usedPercent": 95,
            "windowDurationMins": 300,
            "resetsAt": 1_800_000_000
        }))
        .ok_or("codex 95")?;
        assert!(!codex_94.nearing_exhaustion);
        assert!(codex_95.nearing_exhaustion);

        let agy_reply = serde_json::json!({
            "status": "SUCCESS",
            "num_turns": 0,
            "command": {
                "name": "usage",
                "data": {
                    "groups": [{
                        "buckets": [
                            { "id": "gemini-5h", "remaining_fraction": 0.06, "reset_time": "2026-11-22T00:00:00Z" },
                            { "id": "gemini-weekly", "remaining_fraction": 0.05, "reset_time": "2026-11-22T00:00:00Z" },
                            { "id": "3p-5h", "disabled": true, "reset_time": "2026-11-22T00:00:00Z" }
                        ]
                    }]
                }
            }
        });
        let agy_windows = parse_agy_windows(&agy_reply);
        assert_eq!(agy_windows.len(), 3);
        assert!(!agy_windows[0].nearing_exhaustion);
        assert!(agy_windows[1].nearing_exhaustion);
        assert!(!agy_windows[2].nearing_exhaustion);

        let claude_windows = parse_claude_usage_text(
            "Current session: 94% used · resets 2026-12-01T00:00:00Z\nCurrent week (all models): 95% used · resets 2026-12-07T00:00:00Z\n",
            1_795_000_000,
        );
        assert_eq!(claude_windows.len(), 2);
        assert!(!claude_windows[0].nearing_exhaustion);
        assert!(claude_windows[1].nearing_exhaustion);
        Ok(())
    }
}
