//! Pure-passive CLI quota telemetry coordinator and RFC 3339 timestamp parser.

use std::sync::{Arc, Mutex};

use crate::discovery::epoch_ms;
use crate::types::{
    AntigravityQuotas, ClaudeQuotas, CliErrorCode, CliProvider, CliQuotaState, CliQuotasResponse,
    CliRateLimitDetail, CliRunResponse, CodexQuotaWindow, ExecutionStatus,
    QUOTA_NEARING_EXHAUSTION_USED_PERCENT,
};

const MAX_RESET_TIMESTAMP_SEC: i64 = 253_402_300_799;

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
        Self {
            passive: Arc::new(Mutex::new(PassiveQuotaTelemetry::default())),
        }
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
        if response.provider == CliProvider::Codex && run_epoch != guard.codex_config_epoch {
            return;
        }
        let codex_invalidated_at_ms = guard.codex_invalidated_at_ms;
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
            let update_is_fresh = codex_invalidated_at_ms
                .is_none_or(|invalidated_at| update.observed_at_ms > invalidated_at);
            let update_is_not_older = codex_account_observed_at_ms
                .is_none_or(|prior_ms| update.observed_at_ms >= prior_ms);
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
    #[must_use]
    pub fn read_quotas_passive(&self) -> CliQuotasResponse {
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

fn parse_ascii_i64(slice: &str) -> Option<i64> {
    if slice.is_empty() || !slice.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    slice.parse::<i64>().ok()
}

/// Pure-Rust RFC 3339 / ISO-8601 timestamp parser validating exact calendar
/// days-in-month (including leap years). When `allow_non_positive` is `false`,
/// restricts output to `1..=253_402_300_799` (rejecting epoch-0 / negative sentinels).
#[must_use]
pub(crate) fn parse_rfc3339_unix_sec(raw: &str, allow_non_positive: bool) -> Option<i64> {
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
    let year = parse_ascii_i64(trimmed.get(0..4)?)?;
    let month = parse_ascii_i64(trimmed.get(5..7)?)?;
    let day = parse_ascii_i64(trimmed.get(8..10)?)?;
    let hour = parse_ascii_i64(trimmed.get(11..13)?)?;
    let minute = parse_ascii_i64(trimmed.get(14..16)?)?;
    let second = parse_ascii_i64(trimmed.get(17..19)?)?;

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
        let frac_end = after_dot.bytes().take_while(u8::is_ascii_digit).count();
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
                parse_ascii_i64(rest.get(0..2)?)?,
                parse_ascii_i64(rest.get(3..5)?)?,
            ),
            4 => (
                parse_ascii_i64(rest.get(0..2)?)?,
                parse_ascii_i64(rest.get(2..4)?)?,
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

    if allow_non_positive {
        Some(unix_sec)
    } else {
        (1..=MAX_RESET_TIMESTAMP_SEC)
            .contains(&unix_sec)
            .then_some(unix_sec)
    }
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
    use crate::types::{CliExecutionUsageReceipt, CodexQuotaUpdate, ProcessReclamationOutcome};

    #[test]
    fn rfc3339_unix_sec_validates_calendar_days_and_offsets() {
        assert_eq!(parse_rfc3339_unix_sec("1970-01-01T00:00:00Z", false), None);
        assert_eq!(
            parse_rfc3339_unix_sec("1970-01-01T00:00:00Z", true),
            Some(0)
        );
        assert_eq!(
            parse_rfc3339_unix_sec("1970-01-01T09:00:00+09:00", false),
            None
        );
        assert_eq!(parse_rfc3339_unix_sec("1969-12-31T23:59:59Z", false), None);
        assert_eq!(
            parse_rfc3339_unix_sec("1969-12-31T23:59:59Z", true),
            Some(-1)
        );
        assert_eq!(
            parse_rfc3339_unix_sec("1970-01-01T00:00:01Z", false),
            Some(1)
        );
        assert_eq!(
            parse_rfc3339_unix_sec("2026-11-22T09:00:00+09:00", false),
            Some(1_795_305_600)
        );
        assert_eq!(
            parse_rfc3339_unix_sec("2026-11-22T09:00:00+09:00", false),
            parse_rfc3339_unix_sec("2026-11-22T00:00:00.500Z", false)
        );
        assert!(parse_rfc3339_unix_sec("2026-11-22T00:00:00", true).is_none());
        assert!(parse_rfc3339_unix_sec("2026-02-29T00:00:00Z", true).is_none());
        assert!(parse_rfc3339_unix_sec("2026-02-31T00:00:00Z", true).is_none());
        assert!(parse_rfc3339_unix_sec("2028-02-29T00:00:00Z", false).is_some());
    }

    #[test]
    fn codex_quota_window_from_protocol_enforces_bounds_and_threshold() {
        assert!(codex_quota_window_from_protocol(-1, Some(300), Some(1)).is_none());
        assert!(codex_quota_window_from_protocol(101, Some(300), Some(1)).is_none());
        let w94 = codex_quota_window_from_protocol(94, Some(0), Some(0));
        assert_eq!(w94.as_ref().map(|w| w.nearing_exhaustion), Some(false));
        assert_eq!(w94.as_ref().and_then(|w| w.duration_minutes), None);
        assert_eq!(w94.as_ref().and_then(|w| w.resets_at_sec), None);
        let w95 =
            codex_quota_window_from_protocol(95, Some(525_600), Some(MAX_RESET_TIMESTAMP_SEC));
        assert_eq!(w95.as_ref().map(|w| w.nearing_exhaustion), Some(true));
        assert_eq!(w95.as_ref().and_then(|w| w.duration_minutes), Some(525_600));
        assert_eq!(
            w95.as_ref().and_then(|w| w.resets_at_sec),
            Some(MAX_RESET_TIMESTAMP_SEC)
        );
        let over =
            codex_quota_window_from_protocol(10, Some(525_601), Some(MAX_RESET_TIMESTAMP_SEC + 1));
        assert_eq!(over.as_ref().and_then(|w| w.duration_minutes), None);
        assert_eq!(over.as_ref().and_then(|w| w.resets_at_sec), None);
    }

    #[test]
    fn codex_account_windows_merge_sparse_updates_and_survive_unreported_runs() {
        let prober = QuotaProber::new();
        let epoch = prober.begin_run_epoch();
        let now_sec = i64::try_from(epoch_ms() / 1_000).unwrap_or(i64::MAX);
        let first_update = observed_codex_quota_windows(now_sec, epoch_ms().saturating_sub(10_000));
        let mut response = run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None);
        response.usage_receipt = Some(CliExecutionUsageReceipt {
            codex_quota_update: Some(first_update),
            ..CliExecutionUsageReceipt::default()
        });
        prober.observe_run_response_for_epoch(&response, epoch);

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
        prober.observe_run_response_for_epoch(&unreported, epoch);
        prober.observe_run_response_for_epoch(
            &run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None),
            epoch,
        );
        prober.observe_run_response_for_epoch(
            &run_response(CliProvider::Agy, ExecutionStatus::Completed, None, None),
            epoch,
        );

        let response = prober.read_quotas_passive();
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
        let epoch = prober.begin_run_epoch();
        let now_sec = i64::try_from(epoch_ms() / 1_000).unwrap_or(i64::MAX);
        let first_update = observed_codex_quota_windows(now_sec, epoch_ms().saturating_sub(10_000));
        let mut initial = run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None);
        initial.usage_receipt = Some(CliExecutionUsageReceipt {
            codex_quota_update: Some(first_update.clone()),
            ..CliExecutionUsageReceipt::default()
        });
        prober.observe_run_response_for_epoch(&initial, epoch);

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
        prober.observe_run_response_for_epoch(&expired, epoch);
        let after_expiry = prober.read_quotas_passive();
        assert!(after_expiry.primary.is_none());
        assert_eq!(
            after_expiry
                .secondary
                .as_ref()
                .map(|window| window.used_percent),
            Some(12)
        );

        prober.invalidate_cache();
        let after_epoch = prober.begin_run_epoch();
        let mut stale = run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None);
        stale.usage_receipt = Some(CliExecutionUsageReceipt {
            codex_quota_update: Some(first_update),
            ..CliExecutionUsageReceipt::default()
        });
        prober.observe_run_response_for_epoch(&stale, after_epoch);
        let after_switch = prober.read_quotas_passive();
        assert!(after_switch.primary.is_none());
        assert!(after_switch.secondary.is_none());
    }

    #[test]
    fn older_full_codex_quota_update_cannot_clear_a_newer_observation() {
        let prober = QuotaProber::new();
        let epoch = prober.begin_run_epoch();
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
            prober.observe_run_response_for_epoch(&response, epoch);
        }

        let response = prober.read_quotas_passive();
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

        let response = prober.read_quotas_passive();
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
            process_reclamation: ProcessReclamationOutcome::Reaped,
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
            mcp_receipt: None,
        }
    }

    #[test]
    fn provider_runs_report_unreported_error_and_limit_states_independently() {
        let prober = QuotaProber::new();
        let epoch = prober.begin_run_epoch();
        prober.observe_run_response_for_epoch(
            &run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None),
            epoch,
        );
        prober.observe_run_response_for_epoch(
            &run_response(
                CliProvider::Agy,
                ExecutionStatus::Failed,
                Some(CliErrorCode::CliAuthRequired),
                None,
            ),
            epoch,
        );
        prober.observe_run_response_for_epoch(
            &run_response(
                CliProvider::Claude,
                ExecutionStatus::Unavailable,
                Some(CliErrorCode::CliQuotaExhausted),
                Some(CliRateLimitDetail {
                    retry_after_sec: Some(30),
                    resets_at_sec: Some(1_795_309_200),
                    window_kind: Some("five_hour".to_owned()),
                }),
            ),
            epoch,
        );

        let first = prober.read_quotas_passive();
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

        let second = prober.read_quotas_passive();
        assert_eq!(second.observed_at_ms, first.observed_at_ms);
        assert_eq!(second.codex_observed_at_ms, first.codex_observed_at_ms);
        assert_eq!(
            second.antigravity.observed_at_ms,
            first.antigravity.observed_at_ms
        );
        assert_eq!(second.claude.observed_at_ms, first.claude.observed_at_ms);
    }
}
