//! Pure-passive CLI quota telemetry coordinator.

use std::sync::{Arc, Mutex};

use crate::discovery::epoch_ms;
use crate::rfc3339::MAX_RESET_TIMESTAMP_SEC;
use crate::types::{
    AntigravityQuotas, ClaudeQuotas, CliErrorCode, CliProvider, CliQuotaState, CliQuotasResponse,
    CliRateLimitDetail, CliRunResponse, CodexQuotaUpdate, CodexQuotaWindow, ExecutionStatus,
    QUOTA_NEARING_EXHAUSTION_USED_PERCENT,
};

/// Outcome of the latest run of one provider.
#[derive(Debug, Clone, Default)]
struct RunObservation {
    observed_at_ms: Option<u64>,
    state: CliQuotaState,
    rate_limit: Option<CliRateLimitDetail>,
    error_code: Option<CliErrorCode>,
}

#[derive(Debug, Clone, Default)]
struct CodexAccountWindows {
    primary: Option<CodexQuotaWindow>,
    secondary: Option<CodexQuotaWindow>,
    observed_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct PassiveQuotaTelemetry {
    codex: RunObservation,
    codex_account: CodexAccountWindows,
    agy: RunObservation,
    claude: RunObservation,
    codex_invalidated_at_ms: Option<u64>,
    codex_config_epoch: u64,
}

/// Zero-subprocess passive CLI quota telemetry coordinator populated solely
/// from completed or rate-limited CLI run responses.
#[derive(Debug, Clone, Default)]
pub struct QuotaProber {
    passive: Arc<Mutex<PassiveQuotaTelemetry>>,
}

impl QuotaProber {
    /// Capture the Codex configuration identity associated with a run before launch.
    #[must_use]
    pub fn begin_run_epoch(&self) -> u64 {
        self.passive
            .lock()
            .map_or(u64::MAX, |guard| guard.codex_config_epoch)
    }

    /// Record run telemetry only if it belongs to the current Codex configuration.
    pub fn observe_run_response_for_epoch(&self, response: &CliRunResponse, run_epoch: u64) {
        let completed = response.execution_status == ExecutionStatus::Completed;
        let limited = matches!(
            response.error_code,
            Some(CliErrorCode::CliQuotaExhausted | CliErrorCode::CliRateLimited)
        ) || (!completed && response.rate_limit.is_some());
        if !completed && !limited && response.pid.is_none() {
            return;
        }
        let Ok(mut guard) = self.passive.lock() else {
            return;
        };
        if response.provider == CliProvider::Codex && run_epoch != guard.codex_config_epoch {
            return;
        }
        let observation = RunObservation {
            observed_at_ms: Some(epoch_ms()),
            state: if limited {
                CliQuotaState::Limited
            } else if completed {
                CliQuotaState::Unreported
            } else {
                CliQuotaState::Error
            },
            rate_limit: response.rate_limit.clone(),
            error_code: response.error_code,
        };
        match response.provider {
            CliProvider::Codex => {
                guard.codex = observation;
                if let Some(update) = response
                    .usage_receipt
                    .as_ref()
                    .and_then(|receipt| receipt.codex_quota_update.as_ref())
                    && guard
                        .codex_invalidated_at_ms
                        .is_none_or(|invalidated_at| update.observed_at_ms > invalidated_at)
                {
                    guard.codex_account.merge(update);
                }
            }
            CliProvider::Agy => guard.agy = observation,
            CliProvider::Claude => guard.claude = observation,
        }
    }

    /// Read the latest passive quota snapshot without spawning any CLI subprocesses.
    #[must_use]
    pub fn read_quotas_passive(&self) -> CliQuotasResponse {
        let PassiveQuotaTelemetry {
            codex,
            codex_account,
            agy,
            claude,
            ..
        } = self
            .passive
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let now_sec = i64::try_from(epoch_ms() / 1_000).unwrap_or(i64::MAX);
        let not_reset =
            |window: &CodexQuotaWindow| window.resets_at_sec.is_none_or(|reset| reset > now_sec);
        let primary = codex_account.primary.filter(not_reset);
        let secondary = codex_account.secondary.filter(not_reset);
        let has_window = primary.is_some() || secondary.is_some();
        CliQuotasResponse {
            codex_state: if has_window && codex.state == CliQuotaState::Unreported {
                CliQuotaState::Available
            } else {
                codex.state
            },
            primary,
            secondary,
            codex_observed_at_ms: codex.observed_at_ms,
            codex_account_observed_at_ms: codex_account.observed_at_ms.filter(|_| has_window),
            codex_rate_limit: codex.rate_limit,
            codex_error_code: codex.error_code,
            observed_at_ms: codex
                .observed_at_ms
                .max(agy.observed_at_ms)
                .max(claude.observed_at_ms),
            antigravity: AntigravityQuotas {
                state: agy.state,
                windows: Vec::new(),
                observed_at_ms: agy.observed_at_ms,
                rate_limit: agy.rate_limit,
                error_code: agy.error_code,
            },
            claude: ClaudeQuotas {
                state: claude.state,
                windows: Vec::new(),
                observed_at_ms: claude.observed_at_ms,
                rate_limit: claude.rate_limit,
                error_code: claude.error_code,
            },
        }
    }

    /// Clear Codex account windows after CLI configuration changes may alter identity.
    pub fn invalidate_cache(&self) {
        if let Ok(mut guard) = self.passive.lock() {
            guard.codex = RunObservation::default();
            guard.codex_account = CodexAccountWindows::default();
            guard.codex_config_epoch = guard.codex_config_epoch.wrapping_add(1);
            guard.codex_invalidated_at_ms = Some(epoch_ms());
        }
    }
}

impl CodexAccountWindows {
    /// Apply a possibly sparse `update` unless a newer observation is already held.
    fn merge(&mut self, update: &CodexQuotaUpdate) {
        if self
            .observed_at_ms
            .is_some_and(|held| held > update.observed_at_ms)
            || !(update.clear_previous || update.primary.is_some() || update.secondary.is_some())
        {
            return;
        }
        if update.clear_previous {
            *self = Self::default();
        }
        if update.primary.is_some() {
            self.primary.clone_from(&update.primary);
        }
        if update.secondary.is_some() {
            self.secondary.clone_from(&update.secondary);
        }
        self.observed_at_ms = Some(update.observed_at_ms);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CliExecutionUsageReceipt, ProcessReclamationOutcome};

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

    fn window(used_percent: u8, resets_at_sec: i64) -> CodexQuotaWindow {
        CodexQuotaWindow {
            used_percent,
            duration_minutes: Some(300),
            resets_at_sec: Some(resets_at_sec),
            nearing_exhaustion: false,
        }
    }

    fn now_sec() -> i64 {
        i64::try_from(epoch_ms() / 1_000).unwrap_or(i64::MAX)
    }

    fn full_update(primary: u8, secondary: u8, observed_at_ms: u64) -> CodexQuotaUpdate {
        CodexQuotaUpdate {
            clear_previous: true,
            primary: Some(window(primary, now_sec() + 300)),
            secondary: Some(window(secondary, now_sec() + 600)),
            observed_at_ms,
        }
    }

    fn codex_response(update: Option<CodexQuotaUpdate>) -> CliRunResponse {
        CliRunResponse {
            usage_receipt: Some(CliExecutionUsageReceipt {
                codex_quota_update: update,
                ..CliExecutionUsageReceipt::default()
            }),
            ..run_response(CliProvider::Codex, ExecutionStatus::Completed, None, None)
        }
    }

    fn used_percents(quotas: &CliQuotasResponse) -> [Option<u8>; 2] {
        [&quotas.primary, &quotas.secondary].map(|window| window.as_ref().map(|w| w.used_percent))
    }

    #[test]
    fn codex_account_windows_merge_sparse_updates_and_survive_unreported_runs() {
        let prober = QuotaProber::default();
        let epoch = prober.begin_run_epoch();
        let sparse_update = CodexQuotaUpdate {
            secondary: Some(window(19, now_sec() + 900)),
            observed_at_ms: 200,
            ..CodexQuotaUpdate::default()
        };
        for response in [
            codex_response(Some(full_update(31, 12, 100))),
            codex_response(Some(sparse_update)),
            codex_response(None),
            run_response(CliProvider::Agy, ExecutionStatus::Completed, None, None),
        ] {
            prober.observe_run_response_for_epoch(&response, epoch);
        }

        let quotas = prober.read_quotas_passive();
        assert_eq!(quotas.codex_state, CliQuotaState::Available);
        assert_eq!(used_percents(&quotas), [Some(31), Some(19)]);
        assert_eq!(quotas.codex_account_observed_at_ms, Some(200));
    }

    #[test]
    fn codex_account_windows_expire_and_stale_updates_cannot_restore_after_switch() {
        let prober = QuotaProber::default();
        let epoch = prober.begin_run_epoch();
        let first_update = full_update(31, 12, epoch_ms() - 10_000);
        prober.observe_run_response_for_epoch(&codex_response(Some(first_update.clone())), epoch);
        let expired_update = CodexQuotaUpdate {
            primary: Some(window(99, now_sec() - 1)),
            observed_at_ms: epoch_ms(),
            ..CodexQuotaUpdate::default()
        };
        prober.observe_run_response_for_epoch(&codex_response(Some(expired_update)), epoch);
        assert_eq!(
            used_percents(&prober.read_quotas_passive()),
            [None, Some(12)]
        );

        prober.invalidate_cache();
        prober.observe_run_response_for_epoch(
            &codex_response(Some(first_update)),
            prober.begin_run_epoch(),
        );
        assert_eq!(used_percents(&prober.read_quotas_passive()), [None, None]);
    }

    #[test]
    fn older_full_codex_quota_update_cannot_clear_a_newer_observation() {
        let prober = QuotaProber::default();
        let epoch = prober.begin_run_epoch();
        for update in [full_update(74, 64, 200), full_update(14, 24, 100)] {
            prober.observe_run_response_for_epoch(&codex_response(Some(update)), epoch);
        }
        let quotas = prober.read_quotas_passive();
        assert_eq!(used_percents(&quotas), [Some(74), Some(64)]);
        assert_eq!(quotas.codex_account_observed_at_ms, Some(200));
    }

    #[test]
    fn in_flight_response_from_invalidated_codex_config_is_ignored() {
        let prober = QuotaProber::default();
        let prior_epoch = prober.begin_run_epoch();
        prober.invalidate_cache();
        let current = codex_response(Some(full_update(51, 12, epoch_ms() + 100)));
        prober.observe_run_response_for_epoch(&current, prober.begin_run_epoch());
        let stale = CliRunResponse {
            execution_status: ExecutionStatus::Failed,
            error_code: Some(CliErrorCode::CliRateLimited),
            ..codex_response(Some(full_update(99, 99, epoch_ms() + 200)))
        };
        prober.observe_run_response_for_epoch(&stale, prior_epoch);

        let quotas = prober.read_quotas_passive();
        assert_eq!(quotas.codex_state, CliQuotaState::Available);
        assert_eq!(used_percents(&quotas), [Some(51), Some(12)]);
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
        let prober = QuotaProber::default();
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
        assert!(first.claude.observed_at_ms.is_some());
        assert_eq!(first.observed_at_ms, first.claude.observed_at_ms);
    }
}
