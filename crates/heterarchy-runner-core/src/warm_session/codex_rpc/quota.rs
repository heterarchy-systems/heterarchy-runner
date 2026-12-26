//! Codex account quota snapshots learned over the app-server connection.

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::discovery::epoch_ms;
use crate::quota::codex_quota_window_from_protocol;
use crate::types::{CodexQuotaUpdate, CodexQuotaWindow};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountRateLimits {
    rate_limits: AccountRateLimitsSnapshot,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountRateLimitsSnapshot {
    limit_id: Option<String>,
    primary: Option<ProtocolRateLimitWindow>,
    secondary: Option<ProtocolRateLimitWindow>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtocolRateLimitWindow {
    used_percent: i32,
    window_duration_mins: Option<i64>,
    resets_at: Option<i64>,
}

#[derive(Clone, Copy)]
struct PendingQuotaRead {
    rpc_id: u64,
    notification_revision: u64,
}

/// Connection-scoped app-server state that outlives a single turn.
#[derive(Default)]
pub(in crate::warm_session) struct CodexWarmState {
    last_rpc_id: u64,
    quota_update: Option<CodexQuotaUpdate>,
    pending_quota_read: Option<PendingQuotaRead>,
    notification_revision: u64,
}

impl CodexWarmState {
    pub(super) fn next_rpc_id(&mut self) -> u64 {
        self.last_rpc_id += 1;
        self.last_rpc_id
    }

    /// Hand the accumulated quota update to the finished turn's receipt.
    pub(super) fn take_quota_update(&mut self) -> Option<CodexQuotaUpdate> {
        self.quota_update.take()
    }

    /// Remember an in-flight `account/rateLimits/read` so a late answer is still usable.
    pub(super) fn expect_quota_read(&mut self, rpc_id: u64) {
        self.pending_quota_read = Some(PendingQuotaRead {
            rpc_id,
            notification_revision: self.notification_revision,
        });
    }

    /// Fold the awaited quota read, unless a newer notification superseded it; returns whether
    /// `response` was that answer.
    pub(super) fn fold_quota_read(&mut self, response: &Map<String, Value>) -> bool {
        let id = response.get("id").and_then(Value::as_u64);
        let Some(pending) = self
            .pending_quota_read
            .take_if(|pending| Some(pending.rpc_id) == id)
        else {
            return false;
        };
        if pending.notification_revision == self.notification_revision
            && let Some(result) = response.get("result")
        {
            self.merge_rate_limits(result, true);
        }
        true
    }

    /// Fold an account notification; returns whether `method` was one.
    pub(super) fn fold_account_notification(&mut self, method: &str, params: &Value) -> bool {
        match method {
            "account/rateLimits/updated" => self.merge_rate_limits(params, false),
            "account/updated" => self.merge(CodexQuotaUpdate {
                clear_previous: true,
                observed_at_ms: epoch_ms(),
                ..CodexQuotaUpdate::default()
            }),
            _ => return false,
        }
        self.notification_revision += 1;
        true
    }

    fn merge_rate_limits(&mut self, payload: &Value, clear_previous: bool) {
        let Ok(AccountRateLimits { rate_limits }) = AccountRateLimits::deserialize(payload) else {
            return;
        };
        if rate_limits
            .limit_id
            .as_deref()
            .is_some_and(|limit_id| limit_id != "codex")
        {
            return;
        }
        let update = CodexQuotaUpdate {
            clear_previous,
            primary: rate_limits.primary.and_then(quota_window),
            secondary: rate_limits.secondary.and_then(quota_window),
            observed_at_ms: epoch_ms(),
        };
        if clear_previous || update.primary.is_some() || update.secondary.is_some() {
            self.merge(update);
        }
    }

    fn merge(&mut self, update: CodexQuotaUpdate) {
        let current = self.quota_update.get_or_insert_default();
        if update.clear_previous {
            current.primary = None;
            current.secondary = None;
            current.clear_previous = true;
        }
        current.primary = update.primary.or(current.primary.take());
        current.secondary = update.secondary.or(current.secondary.take());
        current.observed_at_ms = current.observed_at_ms.max(update.observed_at_ms);
    }
}

fn quota_window(window: ProtocolRateLimitWindow) -> Option<CodexQuotaWindow> {
    codex_quota_window_from_protocol(
        window.used_percent,
        window.window_duration_mins,
        window.resets_at,
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::CodexWarmState;

    fn rate_limits(limit_id: &str) -> serde_json::Value {
        json!({"rateLimits": {
            "limitId": limit_id,
            "primary": {"usedPercent": 99, "windowDurationMins": 60, "resetsAt": 1_900_000_000}
        }})
    }

    #[test]
    fn only_the_codex_limit_counts_and_a_newer_notification_supersedes_a_late_read()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut state = CodexWarmState::default();
        state.fold_account_notification("account/rateLimits/updated", &rate_limits("other"));
        assert!(state.take_quota_update().is_none());

        let late_read = serde_json::from_value(json!({"id": 7, "result": rate_limits("codex")}))?;
        state.expect_quota_read(7);
        state.fold_account_notification("account/rateLimits/updated", &rate_limits("other"));
        assert!(state.fold_quota_read(&late_read));
        assert!(state.take_quota_update().is_none());

        state.expect_quota_read(7);
        assert!(state.fold_quota_read(&late_read));
        assert!(
            state
                .take_quota_update()
                .is_some_and(|update| update.primary.is_some())
        );
        Ok(())
    }
}
