//! Codex (`app-server --listen stdio://`) and Antigravity (`agy --print=/usage`)
//! quota probing with isolated process groups and pure-Rust RFC 3339 parsing.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::unix::pipe;
use tokio::sync::Semaphore;

use crate::discovery::{
    build_probe_env, epoch_ms, resolve_effective_cli_binary_with_excluded,
    resolve_explicit_query_path,
};
use crate::path_guard::TempIsolatedCwd;
use crate::process::{
    current_system_boot_id, poll_leader_exited, run_isolated_probe_command,
    spawn_group_isolated_with_stdio, terminate_owned_group,
};
use crate::types::{
    AntigravityQuotaGroup, AntigravityQuotaWindow, AntigravityQuotas, CliProvider, CliQuotaState,
    CliQuotasResponse, CodexQuotaWindow,
};

const QUOTA_TIMEOUT: Duration = Duration::from_millis(8_000);
const QUOTA_CLOSE_GRACE: Duration = Duration::from_millis(250);
const QUOTA_LINE_MAX_BYTES: usize = 65_536;
const QUOTA_MAX_REPLY_LINES: usize = 32;
const QUOTA_MAX_AGY_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_RESET_TIMESTAMP_SEC: i64 = 253_402_300_799;

const CODEX_INITIALIZE_MSG: &[u8] =
    b"{\"id\":1,\"method\":\"initialize\",\"params\":{\"clientInfo\":{\"name\":\"heterarchy\",\"version\":\"1\"}}}\n";
const CODEX_READ_LIMITS_MSG: &[u8] =
    b"{\"method\":\"initialized\"}\n{\"id\":2,\"method\":\"account/rateLimits/read\"}\n";

const AGY_BUCKET_SPECS: [(&str, AntigravityQuotaGroup, u32); 4] = [
    ("gemini-5h", AntigravityQuotaGroup::Gemini, 300),
    ("gemini-weekly", AntigravityQuotaGroup::Gemini, 10_080),
    ("3p-5h", AntigravityQuotaGroup::ClaudeGptOss, 300),
    ("3p-weekly", AntigravityQuotaGroup::ClaudeGptOss, 10_080),
];

/// Bounded quota probe coordinator ensuring at most one concurrent probe per CLI.
#[derive(Debug, Clone)]
pub struct QuotaProber {
    codex_slot: Arc<Semaphore>,
    agy_slot: Arc<Semaphore>,
}

impl Default for QuotaProber {
    fn default() -> Self {
        Self::new()
    }
}

impl QuotaProber {
    /// Create a fresh quota prober with 1 slot per provider.
    #[must_use]
    pub fn new() -> Self {
        Self {
            codex_slot: Arc::new(Semaphore::new(1)),
            agy_slot: Arc::new(Semaphore::new(1)),
        }
    }

    /// Probe Codex and Antigravity quotas concurrently.
    ///
    /// When `codex_override` or `agy_override` is `Some(...)`, only that explicit
    /// path is checked (never falling back to host discovery). When `None`, the
    /// configured path or auto-discovered effective binary is probed.
    pub async fn probe_quotas(
        &self,
        codex_override: Option<&str>,
        agy_override: Option<&str>,
        configured_codex: Option<String>,
        configured_agy: Option<String>,
    ) -> CliQuotasResponse {
        self.probe_quotas_with_excluded(
            codex_override,
            agy_override,
            configured_codex,
            configured_agy,
            None,
        )
        .await
    }

    /// Probe Codex and Antigravity quotas concurrently while enforcing an
    /// optional runtime `configured_excluded_root`.
    pub async fn probe_quotas_with_excluded(
        &self,
        codex_override: Option<&str>,
        agy_override: Option<&str>,
        configured_codex: Option<String>,
        configured_agy: Option<String>,
        configured_excluded_root: Option<PathBuf>,
    ) -> CliQuotasResponse {
        let codex_override_owned = codex_override.map(str::to_owned);
        let agy_override_owned = agy_override.map(str::to_owned);
        let excluded_for_target = configured_excluded_root.clone();
        let (codex_target, agy_target) = tokio::task::spawn_blocking(move || {
            let excluded_ref = excluded_for_target.as_deref();
            let codex = resolve_quota_target(
                CliProvider::Codex,
                codex_override_owned,
                configured_codex.as_deref(),
                excluded_ref,
            );
            let agy = resolve_quota_target(
                CliProvider::Agy,
                agy_override_owned,
                configured_agy.as_deref(),
                excluded_ref,
            );
            (codex, agy)
        })
        .await
        .unwrap_or((QuotaTarget::Unavailable, QuotaTarget::Unavailable));

        let excluded_ref = configured_excluded_root.as_deref();
        let ((codex_state, primary, secondary), antigravity) = tokio::join!(
            self.read_codex_quota(codex_target, excluded_ref),
            self.read_agy_quota(agy_target, excluded_ref),
        );

        CliQuotasResponse {
            codex_state,
            primary,
            secondary,
            antigravity,
            observed_at_ms: epoch_ms(),
        }
    }

    async fn read_codex_quota(
        &self,
        target: QuotaTarget,
        configured_excluded_root: Option<&Path>,
    ) -> (
        CliQuotaState,
        Option<CodexQuotaWindow>,
        Option<CodexQuotaWindow>,
    ) {
        let bin = match target {
            QuotaTarget::NotConfigured => return (CliQuotaState::NotConfigured, None, None),
            QuotaTarget::Unavailable => return (CliQuotaState::Unavailable, None, None),
            QuotaTarget::Executable(path) => path,
        };
        let Ok(_permit) = self.codex_slot.clone().try_acquire_owned() else {
            return (CliQuotaState::Unavailable, None, None);
        };
        let Ok(Ok(result)) = tokio::time::timeout(
            QUOTA_TIMEOUT,
            query_codex_stdio(bin, configured_excluded_root),
        )
        .await
        else {
            return (CliQuotaState::Unavailable, None, None);
        };
        let Some(limits) = result.get("rateLimits").and_then(Value::as_object) else {
            return (CliQuotaState::Unavailable, None, None);
        };
        let primary = limits.get("primary").and_then(parse_codex_window);
        let secondary = limits.get("secondary").and_then(parse_codex_window);
        let state = if primary.is_some() || secondary.is_some() {
            CliQuotaState::Available
        } else {
            CliQuotaState::Unavailable
        };
        (state, primary, secondary)
    }

    async fn read_agy_quota(
        &self,
        target: QuotaTarget,
        configured_excluded_root: Option<&Path>,
    ) -> AntigravityQuotas {
        let bin = match target {
            QuotaTarget::NotConfigured => {
                return AntigravityQuotas {
                    state: CliQuotaState::NotConfigured,
                    windows: Vec::new(),
                };
            }
            QuotaTarget::Unavailable => {
                return AntigravityQuotas {
                    state: CliQuotaState::Unavailable,
                    windows: Vec::new(),
                };
            }
            QuotaTarget::Executable(path) => path,
        };
        let Ok(_permit) = self.agy_slot.clone().try_acquire_owned() else {
            return AntigravityQuotas {
                state: CliQuotaState::Unavailable,
                windows: Vec::new(),
            };
        };
        let Ok(cwd_guard) = TempIsolatedCwd::new("heterarchy-agy-quota-") else {
            return AntigravityQuotas {
                state: CliQuotaState::Unavailable,
                windows: Vec::new(),
            };
        };

        let args = vec![
            OsString::from("--print=/usage"),
            OsString::from("--output-format=json"),
            OsString::from("--print-timeout=8s"),
        ];
        let env = build_probe_env(configured_excluded_root);
        let probe_res = run_isolated_probe_command(
            bin,
            args,
            cwd_guard.path().to_path_buf(),
            env,
            QUOTA_TIMEOUT,
            QUOTA_MAX_AGY_OUTPUT_BYTES,
        )
        .await;
        drop(cwd_guard);

        let Ok((exit_code, stdout, _stderr)) = probe_res else {
            return AntigravityQuotas {
                state: CliQuotaState::Unavailable,
                windows: Vec::new(),
            };
        };
        if exit_code != 0 {
            return AntigravityQuotas {
                state: CliQuotaState::Unavailable,
                windows: Vec::new(),
            };
        }
        let Ok(decoded) = serde_json::from_slice::<Value>(&stdout) else {
            return AntigravityQuotas {
                state: CliQuotaState::Unavailable,
                windows: Vec::new(),
            };
        };
        let windows = parse_agy_windows(&decoded);
        let state = if windows.is_empty() {
            CliQuotaState::Unavailable
        } else {
            CliQuotaState::Available
        };
        AntigravityQuotas { state, windows }
    }
}

enum QuotaTarget {
    NotConfigured,
    Unavailable,
    Executable(PathBuf),
}

fn resolve_quota_target(
    provider: CliProvider,
    explicit_override: Option<String>,
    configured: Option<&str>,
    configured_excluded_root: Option<&Path>,
) -> QuotaTarget {
    if let Some(raw) = explicit_override {
        return match resolve_explicit_query_path(&raw, configured_excluded_root) {
            Ok(Some(path)) => QuotaTarget::Executable(path),
            Ok(None) => QuotaTarget::NotConfigured,
            Err(_) => QuotaTarget::Unavailable,
        };
    }
    match resolve_effective_cli_binary_with_excluded(provider, configured, configured_excluded_root)
    {
        Some(path) => QuotaTarget::Executable(path),
        None => QuotaTarget::NotConfigured,
    }
}

async fn query_codex_stdio(
    executable: PathBuf,
    configured_excluded_root: Option<&Path>,
) -> Result<Value, ()> {
    let (mut stdin_tx, stdin_rx) = pipe::pipe().map_err(|_| ())?;
    let (stdout_tx, stdout_rx) = pipe::pipe().map_err(|_| ())?;
    let stdin_fd = stdin_rx.into_blocking_fd().map_err(|_| ())?;
    let stdout_fd = stdout_tx.into_blocking_fd().map_err(|_| ())?;
    let boot_id = current_system_boot_id().map_err(|_| ())?;
    let env = build_probe_env(configured_excluded_root);

    let mut handle = tokio::task::spawn_blocking(move || {
        let args = vec![
            OsString::from("app-server"),
            OsString::from("--listen"),
            OsString::from("stdio://"),
        ];
        spawn_group_isolated_with_stdio(
            &executable,
            &args,
            PathBuf::from("/tmp").as_path(),
            &env,
            Stdio::from(stdin_fd),
            Stdio::from(stdout_fd),
            Stdio::null(),
            boot_id,
        )
    })
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;

    let mut reader = BufReader::new(stdout_rx);
    let rpc_result = async {
        stdin_tx.write_all(CODEX_INITIALIZE_MSG).await.ok()?;
        stdin_tx.flush().await.ok()?;
        let _ = read_jsonrpc_result(&mut reader, 1).await?;

        stdin_tx.write_all(CODEX_READ_LIMITS_MSG).await.ok()?;
        stdin_tx.flush().await.ok()?;
        read_jsonrpc_result(&mut reader, 2).await
    }
    .await;

    drop(stdin_tx);

    // Wait briefly for clean exit, then terminate entire -pgid and reap.
    let _ = tokio::task::spawn_blocking(move || {
        let deadline = std::time::Instant::now() + QUOTA_CLOSE_GRACE;
        while std::time::Instant::now() < deadline {
            if poll_leader_exited(&mut handle).unwrap_or(true) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = terminate_owned_group(&mut handle, QUOTA_CLOSE_GRACE);
        let _ = handle.reap();
    })
    .await;

    rpc_result.ok_or(())
}

async fn read_jsonrpc_result<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    request_id: i64,
) -> Option<Value> {
    let mut line_buf = Vec::new();
    for _ in 0..QUOTA_MAX_REPLY_LINES {
        line_buf.clear();
        let bytes_read = {
            let mut limited = reader.take(u64::try_from(QUOTA_LINE_MAX_BYTES + 1).ok()?);
            limited.read_until(b'\n', &mut line_buf).await.ok()?
        };
        if bytes_read == 0 || line_buf.len() > QUOTA_LINE_MAX_BYTES {
            return None;
        }
        let Ok(Value::Object(msg)) = serde_json::from_slice::<Value>(&line_buf) else {
            continue;
        };
        if msg.get("id").and_then(Value::as_i64) != Some(request_id) {
            continue;
        }
        if let Some(result @ Value::Object(_)) = msg.get("result") {
            return Some(result.clone());
        }
        return None;
    }
    None
}

fn parse_codex_window(val: &Value) -> Option<CodexQuotaWindow> {
    let obj = val.as_object()?;
    let used_i64 = obj.get("usedPercent")?.as_i64()?;
    if !(0..=100).contains(&used_i64) {
        return None;
    }
    let used_percent = u8::try_from(used_i64).ok()?;
    let duration_minutes = obj
        .get("windowDurationMins")
        .and_then(Value::as_i64)
        .filter(|&mins| mins > 0 && mins <= 525_600)
        .and_then(|mins| u32::try_from(mins).ok());
    let resets_at_sec = obj
        .get("resetsAt")
        .and_then(Value::as_i64)
        .filter(|&ts| (0..=MAX_RESET_TIMESTAMP_SEC).contains(&ts));
    Some(CodexQuotaWindow {
        used_percent,
        duration_minutes,
        resets_at_sec,
    })
}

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
        },
    );
}

/// Pure-Rust RFC 3339 / ISO-8601 timestamp parser returning Unix epoch seconds
/// in `0..=253_402_300_799`.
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

    (0..=MAX_RESET_TIMESTAMP_SEC)
        .contains(&unix_sec)
        .then_some(unix_sec)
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
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn rfc3339_timestamp_parses_utc_and_offsets_without_dependencies() {
        assert_eq!(parse_rfc3339_timestamp("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_timestamp("2026-11-22T09:00:00+09:00"),
            parse_rfc3339_timestamp("2026-11-22T00:00:00.500Z")
        );
        assert!(parse_rfc3339_timestamp("2026-11-22T00:00:00").is_none());
        assert!(parse_rfc3339_timestamp("2026-02-29T00:00:00Z").is_none());
    }

    #[tokio::test]
    async fn quota_prober_queries_mock_codex_stdio_and_mock_agy_usage() -> TestResult {
        let dir = TempIsolatedCwd::new("heterarchy-quota-test-")?;
        let mock_codex = dir.path().join("mock-codex");
        fs::write(
            &mock_codex,
            "#!/bin/sh\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *initialize\\\"*)\n      echo '{\"id\":1,\"result\":{\"userAgent\":\"mock\"}}'\n      ;;\n    *rateLimits/read*)\n      echo '{\"id\":2,\"result\":{\"rateLimits\":{\"primary\":{\"usedPercent\":24,\"windowDurationMins\":300,\"resetsAt\":1800000000},\"secondary\":{\"usedPercent\":12,\"windowDurationMins\":10080,\"resetsAt\":1800500000}}}}'\n      exit 0\n      ;;\n  esac\ndone\n",
        )?;
        let mut p1 = fs::metadata(&mock_codex)?.permissions();
        p1.set_mode(0o755);
        fs::set_permissions(&mock_codex, p1)?;

        let mock_agy = dir.path().join("mock-agy");
        fs::write(
            &mock_agy,
            "#!/bin/sh\necho '{\"status\":\"SUCCESS\",\"num_turns\":0,\"command\":{\"name\":\"usage\",\"data\":{\"groups\":[{\"buckets\":[{\"id\":\"gemini-5h\",\"remaining_fraction\":0.85,\"reset_time\":\"2026-11-22T12:00:00Z\"},{\"id\":\"3p-weekly\",\"disabled\":true,\"reset_time\":\"2026-11-29T00:00:00Z\"}]}]}}}'\n",
        )?;
        let mut p2 = fs::metadata(&mock_agy)?.permissions();
        p2.set_mode(0o755);
        fs::set_permissions(&mock_agy, p2)?;

        let prober = QuotaProber::new();
        let resp = prober
            .probe_quotas(
                Some(mock_codex.to_str().ok_or("utf8")?),
                Some(mock_agy.to_str().ok_or("utf8")?),
                None,
                None,
            )
            .await;

        assert_eq!(resp.codex_state, CliQuotaState::Available);
        assert_eq!(resp.primary.as_ref().map(|w| w.used_percent), Some(24));
        assert_eq!(
            resp.secondary.as_ref().and_then(|w| w.duration_minutes),
            Some(10_080)
        );
        assert_eq!(resp.antigravity.state, CliQuotaState::Available);
        assert_eq!(resp.antigravity.windows.len(), 2);
        assert_eq!(
            resp.antigravity.windows[0].group,
            AntigravityQuotaGroup::Gemini
        );
        assert_eq!(resp.antigravity.windows[0].remaining_fraction, Some(0.85));
        assert_eq!(
            resp.antigravity.windows[1].group,
            AntigravityQuotaGroup::ClaudeGptOss
        );
        assert_eq!(resp.antigravity.windows[1].remaining_fraction, None);
        Ok(())
    }
}
