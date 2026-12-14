//! Codex (`app-server --listen stdio://`), Antigravity (`agy --print=/usage`),
//! and Claude Code (`claude -p --safe-mode --no-session-persistence --output-format json "/usage"`)
//! quota probing with isolated process groups and pure-Rust UTC timestamp parsing.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
    AntigravityQuotaGroup, AntigravityQuotaWindow, AntigravityQuotas, ClaudeQuotaBucket,
    ClaudeQuotaWindow, ClaudeQuotas, CliProvider, CliQuotaState, CliQuotasResponse,
    CodexQuotaWindow, QUOTA_NEARING_EXHAUSTION_REMAINING_FRACTION,
    QUOTA_NEARING_EXHAUSTION_USED_PERCENT,
};

/// Default Stale-While-Revalidate TTL for cached `/v1/cli/quotas` snapshots.
pub const DEFAULT_QUOTA_CACHE_TTL: Duration = Duration::from_secs(45);

const MAX_QUOTA_CACHE_ENTRIES: usize = 16;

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

const CLAUDE_WINDOW_ORDER: [(ClaudeQuotaBucket, u32); 5] = [
    (ClaudeQuotaBucket::AllModels, 300),
    (ClaudeQuotaBucket::AllModels, 10_080),
    (ClaudeQuotaBucket::Fable, 10_080),
    (ClaudeQuotaBucket::Sonnet, 10_080),
    (ClaudeQuotaBucket::Opus, 10_080),
];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct QuotaCacheKey {
    codex_override: Option<String>,
    agy_override: Option<String>,
    claude_override: Option<String>,
    configured_codex: Option<String>,
    configured_agy: Option<String>,
    configured_claude: Option<String>,
    configured_excluded_root: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct CachedQuotaEntry {
    response: CliQuotasResponse,
    cached_at: Instant,
    revalidating: bool,
}

/// Bounded quota probe coordinator ensuring at most one concurrent probe per CLI
/// with Stale-While-Revalidate (SWR) TTL caching.
#[derive(Debug, Clone)]
pub struct QuotaProber {
    codex: Arc<Semaphore>,
    agy: Arc<Semaphore>,
    claude: Arc<Semaphore>,
    cache: Arc<Mutex<HashMap<QuotaCacheKey, CachedQuotaEntry>>>,
    cache_ttl: Duration,
}

impl Default for QuotaProber {
    fn default() -> Self {
        Self::new()
    }
}

impl QuotaProber {
    /// Create a fresh quota prober with 1 slot per provider and the default 45s SWR TTL.
    #[must_use]
    pub fn new() -> Self {
        Self::with_cache_ttl(DEFAULT_QUOTA_CACHE_TTL)
    }

    /// Create a fresh quota prober with an explicit SWR cache TTL.
    /// Passing [`Duration::ZERO`] disables caching.
    #[must_use]
    pub fn with_cache_ttl(cache_ttl: Duration) -> Self {
        Self {
            codex: Arc::new(Semaphore::new(1)),
            agy: Arc::new(Semaphore::new(1)),
            claude: Arc::new(Semaphore::new(1)),
            cache: Arc::new(Mutex::new(HashMap::new())),
            cache_ttl,
        }
    }

    /// Clear all cached quota snapshots (for example after `PUT /v1/cli/config`).
    pub fn invalidate_cache(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            guard.clear();
        }
    }

    /// Probe Codex, Antigravity, and Claude Code quotas concurrently.
    ///
    /// When `codex_override`, `agy_override`, or `claude_override` is `Some(...)`,
    /// only that explicit path is checked (never falling back to host discovery).
    /// When `None`, the configured path or auto-discovered effective binary is probed.
    pub async fn probe_quotas(
        &self,
        codex_override: Option<&str>,
        agy_override: Option<&str>,
        claude_override: Option<&str>,
        configured_codex: Option<String>,
        configured_agy: Option<String>,
        configured_claude: Option<String>,
    ) -> CliQuotasResponse {
        self.probe_quotas_cached(
            codex_override,
            agy_override,
            claude_override,
            configured_codex,
            configured_agy,
            configured_claude,
            None,
            false,
        )
        .await
    }

    /// Probe Codex, Antigravity, and Claude Code quotas concurrently while
    /// enforcing an optional runtime `configured_excluded_root`.
    #[allow(clippy::too_many_arguments)]
    pub async fn probe_quotas_with_excluded(
        &self,
        codex_override: Option<&str>,
        agy_override: Option<&str>,
        claude_override: Option<&str>,
        configured_codex: Option<String>,
        configured_agy: Option<String>,
        configured_claude: Option<String>,
        configured_excluded_root: Option<PathBuf>,
    ) -> CliQuotasResponse {
        self.probe_quotas_cached(
            codex_override,
            agy_override,
            claude_override,
            configured_codex,
            configured_agy,
            configured_claude,
            configured_excluded_root,
            false,
        )
        .await
    }

    /// Probe Codex, Antigravity, and Claude Code quotas using Stale-While-Revalidate
    /// TTL caching unless `force_refresh` is `true`.
    #[allow(clippy::too_many_arguments)]
    pub async fn probe_quotas_cached(
        &self,
        codex_override: Option<&str>,
        agy_override: Option<&str>,
        claude_override: Option<&str>,
        configured_codex: Option<String>,
        configured_agy: Option<String>,
        configured_claude: Option<String>,
        configured_excluded_root: Option<PathBuf>,
        force_refresh: bool,
    ) -> CliQuotasResponse {
        let key = QuotaCacheKey {
            codex_override: codex_override.map(str::to_owned),
            agy_override: agy_override.map(str::to_owned),
            claude_override: claude_override.map(str::to_owned),
            configured_codex,
            configured_agy,
            configured_claude,
            configured_excluded_root,
        };

        if !self.cache_ttl.is_zero() && !force_refresh {
            let cached_decision = self.cache.lock().ok().and_then(|mut guard| {
                let entry = guard.get_mut(&key)?;
                let response = entry.response.clone();
                if entry.cached_at.elapsed() < self.cache_ttl {
                    Some((response, false))
                } else {
                    let trigger_revalidate = !entry.revalidating;
                    if trigger_revalidate {
                        entry.revalidating = true;
                    }
                    Some((response, trigger_revalidate))
                }
            });

            if let Some((response, trigger_revalidate)) = cached_decision {
                if trigger_revalidate {
                    let prober = self.clone();
                    let key_for_bg = key.clone();
                    tokio::spawn(async move {
                        let fresh = prober.probe_live(&key_for_bg).await;
                        prober.store_cache_entry(key_for_bg, fresh);
                    });
                }
                return response;
            }
        }

        let fresh = self.probe_live(&key).await;
        if !self.cache_ttl.is_zero() {
            self.store_cache_entry(key, fresh.clone());
        }
        fresh
    }

    fn store_cache_entry(&self, key: QuotaCacheKey, response: CliQuotasResponse) {
        let Ok(mut guard) = self.cache.lock() else {
            return;
        };
        if !guard.contains_key(&key)
            && guard.len() >= MAX_QUOTA_CACHE_ENTRIES
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.cached_at)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(
            key,
            CachedQuotaEntry {
                response,
                cached_at: Instant::now(),
                revalidating: false,
            },
        );
    }

    async fn probe_live(&self, key: &QuotaCacheKey) -> CliQuotasResponse {
        let codex_override_owned = key.codex_override.clone();
        let agy_override_owned = key.agy_override.clone();
        let claude_override_owned = key.claude_override.clone();
        let configured_codex = key.configured_codex.clone();
        let configured_agy = key.configured_agy.clone();
        let configured_claude = key.configured_claude.clone();
        let excluded_for_target = key.configured_excluded_root.clone();
        let (codex_target, agy_target, claude_target) = tokio::task::spawn_blocking(move || {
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
            let claude = resolve_quota_target(
                CliProvider::Claude,
                claude_override_owned,
                configured_claude.as_deref(),
                excluded_ref,
            );
            (codex, agy, claude)
        })
        .await
        .unwrap_or((
            QuotaTarget::Unavailable,
            QuotaTarget::Unavailable,
            QuotaTarget::Unavailable,
        ));

        let excluded_ref = key.configured_excluded_root.as_deref();
        let ((codex_state, primary, secondary), antigravity, claude) = tokio::join!(
            self.read_codex_quota(codex_target, excluded_ref),
            self.read_agy_quota(agy_target, excluded_ref),
            self.read_claude_quota(claude_target, excluded_ref),
        );

        CliQuotasResponse {
            codex_state,
            primary,
            secondary,
            antigravity,
            claude,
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
        let Ok(Ok(_permit)) =
            tokio::time::timeout(QUOTA_TIMEOUT, self.codex.clone().acquire_owned()).await
        else {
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
        let Ok(Ok(_permit)) =
            tokio::time::timeout(QUOTA_TIMEOUT, self.agy.clone().acquire_owned()).await
        else {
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

    async fn read_claude_quota(
        &self,
        target: QuotaTarget,
        configured_excluded_root: Option<&Path>,
    ) -> ClaudeQuotas {
        let bin = match target {
            QuotaTarget::NotConfigured => {
                return ClaudeQuotas {
                    state: CliQuotaState::NotConfigured,
                    windows: Vec::new(),
                };
            }
            QuotaTarget::Unavailable => {
                return ClaudeQuotas {
                    state: CliQuotaState::Unavailable,
                    windows: Vec::new(),
                };
            }
            QuotaTarget::Executable(path) => path,
        };
        let Ok(Ok(_permit)) =
            tokio::time::timeout(QUOTA_TIMEOUT, self.claude.clone().acquire_owned()).await
        else {
            return ClaudeQuotas {
                state: CliQuotaState::Unavailable,
                windows: Vec::new(),
            };
        };
        let Ok(cwd_guard) = TempIsolatedCwd::new("heterarchy-claude-quota-") else {
            return ClaudeQuotas {
                state: CliQuotaState::Unavailable,
                windows: Vec::new(),
            };
        };

        let args = vec![
            OsString::from("-p"),
            OsString::from("--safe-mode"),
            OsString::from("--no-session-persistence"),
            OsString::from("--output-format"),
            OsString::from("json"),
            OsString::from("/usage"),
        ];
        let mut env = build_probe_env(configured_excluded_root);
        env.insert("TZ".to_owned(), OsString::from("UTC"));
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
            return ClaudeQuotas {
                state: CliQuotaState::Unavailable,
                windows: Vec::new(),
            };
        };
        if exit_code != 0 {
            return ClaudeQuotas {
                state: CliQuotaState::Unavailable,
                windows: Vec::new(),
            };
        }
        let Ok(decoded) = serde_json::from_slice::<Value>(&stdout) else {
            return ClaudeQuotas {
                state: CliQuotaState::Unavailable,
                windows: Vec::new(),
            };
        };
        let windows = parse_claude_usage_response(&decoded, current_utc_epoch_sec());
        let state = if windows.is_empty() {
            CliQuotaState::Unavailable
        } else {
            CliQuotaState::Available
        };
        ClaudeQuotas { state, windows }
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
        .filter(|&ts| (1..=MAX_RESET_TIMESTAMP_SEC).contains(&ts));
    Some(CodexQuotaWindow {
        used_percent,
        duration_minutes,
        resets_at_sec,
        nearing_exhaustion: used_percent >= QUOTA_NEARING_EXHAUSTION_USED_PERCENT,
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

fn current_utc_epoch_sec() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs());
    i64::try_from(secs).unwrap_or(0)
}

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

fn parse_percent_used(rest: &str) -> Option<u8> {
    let (before_pct, _) = rest.split_once('%')?;
    let digits = before_pct.trim();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let pct: u8 = digits.parse().ok()?;
    (pct <= 100).then_some(pct)
}

fn extract_reset_clause(rest: &str) -> Option<&str> {
    let lowered = rest.to_ascii_lowercase();
    let idx = lowered.find("resets ")?;
    let after = rest.get(idx + "resets ".len()..)?.trim();
    if after.is_empty() { None } else { Some(after) }
}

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

fn build_valid_utc_timestamp(year: i64, month: i64, day: i64, time_of_day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return None;
    }
    let ts = days_from_civil(year, month, day)
        .checked_mul(86_400)?
        .checked_add(time_of_day)?;
    (1..=MAX_RESET_TIMESTAMP_SEC).contains(&ts).then_some(ts)
}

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
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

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

        let mock_claude = dir.path().join("mock-claude");
        fs::write(
            &mock_claude,
            "#!/bin/sh\nprintf '%s\\n' '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"num_turns\":0,\"result\":\"Current session: 2% used · resets Dec 1, 2026 at 8:10pm (UTC)\\nCurrent week (all models): 7% used · resets Dec 7, 2026 at 7pm (UTC)\\nCurrent week (Fable): 14% used · resets Dec 7, 2026 at 7pm (UTC)\"}'\n",
        )?;
        let mut p3 = fs::metadata(&mock_claude)?.permissions();
        p3.set_mode(0o755);
        fs::set_permissions(&mock_claude, p3)?;

        let prober = QuotaProber::new();
        let resp = prober
            .probe_quotas(
                Some(mock_codex.to_str().ok_or("utf8")?),
                Some(mock_agy.to_str().ok_or("utf8")?),
                Some(mock_claude.to_str().ok_or("utf8")?),
                None,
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
        assert_eq!(resp.claude.state, CliQuotaState::Available);
        assert_eq!(resp.claude.windows.len(), 3);
        assert_eq!(resp.claude.windows[0].bucket, ClaudeQuotaBucket::AllModels);
        assert_eq!(resp.claude.windows[0].duration_minutes, 300);
        assert_eq!(resp.claude.windows[0].used_percent, 2);
        assert_eq!(
            resp.claude.windows[0].resets_at_sec,
            parse_rfc3339_timestamp("2026-12-01T20:10:00Z")
        );
        assert_eq!(resp.claude.windows[2].bucket, ClaudeQuotaBucket::Fable);
        assert_eq!(resp.claude.windows[2].used_percent, 14);
        Ok(())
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

    #[tokio::test]
    async fn quota_prober_swr_cache_revalidates_stale_and_honors_force_refresh() -> TestResult {
        let dir = TempIsolatedCwd::new("heterarchy-quota-swr-")?;
        let count_file = dir.path().join("invocations.txt");
        let mock_agy = dir.path().join("mock-agy-swr");
        fs::write(
            &mock_agy,
            format!(
                "#!/bin/sh\ncount=0\nif [ -f \"{cf}\" ]; then count=$(cat \"{cf}\"); fi\ncount=$((count + 1))\nprintf '%s' \"$count\" > \"{cf}\"\nfrac=\"0.04\"\nif [ \"$count\" -ge 2 ]; then frac=\"0.50\"; fi\nif [ \"$count\" -ge 3 ]; then frac=\"0.02\"; fi\nprintf '{{\"status\":\"SUCCESS\",\"num_turns\":0,\"command\":{{\"name\":\"usage\",\"data\":{{\"groups\":[{{\"buckets\":[{{\"id\":\"gemini-5h\",\"remaining_fraction\":%s,\"reset_time\":\"2026-11-22T12:00:00Z\"}}]}}]}}}}}}\\n' \"$frac\"\n",
                cf = count_file.display()
            ),
        )?;
        let mut perms = fs::metadata(&mock_agy)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&mock_agy, perms)?;
        let mock_agy_str = mock_agy.to_str().ok_or("utf8")?;

        let prober = QuotaProber::with_cache_ttl(Duration::from_millis(80));
        let query = |force: bool| {
            prober.probe_quotas_cached(
                Some(""),
                Some(mock_agy_str),
                Some(""),
                None,
                None,
                None,
                None,
                force,
            )
        };

        let first = query(false).await;
        assert_eq!(first.antigravity.windows[0].remaining_fraction, Some(0.04));
        assert!(first.antigravity.windows[0].nearing_exhaustion);
        assert_eq!(fs::read_to_string(&count_file)?, "1");

        let second = query(false).await;
        assert_eq!(second.antigravity.windows[0].remaining_fraction, Some(0.04));
        assert_eq!(fs::read_to_string(&count_file)?, "1");

        tokio::time::sleep(Duration::from_millis(100)).await;
        let stale = query(false).await;
        assert_eq!(stale.antigravity.windows[0].remaining_fraction, Some(0.04));

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if fs::read_to_string(&count_file).ok().as_deref() == Some("2") {
                    let refreshed = query(false).await;
                    if refreshed.antigravity.windows[0].remaining_fraction == Some(0.50) {
                        assert!(!refreshed.antigravity.windows[0].nearing_exhaustion);
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await?;

        let forced = query(true).await;
        assert_eq!(fs::read_to_string(&count_file)?, "3");
        assert_eq!(forced.antigravity.windows[0].remaining_fraction, Some(0.02));
        assert!(forced.antigravity.windows[0].nearing_exhaustion);
        Ok(())
    }
}
