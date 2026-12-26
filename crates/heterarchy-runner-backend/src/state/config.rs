//! Environment-driven startup configuration for `heterarchy-runner`.

use std::env::VarError;
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::PathBuf;
use std::str::FromStr;

use heterarchy_runner_core::{
    ChildTimingConfig, DEFAULT_WARM_SESSION_IDLE_TTL_MS, RuntimeStateModeKind,
    parse_excluded_build_root,
};

use super::{
    BackendError, DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS, DEFAULT_INTERACTIVE_RESERVED_SLOTS,
    DEFAULT_MAX_CONCURRENCY, DEFAULT_MAX_WARM_SESSIONS, DEFAULT_RUNNER_BIND_ADDR,
};

const STATE_DIR_ENV: &str = "HETERARCHY_RUNNER_STATE_DIR";
const EPHEMERAL_STATE_ENV: &str = "HETERARCHY_RUNNER_EPHEMERAL_STATE";
const AT_LEAST_ZERO: &str = "must be an integer >= 0";
const AT_LEAST_ONE: &str = "must be an integer >= 1";

/// Explicit durability mode for `heterarchy-runner` local runtime state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeStateMode {
    /// Persist `cli_config.json`, `active_processes.json`, and receipt journals under this directory.
    Persistent(PathBuf),
    /// Explicitly opt into ephemeral in-memory state (tests / stateless invocations).
    EphemeralInMemory,
}

impl RuntimeStateMode {
    /// Return the wire-facing state mode tag reported on `GET /healthz`.
    #[must_use]
    pub const fn kind(&self) -> RuntimeStateModeKind {
        match self {
            Self::Persistent(_) => RuntimeStateModeKind::Persistent,
            Self::EphemeralInMemory => RuntimeStateModeKind::EphemeralInMemory,
        }
    }
}

/// Startup configuration for [`super::RunnerState`] and the Axum TCP listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerConfig {
    pub bind_addr: SocketAddr,
    pub max_concurrent_runs: usize,
    pub interactive_reserved_slots: usize,
    pub per_provider_cap: Option<usize>,
    pub default_background_acquire_timeout_ms: u64,
    pub max_warm_sessions: usize,
    pub warm_session_idle_ttl_ms: u64,
    pub allow_non_loopback: bool,
    pub home_override: Option<PathBuf>,
    pub state_mode: RuntimeStateMode,
    pub timing: ChildTimingConfig,
}

impl RunnerConfig {
    /// Load configuration from `HETERARCHY_RUNNER_*` environment variables.
    ///
    /// Fails closed unless either `HETERARCHY_RUNNER_STATE_DIR` or explicit
    /// `HETERARCHY_RUNNER_EPHEMERAL_STATE=1` is provided.
    ///
    /// # Errors
    /// Returns [`BackendError`] if bind address, concurrency, lane, warm-session,
    /// excluded-root, or state-mode configuration is invalid or missing.
    pub fn from_env() -> Result<Self, BackendError> {
        let raw_addr = read_optional_env_utf8("HETERARCHY_RUNNER_BIND_ADDR")?;
        let raw_concurrency = read_optional_env_utf8("HETERARCHY_RUNNER_MAX_CONCURRENCY")?;
        let allow_non_loopback = parse_env_bool("HETERARCHY_RUNNER_ALLOW_NON_LOOPBACK")?;
        let mut config = Self::parse_from(
            raw_addr.as_deref(),
            raw_concurrency.as_deref(),
            allow_non_loopback,
        )?;

        config.state_mode = state_mode_from_env()?;

        for env_var in [
            "HETERARCHY_EXCLUDED_BUILD_ROOT",
            "HETERARCHY_RUST_BUILD_ROOT",
        ] {
            if let Some(raw) = read_optional_env_utf8(env_var)?
                && !raw.trim().is_empty()
                && parse_excluded_build_root(&raw).is_err()
            {
                return Err(BackendError::InvalidConfigValue {
                    env_var,
                    raw,
                    detail: "must be an absolute path without NUL bytes",
                });
            }
        }

        if let Some(reserved) = parse_env_int(
            "HETERARCHY_RUNNER_INTERACTIVE_RESERVED_SLOTS",
            AT_LEAST_ZERO,
        )? {
            config.interactive_reserved_slots = reserved;
        }
        config.per_provider_cap =
            parse_env_int("HETERARCHY_RUNNER_PER_PROVIDER_CAP", AT_LEAST_ONE)?
                .map(NonZeroUsize::get);
        if let Some(wait_ms) = parse_env_int(
            "HETERARCHY_RUNNER_BACKGROUND_ACQUIRE_TIMEOUT_MS",
            AT_LEAST_ZERO,
        )? {
            config.default_background_acquire_timeout_ms = wait_ms;
        }
        if let Some(max_warm) = parse_env_int("HETERARCHY_RUNNER_MAX_WARM_SESSIONS", AT_LEAST_ONE)?
        {
            config.max_warm_sessions = NonZeroUsize::get(max_warm);
        }
        if let Some(ttl_ms) = parse_env_int("HETERARCHY_RUNNER_WARM_IDLE_TTL_MS", AT_LEAST_ONE)? {
            config.warm_session_idle_ttl_ms = NonZeroU64::get(ttl_ms);
        }
        Ok(config)
    }

    /// Parse configuration from explicit environment-like values.
    ///
    /// Defaults to [`RuntimeStateMode::EphemeralInMemory`] for explicit programmatic/test callers.
    ///
    /// # Errors
    /// Returns [`BackendError`] if bind address or concurrency limits are invalid
    /// or non-loopback without explicit opt-in.
    pub fn parse_from(
        raw_addr: Option<&str>,
        raw_concurrency: Option<&str>,
        allow_non_loopback: bool,
    ) -> Result<Self, BackendError> {
        let raw_addr = raw_addr.unwrap_or(DEFAULT_RUNNER_BIND_ADDR);
        let bind_addr: SocketAddr =
            raw_addr
                .trim()
                .parse()
                .map_err(|err| BackendError::InvalidBindAddr {
                    raw: raw_addr.to_owned(),
                    detail: format!("{err}"),
                })?;
        if !bind_addr.ip().is_loopback() && !allow_non_loopback {
            return Err(BackendError::NonLoopbackBindRejected(bind_addr));
        }
        let max_concurrent_runs = match raw_concurrency {
            Some(raw) => raw
                .trim()
                .parse::<NonZeroUsize>()
                .map_err(|_| BackendError::InvalidMaxConcurrency {
                    raw: raw.to_owned(),
                })?
                .get(),
            None => DEFAULT_MAX_CONCURRENCY,
        };

        Ok(Self {
            bind_addr,
            max_concurrent_runs,
            interactive_reserved_slots: DEFAULT_INTERACTIVE_RESERVED_SLOTS,
            per_provider_cap: None,
            default_background_acquire_timeout_ms: DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS,
            max_warm_sessions: DEFAULT_MAX_WARM_SESSIONS,
            warm_session_idle_ttl_ms: DEFAULT_WARM_SESSION_IDLE_TTL_MS,
            allow_non_loopback,
            home_override: None,
            state_mode: RuntimeStateMode::EphemeralInMemory,
            timing: ChildTimingConfig::default(),
        })
    }
}

fn state_mode_from_env() -> Result<RuntimeStateMode, BackendError> {
    let invalid = |env_var, raw: &str, detail| BackendError::InvalidConfigValue {
        env_var,
        raw: raw.to_owned(),
        detail,
    };
    let raw_dir = read_optional_env_utf8(STATE_DIR_ENV)?;
    let ephemeral = parse_env_bool(EPHEMERAL_STATE_ENV)?;
    match (raw_dir.as_deref().map(str::trim), ephemeral) {
        (Some(dir), true) if !dir.is_empty() => Err(invalid(
            EPHEMERAL_STATE_ENV,
            "1",
            "cannot be combined with HETERARCHY_RUNNER_STATE_DIR",
        )),
        (_, true) => {
            tracing::warn!("{EPHEMERAL_STATE_ENV} enabled; runtime state is lost on restart");
            Ok(RuntimeStateMode::EphemeralInMemory)
        }
        (Some(""), false) => Err(invalid(
            STATE_DIR_ENV,
            "",
            "must be a non-empty absolute directory path",
        )),
        (Some(dir), false) => Ok(RuntimeStateMode::Persistent(PathBuf::from(dir))),
        (None, false) => Err(BackendError::MissingStateDir),
    }
}

fn read_optional_env_utf8(env_var: &'static str) -> Result<Option<String>, BackendError> {
    match std::env::var(env_var) {
        Ok(val) => Ok(Some(val)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(BackendError::InvalidConfigValue {
            env_var,
            raw: "<non-utf8>".to_owned(),
            detail: "must be valid UTF-8",
        }),
    }
}

fn parse_env_bool(env_var: &'static str) -> Result<bool, BackendError> {
    let Some(raw) = read_optional_env_utf8(env_var)? else {
        return Ok(false);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        _ => Err(BackendError::InvalidConfigValue {
            env_var,
            raw,
            detail: "must be one of 1, 0, true, false",
        }),
    }
}

/// Parse a set, non-blank variable. `T` carries the lower bound (`NonZero*` for `>= 1`).
fn parse_env_int<T: FromStr>(
    env_var: &'static str,
    detail: &'static str,
) -> Result<Option<T>, BackendError> {
    let Some(raw) = read_optional_env_utf8(env_var)? else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed
        .parse()
        .map(Some)
        .map_err(|_| BackendError::InvalidConfigValue {
            env_var,
            raw,
            detail,
        })
}
