//! Environment-driven startup configuration for `heterarchy-runner`.

use std::env::VarError;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use heterarchy_runner_core::{
    ChildTimingConfig, DEFAULT_WARM_SESSION_IDLE_TTL_MS, RuntimeStateModeKind,
    parse_excluded_build_root,
};

use super::{
    BACKGROUND_ACQUIRE_TIMEOUT_MS_ENV, BackendError, DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS,
    DEFAULT_INTERACTIVE_RESERVED_SLOTS, DEFAULT_MAX_CONCURRENCY, DEFAULT_MAX_WARM_SESSIONS,
    DEFAULT_RUNNER_BIND_ADDR, INTERACTIVE_RESERVED_SLOTS_ENV, MAX_WARM_SESSIONS_ENV,
    PER_PROVIDER_CAP_ENV, RUNNER_EPHEMERAL_STATE_ENV, RUNNER_STATE_DIR_ENV, WARM_IDLE_TTL_MS_ENV,
};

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

    /// Return the configured persistent directory path, if persistent.
    #[must_use]
    pub fn state_dir(&self) -> Option<&Path> {
        match self {
            Self::Persistent(path) => Some(path.as_path()),
            Self::EphemeralInMemory => None,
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

        let raw_state_dir = read_optional_env_utf8(RUNNER_STATE_DIR_ENV)?;
        let ephemeral_state = parse_env_bool(RUNNER_EPHEMERAL_STATE_ENV)?;
        config.state_mode = match (raw_state_dir, ephemeral_state) {
            (Some(raw), true) => {
                if !raw.trim().is_empty() {
                    return Err(BackendError::InvalidConfigValue {
                        env_var: RUNNER_EPHEMERAL_STATE_ENV,
                        raw: "1".to_owned(),
                        detail: "cannot be combined with HETERARCHY_RUNNER_STATE_DIR",
                    });
                }
                tracing::warn!(
                    "HETERARCHY_RUNNER_EPHEMERAL_STATE enabled; running in volatile in-memory state mode"
                );
                RuntimeStateMode::EphemeralInMemory
            }
            (Some(raw), false) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(BackendError::InvalidConfigValue {
                        env_var: RUNNER_STATE_DIR_ENV,
                        raw,
                        detail: "must be a non-empty absolute directory path",
                    });
                }
                RuntimeStateMode::Persistent(PathBuf::from(trimmed))
            }
            (None, true) => {
                tracing::warn!(
                    "HETERARCHY_RUNNER_EPHEMERAL_STATE enabled; running in volatile in-memory state mode"
                );
                RuntimeStateMode::EphemeralInMemory
            }
            (None, false) => return Err(BackendError::MissingStateDir),
        };

        for env_var in [
            "HETERARCHY_EXCLUDED_BUILD_ROOT",
            "HETERARCHY_RUST_BUILD_ROOT",
        ] {
            if let Some(raw_root) = read_optional_env_utf8(env_var)?
                && !raw_root.trim().is_empty()
                && parse_excluded_build_root(&raw_root).is_err()
            {
                return Err(BackendError::InvalidConfigValue {
                    env_var,
                    raw: raw_root,
                    detail: "must be an absolute path without NUL bytes",
                });
            }
        }

        if let Some(reserved) = parse_env_bounded(
            INTERACTIVE_RESERVED_SLOTS_ENV,
            0_usize,
            "must be an integer >= 0",
        )? {
            config.interactive_reserved_slots = reserved;
        }
        if let Some(cap) =
            parse_env_bounded(PER_PROVIDER_CAP_ENV, 1_usize, "must be an integer >= 1")?
        {
            config.per_provider_cap = Some(cap);
        }
        if let Some(wait_ms) = parse_env_bounded(
            BACKGROUND_ACQUIRE_TIMEOUT_MS_ENV,
            0_u64,
            "must be an integer >= 0",
        )? {
            config.default_background_acquire_timeout_ms = wait_ms;
        }
        if let Some(max_warm) =
            parse_env_bounded(MAX_WARM_SESSIONS_ENV, 1_usize, "must be an integer >= 1")?
        {
            config.max_warm_sessions = max_warm;
        }
        if let Some(ttl_ms) =
            parse_env_bounded(WARM_IDLE_TTL_MS_ENV, 1_u64, "must be an integer >= 1")?
        {
            config.warm_session_idle_ttl_ms = ttl_ms;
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
        let addr_str = raw_addr.unwrap_or(DEFAULT_RUNNER_BIND_ADDR);
        let bind_addr: SocketAddr =
            addr_str
                .trim()
                .parse()
                .map_err(|err| BackendError::InvalidBindAddr {
                    raw: addr_str.to_owned(),
                    detail: format!("{err}"),
                })?;
        if !bind_addr.ip().is_loopback() && !allow_non_loopback {
            return Err(BackendError::NonLoopbackBindRejected(bind_addr));
        }

        let max_concurrent_runs = match raw_concurrency {
            Some(raw) => {
                let parsed = raw.trim().parse::<usize>().map_err(|_| {
                    BackendError::InvalidMaxConcurrency {
                        raw: raw.to_owned(),
                    }
                })?;
                if parsed == 0 {
                    return Err(BackendError::InvalidMaxConcurrency {
                        raw: raw.to_owned(),
                    });
                }
                parsed
            }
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
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
        return Ok(false);
    }
    if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") {
        return Ok(true);
    }
    Err(BackendError::InvalidConfigValue {
        env_var,
        raw,
        detail: "must be one of 1, 0, true, false",
    })
}

fn parse_env_bounded<T>(
    env_var: &'static str,
    min_inclusive: T,
    detail: &'static str,
) -> Result<Option<T>, BackendError>
where
    T: std::str::FromStr + Ord + Copy,
{
    let Some(raw) = read_optional_env_utf8(env_var)? else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed
        .parse::<T>()
        .map_err(|_| BackendError::InvalidConfigValue {
            env_var,
            raw: raw.clone(),
            detail,
        })?;
    if parsed < min_inclusive {
        return Err(BackendError::InvalidConfigValue {
            env_var,
            raw,
            detail,
        });
    }
    Ok(Some(parsed))
}
