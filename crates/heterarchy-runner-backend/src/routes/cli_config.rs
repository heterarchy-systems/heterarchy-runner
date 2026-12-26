//! CLI executable configuration, settings inspection, and passive quota HTTP handlers.

use std::path::{Path, PathBuf};

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use heterarchy_runner_core::{
    CliConfig, CliPathOverrideState, CliQuotasResponse, CliSettingsResponse, ErrorEnvelope,
    McpServerRegistration, McpTransportConfig, ModelCatalogPolicy,
    inspect_cli_settings_with_excluded, is_excluded_build_path, parse_excluded_build_root,
    validate_cli_executable_path_with_excluded, validate_codex_executable_path_with_excluded,
    validate_mcp_server_registrations, validate_model_catalog_policy,
};
use serde::Deserialize;

use super::{RouteError, error_envelope, state_unavailable_error};
use crate::state::{BackendError, CliConfigUpdateError, RunnerState};

const MCP_ENV_REDACTED_SENTINEL: &str = "[REDACTED]";

#[derive(Debug, Default, Deserialize)]
pub struct CliPathQuery {
    #[serde(default)]
    pub codex_path: Option<String>,
    #[serde(default)]
    pub agy_path: Option<String>,
    #[serde(default)]
    pub claude_path: Option<String>,
    #[serde(default)]
    pub excluded_build_root: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PutCliConfigRequest {
    #[serde(default)]
    codex_path: Option<String>,
    #[serde(default)]
    agy_path: Option<String>,
    #[serde(default)]
    claude_path: Option<String>,
    #[serde(default)]
    excluded_build_root: Option<String>,
    #[serde(default)]
    catalog_policy: Option<ModelCatalogPolicy>,
    #[serde(default)]
    mcp_servers: Option<Vec<McpServerRegistration>>,
}

pub(super) async fn get_cli_config(
    State(state): State<RunnerState>,
) -> Result<Json<CliConfig>, (StatusCode, Json<ErrorEnvelope>)> {
    let config = state
        .cli_config()
        .map_err(|err| state_unavailable_error(&err))?;
    Ok(Json(config.redacted_for_http()))
}

pub(super) async fn put_cli_config(
    State(state): State<RunnerState>,
    Json(req): Json<PutCliConfigRequest>,
) -> Result<Json<CliConfig>, (StatusCode, Json<ErrorEnvelope>)> {
    let state_for_persist = state.clone();
    let validated = tokio::task::spawn_blocking(move || {
        state_for_persist
            .update_cli_config_blocking(|prior| {
                let mcp_servers = match req.mcp_servers {
                    Some(mut next_servers) => {
                        restore_redacted_mcp_env_secrets(&mut next_servers, &prior.mcp_servers);
                        next_servers
                    }
                    None => prior.mcp_servers.clone(),
                };
                let catalog_policy = req.catalog_policy.or_else(|| prior.catalog_policy.clone());
                let payload = CliConfig {
                    codex_path: req.codex_path,
                    agy_path: req.agy_path,
                    claude_path: req.claude_path,
                    excluded_build_root: req.excluded_build_root,
                    catalog_policy,
                    mcp_servers,
                };
                validate_cli_config_payload(payload)
            })
            .map_err(|err| match err {
                CliConfigUpdateError::Rejected((code, message)) => {
                    error_envelope(StatusCode::BAD_REQUEST, code, message)
                }
                CliConfigUpdateError::Persist(BackendError::StateLockPoisoned(lock)) => {
                    state_unavailable_error(&BackendError::StateLockPoisoned(lock))
                }
                CliConfigUpdateError::Persist(io_err) => error_envelope(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "CONFIG_PERSIST_FAILED",
                    format!("failed to persist CLI config: {io_err}"),
                ),
            })
    })
    .await
    .map_err(|err| {
        error_envelope(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            format!("path validation join error: {err}"),
        )
    })??;

    state.reconcile_mcp_hub_async().await;

    tracing::info!(
        codex_configured = validated.codex_path.is_some(),
        agy_configured = validated.agy_path.is_some(),
        claude_configured = validated.claude_path.is_some(),
        excluded_build_root_configured = validated.excluded_build_root.is_some(),
        mcp_servers_count = validated.mcp_servers.len(),
        "updated CLI executable configuration"
    );
    Ok(Json(validated.redacted_for_http()))
}

fn restore_redacted_mcp_env_secrets(
    incoming: &mut [McpServerRegistration],
    prior: &[McpServerRegistration],
) {
    for server in incoming {
        let McpTransportConfig::Stdio { env, .. } = &mut server.transport else {
            continue;
        };
        let Some(McpTransportConfig::Stdio { env: prior_env, .. }) = prior
            .iter()
            .find(|existing| existing.server_id == server.server_id)
            .map(|existing| &existing.transport)
        else {
            continue;
        };
        for (key, value) in env.iter_mut() {
            if value == MCP_ENV_REDACTED_SENTINEL
                && let Some(original) = prior_env.get(key)
            {
                value.clone_from(original);
            }
        }
    }
}

fn validate_cli_config_payload(payload: CliConfig) -> Result<CliConfig, (&'static str, String)> {
    let excluded_root_path = match payload.excluded_build_root {
        Some(raw) => {
            parse_excluded_build_root(&raw).map_err(|err| ("INVALID_CLI_PATH", err.to_string()))?
        }
        None => None,
    };
    let codex_path = match payload.codex_path {
        Some(raw) => {
            let valid =
                validate_codex_executable_path_with_excluded(&raw, excluded_root_path.as_deref())
                    .map_err(|err| ("INVALID_CLI_PATH", err.to_string()))?;
            Some(valid.to_string_lossy().into_owned())
        }
        None => None,
    };
    let agy_path = match payload.agy_path {
        Some(raw) => {
            let valid =
                validate_cli_executable_path_with_excluded(&raw, excluded_root_path.as_deref())
                    .map_err(|err| ("INVALID_CLI_PATH", err.to_string()))?;
            Some(valid.to_string_lossy().into_owned())
        }
        None => None,
    };
    let claude_path = match payload.claude_path {
        Some(raw) => {
            let valid =
                validate_cli_executable_path_with_excluded(&raw, excluded_root_path.as_deref())
                    .map_err(|err| ("INVALID_CLI_PATH", err.to_string()))?;
            Some(valid.to_string_lossy().into_owned())
        }
        None => None,
    };
    if let Some(policy) = payload.catalog_policy.as_ref() {
        validate_model_catalog_policy(policy)
            .map_err(|err| ("INVALID_CATALOG_POLICY", err.to_string()))?;
    }
    let mcp_servers =
        validate_mcp_server_registrations(&payload.mcp_servers, excluded_root_path.as_deref())
            .map_err(|err| ("INVALID_MCP_CONFIG", err.to_string()))?;
    Ok(CliConfig {
        codex_path,
        agy_path,
        claude_path,
        excluded_build_root: excluded_root_path.map(|path| path.to_string_lossy().into_owned()),
        catalog_policy: payload.catalog_policy,
        mcp_servers,
    })
}

pub(super) async fn get_cli_settings(
    State(state): State<RunnerState>,
    Query(query): Query<CliPathQuery>,
) -> Result<Json<CliSettingsResponse>, (StatusCode, Json<ErrorEnvelope>)> {
    let configured = state
        .cli_config()
        .map_err(|err| state_unavailable_error(&err))?;
    let (excluded_root, extra_query_excluded) = resolve_query_excluded_roots(
        query.excluded_build_root.as_deref(),
        configured.excluded_build_root.as_deref(),
    )?;
    let codex_path = guard_override_against_extra_excluded(
        resolve_settings_override(query.codex_path, configured.codex_path),
        extra_query_excluded.as_deref(),
    );
    let agy_path = guard_override_against_extra_excluded(
        resolve_settings_override(query.agy_path, configured.agy_path),
        extra_query_excluded.as_deref(),
    );
    let claude_path = guard_override_against_extra_excluded(
        resolve_settings_override(query.claude_path, configured.claude_path),
        extra_query_excluded.as_deref(),
    );
    Ok(Json(
        Box::pin(inspect_cli_settings_with_excluded(
            codex_path,
            agy_path,
            claude_path,
            excluded_root,
            state.home_override().cloned(),
        ))
        .await,
    ))
}

fn resolve_settings_override(
    query_val: Option<String>,
    configured_val: Option<String>,
) -> Option<String> {
    match query_val {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        None => configured_val,
    }
}

/// Resolve the effective excluded build root while guaranteeing that query
/// parameters can NEVER clear or weaken the server-configured `excluded_build_root`
/// and that malformed query values fail closed with `400 INVALID_EXCLUDED_BUILD_ROOT`.
fn resolve_query_excluded_roots(
    query_val: Option<&str>,
    configured_val: Option<&str>,
) -> Result<(Option<PathBuf>, Option<PathBuf>), RouteError> {
    let server_root = configured_val.and_then(|raw| parse_excluded_build_root(raw).ok().flatten());
    let query_root = match query_val {
        Some(raw) => parse_excluded_build_root(raw).map_err(|err| {
            error_envelope(
                StatusCode::BAD_REQUEST,
                "INVALID_EXCLUDED_BUILD_ROOT",
                err.to_string(),
            )
        })?,
        None => None,
    };

    Ok(match (server_root, query_root) {
        (Some(server), Some(query)) => {
            if server == query || query.starts_with(&server) {
                (Some(server), None)
            } else if server.starts_with(&query) {
                (Some(query), None)
            } else {
                (Some(server), Some(query))
            }
        }
        (Some(server), None) => (Some(server), None),
        (None, Some(query)) => (Some(query), None),
        (None, None) => (None, None),
    })
}

fn guard_override_against_extra_excluded(
    candidate: Option<String>,
    extra_excluded: Option<&Path>,
) -> CliPathOverrideState {
    let Some(path_str) = candidate else {
        return CliPathOverrideState::Unset;
    };
    if let Some(extra_root) = extra_excluded
        && is_excluded_build_path(Path::new(&path_str), Some(extra_root))
    {
        return CliPathOverrideState::ExcludedByQuery { raw_path: path_str };
    }
    CliPathOverrideState::Valid(path_str)
}

pub(super) async fn get_cli_quotas(State(state): State<RunnerState>) -> Json<CliQuotasResponse> {
    Json(state.quota_prober().read_quotas_passive())
}
