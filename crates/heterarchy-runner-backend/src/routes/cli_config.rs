//! CLI executable configuration, settings inspection, and passive quota HTTP handlers.

use std::path::{Path, PathBuf};

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use heterarchy_runner_core::{
    CliConfig, CliPathOverrideState, CliProvider, CliQuotasResponse, CliSettingsResponse,
    InvalidCliPathError, McpServerRegistration, McpTransportConfig, ModelCatalogPolicy,
    REDACTED_SECRET_PLACEHOLDER, inspect_cli_settings_with_excluded, is_excluded_build_path,
    parse_excluded_build_root, validate_mcp_server_registrations, validate_model_catalog_policy,
    validate_provider_executable_path,
};
use serde::Deserialize;

use super::{RouteError, error_envelope, load_cli_config, state_unavailable_error};
use crate::state::{BackendError, CliConfigUpdateError, RunnerState};

#[derive(Deserialize)]
pub(super) struct CliPathQuery {
    codex_path: Option<String>,
    agy_path: Option<String>,
    claude_path: Option<String>,
    excluded_build_root: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PutCliConfigRequest {
    codex_path: Option<String>,
    agy_path: Option<String>,
    claude_path: Option<String>,
    excluded_build_root: Option<String>,
    catalog_policy: Option<ModelCatalogPolicy>,
    mcp_servers: Option<Vec<McpServerRegistration>>,
}

pub(super) async fn get_cli_config(
    State(state): State<RunnerState>,
) -> Result<Json<CliConfig>, RouteError> {
    Ok(Json(load_cli_config(&state)?.redacted_for_http()))
}

pub(super) async fn put_cli_config(
    State(state): State<RunnerState>,
    Json(req): Json<PutCliConfigRequest>,
) -> Result<Json<CliConfig>, RouteError> {
    let state_for_persist = state.clone();
    let validated = tokio::task::spawn_blocking(move || {
        state_for_persist
            .update_cli_config_blocking(|prior| {
                let mcp_servers = match req.mcp_servers {
                    Some(mut servers) => {
                        restore_redacted_mcp_env_secrets(&mut servers, &prior.mcp_servers);
                        servers
                    }
                    None => prior.mcp_servers.clone(),
                };
                validate_cli_config_payload(CliConfig {
                    codex_path: req.codex_path,
                    agy_path: req.agy_path,
                    claude_path: req.claude_path,
                    excluded_build_root: req.excluded_build_root,
                    catalog_policy: req.catalog_policy.or_else(|| prior.catalog_policy.clone()),
                    mcp_servers,
                })
            })
            .map_err(|err| match err {
                CliConfigUpdateError::Rejected((code, message)) => {
                    error_envelope(StatusCode::BAD_REQUEST, code, message)
                }
                CliConfigUpdateError::Persist(err @ BackendError::StateLockPoisoned(_)) => {
                    state_unavailable_error(&err)
                }
                CliConfigUpdateError::Persist(err) => error_envelope(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "CONFIG_PERSIST_FAILED",
                    format!("failed to persist CLI config: {err}"),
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
            if value == REDACTED_SECRET_PLACEHOLDER
                && let Some(original) = prior_env.get(key)
            {
                value.clone_from(original);
            }
        }
    }
}

fn validate_cli_config_payload(payload: CliConfig) -> Result<CliConfig, (&'static str, String)> {
    let invalid_path = |err: InvalidCliPathError| ("INVALID_CLI_PATH", err.to_string());
    let excluded_root = payload
        .excluded_build_root
        .as_deref()
        .map(parse_excluded_build_root)
        .transpose()
        .map_err(invalid_path)?
        .flatten();
    let validate_path = |provider, raw: Option<String>| {
        raw.map(|raw| {
            validate_provider_executable_path(provider, &raw, excluded_root.as_deref())
                .map(|path| path.to_string_lossy().into_owned())
        })
        .transpose()
        .map_err(invalid_path)
    };
    let codex_path = validate_path(CliProvider::Codex, payload.codex_path)?;
    let agy_path = validate_path(CliProvider::Agy, payload.agy_path)?;
    let claude_path = validate_path(CliProvider::Claude, payload.claude_path)?;
    if let Some(policy) = payload.catalog_policy.as_ref() {
        validate_model_catalog_policy(policy)
            .map_err(|err| ("INVALID_CATALOG_POLICY", err.to_string()))?;
    }
    let mcp_servers =
        validate_mcp_server_registrations(&payload.mcp_servers, excluded_root.as_deref())
            .map_err(|err| ("INVALID_MCP_CONFIG", err.to_string()))?;
    Ok(CliConfig {
        codex_path,
        agy_path,
        claude_path,
        excluded_build_root: excluded_root.map(|path| path.to_string_lossy().into_owned()),
        catalog_policy: payload.catalog_policy,
        mcp_servers,
    })
}

pub(super) async fn get_cli_settings(
    State(state): State<RunnerState>,
    Query(query): Query<CliPathQuery>,
) -> Result<Json<CliSettingsResponse>, RouteError> {
    let configured = load_cli_config(&state)?;
    let (excluded_root, extra_query_excluded) = resolve_query_excluded_roots(
        query.excluded_build_root.as_deref(),
        configured.excluded_build_root.as_deref(),
    )?;
    let resolve = |query_path, configured_path| {
        resolve_path_override(query_path, configured_path, extra_query_excluded.as_deref())
    };
    let codex_path = resolve(query.codex_path, configured.codex_path);
    let agy_path = resolve(query.agy_path, configured.agy_path);
    let claude_path = resolve(query.claude_path, configured.claude_path);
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

/// Prefer the query path, where blank means unset, unless the query's own excluded root covers it.
fn resolve_path_override(
    query_path: Option<String>,
    configured_path: Option<String>,
    extra_excluded: Option<&Path>,
) -> CliPathOverrideState {
    let path = match query_path {
        Some(raw) => Some(raw.trim().to_owned()).filter(|path| !path.is_empty()),
        None => configured_path,
    };
    match path {
        None => CliPathOverrideState::Unset,
        Some(raw_path)
            if extra_excluded
                .is_some_and(|root| is_excluded_build_path(Path::new(&raw_path), Some(root))) =>
        {
            CliPathOverrideState::ExcludedByQuery { raw_path }
        }
        Some(path) => CliPathOverrideState::Valid(path),
    }
}

/// Return the excluded root to inspect with, plus a disjoint query root to apply separately, so
/// a query can add an exclusion but never clear or narrow the configured one.
fn resolve_query_excluded_roots(
    query_val: Option<&str>,
    configured_val: Option<&str>,
) -> Result<(Option<PathBuf>, Option<PathBuf>), RouteError> {
    let server_root = configured_val.and_then(|raw| parse_excluded_build_root(raw).ok().flatten());
    let query_root = query_val
        .map(parse_excluded_build_root)
        .transpose()
        .map_err(|err| {
            error_envelope(
                StatusCode::BAD_REQUEST,
                "INVALID_EXCLUDED_BUILD_ROOT",
                err.to_string(),
            )
        })?
        .flatten();
    Ok(match (server_root, query_root) {
        (Some(server), Some(query)) if query.starts_with(&server) => (Some(server), None),
        (Some(server), Some(query)) if server.starts_with(&query) => (Some(query), None),
        (Some(server), query) => (Some(server), query),
        (None, query) => (query, None),
    })
}

pub(super) async fn get_cli_quotas(State(state): State<RunnerState>) -> Json<CliQuotasResponse> {
    Json(state.quota_prober().read_quotas_passive())
}
