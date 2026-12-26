//! Request, catalog-policy, schema, and MCP registration validation.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;

use uuid::Uuid;

use super::cli_dto::{
    CliRunRequest, DriverEpoch, InvalidRunRequestError, ModelCatalogPolicy, RunEnvContext,
    ValidatedEnvContext,
};
use super::mcp_dto::{
    McpAccessClass, McpMountPolicy, McpScope, McpServerRegistration, McpToolAccess,
    McpTransportConfig, PinnedMcpTool, is_https_url,
};
use super::{
    MAX_ACQUIRE_TIMEOUT_MS, MAX_CLI_PROMPT_BYTES, MAX_FIRST_EVENT_TIMEOUT_MS,
    MAX_OUTPUT_JSON_SCHEMA_BYTES, MAX_WARM_SESSION_TTL_MS, MIN_FIRST_EVENT_TIMEOUT_MS,
};

const MAX_RUN_ID_BYTES: usize = 160;
const MAX_SESSION_KEY_BYTES: usize = 256;
const MAX_RESUME_SESSION_ID_BYTES: usize = 160;
const MAX_MCP_PROFILE_HASH_BYTES: usize = 128;
const MAX_MCP_MOUNT_ROLE_BYTES: usize = 32;
const MAX_MCP_ACL_DIGEST_BYTES: usize = 128;
const MAX_MCP_PINNED_TOOLS: usize = 256;
const MAX_MCP_TOOL_NAME_BYTES: usize = 128;
const MAX_RUNNER_INSTANCE_ID_BYTES: usize = 36;
const MAX_MODEL_ID_BYTES: usize = 128;
const MAX_EFFECT_BYTES: usize = 64;
const MAX_CONTEXT_ID_BYTES: usize = 128;
const MAX_CATALOG_POLICY_MODELS: usize = 512;
const MAX_CATALOG_POLICY_RETIRED: usize = 512;
const MAX_CATALOG_POLICY_EFFECTS_PER_MODEL: usize = 32;
const MAX_CATALOG_VERSION_BYTES: usize = 64;
const MAX_JSON_SCHEMA_DEPTH: usize = 32;
const MAX_MCP_SERVERS: usize = 32;
const MAX_MCP_SERVER_ID_BYTES: usize = 64;
const MAX_MCP_ARGS: usize = 64;
const MAX_MCP_ARG_BYTES: usize = 1_024;
const MAX_MCP_ENV_ENTRIES: usize = 64;
const MAX_MCP_ENV_KEY_BYTES: usize = 128;
const MAX_MCP_ENV_VALUE_BYTES: usize = 4_096;
const MAX_MCP_URL_BYTES: usize = 2_048;
pub(super) const MAX_MCP_WORKSPACE_IDS: usize = 32;
pub(super) const MAX_MCP_WORKSPACE_ID_CHARS: usize = 128;

const FORBIDDEN_MCP_ENV_KEYS: [&str; 11] = [
    "DYLD_FORCE_FLAT_NAMESPACE",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "HETERARCHY_MCP_BRIDGE_TOKEN",
    "HOME",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "PATH",
    "TMPDIR",
];

/// Compute the dynamic post-prompt first-event watchdog budget clamped to
/// `[MIN_FIRST_EVENT_TIMEOUT_MS, MAX_FIRST_EVENT_TIMEOUT_MS]` (`45s..=180s`).
#[must_use]
pub fn compute_dynamic_first_event_timeout_ms(prompt_bytes: usize, active_runs: usize) -> u64 {
    let prompt_chunks = u64::try_from(prompt_bytes / 16_384).unwrap_or(u64::MAX);
    let active_extra = u64::try_from(active_runs.saturating_sub(1)).unwrap_or(u64::MAX);
    MIN_FIRST_EVENT_TIMEOUT_MS
        .saturating_add(prompt_chunks.saturating_mul(5_000))
        .saturating_add(active_extra.saturating_mul(15_000))
        .clamp(MIN_FIRST_EVENT_TIMEOUT_MS, MAX_FIRST_EVENT_TIMEOUT_MS)
}

/// Validate syntactic invariants of a [`CliRunRequest`] while enforcing an optional
/// runtime `excluded_build_root` and optional authoritative [`ModelCatalogPolicy`].
///
/// When `catalog_policy` is `Some`, model retirement is governed exclusively by that
/// policy snapshot rather than Runner's built-in fallback list.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if any field violates syntax, policy, or size bounds.
pub fn validate_run_request_with_policy(
    request: &CliRunRequest,
    configured_excluded_root: Option<&Path>,
    catalog_policy: Option<&ModelCatalogPolicy>,
) -> Result<ValidatedEnvContext, InvalidRunRequestError> {
    validate_run_id(&request.run_id)?;
    if let Some(instance_id) = request.target_runner_instance_id.as_deref() {
        validate_runner_instance_id(instance_id)?;
    }
    validate_model_token_syntax(&request.model_id)?;
    let is_retired = match catalog_policy {
        Some(policy) => policy.is_model_retired(&request.model_id),
        None => is_retired_model_id(&request.model_id),
    };
    if is_retired {
        return Err(InvalidRunRequestError::new(format!(
            "model_id {:?} is retired and cannot be executed",
            request.model_id
        )));
    }
    validate_effect_token(&request.effect)?;
    validate_prompt(&request.prompt)?;
    if request.timeout_ms == Some(0) {
        return Err(InvalidRunRequestError::new(
            "timeout_ms must be greater than zero when provided",
        ));
    }
    if let Some(wait_ms) = request.acquire_timeout_ms
        && wait_ms > MAX_ACQUIRE_TIMEOUT_MS
    {
        return Err(InvalidRunRequestError::new(format!(
            "acquire_timeout_ms exceeds MAX_ACQUIRE_TIMEOUT_MS ({MAX_ACQUIRE_TIMEOUT_MS}ms)"
        )));
    }
    if let Some(schema) = request.output_json_schema.as_ref() {
        validate_output_json_schema(schema)?;
    }
    if let Some(session_key) = request.session_key.as_deref() {
        validate_session_key(session_key)?;
        if session_key.starts_with("dag:") && request.driver_epoch.is_none() {
            return Err(InvalidRunRequestError::new(
                "driver_epoch is required for dag: warm session_key",
            ));
        }
    }
    if let Some(ttl_ms) = request.keep_alive_ttl_ms
        && (ttl_ms == 0 || ttl_ms > MAX_WARM_SESSION_TTL_MS)
    {
        return Err(InvalidRunRequestError::new(format!(
            "keep_alive_ttl_ms must be within 1..={MAX_WARM_SESSION_TTL_MS}"
        )));
    }
    if let Some(resume_id) = request.resume_provider_session_id.as_deref() {
        validate_resume_session_id(resume_id)?;
    }
    if let Some(profile_hash) = request.mcp_profile_hash.as_deref() {
        validate_mcp_profile_hash(profile_hash)?;
    }
    if let Some(mount_policy) = request.mcp_mount_policy.as_ref() {
        validate_mcp_mount_policy(mount_policy)?;
    }
    if let Some(epoch) = request.driver_epoch
        && DriverEpoch::new(epoch).is_none()
    {
        return Err(InvalidRunRequestError::new(
            "driver_epoch must be >= 1 when provided",
        ));
    }
    if let Some(first_ms) = request.first_event_timeout_ms
        && (first_ms == 0 || first_ms > MAX_FIRST_EVENT_TIMEOUT_MS)
    {
        return Err(InvalidRunRequestError::new(format!(
            "first_event_timeout_ms must be within 1..={MAX_FIRST_EVENT_TIMEOUT_MS}"
        )));
    }
    if !request.image_paths.is_empty() {
        crate::path_guard::validate_image_paths_with_excluded(
            &request.image_paths,
            configured_excluded_root,
        )
        .map_err(InvalidRunRequestError::new)?;
    }
    match &request.env_context {
        Some(ctx) => validate_env_context(ctx),
        None => Ok(ValidatedEnvContext::empty()),
    }
}

/// Validate the per-process Runner instance identifier.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] for malformed or nil UUID values.
pub fn validate_runner_instance_id(instance_id: &str) -> Result<(), InvalidRunRequestError> {
    if instance_id.len() > MAX_RUNNER_INSTANCE_ID_BYTES {
        return Err(InvalidRunRequestError::new(
            "target_runner_instance_id must be a non-nil UUID",
        ));
    }
    match Uuid::parse_str(instance_id) {
        Ok(parsed) if !parsed.is_nil() => Ok(()),
        _ => Err(InvalidRunRequestError::new(
            "target_runner_instance_id must be a non-nil UUID",
        )),
    }
}

fn is_safe_bounded_ident(value: &str, max_bytes: usize, forbid_leading_dash: bool) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.trim() == value
        && (!forbid_leading_dash || !value.starts_with('-'))
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

/// Validate a `run_id` identifier.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if empty, oversized, or containing unsafe characters.
pub fn validate_run_id(run_id: &str) -> Result<(), InvalidRunRequestError> {
    if !is_safe_bounded_ident(run_id, MAX_RUN_ID_BYTES, false) {
        return Err(InvalidRunRequestError::new(
            "run_id must be a bounded identifier of [A-Za-z0-9._:-]",
        ));
    }
    Ok(())
}

pub(crate) fn normalized_model_base(model_id: &str) -> String {
    let trimmed = model_id.trim();
    let after_slash = trimmed.rsplit('/').next().unwrap_or(trimmed);
    after_slash
        .split(':')
        .next()
        .unwrap_or(after_slash)
        .to_ascii_lowercase()
}

/// Return whether `model_id` belongs to Runner's built-in fallback retired model
/// list (`gpt-5*`, `gpt-6-sol` [excluding `gpt-6.1-sol` and `gpt-6.2-sol`], or
/// `gemini-3.8-flash*` / `gemini-3-8-flash*`). Used only when no authoritative
/// [`ModelCatalogPolicy`] snapshot has been configured.
#[must_use]
pub fn is_retired_model_id(model_id: &str) -> bool {
    let base = normalized_model_base(model_id);
    base == "gpt-5"
        || base.starts_with("gpt-5.")
        || base.starts_with("gpt-5-")
        || base == "gpt-6-sol"
        || base.starts_with("gpt-6-sol-")
        || base == "gemini-3.8-flash"
        || base.starts_with("gemini-3.8-flash-")
        || base == "gemini-3-8-flash"
        || base.starts_with("gemini-3-8-flash-")
}

pub(crate) fn strip_provider_namespace(model_id: &str) -> &str {
    for prefix in ["agy/", "claude/"] {
        if let Some(head) = model_id.get(..prefix.len())
            && head.eq_ignore_ascii_case(prefix)
        {
            return &model_id[prefix.len()..];
        }
    }
    model_id
}

/// Validate syntactic safety of a CLI model token against flag injection and bounds.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if the token is empty, oversized, starts with `-`
/// (before or after provider namespace stripping), or contains disallowed bytes.
pub fn validate_model_token_syntax(model_id: &str) -> Result<(), InvalidRunRequestError> {
    if model_id.is_empty()
        || model_id.len() > MAX_MODEL_ID_BYTES
        || model_id.starts_with('-')
        || !model_id.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':' | b'+')
        })
    {
        return Err(InvalidRunRequestError::new(
            "model_id must be a bounded safe CLI model token",
        ));
    }
    let stripped = strip_provider_namespace(model_id);
    if stripped.is_empty() || stripped.starts_with('-') {
        return Err(InvalidRunRequestError::new(
            "model_id must remain non-empty and not start with '-' after provider prefix stripping",
        ));
    }
    Ok(())
}

/// Validate syntactic safety of a reasoning effect token against flag injection and bounds.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if the token is empty, oversized, starts with `-`,
/// or contains disallowed bytes.
pub fn validate_effect_token(effect: &str) -> Result<(), InvalidRunRequestError> {
    if effect.is_empty()
        || effect.len() > MAX_EFFECT_BYTES
        || effect.starts_with('-')
        || !effect
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(InvalidRunRequestError::new(
            "effect must be a bounded safe reasoning tier token",
        ));
    }
    Ok(())
}

/// Validate a [`ModelCatalogPolicy`] snapshot pushed via `PUT /v1/cli/config`.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if bounds or CLI token safety rules are violated.
pub fn validate_model_catalog_policy(
    policy: &ModelCatalogPolicy,
) -> Result<(), InvalidRunRequestError> {
    if let Some(version) = policy.catalog_version.as_deref()
        && (version.is_empty()
            || version.len() > MAX_CATALOG_VERSION_BYTES
            || version.trim() != version
            || !version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+')))
    {
        return Err(InvalidRunRequestError::new(
            "catalog_policy.catalog_version must be a bounded safe version token",
        ));
    }
    if policy.retired_model_ids.len() > MAX_CATALOG_POLICY_RETIRED {
        return Err(InvalidRunRequestError::new(format!(
            "catalog_policy.retired_model_ids exceeds bound ({MAX_CATALOG_POLICY_RETIRED})"
        )));
    }
    for retired in &policy.retired_model_ids {
        validate_model_token_syntax(retired)?;
    }
    if policy.models.len() > MAX_CATALOG_POLICY_MODELS {
        return Err(InvalidRunRequestError::new(format!(
            "catalog_policy.models exceeds bound ({MAX_CATALOG_POLICY_MODELS})"
        )));
    }
    for entry in &policy.models {
        validate_model_token_syntax(&entry.id)?;
        if entry.effects.len() > MAX_CATALOG_POLICY_EFFECTS_PER_MODEL {
            return Err(InvalidRunRequestError::new(format!(
                "catalog_policy model {:?} effects exceed bound ({MAX_CATALOG_POLICY_EFFECTS_PER_MODEL})",
                entry.id
            )));
        }
        for eff in &entry.effects {
            validate_effect_token(eff)?;
        }
        if let Some(max_eff) = entry.max_effect.as_deref() {
            validate_effect_token(max_eff)?;
        }
        if let Some(def_eff) = entry.default_effect.as_deref() {
            validate_effect_token(def_eff)?;
        }
    }
    Ok(())
}

/// Validate an optional `output_json_schema` object before passing it to CLI flags.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if the value is not a JSON object, contains invalid
/// top-level JSON Schema structural fields, nests deeper than `MAX_JSON_SCHEMA_DEPTH`, or
/// exceeds `MAX_OUTPUT_JSON_SCHEMA_BYTES`.
pub fn validate_output_json_schema(
    schema: &serde_json::Value,
) -> Result<(), InvalidRunRequestError> {
    let Some(obj) = schema.as_object() else {
        return Err(InvalidRunRequestError::new(
            "output_json_schema must be a JSON object",
        ));
    };
    if !json_depth_within(schema, MAX_JSON_SCHEMA_DEPTH) {
        return Err(InvalidRunRequestError::new(format!(
            "output_json_schema exceeds maximum nesting depth ({MAX_JSON_SCHEMA_DEPTH})"
        )));
    }
    if let Some(type_val) = obj.get("type") {
        let is_valid_primitive = |s: &str| {
            matches!(
                s,
                "object" | "array" | "string" | "number" | "integer" | "boolean" | "null"
            )
        };
        let valid_type = match type_val {
            serde_json::Value::String(s) => is_valid_primitive(s),
            serde_json::Value::Array(items) if !items.is_empty() => items
                .iter()
                .all(|item| item.as_str().is_some_and(is_valid_primitive)),
            _ => false,
        };
        if !valid_type {
            return Err(InvalidRunRequestError::new(
                "output_json_schema.type must be a valid JSON Schema primitive type or non-empty array thereof",
            ));
        }
    }
    if let Some(required_val) = obj.get("required") {
        let valid_required = required_val
            .as_array()
            .is_some_and(|arr| arr.iter().all(serde_json::Value::is_string));
        if !valid_required {
            return Err(InvalidRunRequestError::new(
                "output_json_schema.required must be an array of strings",
            ));
        }
    }
    if let Some(props_val) = obj.get("properties") {
        let valid_props = props_val
            .as_object()
            .is_some_and(|map| map.values().all(|v| v.is_object() || v.is_boolean()));
        if !valid_props {
            return Err(InvalidRunRequestError::new(
                "output_json_schema.properties must map property names to JSON Schema objects",
            ));
        }
    }
    let serialized = serde_json::to_string(schema).map_err(|err| {
        InvalidRunRequestError::new(format!("output_json_schema serialization failed: {err}"))
    })?;
    if serialized.len() > MAX_OUTPUT_JSON_SCHEMA_BYTES {
        return Err(InvalidRunRequestError::new(format!(
            "output_json_schema exceeds MAX_OUTPUT_JSON_SCHEMA_BYTES ({MAX_OUTPUT_JSON_SCHEMA_BYTES} bytes)"
        )));
    }
    if serialized.as_bytes().contains(&0) {
        return Err(InvalidRunRequestError::new(
            "output_json_schema cannot contain NUL bytes",
        ));
    }
    Ok(())
}

fn json_depth_within(value: &serde_json::Value, remaining: usize) -> bool {
    if remaining == 0 {
        return false;
    }
    match value {
        serde_json::Value::Array(items) => items
            .iter()
            .all(|item| json_depth_within(item, remaining - 1)),
        serde_json::Value::Object(map) => map
            .values()
            .all(|val| json_depth_within(val, remaining - 1)),
        _ => true,
    }
}

/// Validate a warm `session_key` identifier.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if empty, oversized, starting with `-`, or unsafe.
pub fn validate_session_key(key: &str) -> Result<(), InvalidRunRequestError> {
    if !is_safe_bounded_ident(key, MAX_SESSION_KEY_BYTES, true) {
        return Err(InvalidRunRequestError::new(
            "session_key must be a bounded identifier of [A-Za-z0-9._:-] not starting with '-'",
        ));
    }
    Ok(())
}

/// Validate a provider-native `resume_provider_session_id` token against flag injection.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if empty, oversized, starting with `-`, or unsafe.
pub fn validate_resume_session_id(id: &str) -> Result<(), InvalidRunRequestError> {
    if !is_safe_bounded_ident(id, MAX_RESUME_SESSION_ID_BYTES, true) {
        return Err(InvalidRunRequestError::new(
            "resume_provider_session_id must be a bounded safe token not starting with '-'",
        ));
    }
    Ok(())
}

/// Validate an opaque `mcp_profile_hash` token.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if empty, oversized, or containing unsafe characters.
pub fn validate_mcp_profile_hash(hash: &str) -> Result<(), InvalidRunRequestError> {
    if !is_safe_bounded_ident(hash, MAX_MCP_PROFILE_HASH_BYTES, false) {
        return Err(InvalidRunRequestError::new(
            "mcp_profile_hash must be a bounded identifier of [A-Za-z0-9._:-]",
        ));
    }
    Ok(())
}

/// Validate a pre-registered MCP `server_id` (safe across TOML dotted keys,
/// Claude `mcp__<id>__*` tool patterns, AGY `mcp(<id>/*)`, and URL path segments).
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if empty, oversized, or outside `[A-Za-z0-9][A-Za-z0-9_-]*`.
pub fn validate_mcp_server_id(server_id: &str) -> Result<(), InvalidRunRequestError> {
    let bytes = server_id.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_MCP_SERVER_ID_BYTES
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(InvalidRunRequestError::new(
            "server_id must be a bounded identifier matching [A-Za-z0-9][A-Za-z0-9_-]*",
        ));
    }
    Ok(())
}

/// Validate a per-run [`McpMountPolicy`].
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if server count exceeds bounds or any ID is malformed.
pub fn validate_mcp_mount_policy(policy: &McpMountPolicy) -> Result<(), InvalidRunRequestError> {
    if policy.scope_auto && !policy.server_ids.is_empty() {
        return Err(InvalidRunRequestError::new(
            "mcp_mount_policy cannot combine scope_auto=true with explicit server_ids",
        ));
    }
    if policy.server_ids.len() > MAX_MCP_SERVERS {
        return Err(InvalidRunRequestError::new(format!(
            "mcp_mount_policy.server_ids exceeds bound ({MAX_MCP_SERVERS})"
        )));
    }
    for server_id in &policy.server_ids {
        validate_mcp_server_id(server_id)?;
    }
    if let Some(role) = policy.role.as_deref()
        && (role.is_empty()
            || role.len() > MAX_MCP_MOUNT_ROLE_BYTES
            || !role
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
    {
        return Err(InvalidRunRequestError::new(format!(
            "mcp_mount_policy.role must be 1..={MAX_MCP_MOUNT_ROLE_BYTES} characters of [A-Za-z0-9_-]"
        )));
    }
    if let Some(digest) = policy.tool_acl_digest.as_deref()
        && (digest.is_empty()
            || digest.len() > MAX_MCP_ACL_DIGEST_BYTES
            || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(InvalidRunRequestError::new(format!(
            "mcp_mount_policy.tool_acl_digest must be 1..={MAX_MCP_ACL_DIGEST_BYTES} ASCII hex chars"
        )));
    }
    Ok(())
}

/// Validate and canonicalize pre-registered [`McpServerRegistration`] entries.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if bounds, executable paths, URLs, or env keys
/// violate fail-closed safety rules.
pub fn validate_mcp_server_registrations(
    servers: &[McpServerRegistration],
    configured_excluded_root: Option<&Path>,
) -> Result<Vec<McpServerRegistration>, InvalidRunRequestError> {
    if servers.len() > MAX_MCP_SERVERS {
        return Err(InvalidRunRequestError::new(format!(
            "mcp_servers exceeds maximum count ({MAX_MCP_SERVERS})"
        )));
    }
    let mut seen_ids = HashSet::with_capacity(servers.len());
    let mut normalized = Vec::with_capacity(servers.len());
    for entry in servers {
        validate_mcp_server_id(&entry.server_id)?;
        let lowered = entry.server_id.to_ascii_lowercase();
        if !seen_ids.insert(lowered) {
            return Err(InvalidRunRequestError::new(format!(
                "duplicate mcp server_id {:?}",
                entry.server_id
            )));
        }
        let transport = match &entry.transport {
            McpTransportConfig::Stdio { command, args, env } => {
                let valid_cmd = crate::path_guard::validate_cli_executable_path_with_excluded(
                    command,
                    configured_excluded_root,
                )
                .map_err(|err| {
                    InvalidRunRequestError::new(format!(
                        "mcp server {:?} command invalid: {err}",
                        entry.server_id
                    ))
                })?;
                validate_mcp_stdio_args(&entry.server_id, args)?;
                validate_mcp_stdio_env(&entry.server_id, env)?;
                McpTransportConfig::Stdio {
                    command: valid_cmd.to_string_lossy().into_owned(),
                    args: args.clone(),
                    env: env.clone(),
                }
            }
            McpTransportConfig::StreamableHttp { url } => {
                let clean_url = validate_mcp_http_url(&entry.server_id, url)?;
                McpTransportConfig::StreamableHttp { url: clean_url }
            }
        };
        let workspace_ids =
            validate_mcp_scope_workspaces(&entry.server_id, entry.scope, &entry.workspace_ids)?;
        let pinned_tools = validate_pinned_mcp_tools(&entry.server_id, &entry.pinned_tools)?;
        if !pinned_tools.is_empty()
            && matches!(&transport, McpTransportConfig::StreamableHttp { url } if is_https_url(url))
        {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {:?}: Runner cannot enforce pinned tools over HTTPS MCP endpoints",
                entry.server_id
            )));
        }
        if entry.access_class == McpAccessClass::ReadOnly
            && pinned_tools
                .iter()
                .any(|pin| pin.access == McpToolAccess::Write)
        {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {:?}: read_only MCP servers cannot contain WRITE tool pins",
                entry.server_id
            )));
        }
        normalized.push(McpServerRegistration {
            server_id: entry.server_id.clone(),
            transport,
            access_class: entry.access_class,
            enabled: entry.enabled,
            scope: entry.scope,
            workspace_ids,
            pinned_tools,
        });
    }
    Ok(normalized)
}

fn validate_pinned_mcp_tools(
    server_id: &str,
    pins: &[PinnedMcpTool],
) -> Result<Vec<PinnedMcpTool>, InvalidRunRequestError> {
    if pins.len() > MAX_MCP_PINNED_TOOLS {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} pinned_tools exceeds bound ({MAX_MCP_PINNED_TOOLS})"
        )));
    }
    let mut seen_names = HashSet::with_capacity(pins.len());
    let mut normalized = Vec::with_capacity(pins.len());
    for pin in pins {
        let trimmed_name = pin.tool_name.trim();
        if trimmed_name.is_empty()
            || trimmed_name != pin.tool_name
            || pin.tool_name.len() > MAX_MCP_TOOL_NAME_BYTES
            || pin.tool_name.chars().any(char::is_control)
            || pin.tool_name.as_bytes().contains(&0)
        {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} pinned_tools entry has invalid tool_name"
            )));
        }
        if !seen_names.insert(pin.tool_name.clone()) {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} duplicate pinned tool {:?}",
                pin.tool_name
            )));
        }
        if pin.input_schema_hash.len() != 64
            || !pin.input_schema_hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} pinned tool {:?} requires 64-char hex input_schema_hash",
                pin.tool_name
            )));
        }
        normalized.push(PinnedMcpTool {
            tool_name: pin.tool_name.clone(),
            input_schema_hash: pin.input_schema_hash.to_ascii_lowercase(),
            access: pin.access,
        });
    }
    Ok(normalized)
}

fn validate_mcp_scope_workspaces(
    server_id: &str,
    scope: McpScope,
    workspace_ids: &[String],
) -> Result<Vec<String>, InvalidRunRequestError> {
    match scope {
        McpScope::Global => {
            if !workspace_ids.is_empty() {
                return Err(InvalidRunRequestError::new(format!(
                    "mcp server {server_id:?}: global MCP server must not declare workspace_ids"
                )));
            }
            Ok(Vec::new())
        }
        McpScope::Workspace => {
            if workspace_ids.is_empty() || workspace_ids.len() > MAX_MCP_WORKSPACE_IDS {
                return Err(InvalidRunRequestError::new(format!(
                    "mcp server {server_id:?} workspace scope requires 1..={MAX_MCP_WORKSPACE_IDS} workspace_ids"
                )));
            }
            let mut seen = HashSet::with_capacity(workspace_ids.len());
            let mut normalized = Vec::with_capacity(workspace_ids.len());
            for raw in workspace_ids {
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || trimmed.chars().count() > MAX_MCP_WORKSPACE_ID_CHARS
                    || trimmed.chars().any(char::is_control)
                {
                    return Err(InvalidRunRequestError::new(format!(
                        "mcp server {server_id:?} contains an empty, oversized, or control-character workspace_id"
                    )));
                }
                if seen.insert(trimmed.to_ascii_lowercase()) {
                    normalized.push(trimmed.to_owned());
                }
            }
            Ok(normalized)
        }
    }
}

fn validate_mcp_stdio_args(server_id: &str, args: &[String]) -> Result<(), InvalidRunRequestError> {
    if args.len() > MAX_MCP_ARGS {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} args exceed bound ({MAX_MCP_ARGS})"
        )));
    }
    for arg in args {
        if arg.len() > MAX_MCP_ARG_BYTES || arg.as_bytes().contains(&0) {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} contains an oversized or NUL argument"
            )));
        }
    }
    Ok(())
}

fn validate_mcp_stdio_env(
    server_id: &str,
    env: &BTreeMap<String, String>,
) -> Result<(), InvalidRunRequestError> {
    if env.len() > MAX_MCP_ENV_ENTRIES {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} env exceeds bound ({MAX_MCP_ENV_ENTRIES})"
        )));
    }
    for (key, value) in env {
        let bytes = key.as_bytes();
        let valid_key = !bytes.is_empty()
            && bytes.len() <= MAX_MCP_ENV_KEY_BYTES
            && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
            && bytes
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_');
        if !valid_key {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} has invalid env key {key:?}"
            )));
        }
        if FORBIDDEN_MCP_ENV_KEYS.contains(&key.as_str()) {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} cannot override protected env key {key:?}"
            )));
        }
        if value.len() > MAX_MCP_ENV_VALUE_BYTES || value.as_bytes().contains(&0) {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} env value for {key:?} is oversized or contains NUL"
            )));
        }
    }
    Ok(())
}

fn validate_mcp_http_url(server_id: &str, raw_url: &str) -> Result<String, InvalidRunRequestError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_MCP_URL_BYTES
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'"' | b'\''))
    {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} url is empty, oversized, or contains unsafe characters"
        )));
    }
    let (is_http, after_scheme) = if let Some(rest) = trimmed.strip_prefix("http://") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        (false, rest)
    } else {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} url must use http:// (loopback) or https://"
        )));
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let Some((host, _port)) = crate::mcp_acl::parse_authority_host_port(authority) else {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} url must have a valid authority/port without embedded credentials"
        )));
    };
    if is_http && !crate::mcp_acl::is_canonical_loopback_host(host) {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} plaintext http:// url is restricted to loopback hosts"
        )));
    }
    if crate::mcp_acl::is_forbidden_gateway_admin_mcp_url(trimmed) {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} url targets internal gateway control MCP and is forbidden"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_prompt(prompt: &str) -> Result<(), InvalidRunRequestError> {
    if prompt.trim().is_empty() {
        return Err(InvalidRunRequestError::new("prompt cannot be empty"));
    }
    if prompt.len() > MAX_CLI_PROMPT_BYTES {
        return Err(InvalidRunRequestError::new(format!(
            "prompt exceeds MAX_CLI_PROMPT_BYTES ({MAX_CLI_PROMPT_BYTES} bytes)"
        )));
    }
    if prompt.as_bytes().contains(&0) {
        return Err(InvalidRunRequestError::new(
            "prompt cannot contain NUL bytes",
        ));
    }
    Ok(())
}

fn validate_context_id(
    value: Option<&str>,
    field: &'static str,
) -> Result<Option<String>, InvalidRunRequestError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_CONTEXT_ID_BYTES
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(InvalidRunRequestError::new(format!(
            "env_context.{field} contains invalid characters"
        )));
    }
    if let Ok(parsed) = Uuid::parse_str(trimmed)
        && parsed.is_nil()
    {
        return Err(InvalidRunRequestError::new(format!(
            "env_context.{field} cannot be nil UUID"
        )));
    }
    Ok(Some(trimmed.to_owned()))
}

fn validate_env_context(
    context: &RunEnvContext,
) -> Result<ValidatedEnvContext, InvalidRunRequestError> {
    let workspace_id = validate_context_id(context.workspace_id.as_deref(), "workspace_id")?;
    let dag_run_id = validate_context_id(context.dag_run_id.as_deref(), "dag_run_id")?;
    let dag_member_id = validate_context_id(context.dag_member_id.as_deref(), "dag_member_id")?;
    if dag_member_id.is_some() && dag_run_id.is_none() {
        return Err(InvalidRunRequestError::new(
            "env_context.dag_member_id requires env_context.dag_run_id",
        ));
    }
    let orchestration_backend_addr = match context.orchestration_backend_addr.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let addr: SocketAddr = raw.trim().parse().map_err(|_| {
                InvalidRunRequestError::new(
                    "env_context.orchestration_backend_addr must be a valid socket address",
                )
            })?;
            if !addr.ip().is_loopback() || addr.port() == 0 {
                return Err(InvalidRunRequestError::new(
                    "env_context.orchestration_backend_addr must be a non-zero loopback address",
                ));
            }
            Some(addr)
        }
        _ => None,
    };
    Ok(ValidatedEnvContext {
        workspace_id,
        dag_run_id,
        dag_member_id,
        orchestration_backend_addr,
    })
}

/// Truncate a string to at most `max_chars` leading Unicode scalar values.
#[must_use]
pub fn truncate_prefix_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    text.chars().take(max_chars).collect()
}

/// Truncate a string to at most `max_chars` trailing Unicode scalar values.
#[must_use]
pub fn truncate_suffix_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    text.chars().skip(count - max_chars).collect()
}
