//! Model ID canonicalization, reasoning-effort clamping, and shared argv/MCP helpers.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::path_guard::active_excluded_build_roots;
use crate::types::{
    ApprovalMode, CatalogModelPolicyEntry, CliProvider, ModelCatalogPolicy, MountedMcpServer,
};

const AGY_CANONICAL_MODEL_FAMILIES: [&str; 6] = [
    "claude-opus-5-5",
    "claude-sonnet-5-5",
    "gemini-4-neon",
    "gemini-4-hydrogen",
    "gemini-4-carbon",
    "gemini-helium",
];

const AGY_BAKED_EFFORT_SUFFIXES: [&str; 4] = ["-low", "-medium", "-high", "-xhigh"];

fn strip_ascii_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &value[prefix.len()..])
}

/// Canonicalize Antigravity (`agy`) model IDs honoring an optional authoritative
/// [`ModelCatalogPolicy`] snapshot before falling back to Runner's built-in families.
#[must_use]
pub(crate) fn normalize_agy_model_id_with_policy(
    model_id: &str,
    catalog_policy: Option<&ModelCatalogPolicy>,
) -> String {
    let trimmed = model_id.trim();
    let stripped = strip_ascii_prefix_ignore_case(trimmed, "agy/").unwrap_or(trimmed);
    if let Some(policy) = catalog_policy
        && let Some(entry) = policy.find_model(CliProvider::Agy, stripped)
    {
        let canonical = strip_ascii_prefix_ignore_case(entry.id.trim(), "agy/")
            .unwrap_or_else(|| entry.id.trim());
        return canonical.to_owned();
    }
    let lowered = stripped.to_ascii_lowercase();
    AGY_CANONICAL_MODEL_FAMILIES
        .into_iter()
        .find(|family| {
            lowered.strip_prefix(family).is_some_and(|suffix| {
                suffix.is_empty() || AGY_BAKED_EFFORT_SUFFIXES.contains(&suffix)
            })
        })
        .unwrap_or(stripped)
        .to_owned()
}

/// Canonicalize a requested model ID for its provider's CLI and for warm session isolation.
#[must_use]
pub(crate) fn canonical_model_id(
    provider: CliProvider,
    model_id: &str,
    catalog_policy: Option<&ModelCatalogPolicy>,
) -> String {
    let trimmed = model_id.trim();
    match provider {
        CliProvider::Codex => trimmed.to_owned(),
        CliProvider::Agy => normalize_agy_model_id_with_policy(trimmed, catalog_policy),
        CliProvider::Claude => strip_ascii_prefix_ignore_case(trimmed, "claude/")
            .unwrap_or(trimmed)
            .to_owned(),
    }
}

/// Normalize and clamp reasoning effect labels honoring an optional authoritative
/// [`ModelCatalogPolicy`] snapshot pushed from Orchestration's `models.toml`.
///
/// When `catalog_policy` is `Some`, per-model clamping is governed solely by that
/// policy snapshot (disabling Runner's hardcoded `agy_model_caps_at_high` fallback).
#[must_use]
pub(crate) fn normalize_reasoning_effect_with_policy(
    provider: CliProvider,
    model_id: &str,
    effect: &str,
    catalog_policy: Option<&ModelCatalogPolicy>,
) -> String {
    let translated = translate_provider_effect_alias(provider, effect);
    match catalog_policy {
        Some(policy) => match policy.find_model(provider, model_id) {
            Some(entry) => clamp_effect_to_policy_entry(provider, translated, entry),
            None => translated,
        },
        None if provider == CliProvider::Agy
            && translated == "xhigh"
            && agy_model_caps_at_high(&normalize_agy_model_id_with_policy(model_id, None)) =>
        {
            "high"
        }
        None => translated,
    }
    .to_owned()
}

/// Map effect aliases to the labels `provider` accepts, passing unknown labels through.
fn translate_provider_effect_alias(provider: CliProvider, effect: &str) -> &str {
    match (provider, effect.to_ascii_lowercase().as_str()) {
        (CliProvider::Agy, "extra" | "ultra" | "max" | "xhigh")
        | (CliProvider::Codex, "extra")
        | (CliProvider::Claude, "extra" | "xhigh") => "xhigh",
        (CliProvider::Claude, "minimal" | "low") => "low",
        (CliProvider::Claude, "medium") => "medium",
        (CliProvider::Claude, "high") => "high",
        (CliProvider::Claude, "ultra" | "max") => "max",
        _ => effect,
    }
}

fn effect_rank(effect: &str) -> Option<u8> {
    match effect.to_ascii_lowercase().as_str() {
        "none" => Some(0),
        "minimal" | "flash" => Some(1),
        "low" => Some(2),
        "medium" => Some(3),
        "high" => Some(4),
        "xhigh" | "extra" => Some(5),
        "max" | "ultra" => Some(6),
        _ => None,
    }
}

fn clamp_effect_to_policy_entry<'a>(
    provider: CliProvider,
    requested: &'a str,
    entry: &'a CatalogModelPolicyEntry,
) -> &'a str {
    let translate = |raw: &'a String| translate_provider_effect_alias(provider, raw);
    let mut effective = requested;
    if let Some(max) = entry.max_effect.as_ref().map(translate)
        && effect_rank(max).is_some_and(|max_rank| {
            effect_rank(effective).is_some_and(|requested_rank| requested_rank > max_rank)
        })
    {
        effective = max;
    }

    let allowed = || entry.effects.iter().map(translate);
    if let Some(exact) = allowed().find(|effect| effect.eq_ignore_ascii_case(effective)) {
        return exact;
    }
    if let Some(requested_rank) = effect_rank(effective) {
        let ranked = || allowed().filter_map(|effect| Some((effect_rank(effect)?, effect)));
        let nearest = ranked()
            .filter(|(rank, _)| *rank <= requested_rank)
            .max_by_key(|(rank, _)| *rank)
            .or_else(|| ranked().min_by_key(|(rank, _)| *rank));
        if let Some((_, effect)) = nearest {
            return effect;
        }
    }
    let default = entry.default_effect.as_ref().map(translate);
    allowed()
        .next()
        .map_or(effective, |first| default.unwrap_or(first))
}

pub(super) fn existing_excluded_build_roots(configured: Option<&Path>) -> Vec<PathBuf> {
    active_excluded_build_roots(configured)
        .into_iter()
        .filter(|root| root.is_dir())
        .collect()
}

/// Writable-root grant so a sandboxed, workspace-bound `WorkspaceWrite` child can run a build
/// launcher whose cargo target and `TMPDIR` live under an excluded build root. The root itself
/// stays rejected as a `workspace_path` or `binary_override`.
pub(super) fn excluded_build_root_add_dir_args(
    approval_mode: ApprovalMode,
    has_workspace_cwd: bool,
    existing_roots: &[PathBuf],
) -> Vec<OsString> {
    if approval_mode != ApprovalMode::WorkspaceWrite || !has_workspace_cwd {
        return Vec::new();
    }
    existing_roots
        .iter()
        .flat_map(|root| add_dir(root))
        .collect()
}

fn add_dir(dir: &Path) -> [OsString; 2] {
    ["--add-dir".into(), dir.into()]
}

/// AGY model families known to cap reasoning effort at `"high"`.
fn agy_model_caps_at_high(normalized_model_id: &str) -> bool {
    let lower = normalized_model_id.to_ascii_lowercase();
    ["claude", "gemini-4-carbon"].iter().any(|family| {
        lower == *family
            || lower
                .strip_prefix(family)
                .is_some_and(|suffix| suffix.starts_with('-'))
    })
}

pub(super) fn build_http_mcp_servers_map(
    mounted_mcp_servers: &[MountedMcpServer],
    bridge_token: Option<&str>,
    include_http_type: bool,
) -> serde_json::Map<String, serde_json::Value> {
    mounted_mcp_servers
        .iter()
        .map(|server| {
            let mut entry = serde_json::json!({"url": server.url});
            if include_http_type {
                entry["type"] = "http".into();
            }
            if server.uses_bridge_auth
                && let Some(token) = bridge_token
            {
                entry["headers"] = serde_json::json!({"Authorization": format!("Bearer {token}")});
            }
            (server.server_id.clone(), entry)
        })
        .collect()
}

pub(super) fn append_deduped_image_add_dirs(args: &mut Vec<OsString>, image_paths: &[PathBuf]) {
    let image_parent_dirs: BTreeSet<&Path> = image_paths
        .iter()
        .filter_map(|path| path.parent())
        .collect();
    args.extend(image_parent_dirs.into_iter().flat_map(add_dir));
}

pub(super) fn format_prompt_with_attached_images(
    prompt: &str,
    image_paths: &[PathBuf],
    read_tool_name: &str,
) -> String {
    if image_paths.is_empty() {
        return prompt.to_owned();
    }
    let mut out = format!(
        "[ATTACHED_IMAGES]\nThe user attached local image file(s). Inspect each image path directly with {read_tool_name} before answering:\n"
    );
    for path in image_paths {
        out.push_str("- ");
        out.push_str(&path.to_string_lossy());
        out.push('\n');
    }
    out.push('\n');
    out.push_str(prompt);
    out
}
