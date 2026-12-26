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
    for family in AGY_CANONICAL_MODEL_FAMILIES {
        if lowered == family {
            return family.to_owned();
        }
        if let Some(suffix) = lowered.strip_prefix(family)
            && AGY_BAKED_EFFORT_SUFFIXES.contains(&suffix)
        {
            return family.to_owned();
        }
    }
    stripped.to_owned()
}

/// Canonicalize Claude Code (`claude`) model IDs by stripping an optional
/// `"claude/"` namespace prefix.
#[must_use]
pub(crate) fn normalize_claude_model_id(model_id: &str) -> String {
    let trimmed = model_id.trim();
    strip_ascii_prefix_ignore_case(trimmed, "claude/")
        .unwrap_or(trimmed)
        .to_owned()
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
    let Some(policy) = catalog_policy else {
        return normalize_reasoning_effect_fallback(provider, model_id, effect);
    };

    let mut translated = translate_provider_effect_alias(provider, effect);
    if let Some(entry) = policy.find_model(provider, model_id) {
        translated = clamp_effect_to_policy_entry(provider, &translated, entry);
    }
    translated
}

fn translate_provider_effect_alias(provider: CliProvider, effect: &str) -> String {
    match provider {
        CliProvider::Codex => {
            if effect.eq_ignore_ascii_case("extra") {
                "xhigh".to_owned()
            } else {
                effect.to_owned()
            }
        }
        CliProvider::Agy => {
            if effect.eq_ignore_ascii_case("extra")
                || effect.eq_ignore_ascii_case("ultra")
                || effect.eq_ignore_ascii_case("max")
                || effect.eq_ignore_ascii_case("xhigh")
            {
                "xhigh".to_owned()
            } else {
                effect.to_owned()
            }
        }
        CliProvider::Claude => {
            if effect.eq_ignore_ascii_case("minimal") {
                "low".to_owned()
            } else if effect.eq_ignore_ascii_case("extra") {
                "xhigh".to_owned()
            } else if effect.eq_ignore_ascii_case("ultra") {
                "max".to_owned()
            } else {
                let lowered = effect.to_ascii_lowercase();
                if matches!(
                    lowered.as_str(),
                    "low" | "medium" | "high" | "xhigh" | "max"
                ) {
                    lowered
                } else {
                    effect.to_owned()
                }
            }
        }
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

fn clamp_effect_to_policy_entry(
    provider: CliProvider,
    requested: &str,
    entry: &CatalogModelPolicyEntry,
) -> String {
    let mut effective = requested.to_owned();
    if let Some(max_raw) = entry.max_effect.as_deref() {
        let max_translated = translate_provider_effect_alias(provider, max_raw);
        if let (Some(req_rank), Some(max_rank)) =
            (effect_rank(&effective), effect_rank(&max_translated))
            && req_rank > max_rank
        {
            effective = max_translated;
        }
    }

    if entry.effects.is_empty() {
        return effective;
    }

    let allowed: Vec<String> = entry
        .effects
        .iter()
        .map(|raw| translate_provider_effect_alias(provider, raw))
        .collect();
    if let Some(exact) = allowed
        .iter()
        .find(|cand| cand.eq_ignore_ascii_case(&effective))
    {
        return exact.clone();
    }

    if let Some(req_rank) = effect_rank(&effective) {
        if let Some((_, best_lower)) = allowed
            .iter()
            .filter_map(|cand| {
                effect_rank(cand)
                    .filter(|r| *r <= req_rank)
                    .map(|r| (r, cand))
            })
            .max_by_key(|(r, _)| *r)
        {
            return best_lower.clone();
        }
        if let Some((_, lowest)) = allowed
            .iter()
            .filter_map(|cand| effect_rank(cand).map(|r| (r, cand)))
            .min_by_key(|(r, _)| *r)
        {
            return lowest.clone();
        }
    }

    if let Some(def_raw) = entry.default_effect.as_deref() {
        return translate_provider_effect_alias(provider, def_raw);
    }
    allowed.into_iter().next().unwrap_or(effective)
}

fn normalize_reasoning_effect_fallback(
    provider: CliProvider,
    model_id: &str,
    effect: &str,
) -> String {
    match provider {
        CliProvider::Codex => {
            // Only "extra" is a legacy alias. Codex resolves native modes such as Ultra.
            if effect.eq_ignore_ascii_case("extra") {
                "xhigh".to_owned()
            } else {
                effect.to_owned()
            }
        }
        CliProvider::Agy => {
            let canonical_model = normalize_agy_model_id_with_policy(model_id, None);
            if effect.eq_ignore_ascii_case("extra")
                || effect.eq_ignore_ascii_case("ultra")
                || effect.eq_ignore_ascii_case("max")
                || effect.eq_ignore_ascii_case("xhigh")
            {
                if agy_model_caps_at_high(&canonical_model) {
                    "high".to_owned()
                } else {
                    "xhigh".to_owned()
                }
            } else {
                effect.to_owned()
            }
        }
        CliProvider::Claude => translate_provider_effect_alias(CliProvider::Claude, effect),
    }
}

pub(super) fn existing_excluded_build_roots(configured: Option<&Path>) -> Vec<PathBuf> {
    active_excluded_build_roots(configured)
        .into_iter()
        .filter(|root| root.is_dir())
        .collect()
}

/// Writable-root grant so sandboxed `workspace-write` children can run a
/// workspace external-SSD build launcher whose cargo target, `TMPDIR`, and
/// `CARGO_HOME` all live under an active excluded build root. Only emitted for
/// workspace-bound `WorkspaceWrite` runs while the root directory exists; it
/// never makes the root a `workspace_path` or `binary_override` (still rejected).
pub(super) fn excluded_build_root_add_dir_args(
    approval_mode: ApprovalMode,
    has_workspace_cwd: bool,
    existing_roots: &[PathBuf],
) -> Vec<OsString> {
    if approval_mode != ApprovalMode::WorkspaceWrite || !has_workspace_cwd {
        return Vec::new();
    }
    let mut args = Vec::with_capacity(existing_roots.len() * 2);
    for root in existing_roots {
        args.push(OsString::from("--add-dir"));
        args.push(root.as_os_str().to_os_string());
    }
    args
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
    let mut map = serde_json::Map::new();
    for server in mounted_mcp_servers {
        let mut entry = serde_json::Map::new();
        if include_http_type {
            entry.insert(
                "type".to_owned(),
                serde_json::Value::String("http".to_owned()),
            );
        }
        entry.insert(
            "url".to_owned(),
            serde_json::Value::String(server.url.clone()),
        );
        if server.uses_bridge_auth
            && let Some(token) = bridge_token
        {
            entry.insert(
                "headers".to_owned(),
                serde_json::json!({
                    "Authorization": format!("Bearer {token}")
                }),
            );
        }
        map.insert(server.server_id.clone(), serde_json::Value::Object(entry));
    }
    map
}

pub(super) fn append_deduped_image_add_dirs(args: &mut Vec<OsString>, image_paths: &[PathBuf]) {
    let image_parent_dirs: BTreeSet<&Path> = image_paths
        .iter()
        .filter_map(|path| path.parent())
        .collect();
    for dir in image_parent_dirs {
        args.push(OsString::from("--add-dir"));
        args.push(dir.as_os_str().to_os_string());
    }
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
