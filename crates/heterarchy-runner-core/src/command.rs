//! Deterministic `codex`, `agy`, and `claude` CLI `argv` synthesis, reasoning
//! tier normalization, permission/sandbox flag construction, and host environment scrubbing.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::path_guard::{
    DEFAULT_SAFE_SEARCH_PATH, active_excluded_build_roots, active_excluded_build_roots_from_pairs,
    is_allowed_tmpdir_with_roots, scrub_search_path_with_roots,
};
use crate::types::{
    ApprovalMode, CatalogModelPolicyEntry, CliProvider, EXCLUDED_BUILD_ROOT_ENV,
    MCP_BRIDGE_TOKEN_ENV, ModelCatalogPolicy, MountedMcpServer, RUST_BUILD_ROOT_ENV,
    STDIN_PROMPT_THRESHOLD_BYTES, ValidatedEnvContext,
};

/// Host environment variable allowlist retained after `env_clear()`.
/// `USER` and `LOGNAME` are required by macOS Keychain-backed CLIs (such as
/// Claude Code) to resolve the current user's credential entry.
pub const ALLOWLISTED_HOST_ENV_KEYS: [&str; 6] =
    ["HOME", "LANG", "LOGNAME", "PATH", "TMPDIR", "USER"];

const AGY_READ_ONLY_WORKSPACE_ALLOW_RULES: [&str; 23] = [
    "command(ls)",
    "command(find)",
    "command(rg)",
    "command(grep)",
    "command(cat)",
    "command(head)",
    "command(tail)",
    "command(sed)",
    "command(wc)",
    "command(tree)",
    "command(pwd)",
    "command(git status)",
    "command(git log)",
    "command(git diff)",
    "command(git show)",
    "command(git branch)",
    "command(codegraph status)",
    "command(codegraph search)",
    "command(codegraph explore)",
    "command(codegraph context)",
    "command(codegraph callers)",
    "command(codegraph callees)",
    "command(codegraph impact)",
];

// `mcp(*)` must be an explicit deny in every `--settings` deny list below when
// no MCP servers are mounted: an absent rule falls back to "ask", which headless
// `agy` auto-denies. When mounted MCP servers are present, `build_agy_settings_json`
// omits `"mcp(*)"` from `deny` (since AGY evaluates `Deny > Ask > Allow`) and adds
// explicit `mcp(<id>/*)` allow rules while unlisted servers remain auto-denied.
const AGY_READ_ONLY_DENY_RULES: [&str; 5] = [
    "write_file(*)",
    "download_url(*)",
    "execute_url(*)",
    "unsandboxed(*)",
    "mcp(*)",
];

const AGY_WORKSPACE_WRITE_ALLOW_RULES: [&str; 1] = ["command(*)"];

const AGY_WORKSPACE_WRITE_DENY_RULES: [&str; 3] = ["download_url(*)", "execute_url(*)", "mcp(*)"];

const AGY_PLAN_DENY_RULES: [&str; 1] = ["mcp(*)"];

#[derive(Serialize)]
struct AgySettings<'a> {
    permissions: AgyPermissions<'a>,
}

#[derive(Serialize)]
struct AgyPermissions<'a> {
    allow: Vec<&'static str>,
    deny: &'a [&'static str],
}

#[derive(Serialize)]
struct AgyStreamInputEvent<'a> {
    event: &'static str,
    message: AgyStreamInputMessage<'a>,
}

#[derive(Serialize)]
struct AgyStreamInputMessage<'a> {
    content: &'a str,
}

#[derive(Serialize)]
struct ClaudeStreamInputEvent<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    message: ClaudeStreamInputMessage<'a>,
}

#[derive(Serialize)]
struct ClaudeStreamInputMessage<'a> {
    role: &'static str,
    content: &'a str,
}

/// Optional execution modifiers forwarded into CLI command synthesis.
#[derive(Debug, Clone, Copy, Default)]
pub struct CliLaunchOptions<'a> {
    pub catalog_policy: Option<&'a ModelCatalogPolicy>,
    pub output_schema_file: Option<&'a Path>,
    pub output_json_schema: Option<&'a serde_json::Value>,
    pub resume_provider_session_id: Option<&'a str>,
    pub mounted_mcp_servers: &'a [MountedMcpServer],
    pub mcp_config_file: Option<&'a Path>,
    pub agy_gemini_dir: Option<&'a Path>,
}

/// Prepared CLI launch invocation pairing closed `argv` arguments with an optional
/// UTF-8 `stdin` payload when the formatted prompt exceeds
/// [`STDIN_PROMPT_THRESHOLD_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedCliCommand {
    pub argv: Vec<OsString>,
    pub stdin_payload: Option<Vec<u8>>,
}

const AGY_CANONICAL_MODEL_FAMILIES: [&str; 6] = [
    "claude-opus-5-5",
    "claude-sonnet-5-5",
    "gemini-4-neon",
    "gemini-4-hydrogen",
    "gemini-4-carbon",
    "gemini-4-argon",
];

const AGY_BAKED_EFFORT_SUFFIXES: [&str; 4] = ["-low", "-medium", "-high", "-xhigh"];

fn strip_ascii_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &value[prefix.len()..])
}

/// Canonicalize Antigravity (`agy`) model IDs by stripping optional `"agy/"`
/// namespace and baked effort suffixes into the base model ID required when
/// `--effort <tier>` is passed alongside `--model`.
#[must_use]
pub fn normalize_agy_model_id(model_id: &str) -> String {
    normalize_agy_model_id_with_policy(model_id, None)
}

/// Canonicalize Antigravity (`agy`) model IDs honoring an optional authoritative
/// [`ModelCatalogPolicy`] snapshot before falling back to Runner's built-in families.
#[must_use]
pub fn normalize_agy_model_id_with_policy(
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
pub fn normalize_claude_model_id(model_id: &str) -> String {
    let trimmed = model_id.trim();
    strip_ascii_prefix_ignore_case(trimmed, "claude/")
        .unwrap_or(trimmed)
        .to_owned()
}

/// Normalize reasoning effect labels (`minimal` / `extra` / `ultra` / `max` / `xhigh`)
/// for the target CLI/model.
#[must_use]
pub fn normalize_reasoning_effect(provider: CliProvider, model_id: &str, effect: &str) -> String {
    normalize_reasoning_effect_with_policy(provider, model_id, effect, None)
}

/// Normalize and clamp reasoning effect labels honoring an optional authoritative
/// [`ModelCatalogPolicy`] snapshot pushed from Orchestration's `models.toml`.
///
/// When `catalog_policy` is `Some`, per-model clamping is governed solely by that
/// policy snapshot (disabling Runner's hardcoded `agy_model_caps_at_high` fallback).
#[must_use]
pub fn normalize_reasoning_effect_with_policy(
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
            let canonical_model = normalize_agy_model_id(model_id);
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

fn existing_excluded_build_roots(configured: Option<&Path>) -> Vec<PathBuf> {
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
fn excluded_build_root_add_dir_args(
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
/// All other AGY models (including newly configured `models.toml` entries)
/// default to permitting `"xhigh"` because Orchestration's catalog clamp is
/// the authority on which effects a model accepts.
fn agy_model_caps_at_high(normalized_model_id: &str) -> bool {
    let lower = normalized_model_id.to_ascii_lowercase();
    ["claude", "gemini-4-carbon", "gemini-4-argon"]
        .iter()
        .any(|family| {
            lower == *family
                || lower
                    .strip_prefix(family)
                    .is_some_and(|suffix| suffix.starts_with('-'))
        })
}

/// Build the closed argument vector (excluding program name) for `codex` or `agy`.
#[must_use]
pub fn build_cli_invocation(
    provider: CliProvider,
    model_id: &str,
    effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    prompt: &str,
) -> Vec<OsString> {
    build_cli_invocation_with_timeout(
        provider,
        model_id,
        effect,
        approval_mode,
        enable_web_search,
        has_workspace_cwd,
        None,
        prompt,
    )
}

/// Build the closed argument vector (excluding program name) for `codex` or `agy`,
/// optionally deriving provider-native print timeouts from `timeout_ms`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_cli_invocation_with_timeout(
    provider: CliProvider,
    model_id: &str,
    effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    timeout_ms: Option<u64>,
    prompt: &str,
) -> Vec<OsString> {
    build_cli_invocation_with_images(
        provider,
        model_id,
        effect,
        approval_mode,
        enable_web_search,
        has_workspace_cwd,
        timeout_ms,
        &[],
        prompt,
    )
}

/// Build the closed argument vector (excluding program name) for `codex` or `agy`,
/// attaching validated canonical local `image_paths` using each provider's native
/// vision boundary (`codex -i <path>`, `agy --add-dir <parent>` + `[ATTACHED_IMAGES]`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_cli_invocation_with_images(
    provider: CliProvider,
    model_id: &str,
    effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    timeout_ms: Option<u64>,
    image_paths: &[PathBuf],
    prompt: &str,
) -> Vec<OsString> {
    build_cli_invocation_with_images_and_excluded(
        provider,
        model_id,
        effect,
        approval_mode,
        enable_web_search,
        has_workspace_cwd,
        timeout_ms,
        image_paths,
        None,
        prompt,
    )
}

/// Build the closed argument vector (excluding program name) for `codex` or `agy`,
/// honoring an optional runtime `configured_excluded_root` alongside environment
/// excluded build roots.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_cli_invocation_with_images_and_excluded(
    provider: CliProvider,
    model_id: &str,
    effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    timeout_ms: Option<u64>,
    image_paths: &[PathBuf],
    configured_excluded_root: Option<&Path>,
    prompt: &str,
) -> Vec<OsString> {
    let reasoning = normalize_reasoning_effect(provider, model_id, effect);
    let existing_roots = existing_excluded_build_roots(configured_excluded_root);
    let launch_opts = CliLaunchOptions::default();
    match provider {
        CliProvider::Codex => build_codex_argv(
            model_id,
            &reasoning,
            approval_mode,
            enable_web_search,
            has_workspace_cwd,
            image_paths,
            &existing_roots,
            &launch_opts,
            prompt,
        ),
        CliProvider::Agy => {
            let canonical_model = normalize_agy_model_id(model_id);
            build_agy_argv(
                &canonical_model,
                &reasoning,
                approval_mode,
                enable_web_search,
                has_workspace_cwd,
                timeout_ms,
                image_paths,
                &existing_roots,
                &launch_opts,
                prompt,
            )
        }
        CliProvider::Claude => {
            let canonical_model = normalize_claude_model_id(model_id);
            build_claude_argv(
                &canonical_model,
                &reasoning,
                approval_mode,
                enable_web_search,
                has_workspace_cwd,
                image_paths,
                &existing_roots,
                &launch_opts,
                prompt,
            )
        }
    }
}

/// Build the closed CLI execution plan (`argv` plus optional `stdin` payload)
/// for `codex`, `agy`, or `claude`.
///
/// Prompts whose formatted UTF-8 byte length is at most
/// [`STDIN_PROMPT_THRESHOLD_BYTES`] stay inline in `argv`, matching
/// [`build_cli_invocation_with_images_and_excluded`]. Larger prompts switch to
/// each provider's native `stdin` protocol so `execve` stays well below OS
/// argument length limits.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_cli_launch_command(
    provider: CliProvider,
    model_id: &str,
    effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    timeout_ms: Option<u64>,
    image_paths: &[PathBuf],
    configured_excluded_root: Option<&Path>,
    prompt: &str,
) -> PreparedCliCommand {
    build_cli_launch_command_with_options(
        provider,
        model_id,
        effect,
        approval_mode,
        enable_web_search,
        has_workspace_cwd,
        timeout_ms,
        image_paths,
        configured_excluded_root,
        &CliLaunchOptions::default(),
        prompt,
    )
}

/// Build the closed CLI execution plan honoring catalog policy clamping, optional
/// native JSON Schema structured output flags, and optional cold-fallback `--resume`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_cli_launch_command_with_options(
    provider: CliProvider,
    model_id: &str,
    effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    timeout_ms: Option<u64>,
    image_paths: &[PathBuf],
    configured_excluded_root: Option<&Path>,
    options: &CliLaunchOptions<'_>,
    prompt: &str,
) -> PreparedCliCommand {
    let reasoning =
        normalize_reasoning_effect_with_policy(provider, model_id, effect, options.catalog_policy);
    let existing_roots = existing_excluded_build_roots(configured_excluded_root);
    match provider {
        CliProvider::Codex => build_codex_launch_command(
            model_id,
            &reasoning,
            approval_mode,
            enable_web_search,
            has_workspace_cwd,
            image_paths,
            &existing_roots,
            options,
            prompt,
        ),
        CliProvider::Agy => {
            let canonical_model =
                normalize_agy_model_id_with_policy(model_id, options.catalog_policy);
            build_agy_launch_command(
                &canonical_model,
                &reasoning,
                approval_mode,
                enable_web_search,
                has_workspace_cwd,
                timeout_ms,
                image_paths,
                &existing_roots,
                options,
                prompt,
            )
        }
        CliProvider::Claude => {
            let canonical_model = normalize_claude_model_id(model_id);
            build_claude_launch_command(
                &canonical_model,
                &reasoning,
                approval_mode,
                enable_web_search,
                has_workspace_cwd,
                image_paths,
                &existing_roots,
                options,
                prompt,
            )
        }
    }
}

/// Build the persistent multi-turn warm process `argv` for `codex app-server --listen stdio://`,
/// `agy --input-format stream-json --output-format stream-json`, or
/// `claude -p --input-format stream-json --output-format stream-json --verbose`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_warm_cli_argv(
    provider: CliProvider,
    model_id: &str,
    effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    image_paths: &[PathBuf],
    configured_excluded_root: Option<&Path>,
    options: &CliLaunchOptions<'_>,
) -> Vec<OsString> {
    let reasoning =
        normalize_reasoning_effect_with_policy(provider, model_id, effect, options.catalog_policy);
    let existing_roots = existing_excluded_build_roots(configured_excluded_root);
    match provider {
        CliProvider::Codex => build_codex_warm_argv(
            &reasoning,
            approval_mode,
            enable_web_search,
            has_workspace_cwd,
            options.mounted_mcp_servers,
        ),
        CliProvider::Agy => {
            let canonical_model =
                normalize_agy_model_id_with_policy(model_id, options.catalog_policy);
            let mut argv = build_agy_base_args(
                &canonical_model,
                &reasoning,
                approval_mode,
                enable_web_search,
                has_workspace_cwd,
                None,
                image_paths,
                &existing_roots,
                options,
            );
            argv.push(OsString::from("--input-format"));
            argv.push(OsString::from("stream-json"));
            argv
        }
        CliProvider::Claude => {
            let canonical_model = normalize_claude_model_id(model_id);
            let mut argv = build_claude_base_args(
                &canonical_model,
                &reasoning,
                approval_mode,
                enable_web_search,
                has_workspace_cwd,
                image_paths,
                &existing_roots,
                options,
                true,
            );
            argv.push(OsString::from("--input-format"));
            argv.push(OsString::from("stream-json"));
            argv
        }
    }
}

/// Return Codex's wire `sandbox` mode string for `app-server` `thread/start`.
#[must_use]
pub const fn codex_sandbox_mode_str(approval_mode: ApprovalMode) -> &'static str {
    match approval_mode {
        ApprovalMode::ReadOnly => "read-only",
        ApprovalMode::WorkspaceWrite => "workspace-write",
        ApprovalMode::FullAccess => "danger-full-access",
    }
}

/// Format one multi-turn `agy --input-format stream-json` NDJSON user line.
#[must_use]
pub fn format_agy_stream_json_turn(prompt: &str, image_paths: &[PathBuf]) -> Vec<u8> {
    let formatted_prompt = format_prompt_with_attached_images(prompt, image_paths, "read_file");
    format_agy_stream_json_input_line(&formatted_prompt)
}

/// Format one multi-turn `claude -p --input-format stream-json` NDJSON user line.
#[must_use]
pub fn format_claude_stream_json_turn(prompt: &str, image_paths: &[PathBuf]) -> Vec<u8> {
    let formatted_prompt = format_prompt_with_attached_images(prompt, image_paths, "Read");
    let payload = ClaudeStreamInputEvent {
        event_type: "user",
        message: ClaudeStreamInputMessage {
            role: "user",
            content: &formatted_prompt,
        },
    };
    let mut line = serde_json::to_string(&payload).unwrap_or_else(|_| {
        "{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"\"}}".to_owned()
    });
    line.push('\n');
    line.into_bytes()
}

fn codex_web_search_cfg(enable_web_search: bool) -> &'static str {
    if enable_web_search {
        "web_search=\"live\""
    } else {
        "web_search=\"disabled\""
    }
}

fn append_codex_read_only_lockdown_args(args: &mut Vec<OsString>, has_workspace_cwd: bool) {
    if !has_workspace_cwd {
        args.push(OsString::from("-c"));
        args.push(OsString::from("features.shell_tool=false"));
        args.push(OsString::from("-c"));
        args.push(OsString::from("features.unified_exec=false"));
    }
    args.push(OsString::from("-c"));
    args.push(OsString::from("agents.enabled=false"));
    args.push(OsString::from("-c"));
    args.push(OsString::from("features.multi_agent=false"));
    args.push(OsString::from("-c"));
    args.push(OsString::from("features.plugins=false"));
}

fn build_codex_warm_argv(
    reasoning_effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    mounted_mcp_servers: &[MountedMcpServer],
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("app-server"),
        OsString::from("--listen"),
        OsString::from("stdio://"),
        OsString::from("-c"),
        OsString::from(format!("model_reasoning_effort={reasoning_effect:?}")),
    ];
    append_codex_headless_config_args(&mut args);
    append_codex_mounted_mcp_args(&mut args, mounted_mcp_servers);
    args.push(OsString::from("-c"));
    args.push(OsString::from(codex_web_search_cfg(enable_web_search)));
    if approval_mode == ApprovalMode::ReadOnly {
        append_codex_read_only_lockdown_args(&mut args, has_workspace_cwd);
    }
    args
}

fn append_codex_headless_config_args(args: &mut Vec<OsString>) {
    // Bypass ambient local proxy compression (`headroom` `<<ccr:...>>` tokens that require
    // `headroom_retrieve` MCP) and suppress desktop GUI/browser/app (`cua_repl`), notify,
    // hook, and MCP side effects while keeping `code_mode_host` available for GPT-6 tools.
    for headless_cfg in [
        "model_provider=\"openai\"",
        "openai_base_url=\"\"",
        "notify=[]",
        "features.hooks=false",
        "features.plugin_hooks=false",
        "features.computer_use=false",
        "features.browser_use=false",
        "features.apps=false",
        "mcp_servers={}",
    ] {
        args.push(OsString::from("-c"));
        args.push(OsString::from(headless_cfg));
    }
}

fn append_codex_mounted_mcp_args(
    args: &mut Vec<OsString>,
    mounted_mcp_servers: &[MountedMcpServer],
) {
    for server in mounted_mcp_servers {
        args.push(OsString::from("-c"));
        args.push(OsString::from(format!(
            "mcp_servers.{}.url={:?}",
            server.server_id, server.url
        )));
        if server.uses_bridge_auth {
            args.push(OsString::from("-c"));
            args.push(OsString::from(format!(
                "mcp_servers.{}.bearer_token_env_var={MCP_BRIDGE_TOKEN_ENV:?}",
                server.server_id
            )));
        }
        if server.uses_bridge_auth
            && !server.read_tool_pins.is_empty()
            && is_codex_bare_key(&server.server_id)
        {
            let read_tool_table = server
                .read_tool_pins
                .iter()
                .map(|pin| {
                    format!(
                        "{}={{approval_mode=\"approve\"}}",
                        codex_toml_basic_string(&pin.tool_name)
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            args.push(OsString::from("-c"));
            args.push(OsString::from(format!(
                "mcp_servers.{}.tools={{{read_tool_table}}}",
                server.server_id
            )));
        }
    }
}

fn is_codex_bare_key(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn codex_toml_basic_string(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len().saturating_add(2));
    quoted.push('"');
    for character in value.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\u{0008}' => quoted.push_str("\\b"),
            '\t' => quoted.push_str("\\t"),
            '\n' => quoted.push_str("\\n"),
            '\u{000C}' => quoted.push_str("\\f"),
            '\r' => quoted.push_str("\\r"),
            control if control.is_control() => {
                let codepoint = u32::from(control);
                if codepoint <= 0xffff {
                    let _ = write!(&mut quoted, "\\u{codepoint:04X}");
                } else {
                    let _ = write!(&mut quoted, "\\U{codepoint:08X}");
                }
            }
            ordinary => quoted.push(ordinary),
        }
    }
    quoted.push('"');
    quoted
}

/// Build the Claude Code `--mcp-config` JSON payload for approved Streamable HTTP
/// MCP servers. Bridge authentication tokens are included only when serialized
/// into an owner-only `0o600` temporary config file (never placed on `argv`).
#[must_use]
pub fn build_claude_mcp_config_json(
    mounted_mcp_servers: &[MountedMcpServer],
    bridge_token: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "mcpServers": build_http_mcp_servers_map(mounted_mcp_servers, bridge_token, true)
    })
}

/// Build the AGY `config/mcp_config.json` payload for approved Streamable HTTP
/// MCP servers inside an isolated `--gemini_dir` directory.
///
/// Bridge authentication tokens are serialized only into the owner-only `0o600`
/// `config/mcp_config.json` file (never placed on `argv`). Returns
/// `{"mcpServers":{}}` when `mounted_mcp_servers` is empty.
#[must_use]
pub fn build_agy_mcp_config_json(
    mounted_mcp_servers: &[MountedMcpServer],
    bridge_token: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "mcpServers": build_http_mcp_servers_map(mounted_mcp_servers, bridge_token, false)
    })
}

/// Build the AGY `--settings` JSON payload combining approval-mode permissions
/// and explicit `mcp(<id>/*)` allow entries for approved MCP servers.
///
/// AGY 1.5.x rejects unknown top-level keys such as `mcpServers` inside `--settings`
/// (MCP definitions are loaded from `mcp_config.json`) and enforces `Deny > Ask > Allow`.
/// `"mcp(*)"` is retained in `permissions.deny` when no MCP servers are mounted, and
/// omitted from `deny` when at least one server is mounted so `allow: ["mcp(<id>/*)"]`
/// succeeds while headless AGY auto-denies unlisted servers.
#[must_use]
pub fn build_agy_settings_json(
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    image_paths: &[PathBuf],
    mounted_mcp_servers: &[MountedMcpServer],
) -> serde_json::Value {
    let mut allow: Vec<String> = Vec::new();
    let base_deny: &[&str] = match approval_mode {
        ApprovalMode::FullAccess => &AGY_PLAN_DENY_RULES,
        ApprovalMode::WorkspaceWrite => {
            allow.extend(
                AGY_WORKSPACE_WRITE_ALLOW_RULES
                    .iter()
                    .map(|rule| (*rule).to_owned()),
            );
            &AGY_WORKSPACE_WRITE_DENY_RULES
        }
        ApprovalMode::ReadOnly => {
            if has_workspace_cwd {
                allow.extend(
                    AGY_READ_ONLY_WORKSPACE_ALLOW_RULES
                        .iter()
                        .map(|rule| (*rule).to_owned()),
                );
            }
            if enable_web_search {
                allow.push("read_url(*)".to_owned());
            }
            if !has_workspace_cwd
                && !enable_web_search
                && image_paths.is_empty()
                && mounted_mcp_servers.is_empty()
            {
                &AGY_PLAN_DENY_RULES
            } else {
                &AGY_READ_ONLY_DENY_RULES
            }
        }
    };
    for server in mounted_mcp_servers {
        allow.push(format!("mcp({}/*)", server.server_id));
    }
    let deny: Vec<&str> = base_deny
        .iter()
        .copied()
        .filter(|rule| mounted_mcp_servers.is_empty() || *rule != "mcp(*)")
        .collect();

    serde_json::json!({
        "permissions": {
            "allow": allow,
            "deny": deny,
        }
    })
}

fn build_http_mcp_servers_map(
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

#[allow(clippy::too_many_arguments)]
fn build_codex_base_args(
    model_id: &str,
    reasoning_effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    image_paths: &[PathBuf],
    existing_excluded_roots: &[PathBuf],
    options: &CliLaunchOptions<'_>,
) -> Vec<OsString> {
    let mut args = vec![OsString::from("exec")];
    if options.resume_provider_session_id.is_some() {
        args.push(OsString::from("resume"));
    }
    args.push(OsString::from("--json"));
    args.push(OsString::from("--skip-git-repo-check"));
    if options.resume_provider_session_id.is_none() {
        args.push(OsString::from("--ephemeral"));
    }
    args.push(OsString::from("-m"));
    args.push(OsString::from(model_id));
    args.push(OsString::from("-c"));
    args.push(OsString::from(format!(
        "model_reasoning_effort={reasoning_effect:?}"
    )));

    append_codex_headless_config_args(&mut args);
    append_codex_mounted_mcp_args(&mut args, options.mounted_mcp_servers);

    let web_search_cfg = codex_web_search_cfg(enable_web_search);

    match approval_mode {
        ApprovalMode::FullAccess => {
            args.push(OsString::from("--dangerously-bypass-approvals-and-sandbox"));
            if options.resume_provider_session_id.is_none() {
                args.push(OsString::from("-s"));
                args.push(OsString::from("danger-full-access"));
            } else {
                args.push(OsString::from("-c"));
                args.push(OsString::from("sandbox_mode=\"danger-full-access\""));
            }
            args.push(OsString::from("-c"));
            args.push(OsString::from(web_search_cfg));
        }
        ApprovalMode::WorkspaceWrite => {
            // `--approve-for-me` implies the `workspace-write` sandbox internally
            // and conflicts with an explicit `-s` / `--sandbox` flag in codex-cli.
            if options.resume_provider_session_id.is_none() {
                args.push(OsString::from("--approve-for-me"));
                args.extend(excluded_build_root_add_dir_args(
                    approval_mode,
                    has_workspace_cwd,
                    existing_excluded_roots,
                ));
            } else {
                args.push(OsString::from("-c"));
                args.push(OsString::from("sandbox_mode=\"workspace-write\""));
                args.push(OsString::from("-c"));
                args.push(OsString::from("approval_policy=\"never\""));
            }
            args.push(OsString::from("-c"));
            args.push(OsString::from(web_search_cfg));
        }
        ApprovalMode::ReadOnly => {
            append_codex_read_only_lockdown_args(&mut args, has_workspace_cwd);
            args.push(OsString::from("-c"));
            args.push(OsString::from(web_search_cfg));
            if options.resume_provider_session_id.is_none() {
                args.push(OsString::from("-s"));
                args.push(OsString::from("read-only"));
            } else {
                args.push(OsString::from("-c"));
                args.push(OsString::from("sandbox_mode=\"read-only\""));
            }
        }
    }

    if let Some(schema_file) = options.output_schema_file {
        args.push(OsString::from("--output-schema"));
        args.push(schema_file.as_os_str().to_os_string());
    }

    for image_path in image_paths {
        args.push(OsString::from("-i"));
        args.push(image_path.as_os_str().to_os_string());
    }

    if let Some(resume_id) = options.resume_provider_session_id {
        args.push(OsString::from(resume_id));
    }

    args
}

#[allow(clippy::too_many_arguments)]
fn build_codex_argv(
    model_id: &str,
    reasoning_effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    image_paths: &[PathBuf],
    existing_excluded_roots: &[PathBuf],
    options: &CliLaunchOptions<'_>,
    prompt: &str,
) -> Vec<OsString> {
    let mut args = build_codex_base_args(
        model_id,
        reasoning_effect,
        approval_mode,
        enable_web_search,
        has_workspace_cwd,
        image_paths,
        existing_excluded_roots,
        options,
    );
    // Place `--` before prompt so leading `-` in prompt cannot be parsed as a flag.
    args.push(OsString::from("--"));
    args.push(OsString::from(prompt));
    args
}

#[allow(clippy::too_many_arguments)]
fn build_codex_launch_command(
    model_id: &str,
    reasoning_effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    image_paths: &[PathBuf],
    existing_excluded_roots: &[PathBuf],
    options: &CliLaunchOptions<'_>,
    prompt: &str,
) -> PreparedCliCommand {
    let mut argv = build_codex_base_args(
        model_id,
        reasoning_effect,
        approval_mode,
        enable_web_search,
        has_workspace_cwd,
        image_paths,
        existing_excluded_roots,
        options,
    );
    let formatted_prompt = format_prompt_with_attached_images(prompt, image_paths, "Read");
    if formatted_prompt.len() > STDIN_PROMPT_THRESHOLD_BYTES {
        argv.push(OsString::from("-"));
        PreparedCliCommand {
            argv,
            stdin_payload: Some(formatted_prompt.into_bytes()),
        }
    } else {
        // Place `--` before prompt so leading `-` in prompt cannot be parsed as a flag.
        argv.push(OsString::from("--"));
        argv.push(OsString::from(prompt));
        PreparedCliCommand {
            argv,
            stdin_payload: None,
        }
    }
}

fn compute_agy_print_timeout_ms(timeout_ms: Option<u64>) -> Option<u64> {
    let ms = timeout_ms?;
    if ms >= 15_000 {
        Some(ms.saturating_sub(5_000))
    } else if ms >= 5_000 {
        Some(ms.saturating_sub(1_500))
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn build_agy_base_args(
    model_id: &str,
    reasoning_effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    timeout_ms: Option<u64>,
    image_paths: &[PathBuf],
    existing_excluded_roots: &[PathBuf],
    options: &CliLaunchOptions<'_>,
) -> Vec<OsString> {
    let mut args = Vec::new();
    if let Some(gemini_dir) = options.agy_gemini_dir {
        args.push(OsString::from("--gemini_dir"));
        args.push(gemini_dir.as_os_str().to_os_string());
    }
    args.extend([
        OsString::from("--output-format"),
        OsString::from("stream-json"),
        OsString::from("--disable-slash-commands"),
        OsString::from("--model"),
        OsString::from(model_id),
        OsString::from("--effort"),
        OsString::from(reasoning_effect),
    ]);

    if let Some(agy_timeout_ms) = compute_agy_print_timeout_ms(timeout_ms) {
        args.push(OsString::from(format!(
            "--print-timeout={agy_timeout_ms}ms"
        )));
    }

    if let Some(resume_id) = options.resume_provider_session_id {
        args.push(OsString::from("--resume"));
        args.push(OsString::from(resume_id));
    }

    if let Some(schema) = options.output_json_schema
        && let Ok(encoded) = serde_json::to_string(schema)
    {
        args.push(OsString::from("--json-schema"));
        args.push(OsString::from(encoded));
    }

    let has_mounted_mcp = !options.mounted_mcp_servers.is_empty();
    match approval_mode {
        ApprovalMode::FullAccess => {
            args.push(OsString::from("--dangerously-skip-permissions"));
            if has_mounted_mcp {
                append_agy_mounted_settings_args(
                    &mut args,
                    approval_mode,
                    enable_web_search,
                    has_workspace_cwd,
                    image_paths,
                    options,
                );
            }
        }
        ApprovalMode::WorkspaceWrite => {
            args.push(OsString::from("--mode"));
            args.push(OsString::from("accept-edits"));
            args.push(OsString::from("--sandbox"));
            args.extend(excluded_build_root_add_dir_args(
                approval_mode,
                has_workspace_cwd,
                existing_excluded_roots,
            ));
            if has_mounted_mcp {
                append_agy_mounted_settings_args(
                    &mut args,
                    approval_mode,
                    enable_web_search,
                    has_workspace_cwd,
                    image_paths,
                    options,
                );
            } else {
                args.extend(agy_settings_args(
                    AGY_WORKSPACE_WRITE_ALLOW_RULES.to_vec(),
                    &AGY_WORKSPACE_WRITE_DENY_RULES,
                ));
            }
        }
        ApprovalMode::ReadOnly => {
            if has_mounted_mcp {
                args.push(OsString::from("--sandbox"));
                append_agy_mounted_settings_args(
                    &mut args,
                    approval_mode,
                    enable_web_search,
                    has_workspace_cwd,
                    image_paths,
                    options,
                );
            } else if !has_workspace_cwd && !enable_web_search && image_paths.is_empty() {
                args.push(OsString::from("--mode"));
                args.push(OsString::from("plan"));
                args.push(OsString::from("--sandbox"));
                args.extend(agy_settings_args(Vec::new(), &AGY_PLAN_DENY_RULES));
            } else {
                let mut allow = Vec::new();
                if has_workspace_cwd {
                    allow.extend_from_slice(&AGY_READ_ONLY_WORKSPACE_ALLOW_RULES);
                }
                if enable_web_search {
                    allow.push("read_url(*)");
                }
                args.push(OsString::from("--sandbox"));
                args.extend(agy_settings_args(allow, &AGY_READ_ONLY_DENY_RULES));
            }
        }
    }

    append_deduped_image_add_dirs(&mut args, image_paths);
    args
}

fn agy_settings_args(allow: Vec<&'static str>, deny: &[&'static str]) -> [OsString; 2] {
    let settings = AgySettings {
        permissions: AgyPermissions { allow, deny },
    };
    let settings_json = serde_json::to_string(&settings)
        .unwrap_or_else(|_| "{\"permissions\":{\"allow\":[],\"deny\":[]}}".to_owned());
    [OsString::from("--settings"), OsString::from(settings_json)]
}

fn append_agy_mounted_settings_args(
    args: &mut Vec<OsString>,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    image_paths: &[PathBuf],
    options: &CliLaunchOptions<'_>,
) {
    args.push(OsString::from("--settings"));
    if let Some(path) = options.mcp_config_file {
        args.push(path.as_os_str().to_os_string());
    } else {
        let payload = build_agy_settings_json(
            approval_mode,
            enable_web_search,
            has_workspace_cwd,
            image_paths,
            options.mounted_mcp_servers,
        );
        let serialized = serde_json::to_string(&payload).unwrap_or_else(|_| {
            "{\"permissions\":{\"allow\":[],\"deny\":[\"mcp(*)\"]}}".to_owned()
        });
        args.push(OsString::from(serialized));
    }
}

fn format_agy_stream_json_input_line(content: &str) -> Vec<u8> {
    let payload = AgyStreamInputEvent {
        event: "user",
        message: AgyStreamInputMessage { content },
    };
    let mut line = serde_json::to_string(&payload)
        .unwrap_or_else(|_| "{\"event\":\"user\",\"message\":{\"content\":\"\"}}".to_owned());
    line.push('\n');
    line.into_bytes()
}

#[allow(clippy::too_many_arguments)]
fn build_agy_argv(
    model_id: &str,
    reasoning_effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    timeout_ms: Option<u64>,
    image_paths: &[PathBuf],
    existing_excluded_roots: &[PathBuf],
    options: &CliLaunchOptions<'_>,
    prompt: &str,
) -> Vec<OsString> {
    let mut args = build_agy_base_args(
        model_id,
        reasoning_effect,
        approval_mode,
        enable_web_search,
        has_workspace_cwd,
        timeout_ms,
        image_paths,
        existing_excluded_roots,
        options,
    );
    let formatted_prompt = format_prompt_with_attached_images(prompt, image_paths, "read_file");
    args.push(OsString::from(format!("--print={formatted_prompt}")));
    args
}

#[allow(clippy::too_many_arguments)]
fn build_agy_launch_command(
    model_id: &str,
    reasoning_effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    timeout_ms: Option<u64>,
    image_paths: &[PathBuf],
    existing_excluded_roots: &[PathBuf],
    options: &CliLaunchOptions<'_>,
    prompt: &str,
) -> PreparedCliCommand {
    let mut argv = build_agy_base_args(
        model_id,
        reasoning_effect,
        approval_mode,
        enable_web_search,
        has_workspace_cwd,
        timeout_ms,
        image_paths,
        existing_excluded_roots,
        options,
    );
    let formatted_prompt = format_prompt_with_attached_images(prompt, image_paths, "read_file");
    if formatted_prompt.len() > STDIN_PROMPT_THRESHOLD_BYTES {
        argv.push(OsString::from("--input-format"));
        argv.push(OsString::from("stream-json"));
        PreparedCliCommand {
            argv,
            stdin_payload: Some(format_agy_stream_json_input_line(&formatted_prompt)),
        }
    } else {
        argv.push(OsString::from(format!("--print={formatted_prompt}")));
        PreparedCliCommand {
            argv,
            stdin_payload: None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_claude_base_args(
    model_id: &str,
    reasoning_effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    image_paths: &[PathBuf],
    existing_excluded_roots: &[PathBuf],
    options: &CliLaunchOptions<'_>,
    persist_session: bool,
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("-p"),
        OsString::from("--output-format"),
        OsString::from("stream-json"),
        OsString::from("--verbose"),
    ];
    append_claude_mcp_args(&mut args, options);
    if !persist_session && options.resume_provider_session_id.is_none() {
        args.push(OsString::from("--no-session-persistence"));
    }
    if let Some(resume_id) = options.resume_provider_session_id {
        args.push(OsString::from("--resume"));
        args.push(OsString::from(resume_id));
    }
    args.push(OsString::from("--model"));
    args.push(OsString::from(model_id));
    args.push(OsString::from("--effort"));
    args.push(OsString::from(reasoning_effect));
    if let Some(schema) = options.output_json_schema
        && let Ok(encoded) = serde_json::to_string(schema)
    {
        args.push(OsString::from("--json-schema"));
        args.push(OsString::from(encoded));
    }

    append_claude_approval_args(
        &mut args,
        approval_mode,
        enable_web_search,
        has_workspace_cwd,
        image_paths,
        existing_excluded_roots,
        options.mounted_mcp_servers,
    );
    append_deduped_image_add_dirs(&mut args, image_paths);
    args
}

fn append_claude_mcp_args(args: &mut Vec<OsString>, options: &CliLaunchOptions<'_>) {
    if options.mounted_mcp_servers.is_empty() {
        args.push(OsString::from("--safe-mode"));
        return;
    }
    args.push(OsString::from("--strict-mcp-config"));
    args.push(OsString::from("--mcp-config"));
    if let Some(path) = options.mcp_config_file {
        args.push(path.as_os_str().to_os_string());
    } else {
        let payload = build_claude_mcp_config_json(options.mounted_mcp_servers, None);
        let serialized =
            serde_json::to_string(&payload).unwrap_or_else(|_| "{\"mcpServers\":{}}".to_owned());
        args.push(OsString::from(serialized));
    }
}

fn append_claude_approval_args(
    args: &mut Vec<OsString>,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    image_paths: &[PathBuf],
    existing_excluded_roots: &[PathBuf],
    mounted_mcp_servers: &[MountedMcpServer],
) {
    match approval_mode {
        ApprovalMode::FullAccess => {
            args.push(OsString::from("--permission-mode"));
            args.push(OsString::from("bypassPermissions"));
            args.push(OsString::from("--allow-dangerously-skip-permissions"));
            args.push(OsString::from("--dangerously-skip-permissions"));
            if !enable_web_search {
                args.push(OsString::from("--disallowedTools"));
                args.push(OsString::from("WebSearch,WebFetch"));
            }
        }
        ApprovalMode::WorkspaceWrite => {
            args.push(OsString::from("--permission-mode"));
            args.push(OsString::from("acceptEdits"));
            args.push(OsString::from("--permission-prompts"));
            args.push(OsString::from("none"));
            let mut allowed_tools: Vec<String> = if enable_web_search {
                vec![
                    "Read",
                    "Glob",
                    "Grep",
                    "Edit",
                    "Write",
                    "NotebookEdit",
                    "Bash",
                    "WebSearch",
                    "WebFetch",
                ]
            } else {
                vec![
                    "Read",
                    "Glob",
                    "Grep",
                    "Edit",
                    "Write",
                    "NotebookEdit",
                    "Bash",
                ]
            }
            .into_iter()
            .map(str::to_owned)
            .collect();
            for server in mounted_mcp_servers {
                allowed_tools.push(format!("mcp__{}__*", server.server_id));
            }
            args.push(OsString::from("--allowedTools"));
            args.push(OsString::from(allowed_tools.join(",")));
            if !enable_web_search {
                args.push(OsString::from("--disallowedTools"));
                args.push(OsString::from("WebSearch,WebFetch"));
            }
            args.extend(excluded_build_root_add_dir_args(
                approval_mode,
                has_workspace_cwd,
                existing_excluded_roots,
            ));
        }
        ApprovalMode::ReadOnly => {
            args.push(OsString::from("--permission-mode"));
            args.push(OsString::from("dontAsk"));
            args.push(OsString::from("--permission-prompts"));
            args.push(OsString::from("none"));
            let mut tools: Vec<&str> = Vec::new();
            if has_workspace_cwd {
                tools.extend(["Read", "Glob", "Grep"]);
            } else if !image_paths.is_empty() {
                tools.push("Read");
            }
            if enable_web_search {
                tools.extend(["WebSearch", "WebFetch"]);
            }
            let tools_csv = tools.join(",");
            args.push(OsString::from("--tools"));
            args.push(OsString::from(&tools_csv));
            let mut allowed_tools: Vec<String> = tools.into_iter().map(str::to_owned).collect();
            for server in mounted_mcp_servers {
                allowed_tools.push(format!("mcp__{}__*", server.server_id));
            }
            if !allowed_tools.is_empty() {
                args.push(OsString::from("--allowedTools"));
                args.push(OsString::from(allowed_tools.join(",")));
            }
            if !enable_web_search {
                args.push(OsString::from("--disallowedTools"));
                args.push(OsString::from("WebSearch,WebFetch"));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_claude_argv(
    model_id: &str,
    reasoning_effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    image_paths: &[PathBuf],
    existing_excluded_roots: &[PathBuf],
    options: &CliLaunchOptions<'_>,
    prompt: &str,
) -> Vec<OsString> {
    let mut args = build_claude_base_args(
        model_id,
        reasoning_effect,
        approval_mode,
        enable_web_search,
        has_workspace_cwd,
        image_paths,
        existing_excluded_roots,
        options,
        false,
    );
    let formatted_prompt = format_prompt_with_attached_images(prompt, image_paths, "Read");
    args.push(OsString::from("--"));
    args.push(OsString::from(formatted_prompt));
    args
}

#[allow(clippy::too_many_arguments)]
fn build_claude_launch_command(
    model_id: &str,
    reasoning_effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    image_paths: &[PathBuf],
    existing_excluded_roots: &[PathBuf],
    options: &CliLaunchOptions<'_>,
    prompt: &str,
) -> PreparedCliCommand {
    let mut argv = build_claude_base_args(
        model_id,
        reasoning_effect,
        approval_mode,
        enable_web_search,
        has_workspace_cwd,
        image_paths,
        existing_excluded_roots,
        options,
        false,
    );
    let formatted_prompt = format_prompt_with_attached_images(prompt, image_paths, "Read");
    if formatted_prompt.len() > STDIN_PROMPT_THRESHOLD_BYTES {
        PreparedCliCommand {
            argv,
            stdin_payload: Some(formatted_prompt.into_bytes()),
        }
    } else {
        argv.push(OsString::from("--"));
        argv.push(OsString::from(formatted_prompt));
        PreparedCliCommand {
            argv,
            stdin_payload: None,
        }
    }
}

fn append_deduped_image_add_dirs(args: &mut Vec<OsString>, image_paths: &[PathBuf]) {
    let image_parent_dirs: BTreeSet<&Path> = image_paths
        .iter()
        .filter_map(|path| path.parent())
        .collect();
    for dir in image_parent_dirs {
        args.push(OsString::from("--add-dir"));
        args.push(dir.as_os_str().to_os_string());
    }
}

fn format_prompt_with_attached_images(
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

/// Build the scrubbed child environment while enforcing an optional runtime
/// `configured_excluded_root` alongside `HETERARCHY_EXCLUDED_BUILD_ROOT` and
/// `HETERARCHY_RUST_BUILD_ROOT`.
#[must_use]
pub fn build_scrubbed_env_from_with_excluded<I, K, V>(
    host_env: I,
    context: &ValidatedEnvContext,
    bound_workspace: Option<(&Path, &Path)>,
    home_override: Option<&Path>,
    configured_excluded_root: Option<&Path>,
) -> BTreeMap<String, OsString>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: Into<OsString>,
{
    let host_pairs: Vec<(OsString, OsString)> = host_env
        .into_iter()
        .map(|(k, v)| (k.as_ref().to_os_string(), v.into()))
        .collect();

    let mut env_for_roots = Vec::new();
    let mut saw_excluded_env = false;
    let mut saw_rust_build_env = false;
    for (key, val) in &host_pairs {
        if key == EXCLUDED_BUILD_ROOT_ENV {
            saw_excluded_env = true;
            env_for_roots.push((key.clone(), val.clone()));
        } else if key == RUST_BUILD_ROOT_ENV {
            saw_rust_build_env = true;
            env_for_roots.push((key.clone(), val.clone()));
        }
    }
    if !saw_excluded_env && let Some(val) = std::env::var_os(EXCLUDED_BUILD_ROOT_ENV) {
        env_for_roots.push((OsString::from(EXCLUDED_BUILD_ROOT_ENV), val));
    }
    if !saw_rust_build_env && let Some(val) = std::env::var_os(RUST_BUILD_ROOT_ENV) {
        env_for_roots.push((OsString::from(RUST_BUILD_ROOT_ENV), val));
    }
    let excluded_roots =
        active_excluded_build_roots_from_pairs(configured_excluded_root, env_for_roots);

    let mut env = BTreeMap::new();
    let mut raw_search_path: Option<OsString> = None;
    let mut sanitized_tmpdir: Option<OsString> = None;

    for (raw_key, value) in host_pairs {
        let Some(key) = raw_key.to_str() else {
            continue;
        };
        if value.is_empty() || value.as_encoded_bytes().contains(&0) {
            continue;
        }
        if key == "PATH" {
            raw_search_path = Some(value);
            continue;
        }
        if key == "TMPDIR" {
            if is_allowed_tmpdir_with_roots(Path::new(&value), &excluded_roots) {
                sanitized_tmpdir = Some(value);
            } else {
                sanitized_tmpdir = Some(OsString::from("/tmp"));
            }
            continue;
        }
        if ALLOWLISTED_HOST_ENV_KEYS.contains(&key) {
            env.insert(key.to_owned(), value);
        }
    }

    if let Some(home) = home_override {
        env.insert("HOME".to_owned(), home.as_os_str().to_os_string());
    }
    if !env.contains_key("USER") {
        let fallback_user = env.get("LOGNAME").cloned().or_else(|| {
            env.get("HOME")
                .and_then(|raw| derive_username_from_home(Path::new(raw)))
        });
        if let Some(user) = fallback_user {
            env.insert("USER".to_owned(), user);
        }
    }

    let effective_path = raw_search_path.as_deref().map_or_else(
        || OsString::from(DEFAULT_SAFE_SEARCH_PATH),
        |raw| scrub_search_path_with_roots(raw, bound_workspace, &excluded_roots),
    );
    env.insert("PATH".to_owned(), effective_path);
    env.insert(
        "TMPDIR".to_owned(),
        sanitized_tmpdir.unwrap_or_else(|| OsString::from("/tmp")),
    );

    insert_env_context_vars(&mut env, context);
    env
}

fn insert_env_context_vars(env: &mut BTreeMap<String, OsString>, context: &ValidatedEnvContext) {
    if let Some(workspace_id) = &context.workspace_id {
        env.insert(
            "HETERARCHY_WORKSPACE_ID".to_owned(),
            OsString::from(workspace_id),
        );
    }
    if let Some(dag_run_id) = &context.dag_run_id {
        env.insert(
            "HETERARCHY_DAG_RUN_ID".to_owned(),
            OsString::from(dag_run_id),
        );
    }
    if let Some(dag_member_id) = &context.dag_member_id {
        env.insert(
            "HETERARCHY_DAG_MEMBER_ID".to_owned(),
            OsString::from(dag_member_id),
        );
    }
    if let Some(addr) = context.orchestration_backend_addr {
        env.insert(
            "HETERARCHY_ORCHESTRATION_BACKEND_ADDR".to_owned(),
            OsString::from(addr.to_string()),
        );
    }
    if let Some(bearer_file) = &context.bearer_file {
        env.insert(
            "HETERARCHY_ORCHESTRATION_BEARER_FILE".to_owned(),
            bearer_file.as_os_str().to_os_string(),
        );
    }
}

fn derive_username_from_home(home: &Path) -> Option<OsString> {
    let parent = home.parent()?;
    if parent != Path::new("/Users") && parent != Path::new("/home") {
        return None;
    }
    let name = home.file_name()?.to_str()?.trim();
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    Some(OsString::from(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn args_to_strings(args: &[OsString]) -> Vec<String> {
        args.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn reasoning_tier_normalization_matches_provider_contracts() {
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Codex, "gpt-6.2-astra", "extra"),
            "xhigh"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Codex, "gpt-6-luna", "max"),
            "max"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "gemini-4-hydrogen", "extra"),
            "xhigh"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "gemini-4-hydrogen", "ultra"),
            "xhigh"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "gemini-4-hydrogen", "max"),
            "xhigh"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "gemini-4-neon-preview", "ultra"),
            "xhigh"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "gemini-4-neon", "max"),
            "xhigh"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "gemini-4-carbon", "ultra"),
            "high"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "gemini-4-carbon", "xhigh"),
            "high"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "gemini-4-argon", "max"),
            "high"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "gemini-4-argon", "xhigh"),
            "high"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "claude-opus-5-5", "max"),
            "high"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "claude-opus-5-5", "extra"),
            "high"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "claude-sonnet-5-5", "xhigh"),
            "high"
        );
        assert_eq!(
            normalize_agy_model_id("agy/claude-opus-5-5"),
            "claude-opus-5-5"
        );
        assert_eq!(
            normalize_agy_model_id("AGY/claude-sonnet-5-5-high"),
            "claude-sonnet-5-5"
        );
        assert_eq!(
            normalize_claude_model_id("claude/claude-fable-5-2"),
            "claude-fable-5-2"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Claude, "claude-fable-5-2", "minimal"),
            "low"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Claude, "claude-fable-5-2", "extra"),
            "xhigh"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Claude, "claude-fable-5-2", "ultra"),
            "max"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Claude, "claude-opus-5-5", "max"),
            "max"
        );
    }

    #[test]
    fn agy_xhigh_defaults_open_for_new_models_and_caps_denylisted_families() {
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "gemini-5-xenon", "extra"),
            "xhigh"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "gemini-5-xenon", "xhigh"),
            "xhigh"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "agy/claude-future-6", "extra"),
            "high"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "agy/gemini-4-carbon-preview", "xhigh"),
            "high"
        );
        assert_eq!(
            normalize_reasoning_effect(CliProvider::Agy, "agy/gemini-4-carbonate", "xhigh"),
            "xhigh"
        );
    }

    fn assert_flag_pair(args: &[String], flag: &str, value: &str) {
        assert!(
            args.windows(2).any(|w| w == [flag, value]),
            "expected ({flag:?}, {value:?}) in {args:?}"
        );
    }

    #[test]
    fn claude_argv_covers_read_only_modes_and_images() {
        let ro_bare = args_to_strings(&build_cli_invocation_with_images_and_excluded(
            CliProvider::Claude,
            "claude/claude-sonnet-5-5",
            "minimal",
            ApprovalMode::ReadOnly,
            false,
            false,
            None,
            &[],
            None,
            "-leading-dash prompt",
        ));
        assert_flag_pair(&ro_bare, "--model", "claude-sonnet-5-5");
        assert_flag_pair(&ro_bare, "--effort", "low");
        assert!(ro_bare.contains(&"--safe-mode".to_owned()));
        assert!(ro_bare.contains(&"--no-session-persistence".to_owned()));
        assert_flag_pair(&ro_bare, "--permission-mode", "dontAsk");
        assert_flag_pair(&ro_bare, "--permission-prompts", "none");
        assert_flag_pair(&ro_bare, "--tools", "");
        assert!(!ro_bare.contains(&"--allowedTools".to_owned()));
        assert_flag_pair(&ro_bare, "--disallowedTools", "WebSearch,WebFetch");
        assert_eq!(
            &ro_bare[ro_bare.len() - 2..],
            ["--", "-leading-dash prompt"]
        );

        let ro_ws_web = args_to_strings(&build_cli_invocation_with_images_and_excluded(
            CliProvider::Claude,
            "claude-opus-5-5",
            "extra",
            ApprovalMode::ReadOnly,
            true,
            true,
            None,
            &[],
            None,
            "inspect repo",
        ));
        assert_flag_pair(&ro_ws_web, "--effort", "xhigh");
        assert_flag_pair(&ro_ws_web, "--tools", "Read,Glob,Grep,WebSearch,WebFetch");
        assert_flag_pair(
            &ro_ws_web,
            "--allowedTools",
            "Read,Glob,Grep,WebSearch,WebFetch",
        );
        assert!(!ro_ws_web.contains(&"--disallowedTools".to_owned()));

        let imgs = vec![
            PathBuf::from("/tmp/media/a.png"),
            PathBuf::from("/tmp/media/b.webp"),
        ];
        let ro_img = args_to_strings(&build_cli_invocation_with_images_and_excluded(
            CliProvider::Claude,
            "claude-fable-5-2",
            "ultra",
            ApprovalMode::ReadOnly,
            false,
            false,
            None,
            &imgs,
            None,
            "describe",
        ));
        assert_flag_pair(&ro_img, "--effort", "max");
        assert_flag_pair(&ro_img, "--tools", "Read");
        assert_flag_pair(&ro_img, "--allowedTools", "Read");
        assert_eq!(
            ro_img
                .windows(2)
                .filter(|w| *w == ["--add-dir", "/tmp/media"])
                .count(),
            1
        );
        let prompt_arg = ro_img.last().map_or("", String::as_str);
        assert!(prompt_arg.starts_with("[ATTACHED_IMAGES]\n"));
        assert!(prompt_arg.contains("/tmp/media/a.png"));
        assert!(prompt_arg.contains("/tmp/media/b.webp"));

        let ro_web = args_to_strings(&build_cli_invocation_with_images_and_excluded(
            CliProvider::Claude,
            "claude-haiku-5-5",
            "medium",
            ApprovalMode::ReadOnly,
            true,
            false,
            None,
            &[],
            None,
            "search web",
        ));
        assert_flag_pair(&ro_web, "--tools", "WebSearch,WebFetch");
        assert_flag_pair(&ro_web, "--allowedTools", "WebSearch,WebFetch");
    }

    #[test]
    fn claude_argv_covers_workspace_write_and_full_access() {
        let ww = args_to_strings(&build_cli_invocation_with_images_and_excluded(
            CliProvider::Claude,
            "claude-sonnet-5-5",
            "high",
            ApprovalMode::WorkspaceWrite,
            false,
            true,
            None,
            &[],
            Some(Path::new("/tmp")),
            "edit file",
        ));
        assert_flag_pair(&ww, "--permission-mode", "acceptEdits");
        assert_flag_pair(&ww, "--permission-prompts", "none");
        assert_flag_pair(
            &ww,
            "--allowedTools",
            "Read,Glob,Grep,Edit,Write,NotebookEdit,Bash",
        );
        assert_flag_pair(&ww, "--disallowedTools", "WebSearch,WebFetch");
        assert_flag_pair(&ww, "--add-dir", "/tmp");

        let fa = args_to_strings(&build_cli_invocation_with_images_and_excluded(
            CliProvider::Claude,
            "claude-opus-5-5",
            "max",
            ApprovalMode::FullAccess,
            true,
            true,
            None,
            &[],
            None,
            "full run",
        ));
        assert_flag_pair(&fa, "--permission-mode", "bypassPermissions");
        assert!(fa.contains(&"--allow-dangerously-skip-permissions".to_owned()));
        assert!(fa.contains(&"--dangerously-skip-permissions".to_owned()));
        assert!(!fa.contains(&"--disallowedTools".to_owned()));
    }

    #[test]
    fn codex_argv_covers_read_only_workspace_write_full_access_and_web_search() {
        let codex = |effect, mode, web, bound, prompt| {
            args_to_strings(&build_cli_invocation(
                CliProvider::Codex,
                "gpt-6.2-astra",
                effect,
                mode,
                web,
                bound,
                prompt,
            ))
        };
        let ro_unbound = codex(
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            "-leading-dash-prompt",
        );
        assert_eq!(
            ro_unbound,
            vec![
                "exec",
                "--json",
                "--skip-git-repo-check",
                "--ephemeral",
                "-m",
                "gpt-6.2-astra",
                "-c",
                "model_reasoning_effort=\"high\"",
                "-c",
                "model_provider=\"openai\"",
                "-c",
                "openai_base_url=\"\"",
                "-c",
                "notify=[]",
                "-c",
                "features.hooks=false",
                "-c",
                "features.plugin_hooks=false",
                "-c",
                "features.computer_use=false",
                "-c",
                "features.browser_use=false",
                "-c",
                "features.apps=false",
                "-c",
                "mcp_servers={}",
                "-c",
                "features.shell_tool=false",
                "-c",
                "features.unified_exec=false",
                "-c",
                "agents.enabled=false",
                "-c",
                "features.multi_agent=false",
                "-c",
                "features.plugins=false",
                "-c",
                "web_search=\"disabled\"",
                "-s",
                "read-only",
                "--",
                "-leading-dash-prompt",
            ]
        );

        let ro_bound_search = codex("extra", ApprovalMode::ReadOnly, true, true, "hello");
        assert!(!ro_bound_search.contains(&"features.shell_tool=false".to_owned()));
        assert!(ro_bound_search.contains(&"agents.enabled=false".to_owned()));
        assert!(ro_bound_search.contains(&"features.multi_agent=false".to_owned()));
        assert!(ro_bound_search.contains(&"features.plugins=false".to_owned()));
        assert!(ro_bound_search.contains(&"read-only".to_owned()));
        assert!(ro_bound_search.contains(&"web_search=\"live\"".to_owned()));
        assert!(ro_bound_search.contains(&"model_reasoning_effort=\"xhigh\"".to_owned()));

        let ww = codex("medium", ApprovalMode::WorkspaceWrite, true, true, "edit");
        assert!(ww.contains(&"--approve-for-me".to_owned()));
        assert!(!ww.contains(&"-s".to_owned()));
        assert!(!ww.contains(&"--sandbox".to_owned()));
        assert!(!ww.contains(&"workspace-write".to_owned()));
        assert!(ww.contains(&"web_search=\"live\"".to_owned()));

        let ww_no_search = codex("medium", ApprovalMode::WorkspaceWrite, false, true, "edit");
        assert!(ww_no_search.contains(&"--approve-for-me".to_owned()));
        assert!(ww_no_search.contains(&"web_search=\"disabled\"".to_owned()));

        let fa = codex("ultra", ApprovalMode::FullAccess, false, true, "run");
        assert_flag_pair(&fa, "-c", "model_reasoning_effort=\"ultra\"");
        assert!(fa.contains(&"--dangerously-bypass-approvals-and-sandbox".to_owned()));
        assert!(fa.contains(&"danger-full-access".to_owned()));
        assert!(fa.contains(&"web_search=\"disabled\"".to_owned()));
    }

    fn assert_agy_read_only_workspace_settings(ro_ws_web: &[String]) -> TestResult {
        assert!(ro_ws_web.contains(&"--effort".to_owned()));
        assert!(ro_ws_web.contains(&"xhigh".to_owned()));
        assert!(ro_ws_web.contains(&"--sandbox".to_owned()));
        let settings_idx = ro_ws_web
            .iter()
            .position(|arg| arg == "--settings")
            .ok_or("missing --settings")?;
        let parsed: serde_json::Value = serde_json::from_str(&ro_ws_web[settings_idx + 1])?;
        let deny = parsed["permissions"]["deny"]
            .as_array()
            .ok_or("missing deny array")?;
        for expected_deny in [
            "write_file(*)",
            "download_url(*)",
            "execute_url(*)",
            "unsandboxed(*)",
            "mcp(*)",
        ] {
            assert!(deny.iter().any(|v| v == expected_deny));
        }
        for unblocked in ["run_workflow(*)", "invoke_subagent(*)", "schedule(*)"] {
            assert!(!deny.iter().any(|v| v == unblocked));
        }
        let allow = parsed["permissions"]["allow"]
            .as_array()
            .ok_or("missing allow array")?;
        for expected in [
            "command(rg)",
            "command(sed)",
            "command(codegraph status)",
            "command(codegraph search)",
            "command(codegraph explore)",
            "command(codegraph context)",
            "command(codegraph callers)",
            "command(codegraph callees)",
            "command(codegraph impact)",
            "read_url(*)",
        ] {
            assert!(
                allow.iter().any(|v| v == expected),
                "missing expected allow rule: {expected}"
            );
        }
        assert!(!allow.iter().any(|v| v == "command(codegraph sync)"));
        assert!(!allow.iter().any(|v| v == "command(codegraph index)"));
        Ok(())
    }

    #[test]
    fn agy_argv_covers_plan_settings_allow_deny_workspace_write_and_full_access() -> TestResult {
        let ro_plain = args_to_strings(&build_cli_invocation(
            CliProvider::Agy,
            "gemini-4-carbon",
            "ultra",
            ApprovalMode::ReadOnly,
            false,
            false,
            "hi",
        ));
        assert_eq!(
            ro_plain,
            vec![
                "--output-format",
                "stream-json",
                "--disable-slash-commands",
                "--model",
                "gemini-4-carbon",
                "--effort",
                "high",
                "--mode",
                "plan",
                "--sandbox",
                "--settings",
                r#"{"permissions":{"allow":[],"deny":["mcp(*)"]}}"#,
                "--print=hi",
            ]
        );

        let ro_ws_web = args_to_strings(&build_cli_invocation(
            CliProvider::Agy,
            "gemini-4-hydrogen",
            "ultra",
            ApprovalMode::ReadOnly,
            true,
            true,
            "inspect",
        ));
        assert_agy_read_only_workspace_settings(&ro_ws_web)?;

        let ww = args_to_strings(&build_cli_invocation(
            CliProvider::Agy,
            "gemini-4-carbon",
            "high",
            ApprovalMode::WorkspaceWrite,
            false,
            true,
            "write",
        ));
        assert!(ww.contains(&"--mode".to_owned()));
        assert!(ww.contains(&"accept-edits".to_owned()));
        assert!(ww.contains(&"--sandbox".to_owned()));
        let ww_settings_idx = ww
            .iter()
            .position(|arg| arg == "--settings")
            .ok_or("missing --settings on WorkspaceWrite")?;
        let ww_parsed: serde_json::Value = serde_json::from_str(&ww[ww_settings_idx + 1])?;
        let ww_allow = ww_parsed["permissions"]["allow"]
            .as_array()
            .ok_or("missing ww allow array")?;
        assert!(ww_allow.iter().any(|v| v == "command(*)"));
        let ww_deny = ww_parsed["permissions"]["deny"]
            .as_array()
            .ok_or("missing ww deny array")?;
        for expected_deny in ["download_url(*)", "execute_url(*)", "mcp(*)"] {
            assert!(ww_deny.iter().any(|v| v == expected_deny));
        }

        let fa = args_to_strings(&build_cli_invocation(
            CliProvider::Agy,
            "gemini-4-carbon",
            "high",
            ApprovalMode::FullAccess,
            false,
            true,
            "auto",
        ));
        assert!(!fa.contains(&"--mode".to_owned()));
        assert!(!fa.contains(&"auto".to_owned()));
        assert!(!fa.contains(&"--sandbox".to_owned()));
        assert!(fa.contains(&"--dangerously-skip-permissions".to_owned()));
        Ok(())
    }

    #[test]
    fn agy_argv_canonicalizes_legacy_suffixed_models_and_clamps_unsupported_efforts() {
        let opus_med = args_to_strings(&build_cli_invocation(
            CliProvider::Agy,
            "claude-opus-5-5-high",
            "medium",
            ApprovalMode::ReadOnly,
            false,
            false,
            "discuss",
        ));
        assert!(
            opus_med
                .windows(2)
                .any(|w| w == ["--model", "claude-opus-5-5"])
        );
        assert!(opus_med.windows(2).any(|w| w == ["--effort", "medium"]));

        let sonnet_low = args_to_strings(&build_cli_invocation(
            CliProvider::Agy,
            "claude-sonnet-5-5-high",
            "low",
            ApprovalMode::ReadOnly,
            false,
            false,
            "discuss",
        ));
        assert!(
            sonnet_low
                .windows(2)
                .any(|w| w == ["--model", "claude-sonnet-5-5"])
        );
        assert!(sonnet_low.windows(2).any(|w| w == ["--effort", "low"]));

        let opus_max = args_to_strings(&build_cli_invocation(
            CliProvider::Agy,
            "claude-opus-5-5",
            "max",
            ApprovalMode::ReadOnly,
            false,
            false,
            "discuss",
        ));
        assert!(
            opus_max
                .windows(2)
                .any(|w| w == ["--model", "claude-opus-5-5"])
        );
        assert!(opus_max.windows(2).any(|w| w == ["--effort", "high"]));

        let argon_suffixed = args_to_strings(&build_cli_invocation(
            CliProvider::Agy,
            "gemini-4-argon-low",
            "medium",
            ApprovalMode::ReadOnly,
            false,
            false,
            "discuss",
        ));
        assert!(
            argon_suffixed
                .windows(2)
                .any(|w| w == ["--model", "gemini-4-argon"])
        );
        assert!(
            argon_suffixed
                .windows(2)
                .any(|w| w == ["--effort", "medium"])
        );

        let neon_suffixed = args_to_strings(&build_cli_invocation(
            CliProvider::Agy,
            "gemini-4-neon-high",
            "extra",
            ApprovalMode::ReadOnly,
            false,
            false,
            "discuss",
        ));
        assert!(
            neon_suffixed
                .windows(2)
                .any(|w| w == ["--model", "gemini-4-neon"])
        );
        assert!(neon_suffixed.windows(2).any(|w| w == ["--effort", "xhigh"]));

        assert_eq!(
            normalize_agy_model_id("gpt-oss-120b-medium"),
            "gpt-oss-120b-medium"
        );
    }

    #[test]
    fn excluded_build_root_is_writable_root_only_for_bound_workspace_write_runs() -> TestResult {
        let existing_dir = crate::path_guard::TempIsolatedCwd::new("heterarchy-cmd-excl-")?;
        let existing_str = existing_dir.path().to_str().ok_or("utf8")?.to_owned();
        let roots = vec![existing_dir.path().to_path_buf()];

        let granted = |mode, bound, roots_slice: &[PathBuf]| {
            args_to_strings(&excluded_build_root_add_dir_args(mode, bound, roots_slice))
        };
        assert_eq!(
            granted(ApprovalMode::WorkspaceWrite, true, &roots),
            vec!["--add-dir".to_owned(), existing_str.clone()]
        );
        assert!(granted(ApprovalMode::WorkspaceWrite, true, &[]).is_empty());
        assert!(granted(ApprovalMode::WorkspaceWrite, false, &roots).is_empty());
        assert!(granted(ApprovalMode::ReadOnly, true, &roots).is_empty());
        assert!(granted(ApprovalMode::FullAccess, true, &roots).is_empty());

        let has_add_dir =
            |args: &[String], target: &str| args.windows(2).any(|w| w == ["--add-dir", target]);
        let missing_root = Path::new("/Volumes/ExternalSSD/NonExistentRustBuild");
        for (provider, model) in [
            (CliProvider::Codex, "gpt-6.2-astra"),
            (CliProvider::Agy, "claude-sonnet-5-5"),
        ] {
            let bound_ww = args_to_strings(&build_cli_invocation_with_images_and_excluded(
                provider,
                model,
                "high",
                ApprovalMode::WorkspaceWrite,
                false,
                true,
                None,
                &[],
                Some(existing_dir.path()),
                "edit",
            ));
            assert!(has_add_dir(&bound_ww, &existing_str));

            let bound_ww_missing = args_to_strings(&build_cli_invocation_with_images_and_excluded(
                provider,
                model,
                "high",
                ApprovalMode::WorkspaceWrite,
                false,
                true,
                None,
                &[],
                Some(missing_root),
                "edit",
            ));
            assert!(!has_add_dir(
                &bound_ww_missing,
                "/Volumes/ExternalSSD/NonExistentRustBuild"
            ));

            let unbound_ww = args_to_strings(&build_cli_invocation_with_images_and_excluded(
                provider,
                model,
                "high",
                ApprovalMode::WorkspaceWrite,
                false,
                false,
                None,
                &[],
                Some(existing_dir.path()),
                "edit",
            ));
            assert!(!has_add_dir(&unbound_ww, &existing_str));

            let bound_ro = args_to_strings(&build_cli_invocation_with_images_and_excluded(
                provider,
                model,
                "high",
                ApprovalMode::ReadOnly,
                false,
                true,
                None,
                &[],
                Some(existing_dir.path()),
                "read",
            ));
            assert!(!has_add_dir(&bound_ro, &existing_str));

            let bound_fa = args_to_strings(&build_cli_invocation_with_images_and_excluded(
                provider,
                model,
                "high",
                ApprovalMode::FullAccess,
                false,
                true,
                None,
                &[],
                Some(existing_dir.path()),
                "run",
            ));
            assert!(!has_add_dir(&bound_fa, &existing_str));
        }
        Ok(())
    }

    #[test]
    fn agy_argv_emits_bounded_print_timeout_when_budget_allows() {
        let timed = args_to_strings(&build_cli_invocation_with_timeout(
            CliProvider::Agy,
            "gemini-4-carbon",
            "high",
            ApprovalMode::ReadOnly,
            false,
            true,
            Some(600_000),
            "bounded",
        ));
        assert!(timed.contains(&"--print-timeout=595000ms".to_owned()));

        let short_timed = args_to_strings(&build_cli_invocation_with_timeout(
            CliProvider::Agy,
            "gemini-4-carbon",
            "high",
            ApprovalMode::ReadOnly,
            false,
            true,
            Some(500),
            "short",
        ));
        assert!(
            !short_timed
                .iter()
                .any(|arg| arg.starts_with("--print-timeout="))
        );
    }

    #[test]
    fn scrubbed_env_sanitizes_excluded_tmpdir_path_and_drops_unallowlisted_vars() {
        let host = [
            ("HOME", "/Users/tester"),
            ("LANG", "en_US.UTF-8"),
            (
                "HETERARCHY_EXCLUDED_BUILD_ROOT",
                "/Volumes/ExternalSSD/RustBuild",
            ),
            (
                "HETERARCHY_RUST_BUILD_ROOT",
                "/Volumes/SecondarySSD/RustBuild",
            ),
            (
                "PATH",
                "/Volumes/ExternalSSD/RustBuild/bin:/Volumes/SecondarySSD/RustBuild/bin:/Volumes/RuntimeExcluded/bin:/usr/bin:/bin",
            ),
            ("TMPDIR", "/Volumes/ExternalSSD/RustBuild/tmp"),
            ("AWS_SECRET_ACCESS_KEY", "do-not-leak"),
            ("CARGO_TARGET_DIR", "/Volumes/ExternalSSD/RustBuild/runner"),
        ];
        let ctx = ValidatedEnvContext {
            workspace_id: Some("ws-1".to_owned()),
            dag_run_id: Some("run-1".to_owned()),
            dag_member_id: Some("member-1".to_owned()),
            orchestration_backend_addr: None,
            bearer_file: None,
        };
        let env = build_scrubbed_env_from_with_excluded(
            host,
            &ctx,
            None,
            None,
            Some(Path::new("/Volumes/RuntimeExcluded")),
        );
        assert_eq!(env.get("TMPDIR").and_then(|v| v.to_str()), Some("/tmp"));
        assert_eq!(
            env.get("PATH").and_then(|v| v.to_str()),
            Some("/usr/bin:/bin")
        );
        assert_eq!(
            env.get("HETERARCHY_WORKSPACE_ID").and_then(|v| v.to_str()),
            Some("ws-1")
        );
        assert_eq!(
            env.get("HETERARCHY_DAG_RUN_ID").and_then(|v| v.to_str()),
            Some("run-1")
        );
        assert_eq!(
            env.get("HETERARCHY_DAG_MEMBER_ID").and_then(|v| v.to_str()),
            Some("member-1")
        );
        assert_eq!(env.get("USER").and_then(|v| v.to_str()), Some("tester"));
        assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!env.contains_key("CARGO_TARGET_DIR"));
        assert!(!env.contains_key("HETERARCHY_EXCLUDED_BUILD_ROOT"));
        assert!(!env.contains_key("HETERARCHY_RUST_BUILD_ROOT"));

        let env_explicit_user = build_scrubbed_env_from_with_excluded(
            [
                ("HOME", "/Users/tester"),
                ("USER", "custom-user"),
                ("LOGNAME", "custom-logname"),
                ("ANTHROPIC_API_KEY", "sk-do-not-leak"),
            ],
            &ValidatedEnvContext::default(),
            None,
            None,
            None,
        );
        assert_eq!(
            env_explicit_user.get("USER").and_then(|v| v.to_str()),
            Some("custom-user")
        );
        assert_eq!(
            env_explicit_user.get("LOGNAME").and_then(|v| v.to_str()),
            Some("custom-logname")
        );
        assert!(!env_explicit_user.contains_key("ANTHROPIC_API_KEY"));
    }

    #[test]
    fn cli_invocation_with_images_formats_codex_flags_and_agy_sandbox_add_dir_header() -> TestResult
    {
        let images = vec![
            PathBuf::from("/tmp/media/one.png"),
            PathBuf::from("/tmp/media/two.webp"),
        ];

        let codex = args_to_strings(&build_cli_invocation_with_images(
            CliProvider::Codex,
            "gpt-6.2-astra",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            None,
            &images,
            "explain both",
        ));
        let sep_idx = codex
            .iter()
            .position(|a| a == "--")
            .ok_or("missing codex -- separator")?;
        let first_img_idx = codex
            .windows(2)
            .position(|w| w == ["-i", "/tmp/media/one.png"])
            .ok_or("missing first -i image flag")?;
        let second_img_idx = codex
            .windows(2)
            .position(|w| w == ["-i", "/tmp/media/two.webp"])
            .ok_or("missing second -i image flag")?;
        assert!(first_img_idx < second_img_idx && second_img_idx < sep_idx);
        assert_eq!(
            codex.get(sep_idx + 1).map(String::as_str),
            Some("explain both")
        );

        let agy = args_to_strings(&build_cli_invocation_with_images(
            CliProvider::Agy,
            "gemini-4-hydrogen",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            None,
            &images,
            "explain both",
        ));
        assert!(!agy.contains(&"plan".to_owned()));
        assert!(agy.contains(&"--sandbox".to_owned()));
        assert!(agy.contains(&"--settings".to_owned()));
        let add_dir_count = agy
            .windows(2)
            .filter(|w| *w == ["--add-dir", "/tmp/media"])
            .count();
        assert_eq!(add_dir_count, 1);
        let expected_print = "--print=[ATTACHED_IMAGES]\nThe user attached local image file(s). Inspect each image path directly with read_file before answering:\n- /tmp/media/one.png\n- /tmp/media/two.webp\n\nexplain both";
        assert_eq!(agy.last().map(String::as_str), Some(expected_print));
        Ok(())
    }

    #[test]
    fn launch_command_keeps_argv_at_exact_stdin_threshold_for_all_providers() {
        let boundary_prompt = "b".repeat(STDIN_PROMPT_THRESHOLD_BYTES);
        for (provider, model) in [
            (CliProvider::Codex, "gpt-6.2-astra"),
            (CliProvider::Claude, "claude-sonnet-5-5"),
            (CliProvider::Agy, "gemini-4-hydrogen"),
        ] {
            let launch = build_cli_launch_command(
                provider,
                model,
                "high",
                ApprovalMode::ReadOnly,
                false,
                false,
                None,
                &[],
                None,
                &boundary_prompt,
            );
            let inline = build_cli_invocation_with_images_and_excluded(
                provider,
                model,
                "high",
                ApprovalMode::ReadOnly,
                false,
                false,
                None,
                &[],
                None,
                &boundary_prompt,
            );
            assert!(
                launch.stdin_payload.is_none(),
                "{provider} should stay on argv at exact threshold"
            );
            assert_eq!(launch.argv, inline);
        }
    }

    fn assert_codex_stdin_switch(
        large_prompt: &str,
        sentinel: &str,
        images: &[PathBuf],
    ) -> TestResult {
        let codex_plain = build_cli_launch_command(
            CliProvider::Codex,
            "gpt-6.2-astra",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            None,
            &[],
            None,
            large_prompt,
        );
        let codex_plain_argv = args_to_strings(&codex_plain.argv);
        assert_eq!(codex_plain_argv.last().map(String::as_str), Some("-"));
        assert!(!codex_plain_argv.iter().any(|arg| arg == "--"));
        assert!(!codex_plain_argv.iter().any(|arg| arg.contains(sentinel)));
        let codex_plain_stdin =
            String::from_utf8(codex_plain.stdin_payload.ok_or("codex stdin missing")?)?;
        assert_eq!(codex_plain_stdin, large_prompt);
        assert!(codex_plain_stdin.ends_with(sentinel));

        let codex_img = build_cli_launch_command(
            CliProvider::Codex,
            "gpt-6.2-astra",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            None,
            images,
            None,
            large_prompt,
        );
        let codex_img_argv = args_to_strings(&codex_img.argv);
        assert!(
            codex_img_argv
                .windows(2)
                .any(|w| w == ["-i", "/tmp/media/diagram.png"])
        );
        assert_eq!(codex_img_argv.last().map(String::as_str), Some("-"));
        let codex_img_stdin =
            String::from_utf8(codex_img.stdin_payload.ok_or("codex img stdin missing")?)?;
        assert!(codex_img_stdin.starts_with("[ATTACHED_IMAGES]\n"));
        assert!(codex_img_stdin.contains("with Read before answering:"));
        assert!(codex_img_stdin.contains("- /tmp/media/diagram.png\n"));
        assert!(codex_img_stdin.ends_with(sentinel));
        Ok(())
    }

    #[test]
    fn launch_command_switches_to_stdin_above_64kib_across_all_providers() -> TestResult {
        let sentinel = "line1 \"quoted\"\n토론-SENTINEL-END-64K";
        let pad_len = STDIN_PROMPT_THRESHOLD_BYTES + 1 - sentinel.len();
        let large_prompt = format!("{}{sentinel}", "p".repeat(pad_len));
        assert_eq!(large_prompt.len(), STDIN_PROMPT_THRESHOLD_BYTES + 1);
        let images = vec![PathBuf::from("/tmp/media/diagram.png")];

        assert_codex_stdin_switch(&large_prompt, sentinel, &images)?;

        // Claude: keeps `-p`, omits trailing `-- <prompt>`, streams formatted prompt over stdin.
        let claude = build_cli_launch_command(
            CliProvider::Claude,
            "claude-sonnet-5-5",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            None,
            &images,
            None,
            &large_prompt,
        );
        let claude_argv = args_to_strings(&claude.argv);
        assert_eq!(claude_argv.first().map(String::as_str), Some("-p"));
        assert!(!claude_argv.iter().any(|arg| arg == "--"));
        assert!(!claude_argv.iter().any(|arg| arg.contains(sentinel)));
        let claude_stdin = String::from_utf8(claude.stdin_payload.ok_or("claude stdin missing")?)?;
        assert!(claude_stdin.starts_with("[ATTACHED_IMAGES]\n"));
        assert!(claude_stdin.contains("with Read before answering:"));
        assert!(claude_stdin.ends_with(sentinel));

        // Agy: omits `--print=...`, appends `--input-format stream-json`, emits single NDJSON user line.
        let agy = build_cli_launch_command(
            CliProvider::Agy,
            "gemini-4-hydrogen",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            Some(120_000),
            &images,
            None,
            &large_prompt,
        );
        let agy_argv = args_to_strings(&agy.argv);
        assert!(
            agy_argv
                .windows(2)
                .any(|w| w == ["--output-format", "stream-json"])
        );
        assert!(
            agy_argv
                .windows(2)
                .any(|w| w == ["--input-format", "stream-json"])
        );
        assert!(!agy_argv.iter().any(|arg| arg.starts_with("--print=")));
        assert!(agy_argv.contains(&"--print-timeout=115000ms".to_owned()));
        let agy_stdin_raw = agy.stdin_payload.ok_or("agy stdin missing")?;
        assert_eq!(agy_stdin_raw.last(), Some(&b'\n'));
        let agy_line = std::str::from_utf8(&agy_stdin_raw[..agy_stdin_raw.len() - 1])?;
        assert!(
            !agy_line.contains('\n'),
            "agy stream-json input must be a single NDJSON line"
        );
        let parsed: serde_json::Value = serde_json::from_str(agy_line)?;
        assert_eq!(parsed["event"].as_str(), Some("user"));
        let decoded_content = parsed["message"]["content"]
            .as_str()
            .ok_or("missing agy message.content")?;
        assert!(decoded_content.starts_with("[ATTACHED_IMAGES]\n"));
        assert!(decoded_content.contains("with read_file before answering:"));
        assert!(decoded_content.ends_with(sentinel));
        Ok(())
    }

    #[test]
    fn r5_catalog_policy_ssot_governs_effect_clamping_and_overrides_builtin_agy_cap() {
        let policy = ModelCatalogPolicy {
            catalog_version: Some("2026.12.5".to_owned()),
            retired_model_ids: Vec::new(),
            models: vec![
                CatalogModelPolicyEntry {
                    id: "gemini-4-carbon".to_owned(),
                    provider: Some(CliProvider::Agy),
                    effects: vec![
                        "low".to_owned(),
                        "medium".to_owned(),
                        "high".to_owned(),
                        "xhigh".to_owned(),
                    ],
                    max_effect: None,
                    default_effect: Some("high".to_owned()),
                },
                CatalogModelPolicyEntry {
                    id: "gemini-5-nova".to_owned(),
                    provider: Some(CliProvider::Agy),
                    effects: vec!["low".to_owned(), "medium".to_owned()],
                    max_effect: Some("medium".to_owned()),
                    default_effect: Some("medium".to_owned()),
                },
            ],
        };
        // With SSOT policy pushed, built-in agy high-cap no longer overrides policy-allowed xhigh.
        assert_eq!(
            normalize_reasoning_effect_with_policy(
                CliProvider::Agy,
                "gemini-4-carbon",
                "xhigh",
                Some(&policy)
            ),
            "xhigh"
        );
        // Custom future model family strips baked suffix and clamps high -> medium per SSOT.
        assert_eq!(
            normalize_agy_model_id_with_policy("agy/gemini-5-nova-high", Some(&policy)),
            "gemini-5-nova"
        );
        assert_eq!(
            normalize_reasoning_effect_with_policy(
                CliProvider::Agy,
                "agy/gemini-5-nova",
                "xhigh",
                Some(&policy)
            ),
            "medium"
        );
        // Without policy snapshot, built-in fallback still caps gemini-4-carbon at high.
        assert_eq!(
            normalize_reasoning_effect_with_policy(
                CliProvider::Agy,
                "gemini-4-carbon",
                "xhigh",
                None
            ),
            "high"
        );
    }

    #[test]
    fn r5_output_json_schema_and_r1_warm_argv_bind_native_cli_protocols() {
        let schema = serde_json::json!({"type": "object", "required": ["ok"]});
        let schema_path = Path::new("/tmp/test-schema.json");
        let opts = CliLaunchOptions {
            catalog_policy: None,
            output_schema_file: Some(schema_path),
            output_json_schema: Some(&schema),
            resume_provider_session_id: Some("sess-42"),
            ..CliLaunchOptions::default()
        };

        // Cold one-shot schema flags across all 3 CLIs.
        let codex = build_cli_launch_command_with_options(
            CliProvider::Codex,
            "gpt-6.2-astra",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            None,
            &[],
            None,
            &CliLaunchOptions {
                output_schema_file: Some(schema_path),
                ..CliLaunchOptions::default()
            },
            "emit json",
        );
        let codex_args = args_to_strings(&codex.argv);
        assert!(
            codex_args
                .windows(2)
                .any(|w| w == ["--output-schema", "/tmp/test-schema.json"])
        );

        let claude = build_cli_launch_command_with_options(
            CliProvider::Claude,
            "claude-sonnet-5-5",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            None,
            &[],
            None,
            &opts,
            "emit json",
        );
        let claude_args = args_to_strings(&claude.argv);
        assert!(claude_args.iter().any(|a| a == "--json-schema"));
        assert!(claude_args.windows(2).any(|w| w == ["--resume", "sess-42"]));
        assert!(!claude_args.iter().any(|a| a == "--no-session-persistence"));

        // Warm persistent argv for all 3 CLIs.
        let codex_warm = args_to_strings(&build_warm_cli_argv(
            CliProvider::Codex,
            "gpt-6.2-astra",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            &[],
            None,
            &CliLaunchOptions::default(),
        ));
        assert_eq!(&codex_warm[..3], &["app-server", "--listen", "stdio://"]);

        let agy_warm = args_to_strings(&build_warm_cli_argv(
            CliProvider::Agy,
            "gemini-4-hydrogen",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            &[],
            None,
            &opts,
        ));
        assert!(
            agy_warm
                .windows(2)
                .any(|w| w == ["--input-format", "stream-json"])
        );
        assert!(agy_warm.windows(2).any(|w| w == ["--resume", "sess-42"]));
        assert!(!agy_warm.iter().any(|a| a.starts_with("--print-timeout")));

        let claude_warm = args_to_strings(&build_warm_cli_argv(
            CliProvider::Claude,
            "claude-sonnet-5-5",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            &[],
            None,
            &opts,
        ));
        assert!(
            claude_warm
                .windows(2)
                .any(|w| w == ["--input-format", "stream-json"])
        );
        assert!(!claude_warm.iter().any(|a| a == "--no-session-persistence"));
    }

    #[test]
    fn codex_resume_pins_explicit_sandbox_mode_confinement() {
        let codex_resume_ro = build_cli_launch_command_with_options(
            CliProvider::Codex,
            "gpt-6.2-astra",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            None,
            &[],
            None,
            &CliLaunchOptions {
                resume_provider_session_id: Some("thread-resume-1"),
                ..CliLaunchOptions::default()
            },
            "continue",
        );
        let ro_args = args_to_strings(&codex_resume_ro.argv);
        assert_eq!(&ro_args[..2], &["exec", "resume"]);
        assert!(
            ro_args
                .windows(2)
                .any(|w| w == ["-c", "sandbox_mode=\"read-only\""])
        );

        let codex_resume_ww = build_cli_launch_command_with_options(
            CliProvider::Codex,
            "gpt-6.2-astra",
            "high",
            ApprovalMode::WorkspaceWrite,
            false,
            true,
            None,
            &[],
            None,
            &CliLaunchOptions {
                resume_provider_session_id: Some("thread-resume-2"),
                ..CliLaunchOptions::default()
            },
            "continue",
        );
        let ww_args = args_to_strings(&codex_resume_ww.argv);
        assert!(
            ww_args
                .windows(2)
                .any(|w| w == ["-c", "sandbox_mode=\"workspace-write\""])
        );
        assert!(
            ww_args
                .windows(2)
                .any(|w| w == ["-c", "approval_policy=\"never\""])
        );
    }

    fn sample_r2_mounted_servers() -> Vec<MountedMcpServer> {
        vec![
            MountedMcpServer {
                server_id: "alexandria".to_owned(),
                url: "http://127.0.0.1:8800/v1/mcp/bridge/alexandria".to_owned(),
                access_class: crate::types::McpAccessClass::ReadOnly,
                uses_bridge_auth: true,
                config_fingerprint: "fp-alex".to_owned(),
                read_tool_pins: vec![
                    crate::types::MountedMcpReadToolPin {
                        tool_name: "scope-probe-ro/read_scope".to_owned(),
                        input_schema_hash: "a".repeat(64),
                    },
                    crate::types::MountedMcpReadToolPin {
                        tool_name: "scope.probe\"ro/read_scope".to_owned(),
                        input_schema_hash: "b".repeat(64),
                    },
                ],
            },
            MountedMcpServer {
                server_id: "docs_http".to_owned(),
                url: "https://mcp.example.com/rpc".to_owned(),
                access_class: crate::types::McpAccessClass::ReadOnly,
                uses_bridge_auth: false,
                config_fingerprint: "fp-docs".to_owned(),
                read_tool_pins: Vec::new(),
            },
        ]
    }

    fn assert_r2_codex_mcp_flags(opts: &CliLaunchOptions<'_>) {
        let codex_args = args_to_strings(
            &build_cli_launch_command_with_options(
                CliProvider::Codex,
                "gpt-6.2-astra",
                "high",
                ApprovalMode::ReadOnly,
                false,
                false,
                None,
                &[],
                None,
                opts,
                "search",
            )
            .argv,
        );
        assert!(codex_args.windows(2).any(|w| w == ["-c", "mcp_servers={}"]));
        assert!(codex_args.windows(2).any(|w| {
            w == [
                "-c",
                "mcp_servers.alexandria.url=\"http://127.0.0.1:8800/v1/mcp/bridge/alexandria\"",
            ]
        }));
        assert!(codex_args.windows(2).any(|w| {
            w == [
                "-c",
                "mcp_servers.alexandria.bearer_token_env_var=\"HETERARCHY_MCP_BRIDGE_TOKEN\"",
            ]
        }));
        assert!(codex_args.windows(2).any(|w| {
w == [
"-c",
                "mcp_servers.alexandria.tools={\"scope-probe-ro/read_scope\"={approval_mode=\"approve\"},\"scope.probe\\\"ro/read_scope\"={approval_mode=\"approve\"}}",
]
}));
        assert!(codex_args.windows(2).any(|w| {
            w == [
                "-c",
                "mcp_servers.docs_http.url=\"https://mcp.example.com/rpc\"",
            ]
        }));
        assert!(!codex_args.iter().any(|arg| arg.contains("docs_http.tools")));
        assert!(
            !codex_args
                .iter()
                .any(|a| a.contains("docs_http.bearer_token_env_var"))
        );
        let codex_warm = args_to_strings(&build_warm_cli_argv(
            CliProvider::Codex,
            "gpt-6.2-astra",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            &[],
            None,
            opts,
        ));
        assert!(codex_warm.windows(2).any(|w| {
            w == [
                "-c",
                "mcp_servers.alexandria.bearer_token_env_var=\"HETERARCHY_MCP_BRIDGE_TOKEN\"",
            ]
        }));
        assert!(codex_warm.windows(2).any(|w| {
w == [
"-c",
                "mcp_servers.alexandria.tools={\"scope-probe-ro/read_scope\"={approval_mode=\"approve\"},\"scope.probe\\\"ro/read_scope\"={approval_mode=\"approve\"}}",
]
}));
    }

    fn assert_r2_agy_mcp_flags(opts: &CliLaunchOptions<'_>, mounted: &[MountedMcpServer]) {
        // AGY: prepends --gemini_dir <isolated_dir> at argv[0..2], uses --settings <file>,
        // avoids --mode plan in ReadOnly, emits mcp(<id>/*), omits mcp(*) from deny when
        // mounted servers are present, and serializes MCP URLs/headers only in mcp_config.json.
        let agy_args = args_to_strings(
            &build_cli_launch_command_with_options(
                CliProvider::Agy,
                "gemini-4-hydrogen",
                "high",
                ApprovalMode::ReadOnly,
                false,
                false,
                None,
                &[],
                None,
                opts,
                "search",
            )
            .argv,
        );
        assert_eq!(
            &agy_args[..2],
            ["--gemini_dir", "/tmp/runner-agy-gemini-test"]
        );
        assert!(!agy_args.iter().any(|a| a.contains("cap-tok-123")));
        assert!(!agy_args.windows(2).any(|w| w == ["--mode", "plan"]));
        assert!(
            agy_args
                .windows(2)
                .any(|w| w == ["--settings", "/tmp/runner-mcp-test.json"])
        );
        let agy_warm_args = args_to_strings(&build_warm_cli_argv(
            CliProvider::Agy,
            "gemini-4-hydrogen",
            "high",
            ApprovalMode::ReadOnly,
            false,
            false,
            &[],
            None,
            opts,
        ));
        assert_eq!(
            &agy_warm_args[..2],
            ["--gemini_dir", "/tmp/runner-agy-gemini-test"]
        );
        let agy_mcp_json = build_agy_mcp_config_json(mounted, Some("cap-tok-123"));
        assert_eq!(
            agy_mcp_json["mcpServers"]["alexandria"]["url"],
            "http://127.0.0.1:8800/v1/mcp/bridge/alexandria"
        );
        assert_eq!(
            agy_mcp_json["mcpServers"]["alexandria"]["headers"]["Authorization"],
            "Bearer cap-tok-123"
        );
        assert!(
            agy_mcp_json["mcpServers"]["alexandria"]
                .get("type")
                .is_none()
        );
        assert_eq!(
            agy_mcp_json["mcpServers"]["docs_http"]["url"],
            "https://mcp.example.com/rpc"
        );
        assert!(
            agy_mcp_json["mcpServers"]["docs_http"]
                .get("headers")
                .is_none()
        );
        assert_eq!(
            build_agy_mcp_config_json(&[], Some("cap-tok-123")),
            serde_json::json!({"mcpServers": {}})
        );
        let agy_json = build_agy_settings_json(ApprovalMode::ReadOnly, false, false, &[], mounted);
        let allow: Vec<&str> = agy_json["permissions"]["allow"]
            .as_array()
            .map(|items| items.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_default();
        let deny: Vec<&str> = agy_json["permissions"]["deny"]
            .as_array()
            .map(|items| items.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_default();
        assert!(allow.contains(&"mcp(alexandria/*)") && allow.contains(&"mcp(docs_http/*)"));
        assert!(!deny.contains(&"mcp(*)") && deny.contains(&"write_file(*)"));
        assert!(agy_json.get("mcpServers").is_none());

        // When no MCP servers are mounted, AGY keeps explicit mcp(*) deny across approval modes.
        for mode in [
            ApprovalMode::ReadOnly,
            ApprovalMode::WorkspaceWrite,
            ApprovalMode::FullAccess,
        ] {
            let unmounted = build_agy_settings_json(mode, false, false, &[], &[]);
            let unmounted_deny: Vec<&str> = unmounted["permissions"]["deny"]
                .as_array()
                .map(|items| items.iter().filter_map(serde_json::Value::as_str).collect())
                .unwrap_or_default();
            assert!(unmounted_deny.contains(&"mcp(*)"));
            assert!(unmounted.get("mcpServers").is_none());
        }
    }

    #[test]
    fn r2_headless_mcp_flags_isolate_codex_claude_and_agy_without_leaking_tokens() {
        let mounted = sample_r2_mounted_servers();
        let cfg_file = Path::new("/tmp/runner-mcp-test.json");
        let agy_gemini_dir = Path::new("/tmp/runner-agy-gemini-test");
        let opts = CliLaunchOptions {
            mounted_mcp_servers: &mounted,
            mcp_config_file: Some(cfg_file),
            agy_gemini_dir: Some(agy_gemini_dir),
            ..CliLaunchOptions::default()
        };
        assert_r2_codex_mcp_flags(&opts);

        // Claude: omits --safe-mode when mounted, enforces --strict-mcp-config + mcp__<id>__*.
        let claude_args = args_to_strings(
            &build_cli_launch_command_with_options(
                CliProvider::Claude,
                "claude-sonnet-4-6",
                "high",
                ApprovalMode::ReadOnly,
                false,
                false,
                None,
                &[],
                None,
                &opts,
                "search",
            )
            .argv,
        );
        assert!(!claude_args.iter().any(|a| a == "--safe-mode"));
        assert!(claude_args.iter().any(|a| a == "--strict-mcp-config"));
        assert!(
            claude_args
                .windows(2)
                .any(|w| w == ["--mcp-config", "/tmp/runner-mcp-test.json"])
        );
        assert!(claude_args.windows(2).any(|w| {
            w[0] == "--allowedTools"
                && w[1].contains("mcp__alexandria__*")
                && w[1].contains("mcp__docs_http__*")
        }));
        let claude_json = build_claude_mcp_config_json(&mounted, Some("cap-tok-123"));
        assert_eq!(
            claude_json["mcpServers"]["alexandria"]["headers"]["Authorization"],
            "Bearer cap-tok-123"
        );
        assert!(
            claude_json["mcpServers"]["docs_http"]
                .get("headers")
                .is_none()
        );

        assert_r2_agy_mcp_flags(&opts, &mounted);
    }
}
