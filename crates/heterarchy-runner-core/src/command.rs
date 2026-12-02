//! Deterministic `codex` and `agy` CLI `argv` synthesis, reasoning tier
//! normalization, permission/sandbox flag construction, and host environment scrubbing.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::path_guard::{
    DEFAULT_SAFE_SEARCH_PATH, active_excluded_build_roots, active_excluded_build_roots_from_pairs,
    is_allowed_tmpdir_with_roots, scrub_search_path_with_roots,
};
use crate::types::{
    ApprovalMode, CliProvider, EXCLUDED_BUILD_ROOT_ENV, RUST_BUILD_ROOT_ENV, ValidatedEnvContext,
};

/// Host environment variable allowlist retained after `env_clear()`.
pub const ALLOWLISTED_HOST_ENV_KEYS: [&str; 4] = ["HOME", "LANG", "PATH", "TMPDIR"];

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

// `mcp(*)` must be an explicit deny: an absent rule falls back to "ask", which
// headless `agy` auto-denies by ending the turn with no output. Built-in tools
// such as the browser subagent's DevTools tools are MCP-class even with an
// empty `mcp_config.json`.
const AGY_READ_ONLY_DENY_RULES: [&str; 5] = [
    "write_file(*)",
    "download_url(*)",
    "execute_url(*)",
    "unsandboxed(*)",
    "mcp(*)",
];

const AGY_WORKSPACE_WRITE_ALLOW_RULES: [&str; 1] = ["command(*)"];

const AGY_WORKSPACE_WRITE_DENY_RULES: [&str; 2] = ["download_url(*)", "execute_url(*)"];

#[derive(Serialize)]
struct AgySettings<'a> {
    permissions: AgyPermissions<'a>,
}

#[derive(Serialize)]
struct AgyPermissions<'a> {
    allow: Vec<&'static str>,
    deny: &'a [&'static str],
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

/// Canonicalize effort-suffixed Antigravity (`agy`) model IDs into the base
/// model ID required when `--effort <tier>` is passed alongside `--model`.
#[must_use]
pub fn normalize_agy_model_id(model_id: &str) -> String {
    let trimmed = model_id.trim();
    let lowered = trimmed.to_ascii_lowercase();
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
    trimmed.to_owned()
}

/// Normalize reasoning effect labels (`extra` / `ultra` / `max` / `xhigh`) for
/// the target CLI/model.
#[must_use]
pub fn normalize_reasoning_effect(provider: CliProvider, model_id: &str, effect: &str) -> String {
    match provider {
        CliProvider::Codex => {
            if effect.eq_ignore_ascii_case("extra") || effect.eq_ignore_ascii_case("ultra") {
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
                if agy_model_supports_xhigh(&canonical_model) {
                    "xhigh".to_owned()
                } else {
                    "high".to_owned()
                }
            } else {
                effect.to_owned()
            }
        }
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

fn agy_model_supports_xhigh(model_id: &str) -> bool {
    let normalized = model_id.to_ascii_lowercase();
    ["gemini-4-hydrogen", "gemini-4-neon"].iter().any(|family| {
        normalized == *family
            || normalized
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
    match provider {
        CliProvider::Codex => build_codex_argv(
            model_id,
            &reasoning,
            approval_mode,
            enable_web_search,
            has_workspace_cwd,
            image_paths,
            &existing_roots,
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
                prompt,
            )
        }
    }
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
    prompt: &str,
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("exec"),
        OsString::from("--json"),
        OsString::from("--skip-git-repo-check"),
        OsString::from("--ephemeral"),
        OsString::from("-m"),
        OsString::from(model_id),
        OsString::from("-c"),
        OsString::from(format!("model_reasoning_effort={reasoning_effect:?}")),
    ];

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

    let web_search_cfg = if enable_web_search {
        "web_search=\"live\""
    } else {
        "web_search=\"disabled\""
    };

    match approval_mode {
        ApprovalMode::FullAccess => {
            args.push(OsString::from("--dangerously-bypass-approvals-and-sandbox"));
            args.push(OsString::from("-s"));
            args.push(OsString::from("danger-full-access"));
            args.push(OsString::from("-c"));
            args.push(OsString::from(web_search_cfg));
        }
        ApprovalMode::WorkspaceWrite => {
            // `--approve-for-me` implies the `workspace-write` sandbox internally
            // and conflicts with an explicit `-s` / `--sandbox` flag in codex-cli.
            args.push(OsString::from("--approve-for-me"));
            args.extend(excluded_build_root_add_dir_args(
                approval_mode,
                has_workspace_cwd,
                existing_excluded_roots,
            ));
            args.push(OsString::from("-c"));
            args.push(OsString::from(web_search_cfg));
        }
        ApprovalMode::ReadOnly => {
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
            args.push(OsString::from("-c"));
            args.push(OsString::from(web_search_cfg));
            args.push(OsString::from("-s"));
            args.push(OsString::from("read-only"));
        }
    }

    for image_path in image_paths {
        args.push(OsString::from("-i"));
        args.push(image_path.as_os_str().to_os_string());
    }

    // Place `--` before prompt so leading `-` in prompt cannot be parsed as a flag.
    args.push(OsString::from("--"));
    args.push(OsString::from(prompt));
    args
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
fn build_agy_argv(
    model_id: &str,
    reasoning_effect: &str,
    approval_mode: ApprovalMode,
    enable_web_search: bool,
    has_workspace_cwd: bool,
    timeout_ms: Option<u64>,
    image_paths: &[PathBuf],
    existing_excluded_roots: &[PathBuf],
    prompt: &str,
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("--output-format"),
        OsString::from("stream-json"),
        OsString::from("--disable-slash-commands"),
        OsString::from("--model"),
        OsString::from(model_id),
        OsString::from("--effort"),
        OsString::from(reasoning_effect),
    ];

    if let Some(agy_timeout_ms) = compute_agy_print_timeout_ms(timeout_ms) {
        args.push(OsString::from(format!(
            "--print-timeout={agy_timeout_ms}ms"
        )));
    }

    match approval_mode {
        ApprovalMode::FullAccess => {
            args.push(OsString::from("--dangerously-skip-permissions"));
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
            let settings = AgySettings {
                permissions: AgyPermissions {
                    allow: AGY_WORKSPACE_WRITE_ALLOW_RULES.to_vec(),
                    deny: &AGY_WORKSPACE_WRITE_DENY_RULES,
                },
            };
            let settings_json = serde_json::to_string(&settings)
                .unwrap_or_else(|_| "{\"permissions\":{\"allow\":[],\"deny\":[]}}".to_owned());
            args.push(OsString::from("--settings"));
            args.push(OsString::from(settings_json));
        }
        ApprovalMode::ReadOnly => {
            if !has_workspace_cwd && !enable_web_search && image_paths.is_empty() {
                args.push(OsString::from("--mode"));
                args.push(OsString::from("plan"));
                args.push(OsString::from("--sandbox"));
            } else {
                let mut allow = Vec::new();
                if has_workspace_cwd {
                    allow.extend_from_slice(&AGY_READ_ONLY_WORKSPACE_ALLOW_RULES);
                }
                if enable_web_search {
                    allow.push("read_url(*)");
                }
                let settings = AgySettings {
                    permissions: AgyPermissions {
                        deny: &AGY_READ_ONLY_DENY_RULES,
                        allow,
                    },
                };
                let settings_json = serde_json::to_string(&settings)
                    .unwrap_or_else(|_| "{\"permissions\":{\"deny\":[],\"allow\":[]}}".to_owned());
                args.push(OsString::from("--sandbox"));
                args.push(OsString::from("--settings"));
                args.push(OsString::from(settings_json));
            }
        }
    }

    let image_parent_dirs: BTreeSet<&Path> = image_paths
        .iter()
        .filter_map(|path| path.parent())
        .collect();
    for dir in image_parent_dirs {
        args.push(OsString::from("--add-dir"));
        args.push(dir.as_os_str().to_os_string());
    }

    let formatted_prompt = format_agy_prompt_with_images(prompt, image_paths);
    args.push(OsString::from(format!("--print={formatted_prompt}")));
    args
}

fn format_agy_prompt_with_images(prompt: &str, image_paths: &[PathBuf]) -> String {
    if image_paths.is_empty() {
        return prompt.to_owned();
    }
    let mut out = String::from(
        "[ATTACHED_IMAGES]\nThe user attached local image file(s). Inspect each image path directly with read_file before answering:\n",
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

/// Build the scrubbed child environment from ambient host variables.
#[must_use]
pub fn build_scrubbed_env(
    context: &ValidatedEnvContext,
    bound_workspace: Option<(&Path, &Path)>,
    home_override: Option<&Path>,
) -> BTreeMap<String, OsString> {
    build_scrubbed_env_from(std::env::vars_os(), context, bound_workspace, home_override)
}

/// Build the scrubbed child environment from an explicit host environment iterator.
#[must_use]
pub fn build_scrubbed_env_from<I, K, V>(
    host_env: I,
    context: &ValidatedEnvContext,
    bound_workspace: Option<(&Path, &Path)>,
    home_override: Option<&Path>,
) -> BTreeMap<String, OsString>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: Into<OsString>,
{
    build_scrubbed_env_from_with_excluded(host_env, context, bound_workspace, home_override, None)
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

    let effective_path = raw_search_path.as_deref().map_or_else(
        || OsString::from(DEFAULT_SAFE_SEARCH_PATH),
        |raw| scrub_search_path_with_roots(raw, bound_workspace, &excluded_roots),
    );
    env.insert("PATH".to_owned(), effective_path);
    env.insert(
        "TMPDIR".to_owned(),
        sanitized_tmpdir.unwrap_or_else(|| OsString::from("/tmp")),
    );

    if let Some(workspace_id) = &context.workspace_id {
        env.insert(
            "HETERARCHY_WORKSPACE_ID".to_owned(),
            OsString::from(workspace_id),
        );
    }
    if let Some(swarm_run_id) = &context.swarm_run_id {
        env.insert(
            "HETERARCHY_SWARM_RUN_ID".to_owned(),
            OsString::from(swarm_run_id),
        );
    }
    if let Some(swarm_member_id) = &context.swarm_member_id {
        env.insert(
            "HETERARCHY_SWARM_MEMBER_ID".to_owned(),
            OsString::from(swarm_member_id),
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

    env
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
            normalize_reasoning_effect(CliProvider::Codex, "gpt-6.2-astra", "ultra"),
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
        assert!(ww_deny.iter().any(|v| v == "download_url(*)"));
        assert!(ww_deny.iter().any(|v| v == "execute_url(*)"));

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
            swarm_run_id: Some("run-1".to_owned()),
            swarm_member_id: None,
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
            env.get("HETERARCHY_SWARM_RUN_ID").and_then(|v| v.to_str()),
            Some("run-1")
        );
        assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!env.contains_key("CARGO_TARGET_DIR"));
        assert!(!env.contains_key("HETERARCHY_EXCLUDED_BUILD_ROOT"));
        assert!(!env.contains_key("HETERARCHY_RUST_BUILD_ROOT"));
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
}
