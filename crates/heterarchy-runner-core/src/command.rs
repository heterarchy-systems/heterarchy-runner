//! Deterministic `codex`, `agy`, and `claude` CLI `argv` synthesis, reasoning
//! tier normalization, permission/sandbox flag construction, and host environment scrubbing.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::path_guard::{
    DEFAULT_SAFE_SEARCH_PATH, active_excluded_build_roots, active_excluded_build_roots_from_pairs,
    is_allowed_tmpdir_with_roots, scrub_search_path_with_roots,
};
use crate::types::{
    ApprovalMode, CliProvider, EXCLUDED_BUILD_ROOT_ENV, RUST_BUILD_ROOT_ENV,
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

#[derive(Serialize)]
struct AgyStreamInputEvent<'a> {
    event: &'static str,
    message: AgyStreamInputMessage<'a>,
}

#[derive(Serialize)]
struct AgyStreamInputMessage<'a> {
    content: &'a str,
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
    let trimmed = model_id.trim();
    let stripped = strip_ascii_prefix_ignore_case(trimmed, "agy/").unwrap_or(trimmed);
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
                if agy_model_caps_at_high(&canonical_model) {
                    "high".to_owned()
                } else {
                    "xhigh".to_owned()
                }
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
    let reasoning = normalize_reasoning_effect(provider, model_id, effect);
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
            prompt,
        ),
        CliProvider::Agy => {
            let canonical_model = normalize_agy_model_id(model_id);
            build_agy_launch_command(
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
                prompt,
            )
        }
    }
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

    append_deduped_image_add_dirs(&mut args, image_paths);
    args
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
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("-p"),
        OsString::from("--output-format"),
        OsString::from("stream-json"),
        OsString::from("--verbose"),
        OsString::from("--safe-mode"),
        OsString::from("--no-session-persistence"),
        OsString::from("--model"),
        OsString::from(model_id),
        OsString::from("--effort"),
        OsString::from(reasoning_effect),
    ];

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
            let allowed = if enable_web_search {
                "Read,Glob,Grep,Edit,Write,NotebookEdit,Bash,WebSearch,WebFetch"
            } else {
                "Read,Glob,Grep,Edit,Write,NotebookEdit,Bash"
            };
            args.push(OsString::from("--allowedTools"));
            args.push(OsString::from(allowed));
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
            if !tools_csv.is_empty() {
                args.push(OsString::from("--allowedTools"));
                args.push(OsString::from(&tools_csv));
            }
            if !enable_web_search {
                args.push(OsString::from("--disallowedTools"));
                args.push(OsString::from("WebSearch,WebFetch"));
            }
        }
    }

    append_deduped_image_add_dirs(&mut args, image_paths);
    args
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
}
