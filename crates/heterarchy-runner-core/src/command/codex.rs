//! Codex CLI cold (`exec`) and warm (`app-server`) argument synthesis.

use std::ffi::OsString;
use std::fmt::Write as _;

use super::policy::{excluded_build_root_add_dir_args, format_prompt_with_attached_images};
use super::{
    CliCommandSpec, CodexLaunchOptions, PreparedCliCommand, PromptDelivery, ResolvedLaunch,
    push_args,
};
use crate::types::{
    ApprovalMode, MCP_BRIDGE_TOKEN_ENV, MountedMcpServer, STDIN_PROMPT_THRESHOLD_BYTES,
};

/// Return Codex's wire `sandbox` mode string for `app-server` `thread/start`.
#[must_use]
pub(crate) const fn codex_sandbox_mode_str(approval_mode: ApprovalMode) -> &'static str {
    match approval_mode {
        ApprovalMode::ReadOnly => "read-only",
        ApprovalMode::WorkspaceWrite => "workspace-write",
        ApprovalMode::FullAccess => "danger-full-access",
    }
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
        push_args(args, ["-c", "features.shell_tool=false"]);
        push_args(args, ["-c", "features.unified_exec=false"]);
    }
    for config in [
        "agents.enabled=false",
        "features.multi_agent=false",
        "features.plugins=false",
    ] {
        push_args(args, ["-c", config]);
    }
}

pub(super) fn build_codex_warm_argv(
    spec: &CliCommandSpec<'_>,
    resolved: &ResolvedLaunch,
) -> Vec<OsString> {
    let mut args = Vec::new();
    push_args(&mut args, ["app-server", "--listen", "stdio://"]);
    append_codex_shared_config_args(&mut args, spec, resolved);
    push_args(
        &mut args,
        ["-c", codex_web_search_cfg(spec.enable_web_search)],
    );
    if spec.approval_mode == ApprovalMode::ReadOnly {
        append_codex_read_only_lockdown_args(&mut args, spec.has_workspace_cwd);
    }
    args
}

fn append_codex_shared_config_args(
    args: &mut Vec<OsString>,
    spec: &CliCommandSpec<'_>,
    resolved: &ResolvedLaunch,
) {
    let effort = format!("model_reasoning_effort={:?}", resolved.effect);
    push_args(args, ["-c", &effort]);
    // Bypass ambient local proxy compression and suppress desktop GUI/browser/app,
    // notify, hook, and MCP side effects while keeping `code_mode_host` available.
    for config in [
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
        push_args(args, ["-c", config]);
    }
    for server in spec.mounted_mcp_servers {
        append_codex_mounted_mcp_args(args, server);
    }
}

fn append_codex_mounted_mcp_args(args: &mut Vec<OsString>, server: &MountedMcpServer) {
    let server_id = &server.server_id;
    push_args(
        args,
        [
            "-c",
            &format!("mcp_servers.{server_id}.url={:?}", server.url),
        ],
    );
    if !server.uses_bridge_auth {
        return;
    }
    let token_var =
        format!("mcp_servers.{server_id}.bearer_token_env_var={MCP_BRIDGE_TOKEN_ENV:?}");
    push_args(args, ["-c", &token_var]);
    if !server.read_tool_pins.is_empty() && is_codex_bare_key(server_id) {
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
        let tools = format!("mcp_servers.{server_id}.tools={{{read_tool_table}}}");
        push_args(args, ["-c", &tools]);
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
                // Control characters all sit below U+00A0, so the short escape always fits.
                let _ = write!(&mut quoted, "\\u{:04X}", u32::from(control));
            }
            ordinary => quoted.push(ordinary),
        }
    }
    quoted.push('"');
    quoted
}

fn build_codex_base_args(
    spec: &CliCommandSpec<'_>,
    options: &CodexLaunchOptions<'_>,
    resolved: &ResolvedLaunch,
) -> Vec<OsString> {
    let mut args = Vec::new();
    let resuming = options.resume_provider_session_id.is_some();
    push_args(&mut args, ["exec"]);
    if resuming {
        push_args(&mut args, ["resume"]);
    }
    push_args(&mut args, ["--json", "--skip-git-repo-check"]);
    if !resuming {
        push_args(&mut args, ["--ephemeral"]);
    }
    push_args(&mut args, ["-m", spec.model_id]);
    append_codex_shared_config_args(&mut args, spec, resolved);

    let web_search = ["-c", codex_web_search_cfg(spec.enable_web_search)];
    let sandbox_mode = codex_sandbox_mode_str(spec.approval_mode);
    // `exec resume` takes no `-s`, so its sandbox travels as config.
    let resumed_sandbox = format!("sandbox_mode=\"{sandbox_mode}\"");
    let sandbox = if resuming {
        ["-c", &resumed_sandbox]
    } else {
        ["-s", sandbox_mode]
    };
    match spec.approval_mode {
        ApprovalMode::FullAccess => {
            push_args(&mut args, ["--dangerously-bypass-approvals-and-sandbox"]);
            push_args(&mut args, sandbox);
            push_args(&mut args, web_search);
        }
        ApprovalMode::WorkspaceWrite => {
            if resuming {
                push_args(&mut args, sandbox);
                push_args(&mut args, ["-c", "approval_policy=\"never\""]);
            } else {
                // `--approve-for-me` implies the `workspace-write` sandbox internally
                // and conflicts with an explicit `-s` / `--sandbox` flag in codex-cli.
                push_args(&mut args, ["--approve-for-me"]);
                args.extend(excluded_build_root_add_dir_args(
                    spec.approval_mode,
                    spec.has_workspace_cwd,
                    &resolved.excluded_roots,
                ));
            }
            push_args(&mut args, web_search);
        }
        ApprovalMode::ReadOnly => {
            append_codex_read_only_lockdown_args(&mut args, spec.has_workspace_cwd);
            push_args(&mut args, web_search);
            push_args(&mut args, sandbox);
        }
    }

    if let Some(schema_file) = options.output_schema_file {
        args.extend(["--output-schema".into(), schema_file.into()]);
    }
    for image_path in spec.image_paths {
        args.extend(["-i".into(), image_path.into()]);
    }
    args.extend(options.resume_provider_session_id.map(OsString::from));
    args
}

pub(super) fn build_codex_launch_command(
    spec: &CliCommandSpec<'_>,
    options: &CodexLaunchOptions<'_>,
    resolved: &ResolvedLaunch,
    prompt: &str,
) -> PreparedCliCommand {
    let mut argv = build_codex_base_args(spec, options, resolved);
    let formatted_prompt = format_prompt_with_attached_images(prompt, spec.image_paths, "Read");
    let prompt_delivery = if formatted_prompt.len() > STDIN_PROMPT_THRESHOLD_BYTES {
        push_args(&mut argv, ["-"]);
        PromptDelivery::StdinBytes(formatted_prompt.into_bytes())
    } else {
        // Place `--` before prompt so leading `-` in prompt cannot be parsed as a flag.
        push_args(&mut argv, ["--", prompt]);
        PromptDelivery::ArgvInline
    };
    PreparedCliCommand {
        argv,
        prompt_delivery,
    }
}
