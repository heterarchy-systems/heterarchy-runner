//! Codex CLI cold (`exec`) and warm (`app-server`) argument synthesis.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::PathBuf;

use super::policy::{excluded_build_root_add_dir_args, format_prompt_with_attached_images};
use super::{CliCommandSpec, CodexLaunchOptions, PreparedCliCommand, PromptDelivery};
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

pub(super) fn build_codex_warm_argv(
    spec: &CliCommandSpec<'_>,
    reasoning_effect: &str,
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("app-server"),
        OsString::from("--listen"),
        OsString::from("stdio://"),
        OsString::from("-c"),
        OsString::from(format!("model_reasoning_effort={reasoning_effect:?}")),
    ];
    append_codex_headless_config_args(&mut args);
    append_codex_mounted_mcp_args(&mut args, spec.mounted_mcp_servers);
    args.push(OsString::from("-c"));
    args.push(OsString::from(codex_web_search_cfg(spec.enable_web_search)));
    if spec.approval_mode == ApprovalMode::ReadOnly {
        append_codex_read_only_lockdown_args(&mut args, spec.has_workspace_cwd);
    }
    args
}

fn append_codex_headless_config_args(args: &mut Vec<OsString>) {
    // Bypass ambient local proxy compression and suppress desktop GUI/browser/app,
    // notify, hook, and MCP side effects while keeping `code_mode_host` available.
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

fn build_codex_base_args(
    spec: &CliCommandSpec<'_>,
    options: &CodexLaunchOptions<'_>,
    reasoning_effect: &str,
    existing_excluded_roots: &[PathBuf],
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
    args.push(OsString::from(spec.model_id));
    args.push(OsString::from("-c"));
    args.push(OsString::from(format!(
        "model_reasoning_effort={reasoning_effect:?}"
    )));

    append_codex_headless_config_args(&mut args);
    append_codex_mounted_mcp_args(&mut args, spec.mounted_mcp_servers);

    let web_search_cfg = codex_web_search_cfg(spec.enable_web_search);

    match spec.approval_mode {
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
                    spec.approval_mode,
                    spec.has_workspace_cwd,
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
            append_codex_read_only_lockdown_args(&mut args, spec.has_workspace_cwd);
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

    for image_path in spec.image_paths {
        args.push(OsString::from("-i"));
        args.push(image_path.as_os_str().to_os_string());
    }

    if let Some(resume_id) = options.resume_provider_session_id {
        args.push(OsString::from(resume_id));
    }

    args
}

pub(super) fn build_codex_launch_command(
    spec: &CliCommandSpec<'_>,
    options: &CodexLaunchOptions<'_>,
    reasoning_effect: &str,
    existing_excluded_roots: &[PathBuf],
    prompt: &str,
) -> PreparedCliCommand {
    let mut argv = build_codex_base_args(spec, options, reasoning_effect, existing_excluded_roots);
    let formatted_prompt = format_prompt_with_attached_images(prompt, spec.image_paths, "Read");
    if formatted_prompt.len() > STDIN_PROMPT_THRESHOLD_BYTES {
        argv.push(OsString::from("-"));
        PreparedCliCommand {
            argv,
            prompt_delivery: PromptDelivery::StdinBytes(formatted_prompt.into_bytes()),
        }
    } else {
        // Place `--` before prompt so leading `-` in prompt cannot be parsed as a flag.
        argv.push(OsString::from("--"));
        argv.push(OsString::from(prompt));
        PreparedCliCommand {
            argv,
            prompt_delivery: PromptDelivery::ArgvInline,
        }
    }
}
