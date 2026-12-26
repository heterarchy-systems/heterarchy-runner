//! Claude Code (`claude`) CLI argument, MCP config, and NDJSON turn builders.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::policy::{
    append_deduped_image_add_dirs, build_http_mcp_servers_map, excluded_build_root_add_dir_args,
    format_prompt_with_attached_images,
};
use super::{ClaudeLaunchOptions, CliCommandSpec, PreparedCliCommand, PromptDelivery};
use crate::types::{ApprovalMode, MountedMcpServer, STDIN_PROMPT_THRESHOLD_BYTES};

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

/// Format one multi-turn `claude -p --input-format stream-json` NDJSON user line.
#[must_use]
pub(crate) fn format_claude_stream_json_turn(prompt: &str, image_paths: &[PathBuf]) -> Vec<u8> {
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

/// Build the Claude Code `--mcp-config` JSON payload for approved Streamable HTTP
/// MCP servers. Bridge authentication tokens are included only when serialized
/// into an owner-only `0o600` temporary config file (never placed on `argv`).
#[must_use]
pub(crate) fn build_claude_mcp_config_json(
    mounted_mcp_servers: &[MountedMcpServer],
    bridge_token: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "mcpServers": build_http_mcp_servers_map(mounted_mcp_servers, bridge_token, true)
    })
}

pub(super) fn build_claude_base_args(
    spec: &CliCommandSpec<'_>,
    options: &ClaudeLaunchOptions<'_>,
    model_id: &str,
    reasoning_effect: &str,
    existing_excluded_roots: &[PathBuf],
    persist_session: bool,
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("-p"),
        OsString::from("--output-format"),
        OsString::from("stream-json"),
        OsString::from("--verbose"),
    ];
    append_claude_mcp_args(&mut args, spec.mounted_mcp_servers, options.mcp_config_file);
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

    append_claude_approval_args(&mut args, spec, existing_excluded_roots);
    append_deduped_image_add_dirs(&mut args, spec.image_paths);
    args
}

fn append_claude_mcp_args(
    args: &mut Vec<OsString>,
    mounted_mcp_servers: &[MountedMcpServer],
    mcp_config_file: Option<&Path>,
) {
    if mounted_mcp_servers.is_empty() {
        args.push(OsString::from("--safe-mode"));
        return;
    }
    args.push(OsString::from("--strict-mcp-config"));
    args.push(OsString::from("--mcp-config"));
    if let Some(path) = mcp_config_file {
        args.push(path.as_os_str().to_os_string());
    } else {
        let payload = build_claude_mcp_config_json(mounted_mcp_servers, None);
        let serialized =
            serde_json::to_string(&payload).unwrap_or_else(|_| "{\"mcpServers\":{}}".to_owned());
        args.push(OsString::from(serialized));
    }
}

fn append_claude_approval_args(
    args: &mut Vec<OsString>,
    spec: &CliCommandSpec<'_>,
    existing_excluded_roots: &[PathBuf],
) {
    let mounted_mcp_servers = spec.mounted_mcp_servers;
    match spec.approval_mode {
        ApprovalMode::FullAccess => {
            args.push(OsString::from("--permission-mode"));
            args.push(OsString::from("bypassPermissions"));
            args.push(OsString::from("--allow-dangerously-skip-permissions"));
            args.push(OsString::from("--dangerously-skip-permissions"));
            if !spec.enable_web_search {
                args.push(OsString::from("--disallowedTools"));
                args.push(OsString::from("WebSearch,WebFetch"));
            }
        }
        ApprovalMode::WorkspaceWrite => {
            args.push(OsString::from("--permission-mode"));
            args.push(OsString::from("acceptEdits"));
            args.push(OsString::from("--permission-prompts"));
            args.push(OsString::from("none"));
            let mut allowed_tools: Vec<String> = if spec.enable_web_search {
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
            if !spec.enable_web_search {
                args.push(OsString::from("--disallowedTools"));
                args.push(OsString::from("WebSearch,WebFetch"));
            }
            args.extend(excluded_build_root_add_dir_args(
                spec.approval_mode,
                spec.has_workspace_cwd,
                existing_excluded_roots,
            ));
        }
        ApprovalMode::ReadOnly => {
            args.push(OsString::from("--permission-mode"));
            args.push(OsString::from("dontAsk"));
            args.push(OsString::from("--permission-prompts"));
            args.push(OsString::from("none"));
            let mut tools: Vec<&str> = Vec::new();
            if spec.has_workspace_cwd {
                tools.extend(["Read", "Glob", "Grep"]);
            } else if !spec.image_paths.is_empty() {
                tools.push("Read");
            }
            if spec.enable_web_search {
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
            if !spec.enable_web_search {
                args.push(OsString::from("--disallowedTools"));
                args.push(OsString::from("WebSearch,WebFetch"));
            }
        }
    }
}

pub(super) fn build_claude_launch_command(
    spec: &CliCommandSpec<'_>,
    options: &ClaudeLaunchOptions<'_>,
    model_id: &str,
    reasoning_effect: &str,
    existing_excluded_roots: &[PathBuf],
    prompt: &str,
) -> PreparedCliCommand {
    let mut argv = build_claude_base_args(
        spec,
        options,
        model_id,
        reasoning_effect,
        existing_excluded_roots,
        false,
    );
    let formatted_prompt = format_prompt_with_attached_images(prompt, spec.image_paths, "Read");
    if formatted_prompt.len() > STDIN_PROMPT_THRESHOLD_BYTES {
        PreparedCliCommand {
            argv,
            prompt_delivery: PromptDelivery::StdinBytes(formatted_prompt.into_bytes()),
        }
    } else {
        argv.push(OsString::from("--"));
        argv.push(OsString::from(formatted_prompt));
        PreparedCliCommand {
            argv,
            prompt_delivery: PromptDelivery::ArgvInline,
        }
    }
}
