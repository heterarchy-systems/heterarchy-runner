//! Claude Code (`claude`) CLI argument, MCP config, and NDJSON turn builders.

use std::ffi::OsString;
use std::path::PathBuf;

use super::policy::{
    append_deduped_image_add_dirs, build_http_mcp_servers_map, excluded_build_root_add_dir_args,
    format_prompt_with_attached_images,
};
use super::{
    ClaudeLaunchOptions, CliCommandSpec, PreparedCliCommand, PromptDelivery, ResolvedLaunch,
    push_args,
};

use crate::types::{ApprovalMode, MountedMcpServer, STDIN_PROMPT_THRESHOLD_BYTES};

const WEB_TOOLS: [&str; 2] = ["WebSearch", "WebFetch"];
const DISALLOW_WEB_TOOLS: [&str; 2] = ["--disallowedTools", "WebSearch,WebFetch"];

/// Format one multi-turn `claude -p --input-format stream-json` NDJSON user line.
#[must_use]
pub(crate) fn format_claude_stream_json_turn(prompt: &str, image_paths: &[PathBuf]) -> Vec<u8> {
    let formatted_prompt = format_prompt_with_attached_images(prompt, image_paths, "Read");
    let mut line = serde_json::json!({
        "type": "user",
        "message": {"role": "user", "content": formatted_prompt},
    })
    .to_string()
    .into_bytes();
    line.push(b'\n');
    line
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
    resolved: &ResolvedLaunch,
    persist_session: bool,
) -> Vec<OsString> {
    let mut args = Vec::new();
    push_args(
        &mut args,
        ["-p", "--output-format", "stream-json", "--verbose"],
    );
    if let Some(path) = options.mcp_config_file {
        push_args(&mut args, ["--strict-mcp-config", "--mcp-config"]);
        args.push(path.into());
    } else {
        push_args(&mut args, ["--safe-mode"]);
    }
    if let Some(resume_id) = options.resume_provider_session_id {
        push_args(&mut args, ["--resume", resume_id]);
    } else if !persist_session {
        push_args(&mut args, ["--no-session-persistence"]);
    }
    push_args(
        &mut args,
        ["--model", &resolved.model_id, "--effort", &resolved.effect],
    );
    if let Some(schema) = options.output_json_schema {
        push_args(&mut args, ["--json-schema", &schema.to_string()]);
    }
    append_claude_approval_args(&mut args, spec, resolved);
    append_deduped_image_add_dirs(&mut args, spec.image_paths);
    args
}

fn append_claude_approval_args(
    args: &mut Vec<OsString>,
    spec: &CliCommandSpec<'_>,
    resolved: &ResolvedLaunch,
) {
    let mut tools: Vec<&str> = Vec::new();
    match spec.approval_mode {
        ApprovalMode::FullAccess => {
            push_args(
                args,
                [
                    "--permission-mode",
                    "bypassPermissions",
                    "--allow-dangerously-skip-permissions",
                    "--dangerously-skip-permissions",
                ],
            );
            if !spec.enable_web_search {
                push_args(args, DISALLOW_WEB_TOOLS);
            }
            return;
        }
        ApprovalMode::WorkspaceWrite => {
            push_args(args, ["--permission-mode", "acceptEdits"]);
            tools.extend([
                "Read",
                "Glob",
                "Grep",
                "Edit",
                "Write",
                "NotebookEdit",
                "Bash",
            ]);
        }
        ApprovalMode::ReadOnly => {
            push_args(args, ["--permission-mode", "dontAsk"]);
            if spec.has_workspace_cwd {
                tools.extend(["Read", "Glob", "Grep"]);
            } else if !spec.image_paths.is_empty() {
                tools.push("Read");
            }
        }
    }
    push_args(args, ["--permission-prompts", "none"]);
    if spec.enable_web_search {
        tools.extend(WEB_TOOLS);
    }
    if spec.approval_mode == ApprovalMode::ReadOnly {
        push_args(args, ["--tools", &tools.join(",")]);
    }
    let allowed_tools: Vec<String> = tools
        .into_iter()
        .map(str::to_owned)
        .chain(
            spec.mounted_mcp_servers
                .iter()
                .map(|server| format!("mcp__{}__*", server.server_id)),
        )
        .collect();
    if !allowed_tools.is_empty() {
        push_args(args, ["--allowedTools", &allowed_tools.join(",")]);
    }
    if !spec.enable_web_search {
        push_args(args, DISALLOW_WEB_TOOLS);
    }
    args.extend(excluded_build_root_add_dir_args(
        spec.approval_mode,
        spec.has_workspace_cwd,
        &resolved.excluded_roots,
    ));
}

pub(super) fn build_claude_launch_command(
    spec: &CliCommandSpec<'_>,
    options: &ClaudeLaunchOptions<'_>,
    resolved: &ResolvedLaunch,
    prompt: &str,
) -> PreparedCliCommand {
    let mut argv = build_claude_base_args(spec, options, resolved, false);
    let formatted_prompt = format_prompt_with_attached_images(prompt, spec.image_paths, "Read");
    let prompt_delivery = if formatted_prompt.len() > STDIN_PROMPT_THRESHOLD_BYTES {
        PromptDelivery::StdinBytes(formatted_prompt.into_bytes())
    } else {
        push_args(&mut argv, ["--", &formatted_prompt]);
        PromptDelivery::ArgvInline
    };
    PreparedCliCommand {
        argv,
        prompt_delivery,
    }
}
