//! Antigravity (`agy`) CLI argument, settings JSON, MCP config, and NDJSON turn builders.

use std::ffi::OsString;
use std::path::PathBuf;

use super::policy::{
    append_deduped_image_add_dirs, build_http_mcp_servers_map, excluded_build_root_add_dir_args,
    format_prompt_with_attached_images,
};
use super::{
    AgyLaunchOptions, CliCommandSpec, PreparedCliCommand, PromptDelivery, ResolvedLaunch, push_args,
};
use crate::types::{ApprovalMode, MountedMcpServer, STDIN_PROMPT_THRESHOLD_BYTES};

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

// AGY evaluates `Deny > Ask > Allow`, so `build_agy_settings_json` must drop `mcp(*)` from the
// deny list when servers are mounted. Without it an unmounted run falls back to "ask".
const AGY_READ_ONLY_DENY_RULES: [&str; 5] = [
    "write_file(*)",
    "download_url(*)",
    "execute_url(*)",
    "unsandboxed(*)",
    "mcp(*)",
];

const AGY_WORKSPACE_WRITE_DENY_RULES: [&str; 3] = ["download_url(*)", "execute_url(*)", "mcp(*)"];
const AGY_PLAN_DENY_RULES: [&str; 1] = ["mcp(*)"];

/// Format one multi-turn `agy --input-format stream-json` NDJSON user line.
#[must_use]
pub(crate) fn format_agy_stream_json_turn(prompt: &str, image_paths: &[PathBuf]) -> Vec<u8> {
    let formatted_prompt = format_prompt_with_attached_images(prompt, image_paths, "read_file");
    let mut line = serde_json::json!({"event": "user", "message": {"content": formatted_prompt}})
        .to_string()
        .into_bytes();
    line.push(b'\n');
    line
}

/// Build the AGY `config/mcp_config.json` payload for approved Streamable HTTP
/// MCP servers inside an isolated `--gemini_dir` directory.
#[must_use]
pub(crate) fn build_agy_mcp_config_json(
    mounted_mcp_servers: &[MountedMcpServer],
    bridge_token: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "mcpServers": build_http_mcp_servers_map(mounted_mcp_servers, bridge_token, false)
    })
}

/// Build the AGY `--settings` JSON payload combining approval-mode permissions
/// and explicit `mcp(<id>/*)` allow entries for approved MCP servers.
#[must_use]
pub(crate) fn build_agy_settings_json(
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
            allow.push("command(*)".to_owned());
            &AGY_WORKSPACE_WRITE_DENY_RULES
        }
        ApprovalMode::ReadOnly => {
            if has_workspace_cwd {
                allow.extend(AGY_READ_ONLY_WORKSPACE_ALLOW_RULES.map(str::to_owned));
            }
            if enable_web_search {
                allow.push("read_url(*)".to_owned());
            }
            if has_workspace_cwd
                || enable_web_search
                || !image_paths.is_empty()
                || !mounted_mcp_servers.is_empty()
            {
                &AGY_READ_ONLY_DENY_RULES
            } else {
                &AGY_PLAN_DENY_RULES
            }
        }
    };
    allow.extend(
        mounted_mcp_servers
            .iter()
            .map(|server| format!("mcp({}/*)", server.server_id)),
    );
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

/// Leave `agy` time to report its own timeout before Runner's deadline kills the group.
fn compute_agy_print_timeout_ms(timeout_ms: u64) -> Option<u64> {
    match timeout_ms {
        15_000.. => Some(timeout_ms - 5_000),
        5_000.. => Some(timeout_ms - 1_500),
        _ => None,
    }
}

pub(super) fn build_agy_base_args(
    spec: &CliCommandSpec<'_>,
    options: &AgyLaunchOptions<'_>,
    resolved: &ResolvedLaunch,
    timeout_ms: Option<u64>,
) -> Vec<OsString> {
    let mut args = Vec::new();
    if let Some(gemini_dir) = options.gemini_dir {
        args.extend(["--gemini_dir".into(), gemini_dir.into()]);
    }
    push_args(
        &mut args,
        [
            "--output-format",
            "stream-json",
            "--disable-slash-commands",
            "--model",
            &resolved.model_id,
            "--effort",
            &resolved.effect,
        ],
    );
    if let Some(print_timeout_ms) = timeout_ms.and_then(compute_agy_print_timeout_ms) {
        args.push(format!("--print-timeout={print_timeout_ms}ms").into());
    }
    if let Some(resume_id) = options.resume_provider_session_id {
        push_args(&mut args, ["--resume", resume_id]);
    }
    if let Some(schema) = options.output_json_schema {
        push_args(&mut args, ["--json-schema", &schema.to_string()]);
    }

    let has_mounted_mcp = !spec.mounted_mcp_servers.is_empty();
    match spec.approval_mode {
        ApprovalMode::FullAccess => push_args(&mut args, ["--dangerously-skip-permissions"]),
        ApprovalMode::WorkspaceWrite => {
            push_args(&mut args, ["--mode", "accept-edits", "--sandbox"]);
            args.extend(excluded_build_root_add_dir_args(
                spec.approval_mode,
                spec.has_workspace_cwd,
                &resolved.excluded_roots,
            ));
        }
        ApprovalMode::ReadOnly => {
            if !has_mounted_mcp
                && !spec.has_workspace_cwd
                && !spec.enable_web_search
                && spec.image_paths.is_empty()
            {
                push_args(&mut args, ["--mode", "plan"]);
            }
            push_args(&mut args, ["--sandbox"]);
        }
    }
    if has_mounted_mcp || spec.approval_mode != ApprovalMode::FullAccess {
        let settings = match options.settings_file {
            Some(path) if has_mounted_mcp => path.into(),
            _ => build_agy_settings_json(
                spec.approval_mode,
                spec.enable_web_search,
                spec.has_workspace_cwd,
                spec.image_paths,
                spec.mounted_mcp_servers,
            )
            .to_string()
            .into(),
        };
        args.extend(["--settings".into(), settings]);
    }

    append_deduped_image_add_dirs(&mut args, spec.image_paths);
    args
}

pub(super) fn build_agy_launch_command(
    spec: &CliCommandSpec<'_>,
    options: &AgyLaunchOptions<'_>,
    resolved: &ResolvedLaunch,
    prompt: &str,
) -> PreparedCliCommand {
    let mut argv = build_agy_base_args(spec, options, resolved, spec.timeout_ms);
    let formatted_prompt =
        format_prompt_with_attached_images(prompt, spec.image_paths, "read_file");
    let prompt_delivery = if formatted_prompt.len() > STDIN_PROMPT_THRESHOLD_BYTES {
        push_args(&mut argv, ["--input-format", "stream-json"]);
        PromptDelivery::StdinBytes(format_agy_stream_json_turn(prompt, spec.image_paths))
    } else {
        argv.push(format!("--print={formatted_prompt}").into());
        PromptDelivery::ArgvInline
    };
    PreparedCliCommand {
        argv,
        prompt_delivery,
    }
}
