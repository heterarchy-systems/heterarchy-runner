//! Antigravity (`agy`) CLI argument, settings JSON, MCP config, and NDJSON turn builders.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::policy::{
    append_deduped_image_add_dirs, build_http_mcp_servers_map, excluded_build_root_add_dir_args,
    format_prompt_with_attached_images,
};
use super::{AgyLaunchOptions, CliCommandSpec, PreparedCliCommand, PromptDelivery};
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

// `mcp(*)` must be an explicit deny when no MCP servers are mounted: an absent
// rule falls back to "ask", which headless `agy` auto-denies. When mounted MCP
// servers are present, `build_agy_settings_json` omits `"mcp(*)"` from `deny`
// (AGY evaluates `Deny > Ask > Allow`) and adds explicit `mcp(<id>/*)` allow rules.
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

/// Format one multi-turn `agy --input-format stream-json` NDJSON user line.
#[must_use]
pub(crate) fn format_agy_stream_json_turn(prompt: &str, image_paths: &[PathBuf]) -> Vec<u8> {
    let formatted_prompt = format_prompt_with_attached_images(prompt, image_paths, "read_file");
    format_agy_stream_json_input_line(&formatted_prompt)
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

pub(super) fn build_agy_base_args(
    spec: &CliCommandSpec<'_>,
    options: &AgyLaunchOptions<'_>,
    model_id: &str,
    reasoning_effect: &str,
    existing_excluded_roots: &[PathBuf],
    timeout_ms: Option<u64>,
) -> Vec<OsString> {
    let mut args = Vec::new();
    if let Some(gemini_dir) = options.gemini_dir {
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

    let has_mounted_mcp = !spec.mounted_mcp_servers.is_empty();
    match spec.approval_mode {
        ApprovalMode::FullAccess => {
            args.push(OsString::from("--dangerously-skip-permissions"));
            if has_mounted_mcp {
                append_agy_mounted_settings_args(&mut args, spec, options.settings_file);
            }
        }
        ApprovalMode::WorkspaceWrite => {
            args.push(OsString::from("--mode"));
            args.push(OsString::from("accept-edits"));
            args.push(OsString::from("--sandbox"));
            args.extend(excluded_build_root_add_dir_args(
                spec.approval_mode,
                spec.has_workspace_cwd,
                existing_excluded_roots,
            ));
            if has_mounted_mcp {
                append_agy_mounted_settings_args(&mut args, spec, options.settings_file);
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
                append_agy_mounted_settings_args(&mut args, spec, options.settings_file);
            } else if !spec.has_workspace_cwd
                && !spec.enable_web_search
                && spec.image_paths.is_empty()
            {
                args.push(OsString::from("--mode"));
                args.push(OsString::from("plan"));
                args.push(OsString::from("--sandbox"));
                args.extend(agy_settings_args(Vec::new(), &AGY_PLAN_DENY_RULES));
            } else {
                let mut allow = Vec::new();
                if spec.has_workspace_cwd {
                    allow.extend_from_slice(&AGY_READ_ONLY_WORKSPACE_ALLOW_RULES);
                }
                if spec.enable_web_search {
                    allow.push("read_url(*)");
                }
                args.push(OsString::from("--sandbox"));
                args.extend(agy_settings_args(allow, &AGY_READ_ONLY_DENY_RULES));
            }
        }
    }

    append_deduped_image_add_dirs(&mut args, spec.image_paths);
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
    spec: &CliCommandSpec<'_>,
    settings_file: Option<&Path>,
) {
    args.push(OsString::from("--settings"));
    if let Some(path) = settings_file {
        args.push(path.as_os_str().to_os_string());
    } else {
        let payload = build_agy_settings_json(
            spec.approval_mode,
            spec.enable_web_search,
            spec.has_workspace_cwd,
            spec.image_paths,
            spec.mounted_mcp_servers,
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

pub(super) fn build_agy_launch_command(
    spec: &CliCommandSpec<'_>,
    options: &AgyLaunchOptions<'_>,
    model_id: &str,
    reasoning_effect: &str,
    existing_excluded_roots: &[PathBuf],
    prompt: &str,
) -> PreparedCliCommand {
    let mut argv = build_agy_base_args(
        spec,
        options,
        model_id,
        reasoning_effect,
        existing_excluded_roots,
        spec.timeout_ms,
    );
    let formatted_prompt =
        format_prompt_with_attached_images(prompt, spec.image_paths, "read_file");
    if formatted_prompt.len() > STDIN_PROMPT_THRESHOLD_BYTES {
        argv.push(OsString::from("--input-format"));
        argv.push(OsString::from("stream-json"));
        PreparedCliCommand {
            argv,
            prompt_delivery: PromptDelivery::StdinBytes(format_agy_stream_json_input_line(
                &formatted_prompt,
            )),
        }
    } else {
        argv.push(OsString::from(format!("--print={formatted_prompt}")));
        PreparedCliCommand {
            argv,
            prompt_delivery: PromptDelivery::ArgvInline,
        }
    }
}
