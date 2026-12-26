use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::policy::{
    canonical_model_id, excluded_build_root_add_dir_args, normalize_agy_model_id_with_policy,
    normalize_reasoning_effect_with_policy,
};
use super::*;
use crate::types::{
    ApprovalMode, CatalogModelPolicyEntry, CliProvider, McpAccessClass, ModelCatalogPolicy,
    MountedMcpReadToolPin, MountedMcpServer, STDIN_PROMPT_THRESHOLD_BYTES, ValidatedEnvContext,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn args_to_strings(args: &[OsString]) -> Vec<String> {
    args.iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

fn assert_flag_pair(args: &[String], flag: &str, value: &str) {
    assert!(
        args.windows(2).any(|w| w == [flag, value]),
        "expected ({flag:?}, {value:?}) in {args:?}"
    );
}

fn default_provider_options(provider: CliProvider) -> ProviderLaunchOptions<'static> {
    match provider {
        CliProvider::Codex => ProviderLaunchOptions::Codex(CodexLaunchOptions::default()),
        CliProvider::Agy => ProviderLaunchOptions::Agy(AgyLaunchOptions::default()),
        CliProvider::Claude => ProviderLaunchOptions::Claude(ClaudeLaunchOptions::default()),
    }
}

fn spec<'a>(
    provider_options: ProviderLaunchOptions<'a>,
    model_id: &'a str,
    effect: &'a str,
    approval_mode: ApprovalMode,
) -> CliCommandSpec<'a> {
    CliCommandSpec {
        provider_options,
        model_id,
        effect,
        approval_mode,
        enable_web_search: false,
        has_workspace_cwd: false,
        timeout_ms: None,
        image_paths: &[],
        configured_excluded_root: None,
        catalog_policy: None,
        mounted_mcp_servers: &[],
    }
}

#[test]
fn reasoning_normalization_and_catalog_policy_override() {
    for (provider, model, effect, expected) in [
        (CliProvider::Codex, "gpt-6.2-astra", "extra", "xhigh"),
        (CliProvider::Codex, "gpt-6-luna", "ultra", "ultra"),
        (CliProvider::Agy, "gemini-4-hydrogen", "ultra", "xhigh"),
        (CliProvider::Agy, "gemini-4-carbon", "xhigh", "high"),
        (CliProvider::Agy, "gemini-helium", "extra", "xhigh"),
        (CliProvider::Agy, "gemini-helium", "xhigh", "xhigh"),
        (CliProvider::Agy, "agy/claude-future-6", "extra", "high"),
        (CliProvider::Agy, "gemini-5-xenon", "xhigh", "xhigh"),
        (CliProvider::Agy, "agy/gemini-4-carbonate", "xhigh", "xhigh"),
        (CliProvider::Claude, "claude-fable-5-2", "minimal", "low"),
        (CliProvider::Claude, "claude-fable-5-2", "extra", "xhigh"),
        (CliProvider::Claude, "claude-fable-5-2", "ultra", "max"),
    ] {
        assert_eq!(
            normalize_reasoning_effect_with_policy(provider, model, effect, None),
            expected,
            "{provider} {model} {effect}"
        );
    }
    for model in ["claude-opus-5-6", "claude-sonnet-5-6"] {
        for level in ["low", "medium", "high", "xhigh", "max"] {
            assert_eq!(
                normalize_reasoning_effect_with_policy(CliProvider::Claude, model, level, None),
                level,
                "claude {model} {level}"
            );
        }
    }
    assert_eq!(
        normalize_agy_model_id_with_policy("AGY/claude-sonnet-5-5-high", None),
        "claude-sonnet-5-5"
    );
    assert_eq!(
        normalize_agy_model_id_with_policy("gemini-helium-xhigh", None),
        "gemini-helium"
    );
    assert_eq!(
        normalize_agy_model_id_with_policy("agy/gemini-helium-high", None),
        "gemini-helium"
    );
    assert_eq!(
        normalize_agy_model_id_with_policy("gpt-oss-120b-medium", None),
        "gpt-oss-120b-medium"
    );
    assert_eq!(
        canonical_model_id(CliProvider::Claude, "claude/claude-fable-5-2", None),
        "claude-fable-5-2"
    );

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
    assert_eq!(
        normalize_reasoning_effect_with_policy(
            CliProvider::Agy,
            "gemini-4-carbon",
            "xhigh",
            Some(&policy)
        ),
        "xhigh"
    );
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
}

#[test]
#[allow(clippy::too_many_lines)]
fn provider_argv_enforces_approval_sandbox_resume_and_excluded_add_dir() -> TestResult {
    // Codex ReadOnly unbound uses `--` before leading-dash prompt and disables shell/agents/MCP.
    let codex_ro = args_to_strings(
        &build_cli_launch_command(
            &spec(
                default_provider_options(CliProvider::Codex),
                "gpt-6.2-astra",
                "high",
                ApprovalMode::ReadOnly,
            ),
            "-leading-dash",
        )
        .argv,
    );
    assert_flag_pair(&codex_ro, "-c", "features.shell_tool=false");
    assert_flag_pair(&codex_ro, "-c", "mcp_servers={}");
    assert_flag_pair(&codex_ro, "-s", "read-only");
    assert_eq!(&codex_ro[codex_ro.len() - 2..], ["--", "-leading-dash"]);

    // Codex WorkspaceWrite uses --approve-for-me without -s/--sandbox; resume pins sandbox_mode.
    let existing_dir = crate::path_guard::TempIsolatedCwd::new("heterarchy-cmd-excl-")?;
    let existing_str = existing_dir.path().to_str().ok_or("utf8")?.to_owned();
    let mut ww_spec = spec(
        default_provider_options(CliProvider::Codex),
        "gpt-6.2-astra",
        "medium",
        ApprovalMode::WorkspaceWrite,
    );
    ww_spec.has_workspace_cwd = true;
    ww_spec.configured_excluded_root = Some(existing_dir.path());
    let codex_ww = args_to_strings(&build_cli_launch_command(&ww_spec, "edit").argv);
    assert!(codex_ww.contains(&"--approve-for-me".to_owned()));
    assert!(!codex_ww.contains(&"-s".to_owned()));
    assert_flag_pair(&codex_ww, "--add-dir", &existing_str);

    // Excluded build root add-dir granted ONLY for bound WorkspaceWrite when root exists.
    let roots = vec![existing_dir.path().to_path_buf()];
    assert!(
        excluded_build_root_add_dir_args(ApprovalMode::WorkspaceWrite, false, &roots).is_empty()
    );
    assert!(excluded_build_root_add_dir_args(ApprovalMode::ReadOnly, true, &roots).is_empty());
    assert!(excluded_build_root_add_dir_args(ApprovalMode::FullAccess, true, &roots).is_empty());
    ww_spec.configured_excluded_root = Some(Path::new("/Volumes/ExternalSSD/NonExistentRustBuild"));
    assert!(
        !args_to_strings(&build_cli_launch_command(&ww_spec, "edit").argv)
            .contains(&"--add-dir".to_owned())
    );

    let codex_resume_ro = args_to_strings(
        &build_cli_launch_command(
            &spec(
                ProviderLaunchOptions::Codex(CodexLaunchOptions {
                    resume_provider_session_id: Some("thread-resume-1"),
                    ..CodexLaunchOptions::default()
                }),
                "gpt-6.2-astra",
                "high",
                ApprovalMode::ReadOnly,
            ),
            "cont",
        )
        .argv,
    );
    assert_eq!(&codex_resume_ro[..2], ["exec", "resume"]);
    assert_flag_pair(&codex_resume_ro, "-c", "sandbox_mode=\"read-only\"");

    // Claude ReadOnly bare vs WorkspaceWrite + excluded dir + FullAccess.
    let claude_ro = args_to_strings(
        &build_cli_launch_command(
            &spec(
                default_provider_options(CliProvider::Claude),
                "claude/claude-sonnet-5-5",
                "minimal",
                ApprovalMode::ReadOnly,
            ),
            "-leading",
        )
        .argv,
    );
    assert_flag_pair(&claude_ro, "--model", "claude-sonnet-5-5");
    assert_flag_pair(&claude_ro, "--effort", "low");
    assert!(claude_ro.contains(&"--safe-mode".to_owned()));
    assert!(claude_ro.contains(&"--no-session-persistence".to_owned()));
    assert_flag_pair(&claude_ro, "--tools", "");
    assert_flag_pair(&claude_ro, "--disallowedTools", "WebSearch,WebFetch");
    assert_eq!(&claude_ro[claude_ro.len() - 2..], ["--", "-leading"]);

    // AGY ReadOnly bare uses plan mode + mcp(*) deny; workspace+web adds read_url(*) and omits sync/index; timeout emitted only when >=5s.
    let mut agy_spec = spec(
        default_provider_options(CliProvider::Agy),
        "gemini-4-hydrogen",
        "ultra",
        ApprovalMode::ReadOnly,
    );
    let agy_plan = args_to_strings(&build_cli_launch_command(&agy_spec, "hi").argv);
    assert_flag_pair(&agy_plan, "--mode", "plan");
    assert_flag_pair(
        &agy_plan,
        "--settings",
        r#"{"permissions":{"allow":[],"deny":["mcp(*)"]}}"#,
    );

    agy_spec.has_workspace_cwd = true;
    agy_spec.enable_web_search = true;
    agy_spec.timeout_ms = Some(600_000);
    let agy_ws = args_to_strings(&build_cli_launch_command(&agy_spec, "inspect").argv);
    assert!(agy_ws.contains(&"--print-timeout=595000ms".to_owned()));
    let settings_idx = agy_ws
        .iter()
        .position(|arg| arg == "--settings")
        .ok_or("missing --settings")?;
    let parsed: serde_json::Value = serde_json::from_str(&agy_ws[settings_idx + 1])?;
    let allow = parsed["permissions"]["allow"].as_array().ok_or("allow")?;
    assert!(allow.iter().any(|v| v == "read_url(*)"));
    assert!(allow.iter().any(|v| v == "command(codegraph context)"));
    assert!(!allow.iter().any(|v| v == "command(codegraph sync)"));

    agy_spec.timeout_ms = Some(500);
    assert!(
        !args_to_strings(&build_cli_launch_command(&agy_spec, "short").argv)
            .iter()
            .any(|arg| arg.starts_with("--print-timeout="))
    );
    Ok(())
}

#[test]
fn stdin_threshold_and_images_switch_cleanly_for_all_providers() -> TestResult {
    let boundary = "b".repeat(STDIN_PROMPT_THRESHOLD_BYTES);
    for (provider, model) in [
        (CliProvider::Codex, "gpt-6.2-astra"),
        (CliProvider::Claude, "claude-sonnet-5-5"),
        (CliProvider::Agy, "gemini-4-hydrogen"),
    ] {
        let cmd = build_cli_launch_command(
            &spec(
                default_provider_options(provider),
                model,
                "high",
                ApprovalMode::ReadOnly,
            ),
            &boundary,
        );
        assert!(
            matches!(cmd.prompt_delivery, PromptDelivery::ArgvInline),
            "{provider} should stay inline at 64 KiB"
        );
    }

    let sentinel = "토론-SENTINEL-64K";
    let pad = STDIN_PROMPT_THRESHOLD_BYTES + 1 - sentinel.len();
    let large = format!("{}{sentinel}", "p".repeat(pad));
    let images = vec![
        PathBuf::from("/tmp/media/one.png"),
        PathBuf::from("/tmp/media/two.webp"),
    ];

    for (provider, model) in [
        (CliProvider::Codex, "gpt-6.2-astra"),
        (CliProvider::Claude, "claude-sonnet-5-5"),
        (CliProvider::Agy, "gemini-4-hydrogen"),
    ] {
        let mut s = spec(
            default_provider_options(provider),
            model,
            "high",
            ApprovalMode::ReadOnly,
        );
        s.image_paths = &images;
        let cmd = build_cli_launch_command(&s, &large);
        let argv = args_to_strings(&cmd.argv);
        assert!(!argv.iter().any(|arg| arg.contains(sentinel)));
        let PromptDelivery::StdinBytes(stdin_bytes) = cmd.prompt_delivery else {
            return Err("missing stdin".into());
        };
        let payload = String::from_utf8(stdin_bytes)?;
        if provider == CliProvider::Codex {
            assert!(payload.contains("[ATTACHED_IMAGES]\n"));
            assert!(payload.contains(sentinel));
            assert_eq!(argv.last().map(String::as_str), Some("-"));
            assert_flag_pair(&argv, "-i", "/tmp/media/one.png");
        } else if provider == CliProvider::Agy {
            assert_flag_pair(&argv, "--input-format", "stream-json");
            assert_eq!(
                argv.windows(2)
                    .filter(|w| *w == ["--add-dir", "/tmp/media"])
                    .count(),
                1
            );
            let parsed: serde_json::Value = serde_json::from_str(payload.trim_end())?;
            assert_eq!(parsed["event"].as_str(), Some("user"));
            let content = parsed["message"]["content"]
                .as_str()
                .ok_or("missing agy message.content")?;
            assert!(content.contains("[ATTACHED_IMAGES]\n"));
            assert!(content.contains(sentinel));
        } else {
            assert!(payload.contains("[ATTACHED_IMAGES]\n"));
            assert!(payload.contains(sentinel));
            assert_eq!(argv.first().map(String::as_str), Some("-p"));
        }
    }
    Ok(())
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
            "PATH",
            "/Volumes/ExternalSSD/RustBuild/bin:/Volumes/RuntimeExcluded/bin:/usr/bin:/bin",
        ),
        ("TMPDIR", "/Volumes/ExternalSSD/RustBuild/tmp"),
        ("AWS_SECRET_ACCESS_KEY", "do-not-leak"),
    ];
    let ctx = ValidatedEnvContext {
        workspace_id: Some("ws-1".to_owned()),
        dag_run_id: Some("run-1".to_owned()),
        dag_member_id: Some("member-1".to_owned()),
        orchestration_backend_addr: None,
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
    assert_eq!(env.get("USER").and_then(|v| v.to_str()), Some("tester"));
    assert_eq!(
        env.get("HETERARCHY_DAG_RUN_ID").and_then(|v| v.to_str()),
        Some("run-1")
    );
    assert!(!env.contains_key("HETERARCHY_ORCHESTRATION_BEARER_FILE"));
    assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert!(!env.contains_key("HETERARCHY_EXCLUDED_BUILD_ROOT"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn headless_mcp_flags_and_warm_argv_isolate_providers_without_leaking_tokens() {
    let mounted = vec![
        MountedMcpServer {
            server_id: "alexandria".to_owned(),
            url: "http://127.0.0.1:8800/v1/mcp/bridge/alexandria".to_owned(),
            access_class: McpAccessClass::ReadOnly,
            uses_bridge_auth: true,
            config_fingerprint: "fp-alex".to_owned(),
            read_tool_pins: vec![
                MountedMcpReadToolPin {
                    tool_name: "scope-probe-ro/read_scope".to_owned(),
                    input_schema_hash: "a".repeat(64),
                },
                MountedMcpReadToolPin {
                    tool_name: "scope.probe\"ro/read_scope".to_owned(),
                    input_schema_hash: "b".repeat(64),
                },
            ],
        },
        MountedMcpServer {
            server_id: "docs_http".to_owned(),
            url: "https://mcp.example.com/rpc".to_owned(),
            access_class: McpAccessClass::ReadOnly,
            uses_bridge_auth: false,
            config_fingerprint: "fp-docs".to_owned(),
            read_tool_pins: Vec::new(),
        },
    ];
    let schema = serde_json::json!({"type": "object", "required": ["ok"]});
    let mut codex_spec = spec(
        ProviderLaunchOptions::Codex(CodexLaunchOptions {
            output_schema_file: Some(Path::new("/tmp/test-schema.json")),
            resume_provider_session_id: Some("sess-42"),
        }),
        "gpt-6.2-astra",
        "high",
        ApprovalMode::ReadOnly,
    );
    codex_spec.mounted_mcp_servers = &mounted;
    let codex_warm = args_to_strings(&build_warm_cli_argv(&codex_spec));
    assert_eq!(&codex_warm[..3], ["app-server", "--listen", "stdio://"]);
    assert_flag_pair(
        &codex_warm,
        "-c",
        "mcp_servers.alexandria.bearer_token_env_var=\"HETERARCHY_MCP_BRIDGE_TOKEN\"",
    );
    assert_flag_pair(
        &codex_warm,
        "-c",
        "mcp_servers.alexandria.tools={\"scope-probe-ro/read_scope\"={approval_mode=\"approve\"},\"scope.probe\\\"ro/read_scope\"={approval_mode=\"approve\"}}",
    );
    assert!(
        !codex_warm
            .iter()
            .any(|a| a.contains("docs_http.bearer_token_env_var"))
    );

    let mut claude_spec = spec(
        ProviderLaunchOptions::Claude(ClaudeLaunchOptions {
            output_json_schema: Some(&schema),
            resume_provider_session_id: Some("sess-42"),
            mcp_config_file: Some(Path::new("/tmp/runner-mcp-test.json")),
        }),
        "claude-sonnet-5-5",
        "high",
        ApprovalMode::ReadOnly,
    );
    claude_spec.mounted_mcp_servers = &mounted;
    let claude_warm = args_to_strings(&build_warm_cli_argv(&claude_spec));
    assert!(!claude_warm.iter().any(|a| a == "--safe-mode"));
    assert!(claude_warm.iter().any(|a| a == "--strict-mcp-config"));
    assert_flag_pair(&claude_warm, "--mcp-config", "/tmp/runner-mcp-test.json");
    assert_flag_pair(&claude_warm, "--input-format", "stream-json");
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

    let mut agy_spec = spec(
        ProviderLaunchOptions::Agy(AgyLaunchOptions {
            output_json_schema: Some(&schema),
            resume_provider_session_id: Some("sess-42"),
            settings_file: Some(Path::new("/tmp/runner-mcp-test.json")),
            gemini_dir: Some(Path::new("/tmp/runner-agy-gemini-test")),
        }),
        "gemini-4-hydrogen",
        "high",
        ApprovalMode::ReadOnly,
    );
    agy_spec.mounted_mcp_servers = &mounted;
    let agy_warm = args_to_strings(&build_warm_cli_argv(&agy_spec));
    assert_eq!(
        &agy_warm[..2],
        ["--gemini_dir", "/tmp/runner-agy-gemini-test"]
    );
    assert_flag_pair(&agy_warm, "--settings", "/tmp/runner-mcp-test.json");
    assert!(!agy_warm.windows(2).any(|w| w == ["--mode", "plan"]));
    let agy_mcp = build_agy_mcp_config_json(&mounted, Some("cap-tok-123"));
    assert_eq!(
        agy_mcp["mcpServers"]["alexandria"]["headers"]["Authorization"],
        "Bearer cap-tok-123"
    );
    assert!(agy_mcp["mcpServers"]["alexandria"].get("type").is_none());
    assert!(agy_mcp["mcpServers"]["docs_http"].get("headers").is_none());

    let agy_settings = build_agy_settings_json(ApprovalMode::ReadOnly, false, false, &[], &mounted);
    assert!(
        agy_settings["permissions"]["deny"]
            .as_array()
            .is_some_and(|d| !d.iter().any(|v| v == "mcp(*)"))
    );
    for mode in [
        ApprovalMode::ReadOnly,
        ApprovalMode::WorkspaceWrite,
        ApprovalMode::FullAccess,
    ] {
        let unmounted = build_agy_settings_json(mode, false, false, &[], &[]);
        assert!(
            unmounted["permissions"]["deny"]
                .as_array()
                .is_some_and(|d| d.iter().any(|v| v == "mcp(*)"))
        );
    }
}
