//! `/healthz`, `/v1/cli/{config,settings,quotas}`, persisted configuration and the boot orphan sweep.

mod support;

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Stdio;

use axum::http::{Method, StatusCode};
use heterarchy_runner_backend::ActiveProcessLedgerEntry;
use heterarchy_runner_core::{
    CliConfig, CliErrorCode, CliLoginState, CliProvider, CliQuotaState, CliQuotasResponse,
    CliSettingsResponse, ExecutionStatus, HealthResponse, McpScope, McpServerProbeResponse,
    RuntimeStateModeKind, SpawnedProcessHandle, TempIsolatedCwd, spawn_group_isolated_with_stdio,
};
use serde_json::json;

use support::scripts::{self, ProbeMocks, write_executable};
use support::{
    TestResult, TestServer, assert_refused, get_ok, is_pid_alive, mcp, ok_json, post_run_json,
    put_cli_config, read_pid_file, read_process_ledger, run_body, wait_for_files,
    wait_for_pid_death,
};

const CONFIG_PATH: &str = "/v1/cli/config";

#[tokio::test]
async fn health_config_settings_and_cold_quotas_contract() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-cfg-")?;
    let mocks = ProbeMocks::write(dir.path())?;
    let not_executable_format = write_executable(dir.path(), "not-a-script", "just plain text\n")?;
    let server = TestServer::start(8).await?;

    let health: HealthResponse = get_ok(server.addr, "/healthz").await?;
    assert_eq!(
        (health.status.as_str(), health.service.as_str()),
        ("alive", "heterarchy-runner")
    );
    assert!(!health.boot_id.is_empty() && !health.runner_instance_id.is_empty());
    assert_eq!((health.active_runs, health.max_concurrent_runs), (0, 8));
    assert_eq!(health.state_mode, RuntimeStateModeKind::EphemeralInMemory);
    assert!(!health.receipt_recovery_blocked);

    let build_root = "/Volumes/ExternalSSD/RustBuild";
    for payload in [
        json!({"excluded_build_root": "/"}),
        json!({"excluded_build_root": "/Volumes/../ExternalSSD/RustBuild"}),
        json!({"codex_path": format!("{build_root}/runner/fake-codex"), "excluded_build_root": build_root}),
        json!({"codex_path": not_executable_format, "excluded_build_root": build_root}),
    ] {
        assert_refused(
            server.addr,
            Method::PUT,
            CONFIG_PATH,
            Some(&payload),
            StatusCode::BAD_REQUEST,
            "INVALID_CLI_PATH",
        )
        .await?;
    }

    let config = put_cli_config(
        server.addr,
        &json!({
            "codex_path": mocks.codex, "agy_path": mocks.agy, "claude_path": mocks.claude,
            "excluded_build_root": format!("{build_root}/")
        }),
    )
    .await?;
    let (codex, agy, claude) = (
        fs::canonicalize(&mocks.codex)?,
        fs::canonicalize(&mocks.agy)?,
        fs::canonicalize(&mocks.claude)?,
    );
    assert_eq!(config.codex_path.as_deref(), codex.to_str());
    assert_eq!(config.agy_path.as_deref(), agy.to_str());
    assert_eq!(config.claude_path.as_deref(), claude.to_str());
    assert_eq!(config.excluded_build_root.as_deref(), Some(build_root));
    assert_eq!(get_ok::<CliConfig>(server.addr, CONFIG_PATH).await?, config);

    let settings: CliSettingsResponse = get_ok(server.addr, "/v1/cli/settings").await?;
    let tools: Vec<_> = settings
        .tools
        .iter()
        .map(|tool| {
            (
                tool.tool,
                tool.effective_path.as_deref(),
                tool.version.as_deref(),
                tool.login_state,
            )
        })
        .collect();
    assert_eq!(tools.len(), 3);
    assert_eq!(
        tools[0],
        (
            CliProvider::Codex,
            codex.to_str(),
            Some("codex-cli 1.2.3"),
            CliLoginState::LoggedIn
        )
    );
    assert_eq!((tools[1].0, tools[1].1), (CliProvider::Agy, agy.to_str()));
    assert_eq!(
        tools[2],
        (
            CliProvider::Claude,
            claude.to_str(),
            Some("2.1.333 (Claude Code)"),
            CliLoginState::LoggedIn
        )
    );

    let quotas: CliQuotasResponse =
        get_ok(server.addr, "/v1/cli/quotas?force_refresh=true").await?;
    assert_eq!(
        [
            quotas.codex_state,
            quotas.antigravity.state,
            quotas.claude.state
        ],
        [CliQuotaState::Unavailable; 3]
    );
    assert_eq!(quotas.observed_at_ms, None);

    let cleared = put_cli_config(server.addr, &json!({"excluded_build_root": "   "})).await?;
    assert_eq!(cleared.excluded_build_root, None);

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn settings_query_cannot_weaken_excluded_build_root() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-runner-sec-")?;
    let mocks = ProbeMocks::write(dir.path())?;
    let excluded = dir.path().join("excluded-root");
    fs::create_dir(&excluded)?;
    let canary = dir.path().join("canary.log");
    let forbidden = write_executable(
        &excluded,
        "forbidden-cli",
        &format!("#!/bin/sh\necho executed >> \"{}\"\n", canary.display()),
    )?;
    let server = TestServer::start(4).await?;
    put_cli_config(
        server.addr,
        &json!({
            "codex_path": mocks.codex, "agy_path": mocks.agy,
            "excluded_build_root": fs::canonicalize(&excluded)?
        }),
    )
    .await?;

    for weaker_root in ["", "/tmp/other-root"] {
        let settings: CliSettingsResponse = get_ok(
            server.addr,
            &format!(
                "/v1/cli/settings?excluded_build_root={weaker_root}&claude_path={}",
                forbidden.display()
            ),
        )
        .await?;
        let claude = settings
            .tools
            .iter()
            .find(|tool| tool.tool == CliProvider::Claude)
            .ok_or("missing claude settings entry")?;
        assert_ne!(claude.effective_path.as_deref(), forbidden.to_str());
        assert!(!canary.exists(), "forbidden script must never execute");
    }
    assert_refused(
        server.addr,
        Method::GET,
        "/v1/cli/settings?excluded_build_root=relative/bad",
        None,
        StatusCode::BAD_REQUEST,
        "INVALID_EXCLUDED_BUILD_ROOT",
    )
    .await?;

    server.stop().await;
    Ok(())
}

fn spawn_group(program: &Path, args: &[&str]) -> TestResult<SpawnedProcessHandle> {
    let args: Vec<_> = args.iter().map(Into::into).collect();
    Ok(spawn_group_isolated_with_stdio(
        program,
        &args,
        Path::new("/"),
        &BTreeMap::new(),
        [Stdio::null(), Stdio::null(), Stdio::null()],
    )?)
}

fn ledger_entry(run_id: &str, group: &SpawnedProcessHandle) -> ActiveProcessLedgerEntry {
    ActiveProcessLedgerEntry::from_ownership(run_id.to_owned(), group.ownership().clone())
}

#[tokio::test]
async fn restart_restores_config_and_sweeps_only_verified_orphans() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-state-")?;
    let state_dir = dir.path().join("runner-state");
    let mocks = ProbeMocks::write(dir.path())?;

    let first_boot = TestServer::start_with_state_dir(4, &state_dir).await?;
    let saved = put_cli_config(
        first_boot.addr,
        &json!({"codex_path": mocks.codex, "agy_path": mocks.agy, "claude_path": mocks.claude}),
    )
    .await?;
    first_boot.stop().await;

    let grandchild_file = dir.path().join("orphan-grandchild.pid");
    let orphan_script = write_executable(
        dir.path(),
        "orphan-leader",
        &format!(
            "#!/bin/sh\nsleep 60 &\necho $! > \"{}\"\nwait\n",
            grandchild_file.display()
        ),
    )?;
    let sleep = Path::new("/bin/sleep");
    let orphan = spawn_group(&orphan_script, &[])?;
    let other_start = spawn_group(sleep, &["60"])?;
    let other_boot = spawn_group(sleep, &["60"])?;
    wait_for_files(&[&grandchild_file]).await?;
    let grandchild_pid = read_pid_file(&grandchild_file)?;

    let ledger = [
        ledger_entry("orphan-verified", &orphan),
        ActiveProcessLedgerEntry {
            start_time: "Thu Jan  1 00:00:00 1970".to_owned(),
            ..ledger_entry("stale-start-time", &other_start)
        },
        ActiveProcessLedgerEntry {
            boot_id: "different-boot-session".to_owned(),
            ..ledger_entry("stale-boot-id", &other_boot)
        },
    ];
    fs::write(
        state_dir.join("active_processes.json"),
        serde_json::to_vec(&ledger)?,
    )?;

    let second_boot = TestServer::start_with_state_dir(4, &state_dir).await?;
    assert!(!is_pid_alive(orphan.ownership().pid) && !is_pid_alive(grandchild_pid));
    for bystander in [&other_start, &other_boot] {
        assert!(is_pid_alive(bystander.ownership().pid));
    }
    assert!(read_process_ledger(&state_dir)?.is_empty());
    assert_eq!(
        get_ok::<CliConfig>(second_boot.addr, CONFIG_PATH).await?,
        saved
    );

    second_boot.stop().await;
    Ok(())
}

#[tokio::test]
async fn observed_rate_limit_is_reported_by_passive_quotas() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-quota-")?;
    let claude = write_executable(
        dir.path(),
        "mock-claude-rl",
        r#"#!/bin/sh
printf '%s\n' '{"type":"system","subtype":"init","model":"claude-sonnet-5-5"}'
printf '%s\n' '{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","resetsAt":1795309200,"rateLimitType":"five_hour"}}'
printf '%s\n' '{"type":"result","subtype":"error_during_execution","is_error":true,"result":"5-hour limit reached"}'
exit 1
"#,
    )?;
    let server = TestServer::start(4).await?;

    let limited = post_run_json(
        server.addr,
        run_body("run-claude-quota", "claude", &claude, "trigger quota"),
    )
    .await?;
    assert_eq!(
        (limited.execution_status, limited.error_code),
        (
            ExecutionStatus::Unavailable,
            Some(CliErrorCode::CliQuotaExhausted)
        )
    );
    let detail = limited.rate_limit.as_ref().ok_or("missing rate_limit")?;
    assert_eq!(
        (detail.resets_at_sec, detail.window_kind.as_deref()),
        (Some(1_795_309_200), Some("five_hour"))
    );

    let passive: CliQuotasResponse = get_ok(server.addr, "/v1/cli/quotas").await?;
    assert_eq!(
        (passive.claude.state, passive.claude.error_code),
        (
            CliQuotaState::Limited,
            Some(CliErrorCode::CliQuotaExhausted)
        )
    );
    assert!(passive.claude.windows.is_empty() && passive.claude.observed_at_ms.is_some());
    assert_eq!(passive.claude.rate_limit, limited.rate_limit);

    // A forced refresh without provider credentials must not replace the observation.
    let refreshed: CliQuotasResponse =
        get_ok(server.addr, "/v1/cli/quotas?force_refresh=true").await?;
    assert_eq!(
        (refreshed.claude.state, refreshed.antigravity.state),
        (CliQuotaState::Limited, CliQuotaState::Unavailable)
    );
    assert_eq!(
        (refreshed.observed_at_ms, refreshed.claude.observed_at_ms),
        (passive.observed_at_ms, passive.claude.observed_at_ms)
    );

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn catalog_policy_clamps_effort_and_structured_output_removes_its_temp_schema() -> TestResult
{
    let dir = TempIsolatedCwd::new("heterarchy-http-catalog-")?;
    let codex = write_executable(
        dir.path(),
        "mock-codex-schema",
        r#"#!/bin/sh
SCHEMA_PATH=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--output-schema" ]; then shift; SCHEMA_PATH="$1"; fi
  shift
done
if [ ! -f "$SCHEMA_PATH" ]; then printf 'missing schema\n' >&2; exit 2; fi
printf '{"type":"item.completed","item":{"type":"agent_message","text":"%s"}}\n' "$SCHEMA_PATH"
printf '{"type":"turn.completed"}\n'
"#,
    )?;
    let agy = write_executable(
        dir.path(),
        "mock-agy-catalog",
        r#"#!/bin/sh
EFF=""; SCHEMA="no"
while [ $# -gt 0 ]; do
  case "$1" in --effort) shift; EFF="$1" ;; --json-schema) shift; [ -n "$1" ] && SCHEMA="yes" ;; esac
  shift
done
printf '{"event":"result","conversation_id":"c-catalog","result":{"status":"SUCCESS","response":"eff=%s;has_schema=%s"}}\n' "$EFF" "$SCHEMA"
"#,
    )?;
    let server = TestServer::start(4).await?;
    assert_refused(
        server.addr,
        Method::PUT,
        CONFIG_PATH,
        Some(&json!({"catalog_policy": {"retired_model_ids": ["--inject"]}})),
        StatusCode::BAD_REQUEST,
        "INVALID_CATALOG_POLICY",
    )
    .await?;
    put_cli_config(
        server.addr,
        &json!({
            "catalog_policy": {
                "catalog_version": "2026.12.9",
                "retired_model_ids": ["custom-retired-model"],
                "models": [{"id": "gemini-5-clamped", "provider": "agy", "effects": ["low", "medium"], "max_effect": "medium"}]
            }
        }),
    )
    .await?;

    let mut retired = run_body("catalog-retired", "codex", &codex, "hi");
    retired["model_id"] = json!("custom-retired-model");
    let mut bad_schema = run_body("catalog-bad-schema", "codex", &codex, "hi");
    bad_schema["output_json_schema"] = json!("bad");
    for body in [retired, bad_schema] {
        assert_refused(
            server.addr,
            Method::POST,
            "/v1/runs",
            Some(&body),
            StatusCode::BAD_REQUEST,
            "INVALID_RUN_REQUEST",
        )
        .await?;
    }

    let schema = json!({"type": "object", "properties": {"verdict": {"type": "string"}}, "required": ["verdict"]});
    let mut codex_run = run_body("catalog-codex-schema", "codex", &codex, "verdict");
    codex_run["output_json_schema"] = schema.clone();
    let codex_reply = post_run_json(server.addr, codex_run)
        .await?
        .reply
        .ok_or("missing schema path")?;
    assert!(!Path::new(&codex_reply).exists());

    let mut agy_run = run_body("catalog-agy-clamp", "agy", &agy, "structured");
    agy_run["model_id"] = json!("gemini-5-clamped");
    agy_run["effect"] = json!("xhigh");
    agy_run["output_json_schema"] = schema;
    let agy_response = post_run_json(server.addr, agy_run).await?;
    assert_eq!(
        agy_response.reply.as_deref(),
        Some("eff=medium;has_schema=yes")
    );

    server.stop().await;
    Ok(())
}

async fn probe(addr: SocketAddr, server_id: &str) -> TestResult<McpServerProbeResponse> {
    let path = format!("/v1/mcp/servers/{server_id}/probe");
    ok_json(addr, Method::POST, &path, None).await
}

#[tokio::test]
async fn partial_config_sync_keeps_mcp_servers_and_only_explicit_empty_clears_them() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-partial-put")?;
    let state_dir = dir.path().join("state");
    let codex = write_executable(dir.path(), "mock-codex", scripts::CODEX_OK)?;
    let server = TestServer::start_with_state_dir(4, &state_dir).await?;

    let workspace_id = "2d89ddca-c911-4263-bd0a-b3322ee6d9ef";
    let mut stdio = mcp::stdio_server(
        "global_stdio",
        &mcp::write_counting_mcp_server(dir.path())?,
        "read_only",
        &[],
    );
    stdio["args"] = json!([dir.path().join("init.log")]);
    stdio["env"] = json!({"MCP_SECRET_TOKEN": "keep-secret-99"});
    let mut remote = mcp::http_server("sky-backcraft", "https://mcp.example.com/mcp", "read_only");
    remote["scope"] = json!("workspace");
    remote["workspace_ids"] = json!([workspace_id]);
    put_cli_config(
        server.addr,
        &json!({
            "catalog_policy": {"catalog_version": "2026.12.14", "retired_model_ids": ["retired-check"], "models": []},
            "mcp_servers": [stdio, remote]
        }),
    )
    .await?;
    let daemon_pid = probe(server.addr, "global_stdio")
        .await?
        .pid
        .ok_or("missing pre-warmed stdio pid")?;

    let catalog_version = |config: &CliConfig| {
        config
            .catalog_policy
            .as_ref()
            .and_then(|policy| policy.catalog_version.clone())
    };
    let synced = put_cli_config(
        server.addr,
        &json!({"codex_path": codex, "agy_path": null, "claude_path": null, "excluded_build_root": null}),
    )
    .await?;
    assert_eq!(catalog_version(&synced).as_deref(), Some("2026.12.14"));
    let scopes: Vec<_> = synced
        .mcp_servers
        .iter()
        .map(|registration| registration.scope)
        .collect();
    assert_eq!(scopes, [McpScope::Global, McpScope::Workspace]);
    assert_eq!(synced.mcp_servers[1].workspace_ids, [workspace_id]);
    assert!(is_pid_alive(daemon_pid));
    assert!(fs::read_to_string(state_dir.join("cli_config.json"))?.contains("keep-secret-99"));

    let cleared = put_cli_config(server.addr, &json!({"mcp_servers": []})).await?;
    assert!(cleared.mcp_servers.is_empty());
    assert_eq!(catalog_version(&cleared).as_deref(), Some("2026.12.14"));
    assert!(wait_for_pid_death(daemon_pid).await);

    server.stop().await;
    Ok(())
}
