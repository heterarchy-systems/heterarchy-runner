//! Loopback HTTP contract tests for `/healthz`, `/v1/cli/{config,settings,quotas}`,
//! `/v1/runs` execution, excluded build-root enforcement, priority lanes, catalog policy SSOT,
//! rate limits, boot orphan sweep, and first-event watchdog termination.

mod support;

use std::fs;
use std::net::SocketAddr;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use axum::http::{Method, StatusCode};
use heterarchy_runner_backend::ActiveProcessLedgerEntry;
use heterarchy_runner_core::{
    CliConfig, CliErrorCode, CliLoginState, CliProvider, CliQuotaState, CliQuotasResponse,
    CliRunResponse, CliSettingsResponse, ExecutionStatus, HealthResponse,
    ProcessReclamationOutcome, TempIsolatedCwd, inspect_process_ownership, is_pid_alive,
};
use serde_json::{Value, json};

use support::{
    TestError, TestResult, TestServer, assert_error_envelope, hang_mock_script, http_json,
    loopback_test_config, post_run_json, put_cli_config, quick_reply_mock_script, read_pid_file,
    wait_for_files, wait_for_pid_death, write_config_mocks, write_executable_script,
};

async fn assert_invalid_cli_configs_rejected(
    addr: SocketAddr,
    plain_text_path: &str,
) -> TestResult {
    for payload in [
        json!({"excluded_build_root": "/"}),
        json!({"excluded_build_root": "/Volumes/../ExternalSSD/RustBuild"}),
        json!({"codex_path": "/Volumes/ExternalSSD/RustBuild/runner/fake-codex", "excluded_build_root": "/Volumes/ExternalSSD/RustBuild"}),
        json!({"codex_path": plain_text_path, "excluded_build_root": "/Volumes/ExternalSSD/RustBuild"}),
        json!({"claude_path": "/Volumes/ExternalSSD/RustBuild/fake-claude", "excluded_build_root": "/Volumes/ExternalSSD/RustBuild"}),
    ] {
        let (st, bytes) = http_json(addr, Method::PUT, "/v1/cli/config", Some(&payload)).await?;
        assert_error_envelope(st, &bytes, StatusCode::BAD_REQUEST, "INVALID_CLI_PATH")?;
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn config_settings_quotas_and_healthz_contract() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-cfg-")?;
    let (mock_codex, mock_agy, mock_claude, plain_text) = write_config_mocks(dir.path())?;
    let server = TestServer::start(8, None).await?;

    let (status, bytes) = http_json(server.addr, Method::GET, "/healthz", None).await?;
    assert_eq!(status, StatusCode::OK);
    let health: HealthResponse = serde_json::from_slice(&bytes)?;
    assert_eq!(
        (health.status.as_str(), health.service.as_str()),
        ("alive", "heterarchy-runner")
    );
    assert!(!health.boot_id.is_empty() && !health.runner_instance_id.is_empty());
    assert_eq!((health.active_runs, health.max_concurrent_runs), (0, 8));

    assert_invalid_cli_configs_rejected(server.addr, plain_text.to_str().ok_or("utf8")?).await?;

    let (st, put_bytes) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&json!({
            "codex_path": mock_codex.to_str().ok_or("utf8")?,
            "agy_path": mock_agy.to_str().ok_or("utf8")?,
            "claude_path": mock_claude.to_str().ok_or("utf8")?,
            "excluded_build_root": "/Volumes/ExternalSSD/RustBuild/",
        })),
    )
    .await?;
    let (canon_codex, canon_agy, canon_claude) = (
        fs::canonicalize(&mock_codex)?,
        fs::canonicalize(&mock_agy)?,
        fs::canonicalize(&mock_claude)?,
    );
    assert_eq!(st, StatusCode::OK);
    let cfg: CliConfig = serde_json::from_slice(&put_bytes)?;
    assert_eq!(cfg.codex_path.as_deref(), canon_codex.to_str());
    assert_eq!(cfg.agy_path.as_deref(), canon_agy.to_str());
    assert_eq!(cfg.claude_path.as_deref(), canon_claude.to_str());
    assert_eq!(
        cfg.excluded_build_root.as_deref(),
        Some("/Volumes/ExternalSSD/RustBuild")
    );

    let (st, get_bytes) = http_json(server.addr, Method::GET, "/v1/cli/config", None).await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<CliConfig>(&get_bytes)?, cfg);

    let (st, settings_bytes) =
        http_json(server.addr, Method::GET, "/v1/cli/settings", None).await?;
    assert_eq!(st, StatusCode::OK);
    let settings: CliSettingsResponse = serde_json::from_slice(&settings_bytes)?;
    assert_eq!(settings.tools.len(), 3);
    assert_eq!(
        settings.tools[0].version.as_deref(),
        Some("codex-cli 1.2.3")
    );
    assert_eq!(
        settings.tools[1].effective_path.as_deref(),
        canon_agy.to_str()
    );
    assert_eq!(settings.tools[2].tool, CliProvider::Claude);
    assert_eq!(
        settings.tools[2].effective_path.as_deref(),
        canon_claude.to_str()
    );
    assert_eq!(
        settings.tools[2].version.as_deref(),
        Some("2.1.333 (Claude Code)")
    );
    assert_eq!(settings.tools[2].login_state, CliLoginState::LoggedIn);

    let (cold_st, cold_bytes) = http_json(
        server.addr,
        Method::GET,
        "/v1/cli/quotas?force_refresh=true",
        None,
    )
    .await?;
    assert_eq!(cold_st, StatusCode::OK);
    let cold_quotas: CliQuotasResponse = serde_json::from_slice(&cold_bytes)?;
    assert_eq!(
        (
            cold_quotas.codex_state,
            cold_quotas.antigravity.state,
            cold_quotas.claude.state,
            cold_quotas.observed_at_ms
        ),
        (
            CliQuotaState::Unavailable,
            CliQuotaState::Unavailable,
            CliQuotaState::Unavailable,
            None
        )
    );

    let (st, clear_bytes) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&json!({
            "codex_path": mock_codex.to_str().ok_or("utf8")?,
            "agy_path": mock_agy.to_str().ok_or("utf8")?,
            "claude_path": mock_claude.to_str().ok_or("utf8")?,
            "excluded_build_root": "   ",
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<CliConfig>(&clear_bytes)?.excluded_build_root,
        None
    );

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn one_shot_codex_unbound_sanitizes_tmpdir_and_removes_isolated_cwd() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-codex-")?;
    let (arg_log, env_log, cwd_log) = (
        dir.path().join("captured-args.txt"),
        dir.path().join("captured-env.txt"),
        dir.path().join("captured-cwd.txt"),
    );

    let mock_codex = write_executable_script(
        dir.path(),
        "mock-codex",
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$@" > "{}"
printf 'TMPDIR=%s\nPWD=%s\nWS=%s\n' "$TMPDIR" "$PWD" "$HETERARCHY_WORKSPACE_ID" > "{}"
pwd > "{}"
echo '{{"type":"thread.started","thread_id":"th-1"}}'
echo '{{"type":"item.completed","item":{{"type":"reasoning","text":"checked workspace"}}}}'
echo '{{"type":"item.completed","item":{{"type":"agent_message","text":"codex reply ok"}}}}'
echo '{{"type":"turn.completed"}}'
"#,
            arg_log.display(),
            env_log.display(),
            cwd_log.display()
        ),
    )?;

    let server = TestServer::start(4, None).await?;
    let ambient_tmpdir = std::env::var("TMPDIR").ok().filter(|raw| {
        let trimmed = raw.trim().trim_end_matches('/');
        !trimmed.is_empty()
            && trimmed.starts_with('/')
            && trimmed != "/tmp"
            && trimmed != "/private/tmp"
    });
    let excluded_root = ambient_tmpdir
        .as_deref()
        .unwrap_or("/Volumes/ExternalSSD/RustBuild");
    put_cli_config(server.addr, &json!({"excluded_build_root": excluded_root})).await?;

    let (st, resp) = post_run_json(
        server.addr,
        json!({
            "run_id": "run-codex-1", "provider": "codex",
            "binary_override": mock_codex.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.3-astra", "effect": "ultra", "prompt": "hello",
            "env_context": {"workspace_id": "ws-42"}
        }),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(resp.execution_status, ExecutionStatus::Completed);
    assert_eq!(resp.reply.as_deref(), Some("codex reply ok"));
    assert_eq!(resp.reasoning_summary.as_deref(), Some("checked workspace"));
    assert!(!resp.workspace_bound && resp.pid.is_some() && resp.pgid == resp.pid);

    let captured_env = fs::read_to_string(&env_log)?;
    assert!(captured_env.contains("TMPDIR=/tmp\n") && captured_env.contains("WS=ws-42\n"));
    let isolated_cwd = fs::read_to_string(&cwd_log)?.trim().to_owned();
    assert!(
        isolated_cwd.contains("heterarchy-runner-cwd-") && !isolated_cwd.starts_with(excluded_root)
    );
    assert!(!Path::new(&isolated_cwd).exists());
    let captured_args = fs::read_to_string(&arg_log)?;
    for expected in [
        "gpt-6.3-astra",
        "model_reasoning_effort=\"ultra\"",
        "model_provider=\"openai\"",
        "openai_base_url=\"\"",
        "features.shell_tool=false",
    ] {
        assert!(captured_args.contains(expected));
    }

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn one_shot_agy_permissions_and_excluded_workspace_rejection() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-agy-ws-")?;
    let ws_dir = dir.path().join("workspace");
    let excluded_existing_dir = dir.path().join("excluded-build-root");
    let excluded_existing_ws = excluded_existing_dir.join("runner");
    fs::create_dir_all(&ws_dir)?;
    fs::create_dir_all(&excluded_existing_ws)?;
    let arg_log = dir.path().join("captured-args.txt");

    let mock_agy = write_executable_script(
        dir.path(),
        "mock-agy",
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$@" > "{}"
echo '{{"event":"init","conversation_id":"11111111-2222-4333-8444-555555555555","init":{{"model":"gemini-4-hydrogen"}}}}'
echo '{{"event":"result","conversation_id":"11111111-2222-4333-8444-555555555555","result":{{"status":"SUCCESS","response":"agy reply ok"}}}}'
"#,
            arg_log.display()
        ),
    )?;
    let mock_agy_str = mock_agy.to_str().ok_or("utf8")?;

    let server = TestServer::start(4, None).await?;
    let (st, agy_resp) = post_run_json(
        server.addr,
        json!({
            "run_id": "run-agy-settings", "provider": "agy", "binary_override": mock_agy_str,
            "model_id": "gemini-4-hydrogen", "effect": "ultra",
            "workspace_path": ws_dir.to_str().ok_or("utf8")?,
            "approval_mode": "read-only", "enable_web_search": true, "prompt": "inspect"
        }),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(agy_resp.execution_status, ExecutionStatus::Completed);
    assert!(agy_resp.workspace_bound);
    let agy_args = fs::read_to_string(&arg_log)?;
    for expected in [
        "--settings",
        "command(rg)",
        "read_url(*)",
        "write_file(*)",
        "xhigh",
    ] {
        assert!(agy_args.contains(expected));
    }

    for (excluded_root, ws, run_id) in [
        (
            "/Volumes/ExternalSSD/RustBuild",
            "/Volumes/ExternalSSD/RustBuild/runner",
            "run-bad-ws",
        ),
        (
            excluded_existing_dir.to_str().ok_or("utf8")?,
            excluded_existing_ws.to_str().ok_or("utf8")?,
            "run-bad-existing-ws",
        ),
    ] {
        put_cli_config(server.addr, &json!({"excluded_build_root": excluded_root})).await?;
        let (st, bad_ws) = post_run_json(
            server.addr,
            json!({
                "run_id": run_id, "provider": "agy", "binary_override": mock_agy_str,
                "model_id": "gemini-4-hydrogen", "effect": "high",
                "workspace_path": ws, "prompt": "nope"
            }),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            (bad_ws.execution_status, bad_ws.error_code),
            (
                ExecutionStatus::Failed,
                Some(CliErrorCode::CliInvalidWorkspace)
            )
        );
    }

    server.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn one_shot_runs_classify_errors_enforce_timeout_and_cli_busy_saturation() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-err-")?;
    let mock_codex = write_executable_script(
        dir.path(),
        "mock-codex",
        r#"#!/bin/sh
if printf '%s' "$*" | grep -q "AUTH_FAIL"; then echo "401 Unauthorized: login required" >&2; exit 1; fi
if printf '%s' "$*" | grep -q "ROUTE_FAIL"; then echo '{"type":"turn.failed","error":{"message":"ECONNREFUSED route unavailable"}}'; exit 1; fi
if printf '%s' "$*" | grep -q "MISSING_OUT"; then echo '{"type":"thread.started","thread_id":"th-empty"}'; exit 0; fi
if printf '%s' "$*" | grep -q "SLEEP_LONG"; then sleep 5; exit 0; fi
echo '{"type":"thread.started","thread_id":"th-ok"}'
echo '{"type":"item.completed","item":{"type":"agent_message","text":"ok"}}'
echo '{"type":"turn.completed"}'
"#,
    )?;
    let server = TestServer::start(1, None).await?;
    put_cli_config(
        server.addr,
        &json!({"codex_path": mock_codex.to_str().ok_or("utf8")?}),
    )
    .await?;

    for (run_id, prompt, timeout_ms, exp_status, exp_code) in [
        (
            "run-auth",
            "AUTH_FAIL",
            None,
            ExecutionStatus::Unavailable,
            CliErrorCode::CliAuthRequired,
        ),
        (
            "run-route",
            "ROUTE_FAIL",
            None,
            ExecutionStatus::Failed,
            CliErrorCode::CliRouteUnavailable,
        ),
        (
            "run-missing",
            "MISSING_OUT",
            None,
            ExecutionStatus::Failed,
            CliErrorCode::CliOutputMissing,
        ),
        (
            "run-timeout",
            "SLEEP_LONG",
            Some(200_u64),
            ExecutionStatus::Failed,
            CliErrorCode::CliTimeout,
        ),
    ] {
        let mut body = json!({"run_id": run_id, "provider": "codex", "model_id": "gpt-6.2-astra", "effect": "high", "prompt": prompt});
        if let Some(ms) = timeout_ms
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert("timeout_ms".to_owned(), json!(ms));
        }
        let (_, resp) = post_run_json(server.addr, body).await?;
        assert_eq!(
            (resp.execution_status, resp.error_code),
            (exp_status, Some(exp_code))
        );
    }

    let addr = server.addr;
    let holder = tokio::spawn(async move {
        post_run_json(
            addr,
            json!({"run_id": "run-holder", "provider": "codex", "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "SLEEP_LONG", "timeout_ms": 700}),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let (_, h_bytes) = http_json(server.addr, Method::GET, "/healthz", None).await?;
    assert_eq!(
        serde_json::from_slice::<HealthResponse>(&h_bytes)?.active_runs,
        1
    );

    let (_, busy_resp) = post_run_json(
        server.addr,
        json!({"run_id": "run-busy-2", "provider": "codex", "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "hello"}),
    )
    .await?;
    assert_eq!(
        (busy_resp.execution_status, busy_resp.error_code),
        (ExecutionStatus::Unavailable, Some(CliErrorCode::CliBusy))
    );

    let _ = holder.await?;
    let (_, h_after) = http_json(server.addr, Method::GET, "/healthz", None).await?;
    assert_eq!(
        serde_json::from_slice::<HealthResponse>(&h_after)?.active_runs,
        0
    );

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn one_shot_runs_enforce_output_limits_for_stdout_and_stderr() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-outlim-")?;
    let big_stdout_bin = write_executable_script(
        dir.path(),
        "mock-big-stdout",
        "#!/bin/sh\nyes aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | head -c 2200000\n",
    )?;
    let big_stderr_bin = write_executable_script(
        dir.path(),
        "mock-big-stderr",
        "#!/bin/sh\nyes eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee | head -c 300000 >&2\n",
    )?;

    let server = TestServer::start(2, None).await?;
    for (run_id, bin, expect_stdout_trunc) in [
        ("run-big-stdout", &big_stdout_bin, true),
        ("run-big-stderr", &big_stderr_bin, false),
    ] {
        let (st, resp) = post_run_json(
            server.addr,
            json!({
                "run_id": run_id, "provider": "codex",
                "binary_override": bin.to_str().ok_or("utf8")?,
                "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "flood"
            }),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            (resp.execution_status, resp.error_code),
            (ExecutionStatus::Failed, Some(CliErrorCode::CliOutputLimit))
        );
        assert!(if expect_stdout_trunc {
            resp.stdout_truncated
        } else {
            resp.stderr_truncated
        });
    }

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn one_shot_runs_validate_and_forward_image_paths_for_codex_and_agy() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-images-")?;
    let media_dir = dir.path().join("media");
    fs::create_dir(&media_dir)?;
    let (png, svg_spoof) = (media_dir.join("shot.png"), media_dir.join("bad.png"));
    fs::write(&png, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")?;
    fs::write(&svg_spoof, b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>")?;

    let arg_log = dir.path().join("image-args.log");
    let codex_echo = write_executable_script(
        dir.path(),
        "mock-codex-img",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\necho '{{\"type\":\"item.completed\",\"item\":{{\"type\":\"agent_message\",\"text\":\"ok\"}}}}'\n",
            arg_log.display()
        ),
    )?;
    let agy_echo = write_executable_script(
        dir.path(),
        "mock-agy-img",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\necho '{{\"event\":\"result\",\"result\":{{\"status\":\"SUCCESS\",\"response\":\"ok\"}}}}'\n",
            arg_log.display()
        ),
    )?;

    let server = TestServer::start(4, None).await?;
    let (png_str, spoof_str) = (
        png.to_str().ok_or("utf8")?,
        svg_spoof.to_str().ok_or("utf8")?,
    );

    for (run_id, provider, bin, model, prompt) in [
        (
            "img-codex-ok",
            "codex",
            &codex_echo,
            "gpt-6.2-astra",
            "inspect png",
        ),
        (
            "img-agy-ok",
            "agy",
            &agy_echo,
            "gemini-4-hydrogen",
            "inspect agy",
        ),
    ] {
        let (st, _) = http_json(
            server.addr,
            Method::POST,
            "/v1/runs",
            Some(&json!({
                "run_id": run_id, "provider": provider, "binary_override": bin.to_str().ok_or("utf8")?,
                "model_id": model, "effect": "high", "image_paths": [png_str], "prompt": prompt
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
    }

    let (st_bad, bad_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&json!({
            "run_id": "img-spoof-reject", "provider": "agy",
            "binary_override": agy_echo.to_str().ok_or("utf8")?,
            "model_id": "gemini-4-hydrogen", "effect": "high",
            "image_paths": [spoof_str], "prompt": "must reject"
        })),
    )
    .await?;
    assert_error_envelope(
        st_bad,
        &bad_bytes,
        StatusCode::BAD_REQUEST,
        "INVALID_RUN_REQUEST",
    )?;

    let logged = fs::read_to_string(&arg_log)?;
    assert!(logged.contains(&format!(
        "-i {} -- inspect png",
        fs::canonicalize(&png)?.display()
    )));
    assert!(logged.contains(&format!(
        "--add-dir {}",
        fs::canonicalize(&media_dir)?.display()
    )));
    assert!(logged.contains("[ATTACHED_IMAGES]"));

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn query_cannot_weaken_excluded_build_root_via_settings() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-runner-sec-")?;
    let excluded_dir = dir.path().join("excluded-root");
    fs::create_dir_all(&excluded_dir)?;
    let canary_log = dir.path().join("canary.log");
    let forbidden_script = write_executable_script(
        &excluded_dir,
        "forbidden-cli",
        &format!(
            "#!/bin/sh\necho executed >> \"{}\"\nexit 0\n",
            canary_log.display()
        ),
    )?;
    let server = TestServer::start(4, None).await?;
    let excluded_canon = fs::canonicalize(&excluded_dir)?;
    put_cli_config(
        server.addr,
        &json!({"excluded_build_root": excluded_canon.to_str().ok_or("utf8")?}),
    )
    .await?;

    let forbidden_str = forbidden_script.to_str().ok_or("utf8")?;
    for query in [
        format!("/v1/cli/settings?excluded_build_root=&claude_path={forbidden_str}"),
        format!("/v1/cli/settings?excluded_build_root=/tmp/other-root&claude_path={forbidden_str}"),
    ] {
        let (s_st, s_bytes) = http_json(server.addr, Method::GET, &query, None).await?;
        assert_eq!(s_st, StatusCode::OK);
        let settings: CliSettingsResponse = serde_json::from_slice(&s_bytes)?;
        let claude = settings
            .tools
            .iter()
            .find(|tool| tool.tool == CliProvider::Claude)
            .ok_or("missing claude settings entry")?;
        assert_ne!(claude.effective_path.as_deref(), Some(forbidden_str));
        assert!(!canary_log.exists(), "forbidden script must never execute");
    }

    server.stop().await;
    Ok(())
}

struct TestChildGuard(std::process::Child);

impl TestChildGuard {
    fn id(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for TestChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_isolated_sleep(program: &Path, args: &[&str]) -> Result<TestChildGuard, TestError> {
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    Ok(TestChildGuard(child))
}

#[tokio::test]
async fn state_dir_persists_cli_config_and_boot_sweeps_only_verified_orphans() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-state-")?;
    let state_dir = dir.path().join("runner-state");
    let (mock_codex, mock_agy, mock_claude, _) = write_config_mocks(dir.path())?;

    let server1 = TestServer::start_with_state_dir(4, state_dir.clone()).await?;
    put_cli_config(
        server1.addr,
        &json!({
            "codex_path": mock_codex.to_str().ok_or("utf8")?,
            "agy_path": mock_agy.to_str().ok_or("utf8")?,
            "claude_path": mock_claude.to_str().ok_or("utf8")?,
        }),
    )
    .await?;
    server1.stop().await;

    let gc_pid_file = dir.path().join("orphan-grandchild.pid");
    let orphan_script = write_executable_script(
        dir.path(),
        "orphan-leader",
        &format!(
            "#!/bin/sh\nsleep 60 &\necho $! > \"{}\"\nwait\n",
            gc_pid_file.display()
        ),
    )?;
    let orphan_child = spawn_isolated_sleep(&orphan_script, &[])?;
    let mismatch_start_child = spawn_isolated_sleep(Path::new("/bin/sleep"), &["60"])?;
    let mismatch_boot_child = spawn_isolated_sleep(Path::new("/bin/sleep"), &["60"])?;
    wait_for_files(&[&gc_pid_file]).await?;
    let orphan_gc_pid = read_pid_file(&gc_pid_file)?;
    let orphan_owner = inspect_process_ownership(orphan_child.id())?.ok_or("orphan ownership")?;
    let mismatch_start_owner =
        inspect_process_ownership(mismatch_start_child.id())?.ok_or("mismatch start ownership")?;
    let mismatch_boot_owner =
        inspect_process_ownership(mismatch_boot_child.id())?.ok_or("mismatch boot ownership")?;

    let ledger = vec![
        ActiveProcessLedgerEntry::from_ownership("orphan-verified".to_owned(), orphan_owner),
        ActiveProcessLedgerEntry {
            run_id: "stale-start-time".to_owned(),
            pid: mismatch_start_owner.pid,
            pgid: mismatch_start_owner.pgid,
            boot_id: mismatch_start_owner.boot_id,
            start_time: "Thu Jan  1 00:00:00 1970".to_owned(),
        },
        ActiveProcessLedgerEntry {
            run_id: "stale-boot-id".to_owned(),
            pid: mismatch_boot_owner.pid,
            pgid: mismatch_boot_owner.pgid,
            boot_id: "different-boot-session".to_owned(),
            start_time: mismatch_boot_owner.start_time,
        },
    ];
    fs::write(
        state_dir.join("active_processes.json"),
        serde_json::to_vec(&ledger)?,
    )?;

    let server2 = TestServer::start_with_state_dir(4, state_dir.clone()).await?;
    let orphan_pid = orphan_child.id();
    drop(orphan_child);
    assert!(!is_pid_alive(orphan_pid) && !is_pid_alive(orphan_gc_pid));
    assert!(is_pid_alive(mismatch_start_child.id()) && is_pid_alive(mismatch_boot_child.id()));
    let remaining_ledger: Vec<ActiveProcessLedgerEntry> =
        serde_json::from_slice(&fs::read(state_dir.join("active_processes.json"))?)?;
    assert!(remaining_ledger.is_empty());
    drop((mismatch_start_child, mismatch_boot_child));

    let (get_st, get_bytes) = http_json(server2.addr, Method::GET, "/v1/cli/config", None).await?;
    assert_eq!(get_st, StatusCode::OK);
    let restored: CliConfig = serde_json::from_slice(&get_bytes)?;
    assert_eq!(
        restored.codex_path.as_deref(),
        fs::canonicalize(&mock_codex)?.to_str()
    );
    assert_eq!(
        restored.agy_path.as_deref(),
        fs::canonicalize(&mock_agy)?.to_str()
    );
    assert_eq!(
        restored.claude_path.as_deref(),
        fs::canonicalize(&mock_claude)?.to_str()
    );
    server2.stop().await;
    Ok(())
}

#[tokio::test]
async fn http_rate_limit_usage_receipt_and_passive_quotas_contract() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-r4-")?;
    let mock_claude_quota = write_executable_script(
        dir.path(),
        "mock-claude-rl",
        concat!(
            "#!/bin/sh\n",
            "printf '%s\\n' '{\"type\":\"system\",\"subtype\":\"init\",\"model\":\"claude-sonnet-5-5\"}'\n",
            "printf '%s\\n' '{\"type\":\"rate_limit_event\",\"rate_limit_info\":{\"status\":\"rejected\",\"resetsAt\":1795309200,\"rateLimitType\":\"five_hour\"}}'\n",
            "printf '%s\\n' '{\"type\":\"result\",\"subtype\":\"error_during_execution\",\"is_error\":true,\"result\":\"5-hour limit reached\"}'\n",
            "exit 1\n",
        ),
    )?;

    let server = TestServer::start(4, None).await?;
    let (run_st, resp) = post_run_json(
        server.addr,
        json!({
            "run_id": "run-r4-claude-quota", "provider": "claude",
            "binary_override": mock_claude_quota.to_str().ok_or("utf8")?,
            "model_id": "claude-sonnet-5-5", "effect": "high", "prompt": "trigger quota"
        }),
    )
    .await?;
    assert_eq!(run_st, StatusCode::OK);
    assert_eq!(
        (resp.execution_status, resp.error_code),
        (
            ExecutionStatus::Unavailable,
            Some(CliErrorCode::CliQuotaExhausted)
        )
    );
    let rl = resp
        .rate_limit
        .as_ref()
        .ok_or("missing rate_limit detail")?;
    assert_eq!(
        (rl.resets_at_sec, rl.window_kind.as_deref()),
        (Some(1_795_309_200), Some("five_hour"))
    );

    let (q0_st, q0_bytes) = http_json(server.addr, Method::GET, "/v1/cli/quotas", None).await?;
    assert_eq!(q0_st, StatusCode::OK);
    let q0: CliQuotasResponse = serde_json::from_slice(&q0_bytes)?;
    assert_eq!(
        (q0.claude.state, q0.claude.error_code),
        (
            CliQuotaState::Limited,
            Some(CliErrorCode::CliQuotaExhausted)
        )
    );
    assert!(q0.claude.windows.is_empty() && q0.claude.observed_at_ms.is_some());
    assert_eq!(
        q0.claude
            .rate_limit
            .as_ref()
            .and_then(|d| d.window_kind.as_deref()),
        Some("five_hour")
    );

    let (q1_st, q1_bytes) = http_json(
        server.addr,
        Method::GET,
        "/v1/cli/quotas?force_refresh=true",
        None,
    )
    .await?;
    assert_eq!(q1_st, StatusCode::OK);
    let q1: CliQuotasResponse = serde_json::from_slice(&q1_bytes)?;
    assert_eq!(
        (q1.claude.state, q1.antigravity.state),
        (CliQuotaState::Limited, CliQuotaState::Unavailable)
    );
    assert_eq!(
        (q1.observed_at_ms, q1.claude.observed_at_ms),
        (q0.observed_at_ms, q0.claude.observed_at_ms)
    );

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn unprotected_blocking_post_runs_disconnect_cancels_pgid_and_clears_ledger() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-post-drop-")?;
    let state_dir = dir.path().join("runner-state");
    let (leader_pid_file, gc_pid_file) = (
        dir.path().join("leader.pid"),
        dir.path().join("grandchild.pid"),
    );
    let mock_hang = write_executable_script(
        dir.path(),
        "mock-codex-blocking-drop",
        &hang_mock_script(&leader_pid_file, &gc_pid_file),
    )?;

    let server = TestServer::start_with_state_dir(4, state_dir.clone()).await?;
    let addr = server.addr;
    let bin_str = mock_hang.to_str().ok_or("utf8")?.to_owned();
    let client_task = tokio::spawn(async move {
        let _ = http_json(
            addr,
            Method::POST,
            "/v1/runs",
            Some(&json!({
                "run_id": "run-blocking-drop", "provider": "codex", "binary_override": bin_str,
                "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "hang until disconnect"
            })),
        )
        .await;
    });

    wait_for_files(&[&leader_pid_file, &gc_pid_file]).await?;
    let (leader_pid, gc_pid) = (
        read_pid_file(&leader_pid_file)?,
        read_pid_file(&gc_pid_file)?,
    );
    assert!(is_pid_alive(leader_pid) && is_pid_alive(gc_pid));

    client_task.abort();
    let _ = client_task.await;
    assert!(wait_for_pid_death(leader_pid).await && wait_for_pid_death(gc_pid).await);

    let ledger_path = state_dir.join("active_processes.json");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if server.state().active_runs_count() == 0
                && let Ok(raw) = fs::read(&ledger_path)
                && let Ok(entries) = serde_json::from_slice::<Vec<ActiveProcessLedgerEntry>>(&raw)
                && entries.is_empty()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await?;

    server.stop().await;
    Ok(())
}

fn lane_run_body(
    run_id: &str,
    provider: &str,
    bin: &Path,
    lane: &str,
    acquire_timeout_ms: Option<u64>,
) -> Result<Value, TestError> {
    let model = if provider == "agy" {
        "gemini-4-hydrogen"
    } else {
        "gpt-6.2-astra"
    };
    let mut body = json!({
        "run_id": run_id, "provider": provider, "binary_override": bin.to_str().ok_or("utf8")?,
        "model_id": model, "effect": "high", "priority_lane": lane, "prompt": "lane check"
    });
    if let Some(wait_ms) = acquire_timeout_ms
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("acquire_timeout_ms".to_owned(), json!(wait_ms));
    }
    Ok(body)
}

#[tokio::test]
async fn r5_priority_lanes_protect_interactive_slots_support_bounded_queue_and_per_provider_cap()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r5-lanes-")?;
    let (p1_file, gc1_file) = (dir.path().join("bg1.pid"), dir.path().join("bg1-gc.pid"));
    let (p2_file, gc2_file) = (dir.path().join("bg2.pid"), dir.path().join("bg2-gc.pid"));
    let hang1 =
        write_executable_script(dir.path(), "hang-1", &hang_mock_script(&p1_file, &gc1_file))?;
    let hang2 =
        write_executable_script(dir.path(), "hang-2", &hang_mock_script(&p2_file, &gc2_file))?;
    let fast_agy = write_executable_script(dir.path(), "fast-agy", quick_reply_mock_script("agy"))?;
    let fast_codex =
        write_executable_script(dir.path(), "fast-codex", quick_reply_mock_script("codex"))?;

    let mut config = loopback_test_config(3);
    config.interactive_reserved_slots = 1;
    config.per_provider_cap = Some(2);
    config.default_background_acquire_timeout_ms = 0;
    let server = TestServer::start_with_config(config).await?;
    let addr = server.addr;

    let (bg1_body, bg2_body) = (
        lane_run_body("bg-holder-1", "codex", &hang1, "background_dag", None)?,
        lane_run_body("bg-holder-2", "codex", &hang2, "background_dag", None)?,
    );
    let bg1 = tokio::spawn(async move { post_run_json(addr, bg1_body).await });
    let bg2 = tokio::spawn(async move { post_run_json(addr, bg2_body).await });
    wait_for_files(&[&p1_file, &p2_file]).await?;

    let (_, bg3) = post_run_json(
        addr,
        lane_run_body("bg-overflow-3", "agy", &fast_agy, "background_dag", Some(0))?,
    )
    .await?;
    assert_eq!(bg3.error_code, Some(CliErrorCode::CliBusy));

    let (_, codex_cap) = post_run_json(
        addr,
        lane_run_body(
            "int-codex-capped",
            "codex",
            &fast_codex,
            "interactive",
            None,
        )?,
    )
    .await?;
    assert_eq!(codex_cap.error_code, Some(CliErrorCode::CliBusy));

    let (_, int_agy) = post_run_json(
        addr,
        lane_run_body("int-agy-reserved", "agy", &fast_agy, "interactive", None)?,
    )
    .await?;
    assert_eq!(int_agy.execution_status, ExecutionStatus::Completed);
    assert_eq!(int_agy.reply.as_deref(), Some("fast-agy-ok"));

    let queued_body = lane_run_body(
        "bg-queued-4",
        "codex",
        &fast_codex,
        "background_dag",
        Some(5_000),
    )?;
    let queued = tokio::spawn(async move { post_run_json(addr, queued_body).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = http_json(addr, Method::POST, "/v1/runs/bg-holder-1/cancel", None).await?;
    let (_, queued_resp) = queued.await??;
    assert_eq!(queued_resp.execution_status, ExecutionStatus::Completed);
    assert_eq!(queued_resp.reply.as_deref(), Some("fast-codex-ok"));

    let _ = http_json(addr, Method::POST, "/v1/runs/bg-holder-2/cancel", None).await?;
    let _ = (bg1.await, bg2.await);
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn r5_catalog_policy_ssot_and_output_json_schema_end_to_end_with_temp_file_cleanup()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r5-ssot-")?;
    let codex_mock = write_executable_script(
        dir.path(),
        "mock-codex-schema",
        "#!/bin/sh\nSCHEMA_PATH=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--output-schema\" ]; then shift; SCHEMA_PATH=\"$1\"; fi\n  shift\ndone\nif [ -z \"$SCHEMA_PATH\" ] || [ ! -f \"$SCHEMA_PATH\" ]; then printf 'missing schema\\n' >&2; exit 2; fi\nprintf '{\"type\":\"thread.started\",\"thread_id\":\"t-schema\"}\\n'\nprintf '{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"%s\"}}\\n' \"$SCHEMA_PATH\"\nprintf '{\"type\":\"turn.completed\"}\\n'\n",
    )?;
    let agy_mock = write_executable_script(
        dir.path(),
        "mock-agy-ssot",
        "#!/bin/sh\nEFF=\"\"; SCHEMA=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in --effort) shift; EFF=\"$1\" ;; --json-schema) shift; SCHEMA=\"$1\" ;; esac\n  shift\ndone\nprintf '{\"event\":\"result\",\"conversation_id\":\"c-ssot\",\"result\":{\"status\":\"SUCCESS\",\"response\":\"eff=%s;has_schema=%s\"}}\\n' \"$EFF\" \"$([ -n \"$SCHEMA\" ] && echo yes || echo no)\"\n",
    )?;

    let server = TestServer::start(4, None).await?;
    let (bad_cfg_st, bad_cfg_bytes) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&json!({"catalog_policy": {"retired_model_ids": ["--inject"]}})),
    )
    .await?;
    assert_error_envelope(
        bad_cfg_st,
        &bad_cfg_bytes,
        StatusCode::BAD_REQUEST,
        "INVALID_CATALOG_POLICY",
    )?;

    put_cli_config(
        server.addr,
        &json!({
            "codex_path": codex_mock.to_str().ok_or("utf8")?,
            "agy_path": agy_mock.to_str().ok_or("utf8")?,
            "catalog_policy": {
                "catalog_version": "2026.12.9",
                "retired_model_ids": ["custom-retired-model"],
                "models": [{"id": "gemini-5-clamped", "provider": "agy", "effects": ["low", "medium"], "max_effect": "medium"}]
            }
        }),
    )
    .await?;

    for bad_req in [
        json!({"run_id": "r5-ret", "provider": "codex", "model_id": "custom-retired-model", "effect": "high", "prompt": "hi"}),
        json!({"run_id": "r5-bad-s", "provider": "codex", "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "hi", "output_json_schema": "bad"}),
    ] {
        let (st, _) = http_json(server.addr, Method::POST, "/v1/runs", Some(&bad_req)).await?;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    let schema = json!({"type": "object", "properties": {"verdict": {"type": "string"}}, "required": ["verdict"]});
    let (_, codex_resp) = post_run_json(
        server.addr,
        json!({"run_id": "r5-codex-schema", "provider": "codex", "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "verdict", "output_json_schema": schema}),
    )
    .await?;
    assert_eq!(codex_resp.execution_status, ExecutionStatus::Completed);
    let temp_schema_path = PathBuf::from(codex_resp.reply.as_deref().ok_or("missing schema path")?);
    assert!(
        !temp_schema_path.exists(),
        "temp schema file must be removed"
    );

    let (_, agy_resp) = post_run_json(
        server.addr,
        json!({"run_id": "r5-agy-clamp", "provider": "agy", "model_id": "gemini-5-clamped", "effect": "xhigh", "prompt": "structured", "output_json_schema": schema}),
    )
    .await?;
    assert_eq!(agy_resp.execution_status, ExecutionStatus::Completed);
    assert_eq!(agy_resp.reply.as_deref(), Some("eff=medium;has_schema=yes"));

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn f5_first_event_timeout_ms_watchdog_bounds_and_stall_termination() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-f5-watchdog-")?;
    let silent_stall =
        write_executable_script(dir.path(), "mock-silent-stall", "#!/bin/sh\nsleep 5\n")?;
    let server = TestServer::start(4, None).await?;
    let (st, resp): (_, CliRunResponse) = post_run_json(
        server.addr,
        json!({
            "run_id": "f5-first-event-stall", "provider": "codex",
            "binary_override": silent_stall.to_string_lossy(),
            "model_id": "gpt-6.2-astra", "effect": "high",
            "prompt": "hang without stdout", "timeout_ms": 10_000, "first_event_timeout_ms": 200
        }),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        (
            resp.execution_status,
            resp.error_code,
            resp.process_reclamation
        ),
        (
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliTimeout),
            ProcessReclamationOutcome::Reaped
        )
    );
    assert!(
        resp.diagnostic
            .as_deref()
            .is_some_and(|d| d.contains("no first event received within 200ms"))
    );
    server.stop().await;
    Ok(())
}
