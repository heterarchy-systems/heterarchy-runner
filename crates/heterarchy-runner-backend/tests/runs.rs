//! `/v1/runs`: child sandboxing, limits, admission lanes, large prompts and the AGY idle watchdog.

mod support;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use axum::http::{Method, StatusCode};
use heterarchy_runner_core::{
    CliActionKind, CliErrorCode, CliProvider, CliRunResponse, ExecutionStatus,
    ProcessReclamationOutcome, TempIsolatedCwd,
};
use serde_json::{Value, json};

use support::scripts::{self, write_executable};
use support::sse::stream_run;
use support::{
    HangingCli, TestResult, TestServer, assert_all_die, assert_refused, cancel_run,
    loopback_test_config, post_run_json, put_cli_config, read_pid_file, read_process_ledger,
    run_body, wait_for_files, wait_for_pid_death, write_agy_transcript,
};

fn status_and_code(response: &CliRunResponse) -> (ExecutionStatus, Option<CliErrorCode>) {
    (response.execution_status, response.error_code)
}

fn assert_contains_all(haystack: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            haystack.contains(needle),
            "missing {needle:?} in {haystack}"
        );
    }
}

#[tokio::test]
async fn unbound_run_sanitizes_tmpdir_and_removes_its_isolated_cwd() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-codex-")?;
    let (arg_log, env_log) = (dir.path().join("args.txt"), dir.path().join("env.txt"));
    let codex = write_executable(
        dir.path(),
        "mock-codex",
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$@" > "{}"
printf 'TMPDIR=%s\nWS=%s\nCWD=%s\n' "$TMPDIR" "$HETERARCHY_WORKSPACE_ID" "$(pwd)" > "{}"
echo '{{"type":"item.completed","item":{{"type":"reasoning","text":"checked workspace"}}}}'
echo '{{"type":"item.completed","item":{{"type":"agent_message","text":"codex reply ok"}}}}'
echo '{{"type":"turn.completed"}}'
"#,
            arg_log.display(),
            env_log.display()
        ),
    )?;

    let server = TestServer::start(4).await?;
    // Exclude the ambient TMPDIR when it is a real build volume, so it must not reach the child.
    let ambient_tmpdir = std::env::var("TMPDIR").ok().filter(|raw| {
        raw.starts_with('/') && !["", "/tmp", "/private/tmp"].contains(&raw.trim_end_matches('/'))
    });
    let excluded_root = ambient_tmpdir
        .as_deref()
        .unwrap_or("/Volumes/ExternalSSD/RustBuild");
    put_cli_config(server.addr, &json!({"excluded_build_root": excluded_root})).await?;

    let mut body = run_body("run-codex-1", "codex", &codex, "hello");
    body["effect"] = json!("ultra");
    body["env_context"] = json!({"workspace_id": "ws-42"});
    let response = post_run_json(server.addr, body).await?;
    assert_eq!(response.execution_status, ExecutionStatus::Completed);
    assert_eq!(response.reply.as_deref(), Some("codex reply ok"));
    assert_eq!(
        response.reasoning_summary.as_deref(),
        Some("checked workspace")
    );
    assert!(!response.workspace_bound && response.pid.is_some() && response.pgid == response.pid);

    let env = fs::read_to_string(&env_log)?;
    assert_contains_all(&env, &["TMPDIR=/tmp\n", "WS=ws-42\n"]);
    let cwd = env
        .lines()
        .find_map(|line| line.strip_prefix("CWD="))
        .ok_or("missing CWD")?;
    assert!(cwd.contains("heterarchy-runner-cwd-") && !cwd.starts_with(excluded_root));
    assert!(!Path::new(cwd).exists());
    assert_contains_all(
        &fs::read_to_string(&arg_log)?,
        &[
            "gpt-6.2-astra",
            "model_reasoning_effort=\"ultra\"",
            "model_provider=\"openai\"",
            "openai_base_url=\"\"",
            "features.shell_tool=false",
        ],
    );

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn workspace_run_applies_permissions_and_rejects_excluded_workspaces() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-agy-ws-")?;
    let workspace = dir.path().join("workspace");
    let excluded_root = dir.path().join("excluded-build-root");
    let excluded_workspace = excluded_root.join("runner");
    fs::create_dir_all(&workspace)?;
    fs::create_dir_all(&excluded_workspace)?;
    let arg_log = dir.path().join("args.txt");
    let agy = write_executable(
        dir.path(),
        "mock-agy",
        &scripts::with_prelude(
            scripts::AGY_OK,
            &format!("printf '%s\\n' \"$@\" > \"{}\"", arg_log.display()),
        ),
    )?;

    let server = TestServer::start(4).await?;
    let mut body = run_body("run-agy-settings", "agy", &agy, "inspect");
    body["effect"] = json!("ultra");
    body["workspace_path"] = json!(workspace);
    body["approval_mode"] = json!("read-only");
    body["enable_web_search"] = json!(true);
    let response = post_run_json(server.addr, body).await?;
    assert_eq!(response.execution_status, ExecutionStatus::Completed);
    assert!(response.workspace_bound);
    assert_contains_all(
        &fs::read_to_string(&arg_log)?,
        &[
            "--settings",
            "command(rg)",
            "read_url(*)",
            "write_file(*)",
            "xhigh",
        ],
    );

    // An excluded workspace is refused whether or not the path exists.
    for (run_id, root, excluded) in [
        (
            "run-missing-ws",
            Path::new("/Volumes/ExternalSSD/RustBuild"),
            Path::new("/Volumes/ExternalSSD/RustBuild/runner"),
        ),
        ("run-existing-ws", &*excluded_root, &*excluded_workspace),
    ] {
        put_cli_config(server.addr, &json!({"excluded_build_root": root})).await?;
        let mut body = run_body(run_id, "agy", &agy, "nope");
        body["workspace_path"] = json!(excluded);
        assert_eq!(
            status_and_code(&post_run_json(server.addr, body).await?),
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
async fn failed_runs_report_classified_errors_and_enforce_both_deadlines() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-err-")?;
    let codex = write_executable(
        dir.path(),
        "mock-codex",
        r#"#!/bin/sh
case "$*" in
  *AUTH_FAIL*) echo "401 Unauthorized: login required" >&2; exit 1 ;;
  *ROUTE_FAIL*) echo '{"type":"turn.failed","error":{"message":"ECONNREFUSED route unavailable"}}'; exit 1 ;;
  *OWN_ERROR*) echo 'mcp client: 401 Unauthorized' >&2; echo '{"type":"turn.failed","error":{"message":"You have hit your usage limit."}}'; exit 1 ;;
  *STDERR_CAUSE*) echo '401 Unauthorized' >&2; echo '{"type":"turn.failed","error":{"message":"turn failed"}}'; exit 1 ;;
  *WEAK_ERROR*) echo 'individual quota reached' >&2; echo '{"type":"turn.failed","error":{"message":"network error"}}'; exit 1 ;;
  *NO_REPLY_QUOTA*) echo 'individual quota reached' >&2 ;;
  *NO_REPLY_OUTAGE*) echo '503 Service Unavailable' >&2 ;;
  *LATE_QUOTA*) echo 'individual quota reached' >&2; exec sleep 5 ;;
  *MISSING_OUT*) echo '{"type":"thread.started","thread_id":"th-empty"}' ;;
  *SILENT*) sleep 5 ;;
esac
"#,
    )?;
    let server = TestServer::start(1).await?;

    let failed = |code| (ExecutionStatus::Failed, Some(code));
    let auth = (
        ExecutionStatus::Unavailable,
        Some(CliErrorCode::CliAuthRequired),
    );
    let quota = (
        ExecutionStatus::Unavailable,
        Some(CliErrorCode::CliQuotaExhausted),
    );
    for (prompt, limit, expected) in [
        ("AUTH_FAIL", None, auth),
        ("OWN_ERROR", None, quota),
        ("STDERR_CAUSE", None, auth),
        ("WEAK_ERROR", None, quota),
        (
            "ROUTE_FAIL",
            None,
            failed(CliErrorCode::CliRouteUnavailable),
        ),
        ("MISSING_OUT", None, failed(CliErrorCode::CliOutputMissing)),
        ("NO_REPLY_QUOTA", None, quota),
        (
            "NO_REPLY_OUTAGE",
            None,
            failed(CliErrorCode::CliRouteUnavailable),
        ),
        ("LATE_QUOTA", Some("timeout_ms"), quota),
        (
            "SILENT",
            Some("timeout_ms"),
            failed(CliErrorCode::CliTimeout),
        ),
        (
            "SILENT",
            Some("first_event_timeout_ms"),
            failed(CliErrorCode::CliTimeout),
        ),
    ] {
        let run_id = format!("run-{prompt}-{}", limit.unwrap_or("default"));
        let mut body = run_body(&run_id, "codex", &codex, prompt);
        if let Some(field) = limit {
            body[field] = json!(200);
        }
        let response = post_run_json(server.addr, body).await?;
        assert_eq!(status_and_code(&response), expected, "{run_id}");
        assert_eq!(
            response.process_reclamation,
            ProcessReclamationOutcome::Reaped,
            "{run_id}"
        );
        if limit == Some("first_event_timeout_ms") {
            assert_contains_all(
                response.diagnostic.as_deref().unwrap_or_default(),
                &["no first event received within 200ms"],
            );
        }
    }

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn runs_enforce_stdout_and_stderr_output_limits() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-outlim-")?;
    let server = TestServer::start(2).await?;
    for (name, script, truncated) in [
        (
            "big-stdout",
            "#!/bin/sh\nyes aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | head -c 2200000\n",
            (true, false),
        ),
        (
            "big-stderr",
            "#!/bin/sh\nyes eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee | head -c 300000 >&2\n",
            (false, true),
        ),
    ] {
        let bin = write_executable(dir.path(), name, script)?;
        let response = post_run_json(server.addr, run_body(name, "codex", &bin, "flood")).await?;
        assert_eq!(
            status_and_code(&response),
            (ExecutionStatus::Failed, Some(CliErrorCode::CliOutputLimit))
        );
        assert_eq!(
            (response.stdout_truncated, response.stderr_truncated),
            truncated
        );
    }
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn image_paths_are_validated_by_content_and_forwarded() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-images-")?;
    let media = dir.path().join("media");
    fs::create_dir(&media)?;
    let (png, spoofed) = (media.join("shot.png"), media.join("bad.png"));
    fs::write(&png, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")?;
    fs::write(&spoofed, b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>")?;
    let arg_log = dir.path().join("args.log");
    let log_args = format!("printf '%s\\n' \"$*\" >> \"{}\"", arg_log.display());
    let logging = |script: &str| scripts::with_prelude(script, &log_args);
    let codex = write_executable(dir.path(), "mock-codex", &logging(scripts::CODEX_OK))?;
    let agy = write_executable(dir.path(), "mock-agy", &logging(scripts::AGY_OK))?;

    let server = TestServer::start(4).await?;
    for (run_id, provider, bin) in [
        ("img-codex-ok", "codex", &codex),
        ("img-agy-ok", "agy", &agy),
    ] {
        let mut body = run_body(run_id, provider, bin, "inspect png");
        body["image_paths"] = json!([png]);
        let response = post_run_json(server.addr, body).await?;
        assert_eq!(response.execution_status, ExecutionStatus::Completed);
    }
    let mut spoof = run_body("img-spoof-reject", "agy", &agy, "must reject");
    spoof["image_paths"] = json!([spoofed]);
    assert_refused(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&spoof),
        StatusCode::BAD_REQUEST,
        "INVALID_RUN_REQUEST",
    )
    .await?;

    assert_contains_all(
        &fs::read_to_string(&arg_log)?,
        &[
            &format!("-i {} -- inspect png", fs::canonicalize(&png)?.display()),
            &format!("--add-dir {}", fs::canonicalize(&media)?.display()),
            "[ATTACHED_IMAGES]",
        ],
    );
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn blocking_run_disconnect_kills_the_group_and_clears_the_ledger() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-post-drop-")?;
    let state_dir = dir.path().join("runner-state");
    let cli = HangingCli::write(dir.path(), "mock-codex")?;
    let server = TestServer::start_with_state_dir(4, &state_dir).await?;
    let addr = server.addr;
    let body = run_body("run-blocking-drop", "codex", &cli.bin, "hang");
    let client = tokio::spawn(async move { post_run_json(addr, body).await });
    let pids = cli.running_pids().await?;

    client.abort();
    assert_all_die(&pids).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while server.state.active_runs_count() != 0
            || read_process_ledger(&state_dir).map_or(true, |entries| !entries.is_empty())
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await?;

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn lanes_reserve_interactive_slots_queue_background_runs_and_cap_providers() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-lanes-")?;
    let holders = [
        HangingCli::write(dir.path(), "holder-1")?,
        HangingCli::write(dir.path(), "holder-2")?,
    ];
    let codex = write_executable(dir.path(), "fast-codex", scripts::CODEX_OK)?;
    let agy = write_executable(dir.path(), "fast-agy", scripts::AGY_OK)?;
    let lane_body = |run_id: &str, provider: &str, bin: &Path, lane: &str| {
        let mut body = run_body(run_id, provider, bin, "lane check");
        body["priority_lane"] = json!(lane);
        body
    };

    let mut config = loopback_test_config(3)?;
    config.interactive_reserved_slots = 1;
    config.per_provider_cap = Some(2);
    config.default_background_acquire_timeout_ms = 0;
    let server = TestServer::start_with_config(config).await?;
    let addr = server.addr;
    let mut held = Vec::new();
    for (index, cli) in holders.iter().enumerate() {
        let body = lane_body(
            &format!("holder-{index}"),
            "codex",
            &cli.bin,
            "background_dag",
        );
        held.push(tokio::spawn(async move { post_run_json(addr, body).await }));
        cli.running_pids().await?;
    }

    // The third slot is reserved for the interactive lane, and codex is at its cap.
    for body in [
        lane_body("bg-overflow", "agy", &agy, "background_dag"),
        lane_body("interactive-capped", "codex", &codex, "interactive"),
    ] {
        assert_eq!(
            status_and_code(&post_run_json(addr, body).await?),
            (ExecutionStatus::Unavailable, Some(CliErrorCode::CliBusy))
        );
    }
    let reserved = post_run_json(
        addr,
        lane_body("interactive-reserved", "agy", &agy, "interactive"),
    )
    .await?;
    assert_eq!(reserved.reply.as_deref(), Some("agy-ok"));

    let mut queued = lane_body("bg-queued", "codex", &codex, "background_dag");
    queued["acquire_timeout_ms"] = json!(5_000);
    let queued = tokio::spawn(async move { post_run_json(addr, queued).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(cancel_run(addr, "holder-0").await?);
    assert_eq!(queued.await??.reply.as_deref(), Some("codex-ok"));

    assert!(cancel_run(addr, "holder-1").await?);
    for holder in held {
        holder.await??;
    }
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn claude_blocking_and_streaming_runs_project_events_and_enforce_flags() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-claude-http-")?;
    let arg_log = dir.path().join("claude-args.log");
    let claude = write_executable(
        dir.path(),
        "mock-claude",
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> "{}"
echo '{{"type":"system","subtype":"init","session_id":"s-http","model":"claude-sonnet-5-5","tools":[]}}'
echo '{{"type":"assistant","message":{{"content":[{{"type":"thinking","thinking":"Checking request"}},{{"type":"tool_use","id":"t1","name":"Read","input":{{"file_path":"README.md"}}}}]}}}}'
echo '{{"type":"result","subtype":"success","is_error":false,"result":"Claude reply OK"}}'
"#,
            arg_log.display()
        ),
    )?;
    let server = TestServer::start(4).await?;

    let mut body = run_body("claude-oneshot-1", "claude", &claude, "Reply OK");
    body["effect"] = json!("low");
    body["approval_mode"] = json!("read-only");
    let blocking = post_run_json(server.addr, body.clone()).await?;
    body["run_id"] = json!("claude-stream-1");
    body["model_id"] = json!("claude-fable-5-2");
    body["effect"] = json!("extra");
    let streamed = stream_run(server.addr, &body).await?;
    assert_eq!(streamed.started()?.provider, CliProvider::Claude);
    assert!(
        streamed
            .events
            .iter()
            .any(|event| event.action_kind == CliActionKind::Files
                && event.detail.as_deref() == Some("README.md"))
    );
    for response in [&blocking, &streamed.response] {
        assert_eq!(response.execution_status, ExecutionStatus::Completed);
        assert_eq!(response.reply.as_deref(), Some("Claude reply OK"));
        assert_eq!(
            response.reasoning_summary.as_deref(),
            Some("Checking request")
        );
    }

    assert_contains_all(
        &fs::read_to_string(&arg_log)?,
        &[
            "--safe-mode --no-session-persistence --model claude-sonnet-5-5 --effort low",
            "--model claude-fable-5-2 --effort xhigh",
            "--permission-mode dontAsk --permission-prompts none",
            "--disallowedTools WebSearch,WebFetch",
        ],
    );
    server.stop().await;
    Ok(())
}

/// Fills the stderr pipe before reading stdin, so a runner that writes stdin inline deadlocks.
fn write_stdin_capturing_cli(dir: &Path, provider: &str, stdout: &str) -> TestResult<PathBuf> {
    write_executable(
        dir,
        provider,
        &format!(
            "#!/bin/sh\nhead -c 73728 /dev/zero | tr '\\0' 'e' >&2\nprintf '%s\\n' \"$*\" > \"{dir}/{provider}.argv\"\ncat > \"{dir}/{provider}.stdin\"\necho '{stdout}'\n",
            dir = dir.display()
        ),
    )
}

#[tokio::test]
async fn prompts_over_100_kib_go_through_stdin_without_pipe_deadlock() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-large-stdin-")?;
    let prompt = format!("{}TRAILING_SENTINEL", "A".repeat(110 * 1024));
    let server = TestServer::start(4).await?;
    for (provider, stdout) in [
        (
            "codex",
            r#"{"type":"item.completed","item":{"type":"agent_message","text":"stdin-ok"}}"#,
        ),
        (
            "agy",
            r#"{"event":"result","conversation_id":"11111111-2222-4333-8444-555555555555","result":{"status":"SUCCESS","response":"stdin-ok"}}"#,
        ),
        (
            "claude",
            r#"{"type":"result","subtype":"success","is_error":false,"result":"stdin-ok"}"#,
        ),
    ] {
        let bin = write_stdin_capturing_cli(dir.path(), provider, stdout)?;
        let body = run_body(&format!("large-{provider}"), provider, &bin, &prompt);
        let response =
            tokio::time::timeout(Duration::from_secs(10), post_run_json(server.addr, body))
                .await??;
        assert_eq!(
            (response.execution_status, response.process_reclamation),
            (
                ExecutionStatus::Completed,
                ProcessReclamationOutcome::Reaped
            )
        );
        assert_eq!(response.reply.as_deref(), Some("stdin-ok"));

        let read =
            |suffix: &str| fs::read_to_string(dir.path().join(format!("{provider}{suffix}")));
        let (argv, stdin) = (read(".argv")?, read(".stdin")?);
        assert!(!argv.contains("SENTINEL") && !argv.contains(" -- "));
        if provider == "agy" {
            assert!(argv.contains("--input-format stream-json") && stdin.ends_with('\n'));
            let message: Value = serde_json::from_str(&stdin)?;
            assert_eq!(message["event"], "user");
            assert_eq!(message["message"]["content"], prompt);
        } else {
            assert_eq!(stdin, prompt);
        }
    }

    // A child that exits without draining stdin must not turn EPIPE into a failed run.
    let early_exit = write_executable(dir.path(), "early-exit", scripts::CODEX_OK)?;
    let body = run_body("large-early-exit", "codex", &early_exit, &prompt);
    let response = post_run_json(server.addr, body).await?;
    assert_eq!(response.execution_status, ExecutionStatus::Completed);
    server.stop().await;
    Ok(())
}

async fn start_agy_idle_server(
    home: &Path,
    idle_stall_ms: u64,
    idle_cap_ms: u64,
) -> TestResult<TestServer> {
    let mut config = loopback_test_config(2)?;
    config.home_override = Some(home.to_path_buf());
    config.timing.idle_stall = Duration::from_millis(idle_stall_ms);
    config.timing.idle_cap = Duration::from_millis(idle_cap_ms);
    TestServer::start_with_config(config).await
}

async fn agy_idle_run(
    addr: SocketAddr,
    bin: &Path,
    prompt: &str,
) -> TestResult<(CliRunResponse, Duration)> {
    let started = Instant::now();
    let mut body = run_body(&format!("agy-{prompt}"), "agy", bin, prompt);
    body["timeout_ms"] = json!(15_000);
    Ok((post_run_json(addr, body).await?, started.elapsed()))
}

#[tokio::test]
async fn agy_idle_watchdog_recovers_a_finished_reply_or_times_out_a_stall() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-agy-idle-")?;
    let ready = "33333333-4444-4555-8666-777777777777";
    let stalled = "44444444-5555-4666-8777-888888888888";
    write_agy_transcript(
        dir.path(),
        ready,
        &json!({"type": "PLANNER_RESPONSE", "step_index": 1, "status": "DONE", "content": "Completed analysis"}),
    )?;
    write_agy_transcript(
        dir.path(),
        stalled,
        &json!({"type": "PLANNER_RESPONSE", "step_index": 1, "status": "DONE", "content": "Intermediate step", "tool_calls": [{"name": "run_command"}]}),
    )?;
    let agy = write_executable(
        dir.path(),
        "mock-agy-idle",
        &format!(
            r#"#!/bin/sh
interrupted() {{
  printf '{{"event":"result","result":{{"conversation_id":"{ready}","status":"ERROR","response":"","error":"interrupted","finished_reason":"interrupted"}}}}\n'
  exit 1
}}
idle() {{
  printf '{{"event":"step_update","conversation_id":"%s","step_update":{{"step_index":0,"state":"DONE","step_type":"user_input"}}}}\n' "$1"
  printf '{{"event":"step_update","conversation_id":"%s","step_update":{{"step_type":"agent_response","response":"Interim text"}}}}\n' "$1"
  printf 'root agent idle; waiting for 1 background task(s) to finish\n' >&2
}}
case "$*" in
  *READY*) trap interrupted TERM; sleep 30 & echo $! > "{dir}/READY.pid"; idle {ready}; wait ;;
  *STALL*) sleep 30 & echo $! > "{dir}/STALL.pid"; idle {stalled}; wait ;;
esac
idle {stalled}
sleep 0.15
printf '{{"event":"result","conversation_id":"{stalled}","result":{{"status":"SUCCESS","response":"finished in time"}}}}\n'
"#,
            dir = dir.path().display()
        ),
    )?;
    let server = start_agy_idle_server(dir.path(), 450, 3_000).await?;

    for (prompt, expected, reply, diagnostic) in [
        (
            "READY",
            (ExecutionStatus::Completed, None),
            Some("Completed analysis"),
            "terminated stalled background task(s)",
        ),
        (
            "STALL",
            (ExecutionStatus::Failed, Some(CliErrorCode::CliTimeout)),
            None,
            "root agent idle; waiting for 1 background task(s) to finish",
        ),
    ] {
        let (response, elapsed) = agy_idle_run(server.addr, &agy, prompt).await?;
        assert_eq!(status_and_code(&response), expected, "{prompt}");
        assert_eq!(response.reply.as_deref(), reply);
        assert_contains_all(
            response.diagnostic.as_deref().unwrap_or_default(),
            &[diagnostic],
        );
        assert!(elapsed < Duration::from_secs(4), "{prompt}: {elapsed:?}");
        let pid_file = dir.path().join(format!("{prompt}.pid"));
        wait_for_files(&[&pid_file]).await?;
        assert!(wait_for_pid_death(read_pid_file(&pid_file)?).await);
    }
    let (resumed, _) = agy_idle_run(server.addr, &agy, "RESUMED").await?;
    assert_eq!(resumed.reply.as_deref(), Some("finished in time"));

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn agy_print_timeout_completes_only_a_turn_with_a_final_reply() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-agy-print-timeout-")?;
    let finished = "77777777-8888-4999-8aaa-bbbbbbbbbbbb";
    let cut = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";
    for (conversation, status) in [(finished, "DONE"), (cut, "CANCELED")] {
        write_agy_transcript(
            dir.path(),
            conversation,
            &json!({"type": "PLANNER_RESPONSE", "step_index": 1, "status": status, "content": "Final answer"}),
        )?;
    }
    let agy = write_executable(
        dir.path(),
        "mock-agy-print-timeout",
        &format!(
            r#"#!/bin/sh
case "$*" in *CUT*) id={cut} ;; *) id={finished} ;; esac
printf '{{"event":"init","conversation_id":"%s"}}\n' "$id"
printf '{{"event":"step_update","step_update":{{"step_index":0,"state":"DONE","step_type":"user_input"}}}}\n'
case "$*" in
  *STDERR*) printf 'print timeout: turn in progress, 1 background task(s) still running\n' >&2; exit 3 ;;
  *RESULT* | *CUT*)
    printf 'network notice\n' >&2
    printf '{{"event":"result","result":{{"status":"ERROR","response":"Held text","error":"timed out","finished_reason":"print_timeout"}}}}\n'
    exit 3 ;;
  *QUOTA*)
    printf '{{"event":"result","result":{{"status":"ERROR","error_code":"QUOTA_EXHAUSTED","error":"Model quota exhausted","retry_after_seconds":90,"finished_reason":"print_timeout"}}}}\n'
    exit 0 ;;
esac
printf '{{"event":"error","message":"print timeout: turn in progress"}}\n'
sleep 30
"#
        ),
    )?;
    let mut config = loopback_test_config(2)?;
    config.home_override = Some(dir.path().to_path_buf());
    let server = TestServer::start_with_config(config).await?;
    let completed = (ExecutionStatus::Completed, None);
    let timed_out = (ExecutionStatus::Failed, Some(CliErrorCode::CliTimeout));
    let quota = (
        ExecutionStatus::Unavailable,
        Some(CliErrorCode::CliQuotaExhausted),
    );
    for (prompt, expected, reply, retry_after_sec, exit_code) in [
        ("RESULT", completed, Some("Final answer"), None, 3),
        ("CUT", timed_out, None, None, 3),
        ("QUOTA", quota, None, Some(90), 0),
        ("STDERR", timed_out, None, None, 3),
        ("HANG", timed_out, None, None, 128 + 15),
    ] {
        let mut body = run_body(&format!("agy-{prompt}"), "agy", &agy, prompt);
        body["timeout_ms"] = json!(2_000);
        let response = post_run_json(server.addr, body).await?;
        assert_eq!(status_and_code(&response), expected, "{prompt}");
        assert_eq!(
            response
                .rate_limit
                .and_then(|detail| detail.retry_after_sec),
            retry_after_sec
        );
        assert_eq!(
            (response.exit_code, response.reply.as_deref()),
            (Some(exit_code), reply)
        );
        let note = "agy root turn completed prior to --print-timeout";
        assert_eq!(
            response.diagnostic.as_deref() == Some(note),
            reply.is_some()
        );
    }
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn agy_idle_deadline_extends_only_while_task_logs_grow() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-agy-build-")?;
    let building = "55555555-6666-4777-8888-999999999999";
    let hanging = "66666666-7777-4888-8999-aaaaaaaaaaaa";
    // A text-only step is no reason to stop early: the background task may wake the agent.
    let build_state = write_agy_transcript(
        dir.path(),
        building,
        &json!({"type": "PLANNER_RESPONSE", "step_index": 1, "status": "DONE", "content": "Waiting for the build"}),
    )?;
    let hang_state = write_agy_transcript(
        dir.path(),
        hanging,
        &json!({"type": "PLANNER_RESPONSE", "step_index": 1, "status": "DONE", "content": "Running build", "tool_calls": [{"name": "run_command"}]}),
    )?;
    let agy = write_executable(
        dir.path(),
        "mock-agy-build",
        &format!(
            r#"#!/bin/sh
case "$*" in
  *HANG* | *CHATTY* | *THINKING*) id={hanging}; log="{}" ;;
  *) id={building}; log="{}" ;;
esac
printf '{{"event":"step_update","conversation_id":"%s","step_update":{{"step_index":0,"state":"DONE","step_type":"user_input"}}}}\n' "$id"
printf '{{"event":"step_update","conversation_id":"%s","step_update":{{"step_type":"agent_response","response":"Waiting for the build"}}}}\n' "$id"
printf 'root agent idle; waiting for 1 background task(s) to finish\n' >&2
case "$*" in *CHATTY*) for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do sleep 0.3; printf 'GET / 200\n' >> "$log"; done ;; esac
case "$*" in *THINKING*) sleep 0.2; printf '%s\n' '{{"type":"PLANNER_RESPONSE","thinking":"Late thinking"}}' > "{}"; sleep 6 ;; esac
sleep 0.65; printf 'Compiling crate 1/3...\n' >> "$log"
case "$*" in *HANG*) sleep 10; exit 0 ;; esac
sleep 0.65; printf 'Signing app bundle...\n' >> "$log"
sleep 0.45
printf '{{"event":"result","conversation_id":"{building}","result":{{"status":"SUCCESS","response":"Packaged"}}}}\n'
"#,
            hang_state.join("tasks/task-1.log").display(),
            build_state.join("tasks/task-1.log").display(),
            hang_state.join("logs/transcript.jsonl").display()
        ),
    )?;
    let server = start_agy_idle_server(dir.path(), 1_150, 3_000).await?;
    let (built, _) = agy_idle_run(server.addr, &agy, "BUILD").await?;
    assert_eq!(built.reply.as_deref(), Some("Packaged"));
    // CHATTY logs for 6 s and would then finish: only the cap can stop it before that. THINKING
    // writes its thinking after the idle marker and finishes too, unless the wait is still armed.
    for prompt in ["HANG", "CHATTY", "THINKING"] {
        let (stopped, _) = agy_idle_run(server.addr, &agy, prompt).await?;
        assert_eq!(
            status_and_code(&stopped),
            (ExecutionStatus::Failed, Some(CliErrorCode::CliTimeout)),
            "{prompt}"
        );
        assert_contains_all(
            stopped.diagnostic.as_deref().unwrap_or_default(),
            &["agy halted on stalled background task(s)"],
        );
    }
    server.stop().await;
    Ok(())
}
