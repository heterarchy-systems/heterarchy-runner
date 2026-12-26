//! SSE streaming, cursor replay, protected-run fencing/reaping, AGY idle watchdog recovery,
//! Claude streaming projection, and concurrent large-stdin pipe deadlock tests.

mod support;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{Method, StatusCode};
use heterarchy_runner_core::{
    CancelRunResponse, CliActionKind, CliErrorCode, CliLiveEvent, CliProvider, CliRunResponse,
    ExecutionStatus, HealthResponse, ProcessReclamationOutcome, ProtectedRunOutcome,
    ProtectedRunReceipt, TempIsolatedCwd, is_pid_alive,
};
use http_body_util::Full;
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use uuid::Uuid;

use support::{
    TestError, TestResult, TestServer, assert_error_envelope, collect_sse_stream, hang_mock_script,
    http_json, next_sse_frame, open_get_sse_stream, open_sse_stream, post_run_json, put_cli_config,
    read_pid_file, wait_for_files, wait_for_pid_death, write_executable_script,
};

fn protected_codex_run(run_id: &str, instance_id: &str, bin: &str, prompt: &str) -> Value {
    json!({
        "run_id": run_id,
        "target_runner_instance_id": instance_id,
        "provider": "codex",
        "binary_override": bin,
        "model_id": "gpt-6.2-astra",
        "effect": "high",
        "prompt": prompt
    })
}

async fn get_protected_receipt(
    addr: SocketAddr,
    run_id: &str,
    instance_id: &str,
) -> Result<ProtectedRunReceipt, TestError> {
    let (status, bytes) = http_json(
        addr,
        Method::GET,
        &format!("/v1/protected-runs/{run_id}/receipt?target_runner_instance_id={instance_id}"),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    Ok(serde_json::from_slice(&bytes)?)
}

async fn assert_protected_pre_cancel_fence(
    addr: SocketAddr,
    instance_id: &str,
    mock_codex_str: &str,
    dispatch_log: &Path,
) -> TestResult {
    let wrong_instance = Uuid::new_v4().to_string();
    let (status, wrong_bytes) = http_json(
        addr,
        Method::POST,
        "/v1/runs",
        Some(&protected_codex_run(
            "wrong-instance-run",
            &wrong_instance,
            mock_codex_str,
            "must not dispatch",
        )),
    )
    .await?;
    assert_error_envelope(
        status,
        &wrong_bytes,
        StatusCode::CONFLICT,
        "RUNNER_INSTANCE_MISMATCH",
    )?;
    assert!(!dispatch_log.exists());

    let (status, cancel_bytes) = http_json(
        addr,
        Method::POST,
        "/v1/protected-runs/pre-cancelled-run/cancel",
        Some(&json!({"target_runner_instance_id": instance_id})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let pre_cancel: ProtectedRunReceipt = serde_json::from_slice(&cancel_bytes)?;
    assert_eq!(pre_cancel.outcome, ProtectedRunOutcome::NoDispatch);
    assert_eq!(pre_cancel.runner_instance_id, instance_id);
    assert_eq!(
        get_protected_receipt(addr, "pre-cancelled-run", instance_id)
            .await?
            .outcome,
        ProtectedRunOutcome::NoDispatch
    );

    let (status, delayed_bytes) = http_json(
        addr,
        Method::POST,
        "/v1/runs",
        Some(&protected_codex_run(
            "pre-cancelled-run",
            instance_id,
            mock_codex_str,
            "must remain fenced",
        )),
    )
    .await?;
    assert_error_envelope(
        status,
        &delayed_bytes,
        StatusCode::CONFLICT,
        "PROTECTED_RUN_PRE_CANCELLED",
    )?;
    assert!(!dispatch_log.exists());
    Ok(())
}

#[tokio::test]
async fn protected_run_binds_instance_preserves_pre_cancel_fence_and_streams_bound_started_event()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-protected-run-")?;
    let dispatch_log = dir.path().join("dispatches.log");
    let mock_codex = write_executable_script(
        dir.path(),
        "mock-protected-codex",
        &format!(
            "#!/bin/sh\necho dispatch >> '{}'\necho '{{\"type\":\"thread.started\",\"thread_id\":\"protected-stream\"}}'\nsleep 0.1\necho '{{\"type\":\"item.completed\",\"item\":{{\"type\":\"agent_message\",\"text\":\"protected reply\"}}}}'\necho '{{\"type\":\"turn.completed\"}}'\n",
            dispatch_log.display()
        ),
    )?;
    let server = TestServer::start(2, None).await?;
    let (_, health_bytes) = http_json(server.addr, Method::GET, "/healthz", None).await?;
    let instance_id = serde_json::from_slice::<HealthResponse>(&health_bytes)?.runner_instance_id;
    let mock_codex_str = mock_codex.to_str().ok_or("utf8")?;
    assert_protected_pre_cancel_fence(server.addr, &instance_id, mock_codex_str, &dispatch_log)
        .await?;

    let (status, completed) = post_run_json(
        server.addr,
        protected_codex_run(
            "protected-completed-run",
            &instance_id,
            mock_codex_str,
            "complete once",
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(completed.execution_status, ExecutionStatus::Completed);
    assert_eq!(
        completed.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );

    let receipt =
        get_protected_receipt(server.addr, "protected-completed-run", &instance_id).await?;
    assert_eq!(receipt.outcome, ProtectedRunOutcome::Reaped);
    assert_eq!(
        (&receipt.runner_instance_id, &receipt.run_id),
        (&instance_id, &completed.run_id)
    );

    let (dup_status, dup_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&protected_codex_run(
            "protected-completed-run",
            &instance_id,
            mock_codex_str,
            "must not dispatch twice",
        )),
    )
    .await?;
    assert_error_envelope(
        dup_status,
        &dup_bytes,
        StatusCode::CONFLICT,
        "DUPLICATE_RUN_ID",
    )?;
    assert_eq!(fs::read_to_string(&dispatch_log)?.lines().count(), 1);

    // Protected SSE stream binds `started.runner_instance_id` and records a Reaped receipt.
    let (resp, sender, conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &protected_codex_run(
            "protected-stream-run",
            &instance_id,
            mock_codex_str,
            "stream one turn",
        ),
    )
    .await?;
    let (started, _, final_resp) = collect_sse_stream(resp, sender, conn).await?;
    let started = started.ok_or("missing started SSE event")?;
    assert_eq!(started.run_id, "protected-stream-run");
    assert_eq!(
        started.runner_instance_id.as_deref(),
        Some(instance_id.as_str())
    );
    let streamed = final_resp.ok_or("missing final protected SSE response")?;
    assert_eq!(streamed.execution_status, ExecutionStatus::Completed);
    assert_eq!(
        streamed.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    let stream_receipt = server
        .state()
        .protected_run_receipt_async("protected-stream-run")
        .await;
    assert_eq!(stream_receipt.outcome, ProtectedRunOutcome::Reaped);
    assert_eq!(stream_receipt.runner_instance_id, instance_id);

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn protected_shutdown_drains_process_group_before_receipt_completion() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-protected-shutdown-")?;
    let (leader_pid_file, child_pid_file) = (
        dir.path().join("leader.pid"),
        dir.path().join("grandchild.pid"),
    );
    let mock_codex = write_executable_script(
        dir.path(),
        "mock-protected-hang",
        &hang_mock_script(&leader_pid_file, &child_pid_file),
    )?;
    let server = TestServer::start(1, None).await?;
    let state = server.state();
    let instance_id = state.runner_instance_id().to_owned();
    let addr = server.addr;
    let body = protected_codex_run(
        "shutdown-protected-run",
        &instance_id,
        mock_codex.to_str().ok_or("utf8")?,
        "wait for daemon shutdown",
    );
    let request = tokio::spawn(async move { post_run_json(addr, body).await });

    wait_for_files(&[&leader_pid_file, &child_pid_file]).await?;
    let (leader_pid, child_pid) = (
        read_pid_file(&leader_pid_file)?,
        read_pid_file(&child_pid_file)?,
    );
    assert!(is_pid_alive(leader_pid) && is_pid_alive(child_pid));

    let (wrong_st, wrong_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/protected-runs/shutdown-protected-run/cancel",
        Some(&json!({"target_runner_instance_id": Uuid::new_v4().to_string()})),
    )
    .await?;
    assert_error_envelope(
        wrong_st,
        &wrong_bytes,
        StatusCode::CONFLICT,
        "RUNNER_INSTANCE_MISMATCH",
    )?;

    let (legacy_st, legacy_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs/shutdown-protected-run/cancel",
        None,
    )
    .await?;
    assert_eq!(legacy_st, StatusCode::OK);
    assert!(!serde_json::from_slice::<CancelRunResponse>(&legacy_bytes)?.cancelled);
    assert!(is_pid_alive(leader_pid));

    server.stop().await;
    let (status, response) = request.await??;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response.error_code, Some(CliErrorCode::CliCancelled));
    assert_eq!(
        response.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    assert!(!is_pid_alive(leader_pid) && !is_pid_alive(child_pid));
    assert_eq!(
        state
            .protected_run_receipt_async("shutdown-protected-run")
            .await
            .outcome,
        ProtectedRunOutcome::Reaped
    );
    Ok(())
}

#[tokio::test]
async fn protected_cancel_stays_pending_until_process_group_is_reaped() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-protected-cancel-")?;
    let (leader_pid_file, child_pid_file) = (
        dir.path().join("leader.pid"),
        dir.path().join("grandchild.pid"),
    );
    let mock_codex = write_executable_script(
        dir.path(),
        "mock-protected-cancel",
        &hang_mock_script(&leader_pid_file, &child_pid_file),
    )?;
    let server = TestServer::start(1, None).await?;
    let instance_id = server.state().runner_instance_id().to_owned();
    let addr = server.addr;
    let body = protected_codex_run(
        "protected-cancel-run",
        &instance_id,
        mock_codex.to_str().ok_or("utf8")?,
        "cancel this attempt",
    );
    let request = tokio::spawn(async move { post_run_json(addr, body).await });

    wait_for_files(&[&leader_pid_file, &child_pid_file]).await?;
    let (leader_pid, child_pid) = (
        read_pid_file(&leader_pid_file)?,
        read_pid_file(&child_pid_file)?,
    );
    assert!(is_pid_alive(leader_pid) && is_pid_alive(child_pid));

    let (status, cancel_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/protected-runs/protected-cancel-run/cancel",
        Some(&json!({"target_runner_instance_id": instance_id})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<ProtectedRunReceipt>(&cancel_bytes)?.outcome,
        ProtectedRunOutcome::Pending
    );

    let (status, response) = request.await??;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response.error_code, Some(CliErrorCode::CliCancelled));
    assert_eq!(
        response.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    assert!(!is_pid_alive(leader_pid) && !is_pid_alive(child_pid));
    assert_eq!(
        get_protected_receipt(server.addr, "protected-cancel-run", &instance_id)
            .await?
            .outcome,
        ProtectedRunOutcome::Reaped
    );
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn streaming_agy_transcript_thinking_tailing_emits_live_events() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-agy-sse-")?;
    let home_dir = dir.path().join("home");
    let cid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let logs_dir = home_dir
        .join(".gemini/antigravity/brain")
        .join(cid)
        .join(".system_generated/logs");
    fs::create_dir_all(&logs_dir)?;
    let transcript_path = logs_dir.join("transcript.jsonl");

    let mock_agy = write_executable_script(
        dir.path(),
        "mock-agy-stream",
        &format!(
            r#"#!/bin/sh
echo '{{"event":"init","conversation_id":"{cid}","init":{{"model":"gemini-4-hydrogen"}}}}'
sleep 0.2
printf '%s\n' '{{"type":"PLANNER_RESPONSE","thinking":"Live thinking tailed from transcript"}}' > "{}"
sleep 1.0
echo '{{"event":"result","conversation_id":"{cid}","result":{{"status":"SUCCESS","response":"Streamed agy reply"}}}}'
"#,
            transcript_path.display()
        ),
    )?;

    let server = TestServer::start(4, Some(home_dir)).await?;
    let (resp, sender, conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &json!({
            "run_id": "run-agy-stream", "provider": "agy",
            "binary_override": mock_agy.to_str().ok_or("utf8")?,
            "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "think and reply"
        }),
    )
    .await?;
    assert_eq!(
        resp.headers()
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        resp.headers()
            .get("x-accel-buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no")
    );

    let (started, events, final_resp) = collect_sse_stream(resp, sender, conn).await?;
    assert_eq!(started.ok_or("missing started")?.run_id, "run-agy-stream");
    assert!(events.iter().any(|ev| {
        ev.action_kind == CliActionKind::Thinking
            && ev
                .reasoning_summary
                .as_deref()
                .is_some_and(|t| t.contains("Live thinking tailed from transcript"))
    }));
    let final_agy = final_resp.ok_or("missing final SSE event")?;
    assert_eq!(final_agy.execution_status, ExecutionStatus::Completed);
    assert_eq!(final_agy.reply.as_deref(), Some("Streamed agy reply"));

    server.stop().await;
    Ok(())
}

type LiveSseHandle = (
    hyper::body::Incoming,
    String,
    hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    JoinHandle<Result<(), hyper::Error>>,
);

async fn open_hanging_sse_until_live(
    addr: SocketAddr,
    run_id: &str,
    hang_bin: &Path,
) -> Result<LiveSseHandle, TestError> {
    let (resp, sender, conn) = open_sse_stream(
        addr,
        "/v1/runs/stream",
        &json!({
            "run_id": run_id, "provider": "codex",
            "binary_override": hang_bin.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "hang"
        }),
    )
    .await?;
    let mut body = resp.into_body();
    let mut buf = String::new();
    let mut saw_live = false;
    while let Some(frame) = next_sse_frame(&mut body, &mut buf).await? {
        if frame.event == "cli_event" {
            saw_live = true;
            break;
        }
    }
    assert!(saw_live);
    Ok((body, buf, sender, conn))
}

#[tokio::test]
async fn streaming_sse_disconnect_kills_child_and_grandchild_pgid() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-drop-")?;
    let (leader_pid_file, gc_pid_file) = (
        dir.path().join("leader.pid"),
        dir.path().join("grandchild.pid"),
    );
    let mock_hang = write_executable_script(
        dir.path(),
        "mock-codex-hang",
        &hang_mock_script(&leader_pid_file, &gc_pid_file),
    )?;

    let server = TestServer::start(4, None).await?;
    let (body, _, sender, conn) =
        open_hanging_sse_until_live(server.addr, "run-sse-drop", &mock_hang).await?;
    let (leader_pid, gc_pid) = (
        read_pid_file(&leader_pid_file)?,
        read_pid_file(&gc_pid_file)?,
    );
    assert!(is_pid_alive(leader_pid) && is_pid_alive(gc_pid));

    drop((body, sender));
    conn.abort();
    assert!(wait_for_pid_death(leader_pid).await && wait_for_pid_death(gc_pid).await);

    tokio::time::timeout(Duration::from_millis(2500), async {
        loop {
            let (status, bytes) = http_json(server.addr, Method::GET, "/healthz", None).await?;
            assert_eq!(status, StatusCode::OK);
            if serde_json::from_slice::<HealthResponse>(&bytes)?.active_runs == 0 {
                return TestResult::Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn streaming_cancel_endpoint_kills_child_and_grandchild_pgid() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-cancel-")?;
    let (leader_pid_file, gc_pid_file) = (
        dir.path().join("leader.pid"),
        dir.path().join("grandchild.pid"),
    );
    let mock_hang = write_executable_script(
        dir.path(),
        "mock-codex-hang",
        &hang_mock_script(&leader_pid_file, &gc_pid_file),
    )?;

    let server = TestServer::start(4, None).await?;
    let (mut body, mut buf, _sender, conn) =
        open_hanging_sse_until_live(server.addr, "run-api-cancel", &mock_hang).await?;
    let (leader_pid, gc_pid) = (
        read_pid_file(&leader_pid_file)?,
        read_pid_file(&gc_pid_file)?,
    );
    assert!(is_pid_alive(leader_pid) && is_pid_alive(gc_pid));

    let (st, cancel_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs/run-api-cancel/cancel",
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert!(serde_json::from_slice::<CancelRunResponse>(&cancel_bytes)?.cancelled);

    let mut cancelled_final: Option<CliRunResponse> = None;
    while let Some(frame) = next_sse_frame(&mut body, &mut buf).await? {
        if frame.event == "final" {
            cancelled_final = Some(serde_json::from_str(&frame.data)?);
            break;
        }
    }
    conn.abort();
    let cancelled_resp = cancelled_final.ok_or("missing cancelled final SSE frame")?;
    assert_eq!(cancelled_resp.execution_status, ExecutionStatus::Failed);
    assert_eq!(cancelled_resp.error_code, Some(CliErrorCode::CliCancelled));
    assert!(wait_for_pid_death(leader_pid).await && wait_for_pid_death(gc_pid).await);

    let (st, nope_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs/missing-run/cancel",
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert!(!serde_json::from_slice::<CancelRunResponse>(&nope_bytes)?.cancelled);

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn streaming_sse_returns_final_cli_busy_when_semaphore_saturated() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-sse-busy-")?;
    let (leader_pid_file, gc_pid_file) = (
        dir.path().join("leader.pid"),
        dir.path().join("grandchild.pid"),
    );
    let hang_bin = write_executable_script(
        dir.path(),
        "mock-codex-hold",
        &hang_mock_script(&leader_pid_file, &gc_pid_file),
    )?;

    let server = TestServer::start(1, None).await?;
    let (hold_body, _, hold_sender, hold_conn) =
        open_hanging_sse_until_live(server.addr, "run-sse-hold", &hang_bin).await?;

    let (busy_resp, busy_sender, busy_conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &json!({
            "run_id": "run-sse-busy", "provider": "codex",
            "binary_override": hang_bin.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "should be busy"
        }),
    )
    .await?;
    let (started, events, final_resp) =
        collect_sse_stream(busy_resp, busy_sender, busy_conn).await?;
    assert!(started.is_none() && events.is_empty());
    let parsed_busy = final_resp.ok_or("missing CLI_BUSY final SSE frame")?;
    assert_eq!(parsed_busy.execution_status, ExecutionStatus::Unavailable);
    assert_eq!(parsed_busy.error_code, Some(CliErrorCode::CliBusy));

    let (cancel_st, _) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs/run-sse-hold/cancel",
        None,
    )
    .await?;
    assert_eq!(cancel_st, StatusCode::OK);
    drop((hold_body, hold_sender));
    hold_conn.abort();
    assert!(
        wait_for_pid_death(read_pid_file(&leader_pid_file)?).await
            && wait_for_pid_death(read_pid_file(&gc_pid_file)?).await
    );

    server.stop().await;
    Ok(())
}

async fn setup_agy_idle_fixture(
    dir: &Path,
) -> Result<(TestServer, PathBuf, PathBuf, PathBuf), TestError> {
    let fake_home = dir.join("home");
    let cid_ready = "33333333-4444-4555-8666-777777777777";
    let cid_stall = "44444444-5555-4666-8777-888888888888";
    for (cid, transcript) in [
        (
            cid_ready,
            concat!(
                r#"{"type":"USER_INPUT","content":"go"}"#,
                "\n",
                r#"{"type":"PLANNER_RESPONSE","status":"DONE","thinking":"Synthesized evidence","content":"Completed analysis before hung task"}"#,
                "\n",
            ),
        ),
        (
            cid_stall,
            concat!(
                r#"{"type":"USER_INPUT","content":"go"}"#,
                "\n",
                r#"{"type":"PLANNER_RESPONSE","status":"DONE","thinking":"Running grep","content":"Intermediate step","tool_calls":[{"name":"run_command"}]}"#,
                "\n",
            ),
        ),
    ] {
        let logs = fake_home
            .join(".gemini/antigravity-cli/brain")
            .join(cid)
            .join(".system_generated/logs");
        fs::create_dir_all(&logs)?;
        fs::write(logs.join("transcript.jsonl"), transcript)?;
    }

    let (ready_gc_pid, stall_gc_pid) = (dir.join("ready-gc.pid"), dir.join("stall-gc.pid"));
    let mock_agy = write_executable_script(
        dir,
        "mock-agy-idle",
        &format!(
            r#"#!/bin/sh
if printf '%s' "$*" | grep -q "CASE_READY"; then
  sleep 30 & echo "$!" > {ready_pid}
  printf '{{"event":"init","conversation_id":"{cid_ready}"}}\n'
  printf 'root agent idle; waiting for 1 background task(s) to finish\n' >&2
  sleep 30; exit 0
fi
if printf '%s' "$*" | grep -q "CASE_STALL"; then
  sleep 30 & echo "$!" > {stall_pid}
  printf '{{"event":"init","conversation_id":"{cid_stall}"}}\n'
  printf 'root agent idle; waiting for 1 background task(s) to finish\n' >&2
  sleep 30; exit 0
fi
printf '{{"event":"init","conversation_id":"{cid_stall}"}}\n'
printf 'root agent idle; waiting for 1 background task(s) to finish\n' >&2
sleep 0.15
printf '{{"event":"result","conversation_id":"{cid_stall}","result":{{"status":"SUCCESS","response":"Background task finished in time"}}}}\n'
"#,
            ready_pid = ready_gc_pid.display(),
            stall_pid = stall_gc_pid.display(),
        ),
    )?;
    let server =
        TestServer::start_with_agy_idle_limits(2, Some(fake_home), Some(150), Some(450)).await?;
    Ok((server, mock_agy, ready_gc_pid, stall_gc_pid))
}

async fn post_agy_idle_case(
    addr: SocketAddr,
    bin_path: &Path,
    run_id: &str,
    prompt: &str,
) -> Result<CliRunResponse, TestError> {
    let (status, resp) = post_run_json(
        addr,
        json!({
            "run_id": run_id, "provider": "agy",
            "binary_override": bin_path.to_str().ok_or("utf8")?,
            "model_id": "gemini-4-carbon", "effect": "high",
            "prompt": prompt, "timeout_ms": 15000
        }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    Ok(resp)
}

#[tokio::test]
async fn agy_background_idle_watchdog_recovers_reply_or_times_out_stalled_tasks() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-agy-idle-")?;
    let (server, mock_agy, ready_gc_pid, stall_gc_pid) = setup_agy_idle_fixture(dir.path()).await?;

    let t0 = std::time::Instant::now();
    let resp_ready =
        post_agy_idle_case(server.addr, &mock_agy, "agy-idle-ready", "CASE_READY").await?;
    assert!(t0.elapsed() < Duration::from_secs(4));
    assert_eq!(
        (resp_ready.execution_status, resp_ready.error_code),
        (ExecutionStatus::Completed, None)
    );
    assert_eq!(
        resp_ready.reply.as_deref(),
        Some("Completed analysis before hung task")
    );
    assert!(
        resp_ready
            .diagnostic
            .as_deref()
            .is_some_and(|d| d.contains("terminated stalled background task(s)"))
    );
    assert!(wait_for_pid_death(read_pid_file(&ready_gc_pid)?).await);

    let t1 = std::time::Instant::now();
    let resp_stall =
        post_agy_idle_case(server.addr, &mock_agy, "agy-idle-stall", "CASE_STALL").await?;
    assert!(t1.elapsed() < Duration::from_secs(4));
    assert_eq!(
        (resp_stall.execution_status, resp_stall.error_code),
        (ExecutionStatus::Failed, Some(CliErrorCode::CliTimeout))
    );
    assert_eq!(resp_stall.reply, None);
    assert!(resp_stall.diagnostic.as_deref().is_some_and(|d| {
        d.contains("root agent idle; waiting for 1 background task(s) to finish")
    }));
    assert!(wait_for_pid_death(read_pid_file(&stall_gc_pid)?).await);

    let resp_resumed =
        post_agy_idle_case(server.addr, &mock_agy, "agy-idle-resumed", "CASE_RESUMED").await?;
    assert_eq!(resp_resumed.execution_status, ExecutionStatus::Completed);
    assert_eq!(
        resp_resumed.reply.as_deref(),
        Some("Background task finished in time")
    );

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn agy_background_idle_watchdog_extends_deadline_on_task_log_progress() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-agy-build-")?;
    let cid_build = "55555555-6666-4777-8888-999999999999";
    let fake_home_build = dir.path().join("home-build");
    let build_base = fake_home_build
        .join(".gemini/antigravity-cli/brain")
        .join(cid_build)
        .join(".system_generated");
    fs::create_dir_all(build_base.join("logs"))?;
    fs::create_dir_all(build_base.join("tasks"))?;
    fs::write(
        build_base.join("logs/transcript.jsonl"),
        concat!(
            r#"{"type":"USER_INPUT","content":"package app"}"#,
            "\n",
            r#"{"type":"PLANNER_RESPONSE","status":"DONE","thinking":"Packaging bundle","content":"Running build","tool_calls":[{"name":"run_command"}]}"#,
            "\n",
        ),
    )?;
    let task_log_path = build_base.join("tasks/task-1.log");
    let mock_agy_build = write_executable_script(
        dir.path(),
        "mock-agy-build-progress",
        &format!(
            r#"#!/bin/sh
printf '{{"event":"init","conversation_id":"{cid_build}"}}\n'
printf 'root agent idle; waiting for 1 background task(s) to finish\n' >&2
if printf '%s' "$*" | grep -q "CASE_ACTIVE_BUILD"; then
  sleep 0.65; printf 'Compiling crate 1/3...\n' >> {task_log}
  sleep 0.65; printf 'Signing app bundle...\n' >> {task_log}
  sleep 0.45
  printf '{{"event":"result","conversation_id":"{cid_build}","result":{{"status":"SUCCESS","response":"Packaged bundle cleanly"}}}}\n'
  exit 0
fi
sleep 0.65; printf 'Compiling crate 1/3...\n' >> {task_log}
sleep 10; exit 0
"#,
            task_log = task_log_path.display(),
        ),
    )?;
    let server =
        TestServer::start_with_agy_idle_limits(2, Some(fake_home_build), Some(150), Some(1150))
            .await?;
    let ok = post_agy_idle_case(
        server.addr,
        &mock_agy_build,
        "agy-active-build-ok",
        "CASE_ACTIVE_BUILD",
    )
    .await?;
    assert_eq!(ok.execution_status, ExecutionStatus::Completed);
    assert_eq!(ok.reply.as_deref(), Some("Packaged bundle cleanly"));

    let hung = post_agy_idle_case(
        server.addr,
        &mock_agy_build,
        "agy-active-build-then-hung",
        "CASE_BUILD_THEN_HANG",
    )
    .await?;
    assert_eq!(
        (hung.execution_status, hung.error_code),
        (ExecutionStatus::Failed, Some(CliErrorCode::CliTimeout))
    );
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn claude_one_shot_and_streaming_runs_project_events_and_enforce_flags() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-claude-http-")?;
    let arg_log = dir.path().join("claude-args.log");
    let mock_claude = write_executable_script(
        dir.path(),
        "mock-claude-run",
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

    let server = TestServer::start(4, None).await?;
    put_cli_config(
        server.addr,
        &json!({"claude_path": mock_claude.to_str().ok_or("utf8")?}),
    )
    .await?;

    let (st_run, run_resp) = post_run_json(
        server.addr,
        json!({
            "run_id": "claude-oneshot-1", "provider": "claude",
            "model_id": "claude-sonnet-5-5", "effect": "low",
            "approval_mode": "read-only", "prompt": "Reply OK"
        }),
    )
    .await?;
    assert_eq!(st_run, StatusCode::OK);
    assert_eq!(
        (run_resp.provider, run_resp.execution_status),
        (CliProvider::Claude, ExecutionStatus::Completed)
    );
    assert_eq!(run_resp.reply.as_deref(), Some("Claude reply OK"));
    assert_eq!(
        run_resp.reasoning_summary.as_deref(),
        Some("Checking request")
    );

    let (resp, sender, conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &json!({
            "run_id": "claude-stream-1", "provider": "claude",
            "model_id": "claude-fable-5-2", "effect": "extra",
            "approval_mode": "read-only", "prompt": "Stream OK"
        }),
    )
    .await?;
    let (started, events, final_resp) = collect_sse_stream(resp, sender, conn).await?;
    assert_eq!(
        started.ok_or("missing started")?.provider,
        CliProvider::Claude
    );
    assert!(
        events
            .iter()
            .any(|ev| ev.action_kind == CliActionKind::Files
                && ev.detail.as_deref() == Some("README.md"))
    );
    let streamed = final_resp.ok_or("missing final SSE event")?;
    assert_eq!(streamed.execution_status, ExecutionStatus::Completed);
    assert_eq!(streamed.reply.as_deref(), Some("Claude reply OK"));

    let logged = fs::read_to_string(&arg_log)?;
    assert!(
        logged.contains(
            "--safe-mode --no-session-persistence --model claude-sonnet-5-5 --effort low"
        )
    );
    assert!(logged.contains("--model claude-fable-5-2 --effort xhigh"));
    assert!(logged.contains("--permission-mode dontAsk --permission-prompts none"));
    assert!(logged.contains("--disallowedTools WebSearch,WebFetch"));

    server.stop().await;
    Ok(())
}

async fn post_large_stdin_run(
    addr: SocketAddr,
    run_id: &str,
    provider: &str,
    binary: &Path,
    model_id: &str,
    prompt: &str,
) -> Result<CliRunResponse, TestError> {
    let (status, resp) = tokio::time::timeout(
        Duration::from_secs(10),
        post_run_json(
            addr,
            json!({
                "run_id": run_id, "provider": provider,
                "binary_override": binary.to_str().ok_or("utf8")?,
                "model_id": model_id, "effect": "high",
                "approval_mode": "read-only", "prompt": prompt
            }),
        ),
    )
    .await??;
    assert_eq!(status, StatusCode::OK);
    Ok(resp)
}

fn write_concurrent_stdin_mock(
    dir: &Path,
    name: &str,
    argv_log: &Path,
    stdin_capture: &Path,
    stdout_lines: &str,
) -> Result<PathBuf, TestError> {
    write_executable_script(
        dir,
        name,
        &format!(
            "#!/bin/sh\n# Emit >64 KiB on stderr BEFORE reading stdin so any synchronous stdin write deadlocks.\nhead -c 73728 /dev/zero | tr '\\0' 'e' >&2\nprintf '%s\\n' \"$*\" > \"{}\"\ncat > \"{}\"\n{stdout_lines}\n",
            argv_log.display(),
            stdin_capture.display(),
        ),
    )
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn large_prompt_over_100kib_streams_over_concurrent_stdin_without_pipe_deadlock() -> TestResult
{
    let dir = TempIsolatedCwd::new("heterarchy-large-stdin-")?;
    let sentinel = "TRAILING_SENTINEL_110K_OK";
    let large_prompt = format!("{}{sentinel}", "A".repeat(110 * 1024));
    assert!(large_prompt.len() > 100 * 1024);

    let (codex_argv_log, codex_stdin_capture) = (
        dir.path().join("codex-argv.txt"),
        dir.path().join("codex-stdin.txt"),
    );
    let mock_codex = write_concurrent_stdin_mock(
        dir.path(),
        "mock-codex-stdin",
        &codex_argv_log,
        &codex_stdin_capture,
        r#"echo '{"type":"item.completed","item":{"type":"agent_message","text":"codex-stdin-ok"}}'"#,
    )?;
    let (agy_argv_log, agy_stdin_capture) = (
        dir.path().join("agy-argv.txt"),
        dir.path().join("agy-stdin.txt"),
    );
    let mock_agy = write_concurrent_stdin_mock(
        dir.path(),
        "mock-agy-stdin",
        &agy_argv_log,
        &agy_stdin_capture,
        r#"echo '{"event":"result","conversation_id":"11111111-2222-4333-8444-555555555555","result":{"status":"SUCCESS","response":"agy-stdin-ok"}}'"#,
    )?;
    let (claude_argv_log, claude_stdin_capture) = (
        dir.path().join("claude-argv.txt"),
        dir.path().join("claude-stdin.txt"),
    );
    let mock_claude = write_concurrent_stdin_mock(
        dir.path(),
        "mock-claude-stdin",
        &claude_argv_log,
        &claude_stdin_capture,
        "echo '{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"s-stdin\",\"model\":\"claude-sonnet-5-5\",\"tools\":[]}'\necho '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"claude-stdin-ok\"}'",
    )?;
    let mock_broken_pipe = write_executable_script(
        dir.path(),
        "mock-codex-early-exit",
        "#!/bin/sh\necho '{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"early-exit-ok\"}}'\nexit 0\n",
    )?;

    let server = TestServer::start(4, None).await?;

    let codex_resp = post_large_stdin_run(
        server.addr,
        "stdin-large-codex",
        "codex",
        &mock_codex,
        "gpt-6.2-astra",
        &large_prompt,
    )
    .await?;
    assert_eq!(
        (codex_resp.execution_status, codex_resp.process_reclamation),
        (
            ExecutionStatus::Completed,
            ProcessReclamationOutcome::Reaped
        )
    );
    assert_eq!(codex_resp.reply.as_deref(), Some("codex-stdin-ok"));
    let codex_argv = fs::read_to_string(&codex_argv_log)?;
    assert!(
        codex_argv.trim_end().ends_with(" -")
            && !codex_argv.contains(" -- ")
            && !codex_argv.contains(sentinel)
    );
    assert_eq!(fs::read_to_string(&codex_stdin_capture)?, large_prompt);

    let agy_resp = post_large_stdin_run(
        server.addr,
        "stdin-large-agy",
        "agy",
        &mock_agy,
        "gemini-4-hydrogen",
        &large_prompt,
    )
    .await?;
    assert_eq!(agy_resp.execution_status, ExecutionStatus::Completed);
    assert_eq!(agy_resp.reply.as_deref(), Some("agy-stdin-ok"));
    let agy_argv = fs::read_to_string(&agy_argv_log)?;
    assert!(agy_argv.contains("--input-format stream-json") && !agy_argv.contains("--print="));
    let agy_stdin = fs::read_to_string(&agy_stdin_capture)?;
    assert!(agy_stdin.ends_with('\n'));
    let agy_parsed: Value = serde_json::from_str(agy_stdin.trim_end_matches('\n'))?;
    assert_eq!(
        (
            agy_parsed["event"].as_str(),
            agy_parsed["message"]["content"].as_str()
        ),
        (Some("user"), Some(large_prompt.as_str()))
    );

    let early_resp = post_large_stdin_run(
        server.addr,
        "stdin-large-early-exit",
        "codex",
        &mock_broken_pipe,
        "gpt-6.2-astra",
        &large_prompt,
    )
    .await?;
    assert_eq!(
        (early_resp.execution_status, early_resp.process_reclamation),
        (
            ExecutionStatus::Completed,
            ProcessReclamationOutcome::Reaped
        )
    );
    assert_eq!(early_resp.reply.as_deref(), Some("early-exit-ok"));

    let (resp, sender, conn) = tokio::time::timeout(
        Duration::from_secs(10),
        open_sse_stream(
            server.addr,
            "/v1/runs/stream",
            &json!({
                "run_id": "stdin-large-claude-sse", "provider": "claude",
                "binary_override": mock_claude.to_str().ok_or("utf8")?,
                "model_id": "claude-sonnet-5-5", "effect": "high",
                "approval_mode": "read-only", "prompt": large_prompt
            }),
        ),
    )
    .await??;
    let (started, _, final_resp) = tokio::time::timeout(
        Duration::from_secs(10),
        collect_sse_stream(resp, sender, conn),
    )
    .await??;
    assert!(started.is_some());
    let streamed = final_resp.ok_or("missing final SSE event for large claude prompt")?;
    assert_eq!(
        (streamed.execution_status, streamed.process_reclamation),
        (
            ExecutionStatus::Completed,
            ProcessReclamationOutcome::Reaped
        )
    );
    assert_eq!(streamed.reply.as_deref(), Some("claude-stdin-ok"));
    let claude_argv = fs::read_to_string(&claude_argv_log)?;
    assert!(
        claude_argv.starts_with("-p ")
            && !claude_argv.contains(" -- ")
            && !claude_argv.contains(sentinel)
    );
    let captured = fs::read_to_string(&claude_stdin_capture)?;
    assert_eq!(captured, large_prompt);
    assert!(captured.ends_with(sentinel));

    server.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn decoupled_sse_stream_survives_disconnect_and_replays_from_since_seq() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-replay-")?;
    let gate_file = dir.path().join("continue.gate");
    let mock_codex = write_executable_script(
        dir.path(),
        "mock-codex-replay",
        &format!(
            r#"#!/bin/sh
echo '{{"type":"thread.started","thread_id":"t-replay","model":"gpt-6.2-astra"}}'
while [ ! -f "{gate}" ]; do sleep 0.02; done
echo '{{"type":"item.completed","item":{{"id":"c1","type":"command_execution","command":"cargo check"}}}}'
echo '{{"type":"item.completed","item":{{"id":"m1","type":"agent_message","text":"Resumed cleanly"}}}}'
echo '{{"type":"turn.completed","usage":{{"input_tokens":800,"cached_input_tokens":500,"output_tokens":120,"reasoning_tokens":30}}}}'
"#,
            gate = gate_file.display()
        ),
    )?;

    let server = TestServer::start(4, None).await?;
    let (resp, sender, conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &json!({
            "run_id": "run-decoupled-replay", "provider": "codex",
            "binary_override": mock_codex.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra", "effect": "high",
            "prompt": "stay alive across disconnect", "cancel_on_disconnect": false
        }),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut buf = String::new();
    let mut first_seq = 0_u64;
    while let Some(frame) = next_sse_frame(&mut body, &mut buf).await? {
        if frame.event == "cli_event" {
            first_seq = serde_json::from_str::<CliLiveEvent>(&frame.data)?.sequence;
            break;
        }
    }
    assert_eq!(first_seq, 1);

    drop((body, sender));
    conn.abort();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(server.state().active_runs_count(), 1);
    fs::write(&gate_file, "go")?;

    let (r_resp, r_sender, r_conn) = open_get_sse_stream(
        server.addr,
        "/v1/runs/run-decoupled-replay/events?since_seq=1",
    )
    .await?;
    let (started, replayed, final_resp) = collect_sse_stream(r_resp, r_sender, r_conn).await?;
    assert!(
        started.is_none(),
        "since_seq > 0 replay must skip started frame"
    );
    assert_eq!(
        replayed.iter().map(|e| e.sequence).collect::<Vec<_>>(),
        vec![2, 3, 4]
    );
    let completed = final_resp.ok_or("missing replayed final response")?;
    assert_eq!(completed.execution_status, ExecutionStatus::Completed);
    assert_eq!(completed.reply.as_deref(), Some("Resumed cleanly"));
    let usage = completed
        .usage_receipt
        .as_ref()
        .ok_or("missing usage_receipt")?;
    assert_eq!(usage.observed_model_id.as_deref(), Some("gpt-6.2-astra"));
    assert_eq!(
        (
            usage.input_tokens,
            usage.cached_input_tokens,
            usage.output_tokens,
            usage.reasoning_tokens,
            usage.tool_call_count
        ),
        (Some(800), Some(500), Some(120), Some(30), 1)
    );

    let (t_resp, t_sender, t_conn) = open_get_sse_stream(
        server.addr,
        "/v1/runs/run-decoupled-replay/stream?since_seq=3",
    )
    .await?;
    let (_, tail, tail_final) = collect_sse_stream(t_resp, t_sender, t_conn).await?;
    assert_eq!(tail.iter().map(|e| e.sequence).collect::<Vec<_>>(), vec![4]);
    assert!(tail_final.is_some());

    let (missing_st, missing_bytes) = http_json(
        server.addr,
        Method::GET,
        "/v1/runs/does-not-exist/events?since_seq=0",
        None,
    )
    .await?;
    assert_error_envelope(
        missing_st,
        &missing_bytes,
        StatusCode::NOT_FOUND,
        "RUN_NOT_FOUND",
    )?;

    server.stop().await;
    Ok(())
}
