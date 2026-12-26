//! `/v1/runs/stream` and event replay: disconnect, cancel, saturation and cursor semantics.

mod support;

use std::fs;
use std::time::Duration;

use axum::http::header::CACHE_CONTROL;
use axum::http::{Method, StatusCode};
use heterarchy_runner_core::{CliActionKind, CliErrorCode, ExecutionStatus, TempIsolatedCwd};
use serde_json::json;

use support::scripts::write_executable;
use support::sse::{SseClient, stream_run};
use support::{
    HangingCli, TestResult, TestServer, assert_all_die, assert_error_envelope, assert_refused,
    cancel_run, http_json_with_headers, loopback_test_config, run_body,
};

#[tokio::test]
async fn stream_tails_agy_transcript_thinking_as_live_events() -> TestResult {
    let home = TempIsolatedCwd::new("heterarchy-http-agy-sse-")?;
    let conversation = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let logs = home
        .path()
        .join(".gemini/antigravity/brain")
        .join(conversation)
        .join(".system_generated/logs");
    fs::create_dir_all(&logs)?;
    let agy = write_executable(
        home.path(),
        "mock-agy-stream",
        &format!(
            r#"#!/bin/sh
echo '{{"event":"init","conversation_id":"{conversation}","init":{{"model":"gemini-4-hydrogen"}}}}'
sleep 0.2
printf '%s\n' '{{"type":"PLANNER_RESPONSE","thinking":"Live thinking"}}' > "{}/transcript.jsonl"
sleep 1.0
echo '{{"event":"result","conversation_id":"{conversation}","result":{{"status":"SUCCESS","response":"Streamed agy reply"}}}}'
"#,
            logs.display()
        ),
    )?;
    let mut config = loopback_test_config(4)?;
    config.home_override = Some(home.path().to_path_buf());
    let server = TestServer::start_with_config(config).await?;

    let stream = SseClient::run(
        server.addr,
        &run_body("run-agy-stream", "agy", &agy, "think and reply"),
    )
    .await?;
    assert_eq!(stream.headers[CACHE_CONTROL], "no-cache");
    assert_eq!(stream.headers["x-accel-buffering"], "no");
    let transcript = stream.collect().await?;
    assert_eq!(transcript.started()?.run_id, "run-agy-stream");
    assert!(transcript.events.iter().any(|event| {
        event.action_kind == CliActionKind::Thinking
            && event
                .reasoning_summary
                .as_deref()
                .is_some_and(|text| text.contains("Live thinking"))
    }));
    assert_eq!(
        transcript.response.reply.as_deref(),
        Some("Streamed agy reply")
    );
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn stream_disconnect_kills_the_group_and_releases_the_run() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-drop-")?;
    let cli = HangingCli::write(dir.path(), "mock-codex")?;
    let server = TestServer::start(4).await?;
    let mut stream = SseClient::run(
        server.addr,
        &run_body("run-sse-drop", "codex", &cli.bin, "hang"),
    )
    .await?;
    stream.next_live_event().await?;
    let pids = cli.running_pids().await?;

    drop(stream);
    assert_all_die(&pids).await;
    tokio::time::timeout(Duration::from_millis(2500), async {
        while server.state.active_runs_count() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn saturated_stream_ends_busy_and_cancel_kills_the_streaming_group() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-cancel-")?;
    let cli = HangingCli::write(dir.path(), "mock-codex")?;
    let server = TestServer::start(1).await?;
    let mut stream = SseClient::run(
        server.addr,
        &run_body("run-api-cancel", "codex", &cli.bin, "hang"),
    )
    .await?;
    stream.next_live_event().await?;
    let pids = cli.running_pids().await?;

    let busy = stream_run(
        server.addr,
        &run_body("run-sse-busy", "codex", &cli.bin, "should be busy"),
    )
    .await?;
    assert!(busy.started.is_none() && busy.events.is_empty());
    assert_eq!(
        (busy.response.execution_status, busy.response.error_code),
        (ExecutionStatus::Unavailable, Some(CliErrorCode::CliBusy))
    );

    assert!(cancel_run(server.addr, "run-api-cancel").await?);
    let cancelled = stream.collect().await?.response;
    assert_eq!(
        (cancelled.execution_status, cancelled.error_code),
        (ExecutionStatus::Failed, Some(CliErrorCode::CliCancelled))
    );
    assert_all_die(&pids).await;
    assert!(!cancel_run(server.addr, "missing-run").await?);
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn decoupled_run_survives_disconnect_and_replays_from_a_cursor() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-replay-")?;
    let gate = dir.path().join("continue.gate");
    let codex = write_executable(
        dir.path(),
        "mock-codex-replay",
        &format!(
            r#"#!/bin/sh
echo '{{"type":"thread.started","thread_id":"t-replay","model":"gpt-6.2-astra"}}'
while [ ! -f "{}" ]; do sleep 0.02; done
echo '{{"type":"item.completed","item":{{"id":"c1","type":"command_execution","command":"cargo check"}}}}'
echo '{{"type":"item.completed","item":{{"id":"m1","type":"agent_message","text":"Resumed cleanly"}}}}'
echo '{{"type":"turn.completed","usage":{{"input_tokens":800,"cached_input_tokens":500,"output_tokens":120,"reasoning_tokens":30}}}}'
"#,
            gate.display()
        ),
    )?;
    let server = TestServer::start(4).await?;
    let mut body = run_body("run-replay", "codex", &codex, "stay alive");
    body["cancel_on_disconnect"] = json!(false);
    let mut stream = SseClient::run(server.addr, &body).await?;
    assert_eq!(stream.next_live_event().await?.sequence, 1);

    drop(stream);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(server.state.active_runs_count(), 1);
    fs::write(&gate, "go")?;

    let replay = SseClient::replay(server.addr, "/v1/runs/run-replay/events?since_seq=1")
        .await?
        .collect()
        .await?;
    assert!(replay.started.is_none(), "a cursor skips the started frame");
    assert_eq!(replay.sequences(), [2, 3, 4]);
    assert_eq!(replay.response.reply.as_deref(), Some("Resumed cleanly"));
    let usage = replay.response.usage_receipt.ok_or("missing usage")?;
    assert_eq!(usage.observed_model_id.as_deref(), Some("gpt-6.2-astra"));
    assert_eq!(
        [
            usage.input_tokens,
            usage.cached_input_tokens,
            usage.output_tokens,
            usage.reasoning_tokens
        ],
        [Some(800), Some(500), Some(120), Some(30)]
    );
    assert_eq!(usage.tool_call_count, 1);

    let tail = SseClient::replay(server.addr, "/v1/runs/run-replay/stream?since_seq=3")
        .await?
        .collect()
        .await?;
    assert_eq!(tail.sequences(), [4]);

    let (status, bytes) = http_json_with_headers(
        server.addr,
        Method::GET,
        "/v1/runs/run-replay/stream",
        &[("Last-Event-ID", "not-a-number")],
        None,
    )
    .await?;
    assert_error_envelope(
        status,
        &bytes,
        StatusCode::BAD_REQUEST,
        "INVALID_LAST_EVENT_ID",
    )?;
    assert_refused(
        server.addr,
        Method::GET,
        "/v1/runs/does-not-exist/events?since_seq=0",
        None,
        StatusCode::NOT_FOUND,
        "RUN_NOT_FOUND",
    )
    .await?;
    server.stop().await;
    Ok(())
}
