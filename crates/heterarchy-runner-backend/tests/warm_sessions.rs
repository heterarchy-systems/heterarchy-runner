//! Warm sessions: process reuse, Codex app-server observations, eviction, TTL and turn cancellation.

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use heterarchy_runner_backend::RuntimeStateMode;
use heterarchy_runner_core::{
    CliErrorCode, CliRunResponse, ExecutionStatus, ProcessReclamationOutcome,
    ProviderSessionReplacementReason, ProviderSessionTraceOutcome, TempIsolatedCwd,
};
use serde_json::{Value, json};

use support::scripts::{AGY_WARM, write_executable};
use support::sse::{SseClient, stream_run};
use support::{
    TestResult, TestServer, assert_all_die, cancel_run, get_ok, is_pid_alive, loopback_test_config,
    post_run_json, read_pid_file, read_process_ledger, run_body, wait_for_pid_death,
    write_agy_transcript,
};

const CLAUDE_WARM: &str = r#"#!/bin/sh
TURN=0
while IFS= read -r line; do
  TURN=$((TURN + 1))
  printf '{"type":"system","subtype":"init","session_id":"claude-warm-1","model":"claude-sonnet-5-5"}\n'
  printf '{"type":"result","subtype":"success","is_error":false,"session_id":"claude-warm-1","result":"claude-pid=%s-turn=%s"}\n' "$$" "$TURN"
done
"#;

const QUOTA_UNSUPPORTED: &str =
    r#""error":{"code":-32601,"message":"fixture does not support quota read"}"#;
const QUOTA_READ: &str = r#""result":{"accountId":"private-account-id","rateLimits":{"limitId":"codex","primary":{"usedPercent":23,"windowDurationMins":300,"resetsAt":1900000000},"secondary":{"usedPercent":47,"windowDurationMins":10080,"resetsAt":1900604800}},"rateLimitsByLimitId":{"other":{"primary":{"usedPercent":99,"windowDurationMins":60,"resetsAt":1900000000}}}}"#;
/// Partial update: it must refresh `primary` and keep the previously read `secondary`.
const QUOTA_UPDATE: &str = r#"{"jsonrpc":"2.0","method":"account/rateLimits/updated","params":{"rateLimits":{"limitId":"codex","primary":{"usedPercent":24,"windowDurationMins":300,"resetsAt":1900000000},"secondary":null}}}"#;

/// `codex app-server` mock. Threads live in `$CODEX_HOME`, so a resume works only while that
/// isolated home exists. Homes and resume requests are logged to `dir`.
struct CodexAppServer {
    bin: PathBuf,
    homes: PathBuf,
    resumes: PathBuf,
}

impl CodexAppServer {
    fn write(dir: &Path, quota_reply: &str, turn_notification: &str) -> TestResult<Self> {
        let (homes, resumes) = (dir.join("codex-homes.txt"), dir.join("codex-resumes.txt"));
        let script = r#"#!/bin/sh
[ "$1 $2 $3" = "app-server --listen stdio://" ] || exit 2
printf '%s\n' "$CODEX_HOME" >> "@HOMES@"
THREAD=""; TURN=0
result() { printf '{"jsonrpc":"2.0","id":%s,%s}\n' "$ID" "$1"; }
notify() { printf '{"jsonrpc":"2.0","method":"%s","params":%s}\n' "$1" "$2"; }
usage() {
  TOKENS="{\"inputTokens\":$3,\"cachedInputTokens\":80,\"outputTokens\":30,\"reasoningOutputTokens\":10,\"totalTokens\":$(($3 + 30))}"
  notify thread/tokenUsage/updated "{\"threadId\":\"$1\",\"turnId\":\"$2\",\"tokenUsage\":{\"last\":$TOKENS,\"total\":$TOKENS,\"modelContextWindow\":8192}}"
}
while IFS= read -r line; do
  ID=$(printf '%s' "$line" | sed -E 's/.*"id":([0-9]+).*/\1/')
  case "$line" in
    *'"method":"initialize"'*) result '"result":{"userAgent":"mock"}' ;;
    *'"method":"account/rateLimits/read"'*) result '@QUOTA@' ;;
    *'"method":"thread/resume"'*)
      THREAD=$(printf '%s' "$line" | sed -E 's/.*"threadId":"([^"]+)".*/\1/')
      printf '%s\n' "$THREAD" >> "@RESUMES@"
      if [ "$(cat "$CODEX_HOME/thread.id" 2>/dev/null)" = "$THREAD" ]; then
        result "\"result\":{\"thread\":{\"id\":\"$THREAD\"}}"
      else
        result '"error":{"code":-32000,"message":"thread not found in isolated home"}'
      fi
      ;;
    *'"method":"thread/start"'*)
      THREAD="thread-$(wc -l < "@HOMES@" | tr -d ' ')"
      printf '%s' "$THREAD" > "$CODEX_HOME/thread.id"
      result "\"result\":{\"thread\":{\"id\":\"$THREAD\"}}"
      ;;
    *'"method":"turn/start"'*)
      TURN=$((TURN + 1))
      SCHEMA=no; case "$line" in *'"outputSchema"'*) SCHEMA=yes ;; esac
      notify turn/started "{\"threadId\":\"$THREAD\",\"turn\":{\"id\":\"turn-$TURN\",\"status\":\"inProgress\",\"items\":[]}}"
      printf '%s\n' '@NOTIFICATION@'
      usage other-thread "turn-$TURN" 5
      usage "$THREAD" "turn-$TURN" 120
      notify item/completed "{\"threadId\":\"$THREAD\",\"turnId\":\"turn-$TURN\",\"item\":{\"id\":\"msg-$TURN\",\"type\":\"agentMessage\",\"text\":\"codex-pid=$$-turn=$TURN-schema=$SCHEMA\"}}"
      notify turn/completed "{\"threadId\":\"$THREAD\",\"turn\":{\"id\":\"turn-$TURN\",\"status\":\"completed\",\"items\":[]}}"
      ;;
  esac
done
"#
        .replace("@HOMES@", &homes.to_string_lossy())
        .replace("@RESUMES@", &resumes.to_string_lossy())
        .replace("@QUOTA@", quota_reply)
        .replace("@NOTIFICATION@", turn_notification);
        Ok(Self {
            bin: write_executable(dir, "mock-codex-app-server", &script)?,
            homes,
            resumes,
        })
    }

    fn homes(&self) -> TestResult<Vec<PathBuf>> {
        let logged = fs::read_to_string(&self.homes)?;
        Ok(logged.lines().map(PathBuf::from).collect())
    }
}

fn warm_body(run_id: &str, provider: &str, bin: &Path, session_key: &str) -> Value {
    let mut body = run_body(run_id, provider, bin, "warm turn");
    body["session_key"] = json!(session_key);
    body
}

fn pid_of(response: &CliRunResponse) -> TestResult<u32> {
    response
        .pid
        .ok_or_else(|| format!("missing pid in {response:?}").into())
}

/// Assert `(previous session, resume attempted, outcome, replacement reason)` of a turn.
fn assert_session_trace(
    response: &CliRunResponse,
    expected: (
        Option<&str>,
        bool,
        ProviderSessionTraceOutcome,
        Option<ProviderSessionReplacementReason>,
    ),
) -> TestResult {
    let trace = response.session_trace.as_ref().ok_or("missing trace")?;
    assert_eq!(
        (
            trace.previous_provider_session_id.as_deref(),
            trace.resume_attempted,
            trace.outcome,
            trace.replacement_reason
        ),
        expected
    );
    Ok(())
}

#[tokio::test]
async fn second_turn_reuses_the_live_process_for_every_provider() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-warm-reuse-")?;
    let agy = write_executable(dir.path(), "mock-agy", AGY_WARM)?;
    let claude = write_executable(dir.path(), "mock-claude", CLAUDE_WARM)?;
    // An app-server without quota support must still run turns.
    let codex = CodexAppServer::write(dir.path(), QUOTA_UNSUPPORTED, "")?;
    let server = TestServer::start(4).await?;

    let mut pids = Vec::new();
    for (provider, bin, session_id, suffixes) in [
        (
            "agy",
            &agy,
            "conv-warm-1",
            ["-turn=1-resume=", "-turn=2-resume="],
        ),
        ("claude", &claude, "claude-warm-1", ["-turn=1", "-turn=2"]),
        (
            "codex",
            &codex.bin,
            "thread-1",
            ["-turn=1-schema=yes", "-turn=2-schema=no"],
        ),
    ] {
        let mut first = warm_body(&format!("{provider}-1"), provider, bin, provider);
        if provider == "codex" {
            first["output_json_schema"] = json!({"type": "object", "required": ["answer"]});
        }
        let first = post_run_json(server.addr, first).await?;
        let second = post_run_json(
            server.addr,
            warm_body(&format!("{provider}-2"), provider, bin, provider),
        )
        .await?;
        let pid = pid_of(&first)?;
        for (response, warm_hit, suffix) in
            [(&first, false, suffixes[0]), (&second, true, suffixes[1])]
        {
            assert_eq!(
                (response.warm_hit, response.pid),
                (warm_hit, Some(pid)),
                "{provider}"
            );
            assert_eq!(response.provider_session_id.as_deref(), Some(session_id));
            assert_eq!(
                response.process_reclamation,
                ProcessReclamationOutcome::WarmRetained
            );
            assert_eq!(
                response.reply,
                Some(format!("{provider}-pid={pid}{suffix}"))
            );
        }
        if provider == "codex" {
            assert_session_trace(
                &second,
                (
                    Some("thread-1"),
                    false,
                    ProviderSessionTraceOutcome::WarmProcessReused,
                    None,
                ),
            )?;
        }
        assert!(is_pid_alive(pid));
        pids.push(pid);
    }

    server.stop().await;
    assert_all_die(&pids).await;
    Ok(())
}

#[tokio::test]
async fn warm_reply_longer_than_256_kib_arrives_whole_over_sse() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-warm-long-")?;
    let reply = "가".repeat(90_000);
    let result = json!({"type": "result", "subtype": "success", "is_error": false, "session_id": "claude-long-1", "result": reply});
    let result_file = dir.path().join("result.jsonl");
    fs::write(&result_file, format!("{result}\n"))?;
    let claude = write_executable(
        dir.path(),
        "mock-claude",
        &format!(
            "#!/bin/sh\nwhile IFS= read -r line; do cat '{}'; done\n",
            result_file.display()
        ),
    )?;
    let server = TestServer::start(2).await?;
    let response = stream_run(server.addr, &warm_body("long-1", "claude", &claude, "long"))
        .await?
        .response;
    assert_eq!(
        (response.execution_status, response.error_code),
        (ExecutionStatus::Completed, None)
    );
    assert_eq!(
        response.process_reclamation,
        ProcessReclamationOutcome::WarmRetained
    );
    assert_eq!(response.reply, Some(reply));
    server.stop().await;
    Ok(())
}

/// Shows interim text first; after a `LATE_RESULT` prompt it owes the `result` for a long time.
const AGY_LATE_RESULT: &str = r#"#!/bin/sh
while IFS= read -r line; do
  printf '{"event":"step_update","step_update":{"step_index":0,"state":"DONE","step_type":"user_input"}}\n'
  printf '{"event":"step_update","conversation_id":"88888888-9999-4aaa-8bbb-cccccccccccc","step_update":{"step_type":"agent_response","response":"agy-pid=%s"}}\n' "$$"
  case "$line" in *LATE_RESULT*) sleep 60 ;; esac
  printf '{"event":"result","conversation_id":"88888888-9999-4aaa-8bbb-cccccccccccc","result":{"status":"SUCCESS"}}\n'
done
"#;

#[tokio::test]
async fn recovered_agy_timeout_reclaims_the_child_that_still_owes_a_result() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-warm-recovered-")?;
    let conversation = "88888888-9999-4aaa-8bbb-cccccccccccc";
    write_agy_transcript(
        dir.path(),
        conversation,
        &json!({"type": "PLANNER_RESPONSE", "step_index": 1, "status": "DONE", "content": "Final answer"}),
    )?;
    let agy = write_executable(dir.path(), "mock-agy", AGY_LATE_RESULT)?;
    let mut config = loopback_test_config(2)?;
    config.home_override = Some(dir.path().to_path_buf());
    let server = TestServer::start_with_config(config).await?;

    let mut late = warm_body("late-1", "agy", &agy, "late");
    late["prompt"] = json!("LATE_RESULT");
    late["timeout_ms"] = json!(1_000);
    let recovered = post_run_json(server.addr, late).await?;
    let first_pid = pid_of(&recovered)?;
    assert_eq!(recovered.execution_status, ExecutionStatus::Completed);
    assert_eq!(recovered.reply.as_deref(), Some("Final answer"));
    assert_eq!(recovered.provider_session_id.as_deref(), Some(conversation));
    assert_eq!(
        recovered.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    assert!(!is_pid_alive(first_pid));

    let next = post_run_json(server.addr, warm_body("late-2", "agy", &agy, "late")).await?;
    let next_pid = pid_of(&next)?;
    assert!(!next.warm_hit && next_pid != first_pid);
    assert_eq!(next.reply, Some(format!("agy-pid={next_pid}")));
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn warm_agy_idle_stall_recovers_only_a_final_reply() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-warm-idle-")?;
    let finished = "99999999-aaaa-4bbb-8ccc-dddddddddddd";
    let pending = "aaaaaaaa-bbbb-4ccc-8ddd-ffffffffffff";
    write_agy_transcript(
        dir.path(),
        finished,
        &json!({"type": "PLANNER_RESPONSE", "step_index": 1, "status": "DONE", "content": "Final answer"}),
    )?;
    write_agy_transcript(
        dir.path(),
        pending,
        &json!({"type": "PLANNER_RESPONSE", "step_index": 1, "status": "DONE", "content": "Running build", "tool_calls": [{"name": "run_command"}]}),
    )?;
    let agy = write_executable(
        dir.path(),
        "mock-agy",
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in *FINISHED*) id={finished} ;; *) id={pending} ;; esac
  sleep 60 & echo $! > "{}/$id.pid"
  printf '{{"event":"step_update","conversation_id":"%s","step_update":{{"step_index":0,"state":"DONE","step_type":"user_input"}}}}\n' "$id"
  case "$line" in *SILENT*) continue ;; esac
  printf '{{"event":"step_update","conversation_id":"%s","step_update":{{"step_type":"agent_response","response":"Interim text"}}}}\n' "$id"
  printf 'root agent idle; waiting for 1 background task(s) to finish\n' >&2
done
"#,
            dir.path().display()
        ),
    )?;
    let mut config = loopback_test_config(2)?;
    config.home_override = Some(dir.path().to_path_buf());
    config.timing.idle_probe = Duration::from_millis(200);
    config.timing.idle_stall = Duration::from_millis(450);
    let server = TestServer::start_with_config(config).await?;

    // SILENT turns get no idle marker, like a real warm child: only a final reply in the
    // transcript may start the wait, and a pending tool step runs to the limit.
    let completed = (ExecutionStatus::Completed, None);
    let timed_out = (ExecutionStatus::Failed, Some(CliErrorCode::CliTimeout));
    let final_answer = Some("Final answer");
    let stalled = "stalled background task(s)";
    for (prompt, conversation, expected, reply, note) in [
        ("FINISHED", finished, completed, final_answer, stalled),
        ("PENDING", pending, timed_out, None, stalled),
        (
            "SILENT_FINISHED",
            finished,
            completed,
            final_answer,
            stalled,
        ),
        (
            "SILENT_PENDING",
            pending,
            timed_out,
            None,
            "timed out after",
        ),
    ] {
        let mut body = warm_body(prompt, "agy", &agy, prompt);
        body["prompt"] = json!(prompt);
        body["timeout_ms"] = json!(4_000);
        let response = post_run_json(server.addr, body).await?;
        assert_eq!(
            (response.execution_status, response.error_code),
            expected,
            "{prompt}"
        );
        assert_eq!(response.reply.as_deref(), reply);
        let diagnostic = response.diagnostic.as_deref().unwrap_or_default();
        assert!(diagnostic.contains(note), "{prompt}: {diagnostic}");
        assert_eq!(
            response.process_reclamation,
            ProcessReclamationOutcome::Reaped
        );
        let task = read_pid_file(&dir.path().join(format!("{conversation}.pid")))?;
        assert_all_die(&[pid_of(&response)?, task]).await;
    }
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn failed_prompt_write_reports_the_sign_in_cause_from_stderr() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-warm-write-")?;
    let script = "#!/bin/sh\necho 'Not logged in' >&2\nexit 1\n";
    let claude = write_executable(dir.path(), "mock-claude", script)?;
    let server = TestServer::start(1).await?;
    let mut body = warm_body("write-1", "claude", &claude, "write");
    // Larger than a pipe buffer, so the write cannot finish without a reader.
    body["prompt"] = json!("x".repeat(200 * 1024));
    let response = post_run_json(server.addr, body).await?;
    assert_eq!(response.error_code, Some(CliErrorCode::CliAuthRequired));
    assert_eq!(response.diagnostic.as_deref(), Some("Not logged in"));
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn codex_start_error_reports_the_quota_it_names() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-codex-start-")?;
    let codex = write_executable(
        dir.path(),
        "mock-codex-app-server",
        r#"#!/bin/sh
while IFS= read -r line; do
  ID=$(printf '%s' "$line" | sed -E 's/.*"id":([0-9]+).*/\1/')
  case "$line" in
    *'"method":"initialize"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$ID" ;;
    *'"method":"thread/start"'*)
      printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"You hit your usage limit."}}\n' "$ID" ;;
  esac
done
"#,
    )?;
    let server = TestServer::start(1).await?;
    let body = warm_body("start-1", "codex", &codex, "start");
    let response = post_run_json(server.addr, body).await?;
    assert_eq!(
        (response.execution_status, response.error_code),
        (
            ExecutionStatus::Unavailable,
            Some(CliErrorCode::CliQuotaExhausted)
        )
    );
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn warm_deadline_takes_its_cause_only_from_this_turns_stderr() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-warm-deadline-")?;
    let claude = write_executable(
        dir.path(),
        "mock-claude",
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in *QUIET*) ;; *) echo 'individual quota reached' >&2 ;; esac
  case "$line" in *ANSWER*) ;; *) exec sleep 60 ;; esac
  printf '{"type":"result","subtype":"success","is_error":false,"result":"ok"}\n'
done
"#,
    )?;
    let server = TestServer::start(1).await?;
    for (prompt, warm_hit, expected) in [
        ("ANSWER", false, None),
        ("QUIET", true, Some(CliErrorCode::CliTimeout)),
        ("NAMED", false, Some(CliErrorCode::CliQuotaExhausted)),
    ] {
        let mut body = warm_body(prompt, "claude", &claude, "deadline");
        body["prompt"] = json!(prompt);
        body["timeout_ms"] = json!(1_000);
        let response = post_run_json(server.addr, body).await?;
        assert_eq!(
            (response.warm_hit, response.error_code),
            (warm_hit, expected),
            "{prompt}"
        );
    }
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn codex_app_server_quota_and_context_usage_come_from_scoped_observations() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-codex-quota-")?;
    let codex = CodexAppServer::write(dir.path(), QUOTA_READ, QUOTA_UPDATE)?;
    let server = TestServer::start(2).await?;
    let response = post_run_json(
        server.addr,
        warm_body("codex-quota", "codex", &codex.bin, "quota"),
    )
    .await?;
    assert_eq!(response.execution_status, ExecutionStatus::Completed);

    let usage = response.usage_receipt.as_ref().ok_or("missing usage")?;
    assert_eq!(usage.input_tokens, Some(120));
    let context = usage.context_usage.as_ref().ok_or("missing context")?;
    assert_eq!(
        (context.thread_id.as_str(), context.turn_id.as_str()),
        ("thread-1", "turn-1")
    );
    assert_eq!(
        (context.last_total_tokens, context.model_context_window),
        (150, 8192)
    );
    let update = usage.codex_quota_update.as_ref().ok_or("missing quota")?;
    assert_eq!(
        (
            update.primary.as_ref().map(|window| window.used_percent),
            update.secondary.as_ref().map(|window| window.used_percent)
        ),
        (Some(24), Some(47))
    );

    let quotas: Value = get_ok(server.addr, "/v1/cli/quotas").await?;
    assert_eq!(quotas["codex_state"], "available");
    assert_eq!(quotas["primary"]["used_percent"], 24);
    assert_eq!(quotas["secondary"]["used_percent"], 47);
    assert!(quotas["codex_account_observed_at_ms"].is_u64());
    let rendered = quotas.to_string();
    for private in [
        "codex_context_usage",
        "private-account-id",
        "rateLimitsByLimitId",
    ] {
        assert!(!rendered.contains(private));
    }
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn evicted_codex_session_reports_a_replacement_after_its_home_is_removed() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-codex-eviction-")?;
    let codex = CodexAppServer::write(dir.path(), QUOTA_READ, "")?;
    let agy = write_executable(dir.path(), "mock-agy", AGY_WARM)?;
    let mut config = loopback_test_config(2)?;
    config.max_warm_sessions = 1;
    let server = TestServer::start_with_config(config).await?;

    let first = post_run_json(
        server.addr,
        warm_body("codex-1", "codex", &codex.bin, "codex-room"),
    )
    .await?;
    let first_home = codex.homes()?.pop().ok_or("missing first CODEX_HOME")?;
    assert!(first_home.is_dir());

    let evictor = warm_body("agy-1", "agy", &agy, "agy-room");
    post_run_json(server.addr, evictor).await?;
    assert!(wait_for_pid_death(pid_of(&first)?).await);
    assert!(!first_home.exists());

    let replacement = post_run_json(
        server.addr,
        warm_body("codex-2", "codex", &codex.bin, "codex-room"),
    )
    .await?;
    assert_eq!(replacement.provider_session_id.as_deref(), Some("thread-2"));
    assert_eq!(fs::read_to_string(&codex.resumes)?, "thread-1\n");
    let usage = replacement.usage_receipt.as_ref().ok_or("missing usage")?;
    assert!(usage.codex_quota_update.is_some());
    assert_session_trace(
        &replacement,
        (
            Some("thread-1"),
            true,
            ProviderSessionTraceOutcome::Replaced,
            Some(ProviderSessionReplacementReason::EvictedIsolatedCodexHome),
        ),
    )?;
    let homes = codex.homes()?;
    assert_eq!(homes.len(), 2);
    assert!(homes[1] != first_home && homes[1].is_dir());
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn isolation_change_ttl_lru_and_cancel_each_drain_the_warm_group() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-warm-lifecycle-")?;
    let state_dir = dir.path().join("runner-state");
    let agy = write_executable(dir.path(), "mock-agy", AGY_WARM)?;
    let mut config = loopback_test_config(4)?;
    config.state_mode = RuntimeStateMode::Persistent(state_dir.clone());
    config.max_warm_sessions = 2;
    let server = TestServer::start_with_config(config).await?;
    let addr = server.addr;
    let body = |run_id: &str, session_key: &str| warm_body(run_id, "agy", &agy, session_key);

    let mut isolated = body("isolation-1", "isolation");
    isolated["mcp_profile_hash"] = json!("mcp-v1");
    let before = pid_of(&post_run_json(addr, isolated.clone()).await?)?;
    isolated["run_id"] = json!("isolation-2");
    isolated["mcp_profile_hash"] = json!("mcp-v2");
    let respawned = post_run_json(addr, isolated).await?;
    let oldest = pid_of(&respawned)?;
    assert!(!respawned.warm_hit && oldest != before);
    assert!(wait_for_pid_death(before).await);

    let mut short_lived = body("ttl-1", "ttl");
    short_lived["keep_alive_ttl_ms"] = json!(180);
    let expired = pid_of(&post_run_json(addr, short_lived).await?)?;
    assert!(wait_for_pid_death(expired).await);
    let resumed = post_run_json(addr, body("ttl-2", "ttl")).await?;
    let resumed_pid = pid_of(&resumed)?;
    assert!(!resumed.warm_hit);
    assert_eq!(
        resumed.reply,
        Some(format!("agy-pid={resumed_pid}-turn=1-resume=conv-warm-1"))
    );

    let newest = pid_of(&post_run_json(addr, body("lru", "newest")).await?)?;
    assert!(wait_for_pid_death(oldest).await);
    assert!(is_pid_alive(resumed_pid) && is_pid_alive(newest));

    let mut hanging = body("warm-cancel", "newest");
    hanging["prompt"] = json!("HANG_TURN");
    let mut stream = SseClient::run(addr, &hanging).await?;
    stream.next_live_event().await?;
    assert!(cancel_run(addr, "warm-cancel").await?);
    let cancelled = stream.collect().await?.response;
    assert_eq!(cancelled.pid, Some(newest));
    assert_eq!(
        (cancelled.error_code, cancelled.process_reclamation),
        (
            Some(CliErrorCode::CliCancelled),
            ProcessReclamationOutcome::Reaped
        )
    );
    assert!(wait_for_pid_death(newest).await);

    server.stop().await;
    assert!(wait_for_pid_death(resumed_pid).await);
    assert!(read_process_ledger(&state_dir)?.is_empty());
    Ok(())
}
