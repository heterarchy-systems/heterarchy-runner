//! Warm session multi-turn reuse, Codex app-server quota observations, eviction replacement,
//! isolation mismatch draining, TTL sweeping, LRU eviction, and turn cancellation.

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::http::{Method, StatusCode};
use heterarchy_runner_backend::{ActiveProcessLedgerEntry, RuntimeStateMode};
use heterarchy_runner_core::{
    CliErrorCode, CliRunResponse, ExecutionStatus, ProcessReclamationOutcome,
    ProviderSessionReplacementReason, ProviderSessionTraceOutcome, TempIsolatedCwd, is_pid_alive,
};
use serde_json::Value;

use support::{
    TestResult, TestServer, http_json, loopback_test_config, post_run_json, wait_for_pid_death,
    warm_agy_mock_script, write_executable_script,
};

fn warm_claude_mock_script() -> &'static str {
    "#!/bin/sh\n\
     TURN=0\n\
     while IFS= read -r line; do\n\
       TURN=$((TURN + 1))\n\
       printf '{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"claude-warm-1\",\"model\":\"claude-sonnet-5-5\"}\\n'\n\
       printf '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"session_id\":\"claude-warm-1\",\"result\":\"claude-pid=%s-turn=%s\"}\\n' \"$$\" \"$TURN\"\n\
     done\n"
}

fn warm_codex_app_server_mock_script() -> &'static str {
    "#!/bin/sh\n\
     if [ \"$1\" != \"app-server\" ] || [ \"$2\" != \"--listen\" ] || [ \"$3\" != \"stdio://\" ]; then\n\
       printf 'unexpected warm codex argv: %s %s %s\\n' \"$1\" \"$2\" \"$3\" >&2\n\
       exit 2\n\
     fi\n\
     TURN=0\n\
     while IFS= read -r line; do\n\
       case \"$line\" in\n\
         *'\"method\":\"initialize\"'*)\n\
           printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"codexHome\":\"/tmp\",\"platformFamily\":\"unix\",\"platformOs\":\"macos\",\"userAgent\":\"mock\"}}\\n'\n\
           ;;\n\
         *'\"method\":\"initialized\"'*)\n\
           ;;\n\
         *'\"method\":\"account/rateLimits/read\"'*)\n\
           REQUEST_ID=$(printf '%s' \"$line\" | sed -E 's/.*\"id\":([0-9]+).*/\\1/')\n\
           printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"fixture does not support quota read\"}}\\n' \"$REQUEST_ID\"\n\
           ;;\n\
         *'\"method\":\"thread/start\"'*)\n\
           printf '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"thread\":{\"id\":\"thread-warm-42\"},\"model\":\"gpt-6.2-astra\",\"modelProvider\":\"openai\",\"cwd\":\"/tmp\",\"approvalPolicy\":\"never\",\"approvalsReviewer\":\"user\",\"sandbox\":{\"type\":\"readOnly\"}}}\\n'\n\
           ;;\n\
         *'\"method\":\"turn/start\"'*)\n\
           TURN=$((TURN + 1))\n\
           HAS_SCHEMA=\"no\"\n\
           case \"$line\" in\n\
             *'\"outputSchema\"'*) HAS_SCHEMA=\"yes\" ;;\n\
           esac\n\
           printf '{\"jsonrpc\":\"2.0\",\"method\":\"turn/started\",\"params\":{\"threadId\":\"thread-warm-42\",\"turn\":{\"id\":\"turn-%s\",\"status\":\"inProgress\",\"items\":[]}}}\\n' \"$TURN\"\n\
           printf '{\"jsonrpc\":\"2.0\",\"method\":\"thread/tokenUsage/updated\",\"params\":{\"threadId\":\"thread-warm-42\",\"turnId\":\"turn-%s\",\"tokenUsage\":{\"last\":{\"inputTokens\":120,\"cachedInputTokens\":80,\"outputTokens\":30,\"reasoningOutputTokens\":10,\"totalTokens\":150},\"total\":{\"inputTokens\":120,\"cachedInputTokens\":80,\"outputTokens\":30,\"reasoningOutputTokens\":10,\"totalTokens\":150}}}}\\n' \"$TURN\"\n\
           printf '{\"jsonrpc\":\"2.0\",\"method\":\"item/completed\",\"params\":{\"threadId\":\"thread-warm-42\",\"turnId\":\"turn-%s\",\"completedAtMs\":1,\"item\":{\"id\":\"msg-%s\",\"type\":\"agentMessage\",\"text\":\"codex-pid=%s-turn=%s-schema=%s\"}}}\\n' \"$TURN\" \"$TURN\" \"$$\" \"$TURN\" \"$HAS_SCHEMA\"\n\
           printf '{\"jsonrpc\":\"2.0\",\"method\":\"turn/completed\",\"params\":{\"threadId\":\"thread-warm-42\",\"turn\":{\"id\":\"turn-%s\",\"status\":\"completed\",\"items\":[]}}}\\n' \"$TURN\"\n\
           ;;\n\
       esac\n\
     done\n"
}

fn codex_quota_app_server_mock_script() -> &'static str {
    r#"#!/bin/sh
if [ "$1" != "app-server" ] || [ "$2" != "--listen" ] || [ "$3" != "stdio://" ]; then
  exit 2
fi
while IFS= read -r line; do
  REQUEST_ID=$(printf '%s' "$line" | sed -E 's/.*"id":([0-9]+).*/\1/')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"userAgent":"quota-test"}}\n' "$REQUEST_ID"
      ;;
    *'"method":"initialized"'*)
      ;;
    *'"method":"thread/start"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"thread":{"id":"thread-quota-1"}}}\n' "$REQUEST_ID"
      ;;
    *'"method":"account/rateLimits/read"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"accountId":"private-account-id","rateLimits":{"limitId":"codex","primary":{"usedPercent":23,"windowDurationMins":300,"resetsAt":1900000000},"secondary":{"usedPercent":47,"windowDurationMins":10080,"resetsAt":1900604800}},"rateLimitsByLimitId":{"other":{"primary":{"usedPercent":99,"windowDurationMins":60,"resetsAt":1900000000}}}}}\n' "$REQUEST_ID"
      ;;
    *'"method":"turn/start"'*)
      printf '{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thread-quota-1","turn":{"id":"turn-quota-1","status":"inProgress","items":[]}}}\n'
      printf '{"jsonrpc":"2.0","method":"account/rateLimits/updated","params":{"rateLimits":{"limitId":"codex","primary":{"usedPercent":24,"windowDurationMins":300,"resetsAt":1900000000},"secondary":null}}}\n'
      printf '{"jsonrpc":"2.0","method":"thread/tokenUsage/updated","params":{"threadId":"other-thread","turnId":"turn-quota-1","tokenUsage":{"last":{"inputTokens":5,"cachedInputTokens":0,"outputTokens":1,"reasoningOutputTokens":0,"totalTokens":6},"total":{"inputTokens":5,"cachedInputTokens":0,"outputTokens":1,"reasoningOutputTokens":0,"totalTokens":6},"modelContextWindow":4096}}}\n'
      printf '{"jsonrpc":"2.0","method":"thread/tokenUsage/updated","params":{"threadId":"thread-quota-1","turnId":"turn-quota-1","tokenUsage":{"last":{"inputTokens":120,"cachedInputTokens":80,"outputTokens":30,"reasoningOutputTokens":10,"totalTokens":150},"total":{"inputTokens":120,"cachedInputTokens":80,"outputTokens":30,"reasoningOutputTokens":10,"totalTokens":150},"modelContextWindow":8192}}}\n'
      printf '{"jsonrpc":"2.0","method":"item/completed","params":{"threadId":"thread-quota-1","turnId":"turn-quota-1","item":{"id":"msg-quota-1","type":"agentMessage","text":"quota-ok"}}}\n'
      printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"threadId":"thread-quota-1","turn":{"id":"turn-quota-1","status":"completed","items":[]}}}\n'
      ;;
  esac
done
"#
}

fn codex_eviction_resume_mock_script(
    resume_log: &Path,
    home_log: &Path,
    start_count_path: &Path,
) -> String {
    let script = r#"#!/bin/sh
if [ "$1" != "app-server" ] || [ "$2" != "--listen" ] || [ "$3" != "stdio://" ]; then
  exit 2
fi
printf '%s\n' "$CODEX_HOME" >> __HOME_LOG__
THREAD_ID=""
TURN=0
while IFS= read -r line; do
  REQUEST_ID=$(printf '%s' "$line" | sed -E 's/.*"id":([0-9]+).*/\1/')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"userAgent":"mock"}}\n'
      ;;
    *'"method":"initialized"'*)
      ;;
    *'"method":"thread/resume"'*)
      REQUESTED_THREAD=$(printf '%s' "$line" | sed -E 's/.*"threadId":"([^"]+)".*/\1/')
      printf '%s\n' "$REQUESTED_THREAD" >> __RESUME_LOG__
      if [ -f "$CODEX_HOME/thread.id" ] && [ "$(cat "$CODEX_HOME/thread.id")" = "$REQUESTED_THREAD" ]; then
        THREAD_ID="$REQUESTED_THREAD"
        printf '{"jsonrpc":"2.0","id":%s,"result":{"thread":{"id":"%s"}}}\n' "$REQUEST_ID" "$THREAD_ID"
      else
        printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"thread not found in isolated home"}}\n' "$REQUEST_ID"
      fi
      ;;
    *'"method":"thread/start"'*)
      if [ -f __START_COUNT__ ]; then COUNT=$(cat __START_COUNT__); else COUNT=0; fi
      COUNT=$((COUNT + 1))
      printf '%s' "$COUNT" > __START_COUNT__
      THREAD_ID="thread-eviction-$COUNT"
      printf '%s\n' "$THREAD_ID" > "$CODEX_HOME/thread.id"
      printf '{"jsonrpc":"2.0","id":%s,"result":{"thread":{"id":"%s"}}}\n' "$REQUEST_ID" "$THREAD_ID"
      ;;
    *'"method":"turn/start"'*)
      TURN=$((TURN + 1))
      printf '{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"%s","turn":{"id":"turn-%s","status":"inProgress","items":[]}}}\n' "$THREAD_ID" "$TURN"
      printf '{"jsonrpc":"2.0","method":"item/completed","params":{"threadId":"%s","turnId":"turn-%s","item":{"id":"msg-%s","type":"agentMessage","text":"codex-eviction-ok"}}}\n' "$THREAD_ID" "$TURN" "$TURN"
      printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"threadId":"%s","turn":{"id":"turn-%s","status":"completed","items":[]}}}\n' "$THREAD_ID" "$TURN"
      ;;
  esac
done
"#;
    let quote = |path: &Path| format!("'{}'", path.display());
    script
        .replace("__RESUME_LOG__", &quote(resume_log))
        .replace("__HOME_LOG__", &quote(home_log))
        .replace("__START_COUNT__", &quote(start_count_path))
}

fn assert_session_trace(
    response: &CliRunResponse,
    previous_provider_session_id: Option<&str>,
    resume_attempted: bool,
    outcome: ProviderSessionTraceOutcome,
    replacement_reason: Option<ProviderSessionReplacementReason>,
) -> TestResult {
    let trace = response
        .session_trace
        .as_ref()
        .ok_or("missing session trace")?;
    assert_eq!(
        trace.previous_provider_session_id.as_deref(),
        previous_provider_session_id
    );
    assert_eq!(trace.resume_attempted, resume_attempted);
    assert_eq!(trace.outcome, outcome);
    assert_eq!(trace.replacement_reason, replacement_reason);
    Ok(())
}

#[tokio::test]
async fn r1_warm_session_reuses_live_process_across_turns_for_agy_claude_and_codex_app_server()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r1-warm-all-")?;
    let agy_bin = write_executable_script(dir.path(), "mock-agy-warm", warm_agy_mock_script())?;
    let claude_bin =
        write_executable_script(dir.path(), "mock-claude-warm", warm_claude_mock_script())?;
    let codex_bin = write_executable_script(
        dir.path(),
        "mock-codex-warm",
        warm_codex_app_server_mock_script(),
    )?;
    let server = TestServer::start(4, Some(dir.path().to_path_buf())).await?;
    let _ = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "codex_path": codex_bin.to_str().ok_or("utf8")?,
            "agy_path": agy_bin.to_str().ok_or("utf8")?,
            "claude_path": claude_bin.to_str().ok_or("utf8")?
        })),
    )
    .await?;

    let (_, a1) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "w-a1", "provider": "agy", "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t1", "session_key": "room-agy"}),
    )
    .await?;
    let agy_pid = a1.pid.ok_or("missing agy pid")?;
    assert!(!a1.warm_hit && is_pid_alive(agy_pid));
    assert_eq!(a1.provider_session_id.as_deref(), Some("conv-warm-1"));
    assert_eq!(
        a1.process_reclamation,
        ProcessReclamationOutcome::WarmRetained
    );

    let (_, a2) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "w-a2", "provider": "agy", "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t2", "session_key": "room-agy"}),
    )
    .await?;
    assert!(a2.warm_hit && a2.pid == Some(agy_pid));
    assert_eq!(
        a2.reply.as_deref(),
        Some(format!("agy-pid={agy_pid}-turn=2-resume=").as_str())
    );

    let (_, c1) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "w-c1", "provider": "claude", "model_id": "claude-sonnet-5-5", "effect": "high", "prompt": "t1", "session_key": "room-claude"}),
    )
    .await?;
    let claude_pid = c1.pid.ok_or("missing claude pid")?;
    assert!(!c1.warm_hit && c1.provider_session_id.as_deref() == Some("claude-warm-1"));

    let (_, c2) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "w-c2", "provider": "claude", "model_id": "claude-sonnet-5-5", "effect": "high", "prompt": "t2", "session_key": "room-claude"}),
    )
    .await?;
    assert!(c2.warm_hit && c2.pid == Some(claude_pid));
    assert_eq!(
        c2.reply.as_deref(),
        Some(format!("claude-pid={claude_pid}-turn=2").as_str())
    );

    let schema = serde_json::json!({"type": "object", "required": ["answer"]});
    let (_, x1) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "w-x1", "provider": "codex", "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "t1", "session_key": "room-codex", "output_json_schema": schema}),
    )
    .await?;
    let codex_pid = x1.pid.ok_or("missing codex pid")?;
    assert!(!x1.warm_hit && x1.provider_session_id.as_deref() == Some("thread-warm-42"));
    assert_eq!(
        x1.reply.as_deref(),
        Some(format!("codex-pid={codex_pid}-turn=1-schema=yes").as_str())
    );
    assert_eq!(
        x1.usage_receipt.as_ref().and_then(|u| u.input_tokens),
        Some(120)
    );

    let (_, x2) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "w-x2", "provider": "codex", "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "t2", "session_key": "room-codex"}),
    )
    .await?;
    assert!(x2.warm_hit && x2.pid == Some(codex_pid));
    assert_session_trace(
        &x2,
        Some("thread-warm-42"),
        false,
        ProviderSessionTraceOutcome::WarmProcessReused,
        None,
    )?;
    assert_eq!(
        x2.reply.as_deref(),
        Some(format!("codex-pid={codex_pid}-turn=2-schema=no").as_str())
    );

    server.stop().await;
    assert!(wait_for_pid_death(agy_pid).await);
    assert!(wait_for_pid_death(claude_pid).await);
    assert!(wait_for_pid_death(codex_pid).await);
    Ok(())
}

#[tokio::test]
async fn codex_app_server_rate_limits_and_scoped_context_usage_are_reported_from_observations()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-codex-quota-")?;
    let empty_home = dir.path().join("empty-home");
    fs::create_dir(&empty_home)?;
    assert!(!empty_home.join(".codex").exists());
    let codex_bin = write_executable_script(
        dir.path(),
        "mock-codex-quota",
        codex_quota_app_server_mock_script(),
    )?;
    let server = TestServer::start(2, Some(empty_home)).await?;
    let (config_status, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({"codex_path": codex_bin.to_string_lossy()})),
    )
    .await?;
    assert_eq!(config_status, StatusCode::OK);

    let (run_status, response) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "codex-quota-warm",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "report the observed quota",
            "session_key": "quota-session"
        }),
    )
    .await?;
    assert_eq!(run_status, StatusCode::OK);
    assert_eq!(response.execution_status, ExecutionStatus::Completed);
    assert_eq!(response.reply.as_deref(), Some("quota-ok"));

    let usage = response
        .usage_receipt
        .as_ref()
        .ok_or("missing usage receipt")?;
    let context = usage
        .context_usage
        .as_ref()
        .ok_or("missing scoped context usage")?;
    assert_eq!(context.thread_id, "thread-quota-1");
    assert_eq!(context.turn_id, "turn-quota-1");
    assert_eq!(context.last_total_tokens, 150);
    assert_eq!(context.model_context_window, 8192);
    let update = usage
        .codex_quota_update
        .as_ref()
        .ok_or("missing app-server account quota read")?;
    assert_eq!(
        update.primary.as_ref().map(|window| window.used_percent),
        Some(24)
    );
    assert_eq!(
        update.secondary.as_ref().map(|window| window.used_percent),
        Some(47)
    );

    let (quota_status, quota_bytes) =
        http_json(server.addr, Method::GET, "/v1/cli/quotas", None).await?;
    assert_eq!(quota_status, StatusCode::OK);
    let quotas: Value = serde_json::from_slice(&quota_bytes)?;
    assert_eq!(quotas["codex_state"], "available");
    assert_eq!(quotas["primary"]["used_percent"], 24);
    assert_eq!(quotas["secondary"]["used_percent"], 47);
    assert!(quotas["codex_account_observed_at_ms"].as_u64().is_some());
    assert!(quotas.get("codex_context_usage").is_none());
    let rendered = String::from_utf8(quota_bytes.to_vec())?;
    assert!(!rendered.contains("private-account-id"));
    assert!(!rendered.contains("rateLimitsByLimitId"));

    let pid = response.pid.ok_or("missing codex app-server pid")?;
    server.stop().await;
    assert!(wait_for_pid_death(pid).await);
    Ok(())
}

#[tokio::test]
async fn codex_eviction_reports_resume_replacement_after_isolated_home_removal() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r1-codex-eviction-")?;
    let fake_home = dir.path().join("fake-host-home");
    fs::create_dir_all(&fake_home)?;
    let resume_log = dir.path().join("resume-ids.txt");
    let home_log = dir.path().join("codex-homes.txt");
    let start_count = dir.path().join("thread-start-count.txt");
    let codex_bin = write_executable_script(
        dir.path(),
        "mock-codex-eviction",
        &codex_eviction_resume_mock_script(&resume_log, &home_log, &start_count),
    )?;
    let agy_bin = write_executable_script(dir.path(), "mock-agy-evictor", warm_agy_mock_script())?;

    let mut config = loopback_test_config(2);
    config.max_warm_sessions = 1;
    config.warm_session_idle_ttl_ms = 10_000;
    config.home_override = Some(fake_home);
    let server = TestServer::start_with_config(config).await?;

    let (_, first) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "codex-eviction-1",
            "provider": "codex",
            "binary_override": codex_bin.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "first thread",
            "session_key": "room-codex-eviction"
        }),
    )
    .await?;
    let first_pid = first.pid.ok_or("missing first codex pid")?;
    assert_eq!(
        first.provider_session_id.as_deref(),
        Some("thread-eviction-1")
    );
    let first_home = PathBuf::from(
        fs::read_to_string(&home_log)?
            .lines()
            .next()
            .ok_or("missing first CODEX_HOME")?,
    );
    assert!(first_home.is_dir());

    let (_, other) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "codex-eviction-occupy",
            "provider": "agy",
            "binary_override": agy_bin.to_str().ok_or("utf8")?,
            "model_id": "gemini-4-hydrogen",
            "effect": "high",
            "prompt": "evict codex slot",
            "session_key": "room-other-provider"
        }),
    )
    .await?;
    let other_pid = other.pid.ok_or("missing eviction provider pid")?;
    assert!(wait_for_pid_death(first_pid).await);
    assert!(!first_home.exists());

    let (_, replacement) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "codex-eviction-2",
            "provider": "codex",
            "binary_override": codex_bin.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "continue after eviction",
            "session_key": "room-codex-eviction"
        }),
    )
    .await?;
    let replacement_pid = replacement.pid.ok_or("missing replacement codex pid")?;
    assert_eq!(
        replacement.provider_session_id.as_deref(),
        Some("thread-eviction-2")
    );
    assert_eq!(
        fs::read_to_string(&resume_log)?.lines().collect::<Vec<_>>(),
        vec!["thread-eviction-1"]
    );
    let homes = fs::read_to_string(&home_log)?;
    let mut home_paths = homes.lines();
    assert_eq!(home_paths.next(), Some(first_home.to_str().ok_or("utf8")?));
    let second_home = PathBuf::from(home_paths.next().ok_or("missing replacement CODEX_HOME")?);
    assert!(home_paths.next().is_none());
    assert_ne!(first_home, second_home);
    assert!(second_home.is_dir());

    assert_session_trace(
        &replacement,
        Some("thread-eviction-1"),
        true,
        ProviderSessionTraceOutcome::Replaced,
        Some(ProviderSessionReplacementReason::EvictedIsolatedCodexHome),
    )?;

    server.stop().await;
    assert!(wait_for_pid_death(other_pid).await);
    assert!(wait_for_pid_death(replacement_pid).await);
    Ok(())
}

#[tokio::test]
async fn r1_warm_session_isolation_mismatch_ttl_eviction_lru_and_turn_cancel_drain_pgid()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r1-lifecycle-")?;
    let state_dir = dir.path().join("runner-state");
    let agy_bin = write_executable_script(dir.path(), "mock-agy-life", warm_agy_mock_script())?;
    let agy_str = agy_bin.to_str().ok_or("utf8")?;

    let mut config = loopback_test_config(4);
    config.state_mode = RuntimeStateMode::Persistent(state_dir.clone());
    config.max_warm_sessions = 2;
    config.warm_session_idle_ttl_ms = 10_000;
    let server = TestServer::start_with_config(config).await?;

    let (_, iso1) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "iso-1", "provider": "agy", "binary_override": agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t1", "session_key": "iso-room", "mcp_profile_hash": "mcp-v1"}),
    )
    .await?;
    let pid1 = iso1.pid.ok_or("missing pid1")?;
    assert!(is_pid_alive(pid1));

    let (_, iso2) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "iso-2", "provider": "agy", "binary_override": agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t2", "session_key": "iso-room", "mcp_profile_hash": "mcp-v2"}),
    )
    .await?;
    let pid2 = iso2.pid.ok_or("missing pid2")?;
    assert!(!iso2.warm_hit && pid1 != pid2 && wait_for_pid_death(pid1).await);

    let (_, ttl_1) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "ttl-1", "provider": "agy", "binary_override": agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t1", "session_key": "lru-b", "keep_alive_ttl_ms": 180}),
    )
    .await?;
    let pid_b = ttl_1.pid.ok_or("missing pid_b")?;
    assert!(wait_for_pid_death(pid_b).await);

    let (_, ttl_resumed) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "ttl-2", "provider": "agy", "binary_override": agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "after ttl", "session_key": "lru-b"}),
    )
    .await?;
    assert!(!ttl_resumed.warm_hit);
    assert!(
        ttl_resumed
            .reply
            .as_deref()
            .is_some_and(|r| r.contains("resume=conv-warm-1"))
    );
    let pid_b2 = ttl_resumed.pid.ok_or("missing pid_b2")?;

    let (_, lru_c) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "lru-c-1", "provider": "agy", "binary_override": agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "evict oldest", "session_key": "lru-c"}),
    )
    .await?;
    let pid_c = lru_c.pid.ok_or("missing pid_c")?;
    assert!(wait_for_pid_death(pid2).await && is_pid_alive(pid_b2) && is_pid_alive(pid_c));

    let addr = server.addr;
    let agy_owned = agy_str.to_owned();
    let hung = tokio::spawn(async move {
        post_run_json(
            addr,
            serde_json::json!({"run_id": "warm-cancel", "provider": "agy", "binary_override": agy_owned, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "HANG_TURN", "session_key": "lru-c"}),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = http_json(addr, Method::POST, "/v1/runs/warm-cancel/cancel", None).await?;
    let (_, cancel_resp) = hung.await??;
    assert_eq!(cancel_resp.error_code, Some(CliErrorCode::CliCancelled));
    assert_eq!(
        cancel_resp.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    assert!(wait_for_pid_death(pid_c).await);

    server.stop().await;
    assert!(wait_for_pid_death(pid_b2).await);
    let ledger_path = state_dir.join("active_processes.json");
    if let Ok(raw) = fs::read(&ledger_path) {
        let entries: Vec<ActiveProcessLedgerEntry> = serde_json::from_slice(&raw)?;
        assert!(entries.is_empty());
    }
    Ok(())
}
