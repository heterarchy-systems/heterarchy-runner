use std::fs;

use super::telemetry::{classify_failure_detailed, observe_rate_limit_json};
use super::*;
use crate::path_guard::TempIsolatedCwd;
use crate::types::{
    CliActionKind, CliErrorCode, CliExecutionUsageReceipt, CliLiveEvent, CliRateLimitDetail,
    ExecutionStatus, MAX_CLI_REPLY_CHARS,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn home_dirs(home: &TempIsolatedCwd) -> AgyDirs {
    AgyDirs {
        home: Some(home.path().to_path_buf()),
        gemini: None,
    }
}

async fn project_one(projector: &mut LiveCliStreamProjector, line: &str) -> Option<CliLiveEvent> {
    projector
        .project_line_events(line.as_bytes(), &mut 0)
        .await
        .into_iter()
        .next()
}

#[tokio::test]
async fn project_codex_surfaces_file_change_web_search_mcp_and_code_mode_tools() -> TestResult {
    let mut projector = LiveCliStreamProjector::new(ProjectorProviderConfig::Codex);
    let cases: [(&str, CliActionKind, &str); 7] = [
        (
            r#"{"type":"item.completed","item":{"type":"file_change","changes":[{"path":"crates/a.rs","kind":"update"},{"path":"crates/b.rs","kind":"create"}]}}"#,
            CliActionKind::Files,
            "crates/a.rs, crates/b.rs",
        ),
        (
            r#"{"type":"item.started","item":{"type":"web_search","query":"rust 1.98 release"}}"#,
            CliActionKind::Search,
            "rust 1.98 release",
        ),
        (
            r#"{"type":"item.started","item":{"type":"web_search_call","action":{"query":"codex features list"}}}"#,
            CliActionKind::Search,
            "codex features list",
        ),
        (
            r#"{"type":"item.started","item":{"type":"mcp_tool_call","server":"codegraph","tool":"callers"}}"#,
            CliActionKind::Tool,
            "codegraph.callers",
        ),
        (
            r#"{"type":"item.started","item":{"type":"code_mode","code":"const x = 1;\nconsole.log(x);"}}"#,
            CliActionKind::Tool,
            "const x = 1; console.log(x);",
        ),
        (
            r#"{"type":"item.started","item":{"type":"js_repl","input":"2 + 2"}}"#,
            CliActionKind::Tool,
            "2 + 2",
        ),
        (
            r#"{"type":"item.started","item":{"type":"custom_tool_call","name":"apply_patch"}}"#,
            CliActionKind::Tool,
            "apply_patch",
        ),
    ];

    for (line, expected_kind, expected_detail) in cases {
        let evt = project_one(&mut projector, line)
            .await
            .ok_or("expected projected Codex event")?;
        assert_eq!(evt.action_kind, expected_kind);
        assert_eq!(evt.detail.as_deref(), Some(expected_detail));
    }

    let shell_evt = project_one(&mut projector, r#"{"type":"item.started","item":{"type":"local_shell_call","action":{"command":["cargo","test","-p","heterarchy-runner-core"]}}}"#).await
        .ok_or("expected local_shell_call event")?;
    assert_eq!(shell_evt.action_kind, CliActionKind::Files);
    assert_eq!(
        shell_evt.detail.as_deref(),
        Some("cargo test -p heterarchy-runner-core")
    );
    Ok(())
}

#[tokio::test]
async fn parse_agy_output_and_projector_tail_transcript_thinking() -> TestResult {
    let home = TempIsolatedCwd::new("heterarchy-agy-home-")?;
    let cid = "11111111-2222-4333-8444-555555555555";
    let logs_dir = home
        .path()
        .join(".gemini")
        .join("antigravity")
        .join("brain")
        .join(cid)
        .join(".system_generated")
        .join("logs");
    fs::create_dir_all(&logs_dir)?;
    let transcript = logs_dir.join("transcript.jsonl");
    fs::write(
        &transcript,
        concat!(
            r#"{"type":"USER_INPUT","content":"hello"}"#,
            "\n",
            r#"{"type":"PLANNER_RESPONSE","thinking":"First thought from transcript"}"#,
            "\n",
        ),
    )?;

    let mut projector = LiveCliStreamProjector::new(ProjectorProviderConfig::Agy(home_dirs(&home)));
    let init_line = format!(
        r#"{{"event":"init","conversation_id":"{cid}","init":{{"model":"gemini-4-hydrogen"}}}}"#
    );
    let first_evt = project_one(&mut projector, &init_line)
        .await
        .ok_or("expected init event")?;
    assert_eq!(
        first_evt.reasoning_summary.as_deref(),
        Some("First thought from transcript")
    );

    let mut content = fs::read_to_string(&transcript)?;
    content.push_str(r#"{"type":"PLANNER_RESPONSE","thinking":"Second thought while running"}"#);
    content.push('\n');
    fs::write(&transcript, content)?;

    let (polled, advanced) = projector.poll_transcript_with_progress(2).await;
    assert!(advanced);
    let polled = polled.ok_or("expected polled thinking event")?;
    assert_eq!(polled.action_kind, CliActionKind::Thinking);
    assert_eq!(
        polled.reasoning_summary.as_deref(),
        Some("First thought from transcript\n\nSecond thought while running")
    );

    let tool_active = r#"{"event":"step_update","step_update":{"step_type":"tool","step_index":3,"status":"ACTIVE","tool_name":"read_file","tool_info":{"parameters":{"path":"src/lib.rs"}}}}"#;
    let tool_done = r#"{"event":"step_update","step_update":{"step_type":"tool","step_index":3,"status":"DONE","tool_name":"read_file"}}"#;
    let active_evt = project_one(&mut projector, tool_active)
        .await
        .ok_or("expected active tool")?;
    assert_eq!(active_evt.action_kind, CliActionKind::Files);
    assert_eq!(active_evt.detail.as_deref(), Some("src/lib.rs"));
    assert!(project_one(&mut projector, tool_done).await.is_none());

    let stdout = format!(
        "{init_line}\n{{\"event\":\"result\",\"conversation_id\":\"{cid}\",\"result\":{{\"status\":\"SUCCESS\",\"response\":\"Done!\"}}}}\n"
    );
    let parsed = parse_agy_output(stdout.as_bytes(), &home_dirs(&home))
        .await
        .map_err(|_| "reply limit")?;
    assert!(parsed.terminal_success);
    assert_eq!(parsed.reply.as_deref(), Some("Done!"));
    assert_eq!(
        parsed.reasoning_summary.as_deref(),
        Some("First thought from transcript\n\nSecond thought while running")
    );
    Ok(())
}

#[tokio::test]
async fn parse_agy_recovery_output_distinguishes_terminal_reply_from_pending_tool_step()
-> TestResult {
    let home = TempIsolatedCwd::new("heterarchy-agy-recover-")?;
    let cid = "22222222-3333-4444-8555-666666666666";
    let logs_dir = home.path().join(format!(
        ".gemini/antigravity-cli/brain/{cid}/.system_generated/logs"
    ));
    fs::create_dir_all(&logs_dir)?;
    let transcript = logs_dir.join("transcript_full.jsonl");
    let init_line = format!(r#"{{"event":"init","conversation_id":"{cid}"}}"#);
    // While a background task runs, the real CLI holds its finished reply back from stdout.
    let live = format!(
        "{init_line}\n{}\n",
        concat!(
            r#"{"event":"step_update","step_update":{"step_index":2,"state":"DONE","step_type":"user_input"}}"#,
            "\n",
            r#"{"event":"step_update","step_update":{"step_index":3,"state":"DONE","step_type":"system_message"}}"#,
            "\n",
            r#"{"event":"step_update","step_update":{"step_index":4,"state":"DONE","step_type":"agent_response"}}"#,
            "\n",
            r#"{"event":"step_update","step_update":{"step_index":5,"state":"ACTIVE","step_type":"tool","tool_name":"run_command"}}"#,
        )
    );
    let agent_text = r#"{"event":"step_update","step_update":{"step_type":"agent_response","response":"Waiting for the build"}}"#;
    let interim = format!("{live}{agent_text}\n");
    let unannounced = format!("{init_line}\n{agent_text}\n");
    let ended_by = |reason: &str| {
        format!(
            "{init_line}\n{{\"event\":\"result\",\"result\":{{\"status\":\"SUCCESS\",\"response\":\"Built\",\"finished_reason\":\"{reason}\"}}}}\n"
        )
    };
    let event_level_cut = format!(
        "{init_line}\n{}\n",
        r#"{"event":"result","finished_reason":"print_timeout","result":{"status":"SUCCESS","response":"Built"}}"#
    );
    let dirs = home_dirs(&home);
    let recover = async |stdout: &str| {
        parse_agy_recovery_output(stdout.as_bytes(), &dirs)
            .await
            .map_err(|_| "reply limit")
    };

    // The clipped twin feeds thinking only; it is never proof of a final reply.
    fs::write(
        logs_dir.join("transcript.jsonl"),
        concat!(
            r#"{"type":"PLANNER_RESPONSE","step_index":6,"status":"DONE","thinking":"Final synthesis","content":"Recovered <clipped> answer"}"#,
            "\n",
        ),
    )?;
    assert_eq!(recover(&interim).await?.reply, None);

    // Nothing of this turn is recorded yet: the final step is the previous turn's.
    let mut content = concat!(
        r#"{"type":"PLANNER_RESPONSE","step_index":1,"status":"DONE","content":"Previous answer"}"#,
        "\n",
    )
    .to_owned();
    fs::write(&transcript, &content)?;
    assert_eq!(recover(&live).await?.reply, None);

    content.push_str(concat!(
        r#"{"type":"PLANNER_RESPONSE","step_index":4,"status":"DONE","content":"Interim preamble","tool_calls":[{"name":"run_command"}]}"#,
        "\n",
        r#"{"type":"GENERIC","step_index":5,"status":"RUNNING"}"#,
        "\n",
    ));
    fs::write(&transcript, &content)?;
    for stdout in [
        &interim,
        &ended_by("PRINT_TIMEOUT"),
        &ended_by("error"),
        &event_level_cut,
    ] {
        assert_eq!(recover(stdout).await?.reply, None, "{stdout}");
    }
    let finished = recover(&ended_by("stop")).await?;
    assert!(finished.terminal_success && !finished.has_error_event);
    assert_eq!(finished.reply.as_deref(), Some("Built"));

    content.push_str(
        r#"{"type":"PLANNER_RESPONSE","step_index":6,"status":"DONE","thinking":"Final synthesis","content":"Recovered final answer"}"#,
    );
    content.push('\n');
    fs::write(&transcript, &content)?;
    let stopped = format!(
        "{live}{}\n",
        r#"{"event":"result","result":{"status":"ERROR","response":"","error":"interrupted","num_turns":1,"finished_reason":"interrupted"}}"#
    );
    let timed_out = stopped.replace("interrupted", "print_timeout");
    for stdout in [&live, &interim, &stopped, &timed_out] {
        let recovered = recover(stdout).await?;
        assert!(!recovered.has_error_event, "{stdout}");
        assert_eq!(recovered.reply.as_deref(), Some("Recovered final answer"));
        let thinking = recovered.reasoning_summary;
        assert_eq!(thinking.as_deref(), Some("Final synthesis"));
    }
    // Outside recovery, or with any other reason, a cut-off is an error of the turn.
    let unrecovered = parse_agy_output(stopped.as_bytes(), &dirs).await;
    assert!(unrecovered.is_ok_and(|parsed| parsed.has_error_event));
    let failed = stopped.replace("interrupted", "error");
    assert!(recover(&failed).await?.has_error_event);
    assert_eq!(recover(&unannounced).await?.reply, None);

    // A kill can tear the message that woke the agent; the step before it is then no proof.
    content.push_str(r#"{"type":"SYSTEM_MESSAGE","#);
    fs::write(&transcript, &content)?;
    assert_eq!(recover(&interim).await?.reply, None);

    content.push_str("\"content\":\"Background task finished\"}\n");
    fs::write(&transcript, &content)?;
    assert_eq!(recover(&interim).await?.reply, None);
    Ok(())
}

#[tokio::test]
async fn parse_claude_output_and_live_projector_handle_blocks_errors_and_limits() -> TestResult {
    let lines = [
        r#"{"type":"system","subtype":"init","session_id":"s-1","model":"claude-sonnet-5-5","tools":["Read","WebSearch"]}"#,
        r#"{"type":"assistant","message":{"content":[{"type":"thinking","thinking":"Inspecting src/lib.rs"},{"type":"tool_use","id":"tu-1","name":"Read","input":{"file_path":"src/lib.rs"}}]}}"#,
        r#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"tu-1","content":"fn main() {}"}]}}"#,
        r#"{"type":"assistant","message":{"content":[{"type":"tool_use","id":"tu-2","name":"WebSearch","input":{"query":"rust edition 2024"}}]}}"#,
        r#"{"type":"assistant","message":{"content":[{"type":"text","text":"Draft answer"}]}}"#,
        r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed"}}"#,
        r#"{"type":"result","subtype":"success","is_error":false,"result":"Final Claude answer."}"#,
    ];
    let joined = format!("{}\n", lines.join("\n"));
    let parsed = parse_claude_output(joined.as_bytes()).map_err(|_| "reply limit")?;
    assert!(parsed.terminal_success);
    assert!(!parsed.has_error_event);
    assert_eq!(parsed.reply.as_deref(), Some("Final Claude answer."));
    assert_eq!(
        parsed.reasoning_summary.as_deref(),
        Some("Inspecting src/lib.rs")
    );
    assert_eq!(parsed.events.len(), 7);

    let mut projector = LiveCliStreamProjector::new(ProjectorProviderConfig::Claude);
    let mut seq = 0_u64;
    let mut projected: Vec<CliLiveEvent> = Vec::new();
    for line in &lines {
        projected.extend(
            projector
                .project_line_events(line.as_bytes(), &mut seq)
                .await,
        );
    }
    assert_eq!(projected.len(), 6);
    assert_eq!(projected[0].action_kind, CliActionKind::Lifecycle);
    assert_eq!(projected[1].action_kind, CliActionKind::Files);
    assert_eq!(projected[1].detail.as_deref(), Some("src/lib.rs"));
    assert_eq!(projected[2].event_type, "tool_result");
    assert_eq!(projected[2].item_type.as_deref(), Some("Read"));
    assert_eq!(projected[2].status.as_deref(), Some("completed"));
    assert_eq!(projected[2].detail.as_deref(), Some("fn main() {}"));
    assert_eq!(projected[3].action_kind, CliActionKind::Search);
    assert_eq!(projected[4].action_kind, CliActionKind::Writing);
    assert_eq!(
        projected[5].text_preview.as_deref(),
        Some("Final Claude answer.")
    );

    // Multi-tool assistant turn emits every tool_use block plus tool_result error summary.
    let mut multi_projector = LiveCliStreamProjector::new(ProjectorProviderConfig::Claude);
    let mut multi_seq = 0_u64;
    let multi_assistant = r#"{"type":"assistant","message":{"content":[{"type":"tool_use","id":"tu-a","name":"mcp__backcraft__probe_upbit","input":{"market":"KRW-BTC"}},{"type":"tool_use","id":"tu-b","name":"mcp__backcraft__paper_session_query","input":{"limit":5}}]}}"#;
    let tool_evts = multi_projector
        .project_line_events(multi_assistant.as_bytes(), &mut multi_seq)
        .await;
    assert_eq!(tool_evts.len(), 2);
    assert_eq!(
        tool_evts[0].item_type.as_deref(),
        Some("mcp__backcraft__probe_upbit")
    );
    assert_eq!(
        tool_evts[1].item_type.as_deref(),
        Some("mcp__backcraft__paper_session_query")
    );
    let err_result = r#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"tu-b","is_error":true,"content":[{"type":"text","text":"permission denied"}]}]}}"#;
    let res_evts = multi_projector
        .project_line_events(err_result.as_bytes(), &mut multi_seq)
        .await;
    assert_eq!(res_evts.len(), 1);
    assert_eq!(res_evts[0].event_type, "tool_result");
    assert_eq!(
        res_evts[0].item_type.as_deref(),
        Some("mcp__backcraft__paper_session_query")
    );
    assert_eq!(res_evts[0].status.as_deref(), Some("error"));
    assert_eq!(res_evts[0].detail.as_deref(), Some("permission denied"));

    let err_sample = r#"{"type":"result","subtype":"error_during_execution","is_error":true,"result":"Invalid API key · Please run /login"}"#;
    let err_parsed = parse_claude_output(err_sample.as_bytes()).map_err(|_| "reply limit")?;
    assert!(err_parsed.has_error_event);
    assert_eq!(
        classify_failure_detailed(err_parsed.diagnostic.as_deref(), None),
        (ExecutionStatus::Unavailable, CliErrorCode::CliAuthRequired)
    );

    let oversized = serde_json::json!({
        "type": "result",
        "subtype": "success",
        "is_error": false,
        "result": "x".repeat(MAX_CLI_REPLY_CHARS + 1),
    })
    .to_string();
    assert_eq!(
        parse_claude_output(oversized.as_bytes()),
        Err(ReplyLimitExceeded)
    );
    Ok(())
}

#[tokio::test]
async fn rate_limit_and_quota_exhaustion_parsers_cover_codex_claude_and_agy() -> TestResult {
    let codex_quota = concat!(
        r#"{"type":"error","error":{"type":"usage_limit_reached","message":"You have hit your 5-hour usage limit.","resets_at":1795305600,"resets_in_seconds":3600,"window_kind":"five_hour"}}"#,
        "\n"
    );
    let parsed_codex = parse_codex_output(codex_quota.as_bytes()).map_err(|_| "reply limit")?;
    assert_eq!(
        parsed_codex.rate_limit,
        Some(CliRateLimitDetail {
            retry_after_sec: Some(3_600),
            resets_at_sec: Some(1_795_305_600),
            window_kind: Some("five_hour".to_owned()),
        })
    );
    let stderr_noise = Some("mcp client: 401 Unauthorized (transport.rs line 4012)");
    for text in [parsed_codex.diagnostic.as_deref(), stderr_noise] {
        assert_eq!(
            classify_failure_detailed(text, parsed_codex.rate_limit_kind),
            (
                ExecutionStatus::Unavailable,
                CliErrorCode::CliQuotaExhausted
            )
        );
    }

    assert_eq!(
        resolve_cli_failure(
            Some("HTTP 429 Too Many Requests; try again in 2m 30s (requests per minute)"),
            None,
            None,
        ),
        (
            ExecutionStatus::Unavailable,
            CliErrorCode::CliRateLimited,
            Some(CliRateLimitDetail {
                retry_after_sec: Some(150),
                resets_at_sec: None,
                window_kind: Some("requests_per_minute".to_owned()),
            })
        )
    );

    let claude_rejected = concat!(
        r#"{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","resetsAt":1795309200,"rateLimitType":"five_hour"}}"#,
        "\n",
        r#"{"type":"result","subtype":"error_during_execution","is_error":true,"result":"Request blocked"}"#,
        "\n"
    );
    let parsed_claude =
        parse_claude_output(claude_rejected.as_bytes()).map_err(|_| "reply limit")?;
    assert_eq!(
        classify_failure_detailed(
            parsed_claude.diagnostic.as_deref(),
            parsed_claude.rate_limit_kind
        ),
        (
            ExecutionStatus::Unavailable,
            CliErrorCode::CliQuotaExhausted
        )
    );

    let claude_allowed_fail = concat!(
        r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","resetsAt":1795309200,"rateLimitType":"five_hour"}}"#,
        "\n",
        r#"{"type":"result","subtype":"error_during_execution","is_error":true,"result":"syntax error"}"#,
        "\n"
    );
    let parsed_allowed =
        parse_claude_output(claude_allowed_fail.as_bytes()).map_err(|_| "reply limit")?;
    assert_eq!(parsed_allowed.rate_limit, None);

    let agy_exhausted = concat!(
        r#"{"event":"result","result":{"status":"ERROR","error_code":"RESOURCE_EXHAUSTED","error":"Model quota exhausted; resets at 2026-11-22T00:00:00Z","retry_after_seconds":90,"quota_bucket":"gemini-5h"}}"#,
        "\n"
    );
    let parsed_agy = parse_agy_output(agy_exhausted.as_bytes(), &AgyDirs::default())
        .await
        .map_err(|_| "reply limit")?;
    let (_, _, agy_detail) = resolve_cli_failure(
        parsed_agy.diagnostic.as_deref(),
        parsed_agy.rate_limit_kind,
        parsed_agy.rate_limit,
    );
    assert_eq!(
        agy_detail,
        Some(CliRateLimitDetail {
            retry_after_sec: Some(90),
            resets_at_sec: Some(1_795_305_600),
            window_kind: Some("gemini-5h".to_owned()),
        })
    );
    Ok(())
}

const OVERAGE_OFF: &str = r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","rateLimitType":"five_hour","overageStatus":"rejected"}}"#;
const OVERAGE_IN_USE: &str = r#"{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","rateLimitType":"five_hour","overageStatus":"allowed"}}"#;
const REFUSED: &str = r#"{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","rateLimitType":"five_hour","overageStatus":"rejected"}}"#;
const OVERLOADED: &str =
    r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#;
const RESOURCE_EXHAUSTED: &str =
    r#"{"event":"result","result":{"status":"ERROR","error_code":"RESOURCE_EXHAUSTED"}}"#;

/// Orchestration decides on the code alone, so every sentence must give its class here.
#[rustfmt::skip]
const FAILURE_SENTENCES: &[(CliErrorCode, Option<&str>, &str)] = &[
    // Claude Code
    (CliErrorCode::CliRouteUnavailable, Some(OVERAGE_OFF), "API Error: 503"),
    (CliErrorCode::CliAuthRequired, Some(OVERAGE_OFF), "Failed to authenticate: OAuth token revoked. Log in again."),
    (CliErrorCode::CliRouteUnavailable, Some(OVERAGE_IN_USE), "API Error: 503"),
    (CliErrorCode::CliRouteUnavailable, Some(OVERLOADED), "Overloaded"),
    (CliErrorCode::CliRouteUnavailable, None, "API Error: 529 overloaded_error"),
    (CliErrorCode::CliRouteUnavailable, None, "API Error: 529"),
    (CliErrorCode::CliRouteUnavailable, None, "API Error: 504 upstream request timed out"),
    (CliErrorCode::CliQuotaExhausted, Some(REFUSED), "API Error: 401"),
    (CliErrorCode::CliQuotaExhausted, None, "You've hit your limit"),
    (CliErrorCode::CliQuotaExhausted, None, "Claude AI usage limit reached|1795305600"),
    (CliErrorCode::CliQuotaExhausted, None, "5-hour limit reached, resets 3pm"),
    (CliErrorCode::CliQuotaExhausted, None, "Weekly limit reached"),
    (CliErrorCode::CliQuotaExhausted, None, "Session limit reached"),
    (CliErrorCode::CliQuotaExhausted, None, "Opus limit reached"),
    (CliErrorCode::CliRouteUnavailable, None, "Unable to connect to API (ConnectionRefused)"),
    (CliErrorCode::CliRouteUnavailable, None, "The Internet connection appears to be offline."),
    (CliErrorCode::CliRouteUnavailable, None, "getaddrinfo ENOTFOUND api.anthropic.com"),
    (CliErrorCode::CliQuotaExhausted, None, "You've hit your monthly spend limit"),
    (CliErrorCode::CliQuotaExhausted, None, "You're out of extra usage"),
    (CliErrorCode::CliQuotaExhausted, None, "Your organization is out of usage credits. Ask your billing team"),
    (CliErrorCode::CliQuotaExhausted, None, "Credit balance is too low"),
    (CliErrorCode::CliRateLimited, None, "Server is temporarily limiting requests (not your usage limit)"),
    (CliErrorCode::CliRateLimited, None, "API Error: Request rejected (429)"),
    (CliErrorCode::CliAuthRequired, None, "Failed to authenticate. API Error: 403 Request not allowed"),
    (CliErrorCode::CliAuthRequired, None, "Failed to authenticate: OAuth session expired and could not be refreshed"),
    (CliErrorCode::CliAuthRequired, None, "API Error: 401"),
    (CliErrorCode::CliAuthRequired, None, "Not logged in"),
    // Antigravity
    (CliErrorCode::CliQuotaExhausted, None, "You have exhausted your quota on this model."),
    (CliErrorCode::CliQuotaExhausted, None, "You have exhausted your capacity on this model."),
    (CliErrorCode::CliQuotaExhausted, None, "individual quota reached"),
    (CliErrorCode::CliQuotaExhausted, None, "third-party quota reached"),
    (CliErrorCode::CliQuotaExhausted, None, "You've reached your quota limit. Resets 3pm."),
    (CliErrorCode::CliQuotaExhausted, None, "Your organization's prepaid balance is insufficient. Contact your administrator to add funds."),
    (CliErrorCode::CliQuotaExhausted, None, "Out of AI credits"),
    (CliErrorCode::CliQuotaExhausted, Some(RESOURCE_EXHAUSTED), "Your quota will reset after 2h"),
    (CliErrorCode::CliRateLimited, Some(RESOURCE_EXHAUSTED), "Resource has been exhausted"),
    (CliErrorCode::CliRouteUnavailable, None, "The model is overloaded. Please try again later."),
    (CliErrorCode::CliRouteUnavailable, None, "dial tcp: lookup oauth2.googleapis.com: no such host"),
    (CliErrorCode::CliRouteUnavailable, None, "connect: network is unreachable"),
    (CliErrorCode::CliRouteUnavailable, None, "Error 503: Service Unavailable"),
    (CliErrorCode::CliAuthRequired, None, "Authentication failed: invalid grant"),
    (CliErrorCode::CliAuthRequired, None, "Authentication expired. Please log back in."),
    (CliErrorCode::CliAuthRequired, None, "authentication expired; please sign in again"),
    // Codex
    (CliErrorCode::CliQuotaExhausted, None, "You've hit your usage limit. Upgrade to Plus to continue using Codex"),
    (CliErrorCode::CliQuotaExhausted, None, "Quota exceeded. Check your plan and billing details."),
    (CliErrorCode::CliQuotaExhausted, None, "Your workspace is out of credits. Add credits to continue."),
    (CliErrorCode::CliQuotaExhausted, None, "You hit your spend cap set in your workspace."),
    (CliErrorCode::CliRateLimited, None, "exceeded retry limit, last status: 429 Too Many Requests"),
    (CliErrorCode::CliAuthRequired, None, "Your access token could not be refreshed. Please log out and sign in again."),
    (CliErrorCode::CliAuthRequired, None, "unexpected status 403 Forbidden: , url: https://chatgpt.com/backend-api/codex"),
    (CliErrorCode::CliRouteUnavailable, None, "unexpected status 502 Bad Gateway: , url: https://chatgpt.com/backend-api/codex"),
    (CliErrorCode::CliRouteUnavailable, None, "server overloaded"),
    (CliErrorCode::CliRouteUnavailable, None, "error sending request for url (https://chatgpt.com/backend-api/codex)"),
    // Sentences of the text matchers Orchestration deleted
    (CliErrorCode::CliQuotaExhausted, None, "insufficient_quota: You have 0% usage limit remaining"),
    (CliErrorCode::CliQuotaExhausted, None, "HTTP 429 quota exhausted for seat C"),
    (CliErrorCode::CliRateLimited, None, "rate limit reached"),
    (CliErrorCode::CliQuotaExhausted, None, "You exceeded your current quota, please check your plan"),
    (CliErrorCode::CliQuotaExhausted, None, "Account reached your limit"),
    (CliErrorCode::CliRateLimited, None, "error (429)"),
    (CliErrorCode::CliRateLimited, None, "HTTP 429 Too Many Requests\nRetry-After: 45"),
    (CliErrorCode::CliAuthRequired, None, "HTTP 401 unauthorized token expired"),
    (CliErrorCode::CliAuthRequired, None, "HTTP 403"),
    (CliErrorCode::CliAuthRequired, None, "please re-authenticate: credentials expired"),
    (CliErrorCode::CliAuthRequired, None, "missing credentials"),
    (CliErrorCode::CliRouteUnavailable, None, "HTTP 502"),
    (CliErrorCode::CliRouteUnavailable, None, "status: 503"),
    (CliErrorCode::CliRouteUnavailable, None, "504 Gateway Timeout"),
    (CliErrorCode::CliQuotaExhausted, None, "HTTP 503: quota exceeded for this model"),
    (CliErrorCode::CliAuthRequired, None, "HTTP/1.1 401"),
    (CliErrorCode::CliRouteUnavailable, None, "HTTP/2 503"),
    (CliErrorCode::CliRouteUnavailable, None, "server returned 503"),
    (CliErrorCode::CliAuthRequired, None, "request failed (401)"),
    // Look-alikes
    (CliErrorCode::CliFailed, None, "Context limit reached"),
    (CliErrorCode::CliFailed, None, "token limit reached"),
    (CliErrorCode::CliFailed, None, "INFO sandbox: network access is restricted for this workspace"),
    (CliErrorCode::CliFailed, None, "span=-429- corr=deadbeef-503"),
    (CliErrorCode::CliFailed, None, "stopped after 503 steps (401 of 503)"),
    (CliErrorCode::CliFailed, None, "at run (worker.js line 503)"),
    (CliErrorCode::CliFailed, None, "Error loading config.toml: invalid table"),
    (CliErrorCode::CliFailed, None, "mcp handshake failed: json-rpc transport closed"),
    (CliErrorCode::CliFailed, None, "thread 'main' panicked at runtime"),
    (CliErrorCode::CliFailed, None, "write failed: Disk quota exceeded (os error 122)"),
    (CliErrorCode::CliFailed, None, "compilation error at line 14290"),
    (CliErrorCode::CliFailed, None, "syntax error at line 14013"),
    (CliErrorCode::CliFailed, None, "syntax error at line 401"),
    (CliErrorCode::CliFailed, None, "at main (cli.js:401:12)"),
    (CliErrorCode::CliFailed, None, "session=01a27e00-6236-7261-9df4-97502ae0fd16 exited with code 1"),
];

#[test]
fn failure_sentences_of_every_cli_give_their_error_code() -> TestResult {
    for (expected, event, text) in FAILURE_SENTENCES {
        let kind = match event {
            Some(line) => observe_rate_limit_json(&serde_json::from_str(line)?).kind,
            None => None,
        };
        let (_, code) = classify_failure_detailed(Some(text), kind);
        assert_eq!(code, *expected, "{event:?} {text}");
    }
    Ok(())
}

#[tokio::test]
async fn usage_receipt_parsers_extract_model_tokens_cache_tools_and_cost_for_all_providers()
-> TestResult {
    let codex_stream = concat!(
        r#"{"type":"thread.started","thread_id":"t-1","model":"gpt-6.2-astra"}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i-1","type":"command_execution","command":"ls"}}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i-2","type":"reasoning","text":"checking"}}"#,
        "\n",
        r#"{"type":"turn.completed","usage":{"input_tokens":1000,"cached_input_tokens":600,"output_tokens":200,"reasoning_tokens":80}}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i-3","type":"file_change","path":"src/lib.rs"}}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i-4","type":"agent_message","text":"All done"}}"#,
        "\n",
        r#"{"type":"turn.completed","usage":{"input_tokens":500,"input_tokens_details":{"cached_tokens":400},"output_tokens":150,"output_tokens_details":{"reasoning_tokens":40}}}"#,
        "\n"
    );
    let codex = parse_codex_output(codex_stream.as_bytes()).map_err(|_| "reply limit")?;
    assert_eq!(
        codex.usage_receipt,
        Some(CliExecutionUsageReceipt {
            observed_model_id: Some("gpt-6.2-astra".to_owned()),
            input_tokens: Some(1_500),
            cached_input_tokens: Some(1_000),
            output_tokens: Some(350),
            reasoning_tokens: Some(120),
            tool_call_count: 2,
            total_cost_usd: None,
            codex_quota_update: None,
            context_usage: None,
        })
    );

    let claude_stream = concat!(
        r#"{"type":"system","subtype":"init","model":"claude-sonnet-5-5"}"#,
        "\n",
        r#"{"type":"assistant","message":{"id":"msg-1","model":"claude-opus-5-5","usage":{"input_tokens":400,"cache_read_input_tokens":1000,"output_tokens":50},"content":[{"type":"tool_use","id":"tu-1","name":"Read"}]}}"#,
        "\n",
        r#"{"type":"assistant","message":{"id":"msg-1","model":"claude-opus-5-5","content":[{"type":"tool_use","id":"tu-1","name":"Read"},{"type":"tool_use","id":"tu-2","name":"Bash"}]}}"#,
        "\n",
        r#"{"type":"result","subtype":"success","is_error":false,"result":"Done","total_cost_usd":0.0425,"usage":{"input_tokens":900,"cache_read_input_tokens":3200,"output_tokens":410}}"#,
        "\n"
    );
    let claude = parse_claude_output(claude_stream.as_bytes()).map_err(|_| "reply limit")?;
    assert_eq!(
        claude.usage_receipt,
        Some(CliExecutionUsageReceipt {
            observed_model_id: Some("claude-opus-5-5".to_owned()),
            input_tokens: Some(900),
            cached_input_tokens: Some(3_200),
            output_tokens: Some(410),
            reasoning_tokens: None,
            tool_call_count: 2,
            total_cost_usd: Some(0.0425),
            codex_quota_update: None,
            context_usage: None,
        })
    );

    let agy_stream = concat!(
        r#"{"event":"init","conversation_id":"11111111-2222-4333-8444-555555555555","init":{"model":"gemini-4-carbon"}}"#,
        "\n",
        r#"{"event":"step_update","step_update":{"step_type":"tool","step_index":3,"status":"ACTIVE","tool_name":"read_file"}}"#,
        "\n",
        r#"{"event":"step_update","step_update":{"step_type":"tool","step_index":3,"status":"DONE","tool_name":"read_file"}}"#,
        "\n",
        r#"{"event":"result","result":{"status":"SUCCESS","model":"gemini-4-hydrogen","response":"Shipped","total_cost_usd":0.015,"usage":{"promptTokenCount":2000,"cachedContentTokenCount":1500,"candidatesTokenCount":300,"thoughtsTokenCount":110}}}"#,
        "\n"
    );
    let agy = parse_agy_output(agy_stream.as_bytes(), &AgyDirs::default())
        .await
        .map_err(|_| "reply limit")?;
    let agy_receipt = agy.usage_receipt.ok_or("missing agy usage receipt")?;
    assert_eq!(
        agy_receipt.observed_model_id.as_deref(),
        Some("gemini-4-hydrogen")
    );
    assert_eq!(agy_receipt.input_tokens, Some(2_000));
    assert_eq!(agy_receipt.cached_input_tokens, Some(1_500));
    assert_eq!(agy_receipt.output_tokens, Some(300));
    assert_eq!(agy_receipt.reasoning_tokens, Some(110));
    assert_eq!(agy_receipt.tool_call_count, 1);
    assert_eq!(agy_receipt.total_cost_usd, Some(0.015));
    let agy_ctx = agy_receipt.context_usage.ok_or("missing agy context")?;
    assert_eq!(agy_ctx.turn_id, "agy-step-3");
    assert_eq!(agy_ctx.last_total_tokens, 2_300);
    assert_eq!(agy_ctx.model_context_window, 1_000_000);
    Ok(())
}

#[tokio::test]
async fn agy_context_usage_prefers_last_step_and_fails_closed_on_unknown_or_overflow() -> TestResult
{
    let multi_step = concat!(
        r#"{"event":"init","conversation_id":"conv-multi","init":{"model":"gemini-4-carbon"}}"#,
        "\n",
        r#"{"event":"step_update","step_update":{"step_type":"agent_response","step_index":1,"state":"DONE","usage":{"input_tokens":10000,"output_tokens":100,"cache_read_tokens":400,"total_tokens":10100}}}"#,
        "\n",
        r#"{"event":"step_update","step_update":{"step_type":"agent_response","step_index":2,"state":"DONE","usage":{"input_tokens":12000,"output_tokens":50,"cache_read_tokens":800,"total_tokens":12050}}}"#,
        "\n",
        r#"{"event":"result","result":{"conversation_id":"conv-multi","status":"SUCCESS","num_turns":2,"response":"Done","usage":{"input_tokens":22000,"output_tokens":150,"cache_read_tokens":1200,"thinking_tokens":40,"total_tokens":22150}}}"#,
        "\n"
    );
    let parsed = parse_agy_output(multi_step.as_bytes(), &AgyDirs::default())
        .await
        .map_err(|_| "reply limit")?;
    let ctx = parsed
        .usage_receipt
        .ok_or("missing receipt")?
        .context_usage
        .ok_or("missing ctx")?;
    assert_eq!(ctx.turn_id, "agy-step-2");
    assert_eq!(ctx.last_total_tokens, 12_050);

    let unknown_model = concat!(
        r#"{"event":"init","conversation_id":"conv-unk","init":{"model":"mystery-model-x"}}"#,
        "\n",
        r#"{"event":"result","result":{"conversation_id":"conv-unk","status":"SUCCESS","response":"Ok","usage":{"input_tokens":100,"output_tokens":10,"total_tokens":110}}}"#,
        "\n"
    );
    assert!(
        parse_agy_output(unknown_model.as_bytes(), &AgyDirs::default())
            .await
            .map_err(|_| "reply limit")?
            .usage_receipt
            .is_some_and(|r| r.context_usage.is_none())
    );

    let overflow = concat!(
        r#"{"event":"init","conversation_id":"conv-ovf","init":{"model":"gemini-4-carbon","context_window":1000}}"#,
        "\n",
        r#"{"event":"result","result":{"conversation_id":"conv-ovf","status":"SUCCESS","response":"Ok","usage":{"input_tokens":950,"output_tokens":100,"total_tokens":1050}}}"#,
        "\n"
    );
    assert!(
        parse_agy_output(overflow.as_bytes(), &AgyDirs::default())
            .await
            .map_err(|_| "reply limit")?
            .usage_receipt
            .is_some_and(|r| r.context_usage.is_none())
    );
    Ok(())
}

#[test]
fn parsers_extract_provider_session_ids_and_claude_structured_output() -> TestResult {
    let codex = parse_codex_output(
        concat!(
            r#"{"type":"thread.started","thread_id":"codex-thread-77"}"#,
            "\n",
            r#"{"type":"item.completed","item":{"type":"agent_message","text":"ok"}}"#,
            "\n"
        )
        .as_bytes(),
    )
    .map_err(|_| "reply limit")?;
    assert_eq!(
        codex.provider_session_id.as_deref(),
        Some("codex-thread-77")
    );

    let claude = parse_claude_output(
        concat!(
            r#"{"type":"system","subtype":"init","session_id":"claude-sess-99"}"#,
            "\n",
            r#"{"type":"result","subtype":"success","is_error":false,"structured_output":{"verdict":"PASS","score":10}}"#,
            "\n"
        )
        .as_bytes(),
    )
    .map_err(|_| "reply limit")?;
    assert_eq!(
        claude.provider_session_id.as_deref(),
        Some("claude-sess-99")
    );
    let parsed_json: serde_json::Value =
        serde_json::from_str(claude.reply.as_deref().ok_or("missing structured reply")?)?;
    assert_eq!(parsed_json["verdict"], "PASS");
    assert_eq!(parsed_json["score"], 10);
    Ok(())
}

#[test]
fn reasoning_log_stays_bounded_and_keeps_the_newest_text() {
    let mut log = ReasoningLog::default();
    assert!(log.push("first"));
    assert!(!log.push(" first "));
    for block in 0..200 {
        assert!(log.push(&format!("{block}:{}", "가".repeat(1_000))));
        assert!(log.joined.len() <= 8 * MAX_CLI_SUMMARY_CHARS);
    }
    let summary = log.summary().unwrap_or_default();
    assert_eq!(summary.chars().count(), MAX_CLI_SUMMARY_CHARS);
    assert!(summary.contains("199:"));
}
