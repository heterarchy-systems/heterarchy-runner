//! Codex `app-server` turn driver and reducer-to-response settlement.

use serde_json::Value;

use super::state::CodexTurnState;
use super::{decline_server_request, rpc_error_message, send_rpc};
use crate::parser::{AgyDirs, CliParsedOutput};
use crate::process::{
    ChildProcessMeta, TurnOutput, bounded_stderr_diagnostic, reply_limit_response,
    settle_parsed_turn,
};
use crate::types::{CliRunResponse, MAX_CLI_REPLY_CHARS};
use crate::warm_session::TurnContext;
use crate::warm_session::process::LiveWarmProcess;
use crate::warm_session::stream_turn::WarmTurnFailure;
use crate::warm_session::turn_pump::{TurnPump, TurnStop};

fn turn_start_params(proc: &LiveWarmProcess, turn: TurnContext<'_>) -> Value {
    let request = turn.request;
    let images = turn
        .spec
        .inputs
        .image_paths
        .iter()
        .map(|path| serde_json::json!({"type": "localImage", "path": path.to_string_lossy()}));
    let input: Vec<Value> = std::iter::once(serde_json::json!({
        "type": "text",
        "text": request.prompt,
    }))
    .chain(images)
    .collect();
    let mut params = serde_json::json!({
        "threadId": proc.provider_session_id,
        "input": input,
        "model": request.model_id,
        "effort": turn.spec.isolation.effect,
        "cwd": proc.effective_cwd.to_string_lossy(),
    });
    if let Some(schema) = request.output_json_schema.as_ref() {
        params["outputSchema"] = schema.clone();
    }
    params
}

async fn fold_rpc_line(
    proc: &mut LiveWarmProcess,
    line: &[u8],
    turn_rpc_id: u64,
    state: &mut CodexTurnState,
    pump: &mut TurnPump<'_>,
) -> Result<(), TurnStop> {
    let Ok(Value::Object(message)) = serde_json::from_slice::<Value>(line) else {
        return Ok(());
    };
    let declined = pump
        .bound_write(decline_server_request(proc, &message))
        .await
        .map_err(TurnStop::terminated)?;
    if declined || proc.codex.fold_quota_read(&message) {
        return Ok(());
    }
    if message.get("id").and_then(Value::as_u64) == Some(turn_rpc_id) {
        if let Some(error) = rpc_error_message(&message) {
            state.has_error = true;
            state.diagnostic = Some(error.to_owned());
            state.turn_finished = true;
        }
        return Ok(());
    }
    if let Some(method) = message.get("method").and_then(Value::as_str) {
        let params = message.get("params").unwrap_or(&Value::Null);
        if !proc.codex.fold_account_notification(method, params) {
            state.fold_notification(method, params, &mut pump.feed);
        }
    }
    Ok(())
}

pub(in crate::warm_session) async fn run_codex_rpc_turn(
    proc: &mut LiveWarmProcess,
    turn: TurnContext<'_>,
) -> Result<CliRunResponse, WarmTurnFailure> {
    let params = turn_start_params(proc, turn);
    let mut pump = TurnPump::new(proc, turn);
    let turn_rpc_id = pump
        .deliver_prompt(send_rpc(proc, "turn/start", params))
        .await?
        .map_err(|err| {
            WarmTurnFailure::WriteFailed(format!("codex turn/start write failed: {err}"))
        })?;

    let mut state = CodexTurnState::default();
    state.usage.observed_model_id = Some(turn.request.model_id.clone());
    while !state.turn_finished {
        let folded = match pump.next_line(proc).await {
            Ok(line) => fold_rpc_line(proc, &line, turn_rpc_id, &mut state, &mut pump).await,
            Err(stop) => Err(stop),
        };
        match folded {
            Ok(()) => {}
            Err(TurnStop::ChildGone(what)) => {
                let reasoning_summary = state.reasoning_summary();
                return Err(WarmTurnFailure::ChildGone {
                    diagnostic: bounded_stderr_diagnostic(&pump.stderr)
                        .or(state.diagnostic)
                        .unwrap_or_else(|| {
                            format!("codex app-server {what} before turn/completed")
                        }),
                    events: state.events,
                    reasoning_summary,
                });
            }
            Err(TurnStop::Terminated {
                reason,
                stdout_truncated,
                stderr_truncated,
            }) => {
                return Err(WarmTurnFailure::Terminated {
                    reason,
                    stdout_truncated,
                    stderr_truncated,
                });
            }
        }
    }

    state.usage.codex_quota_update = proc.codex.take_quota_update();
    Ok(settle_codex_turn(proc, turn, state, &pump.stderr).await)
}

async fn settle_codex_turn(
    proc: &LiveWarmProcess,
    turn: TurnContext<'_>,
    state: CodexTurnState,
    stderr: &[u8],
) -> CliRunResponse {
    let meta = ChildProcessMeta::warm_retained(proc.handle.ownership().clone(), turn.started_at);
    let reply = state.reply();
    let reasoning_summary = state.reasoning_summary();
    let usage_receipt = (!state.usage.is_empty()).then_some(state.usage);
    if reply
        .as_ref()
        .is_some_and(|text| text.chars().nth(MAX_CLI_REPLY_CHARS).is_some())
    {
        return CliRunResponse {
            usage_receipt,
            events: state.events,
            ..reply_limit_response(turn.request, &meta, reasoning_summary)
        };
    }
    let parsed = CliParsedOutput {
        reply,
        reasoning_summary,
        events: state.events,
        // The app-server logs to stderr freely, so its own error text ranks first.
        diagnostic: state
            .diagnostic
            .or_else(|| bounded_stderr_diagnostic(stderr)),
        has_error_event: state.has_error,
        terminal_success: state.terminal_success,
        rate_limit: None,
        rate_limit_kind: state.rate_limit_kind,
        usage_receipt,
        provider_session_id: proc.provider_session_id.clone(),
    };
    let output = TurnOutput {
        stdout: &[],
        stderr: &[],
        agy_dirs: AgyDirs::default(),
        live_reasoning: None,
    };
    settle_parsed_turn(turn.request, &meta, Ok(parsed), output).await
}
