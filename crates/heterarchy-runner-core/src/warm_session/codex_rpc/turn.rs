//! Codex `app-server` turn driver and reducer-to-response settlement.

use std::time::Duration;

use serde_json::Value;

use super::state::CodexTurnState;
use super::{decline_server_request, rpc_error_message, send_rpc};
use crate::parser::CliParsedOutput;
use crate::process::{ChildProcessMeta, reply_limit_response, settle_parsed_turn};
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

/// Fold the app-server's messages until the turn finishes; `Some` when it stopped before that.
async fn read_to_completion(
    proc: &mut LiveWarmProcess,
    turn_rpc_id: u64,
    state: &mut CodexTurnState,
    pump: &mut TurnPump<'_>,
) -> Option<TurnStop> {
    while !state.turn_finished {
        let folded = match pump.next_line(proc).await {
            Ok(line) => fold_rpc_line(proc, &line, turn_rpc_id, state, pump).await,
            Err(stop) => Err(stop),
        };
        if let Err(stop) = folded {
            return Some(stop);
        }
    }
    None
}

pub(in crate::warm_session) async fn run_codex_rpc_turn(
    proc: &mut LiveWarmProcess,
    turn: TurnContext<'_>,
) -> Result<CliRunResponse, WarmTurnFailure> {
    let params = turn_start_params(proc, turn);
    let mut pump = TurnPump::new(proc, turn);
    let mut state = CodexTurnState::default();
    state.usage.observed_model_id = Some(turn.request.model_id.clone());
    let started = pump
        .deliver_prompt(send_rpc(proc, "turn/start", params))
        .await;
    let write_failed = matches!(started, Ok(Err(_)));
    let stop = match started {
        Ok(Ok(rpc_id)) => read_to_completion(proc, rpc_id, &mut state, &mut pump).await,
        Ok(Err(_)) => Some(TurnStop::CLOSED_STDIN),
        Err(reason) => Some(TurnStop::terminated(reason)),
    };

    let meta = ChildProcessMeta::warm_retained(proc.handle.ownership().clone(), turn.started_at);
    match stop {
        None => {
            proc.collect_stderr(Duration::ZERO).await;
            state.usage.codex_quota_update = proc.codex.take_quota_update();
            Ok(settle_codex_turn(proc, turn, state, &meta))
        }
        Some(TurnStop::ChildGone(what)) => {
            proc.collect_stderr(turn.grace()).await;
            let response = settle_codex_turn(proc, turn, state, &meta.gone());
            let unexplained = format!("codex app-server {what} before turn/completed");
            Err(WarmTurnFailure::child_gone(
                response,
                write_failed,
                unexplained,
            ))
        }
        Some(TurnStop::Terminated {
            reason,
            stdout_truncated,
            stderr_truncated,
        }) => Err(WarmTurnFailure::Terminated {
            reason,
            stdout_truncated,
            stderr_truncated,
        }),
    }
}

fn settle_codex_turn(
    proc: &LiveWarmProcess,
    turn: TurnContext<'_>,
    state: CodexTurnState,
    meta: &ChildProcessMeta,
) -> CliRunResponse {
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
            ..reply_limit_response(turn.request, meta, reasoning_summary)
        };
    }
    let parsed = CliParsedOutput {
        reply,
        reasoning_summary,
        events: state.events,
        diagnostic: state.diagnostic,
        has_error_event: state.has_error,
        print_timeout: false,
        terminal_success: state.terminal_success,
        rate_limit: None,
        rate_limit_kind: state.rate_limit_kind,
        usage_receipt,
        provider_session_id: proc.provider_session_id.clone(),
    };
    settle_parsed_turn(turn.request, meta, Ok(parsed), &proc.stderr, None)
}
