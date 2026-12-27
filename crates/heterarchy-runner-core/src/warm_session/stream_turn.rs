//! Stream-JSON turn driver and turn settlement for warm sessions.

use serde_json::Value;

use super::codex_rpc::run_codex_rpc_turn;
use super::process::LiveWarmProcess;
use super::turn_pump::{TurnPump, TurnStop};
use super::{TurnContext, WarmLedgerEvent};
use crate::command::{format_agy_stream_json_turn, format_claude_stream_json_turn};
use crate::parser::resolve_cli_failure;
use crate::process::{ChildProcessMeta, TerminationReason, TurnOutput, child_response};
use crate::types::{
    CliErrorCode, CliEventMetadata, CliProvider, CliRunResponse, ExecutionStatus,
    ProcessReclamationOutcome,
};

/// A turn that never reached its boundary; its child must not serve another one.
pub(super) enum WarmTurnFailure {
    WriteFailed(String),
    ChildGone {
        diagnostic: String,
        events: Vec<CliEventMetadata>,
        reasoning_summary: Option<String>,
    },
    Terminated {
        reason: TerminationReason,
        stdout_truncated: bool,
        stderr_truncated: bool,
    },
    /// The answer is settled, but the child is gone, or still owes this turn's `result`, which
    /// would end the next turn early.
    Settled(Box<CliRunResponse>),
}

impl From<TerminationReason> for WarmTurnFailure {
    fn from(reason: TerminationReason) -> Self {
        Self::Terminated {
            reason,
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }
}

pub(super) async fn execute_provider_turn(
    proc: &mut LiveWarmProcess,
    turn: TurnContext<'_>,
) -> Result<CliRunResponse, WarmTurnFailure> {
    let prompt = &turn.request.prompt;
    let images = &turn.spec.inputs.image_paths;
    let payload = match turn.request.provider {
        CliProvider::Codex => return Box::pin(run_codex_rpc_turn(proc, turn)).await,
        CliProvider::Agy => format_agy_stream_json_turn(prompt, images),
        CliProvider::Claude => format_claude_stream_json_turn(prompt, images),
    };
    Box::pin(run_stream_json_turn(proc, &payload, turn)).await
}

async fn run_stream_json_turn(
    proc: &mut LiveWarmProcess,
    payload: &[u8],
    turn: TurnContext<'_>,
) -> Result<CliRunResponse, WarmTurnFailure> {
    let request = turn.request;
    let provider = request.provider;
    let mut pump = TurnPump::new(proc, turn);
    pump.deliver_prompt(proc.write_bytes(payload))
        .await?
        .map_err(|err| {
            WarmTurnFailure::WriteFailed(format!("warm {provider} stdin write failed: {err}"))
        })?;

    let mut stdout = Vec::with_capacity(16 * 1024);
    let stop = loop {
        match pump.next_line(proc).await {
            Ok(line) => {
                stdout.extend_from_slice(&line);
                stdout.push(b'\n');
                pump.feed.project_line(&line).await;
                if is_turn_boundary(provider, &line) {
                    break None;
                }
            }
            Err(stop) => break Some(stop),
        }
    };

    let meta = ChildProcessMeta::warm_retained(proc.handle.ownership().clone(), turn.started_at);
    let output = TurnOutput {
        stdout: &stdout,
        stderr: &pump.stderr,
        agy_dirs: proc.resources.agy_dirs(),
        live_reasoning: pump.feed.reasoning_summary(),
    };
    match stop {
        None => Ok(output.settle(request, &meta).await),
        Some(TurnStop::ChildGone(what)) => {
            // Not retained, so the turn settles as a failure whatever the child still said.
            let gone = ChildProcessMeta {
                reclamation: ProcessReclamationOutcome::Unconfirmed,
                ..meta
            };
            let mut response = output.settle(request, &gone).await;
            if response.error_code.is_some() {
                response
                    .diagnostic
                    .get_or_insert_with(|| format!("warm {provider} {what} before turn result"));
            }
            Err(WarmTurnFailure::Settled(Box::new(response)))
        }
        Some(TurnStop::Terminated {
            reason,
            stdout_truncated,
            stderr_truncated,
        }) => {
            let recovered = match reason.agy_recovery_note() {
                Some(note) => output.recover_agy(request, &meta, note).await,
                None => None,
            };
            Err(recovered.map_or(
                WarmTurnFailure::Terminated {
                    reason,
                    stdout_truncated,
                    stderr_truncated,
                },
                |response| WarmTurnFailure::Settled(Box::new(response)),
            ))
        }
    }
}

fn is_turn_boundary(provider: CliProvider, line: &[u8]) -> bool {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(line) else {
        return false;
    };
    let is_result = |field| obj.get(field).and_then(Value::as_str) == Some("result");
    is_result("type") || (provider == CliProvider::Agy && is_result("event"))
}

/// Build the terminal response, keeping the child only when its turn completed.
pub(super) async fn settle_warm_turn(
    mut proc: LiveWarmProcess,
    outcome: Result<CliRunResponse, WarmTurnFailure>,
    warm_hit: bool,
    turn: TurnContext<'_>,
) -> (CliRunResponse, Option<LiveWarmProcess>) {
    let request = turn.request;
    let failure = match outcome {
        Ok(mut response) => {
            proc.provider_session_id = response
                .provider_session_id
                .take()
                .or(proc.provider_session_id);
            response
                .provider_session_id
                .clone_from(&proc.provider_session_id);
            response.warm_hit = warm_hit;
            if request.target_runner_instance_id.is_some() {
                turn.options
                    .ledger_sink
                    .emit(WarmLedgerEvent::WarmSessionTurnRetained {
                        run_id: request.run_id.clone(),
                        ledger_key: proc.ledger_key.clone(),
                        ownership: proc.handle.ownership().clone(),
                    })
                    .await;
            }
            return (response, Some(proc));
        }
        Err(failure) => failure,
    };

    let provider_session_id = proc.provider_session_id.take();
    let reclaimed = proc.reclaim(turn.grace(), &turn.options.ledger_sink).await;
    let mut meta =
        ChildProcessMeta::reclaimed(reclaimed.ownership, reclaimed.exit_status, turn.started_at);
    let response = match failure {
        WarmTurnFailure::WriteFailed(diagnostic) => child_response(
            request,
            &meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliFailed),
            Some(diagnostic),
        ),
        WarmTurnFailure::ChildGone {
            diagnostic,
            events,
            reasoning_summary,
        } => {
            let (status, code, rate_limit) = resolve_cli_failure(Some(&diagnostic), None, None);
            CliRunResponse {
                rate_limit,
                reasoning_summary,
                events,
                provider_session_id,
                ..child_response(request, &meta, status, Some(code), Some(diagnostic))
            }
        }
        WarmTurnFailure::Terminated {
            reason,
            stdout_truncated,
            stderr_truncated,
        } => {
            meta.stdout_truncated = stdout_truncated;
            meta.stderr_truncated = stderr_truncated;
            let (code, diagnostic) = reason.failure(None);
            CliRunResponse {
                provider_session_id,
                ..child_response(
                    request,
                    &meta,
                    ExecutionStatus::Failed,
                    Some(code),
                    Some(diagnostic),
                )
            }
        }
        WarmTurnFailure::Settled(response) => {
            let response = *response;
            CliRunResponse {
                process_reclamation: meta.reclamation,
                exit_code: meta.exit_code,
                latency_ms: meta.latency_ms,
                provider_session_id: response.provider_session_id.or(provider_session_id),
                ..response
            }
        }
    };
    (
        CliRunResponse {
            warm_hit,
            ..response
        },
        None,
    )
}
