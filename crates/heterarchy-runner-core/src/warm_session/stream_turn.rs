//! Stream-JSON turn driver and turn settlement for warm sessions.

use std::time::Duration;

use serde_json::Value;

use super::codex_rpc::run_codex_rpc_turn;
use super::process::LiveWarmProcess;
use super::turn_pump::{TurnPump, TurnStop};
use super::{TurnContext, WarmLedgerEvent};
use crate::command::{format_agy_stream_json_turn, format_claude_stream_json_turn};
use crate::process::{
    ChildProcessMeta, TerminationReason, TurnOutput, bounded_stderr_diagnostic, stopped_response,
};
use crate::types::{CliProvider, CliRunResponse};

/// A turn that never reached its boundary; its child must not serve another one.
pub(super) enum WarmTurnFailure {
    /// The child took no prompt; a reused one may simply have died idle.
    WriteFailed(Box<CliRunResponse>),
    Terminated {
        reason: TerminationReason,
        stdout_truncated: bool,
        stderr_truncated: bool,
    },
    /// The answer is settled, but the child is gone, or still owes this turn's `result`, which
    /// would end the next turn early.
    Settled(Box<CliRunResponse>),
}

impl WarmTurnFailure {
    /// `unexplained` is the diagnostic of a child that gave no reason itself.
    pub(super) fn child_gone(
        mut response: CliRunResponse,
        write_failed: bool,
        unexplained: String,
    ) -> Self {
        if response.error_code.is_some() {
            response.diagnostic.get_or_insert(unexplained);
        }
        let response = Box::new(response);
        if write_failed {
            Self::WriteFailed(response)
        } else {
            Self::Settled(response)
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

/// Read into `stdout` up to the turn's `result`; `Some` when the turn stopped before it.
async fn read_to_boundary(
    proc: &mut LiveWarmProcess,
    pump: &mut TurnPump<'_>,
    provider: CliProvider,
    stdout: &mut Vec<u8>,
) -> Option<TurnStop> {
    loop {
        match pump.next_line(proc).await {
            Ok(line) => {
                stdout.extend_from_slice(&line);
                stdout.push(b'\n');
                pump.feed.project_line(&line).await;
                if is_turn_boundary(provider, &line) {
                    return None;
                }
            }
            Err(stop) => return Some(stop),
        }
    }
}

async fn run_stream_json_turn(
    proc: &mut LiveWarmProcess,
    payload: &[u8],
    turn: TurnContext<'_>,
) -> Result<CliRunResponse, WarmTurnFailure> {
    let request = turn.request;
    let provider = request.provider;
    let mut pump = TurnPump::new(proc, turn);
    let mut stdout = Vec::with_capacity(16 * 1024);
    let delivered = pump.deliver_prompt(proc.write_bytes(payload)).await;
    let write_failed = matches!(delivered, Ok(Err(_)));
    let stop = match delivered {
        Ok(Ok(())) => read_to_boundary(proc, &mut pump, provider, &mut stdout).await,
        Ok(Err(_)) => {
            // What the child said before it closed stdin names the cause.
            let said = read_to_boundary(proc, &mut pump, provider, &mut stdout);
            let _ = tokio::time::timeout(turn.grace(), said).await;
            Some(TurnStop::CLOSED_STDIN)
        }
        Err(reason) => Some(TurnStop::terminated(reason)),
    };
    let last_words = match stop {
        Some(TurnStop::ChildGone(_)) => turn.grace(),
        Some(TurnStop::Terminated { .. }) | None => Duration::ZERO,
    };
    proc.collect_stderr(last_words).await;

    let meta = ChildProcessMeta::warm_retained(proc.handle.ownership().clone(), turn.started_at);
    let output = TurnOutput {
        stdout: &stdout,
        stderr: &proc.stderr,
        agy_dirs: proc.resources.agy_dirs(),
        live_reasoning: pump.feed.reasoning_summary(),
    };
    match stop {
        None => Ok(output.settle(request, &meta).await),
        Some(TurnStop::ChildGone(what)) => {
            let response = output.settle(request, &meta.gone()).await;
            let unexplained = format!("warm {provider} {what} before turn result");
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
    proc.collect_stderr(Duration::ZERO).await;
    let stderr = std::mem::take(&mut proc.stderr);
    let reclaimed = proc.reclaim(turn.grace(), &turn.options.ledger_sink).await;
    let mut meta =
        ChildProcessMeta::reclaimed(reclaimed.ownership, reclaimed.exit_status, turn.started_at);
    let response = match failure {
        WarmTurnFailure::Terminated {
            reason,
            stdout_truncated,
            stderr_truncated,
        } => {
            meta.stdout_truncated = stdout_truncated;
            meta.stderr_truncated = stderr_truncated;
            let stop = reason.failure(bounded_stderr_diagnostic(&stderr));
            CliRunResponse {
                provider_session_id,
                ..stopped_response(request, &meta, stop, &stderr)
            }
        }
        WarmTurnFailure::WriteFailed(response) | WarmTurnFailure::Settled(response) => {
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
