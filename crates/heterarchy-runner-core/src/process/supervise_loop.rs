//! Cold child supervision: spawn, pump and reclaim the process group, then settle the response.

mod finalize;

use finalize::settle_terminated_turn;
pub(crate) use finalize::{
    ChildProcessMeta, TurnOutput, bounded_stderr_diagnostic, reply_limit_response,
    settle_parsed_turn, stopped_response,
};

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::unix::pipe;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::agy_watchdog::AgyIdleWatchdog;
use super::launch_plan::PreparedLaunchPlan;
use super::live_feed::LiveFeed;
use super::pgid::{
    IMMEDIATE_EXIT_START_TIME, ProcessError, SpawnedProcessHandle, check_leader_exited_blocking,
    spawn_group_isolated_with_stdio, terminate_owned_group,
};
use super::pipes::{ChildStdioPipes, ColdChildPipes};
use super::turn_watch::{LeaderPoll, TurnDeadlines, append_capped, sleep_until_some};
use super::{
    CliRunSupervisionOptions, LEADER_POLL_INITIAL_INTERVAL, LEADER_POLL_MAX_INTERVAL, LaunchError,
    READ_CHUNK_BYTES, StreamOutboundEvent, TerminationReason,
};
use crate::command::PromptDelivery;
use crate::parser::ProjectorProviderConfig;
use crate::types::{
    CliErrorCode, CliRunRequest, CliRunResponse, CliRunStartedEvent, ExecutionStatus,
    MAX_CLI_STDERR_BYTES, MAX_CLI_STDOUT_BYTES, ProcessReclamationOutcome,
};
use crate::warm_session::WarmLedgerEvent;

const LEADER_EOF_POLL_INITIAL_INTERVAL: Duration = Duration::from_millis(50);
const LEADER_EOF_POLL_MAX_INTERVAL: Duration = Duration::from_millis(500);
const POST_REAP_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

/// Owns the prompt writer task so it never outlives its run.
struct StdinWriter {
    task: JoinHandle<()>,
    delivered: Option<oneshot::Receiver<()>>,
}

impl StdinWriter {
    fn spawn(mut tx: pipe::Sender, payload: Vec<u8>) -> Self {
        let (done_tx, done_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            if let Err(err) = tx.write_all(&payload).await
                && err.kind() != ErrorKind::BrokenPipe
            {
                tracing::debug!(%err, "child stdin write stopped before full payload delivery");
            }
            let _ = tx.shutdown().await;
            drop(tx);
            let _ = done_tx.send(());
        });
        Self {
            task,
            delivered: Some(done_rx),
        }
    }
}

impl Drop for StdinWriter {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn prompt_delivered(writer: &mut Option<StdinWriter>) {
    match writer.as_mut().and_then(|stdin| stdin.delivered.as_mut()) {
        Some(delivered) => {
            let _ = delivered.await;
        }
        None => std::future::pending().await,
    }
}

struct SpawnedChild {
    handle: SpawnedProcessHandle,
    stdout_rx: pipe::Receiver,
    stderr_rx: pipe::Receiver,
    stdin: Option<(pipe::Sender, Vec<u8>)>,
}

struct CollectedOutput {
    meta: ChildProcessMeta,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    termination: Option<TerminationReason>,
    live_reasoning: Option<String>,
}

pub(super) async fn run_spawned_child(
    request: &CliRunRequest,
    plan: &mut PreparedLaunchPlan,
    options: &CliRunSupervisionOptions,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    started_at: Instant,
) -> CliRunResponse {
    let child = match spawn_cold_child(plan).await {
        Ok(child) => child,
        Err(err) => return err.into_response(request, started_at),
    };
    let ownership = child.handle.ownership().clone();
    let ledger_recorded = ownership.start_time != IMMEDIATE_EXIT_START_TIME;
    if ledger_recorded {
        options
            .ledger_sink
            .emit(WarmLedgerEvent::Spawned {
                ledger_key: request.run_id.clone(),
                ownership,
            })
            .await;
    }
    emit_started_event(live_tx, options, request);

    let collected = pump_and_reclaim_child(
        request,
        child,
        plan.resources.projector_config(),
        options,
        cancel_token,
        live_tx,
        started_at,
    )
    .await;

    let output = TurnOutput {
        stdout: &collected.stdout,
        stderr: &collected.stderr,
        agy_dirs: plan.resources.agy_dirs(),
        live_reasoning: collected.live_reasoning,
    };
    let response = match collected.termination {
        Some(reason) => settle_terminated_turn(request, &collected.meta, reason, output).await,
        None => output.settle(request, &collected.meta).await,
    };
    if ledger_recorded && response.process_reclamation != ProcessReclamationOutcome::Unconfirmed {
        options
            .ledger_sink
            .emit(WarmLedgerEvent::Drained {
                ledger_key: response.run_id.clone(),
            })
            .await;
    }
    response
}

/// Publish the SSE `started` event once the child owns the run.
pub(crate) fn emit_started_event(
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    options: &CliRunSupervisionOptions,
    request: &CliRunRequest,
) {
    if let Some(tx) = live_tx {
        let _ = tx.try_send(StreamOutboundEvent::Started(CliRunStartedEvent {
            run_id: request.run_id.clone(),
            runner_instance_id: Some(options.runner_instance_id.clone()),
            provider: request.provider,
            model_id: request.model_id.clone(),
            effect: request.effect.clone(),
            workspace_bound: request.workspace_path.is_some(),
            web_search_enabled: request.enable_web_search,
            mounted_mcp_servers: options.mcp_binding.receipt_items().to_vec(),
        }));
    }
}

async fn spawn_cold_child(plan: &mut PreparedLaunchPlan) -> Result<SpawnedChild, LaunchError> {
    let prompt = std::mem::replace(&mut plan.prompt_delivery, PromptDelivery::ArgvInline);
    let ColdChildPipes {
        stdin,
        stdin_stdio,
        stdout_rx,
        stdout_stdio,
        stderr_rx,
        stderr_stdio,
    } = ChildStdioPipes::allocate_for_delivery(prompt).map_err(|err| {
        LaunchError::failed(format!("failed to allocate child stdio pipes: {err}"))
    })?;
    let handle = spawn_isolated_child(
        std::mem::take(&mut plan.binary_path),
        std::mem::take(&mut plan.argv),
        std::mem::take(&mut plan.effective_cwd),
        std::mem::take(&mut plan.child_env),
        [stdin_stdio, stdout_stdio, stderr_stdio],
    )
    .await?;
    Ok(SpawnedChild {
        handle,
        stdout_rx,
        stderr_rx,
        stdin,
    })
}

/// Spawn an isolated child off the async runtime; `stdio` is `[stdin, stdout, stderr]`.
pub(crate) async fn spawn_isolated_child(
    binary: PathBuf,
    argv: Vec<OsString>,
    cwd: PathBuf,
    env: BTreeMap<String, OsString>,
    stdio: [Stdio; 3],
) -> Result<SpawnedProcessHandle, LaunchError> {
    let shown = binary.display().to_string();
    let spawned = tokio::task::spawn_blocking(move || {
        spawn_group_isolated_with_stdio(&binary, &argv, &cwd, &env, stdio)
    })
    .await;
    match spawned {
        Ok(Ok(handle)) => Ok(handle),
        Ok(Err(err @ ProcessError::BootIdUnavailable(_))) => {
            Err(LaunchError::failed(err.to_string()))
        }
        Ok(Err(ProcessError::Io(err)))
            if matches!(
                err.kind(),
                ErrorKind::NotFound | ErrorKind::PermissionDenied
            ) =>
        {
            Err(LaunchError::new(
                ExecutionStatus::Unavailable,
                CliErrorCode::CliNotFound,
                format!("failed to spawn {shown}: {err}"),
            ))
        }
        Ok(Err(err)) => {
            Err(LaunchError::failed(format!("failed to spawn {shown}: {err}")).unconfirmed())
        }
        Err(err) => Err(LaunchError::failed(format!("spawn join failure: {err}")).unconfirmed()),
    }
}

#[allow(clippy::too_many_lines)] // One select loop owning every termination path of the run.
async fn pump_and_reclaim_child(
    request: &CliRunRequest,
    child: SpawnedChild,
    projector_config: ProjectorProviderConfig,
    options: &CliRunSupervisionOptions,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    started_at: Instant,
) -> CollectedOutput {
    let SpawnedChild {
        handle,
        mut stdout_rx,
        mut stderr_rx,
        stdin,
    } = child;
    let timing = options.timing;
    let ownership = handle.ownership().clone();

    let mut stdin_writer = stdin.map(|(tx, payload)| StdinWriter::spawn(tx, payload));
    let mut deadlines = TurnDeadlines::new(request.effective_timeout_ms());
    if stdin_writer.is_none() {
        deadlines.arm_first_event(timing.first_event_timeout);
    }
    let mut saw_first_event = false;

    let mut stdout = Vec::with_capacity(64 * 1024);
    let mut stderr = Vec::new();
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let mut termination = None;
    let mut agy_watchdog = AgyIdleWatchdog::for_provider(request.provider);
    let mut feed = LiveFeed::new(projector_config, live_tx);
    let mut leader_poll = LeaderPoll::new(LEADER_POLL_INITIAL_INTERVAL);
    let mut eof_initial_check_done = false;
    let mut out_chunk = vec![0_u8; READ_CHUNK_BYTES];
    let mut err_chunk = vec![0_u8; READ_CHUNK_BYTES];

    loop {
        if cancel_token.is_cancelled() {
            termination = Some(TerminationReason::Cancelled);
            break;
        }
        if stdout_eof && stderr_eof && !eof_initial_check_done {
            eof_initial_check_done = true;
            if check_leader_exited_blocking(&handle).await {
                break;
            }
            leader_poll.restart(LEADER_EOF_POLL_INITIAL_INTERVAL);
        }
        let agy_idle_deadline = agy_watchdog.idle_deadline(timing);

        tokio::select! {
            biased;
            () = cancel_token.cancelled() => {
                termination = Some(TerminationReason::Cancelled);
                break;
            }
            () = prompt_delivered(&mut stdin_writer) => {
                if let Some(writer) = stdin_writer.as_mut() {
                    writer.delivered = None;
                }
                if !saw_first_event {
                    deadlines.arm_first_event(timing.first_event_timeout);
                }
            }
            reason = deadlines.expired() => {
                termination = Some(reason);
                break;
            }
            () = sleep_until_some(agy_idle_deadline) => {
                if let Some(idle_ms) = agy_watchdog.on_idle_deadline(timing, &mut feed).await {
                    termination = Some(TerminationReason::AgyBackgroundIdleStall { idle_ms });
                    break;
                }
            }
            res = stdout_rx.read(&mut out_chunk), if !stdout_eof => match res {
                Ok(0) | Err(_) => {
                    stdout_eof = true;
                    feed.flush().await;
                }
                Ok(n) => {
                    saw_first_event = true;
                    deadlines.first_event_seen();
                    let accepted = append_capped(&mut stdout, &out_chunk[..n], MAX_CLI_STDOUT_BYTES);
                    feed.push_bytes(accepted).await;
                    leader_poll.restart(LEADER_POLL_INITIAL_INTERVAL);
                    agy_watchdog.on_stdout_bytes(accepted);
                    if accepted.len() < n {
                        stdout_truncated = true;
                        termination = Some(TerminationReason::OutputLimit);
                        break;
                    }
                }
            },
            res = stderr_rx.read(&mut err_chunk), if !stderr_eof => match res {
                Ok(0) | Err(_) => stderr_eof = true,
                Ok(n) => {
                    let accepted = append_capped(&mut stderr, &err_chunk[..n], MAX_CLI_STDERR_BYTES);
                    leader_poll.restart(LEADER_POLL_INITIAL_INTERVAL);
                    agy_watchdog.on_stderr_bytes(accepted);
                    if accepted.len() < n {
                        stderr_truncated = true;
                        termination = Some(TerminationReason::OutputLimit);
                        break;
                    }
                }
            },
            () = agy_watchdog.poll_tick() => agy_watchdog.on_poll_tick(timing, &mut feed).await,
            () = leader_poll.tick() => {
                if check_leader_exited_blocking(&handle).await {
                    break;
                }
                leader_poll.back_off(if stdout_eof && stderr_eof {
                    LEADER_EOF_POLL_MAX_INTERVAL
                } else {
                    LEADER_POLL_MAX_INTERVAL
                });
            }
        }
    }

    if let Some(mut writer) = stdin_writer {
        writer.task.abort();
        let _ = (&mut writer.task).await;
    }
    let reclaimed = reclaim_child_group(handle, timing.termination_grace, ()).await;

    // A run that ended by itself or by timeout may still hold its answer in the pipes.
    let output_wanted = matches!(
        termination,
        None | Some(
            TerminationReason::TimedOut { .. } | TerminationReason::AgyBackgroundIdleStall { .. }
        )
    );
    if output_wanted {
        let drained_from = stdout.len();
        let _ = tokio::time::timeout(POST_REAP_DRAIN_TIMEOUT, async {
            while !stdout_eof && !stdout_truncated {
                match stdout_rx.read(&mut out_chunk).await {
                    Ok(0) | Err(_) => stdout_eof = true,
                    Ok(n) => {
                        let accepted =
                            append_capped(&mut stdout, &out_chunk[..n], MAX_CLI_STDOUT_BYTES);
                        stdout_truncated = accepted.len() < n;
                    }
                }
            }
            while !stderr_eof && !stdout_truncated && !stderr_truncated {
                match stderr_rx.read(&mut err_chunk).await {
                    Ok(0) | Err(_) => stderr_eof = true,
                    Ok(n) => {
                        let accepted =
                            append_capped(&mut stderr, &err_chunk[..n], MAX_CLI_STDERR_BYTES);
                        stderr_truncated = accepted.len() < n;
                    }
                }
            }
        })
        .await;
        // Outside the time limit: slow projection must not cost output that is ready to be read.
        feed.push_bytes(&stdout[drained_from..]).await;
        if stdout_truncated || stderr_truncated {
            termination = Some(TerminationReason::OutputLimit);
        }
    }
    feed.flush().await;

    CollectedOutput {
        meta: ChildProcessMeta {
            stdout_truncated,
            stderr_truncated,
            ..ChildProcessMeta::reclaimed(ownership, reclaimed, started_at)
        },
        stdout,
        stderr,
        termination,
        live_reasoning: feed.reasoning_summary(),
    }
}

/// Terminate and reap an owned group off the async runtime, then drop the `resources` its
/// members may still have been using. `None` means the reclamation was not confirmed.
pub(crate) async fn reclaim_child_group<R: Send + 'static>(
    mut handle: SpawnedProcessHandle,
    grace: Duration,
    resources: R,
) -> Option<ExitStatus> {
    let leader_pid = handle.ownership().pid;
    tokio::task::spawn_blocking(move || {
        let reaped = terminate_owned_group(&mut handle, grace).and_then(|_| handle.reap());
        if let Err(error) = &reaped {
            tracing::warn!(leader_pid, %error, "process group reclamation was not confirmed");
        }
        let status = reaped.ok().flatten();
        drop(handle);
        drop(resources);
        status
    })
    .await
    .unwrap_or_else(|error| {
        tracing::error!(leader_pid, %error, "process cleanup task did not return a receipt");
        None
    })
}
