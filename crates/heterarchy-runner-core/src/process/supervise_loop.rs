//! Three-phase cold child supervision loop (`spawn` -> `pump & reclaim` -> `finalize`).

mod finalize;

pub(crate) use finalize::{
    ChildProcessMeta, build_bounded_stderr_diagnostic, build_child_response,
    try_recover_agy_completed_response,
};
use finalize::{CollectedChildOutput, finalize_child_response};

use std::path::Path;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::unix::pipe;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::agy_watchdog::AgyIdleWatchdog;
use super::pgid::{
    IMMEDIATE_EXIT_START_TIME, ProcessError, SpawnedProcessHandle, check_leader_exited_blocking,
    current_system_boot_id, exit_code_from_status, spawn_group_isolated_with_stdio,
    terminate_owned_group,
};
use super::pipes::{ChildStdioPipes, ColdChildPipes, StdinPipePlan};
use super::temp_resources::PreparedLaunchPlan;
use super::{
    ChildTimingConfig, LEADER_POLL_INITIAL_INTERVAL, LEADER_POLL_MAX_INTERVAL,
    MAX_LINE_BUFFER_BYTES, ProcessLedgerSink, READ_CHUNK_BYTES, StreamOutboundEvent,
    TerminationReason, build_error_response,
};
use crate::parser::{LiveCliStreamProjector, ProjectorProviderConfig};
use crate::types::{
    CliErrorCode, CliRunRequest, CliRunResponse, CliRunStartedEvent, ExecutionDeadline,
    ExecutionStatus, MAX_CLI_STDERR_BYTES, MAX_CLI_STDOUT_BYTES, MountedMcpReceiptItem,
    ProcessReclamationOutcome,
};
use crate::warm_session::WarmLedgerEvent;

const LEADER_EOF_POLL_INITIAL_INTERVAL: Duration = Duration::from_millis(50);
const LEADER_EOF_POLL_MAX_INTERVAL: Duration = Duration::from_millis(500);

struct StdinWriterGuard {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl StdinWriterGuard {
    fn spawn(plan: StdinPipePlan) -> (Self, Option<tokio::sync::oneshot::Receiver<()>>) {
        let StdinPipePlan::Piped { mut tx, payload } = plan else {
            return (Self { handle: None }, None);
        };
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            if let Err(err) = tx.write_all(&payload).await
                && err.kind() != std::io::ErrorKind::BrokenPipe
            {
                tracing::debug!(
                    %err,
                    "child stdin write stopped before full payload delivery"
                );
            }
            let _ = tx.shutdown().await;
            drop(tx);
            let _ = done_tx.send(());
        });
        (
            Self {
                handle: Some(handle),
            },
            Some(done_rx),
        )
    }

    async fn finish(mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for StdinWriterGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

struct SpawnedChildContext {
    handle: SpawnedProcessHandle,
    boot_id: String,
    stdout_rx: pipe::Receiver,
    stderr_rx: pipe::Receiver,
    stdin_plan: StdinPipePlan,
    spawned_recorded: bool,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_spawned_child(
    request: &CliRunRequest,
    workspace_bound: bool,
    plan: &PreparedLaunchPlan,
    timing: ChildTimingConfig,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    runner_instance_id: &str,
    mounted_mcp_receipts: &[MountedMcpReceiptItem],
    ledger_sink: &ProcessLedgerSink,
    started_at: Instant,
) -> CliRunResponse {
    // Phase 1: allocate pipes, spawn isolated process group, and publish identity/started event.
    let spawned = match spawn_supervised_child(
        request,
        workspace_bound,
        plan,
        live_tx,
        runner_instance_id,
        mounted_mcp_receipts,
        ledger_sink,
        started_at,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(response) => return *response,
    };
    let spawned_recorded = spawned.spawned_recorded;

    // Phase 2: pump stdout/stderr with watchdogs, cancel/timeout, group cleanup, and EOF drain.
    let collected = pump_and_reclaim_child(
        request,
        workspace_bound,
        spawned,
        plan.projector_config(),
        timing,
        cancel_token,
        live_tx,
        started_at,
    )
    .await;

    // Phase 3: recover AGY if applicable, parse provider output, and build terminal response.
    let (agy_home_dir, agy_gemini_dir) = plan.agy_dirs();
    let response = finalize_child_response(request, collected, agy_home_dir, agy_gemini_dir);
    if spawned_recorded && response.process_reclamation != ProcessReclamationOutcome::Unconfirmed {
        ledger_sink
            .emit(WarmLedgerEvent::Drained {
                ledger_key: response.run_id.clone(),
            })
            .await;
    }
    response
}

fn map_supervised_spawn_result(
    request: &CliRunRequest,
    workspace_bound: bool,
    binary_path: &Path,
    spawn_result: Result<Result<SpawnedProcessHandle, ProcessError>, tokio::task::JoinError>,
    started_at: Instant,
) -> Result<SpawnedProcessHandle, Box<CliRunResponse>> {
    match spawn_result {
        Ok(Ok(h)) => Ok(h),
        Ok(Err(ProcessError::Io(err)))
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            Err(Box::new(build_error_response(
                request,
                workspace_bound,
                ExecutionStatus::Unavailable,
                CliErrorCode::CliNotFound,
                Some(format!("failed to spawn {}: {err}", binary_path.display())),
                started_at,
            )))
        }
        Ok(Err(err)) => {
            let mut response = build_error_response(
                request,
                workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                Some(format!("failed to spawn {}: {err}", binary_path.display())),
                started_at,
            );
            response.process_reclamation = ProcessReclamationOutcome::Unconfirmed;
            Err(Box::new(response))
        }
        Err(err) => {
            let mut response = build_error_response(
                request,
                workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                Some(format!("spawn join failure: {err}")),
                started_at,
            );
            response.process_reclamation = ProcessReclamationOutcome::Unconfirmed;
            Err(Box::new(response))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn spawn_supervised_child(
    request: &CliRunRequest,
    workspace_bound: bool,
    plan: &PreparedLaunchPlan,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    runner_instance_id: &str,
    mounted_mcp_receipts: &[MountedMcpReceiptItem],
    ledger_sink: &ProcessLedgerSink,
    started_at: Instant,
) -> Result<SpawnedChildContext, Box<CliRunResponse>> {
    let ColdChildPipes {
        stdin_plan,
        stdin_stdio,
        stdout_rx,
        stdout_stdio,
        stderr_rx,
        stderr_stdio,
    } = ChildStdioPipes::allocate_for_delivery(plan.prompt_delivery.clone()).map_err(|err| {
        Box::new(build_error_response(
            request,
            workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            Some(format!("failed to allocate child stdio pipes: {err}")),
            started_at,
        ))
    })?;

    let boot_id = current_system_boot_id().map_err(|err| {
        Box::new(build_error_response(
            request,
            workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            Some(err.to_string()),
            started_at,
        ))
    })?;

    let bin_owned = plan.binary_path.clone();
    let argv_owned = plan.argv.clone();
    let cwd_owned = plan.effective_cwd.clone();
    let env_owned = plan.child_env.clone();
    let boot_clone = boot_id.clone();

    let spawn_result = tokio::task::spawn_blocking(move || {
        spawn_group_isolated_with_stdio(
            &bin_owned,
            &argv_owned,
            &cwd_owned,
            &env_owned,
            stdin_stdio,
            stdout_stdio,
            stderr_stdio,
            boot_clone,
        )
    })
    .await;

    let handle = map_supervised_spawn_result(
        request,
        workspace_bound,
        &plan.binary_path,
        spawn_result,
        started_at,
    )?;

    let spawned_recorded = handle.ownership().start_time != IMMEDIATE_EXIT_START_TIME;
    if spawned_recorded {
        ledger_sink
            .emit(WarmLedgerEvent::Spawned {
                ledger_key: request.run_id.clone(),
                ownership: handle.ownership().clone(),
            })
            .await;
    }

    if let Some(tx) = live_tx {
        let _ = tx.try_send(StreamOutboundEvent::Started(CliRunStartedEvent {
            run_id: request.run_id.clone(),
            runner_instance_id: Some(runner_instance_id.to_owned()),
            provider: request.provider,
            model_id: request.model_id.clone(),
            effect: request.effect.clone(),
            workspace_bound,
            web_search_enabled: request.enable_web_search,
            mounted_mcp_servers: mounted_mcp_receipts.to_vec(),
        }));
    }

    Ok(SpawnedChildContext {
        handle,
        boot_id,
        stdout_rx,
        stderr_rx,
        stdin_plan,
        spawned_recorded,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn pump_and_reclaim_child(
    request: &CliRunRequest,
    workspace_bound: bool,
    spawned: SpawnedChildContext,
    projector_config: ProjectorProviderConfig,
    timing: ChildTimingConfig,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    started_at: Instant,
) -> CollectedChildOutput {
    let SpawnedChildContext {
        mut handle,
        boot_id,
        mut stdout_rx,
        mut stderr_rx,
        stdin_plan,
        ..
    } = spawned;

    let leader_pid = handle.ownership().pid;
    let group_id = handle.ownership().pgid;
    let start_time = handle.ownership().start_time.clone();

    let (stdin_writer_guard, mut prompt_delivered_rx) = StdinWriterGuard::spawn(stdin_plan);
    let mut saw_first_event = false;
    let mut first_event_sleep = if prompt_delivered_rx.is_none() {
        timing
            .first_event_timeout
            .map(|dur| Box::pin(tokio::time::sleep(dur)))
    } else {
        None
    };

    let mut stdout_buf = Vec::with_capacity(64 * 1024);
    let mut stderr_buf = Vec::new();
    let mut pending_line = Vec::new();
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let leader_exited = !handle.has_pinned_child();
    let mut termination_reason: Option<TerminationReason> = None;
    let mut agy_watchdog = AgyIdleWatchdog::for_provider(request.provider);
    let mut projector = LiveCliStreamProjector::new(projector_config);
    let mut live_seq: u64 = 0;

    let mut timeout_sleep = match request.execution_deadline() {
        ExecutionDeadline::Bounded(dur) => {
            let ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX);
            Some((ms, Box::pin(tokio::time::sleep(dur))))
        }
        ExecutionDeadline::Unbounded => None,
    };
    let mut leader_poll_backoff = LEADER_POLL_INITIAL_INTERVAL;
    let mut leader_poll_sleep = Box::pin(tokio::time::sleep(leader_poll_backoff));
    let mut eof_initial_check_done = false;

    let mut out_chunk = vec![0_u8; READ_CHUNK_BYTES];
    let mut err_chunk = vec![0_u8; READ_CHUNK_BYTES];

    loop {
        if cancel_token.is_cancelled() {
            termination_reason = Some(TerminationReason::Cancelled);
            break;
        }
        if stdout_eof && stderr_eof {
            if leader_exited {
                break;
            }
            if !eof_initial_check_done {
                eof_initial_check_done = true;
                if check_leader_exited_blocking(&mut handle).await {
                    break;
                }
                leader_poll_backoff = LEADER_EOF_POLL_INITIAL_INTERVAL;
                leader_poll_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + leader_poll_backoff);
            }
        }

        let agy_idle_deadline = agy_watchdog
            .as_ref()
            .and_then(|wd| wd.next_deadline(timing));

        tokio::select! {
            biased;
            () = cancel_token.cancelled() => {
                termination_reason = Some(TerminationReason::Cancelled);
                break;
            }
            () = async {
                if let Some(rx) = prompt_delivered_rx.as_mut() {
                    let _ = rx.await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if prompt_delivered_rx.is_some() => {
                prompt_delivered_rx = None;
                if !saw_first_event && first_event_sleep.is_none() {
                    first_event_sleep = timing
                        .first_event_timeout
                        .map(|dur| Box::pin(tokio::time::sleep(dur)));
                }
            }
            () = async {
                if let Some(sleep) = first_event_sleep.as_mut() {
                    sleep.await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if first_event_sleep.is_some() => {
                termination_reason = Some(TerminationReason::FirstEventTimedOut {
                    timeout_ms: timing
                        .first_event_timeout
                        .map_or(0, |dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)),
                });
                break;
            }
            timeout_ms = async {
                if let Some((ms, sleep)) = timeout_sleep.as_mut() {
                    sleep.await;
                    *ms
                } else {
                    std::future::pending::<u64>().await
                }
            }, if timeout_sleep.is_some() => {
                termination_reason = Some(TerminationReason::TimedOut { timeout_ms });
                break;
            }
            () = async {
                if let Some(deadline) = agy_idle_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if agy_idle_deadline.is_some() => {
                if let Some(wd) = agy_watchdog.as_mut()
                    && let Some(idle_ms) =
                        wd.on_idle_deadline(&mut projector, &mut live_seq, live_tx)
                {
                    termination_reason = Some(TerminationReason::AgyBackgroundIdleStall { idle_ms });
                    break;
                }
            }
            res = stdout_rx.read(&mut out_chunk), if !stdout_eof => {
                match res {
                    Ok(0) => {
                        stdout_eof = true;
                        flush_pending_line(&mut pending_line, &mut projector, &mut live_seq, live_tx);
                    }
                    Ok(n) => {
                        saw_first_event = true;
                        first_event_sleep = None;
                        let slice = &out_chunk[..n];
                        let remaining = MAX_CLI_STDOUT_BYTES.saturating_sub(stdout_buf.len());
                        let accepted = &slice[..n.min(remaining)];
                        stdout_buf.extend_from_slice(accepted);
                        push_live_stdout_bytes(
                            accepted,
                            &mut pending_line,
                            &mut projector,
                            &mut live_seq,
                            live_tx,
                        );
                        leader_poll_backoff = LEADER_POLL_INITIAL_INTERVAL;
                        leader_poll_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + leader_poll_backoff);
                        if let Some(wd) = agy_watchdog.as_mut() {
                            wd.on_stdout_bytes(accepted);
                        }
                        if n > remaining {
                            stdout_truncated = true;
                            termination_reason = Some(TerminationReason::OutputLimit);
                            break;
                        }
                    }
                    Err(_) => stdout_eof = true,
                }
            }
            res = stderr_rx.read(&mut err_chunk), if !stderr_eof => {
                match res {
                    Ok(0) | Err(_) => stderr_eof = true,
                    Ok(n) => {
                        let slice = &err_chunk[..n];
                        let remaining = MAX_CLI_STDERR_BYTES.saturating_sub(stderr_buf.len());
                        let accepted = &slice[..n.min(remaining)];
                        stderr_buf.extend_from_slice(accepted);
                        leader_poll_backoff = LEADER_POLL_INITIAL_INTERVAL;
                        leader_poll_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + leader_poll_backoff);
                        if let Some(wd) = agy_watchdog.as_mut() {
                            wd.on_stderr_bytes(accepted, &mut projector);
                        }
                        if n > remaining {
                            stderr_truncated = true;
                            termination_reason = Some(TerminationReason::OutputLimit);
                            break;
                        }
                    }
                }
            }
            () = async {
                if let Some(wd) = agy_watchdog.as_mut() {
                    wd.tick_poll().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if agy_watchdog.is_some() => {
                if let Some(wd) = agy_watchdog.as_mut() {
                    wd.on_poll_tick(&mut projector, &mut live_seq, live_tx);
                }
            }
            () = &mut leader_poll_sleep, if !leader_exited => {
                if check_leader_exited_blocking(&mut handle).await {
                    break;
                }
                let max_backoff = if stdout_eof && stderr_eof {
                    LEADER_EOF_POLL_MAX_INTERVAL
                } else {
                    LEADER_POLL_MAX_INTERVAL
                };
                leader_poll_backoff = leader_poll_backoff.saturating_mul(2).min(max_backoff);
                leader_poll_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + leader_poll_backoff);
            }
        }
    }

    stdin_writer_guard.finish().await;
    let (reclamation_confirmed, reap_status) =
        reclaim_child_group(handle, leader_pid, group_id, timing.termination_grace).await;

    let should_drain_pipes = matches!(
        termination_reason,
        None | Some(
            TerminationReason::TimedOut { .. } | TerminationReason::AgyBackgroundIdleStall { .. }
        )
    );
    if should_drain_pipes && (!stdout_eof || !stderr_eof) {
        let drain_result = tokio::time::timeout(Duration::from_millis(250), async {
            while !stdout_eof {
                match stdout_rx.read(&mut out_chunk).await {
                    Ok(0) | Err(_) => {
                        stdout_eof = true;
                        flush_pending_line(
                            &mut pending_line,
                            &mut projector,
                            &mut live_seq,
                            live_tx,
                        );
                    }
                    Ok(n) => {
                        let slice = &out_chunk[..n];
                        let remaining = MAX_CLI_STDOUT_BYTES.saturating_sub(stdout_buf.len());
                        let accepted = &slice[..n.min(remaining)];
                        stdout_buf.extend_from_slice(accepted);
                        push_live_stdout_bytes(
                            accepted,
                            &mut pending_line,
                            &mut projector,
                            &mut live_seq,
                            live_tx,
                        );
                        if n > remaining {
                            stdout_truncated = true;
                            return Some(TerminationReason::OutputLimit);
                        }
                    }
                }
            }
            while !stderr_eof {
                match stderr_rx.read(&mut err_chunk).await {
                    Ok(0) | Err(_) => stderr_eof = true,
                    Ok(n) => {
                        let remaining = MAX_CLI_STDERR_BYTES.saturating_sub(stderr_buf.len());
                        stderr_buf.extend_from_slice(&err_chunk[..n.min(remaining)]);
                        if n > remaining {
                            stderr_truncated = true;
                            return Some(TerminationReason::OutputLimit);
                        }
                    }
                }
            }
            None
        })
        .await;
        if let Ok(Some(limit_reason)) = drain_result {
            termination_reason = Some(limit_reason);
        }
    }
    flush_pending_line(&mut pending_line, &mut projector, &mut live_seq, live_tx);

    CollectedChildOutput {
        proc_meta: ChildProcessMeta {
            workspace_bound,
            exit_code: reap_status.map(exit_code_from_status),
            pid: leader_pid,
            pgid: group_id,
            boot_id,
            start_time,
            reclamation: if reclamation_confirmed {
                ProcessReclamationOutcome::Reaped
            } else {
                ProcessReclamationOutcome::Unconfirmed
            },
            stdout_truncated,
            stderr_truncated,
            latency_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
        },
        stdout_buf,
        stderr_buf,
        termination_reason,
        projector_reasoning: projector.current_reasoning_summary(),
    }
}

async fn reclaim_child_group(
    mut handle: SpawnedProcessHandle,
    leader_pid: u32,
    group_id: u32,
    grace: Duration,
) -> (bool, Option<std::process::ExitStatus>) {
    let cleanup_result = tokio::task::spawn_blocking(move || {
        let termination = terminate_owned_group(&mut handle, grace);
        if let Err(error) = &termination {
            tracing::warn!(
                pid = leader_pid,
                pgid = group_id,
                %error,
                "process group reclamation was not confirmed"
            );
        }
        let status = if termination.is_ok() {
            match handle.reap() {
                Ok(status) => status,
                Err(error) => {
                    tracing::warn!(
                        pid = leader_pid,
                        pgid = group_id,
                        %error,
                        "process leader reaping was not confirmed"
                    );
                    None
                }
            }
        } else {
            None
        };
        let confirmed = termination.is_ok() && status.is_some();
        drop(handle);
        (confirmed, status)
    })
    .await;
    match cleanup_result {
        Ok(result) => result,
        Err(error) => {
            tracing::error!(
                pid = leader_pid,
                pgid = group_id,
                %error,
                "process cleanup task did not return a receipt"
            );
            (false, None)
        }
    }
}

fn push_live_stdout_bytes(
    mut bytes: &[u8],
    pending_line: &mut Vec<u8>,
    projector: &mut LiveCliStreamProjector,
    live_seq: &mut u64,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
) {
    while !bytes.is_empty() {
        if let Some(newline_pos) = bytes.iter().position(|b| *b == b'\n') {
            let segment = &bytes[..newline_pos];
            if pending_line.len().saturating_add(segment.len()) <= MAX_LINE_BUFFER_BYTES {
                pending_line.extend_from_slice(segment);
                flush_pending_line(pending_line, projector, live_seq, live_tx);
            } else {
                pending_line.clear();
            }
            bytes = &bytes[newline_pos + 1..];
        } else {
            if pending_line.len().saturating_add(bytes.len()) <= MAX_LINE_BUFFER_BYTES {
                pending_line.extend_from_slice(bytes);
            } else {
                pending_line.clear();
            }
            break;
        }
    }
}

fn flush_pending_line(
    pending_line: &mut Vec<u8>,
    projector: &mut LiveCliStreamProjector,
    live_seq: &mut u64,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
) {
    if pending_line.is_empty() {
        return;
    }
    for evt in projector.project_line_events(pending_line, live_seq) {
        if let Some(tx) = live_tx {
            let _ = tx.try_send(StreamOutboundEvent::Live(evt));
        }
    }
    pending_line.clear();
}
