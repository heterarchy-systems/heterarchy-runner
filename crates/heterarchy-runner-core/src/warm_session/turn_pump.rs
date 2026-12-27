//! Bounded stdout line pump enforcing cancellation, deadlines, output limits, and leader
//! liveness for one warm turn.

use tokio::io::AsyncReadExt as _;

use super::TurnContext;
use super::process::LiveWarmProcess;
use crate::process::{
    AgyIdleWatchdog, LEADER_POLL_INITIAL_INTERVAL, LEADER_POLL_MAX_INTERVAL, LeaderPoll, LiveFeed,
    PipeLineRead, READ_CHUNK_BYTES, TerminationReason, TurnDeadlines, append_capped,
    check_leader_exited_blocking, sleep_until_some,
};
use crate::types::{MAX_CLI_STDERR_BYTES, MAX_CLI_STDOUT_BYTES};

/// Why a warm turn stopped before its boundary event.
pub(super) enum TurnStop {
    Terminated {
        reason: TerminationReason,
        stdout_truncated: bool,
        stderr_truncated: bool,
    },
    /// The child closed a pipe or exited; carries what it did.
    ChildGone(&'static str),
}

impl TurnStop {
    pub(super) const fn terminated(reason: TerminationReason) -> Self {
        Self::Terminated {
            reason,
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    /// The prompt could not be written.
    pub(super) const CLOSED_STDIN: Self = Self::ChildGone("closed stdin");

    const STDOUT_LIMIT: Self = Self::Terminated {
        reason: TerminationReason::OutputLimit,
        stdout_truncated: true,
        stderr_truncated: false,
    };

    const STDERR_LIMIT: Self = Self::Terminated {
        reason: TerminationReason::OutputLimit,
        stdout_truncated: false,
        stderr_truncated: true,
    };
}

pub(super) struct TurnPump<'a> {
    turn: TurnContext<'a>,
    pub(super) feed: LiveFeed<'a>,
    deadlines: TurnDeadlines,
    leader_poll: LeaderPoll,
    agy_watchdog: AgyIdleWatchdog,
    stdout_bytes_seen: usize,
    stderr_eof: bool,
    err_chunk: Vec<u8>,
}

impl<'a> TurnPump<'a> {
    pub(super) fn new(proc: &LiveWarmProcess, turn: TurnContext<'a>) -> Self {
        Self {
            turn,
            feed: LiveFeed::new(proc.resources.projector_config(), turn.live_tx),
            deadlines: TurnDeadlines::new(turn.request.effective_timeout_ms()),
            leader_poll: LeaderPoll::new(LEADER_POLL_INITIAL_INTERVAL),
            agy_watchdog: AgyIdleWatchdog::for_provider(turn.request.provider),
            stdout_bytes_seen: 0,
            stderr_eof: false,
            err_chunk: vec![0_u8; READ_CHUNK_BYTES],
        }
    }

    /// Await a write to the child's stdin under the turn's cancellation and deadlines: a child that
    /// stops reading must not hold the turn.
    pub(super) async fn bound_write<T>(
        &mut self,
        write: impl Future<Output = T>,
    ) -> Result<T, TerminationReason> {
        tokio::select! {
            biased;
            () = self.turn.cancel_token.cancelled() => Err(TerminationReason::Cancelled),
            reason = self.deadlines.expired() => Err(reason),
            written = write => Ok(written),
        }
    }

    /// Write the prompt, then start the startup watchdog.
    pub(super) async fn deliver_prompt<T>(
        &mut self,
        write: impl Future<Output = T>,
    ) -> Result<T, TerminationReason> {
        let written = self.bound_write(write).await?;
        self.deadlines
            .arm_first_event(self.turn.options.timing.first_event_timeout);
        Ok(written)
    }

    pub(super) async fn next_line(
        &mut self,
        proc: &mut LiveWarmProcess,
    ) -> Result<Vec<u8>, TurnStop> {
        loop {
            let timing = self.turn.options.timing;
            let agy_idle_deadline = self.agy_watchdog.idle_deadline(timing);
            tokio::select! {
                biased;
                () = self.turn.cancel_token.cancelled() => {
                    return Err(TurnStop::terminated(TerminationReason::Cancelled));
                }
                reason = self.deadlines.expired() => return Err(TurnStop::terminated(reason)),
                () = sleep_until_some(agy_idle_deadline) => {
                    if let Some(idle_ms) = self.agy_watchdog.on_idle_deadline(timing, &mut self.feed).await {
                        return Err(TurnStop::terminated(
                            TerminationReason::AgyBackgroundIdleStall { idle_ms },
                        ));
                    }
                }
                line = proc.stdout_reader.next_line(MAX_CLI_STDOUT_BYTES) => {
                    let line = match line {
                        PipeLineRead::Line(line) => line,
                        PipeLineRead::Eof => return Err(TurnStop::ChildGone("closed stdout")),
                        PipeLineRead::LineTooLong => return Err(TurnStop::STDOUT_LIMIT),
                    };
                    self.deadlines.first_event_seen();
                    self.stdout_bytes_seen = self.stdout_bytes_seen.saturating_add(line.len() + 1);
                    if self.stdout_bytes_seen > MAX_CLI_STDOUT_BYTES {
                        return Err(TurnStop::STDOUT_LIMIT);
                    }
                    self.leader_poll.restart(LEADER_POLL_INITIAL_INTERVAL);
                    self.agy_watchdog.on_stdout_bytes(&line);
                    return Ok(line);
                }
                res = proc.stderr_rx.read(&mut self.err_chunk), if !self.stderr_eof => match res {
                    Ok(0) | Err(_) => self.stderr_eof = true,
                    Ok(n) => {
                        let accepted =
                            append_capped(&mut proc.stderr, &self.err_chunk[..n], MAX_CLI_STDERR_BYTES);
                        self.agy_watchdog.on_stderr_bytes(accepted);
                        if accepted.len() < n {
                            return Err(TurnStop::STDERR_LIMIT);
                        }
                    }
                },
                () = self.agy_watchdog.poll_tick() => {
                    self.agy_watchdog.on_poll_tick(timing, &mut self.feed).await;
                }
                () = self.leader_poll.tick() => {
                    if check_leader_exited_blocking(&proc.handle).await {
                        return Err(TurnStop::ChildGone("exited"));
                    }
                    self.leader_poll.back_off(LEADER_POLL_MAX_INTERVAL);
                }
            }
        }
    }
}
