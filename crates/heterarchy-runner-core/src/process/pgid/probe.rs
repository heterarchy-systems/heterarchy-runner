//! Bounded one-shot probe execution (`--version`, `login status`, ...).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::AsyncReadExt as _;
use tokio::net::unix::pipe;

use super::inspect::{count_live_group_members, inspect_process_leader};
use super::{
    ProcessError, exit_code_from_status, spawn_group_isolated_with_stdio, terminate_owned_group,
};
use crate::command::PromptDelivery;
use crate::process::pipes::{ChildStdioPipes, ColdChildPipes};
use crate::process::turn_watch::{LeaderPoll, append_capped};

const LEADER_POLL_INITIAL_INTERVAL: Duration = Duration::from_millis(200);
const LEADER_POLL_MAX_INTERVAL: Duration = Duration::from_millis(1_000);
const PROBE_TERMINATION_GRACE: Duration = Duration::from_millis(200);
const POST_REAP_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

struct ProbePipe {
    rx: pipe::Receiver,
    chunk: Vec<u8>,
    captured: Vec<u8>,
    max_bytes: usize,
    eof: bool,
}

impl ProbePipe {
    fn new(rx: pipe::Receiver, max_bytes: usize) -> Self {
        Self {
            rx,
            chunk: vec![0_u8; 4096],
            captured: Vec::new(),
            max_bytes,
            eof: false,
        }
    }

    /// Read one chunk, discarding what exceeds `max_bytes`. Cancel-safe.
    async fn fill(&mut self) {
        match self.rx.read(&mut self.chunk).await {
            Ok(0) | Err(_) => self.eof = true,
            Ok(n) => {
                append_capped(&mut self.captured, &self.chunk[..n], self.max_bytes);
            }
        }
    }

    async fn drain(&mut self) {
        while !self.eof {
            self.fill().await;
        }
    }
}

/// Run a bounded one-shot probe command in an isolated process group, killing
/// `-pgid` immediately if `timeout` expires.
///
/// # Errors
/// Returns [`ProcessError`] on spawn/probe failure or timeout.
pub(crate) async fn run_isolated_probe_command(
    program: PathBuf,
    args: Vec<OsString>,
    cwd: PathBuf,
    env: BTreeMap<String, OsString>,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<(i32, Vec<u8>, Vec<u8>), ProcessError> {
    let ColdChildPipes {
        stdin_stdio,
        stdout_rx,
        stdout_stdio,
        stderr_rx,
        stderr_stdio,
        ..
    } = ChildStdioPipes::allocate_for_delivery(PromptDelivery::ArgvInline)?;
    let shown = program.display().to_string();
    let mut handle = tokio::task::spawn_blocking(move || {
        spawn_group_isolated_with_stdio(
            &program,
            &args,
            &cwd,
            &env,
            [stdin_stdio, stdout_stdio, stderr_stdio],
        )
    })
    .await
    .map_err(|err| ProcessError::ProcessProbeFailed(format!("probe spawn join error: {err}")))??;

    let leader_pid = handle.ownership().pid;
    let mut stdout = ProbePipe::new(stdout_rx, max_output_bytes);
    let mut stderr = ProbePipe::new(stderr_rx, max_output_bytes);
    let finished = tokio::time::timeout(
        timeout,
        read_until_exit(&mut stdout, &mut stderr, leader_pid),
    )
    .await;

    let exit_status = tokio::task::spawn_blocking(move || {
        terminate_owned_group(&mut handle, PROBE_TERMINATION_GRACE)?;
        handle
            .reap()?
            .ok_or(ProcessError::ChildReapUnconfirmed { pid: leader_pid })
    })
    .await
    .map_err(|err| ProcessError::ProcessProbeFailed(format!("probe reap join error: {err}")))??;

    if finished.is_err() {
        return Err(ProcessError::ProcessProbeFailed(format!(
            "probe command {shown} timed out"
        )));
    }
    let _ = tokio::time::timeout(POST_REAP_DRAIN_TIMEOUT, async {
        stdout.drain().await;
        stderr.drain().await;
    })
    .await;
    Ok((
        exit_code_from_status(exit_status),
        stdout.captured,
        stderr.captured,
    ))
}

/// Read both pipes to EOF, giving up early once only descendants of an exited leader hold them.
async fn read_until_exit(stdout: &mut ProbePipe, stderr: &mut ProbePipe, leader_pid: u32) {
    let mut leader_poll = LeaderPoll::new(LEADER_POLL_INITIAL_INTERVAL);
    while !stdout.eof || !stderr.eof {
        tokio::select! {
            () = stdout.fill(), if !stdout.eof => leader_poll.restart(LEADER_POLL_INITIAL_INTERVAL),
            () = stderr.fill(), if !stderr.eof => leader_poll.restart(LEADER_POLL_INITIAL_INTERVAL),
            () = leader_poll.tick() => {
                let exited_with_descendants = tokio::task::spawn_blocking(move || {
                    matches!(inspect_process_leader(leader_pid), Ok(Some(leader)) if leader.is_zombie)
                        && count_live_group_members(leader_pid).is_ok_and(|live| live > 0)
                })
                .await
                // An inconclusive check reads on; the probe timeout still ends the wait.
                .unwrap_or(false);
                if exited_with_descendants {
                    break;
                }
                leader_poll.back_off(LEADER_POLL_MAX_INTERVAL);
            }
        }
    }
}
