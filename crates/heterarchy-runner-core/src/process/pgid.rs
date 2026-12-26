//! Isolated Unix process-group ownership and `/bin/kill` `-pgid` reclamation.

mod inspect;
mod probe;

pub use inspect::current_system_boot_id;
pub(crate) use probe::run_isolated_probe_command;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use thiserror::Error;

use inspect::{count_live_group_members, inspect_process_leader};

const KILL_BINARY: &str = "/bin/kill";
/// Recorded start time of a leader that exited before `ps` could observe it.
pub(crate) const IMMEDIATE_EXIT_START_TIME: &str = "exited-immediately";
const GROUP_POLL_INTERVAL: Duration = Duration::from_millis(10);
const POST_SIGKILL_REAP_TIMEOUT: Duration = Duration::from_millis(500);

/// Typed OS-level process supervision errors.
#[derive(Debug, Error)]
pub enum ProcessError {
    #[error("OS boot identifier is unavailable: {0}")]
    BootIdUnavailable(String),
    #[error(
        "spawned process {pid} did not isolate into its own process group (pgid={observed_pgid})"
    )]
    ProcessGroupNotIsolated { pid: u32, observed_pgid: u32 },
    #[error("process table probe failed: {0}")]
    ProcessProbeFailed(String),
    #[error("malformed /bin/ps output row: {0}")]
    ProcessProbeParse(String),
    #[error(
        "process ownership mismatch for pid {pid}: expected pgid={expected_pgid} start_time={expected_start_time:?}, observed pgid={observed_pgid} start_time={observed_start_time:?}"
    )]
    OwnershipMismatch {
        pid: u32,
        expected_pgid: u32,
        observed_pgid: u32,
        expected_start_time: String,
        observed_start_time: String,
    },
    #[error("failed to signal process group -{pgid} with {signal}: {detail}")]
    KillCommandFailed {
        pgid: u32,
        signal: String,
        detail: String,
    },
    #[error("process group -{pgid} still has {remaining_live} live member(s) after SIGKILL")]
    GroupTerminationUnconfirmed { pgid: u32, remaining_live: usize },
    #[error("process {pid} no longer has a retained child pin")]
    ChildPinMissing { pid: u32 },
    #[error("host boot identifier changed while supervising process {pid}")]
    BootIdMismatch {
        pid: u32,
        expected: String,
        observed: String,
    },
    #[error("process {pid} leader could not be reaped after group cleanup")]
    ChildReapUnconfirmed { pid: u32 },
    #[error("process group -{pgid} has not been confirmed drained before leader reaping")]
    GroupNotDrained { pgid: u32 },
    #[error("process I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Verified OS process-group ownership tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessOwnershipIdentity {
    pub pid: u32,
    pub pgid: u32,
    pub boot_id: String,
    pub start_time: String,
}

/// Outcome of terminating an owned process group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminationDisposition {
    GroupAlreadyDrained,
    TerminatedAfterTerm,
    TerminatedAfterKill,
}

/// Outcome of a boot-time orphan process-group reclamation attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrphanSweepDisposition {
    /// Ownership invariants (`boot_id`, `pid == pgid`, `start_time`) did not match.
    SkippedNotOwned,
    /// Leader process is no longer present; skipped fail-closed without signalling `-pgid`.
    SkippedAlreadyAbsent,
    /// Verified orphan group was signalled and drained cleanly.
    Swept(TerminationDisposition),
}

/// Live handle pinning an isolated OS leader `Child` until group cleanup completes.
///
/// The unreaped leader keeps its pid, so `-pgid` cannot be reused while this handle signals it.
#[derive(Debug)]
pub struct SpawnedProcessHandle {
    ownership: ProcessOwnershipIdentity,
    child: Option<Child>,
    termination_attempted: bool,
    group_drained: bool,
}

impl SpawnedProcessHandle {
    #[must_use]
    pub const fn ownership(&self) -> &ProcessOwnershipIdentity {
        &self.ownership
    }

    /// Reap the retained leader [`Child`] after `-pgid` cleanup has finished.
    ///
    /// # Errors
    /// Returns [`ProcessError::Io`] or [`ProcessError::GroupNotDrained`].
    pub fn reap(&mut self) -> Result<Option<ExitStatus>, ProcessError> {
        if !self.group_drained {
            return Err(ProcessError::GroupNotDrained {
                pgid: self.ownership.pgid,
            });
        }
        let status = self.child.take().map(|mut child| child.wait());
        Ok(status.transpose()?)
    }
}

impl Drop for SpawnedProcessHandle {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        // Does not wait, so the leader is killed before the caller drops the files it runs on. In
        // the queued case below, other group members may outlive those files until the job runs.
        let _ = child.kill();
        let last_resort = LastResortKill {
            ownership: self.ownership.clone(),
            child,
        };
        // A termination attempt blocks, so its caller is already off the async runtime.
        if self.termination_attempted {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            // Detached on purpose: a dropped future has nobody left to await this. It is one bounded
            // job per handle, and a runtime that shuts down first drops the job, which runs it.
            drop(runtime.spawn_blocking(move || drop(last_resort)));
        }
    }
}

/// Kills the rest of an abandoned group when dropped. Blocks for up to [`POST_SIGKILL_REAP_TIMEOUT`].
struct LastResortKill {
    ownership: ProcessOwnershipIdentity,
    child: Child,
}

impl Drop for LastResortKill {
    fn drop(&mut self) {
        let pgid = self.ownership.pgid;
        let group_drained = verify_leader(&self.ownership)
            .and_then(|()| send_group_signal(pgid, "KILL"))
            .and_then(|()| wait_for_group_drain(pgid, POST_SIGKILL_REAP_TIMEOUT));
        if matches!(group_drained, Ok(true)) {
            let _ = self.child.wait();
        } else {
            // Left unreaped, so the pid stays taken while group members may live.
            tracing::warn!(
                pgid,
                ?group_drained,
                "abandoned process group was not confirmed drained"
            );
        }
    }
}

/// Spawn an executable in an isolated process group (`pgid == pid`) with
/// explicit `[stdin, stdout, stderr]` descriptors.
///
/// # Errors
/// Returns [`ProcessError`] if spawning fails, `pgid != pid`, or `/bin/ps` fails.
pub fn spawn_group_isolated_with_stdio(
    executable: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &BTreeMap<String, OsString>,
    [stdin, stdout, stderr]: [Stdio; 3],
) -> Result<SpawnedProcessHandle, ProcessError> {
    let boot_id = current_system_boot_id()?;
    let mut child = Command::new(executable)
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .envs(env)
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr)
        .process_group(0)
        .spawn()?;
    let pid = child.id();
    match observe_isolated_leader(pid) {
        Ok(start_time) => Ok(SpawnedProcessHandle {
            ownership: ProcessOwnershipIdentity {
                pid,
                pgid: pid,
                boot_id,
                start_time,
            },
            child: Some(child),
            termination_attempted: false,
            group_drained: false,
        }),
        Err(err) => {
            // Left unreaped: the group is not proven drained, so its pid must stay taken.
            let _ = child.kill();
            Err(err)
        }
    }
}

fn observe_isolated_leader(pid: u32) -> Result<String, ProcessError> {
    let Some(leader) = inspect_process_leader(pid)? else {
        // Only a readable process table proves the leader is gone rather than hidden.
        count_live_group_members(pid)?;
        return Ok(IMMEDIATE_EXIT_START_TIME.to_owned());
    };
    if leader.pgid != pid {
        return Err(ProcessError::ProcessGroupNotIsolated {
            pid,
            observed_pgid: leader.pgid,
        });
    }
    Ok(leader.start_time)
}

/// Terminate an owned process group (`SIGTERM` -> `grace_period` -> `SIGKILL`)
/// while `handle` retains a pinned [`Child`] and positively matches `boot_id`
/// and leader `(pid, pgid, start_time)`.
///
/// # Errors
/// Returns [`ProcessError::OwnershipMismatch`] or kill/probe errors.
pub fn terminate_owned_group(
    handle: &mut SpawnedProcessHandle,
    grace_period: Duration,
) -> Result<TerminationDisposition, ProcessError> {
    handle.termination_attempted = true;
    if handle.child.is_none() {
        return Err(ProcessError::ChildPinMissing {
            pid: handle.ownership.pid,
        });
    }
    verify_leader(&handle.ownership)?;
    let disposition = signal_and_drain_process_group(handle.ownership.pgid, grace_period)?;
    handle.group_drained = true;
    Ok(disposition)
}

/// Check that the pid still belongs to the recorded leader or, when it is gone, to nobody.
fn verify_leader(ownership: &ProcessOwnershipIdentity) -> Result<(), ProcessError> {
    let current_boot = current_system_boot_id()?;
    if current_boot != ownership.boot_id {
        return Err(ProcessError::BootIdMismatch {
            pid: ownership.pid,
            expected: ownership.boot_id.clone(),
            observed: current_boot,
        });
    }
    match inspect_process_leader(ownership.pid)? {
        Some(observed) if !observed.matches(ownership) => Err(ProcessError::OwnershipMismatch {
            pid: ownership.pid,
            expected_pgid: ownership.pgid,
            observed_pgid: observed.pgid,
            expected_start_time: ownership.start_time.clone(),
            observed_start_time: observed.start_time,
        }),
        _ => Ok(()),
    }
}

/// Safely sweep an orphaned `-pgid` recorded by a crashed Runner instance.
///
/// # Errors
/// Returns [`ProcessError`] if process-table inspection or group termination fails.
pub fn sweep_orphaned_process_group(
    ownership: &ProcessOwnershipIdentity,
    grace_period: Duration,
) -> Result<OrphanSweepDisposition, ProcessError> {
    if ownership.pid == 0
        || ownership.pid != ownership.pgid
        || ownership.pid == std::process::id()
        || ownership.start_time.trim().is_empty()
        || ownership.start_time == IMMEDIATE_EXIT_START_TIME
        || ownership.boot_id != current_system_boot_id()?
    {
        return Ok(OrphanSweepDisposition::SkippedNotOwned);
    }
    match inspect_process_leader(ownership.pid)? {
        None => Ok(OrphanSweepDisposition::SkippedAlreadyAbsent),
        Some(observed) if !observed.matches(ownership) => {
            Ok(OrphanSweepDisposition::SkippedNotOwned)
        }
        Some(_) => signal_and_drain_process_group(ownership.pgid, grace_period)
            .map(OrphanSweepDisposition::Swept),
    }
}

fn signal_and_drain_process_group(
    pgid: u32,
    grace_period: Duration,
) -> Result<TerminationDisposition, ProcessError> {
    if count_live_group_members(pgid)? == 0 {
        return Ok(TerminationDisposition::GroupAlreadyDrained);
    }

    send_group_signal(pgid, "TERM")?;
    if wait_for_group_drain(pgid, grace_period)? {
        return Ok(TerminationDisposition::TerminatedAfterTerm);
    }

    send_group_signal(pgid, "KILL")?;
    if wait_for_group_drain(pgid, POST_SIGKILL_REAP_TIMEOUT)? {
        return Ok(TerminationDisposition::TerminatedAfterKill);
    }

    let remaining = count_live_group_members(pgid)?;
    if remaining == 0 {
        return Ok(TerminationDisposition::TerminatedAfterKill);
    }
    Err(ProcessError::GroupTerminationUnconfirmed {
        pgid,
        remaining_live: remaining,
    })
}

fn send_group_signal(pgid: u32, signal_name: &str) -> Result<(), ProcessError> {
    let target = format!("-{pgid}");
    let output = Command::new(KILL_BINARY)
        .args(["-s", signal_name, "--", &target])
        .stdin(Stdio::null())
        .output()
        .map_err(|err| ProcessError::KillCommandFailed {
            pgid,
            signal: signal_name.to_owned(),
            detail: err.to_string(),
        })?;
    if output.status.success() || count_live_group_members(pgid)? == 0 {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    Err(ProcessError::KillCommandFailed {
        pgid,
        signal: signal_name.to_owned(),
        detail: if stderr.is_empty() {
            format!("exit status {}", output.status)
        } else {
            stderr
        },
    })
}

fn wait_for_group_drain(pgid: u32, timeout: Duration) -> Result<bool, ProcessError> {
    let deadline = Instant::now() + timeout;
    loop {
        if count_live_group_members(pgid)? == 0 {
            return Ok(true);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        thread::sleep(remaining.min(GROUP_POLL_INTERVAL));
    }
}

#[must_use]
pub(crate) fn exit_code_from_status(status: ExitStatus) -> i32 {
    status.code().unwrap_or_else(|| {
        status
            .signal()
            .map_or(-1, |sig| 128_i32.saturating_add(sig))
    })
}

/// Return whether the leader exited or its pid no longer belongs to it. A failed probe is
/// inconclusive and reads as still running.
pub(crate) async fn check_leader_exited_blocking(handle: &SpawnedProcessHandle) -> bool {
    if handle.child.is_none() {
        return true;
    }
    let ownership = handle.ownership.clone();
    tokio::task::spawn_blocking(move || {
        if current_system_boot_id()? != ownership.boot_id {
            return Ok(true);
        }
        let leader = inspect_process_leader(ownership.pid)?;
        Ok::<_, ProcessError>(
            leader.is_none_or(|leader| leader.is_zombie || !leader.matches(&ownership)),
        )
    })
    .await
    .is_ok_and(|probe| probe.unwrap_or(false))
}
