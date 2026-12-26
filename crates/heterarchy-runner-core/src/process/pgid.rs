//! Isolated Unix process-group ownership, `/bin/ps` inspection, `/bin/kill`
//! `-pgid` reclamation, boot ID caching, and bounded probe execution.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::io::AsyncReadExt as _;
use tokio::net::unix::pipe;

use super::pipes::ChildStdioPipes;

const PS_BINARY: &str = "/bin/ps";
const KILL_BINARY: &str = "/bin/kill";
const MACOS_SYSCTL_BINARY: &str = "/usr/sbin/sysctl";
const LINUX_BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
pub(crate) const IMMEDIATE_EXIT_START_TIME: &str = "exited-immediately";
const GROUP_POLL_INTERVAL: Duration = Duration::from_millis(10);
const PROBE_LEADER_POLL_INITIAL_INTERVAL: Duration = Duration::from_millis(200);
const PROBE_LEADER_POLL_MAX_INTERVAL: Duration = Duration::from_millis(1_000);
const UNCONFIRMED_SPAWN_TERM_GRACE: Duration = Duration::from_millis(50);
const POST_SIGKILL_REAP_TIMEOUT: Duration = Duration::from_millis(500);

static CACHED_BOOT_ID: OnceLock<String> = OnceLock::new();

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
#[derive(Debug)]
pub struct SpawnedProcessHandle {
    ownership: ProcessOwnershipIdentity,
    child: Option<Child>,
    pub(super) trusted_pin: bool,
    group_drained: bool,
}

impl SpawnedProcessHandle {
    #[must_use]
    pub const fn ownership(&self) -> &ProcessOwnershipIdentity {
        &self.ownership
    }

    #[must_use]
    pub(crate) fn has_pinned_child(&self) -> bool {
        self.trusted_pin
            && self
                .child
                .as_ref()
                .is_some_and(|child| child.id() == self.ownership.pid)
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
        self.trusted_pin = false;
        let Some(mut child) = self.child.take() else {
            return Ok(None);
        };
        let status = child.wait()?;
        Ok(Some(status))
    }
}

impl Drop for SpawnedProcessHandle {
    fn drop(&mut self) {
        let was_pinned = self.trusted_pin;
        let ownership_verified = was_pinned && verify_owned_process_group(self).is_ok();
        self.trusted_pin = false;
        let Some(mut child) = self.child.take() else {
            return;
        };
        let group_drained = ownership_verified
            && send_group_signal(self.ownership.pgid, "KILL").is_ok()
            && wait_for_group_drain(self.ownership.pgid, POST_SIGKILL_REAP_TIMEOUT)
                .unwrap_or(false);

        if group_drained {
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
            }
            let _ = child.wait();
        } else {
            let _ = child.kill();
        }
    }
}

struct UnconfirmedSpawnGuard {
    child: Option<Child>,
    leader_pid: u32,
    signal_isolated_group: bool,
}

impl UnconfirmedSpawnGuard {
    const fn new(child: Child, leader_pid: u32) -> Self {
        Self {
            child: Some(child),
            leader_pid,
            signal_isolated_group: false,
        }
    }

    fn into_pinned_child(mut self) -> Option<Child> {
        self.signal_isolated_group = false;
        self.child.take()
    }
}

impl Drop for UnconfirmedSpawnGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let group_drained = if self.signal_isolated_group {
            let _ = send_group_signal(self.leader_pid, "TERM");
            if wait_for_group_drain(self.leader_pid, UNCONFIRMED_SPAWN_TERM_GRACE).unwrap_or(false)
            {
                true
            } else {
                let _ = send_group_signal(self.leader_pid, "KILL");
                wait_for_group_drain(self.leader_pid, POST_SIGKILL_REAP_TIMEOUT).unwrap_or(false)
            }
        } else {
            false
        };
        let _ = child.kill();
        if group_drained {
            let _ = child.wait();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedProcessLeader {
    pid: u32,
    pgid: u32,
    is_zombie: bool,
    start_time: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcessGroupSnapshot {
    live_pids: Vec<u32>,
    zombie_pids: Vec<u32>,
}

/// Observe and cache the OS kernel boot identifier.
///
/// # Errors
/// Returns [`ProcessError::BootIdUnavailable`] if the OS probe fails or is empty.
pub fn current_system_boot_id() -> Result<String, ProcessError> {
    if let Some(cached) = CACHED_BOOT_ID.get() {
        return Ok(cached.clone());
    }
    let observed = probe_system_boot_id()?;
    Ok(CACHED_BOOT_ID.get_or_init(|| observed).clone())
}

fn probe_system_boot_id() -> Result<String, ProcessError> {
    if cfg!(target_os = "macos") {
        if let Ok(uuid) = run_sysctl("kern.bootsessionuuid") {
            return Ok(uuid);
        }
        return run_sysctl("kern.boottime");
    }

    if cfg!(target_os = "linux") {
        let raw = fs::read_to_string(Path::new(LINUX_BOOT_ID_PATH)).map_err(|err| {
            ProcessError::BootIdUnavailable(format!("failed to read {LINUX_BOOT_ID_PATH}: {err}"))
        })?;
        let boot_id = raw.trim().to_owned();
        if boot_id.is_empty() {
            return Err(ProcessError::BootIdUnavailable(format!(
                "{LINUX_BOOT_ID_PATH} is empty"
            )));
        }
        return Ok(boot_id);
    }

    Err(ProcessError::BootIdUnavailable(
        "unsupported operating system for boot_id probe".to_owned(),
    ))
}

fn run_sysctl(key: &str) -> Result<String, ProcessError> {
    let output = Command::new(MACOS_SYSCTL_BINARY)
        .args(["-n", key])
        .stdin(Stdio::null())
        .output()
        .map_err(|err| {
            ProcessError::BootIdUnavailable(format!(
                "failed to execute {MACOS_SYSCTL_BINARY}: {err}"
            ))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ProcessError::BootIdUnavailable(format!(
            "{MACOS_SYSCTL_BINARY} -n {key} exited with {}: {}",
            output.status,
            stderr.trim()
        )));
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if value.is_empty() {
        return Err(ProcessError::BootIdUnavailable(format!(
            "{key} returned empty output"
        )));
    }
    Ok(value)
}

/// Spawn an executable in an isolated process group (`pgid == pid`) with
/// explicit `stdin`, `stdout`, and `stderr` descriptors.
///
/// # Errors
/// Returns [`ProcessError`] if spawning fails, `pgid != pid`, or `/bin/ps` fails.
#[allow(clippy::too_many_arguments)]
pub fn spawn_group_isolated_with_stdio(
    executable: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &BTreeMap<String, OsString>,
    stdin_stdio: Stdio,
    stdout_stdio: Stdio,
    stderr_stdio: Stdio,
    boot_id: String,
) -> Result<SpawnedProcessHandle, ProcessError> {
    let mut command = Command::new(executable);
    command
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .envs(env)
        .stdin(stdin_stdio)
        .stdout(stdout_stdio)
        .stderr(stderr_stdio)
        .process_group(0);

    let child = command.spawn()?;
    let leader_pid = child.id();
    let mut guard = UnconfirmedSpawnGuard::new(child, leader_pid);

    if let Some(leader) = inspect_process_leader(leader_pid)? {
        if leader.pgid != leader_pid {
            return Err(ProcessError::ProcessGroupNotIsolated {
                pid: leader_pid,
                observed_pgid: leader.pgid,
            });
        }
        let ownership = ProcessOwnershipIdentity {
            pid: leader_pid,
            pgid: leader.pgid,
            boot_id,
            start_time: leader.start_time,
        };
        guard.signal_isolated_group = true;
        let pinned_child = guard.into_pinned_child().ok_or_else(|| {
            ProcessError::ProcessProbeFailed("spawn guard lost child handle".to_owned())
        })?;
        return Ok(SpawnedProcessHandle {
            ownership,
            child: Some(pinned_child),
            trusted_pin: true,
            group_drained: false,
        });
    }

    let _ = inspect_process_group(leader_pid)?;
    guard.signal_isolated_group = true;
    let pinned_child = guard.into_pinned_child().ok_or_else(|| {
        ProcessError::ProcessProbeFailed("spawn guard lost child handle".to_owned())
    })?;
    Ok(SpawnedProcessHandle {
        ownership: ProcessOwnershipIdentity {
            pid: leader_pid,
            pgid: leader_pid,
            boot_id,
            start_time: IMMEDIATE_EXIT_START_TIME.to_owned(),
        },
        child: Some(pinned_child),
        trusted_pin: true,
        group_drained: false,
    })
}

#[cfg(test)]
pub(super) fn poll_leader_exited(handle: &mut SpawnedProcessHandle) -> Result<bool, ProcessError> {
    if !handle.has_pinned_child() {
        return Ok(true);
    }
    let ownership = &handle.ownership;
    let current_boot = current_system_boot_id()?;
    if current_boot != ownership.boot_id {
        return Err(ProcessError::OwnershipMismatch {
            pid: ownership.pid,
            expected_pgid: ownership.pgid,
            observed_pgid: 0,
            expected_start_time: ownership.start_time.clone(),
            observed_start_time: format!("boot_id={current_boot}"),
        });
    }
    let Some(observed) = inspect_process_leader(ownership.pid)? else {
        return Ok(true);
    };
    if observed.pid != ownership.pid
        || observed.pgid != ownership.pgid
        || (ownership.start_time != IMMEDIATE_EXIT_START_TIME
            && observed.start_time != ownership.start_time)
    {
        return Err(ProcessError::OwnershipMismatch {
            pid: ownership.pid,
            expected_pgid: ownership.pgid,
            observed_pgid: observed.pgid,
            expected_start_time: ownership.start_time.clone(),
            observed_start_time: observed.start_time,
        });
    }
    Ok(observed.is_zombie)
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
    verify_owned_process_group(handle)?;
    let disposition = signal_and_drain_process_group(handle.ownership.pgid, grace_period)?;
    handle.group_drained = true;
    Ok(disposition)
}

fn verify_owned_process_group(handle: &SpawnedProcessHandle) -> Result<(), ProcessError> {
    if !handle.has_pinned_child() {
        return Err(ProcessError::ChildPinMissing {
            pid: handle.ownership.pid,
        });
    }
    let ownership = &handle.ownership;
    let current_boot = current_system_boot_id()?;
    if current_boot != ownership.boot_id {
        return Err(ProcessError::BootIdMismatch {
            pid: ownership.pid,
            expected: ownership.boot_id.clone(),
            observed: current_boot,
        });
    }
    if let Some(observed) = inspect_process_leader(ownership.pid)? {
        let start_time_mismatch = ownership.start_time != IMMEDIATE_EXIT_START_TIME
            && observed.start_time != ownership.start_time;
        if observed.pid != ownership.pid || observed.pgid != ownership.pgid || start_time_mismatch {
            return Err(ProcessError::OwnershipMismatch {
                pid: ownership.pid,
                expected_pgid: ownership.pgid,
                observed_pgid: observed.pgid,
                expected_start_time: ownership.start_time.clone(),
                observed_start_time: observed.start_time,
            });
        }
    }
    Ok(())
}

/// Observe the current OS ownership identity `(pid, pgid, boot_id, start_time)`.
///
/// # Errors
/// Returns [`ProcessError`] if boot ID or process-table inspection fails.
pub fn inspect_process_ownership(
    pid: u32,
) -> Result<Option<ProcessOwnershipIdentity>, ProcessError> {
    if pid == 0 {
        return Ok(None);
    }
    let boot_id = current_system_boot_id()?;
    let Some(observed) = inspect_process_leader(pid)? else {
        return Ok(None);
    };
    Ok(Some(ProcessOwnershipIdentity {
        pid: observed.pid,
        pgid: observed.pgid,
        boot_id,
        start_time: observed.start_time,
    }))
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
        || ownership.pgid == 0
        || ownership.pid != ownership.pgid
        || ownership.pid == std::process::id()
        || ownership.start_time.trim().is_empty()
        || ownership.start_time == IMMEDIATE_EXIT_START_TIME
    {
        return Ok(OrphanSweepDisposition::SkippedNotOwned);
    }
    let current_boot = current_system_boot_id()?;
    if ownership.boot_id != current_boot {
        return Ok(OrphanSweepDisposition::SkippedNotOwned);
    }
    let Some(observed) = inspect_process_leader(ownership.pid)? else {
        return Ok(OrphanSweepDisposition::SkippedAlreadyAbsent);
    };
    if observed.pid != ownership.pid
        || observed.pgid != ownership.pgid
        || observed.start_time != ownership.start_time
    {
        return Ok(OrphanSweepDisposition::SkippedNotOwned);
    }
    let disposition = signal_and_drain_process_group(ownership.pgid, grace_period)?;
    Ok(OrphanSweepDisposition::Swept(disposition))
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
    let super::pipes::ColdChildPipes {
        stdin_stdio,
        mut stdout_rx,
        stdout_stdio,
        mut stderr_rx,
        stderr_stdio,
        ..
    } = ChildStdioPipes::allocate_for_delivery(crate::command::PromptDelivery::ArgvInline)?;
    let boot_id = current_system_boot_id()?;

    let prog_clone = program.clone();
    let mut handle = tokio::task::spawn_blocking(move || {
        spawn_group_isolated_with_stdio(
            &prog_clone,
            &args,
            &cwd,
            &env,
            stdin_stdio,
            stdout_stdio,
            stderr_stdio,
            boot_id,
        )
    })
    .await
    .map_err(|err| ProcessError::ProcessProbeFailed(format!("probe spawn join error: {err}")))??;

    let group_id = handle.ownership().pgid;
    let leader_pid = handle.ownership().pid;
    let timed = tokio::time::timeout(
        timeout,
        read_probe_pipes(
            &mut stdout_rx,
            &mut stderr_rx,
            leader_pid,
            group_id,
            max_output_bytes,
        ),
    )
    .await;

    let grace = Duration::from_millis(200);
    let exit_status = tokio::task::spawn_blocking(move || {
        terminate_owned_group(&mut handle, grace)?;
        handle
            .reap()?
            .ok_or(ProcessError::ChildReapUnconfirmed { pid: leader_pid })
    })
    .await
    .map_err(|err| ProcessError::ProcessProbeFailed(format!("probe reap join error: {err}")))??;

    let Ok((mut out_buf, mut err_buf, out_eof, err_eof)) = timed else {
        return Err(ProcessError::ProcessProbeFailed(format!(
            "probe command {} timed out",
            program.display()
        )));
    };
    if !out_eof || !err_eof {
        let _ = tokio::time::timeout(Duration::from_millis(250), async {
            if !out_eof {
                drain_pipe_until_eof(&mut stdout_rx, &mut out_buf, max_output_bytes).await;
            }
            if !err_eof {
                drain_pipe_until_eof(&mut stderr_rx, &mut err_buf, max_output_bytes).await;
            }
        })
        .await;
    }
    let code = exit_code_from_status(exit_status);
    Ok((code, out_buf, err_buf))
}

fn append_bounded_bytes(buf: &mut Vec<u8>, chunk: &[u8], max_output_bytes: usize) {
    let rem = max_output_bytes.saturating_sub(buf.len());
    buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
}

async fn drain_pipe_until_eof(rx: &mut pipe::Receiver, buf: &mut Vec<u8>, max_output_bytes: usize) {
    let mut chunk = vec![0_u8; 4096];
    loop {
        match rx.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => append_bounded_bytes(buf, &chunk[..n], max_output_bytes),
        }
    }
}

async fn read_probe_pipes(
    stdout_rx: &mut pipe::Receiver,
    stderr_rx: &mut pipe::Receiver,
    leader_pid: u32,
    group_id: u32,
    max_output_bytes: usize,
) -> (Vec<u8>, Vec<u8>, bool, bool) {
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out_chunk = vec![0_u8; 4096];
    let mut err_chunk = vec![0_u8; 4096];
    let mut out_eof = false;
    let mut err_eof = false;
    let mut poll_backoff = PROBE_LEADER_POLL_INITIAL_INTERVAL;
    let mut leader_poll = Box::pin(tokio::time::sleep(poll_backoff));

    while !out_eof || !err_eof {
        tokio::select! {
            res = stdout_rx.read(&mut out_chunk), if !out_eof => {
                match res {
                    Ok(0) | Err(_) => out_eof = true,
                    Ok(n) => {
                        append_bounded_bytes(&mut out_buf, &out_chunk[..n], max_output_bytes);
                        poll_backoff = PROBE_LEADER_POLL_INITIAL_INTERVAL;
                        leader_poll
                            .as_mut()
                            .reset(tokio::time::Instant::now() + poll_backoff);
                    }
                }
            }
            res = stderr_rx.read(&mut err_chunk), if !err_eof => {
                match res {
                    Ok(0) | Err(_) => err_eof = true,
                    Ok(n) => {
                        append_bounded_bytes(&mut err_buf, &err_chunk[..n], max_output_bytes);
                        poll_backoff = PROBE_LEADER_POLL_INITIAL_INTERVAL;
                        leader_poll
                            .as_mut()
                            .reset(tokio::time::Instant::now() + poll_backoff);
                    }
                }
            }
            () = &mut leader_poll => {
                let exited_with_descendants = tokio::task::spawn_blocking(move || {
                    matches!(inspect_process_leader(leader_pid), Ok(Some(obs)) if obs.is_zombie)
                        && has_non_zombie_group_members(group_id).unwrap_or(false)
                })
                .await
                .unwrap_or(false);
                if exited_with_descendants {
                    break;
                }
                poll_backoff = (poll_backoff.saturating_mul(2)).min(PROBE_LEADER_POLL_MAX_INTERVAL);
                leader_poll
                    .as_mut()
                    .reset(tokio::time::Instant::now() + poll_backoff);
            }
        }
    }
    (out_buf, err_buf, out_eof, err_eof)
}

fn inspect_process_leader(pid: u32) -> Result<Option<ObservedProcessLeader>, ProcessError> {
    #[cfg(target_os = "linux")]
    if let Some(linux_obs) = inspect_linux_proc_leader(pid) {
        return Ok(linux_obs);
    }

    let pid_arg = pid.to_string();
    let output = Command::new(PS_BINARY)
        .args(["-o", "pid=,pgid=,state=,lstart=", "-p", &pid_arg])
        .stdin(Stdio::null())
        .output()
        .map_err(|err| {
            ProcessError::ProcessProbeFailed(format!(
                "failed to execute {PS_BINARY} for pid {pid}: {err}"
            ))
        })?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stdout.trim().is_empty() {
        if stderr.trim().is_empty() || stderr.contains("process id too large") {
            return Ok(None);
        }
        return Err(ProcessError::ProcessProbeFailed(format!(
            "{PS_BINARY} failed for pid {pid}: {}",
            stderr.trim()
        )));
    }
    parse_ps_leader_row(&stdout)
}

#[cfg(target_os = "linux")]
fn inspect_linux_proc_leader(pid: u32) -> Option<Option<ObservedProcessLeader>> {
    let path = format!("/proc/{pid}/stat");
    let raw = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    let close_paren = raw.rfind(')')?;
    let after_comm = raw.get(close_paren + 2..)?;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    let state = *fields.first()?;
    let pgid = fields.get(2)?.parse::<u32>().ok()?;
    let start_ticks = *fields.get(19)?;
    if start_ticks.is_empty() || !start_ticks.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Some(ObservedProcessLeader {
        pid,
        pgid,
        is_zombie: state.starts_with('Z') || state.starts_with('z'),
        start_time: format!("proc-ticks:{start_ticks}"),
    }))
}

fn parse_ps_leader_row(stdout: &str) -> Result<Option<ObservedProcessLeader>, ProcessError> {
    let Some(line) = stdout.lines().map(str::trim).find(|line| !line.is_empty()) else {
        return Ok(None);
    };
    let (leader_tok, rest) = line
        .split_once(char::is_whitespace)
        .ok_or_else(|| ProcessError::ProcessProbeParse(line.to_owned()))?;
    let (group_tok, rest) = rest
        .trim_start()
        .split_once(char::is_whitespace)
        .ok_or_else(|| ProcessError::ProcessProbeParse(line.to_owned()))?;
    let (state_tok, rest) = rest
        .trim_start()
        .split_once(char::is_whitespace)
        .ok_or_else(|| ProcessError::ProcessProbeParse(line.to_owned()))?;
    let start_time = rest.trim();
    if state_tok.is_empty() || start_time.is_empty() {
        return Err(ProcessError::ProcessProbeParse(line.to_owned()));
    }
    let leader_pid = leader_tok
        .parse::<u32>()
        .map_err(|_| ProcessError::ProcessProbeParse(line.to_owned()))?;
    let group_id = group_tok
        .parse::<u32>()
        .map_err(|_| ProcessError::ProcessProbeParse(line.to_owned()))?;
    let is_zombie = state_tok.starts_with('Z') || state_tok.starts_with('z');
    Ok(Some(ObservedProcessLeader {
        pid: leader_pid,
        pgid: group_id,
        is_zombie,
        start_time: start_time.to_owned(),
    }))
}

fn has_non_zombie_group_members(pgid: u32) -> Result<bool, ProcessError> {
    Ok(!inspect_process_group(pgid)?.live_pids.is_empty())
}

fn inspect_process_group(target_pgid: u32) -> Result<ProcessGroupSnapshot, ProcessError> {
    let output = Command::new(PS_BINARY)
        .args(["-axo", "pid=,pgid=,state="])
        .stdin(Stdio::null())
        .output()
        .map_err(|err| {
            ProcessError::ProcessProbeFailed(format!("failed to execute {PS_BINARY} -axo: {err}"))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ProcessError::ProcessProbeFailed(format!(
            "{PS_BINARY} -axo exited with {}: {}",
            output.status,
            stderr.trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut live_pids = Vec::new();
    let mut zombie_pids = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let (Some(member_str), Some(group_str), Some(state_str)) =
            (tokens.next(), tokens.next(), tokens.next())
        else {
            return Err(ProcessError::ProcessProbeParse(line.to_owned()));
        };
        let member_pid = member_str
            .parse::<u32>()
            .map_err(|_| ProcessError::ProcessProbeParse(line.to_owned()))?;
        let group_id = group_str
            .parse::<u32>()
            .map_err(|_| ProcessError::ProcessProbeParse(line.to_owned()))?;
        if group_id != target_pgid {
            continue;
        }
        if state_str.starts_with('Z') || state_str.starts_with('z') {
            zombie_pids.push(member_pid);
        } else {
            live_pids.push(member_pid);
        }
    }
    Ok(ProcessGroupSnapshot {
        live_pids,
        zombie_pids,
    })
}

fn signal_and_drain_process_group(
    pgid: u32,
    grace_period: Duration,
) -> Result<TerminationDisposition, ProcessError> {
    if !has_non_zombie_group_members(pgid)? {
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

    let remaining = inspect_process_group(pgid)?.live_pids.len();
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
    if output.status.success() || !has_non_zombie_group_members(pgid)? {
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
        if !has_non_zombie_group_members(pgid)? {
            return Ok(true);
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        let remaining = deadline.saturating_duration_since(now);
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

pub(crate) async fn check_leader_exited_blocking(handle: &mut SpawnedProcessHandle) -> bool {
    if !handle.has_pinned_child() {
        return true;
    }
    let leader_pid = handle.ownership().pid;
    let group_id = handle.ownership().pgid;
    let expected_start = handle.ownership().start_time.clone();
    let expected_boot = handle.ownership().boot_id.clone();

    let result = tokio::task::spawn_blocking(move || {
        let current_boot = current_system_boot_id().ok()?;
        if current_boot != expected_boot {
            return Some(true);
        }
        let observed = inspect_process_leader(leader_pid).ok()?;
        match observed {
            None => Some(true),
            Some(obs) => {
                if obs.pid != leader_pid
                    || obs.pgid != group_id
                    || (expected_start != IMMEDIATE_EXIT_START_TIME
                        && obs.start_time != expected_start)
                {
                    Some(true)
                } else {
                    Some(obs.is_zombie)
                }
            }
        }
    })
    .await;

    matches!(result, Ok(Some(true)))
}

/// Return whether `pid` currently exists and is not a zombie process.
#[must_use]
pub fn is_pid_alive(pid: u32) -> bool {
    inspect_process_leader(pid)
        .ok()
        .flatten()
        .is_some_and(|obs| !obs.is_zombie)
}
