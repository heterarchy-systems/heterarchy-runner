//! Isolated Unix process-group supervision (`CommandExt::process_group(0)`),
//! zombie-pinned `Child` retention, `/bin/ps` ownership verification,
//! `/bin/kill` `-pgid` group cleanup, and live async CLI supervision.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::unix::pipe;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::command::{build_cli_launch_command, build_scrubbed_env_from_with_excluded};
use crate::discovery::resolve_effective_cli_binary_with_excluded;
use crate::parser::{
    LiveCliStreamProjector, classify_cli_failure, is_timeout_diagnostic, parse_agy_output,
    parse_agy_recovery_output, parse_claude_output, parse_codex_output,
};
use crate::path_guard::{
    TempIsolatedCwd, is_excluded_build_path, validate_cli_executable_path_with_excluded,
    validate_codex_executable_path_with_excluded, validate_image_paths_with_excluded,
    validate_workspace_dir_with_excluded,
};
use crate::types::{
    CliErrorCode, CliLiveEvent, CliProvider, CliRunRequest, CliRunResponse, CliRunStartedEvent,
    ExecutionStatus, MAX_CLI_STDERR_BYTES, MAX_CLI_STDOUT_BYTES, MAX_DIAGNOSTIC_CHARS,
    ProcessReclamationOutcome, ValidatedEnvContext, truncate_prefix_chars,
};

const PS_BINARY: &str = "/bin/ps";
const KILL_BINARY: &str = "/bin/kill";
const MACOS_SYSCTL_BINARY: &str = "/usr/sbin/sysctl";
const LINUX_BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
pub(crate) const IMMEDIATE_EXIT_START_TIME: &str = "exited-immediately";
const GROUP_POLL_INTERVAL: Duration = Duration::from_millis(10);
const LEADER_POLL_INTERVAL: Duration = Duration::from_millis(100);
const AGY_TRANSCRIPT_POLL_INTERVAL: Duration = Duration::from_millis(800);
const UNCONFIRMED_SPAWN_TERM_GRACE: Duration = Duration::from_millis(50);
const POST_SIGKILL_REAP_TIMEOUT: Duration = Duration::from_millis(500);
const DEFAULT_TERMINATION_GRACE_MS: u64 = 500;
const DEFAULT_AGY_IDLE_AFTER_RESPONSE_MS: u64 = 10_000;
const DEFAULT_AGY_IDLE_STALL_MS: u64 = 900_000;
const AGY_BACKGROUND_IDLE_MARKER: &str = "root agent idle; waiting ";
const READ_CHUNK_BYTES: usize = 8 * 1024;
const MAX_LINE_BUFFER_BYTES: usize = 256 * 1024;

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

/// Live handle pinning an isolated OS leader `Child` until group cleanup completes.
#[derive(Debug)]
pub struct SpawnedProcessHandle {
    ownership: ProcessOwnershipIdentity,
    child: Option<Child>,
    trusted_pin: bool,
    group_drained: bool,
}

impl SpawnedProcessHandle {
    #[must_use]
    pub const fn ownership(&self) -> &ProcessOwnershipIdentity {
        &self.ownership
    }

    #[must_use]
    pub fn has_pinned_child(&self) -> bool {
        self.trusted_pin
            && self
                .child
                .as_ref()
                .is_some_and(|child| child.id() == self.ownership.pid)
    }

    /// Reap the retained leader [`Child`] after `-pgid` cleanup has finished.
    ///
    /// # Errors
    /// Returns [`ProcessError::Io`] if `Child::wait` fails.
    pub(crate) fn reap(&mut self) -> Result<Option<ExitStatus>, ProcessError> {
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
            // Do not reap the leader when group cleanup was not confirmed. The
            // OS child remains unreaped until Runner exits, so its PID cannot
            // be reused as a false ownership match during this instance.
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

/// Observe the current OS kernel boot identifier (`sysctl kern.bootsessionuuid`
/// on macOS; `/proc/sys/kernel/random/boot_id` on Linux).
///
/// # Errors
/// Returns [`ProcessError::BootIdUnavailable`] if the OS probe fails or is empty.
pub fn current_system_boot_id() -> Result<String, ProcessError> {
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

/// Spawn an executable in an isolated process group (`pgid == pid`) with a
/// scrubbed environment and `/dev/null` stdin, retaining an un-reaped
/// [`SpawnedProcessHandle`].
///
/// # Errors
/// Returns [`ProcessError`] if spawning fails, `pgid != pid`, or `/bin/ps` fails.
pub fn spawn_group_isolated(
    executable: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &BTreeMap<String, OsString>,
    stdout_stdio: Stdio,
    stderr_stdio: Stdio,
    boot_id: String,
) -> Result<SpawnedProcessHandle, ProcessError> {
    spawn_group_isolated_with_stdio(
        executable,
        args,
        cwd,
        env,
        Stdio::null(),
        stdout_stdio,
        stderr_stdio,
        boot_id,
    )
}

/// Spawn an executable in an isolated process group (`pgid == pid`) with
/// explicit `stdin`, `stdout`, and `stderr` descriptors.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_group_isolated_with_stdio(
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

    // If the short-lived leader vanished between spawn and the process-table
    // read, confirm that probing the assigned group is still available before
    // transferring the Child pin to the supervisor.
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

/// Poll whether the group leader has exited (zombie `'Z'` or absent) WITHOUT
/// reaping the pinned [`Child`].
///
/// # Errors
/// Returns [`ProcessError::OwnershipMismatch`] or probe/I/O failures.
pub fn poll_leader_exited(handle: &mut SpawnedProcessHandle) -> Result<bool, ProcessError> {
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
    let (stdout_tx, mut stdout_rx) = pipe::pipe()?;
    let (stderr_tx, mut stderr_rx) = pipe::pipe()?;
    let stdout_stdio = Stdio::from(stdout_tx.into_blocking_fd()?);
    let stderr_stdio = Stdio::from(stderr_tx.into_blocking_fd()?);
    let boot_id = current_system_boot_id()?;

    let prog_clone = program.clone();
    let mut handle = tokio::task::spawn_blocking(move || {
        spawn_group_isolated(
            &prog_clone,
            &args,
            &cwd,
            &env,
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
    let mut leader_poll = tokio::time::interval(Duration::from_millis(50));
    leader_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    leader_poll.reset();

    while !out_eof || !err_eof {
        tokio::select! {
            res = stdout_rx.read(&mut out_chunk), if !out_eof => {
                match res {
                    Ok(0) | Err(_) => out_eof = true,
                    Ok(n) => append_bounded_bytes(&mut out_buf, &out_chunk[..n], max_output_bytes),
                }
            }
            res = stderr_rx.read(&mut err_chunk), if !err_eof => {
                match res {
                    Ok(0) | Err(_) => err_eof = true,
                    Ok(n) => append_bounded_bytes(&mut err_buf, &err_chunk[..n], max_output_bytes),
                }
            }
            _ = leader_poll.tick() => {
                // Only break early if the leader exited AND descendants might hold pipes open.
                let exited_with_descendants = tokio::task::spawn_blocking(move || {
                    matches!(inspect_process_leader(leader_pid), Ok(Some(obs)) if obs.is_zombie)
                        && has_non_zombie_group_members(group_id).unwrap_or(false)
                })
                .await
                .unwrap_or(false);
                if exited_with_descendants {
                    break;
                }
            }
        }
    }
    (out_buf, err_buf, out_eof, err_eof)
}

fn inspect_process_leader(pid: u32) -> Result<Option<ObservedProcessLeader>, ProcessError> {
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
    if output.status.success() {
        return Ok(());
    }
    if !has_non_zombie_group_members(pgid)? {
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

/// Outbound live events forwarded from [`supervise_cli_run`] to an SSE adapter.
#[derive(Debug, Clone)]
pub enum StreamOutboundEvent {
    Started(CliRunStartedEvent),
    Live(CliLiveEvent),
}

/// Runtime options passed to [`supervise_cli_run`].
#[derive(Debug, Clone, Default)]
pub struct CliRunSupervisionOptions {
    pub configured_codex: Option<String>,
    pub configured_agy: Option<String>,
    pub configured_claude: Option<String>,
    pub configured_excluded_build_root: Option<PathBuf>,
    pub home_override: Option<PathBuf>,
    pub runner_instance_id: Option<String>,
    pub termination_grace_ms: Option<u64>,
    pub agy_idle_after_response_ms: Option<u64>,
    pub agy_idle_stall_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct ChildTimingConfig {
    termination_grace: Duration,
    idle_after_response: Duration,
    idle_stall: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminationReason {
    Cancelled,
    TimedOut,
    AgyBackgroundIdleStall { idle_ms: u64 },
    OutputLimit,
}

struct PreparedLaunchPlan {
    effective_cwd: PathBuf,
    temp_cwd_guard: Option<TempIsolatedCwd>,
    binary_path: PathBuf,
    child_env: BTreeMap<String, OsString>,
    agy_home_dir: Option<PathBuf>,
    argv: Vec<OsString>,
    stdin_payload: Option<Vec<u8>>,
}

async fn prepare_launch_plan(
    request: &CliRunRequest,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    workspace_bound: bool,
) -> Result<PreparedLaunchPlan, (ExecutionStatus, CliErrorCode, String)> {
    let excluded_root = options.configured_excluded_build_root.as_deref();
    let validated_image_paths =
        validate_image_paths_with_excluded(&request.image_paths, excluded_root)
            .map_err(|diag| (ExecutionStatus::Failed, CliErrorCode::CliFailed, diag))?;
    let (effective_cwd, temp_cwd_guard) =
        resolve_effective_cwd(request.workspace_path.as_deref(), excluded_root)
            .map_err(|(code, diag)| (ExecutionStatus::Failed, code, diag))?;

    let configured_path = match request.provider {
        CliProvider::Codex => options.configured_codex.as_deref(),
        CliProvider::Agy => options.configured_agy.as_deref(),
        CliProvider::Claude => options.configured_claude.as_deref(),
    };
    let binary_path = match resolve_binary_for_run(
        request.provider,
        request.binary_override.as_deref(),
        configured_path,
        excluded_root,
    )
    .await
    {
        Ok(path) => path,
        Err(err) => {
            drop(temp_cwd_guard);
            return Err(err);
        }
    };

    let bound_workspace =
        workspace_bound.then_some((effective_cwd.as_path(), effective_cwd.as_path()));
    let child_env = build_scrubbed_env_from_with_excluded(
        std::env::vars_os(),
        validated_env_ctx,
        bound_workspace,
        options.home_override.as_deref(),
        excluded_root,
    );
    let agy_home_dir = child_env.get("HOME").map(PathBuf::from);
    let launch_cmd = build_cli_launch_command(
        request.provider,
        &request.model_id,
        &request.effect,
        request.approval_mode,
        request.enable_web_search,
        workspace_bound,
        request.timeout_ms,
        &validated_image_paths,
        excluded_root,
        &request.prompt,
    );
    Ok(PreparedLaunchPlan {
        effective_cwd,
        temp_cwd_guard,
        binary_path,
        child_env,
        agy_home_dir,
        argv: launch_cmd.argv,
        stdin_payload: launch_cmd.stdin_payload,
    })
}

/// Supervise one local `codex` or `agy` CLI execution in an isolated process
/// group (`pgid == pid`), streaming parsed live events and deterministically
/// tearing down the entire process group on exit, timeout, output limit, or
/// cancellation.
pub async fn supervise_cli_run(
    request: CliRunRequest,
    validated_env_ctx: ValidatedEnvContext,
    options: CliRunSupervisionOptions,
    cancel_token: CancellationToken,
    live_tx: Option<mpsc::Sender<StreamOutboundEvent>>,
) -> CliRunResponse {
    let started_at = Instant::now();
    let workspace_bound = request.workspace_path.is_some();

    if cancel_token.is_cancelled() {
        return build_error_response(
            &request,
            workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliCancelled,
            Some("CLI run was cancelled before launch".to_owned()),
            started_at,
        );
    }

    let plan =
        match prepare_launch_plan(&request, &validated_env_ctx, &options, workspace_bound).await {
            Ok(plan) => plan,
            Err((status, code, diag)) => {
                return build_error_response(
                    &request,
                    workspace_bound,
                    status,
                    code,
                    Some(diag),
                    started_at,
                );
            }
        };

    if cancel_token.is_cancelled() {
        drop(plan.temp_cwd_guard);
        return build_error_response(
            &request,
            workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliCancelled,
            Some("CLI run was cancelled before process spawn".to_owned()),
            started_at,
        );
    }

    let timing = ChildTimingConfig {
        termination_grace: Duration::from_millis(
            options
                .termination_grace_ms
                .unwrap_or(DEFAULT_TERMINATION_GRACE_MS),
        ),
        idle_after_response: Duration::from_millis(
            options
                .agy_idle_after_response_ms
                .unwrap_or(DEFAULT_AGY_IDLE_AFTER_RESPONSE_MS),
        ),
        idle_stall: Duration::from_millis(
            options
                .agy_idle_stall_ms
                .unwrap_or(DEFAULT_AGY_IDLE_STALL_MS),
        ),
    };
    let response = Box::pin(run_spawned_child(
        &request,
        workspace_bound,
        &plan.binary_path,
        &plan.argv,
        plan.stdin_payload,
        &plan.effective_cwd,
        &plan.child_env,
        plan.agy_home_dir,
        timing,
        &cancel_token,
        live_tx.as_ref(),
        options.runner_instance_id.clone(),
        started_at,
    ))
    .await;

    drop(plan.temp_cwd_guard);
    response
}

fn resolve_effective_cwd(
    workspace_path: Option<&str>,
    configured_excluded_root: Option<&Path>,
) -> Result<(PathBuf, Option<TempIsolatedCwd>), (CliErrorCode, String)> {
    match workspace_path {
        Some(raw_ws) => validate_workspace_dir_with_excluded(raw_ws, configured_excluded_root)
            .map(|dir| (dir, None))
            .map_err(|diag| (CliErrorCode::CliInvalidWorkspace, diag)),
        None => TempIsolatedCwd::new("heterarchy-runner-cwd-")
            .map(|guard| (guard.path().to_path_buf(), Some(guard)))
            .map_err(|err| {
                (
                    CliErrorCode::CliFailed,
                    format!("failed to create isolated /tmp cwd: {err}"),
                )
            }),
    }
}

async fn resolve_binary_for_run(
    provider: CliProvider,
    binary_override: Option<&str>,
    configured_path: Option<&str>,
    configured_excluded_root: Option<&Path>,
) -> Result<PathBuf, (ExecutionStatus, CliErrorCode, String)> {
    if let Some(raw_override) = binary_override {
        let path = Path::new(raw_override.trim());
        if is_excluded_build_path(path, configured_excluded_root) {
            return Err((
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("binary_override cannot reside under excluded build root: {raw_override}"),
            ));
        }
        let validated = match provider {
            CliProvider::Codex => validate_codex_executable_path_with_excluded(
                raw_override.trim(),
                configured_excluded_root,
            ),
            CliProvider::Agy | CliProvider::Claude => validate_cli_executable_path_with_excluded(
                raw_override.trim(),
                configured_excluded_root,
            ),
        };
        return validated.map_err(|err| {
            (
                ExecutionStatus::Unavailable,
                CliErrorCode::CliNotFound,
                format!("invalid binary_override: {err}"),
            )
        });
    }

    let configured_owned = configured_path.map(str::to_owned);
    let excluded_owned = configured_excluded_root.map(Path::to_path_buf);
    let resolved = tokio::task::spawn_blocking(move || {
        resolve_effective_cli_binary_with_excluded(
            provider,
            configured_owned.as_deref(),
            excluded_owned.as_deref(),
        )
    })
    .await
    .map_err(|err| {
        (
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            format!("CLI discovery join error: {err}"),
        )
    })?;

    resolved.ok_or_else(|| {
        (
            ExecutionStatus::Unavailable,
            CliErrorCode::CliNotFound,
            format!("{provider} CLI executable was not found or is not runnable"),
        )
    })
}

struct StdinWriterGuard {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl StdinWriterGuard {
    fn spawn(pending: Option<(pipe::Sender, Vec<u8>)>) -> Self {
        let handle = pending.map(|(mut stdin_tx, payload)| {
            tokio::spawn(async move {
                if let Err(err) = stdin_tx.write_all(&payload).await
                    && err.kind() != std::io::ErrorKind::BrokenPipe
                {
                    tracing::debug!(
                        %err,
                        "child stdin write stopped before full payload delivery"
                    );
                }
                let _ = stdin_tx.shutdown().await;
                drop(stdin_tx);
            })
        });
        Self { handle }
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

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_spawned_child(
    request: &CliRunRequest,
    workspace_bound: bool,
    binary_path: &Path,
    argv: &[OsString],
    stdin_payload: Option<Vec<u8>>,
    cwd: &Path,
    child_env: &BTreeMap<String, OsString>,
    agy_home_dir: Option<PathBuf>,
    timing: ChildTimingConfig,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    runner_instance_id: Option<String>,
    started_at: Instant,
) -> CliRunResponse {
    let Ok((stdout_tx, mut stdout_rx)) = pipe::pipe() else {
        return build_error_response(
            request,
            workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            Some("failed to allocate stdout pipe".to_owned()),
            started_at,
        );
    };
    let Ok((stderr_tx, mut stderr_rx)) = pipe::pipe() else {
        return build_error_response(
            request,
            workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            Some("failed to allocate stderr pipe".to_owned()),
            started_at,
        );
    };
    let (Ok(stdout_fd), Ok(stderr_fd)) =
        (stdout_tx.into_blocking_fd(), stderr_tx.into_blocking_fd())
    else {
        return build_error_response(
            request,
            workspace_bound,
            ExecutionStatus::Failed,
            CliErrorCode::CliFailed,
            Some("failed to configure child pipe descriptors".to_owned()),
            started_at,
        );
    };

    let boot_id = match current_system_boot_id() {
        Ok(id) => id,
        Err(err) => {
            return build_error_response(
                request,
                workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                Some(err.to_string()),
                started_at,
            );
        }
    };

    let (stdin_stdio, pending_stdin) = match stdin_payload {
        Some(payload) => {
            let Ok((stdin_tx, stdin_rx)) = pipe::pipe() else {
                return build_error_response(
                    request,
                    workspace_bound,
                    ExecutionStatus::Failed,
                    CliErrorCode::CliFailed,
                    Some("failed to allocate stdin pipe".to_owned()),
                    started_at,
                );
            };
            let Ok(stdin_fd) = stdin_rx.into_blocking_fd() else {
                return build_error_response(
                    request,
                    workspace_bound,
                    ExecutionStatus::Failed,
                    CliErrorCode::CliFailed,
                    Some("failed to configure child stdin pipe descriptor".to_owned()),
                    started_at,
                );
            };
            (Stdio::from(stdin_fd), Some((stdin_tx, payload)))
        }
        None => (Stdio::null(), None),
    };

    let bin_owned = binary_path.to_path_buf();
    let argv_owned = argv.to_vec();
    let cwd_owned = cwd.to_path_buf();
    let env_owned = child_env.clone();
    let boot_clone = boot_id.clone();

    let spawn_result = tokio::task::spawn_blocking(move || {
        spawn_group_isolated_with_stdio(
            &bin_owned,
            &argv_owned,
            &cwd_owned,
            &env_owned,
            stdin_stdio,
            Stdio::from(stdout_fd),
            Stdio::from(stderr_fd),
            boot_clone,
        )
    })
    .await;

    let mut handle = match spawn_result {
        Ok(Ok(h)) => h,
        Ok(Err(ProcessError::Io(err)))
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            return build_error_response(
                request,
                workspace_bound,
                ExecutionStatus::Unavailable,
                CliErrorCode::CliNotFound,
                Some(format!("failed to spawn {}: {err}", binary_path.display())),
                started_at,
            );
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
            return response;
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
            return response;
        }
    };

    let leader_pid = handle.ownership().pid;
    let group_id = handle.ownership().pgid;
    let start_time = handle.ownership().start_time.clone();

    let stdin_writer_guard = StdinWriterGuard::spawn(pending_stdin);

    if let (Some(tx), Some(runner_instance_id)) = (live_tx, runner_instance_id.as_ref()) {
        let _ = tx.try_send(StreamOutboundEvent::Started(CliRunStartedEvent {
            run_id: request.run_id.clone(),
            runner_instance_id: Some(runner_instance_id.clone()),
            provider: request.provider,
            model_id: request.model_id.clone(),
            effect: request.effect.clone(),
            workspace_bound,
            web_search_enabled: request.enable_web_search,
        }));
    }

    let mut stdout_buf = Vec::with_capacity(64 * 1024);
    let mut stderr_buf = Vec::new();
    let mut pending_line = Vec::new();
    let mut stderr_pending_line = Vec::new();
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let leader_exited = !handle.has_pinned_child();
    let mut termination_reason: Option<TerminationReason> = None;
    let mut agy_background_idle_since: Option<tokio::time::Instant> = None;
    let mut agy_background_idle_reply_ready = false;

    let mut projector = LiveCliStreamProjector::new(request.provider, agy_home_dir.clone());
    let mut live_seq: u64 = 0;

    let timeout_sleep = request
        .timeout_ms
        .map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
    let mut timeout_sleep = timeout_sleep;
    let mut leader_poll = tokio::time::interval(LEADER_POLL_INTERVAL);
    leader_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    leader_poll.reset();
    let mut agy_poll = tokio::time::interval(AGY_TRANSCRIPT_POLL_INTERVAL);
    agy_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Burn the initial immediate tick so the first transcript check fires after 800ms.
    agy_poll.reset();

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
            if check_leader_exited_blocking(&mut handle).await {
                break;
            }
        }

        let agy_idle_deadline = agy_background_idle_since.map(|since| {
            let budget = if agy_background_idle_reply_ready {
                timing.idle_after_response
            } else {
                timing.idle_stall
            };
            since + budget
        });

        tokio::select! {
            biased;
            () = cancel_token.cancelled() => {
                termination_reason = Some(TerminationReason::Cancelled);
                break;
            }
            () = async {
                if let Some(sleep) = timeout_sleep.as_mut() {
                    sleep.await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if timeout_sleep.is_some() => {
                termination_reason = Some(TerminationReason::TimedOut);
                break;
            }
            () = async {
                if let Some(deadline) = agy_idle_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if agy_idle_deadline.is_some() => {
                let idle_ms = agy_background_idle_since
                    .map_or(0, |since| u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX));
                termination_reason = Some(TerminationReason::AgyBackgroundIdleStall { idle_ms });
                break;
            }
            res = stdout_rx.read(&mut out_chunk), if !stdout_eof => {
                match res {
                    Ok(0) => {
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
                        if request.provider == CliProvider::Agy
                            && accepted.iter().any(|b| !b.is_ascii_whitespace())
                        {
                            agy_background_idle_since = None;
                            agy_background_idle_reply_ready = false;
                        }
                        if n > remaining {
                            stdout_truncated = true;
                            termination_reason = Some(TerminationReason::OutputLimit);
                            break;
                        }
                    }
                    Err(_) => {
                        stdout_eof = true;
                    }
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
                        if request.provider == CliProvider::Agy
                            && scan_stderr_for_agy_idle(accepted, &mut stderr_pending_line)
                            && agy_background_idle_since.is_none()
                        {
                            agy_background_idle_since = Some(tokio::time::Instant::now());
                            agy_background_idle_reply_ready = projector.check_agy_reply_ready();
                        }
                        if n > remaining {
                            stderr_truncated = true;
                            termination_reason = Some(TerminationReason::OutputLimit);
                            break;
                        }
                    }
                }
            }
            _ = agy_poll.tick(), if request.provider == CliProvider::Agy => {
                let (maybe_evt, transcript_advanced) =
                    projector.poll_transcript_with_progress(live_seq + 1);
                if let Some(evt) = maybe_evt {
                    live_seq += 1;
                    if let Some(tx) = live_tx {
                        let _ = tx.try_send(StreamOutboundEvent::Live(evt));
                    }
                    agy_background_idle_since = None;
                    agy_background_idle_reply_ready = false;
                } else if transcript_advanced && agy_background_idle_since.is_some() {
                    if projector.check_agy_reply_ready() {
                        agy_background_idle_reply_ready = true;
                    } else {
                        agy_background_idle_since = Some(tokio::time::Instant::now());
                        agy_background_idle_reply_ready = false;
                    }
                }
            }
            _ = leader_poll.tick(), if !leader_exited => {
                if check_leader_exited_blocking(&mut handle).await {
                    break;
                }
            }
        }
    }

    stdin_writer_guard.finish().await;

    // Always run ownership-verified `-pgid` group cleanup BEFORE reaping `Child`!
    let grace = timing.termination_grace;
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
    let (reclamation_confirmed, reap_status) = match cleanup_result {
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
    };

    // Async EOF drain after group cleanup ensures all buffered bytes are read cleanly.
    let should_drain_pipes = matches!(
        termination_reason,
        None | Some(TerminationReason::TimedOut | TerminationReason::AgyBackgroundIdleStall { .. })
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

    let exit_code = reap_status.map(exit_code_from_status);
    let latency_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);

    let stderr_str = String::from_utf8_lossy(&stderr_buf).trim().to_owned();
    let bounded_stderr = if stderr_str.is_empty() {
        None
    } else {
        Some(truncate_prefix_chars(&stderr_str, MAX_DIAGNOSTIC_CHARS))
    };

    let proc_meta = ChildProcessMeta {
        workspace_bound,
        exit_code,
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
        latency_ms,
    };

    if let Some(reason) = termination_reason {
        if let Some(diag_note) = match reason {
            TerminationReason::AgyBackgroundIdleStall { idle_ms } => Some(format!(
                "agy root turn completed; terminated stalled background task(s) after {idle_ms}ms idle grace"
            )),
            TerminationReason::TimedOut if request.provider == CliProvider::Agy => {
                Some("agy root turn completed prior to runner timeout".to_owned())
            }
            TerminationReason::Cancelled
            | TerminationReason::TimedOut
            | TerminationReason::OutputLimit => None,
        } && let Some(recovered) = try_recover_agy_completed_response(
            request,
            &stdout_buf,
            agy_home_dir.as_deref(),
            projector.current_reasoning_summary(),
            diag_note,
            &proc_meta,
        ) {
            return recovered;
        }

        let (code, diagnostic) = match reason {
            TerminationReason::Cancelled => (
                CliErrorCode::CliCancelled,
                bounded_stderr.or_else(|| Some("CLI run was cancelled".to_owned())),
            ),
            TerminationReason::TimedOut => (
                CliErrorCode::CliTimeout,
                bounded_stderr.or_else(|| {
                    Some(format!(
                        "CLI execution timed out after {}ms",
                        request.timeout_ms.unwrap_or(0)
                    ))
                }),
            ),
            TerminationReason::AgyBackgroundIdleStall { idle_ms } => (
                CliErrorCode::CliTimeout,
                Some(format_agy_idle_stall_diagnostic(
                    idle_ms,
                    bounded_stderr.as_deref(),
                )),
            ),
            TerminationReason::OutputLimit => (
                CliErrorCode::CliOutputLimit,
                bounded_stderr
                    .or_else(|| Some("CLI output exceeded bounded capture limit".to_owned())),
            ),
        };
        return build_child_response(
            request,
            &proc_meta,
            ExecutionStatus::Failed,
            Some(code),
            diagnostic,
            None,
            projector.current_reasoning_summary(),
            Vec::new(),
        );
    }

    let parsed = match request.provider {
        CliProvider::Codex => parse_codex_output(&stdout_buf),
        CliProvider::Agy => parse_agy_output(&stdout_buf, agy_home_dir.as_deref()),
        CliProvider::Claude => parse_claude_output(&stdout_buf),
    };
    let Ok(parsed) = parsed else {
        let mut overflow_meta = proc_meta;
        overflow_meta.stdout_truncated = true;
        return build_child_response(
            request,
            &overflow_meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputLimit),
            Some("CLI assistant reply exceeded character limit".to_owned()),
            None,
            projector.current_reasoning_summary(),
            Vec::new(),
        );
    };

    let reasoning_summary = parsed
        .reasoning_summary
        .or_else(|| projector.current_reasoning_summary());
    let raw_diagnostic = bounded_stderr.or_else(|| parsed.diagnostic.clone());

    if exit_code != Some(0) || parsed.has_error_event {
        if request.provider == CliProvider::Agy
            && is_timeout_diagnostic(raw_diagnostic.as_deref())
            && let Some(recovered) = try_recover_agy_completed_response(
                request,
                &stdout_buf,
                agy_home_dir.as_deref(),
                reasoning_summary.clone(),
                "agy root turn completed prior to --print-timeout".to_owned(),
                &proc_meta,
            )
        {
            return recovered;
        }
        let (execution_status, error_code) = classify_cli_failure(raw_diagnostic.as_deref());
        return build_child_response(
            request,
            &proc_meta,
            execution_status,
            Some(error_code),
            raw_diagnostic
                .or_else(|| exit_code.map(|code| format!("CLI exited with non-zero code {code}"))),
            None,
            reasoning_summary,
            parsed.events,
        );
    }

    if !parsed.terminal_success || parsed.reply.is_none() {
        return build_child_response(
            request,
            &proc_meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputMissing),
            raw_diagnostic.or_else(|| Some("CLI exited without an assistant reply".to_owned())),
            None,
            reasoning_summary,
            parsed.events,
        );
    }

    build_child_response(
        request,
        &proc_meta,
        ExecutionStatus::Completed,
        None,
        parsed.diagnostic,
        parsed.reply,
        reasoning_summary,
        parsed.events,
    )
}

struct ChildProcessMeta {
    workspace_bound: bool,
    exit_code: Option<i32>,
    pid: u32,
    pgid: u32,
    boot_id: String,
    start_time: String,
    reclamation: ProcessReclamationOutcome,
    stdout_truncated: bool,
    stderr_truncated: bool,
    latency_ms: u64,
}

#[allow(clippy::too_many_arguments)]
fn build_child_response(
    request: &CliRunRequest,
    meta: &ChildProcessMeta,
    execution_status: ExecutionStatus,
    error_code: Option<CliErrorCode>,
    diagnostic: Option<String>,
    reply: Option<String>,
    reasoning_summary: Option<String>,
    events: Vec<crate::types::CliEventMetadata>,
) -> CliRunResponse {
    CliRunResponse {
        run_id: request.run_id.clone(),
        provider: request.provider,
        model_id: request.model_id.clone(),
        effect: request.effect.clone(),
        workspace_bound: meta.workspace_bound,
        execution_status,
        process_reclamation: meta.reclamation,
        error_code,
        diagnostic: diagnostic.map(|d| truncate_prefix_chars(&d, MAX_DIAGNOSTIC_CHARS)),
        exit_code: meta.exit_code,
        reply,
        reasoning_summary,
        events,
        pid: (meta.start_time != IMMEDIATE_EXIT_START_TIME).then_some(meta.pid),
        pgid: (meta.start_time != IMMEDIATE_EXIT_START_TIME).then_some(meta.pgid),
        boot_id: (meta.start_time != IMMEDIATE_EXIT_START_TIME).then(|| meta.boot_id.clone()),
        process_start_time: (meta.start_time != IMMEDIATE_EXIT_START_TIME)
            .then(|| meta.start_time.clone()),
        stdout_truncated: meta.stdout_truncated,
        stderr_truncated: meta.stderr_truncated,
        latency_ms: meta.latency_ms,
    }
}

fn try_recover_agy_completed_response(
    request: &CliRunRequest,
    stdout_buf: &[u8],
    agy_home_dir: Option<&Path>,
    projector_reasoning: Option<String>,
    diagnostic_note: String,
    meta: &ChildProcessMeta,
) -> Option<CliRunResponse> {
    if request.provider != CliProvider::Agy {
        return None;
    }
    let Ok(parsed) = parse_agy_recovery_output(stdout_buf, agy_home_dir) else {
        let mut overflow_meta = ChildProcessMeta {
            workspace_bound: meta.workspace_bound,
            exit_code: meta.exit_code,
            pid: meta.pid,
            pgid: meta.pgid,
            boot_id: meta.boot_id.clone(),
            start_time: meta.start_time.clone(),
            reclamation: meta.reclamation,
            stdout_truncated: true,
            stderr_truncated: meta.stderr_truncated,
            latency_ms: meta.latency_ms,
        };
        overflow_meta.stdout_truncated = true;
        return Some(build_child_response(
            request,
            &overflow_meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputLimit),
            Some("CLI assistant reply exceeded character limit".to_owned()),
            None,
            projector_reasoning,
            Vec::new(),
        ));
    };
    let only_timeout_err =
        parsed.has_error_event && is_timeout_diagnostic(parsed.diagnostic.as_deref());
    if parsed.has_error_event && !only_timeout_err {
        return None;
    }
    let reply = parsed.reply?;
    Some(build_child_response(
        request,
        meta,
        ExecutionStatus::Completed,
        None,
        Some(diagnostic_note),
        Some(reply),
        parsed.reasoning_summary.or(projector_reasoning),
        parsed.events,
    ))
}

fn format_agy_idle_stall_diagnostic(idle_ms: u64, stderr_diag: Option<&str>) -> String {
    match stderr_diag.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => format!(
            "agy halted on stalled background task(s) with no response after {idle_ms}ms ({raw})"
        ),
        None => {
            format!("agy halted on stalled background task(s) with no response after {idle_ms}ms")
        }
    }
}

fn scan_stderr_for_agy_idle(mut bytes: &[u8], pending_line: &mut Vec<u8>) -> bool {
    let mut detected = false;
    while !bytes.is_empty() {
        if let Some(newline_pos) = bytes.iter().position(|b| *b == b'\n') {
            let segment = &bytes[..newline_pos];
            if pending_line.len().saturating_add(segment.len()) <= MAX_LINE_BUFFER_BYTES {
                pending_line.extend_from_slice(segment);
                if contains_agy_background_idle_marker(pending_line) {
                    detected = true;
                }
            }
            pending_line.clear();
            bytes = &bytes[newline_pos + 1..];
        } else {
            if pending_line.len().saturating_add(bytes.len()) <= MAX_LINE_BUFFER_BYTES {
                pending_line.extend_from_slice(bytes);
                if contains_agy_background_idle_marker(pending_line) {
                    detected = true;
                }
            } else {
                pending_line.clear();
            }
            break;
        }
    }
    detected
}

fn contains_agy_background_idle_marker(line_bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(line_bytes);
    text.to_ascii_lowercase()
        .contains(AGY_BACKGROUND_IDLE_MARKER)
}

async fn check_leader_exited_blocking(handle: &mut SpawnedProcessHandle) -> bool {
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
    if let Some(evt) = projector.project_line(pending_line, *live_seq + 1) {
        *live_seq += 1;
        if let Some(tx) = live_tx {
            let _ = tx.try_send(StreamOutboundEvent::Live(evt));
        }
    }
    pending_line.clear();
}

fn build_error_response(
    request: &CliRunRequest,
    workspace_bound: bool,
    execution_status: ExecutionStatus,
    error_code: CliErrorCode,
    diagnostic: Option<String>,
    started_at: Instant,
) -> CliRunResponse {
    CliRunResponse {
        run_id: request.run_id.clone(),
        provider: request.provider,
        model_id: request.model_id.clone(),
        effect: request.effect.clone(),
        workspace_bound,
        execution_status,
        process_reclamation: ProcessReclamationOutcome::NotStarted,
        error_code: Some(error_code),
        diagnostic: diagnostic.map(|d| truncate_prefix_chars(&d, MAX_DIAGNOSTIC_CHARS)),
        exit_code: None,
        reply: None,
        reasoning_summary: None,
        events: Vec::new(),
        pid: None,
        pgid: None,
        boot_id: None,
        process_start_time: None,
        stdout_truncated: false,
        stderr_truncated: false,
        latency_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

/// Convert `std::process::Child` exit status helper exposed for tests.
#[must_use]
pub fn is_pid_alive(pid: u32) -> bool {
    inspect_process_leader(pid)
        .ok()
        .flatten()
        .is_some_and(|obs| !obs.is_zombie)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::types::ApprovalMode;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn make_mock_codex_request(run_id: &str, binary_path: &str, timeout_ms: u64) -> CliRunRequest {
        CliRunRequest {
            run_id: run_id.to_owned(),
            target_runner_instance_id: None,
            provider: CliProvider::Codex,
            binary_override: Some(binary_path.to_owned()),
            model_id: "gpt-6.2-astra".to_owned(),
            effect: "high".to_owned(),
            workspace_path: None,
            approval_mode: ApprovalMode::ReadOnly,
            enable_web_search: false,
            prompt: "hello".to_owned(),
            timeout_ms: Some(timeout_ms),
            env_context: None,
            image_paths: Vec::new(),
        }
    }

    #[tokio::test]
    async fn supervise_cli_run_kills_child_and_grandchild_on_cancel_and_timeout() -> TestResult {
        let dir = TempIsolatedCwd::new("heterarchy-proc-test-")?;
        let pid_file = dir.path().join("grandchild.pid");
        let script = dir.path().join("mock-codex");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nsleep 60 &\nGC_PID=$!\necho \"$GC_PID\" > \"{}\"\necho '{{\"type\":\"thread.started\",\"thread_id\":\"t-1\"}}'\nwait\n",
                pid_file.display()
            ),
        )?;
        let mut perms = fs::metadata(&script)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms)?;
        let script_str = script.to_str().ok_or("utf8")?;

        let pre_cancelled_req =
            make_mock_codex_request("run-pre-cancelled-test", script_str, 10_000);
        let pre_cancelled = CancellationToken::new();
        pre_cancelled.cancel();
        let pre_cancelled_response = supervise_cli_run(
            pre_cancelled_req,
            ValidatedEnvContext::default(),
            CliRunSupervisionOptions::default(),
            pre_cancelled,
            None,
        )
        .await;
        assert_eq!(
            pre_cancelled_response.process_reclamation,
            ProcessReclamationOutcome::NotStarted
        );
        assert!(!pid_file.exists());

        // Test cancellation kills both leader and grandchild.
        let req = make_mock_codex_request("run-cancel-test", script_str, 10_000);
        let cancel = CancellationToken::new();
        let (tx, mut rx) = mpsc::channel(16);
        let cancel_clone = cancel.clone();

        let task = tokio::spawn(supervise_cli_run(
            req,
            ValidatedEnvContext::default(),
            CliRunSupervisionOptions::default(),
            cancel_clone,
            Some(tx),
        ));

        // Wait until first live event arrives so grandchild PID file is populated.
        let mut saw_live = false;
        while let Some(ev) = rx.recv().await {
            if matches!(ev, StreamOutboundEvent::Live(_)) {
                saw_live = true;
                break;
            }
        }
        assert!(saw_live);
        let gc_pid: u32 = fs::read_to_string(&pid_file)?.trim().parse()?;
        assert!(is_pid_alive(gc_pid));

        cancel.cancel();
        let response = task.await?;
        assert_eq!(response.execution_status, ExecutionStatus::Failed);
        assert_eq!(response.error_code, Some(CliErrorCode::CliCancelled));
        assert_eq!(
            response.process_reclamation,
            ProcessReclamationOutcome::Reaped
        );
        assert!(response.pid.is_some());
        assert_eq!(response.pgid, response.pid);
        assert!(!is_pid_alive(gc_pid));
        if let Some(leader) = response.pid {
            assert!(!is_pid_alive(leader));
        }

        // Test timeout kills both leader and grandchild.
        let _ = fs::remove_file(&pid_file);
        let timeout_req = make_mock_codex_request("run-timeout-test", script_str, 250);
        let resp_to = supervise_cli_run(
            timeout_req,
            ValidatedEnvContext::default(),
            CliRunSupervisionOptions::default(),
            CancellationToken::new(),
            None,
        )
        .await;
        assert_eq!(resp_to.execution_status, ExecutionStatus::Failed);
        assert_eq!(resp_to.error_code, Some(CliErrorCode::CliTimeout));
        assert_eq!(
            resp_to.process_reclamation,
            ProcessReclamationOutcome::Reaped
        );
        if let Ok(gc_text) = fs::read_to_string(&pid_file)
            && let Ok(gc2) = gc_text.trim().parse::<u32>()
        {
            assert!(!is_pid_alive(gc2));
        }
        Ok(())
    }

    #[tokio::test]
    async fn short_lived_leader_remains_pinned_until_its_group_is_drained() -> TestResult {
        let dir = TempIsolatedCwd::new("heterarchy-short-leader-")?;
        let child_pid_file = dir.path().join("grandchild.pid");
        let script = dir.path().join("short-leader");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nsleep 60 &\necho $! > '{}'\nexit 0\n",
                child_pid_file.display()
            ),
        )?;
        let mut permissions = fs::metadata(&script)?.permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script, permissions)?;

        let script_for_spawn = script.clone();
        let cwd = dir.path().to_path_buf();
        let mut env = BTreeMap::new();
        env.insert("PATH".to_owned(), OsString::from("/bin:/usr/bin"));
        let boot_id = current_system_boot_id()?;
        let mut handle = tokio::task::spawn_blocking(move || {
            spawn_group_isolated(
                &script_for_spawn,
                &[],
                &cwd,
                &env,
                Stdio::null(),
                Stdio::null(),
                boot_id,
            )
        })
        .await??;

        tokio::time::timeout(Duration::from_secs(3), async {
            while !child_pid_file.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        let child_pid: u32 = fs::read_to_string(&child_pid_file)?.trim().parse()?;
        assert!(is_pid_alive(child_pid));

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if poll_leader_exited(&mut handle)? {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<(), ProcessError>(())
        })
        .await??;
        assert!(handle.has_pinned_child());

        handle.trusted_pin = false;
        let pinless_result = terminate_owned_group(&mut handle, Duration::from_millis(50));
        handle.trusted_pin = true;
        assert!(matches!(
            pinless_result,
            Err(ProcessError::ChildPinMissing { .. })
        ));
        assert!(is_pid_alive(child_pid));
        let premature_reap = handle.reap();
        assert!(matches!(
            premature_reap,
            Err(ProcessError::GroupNotDrained { .. })
        ));
        assert!(handle.has_pinned_child());

        let leader_pid = handle.ownership().pid;
        let (disposition, status) = tokio::task::spawn_blocking(move || {
            let disposition = terminate_owned_group(&mut handle, Duration::from_millis(50))?;
            let status = handle
                .reap()?
                .ok_or(ProcessError::ChildReapUnconfirmed { pid: leader_pid })?;
            Ok::<_, ProcessError>((disposition, status))
        })
        .await??;
        assert!(matches!(
            disposition,
            TerminationDisposition::TerminatedAfterTerm
                | TerminationDisposition::TerminatedAfterKill
        ));
        assert!(!is_pid_alive(child_pid));
        assert!(!is_pid_alive(leader_pid));
        assert_eq!(exit_code_from_status(status), 0);
        Ok(())
    }
}
