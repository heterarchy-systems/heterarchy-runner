//! Isolated Unix process-group supervision (`CommandExt::process_group(0)`),
//! zombie-pinned `Child` retention, `/bin/ps` ownership verification,
//! `/bin/kill` `-pgid` group cleanup, and live async CLI supervision.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::unix::pipe;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::command::{
    CliLaunchOptions, build_agy_mcp_config_json, build_agy_settings_json,
    build_claude_mcp_config_json, build_cli_launch_command_with_options,
    build_scrubbed_env_from_with_excluded,
};
use crate::discovery::resolve_effective_cli_binary_with_excluded;
use crate::parser::{
    LiveCliStreamProjector, is_timeout_diagnostic, parse_agy_output_with_gemini_dir,
    parse_agy_recovery_output_with_gemini_dir, parse_claude_output, parse_codex_output,
    resolve_cli_failure,
};
use crate::path_guard::{
    TempAgyGeminiDir, TempCodexHomeDir, TempIsolatedCwd, TempMcpConfigFile, TempOutputSchemaFile,
    is_excluded_build_path, validate_cli_executable_path_with_excluded,
    validate_codex_executable_path_with_excluded, validate_image_paths_with_excluded,
    validate_workspace_dir_with_excluded,
};
use crate::types::{
    CliErrorCode, CliExecutionUsageReceipt, CliLiveEvent, CliProvider, CliRateLimitDetail,
    CliRunRequest, CliRunResponse, CliRunStartedEvent, ExecutionStatus, MAX_CLI_STDERR_BYTES,
    MAX_CLI_STDOUT_BYTES, MAX_DIAGNOSTIC_CHARS, MCP_BRIDGE_TOKEN_ENV, ModelCatalogPolicy,
    MountedMcpServer, ProcessReclamationOutcome, ValidatedEnvContext, truncate_prefix_chars,
};

const PS_BINARY: &str = "/bin/ps";
const KILL_BINARY: &str = "/bin/kill";
const MACOS_SYSCTL_BINARY: &str = "/usr/sbin/sysctl";
const LINUX_BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
pub(crate) const IMMEDIATE_EXIT_START_TIME: &str = "exited-immediately";
const GROUP_POLL_INTERVAL: Duration = Duration::from_millis(10);
pub(crate) const LEADER_POLL_INITIAL_INTERVAL: Duration = Duration::from_millis(250);
pub(crate) const LEADER_POLL_MAX_INTERVAL: Duration = Duration::from_millis(2_000);
const LEADER_EOF_POLL_INITIAL_INTERVAL: Duration = Duration::from_millis(50);
const LEADER_EOF_POLL_MAX_INTERVAL: Duration = Duration::from_millis(500);
const PROBE_LEADER_POLL_INITIAL_INTERVAL: Duration = Duration::from_millis(200);
const PROBE_LEADER_POLL_MAX_INTERVAL: Duration = Duration::from_millis(1_000);
pub(crate) const AGY_TRANSCRIPT_POLL_INTERVAL: Duration = Duration::from_millis(800);
const UNCONFIRMED_SPAWN_TERM_GRACE: Duration = Duration::from_millis(50);
const POST_SIGKILL_REAP_TIMEOUT: Duration = Duration::from_millis(500);
pub(crate) const DEFAULT_TERMINATION_GRACE_MS: u64 = 500;
pub(crate) const DEFAULT_AGY_IDLE_AFTER_RESPONSE_MS: u64 = 10_000;
pub(crate) const DEFAULT_AGY_IDLE_STALL_MS: u64 = 900_000;
const AGY_BACKGROUND_IDLE_MARKER: &str = "root agent idle; waiting ";
pub(crate) const READ_CHUNK_BYTES: usize = 8 * 1024;
pub(crate) const MAX_LINE_BUFFER_BYTES: usize = 256 * 1024;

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

/// Observe the immutable OS kernel boot identifier (`sysctl kern.bootsessionuuid`
/// on macOS; `/proc/sys/kernel/random/boot_id` on Linux), caching the first
/// successful probe process-wide via [`OnceLock`] so repeated supervision checks
/// never fork `/usr/sbin/sysctl`.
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

/// Observe the current OS ownership identity `(pid, pgid, boot_id, start_time)`
/// of an existing process, returning `Ok(None)` if the process does not exist.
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
/// Fails closed (never signalling `-pgid`) unless the current host `boot_id`
/// matches AND the live OS leader `(pid, pgid, start_time)` positively matches
/// the persisted ledger entry.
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
#[derive(Clone, Default)]
pub struct CliRunSupervisionOptions {
    pub configured_codex: Option<String>,
    pub configured_agy: Option<String>,
    pub configured_claude: Option<String>,
    pub configured_excluded_build_root: Option<PathBuf>,
    pub catalog_policy: Option<ModelCatalogPolicy>,
    pub mounted_mcp_servers: Vec<MountedMcpServer>,
    pub mcp_bridge_token: Option<String>,
    pub mcp_session_handle_id: Option<String>,
    pub mcp_turn_authorization: Option<McpTurnAuthorizationContext>,
    pub mcp_turn_authorization_tx: Option<mpsc::UnboundedSender<McpTurnAuthorizationEvent>>,
    pub home_override: Option<PathBuf>,
    pub runner_instance_id: Option<String>,
    pub termination_grace_ms: Option<u64>,
    pub agy_idle_after_response_ms: Option<u64>,
    pub agy_idle_stall_ms: Option<u64>,
    pub first_event_timeout_ms: Option<u64>,
    pub process_spawned_tx: Option<mpsc::Sender<ProcessOwnershipIdentity>>,
}

impl std::fmt::Debug for CliRunSupervisionOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CliRunSupervisionOptions")
            .field("configured_codex", &self.configured_codex)
            .field("configured_agy", &self.configured_agy)
            .field("configured_claude", &self.configured_claude)
            .field(
                "configured_excluded_build_root",
                &self.configured_excluded_build_root,
            )
            .field("catalog_policy", &self.catalog_policy)
            .field("mounted_mcp_servers", &self.mounted_mcp_servers)
            .field(
                "mcp_bridge_token",
                &self.mcp_bridge_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "mcp_session_handle_id",
                &self.mcp_session_handle_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "mcp_turn_authorization",
                &self.mcp_turn_authorization.as_ref().map(|_| "[BOUND]"),
            )
            .field(
                "mcp_turn_authorization_tx",
                &self.mcp_turn_authorization_tx.as_ref().map(|_| "[SET]"),
            )
            .field("home_override", &self.home_override)
            .field("runner_instance_id", &self.runner_instance_id)
            .field("termination_grace_ms", &self.termination_grace_ms)
            .field(
                "agy_idle_after_response_ms",
                &self.agy_idle_after_response_ms,
            )
            .field("agy_idle_stall_ms", &self.agy_idle_stall_ms)
            .field("first_event_timeout_ms", &self.first_event_timeout_ms)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct McpTurnAuthorizationContext {
    pub run_id: String,
    pub dag_run_id: Option<String>,
    pub member_id: Option<String>,
    pub workspace_id: Option<String>,
    pub role: String,
    pub read_only_tools: bool,
    pub driver_epoch: i64,
    pub server_ids: Vec<String>,
    pub tool_acl_digest: String,
    pub server_config_fingerprints: Vec<(String, String)>,
    pub expires_at_epoch_sec: u64,
    pub nonce: String,
}

pub enum McpTurnAuthorizationEvent {
    Begin {
        session_handle_id: String,
        context: Box<McpTurnAuthorizationContext>,
        activation: Arc<McpTurnActivationState>,
        ack: oneshot::Sender<bool>,
    },
    End {
        session_handle_id: String,
        generation: u64,
    },
}

static NEXT_MCP_TURN_GENERATION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub struct McpTurnActivationState {
    generation: u64,
    state: AtomicU8,
}

const MCP_TURN_PENDING: u8 = 0;
const MCP_TURN_ACTIVE: u8 = 1;
const MCP_TURN_CLOSED: u8 = 2;

impl McpTurnActivationState {
    #[must_use]
    pub fn new() -> Self {
        let generation = NEXT_MCP_TURN_GENERATION.fetch_add(1, Ordering::Relaxed);
        Self {
            generation: generation.max(1),
            state: AtomicU8::new(MCP_TURN_PENDING),
        }
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.state.load(Ordering::Acquire) == MCP_TURN_ACTIVE
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.load(Ordering::Acquire) == MCP_TURN_CLOSED
    }

    pub fn activate(&self) -> bool {
        self.state
            .compare_exchange(
                MCP_TURN_PENDING,
                MCP_TURN_ACTIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub fn close(&self) {
        self.state.store(MCP_TURN_CLOSED, Ordering::Release);
    }
}

impl Default for McpTurnActivationState {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) struct McpTurnActivationGuard {
    activation: Arc<McpTurnActivationState>,
    session_handle_id: String,
    sender: mpsc::UnboundedSender<McpTurnAuthorizationEvent>,
}

impl Drop for McpTurnActivationGuard {
    fn drop(&mut self) {
        let generation = self.activation.generation();
        self.activation.close();
        let _ = self.sender.send(McpTurnAuthorizationEvent::End {
            session_handle_id: self.session_handle_id.clone(),
            generation,
        });
    }
}

pub(crate) async fn begin_mcp_turn_authorization(
    options: &CliRunSupervisionOptions,
    session_handle_id: &str,
) -> Result<Option<McpTurnActivationGuard>, &'static str> {
    let Some(context) = options.mcp_turn_authorization.as_ref() else {
        return if options.mcp_bridge_token.is_some() {
            Err("MCP turn authorization context is unavailable")
        } else {
            Ok(None)
        };
    };
    if session_handle_id.is_empty() {
        return Err("MCP session handle is empty");
    }
    let Some(sender) = options.mcp_turn_authorization_tx.as_ref() else {
        return Err("MCP turn authorization channel is unavailable");
    };
    let sender = sender.clone();
    let activation = Arc::new(McpTurnActivationState::new());
    let (ack_tx, ack_rx) = oneshot::channel();
    sender
        .send(McpTurnAuthorizationEvent::Begin {
            session_handle_id: session_handle_id.to_owned(),
            context: Box::new(context.clone()),
            activation: Arc::clone(&activation),
            ack: ack_tx,
        })
        .map_err(|_| "MCP turn authorization receiver is unavailable")?;
    if !ack_rx.await.unwrap_or(false) || !activation.activate() {
        activation.close();
        let _ = sender.send(McpTurnAuthorizationEvent::End {
            session_handle_id: session_handle_id.to_owned(),
            generation: activation.generation(),
        });
        return Err("MCP turn authorization was rejected");
    }
    Ok(Some(McpTurnActivationGuard {
        activation,
        session_handle_id: session_handle_id.to_owned(),
        sender,
    }))
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ChildTimingConfig {
    pub(crate) termination_grace: Duration,
    pub(crate) idle_after_response: Duration,
    pub(crate) idle_stall: Duration,
    pub(crate) first_event_timeout: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminationReason {
    Cancelled,
    TimedOut,
    FirstEventTimedOut { timeout_ms: u64 },
    AgyBackgroundIdleStall { idle_ms: u64 },
    OutputLimit,
}

struct PreparedLaunchPlan {
    effective_cwd: PathBuf,
    temp_cwd_guard: Option<TempIsolatedCwd>,
    temp_schema_guard: Option<TempOutputSchemaFile>,
    temp_mcp_config_guard: Option<TempMcpConfigFile>,
    temp_agy_gemini_dir_guard: Option<TempAgyGeminiDir>,
    temp_codex_home_dir_guard: Option<TempCodexHomeDir>,
    binary_path: PathBuf,
    child_env: BTreeMap<String, OsString>,
    agy_home_dir: Option<PathBuf>,
    argv: Vec<OsString>,
    stdin_payload: Option<Vec<u8>>,
}

pub(crate) async fn materialize_temp_mcp_config(
    request: &CliRunRequest,
    options: &CliRunSupervisionOptions,
    workspace_bound: bool,
    validated_image_paths: &[PathBuf],
) -> Result<Option<TempMcpConfigFile>, (ExecutionStatus, CliErrorCode, String)> {
    if options.mounted_mcp_servers.is_empty() {
        return Ok(None);
    }
    let (file_name, payload) = match request.provider {
        CliProvider::Codex => return Ok(None),
        CliProvider::Claude => (
            "mcp-config.json",
            build_claude_mcp_config_json(
                &options.mounted_mcp_servers,
                options.mcp_bridge_token.as_deref(),
            ),
        ),
        CliProvider::Agy => (
            "agy-settings.json",
            build_agy_settings_json(
                request.approval_mode,
                request.enable_web_search,
                workspace_bound,
                validated_image_paths,
                &options.mounted_mcp_servers,
            ),
        ),
    };
    tokio::task::spawn_blocking(move || TempMcpConfigFile::write_json(file_name, &payload))
        .await
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("temporary MCP config join failure: {err}"),
            )
        })?
        .map(Some)
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("failed to create temporary MCP config file: {err}"),
            )
        })
}

pub(crate) async fn materialize_temp_agy_gemini_dir(
    provider: CliProvider,
    agy_home_dir: Option<PathBuf>,
    options: &CliRunSupervisionOptions,
) -> Result<Option<TempAgyGeminiDir>, (ExecutionStatus, CliErrorCode, String)> {
    if provider != CliProvider::Agy {
        return Ok(None);
    }
    let payload = build_agy_mcp_config_json(
        &options.mounted_mcp_servers,
        options.mcp_bridge_token.as_deref(),
    );
    tokio::task::spawn_blocking(move || TempAgyGeminiDir::create(agy_home_dir.as_deref(), &payload))
        .await
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("temporary AGY gemini dir join failure: {err}"),
            )
        })?
        .map(Some)
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("failed to create temporary AGY gemini dir: {err}"),
            )
        })
}

pub(crate) fn resolve_host_codex_dir(child_env: &BTreeMap<String, OsString>) -> Option<PathBuf> {
    child_env
        .get("HOME")
        .filter(|home| !home.is_empty())
        .map(|home| Path::new(home).join(".codex"))
}

pub(crate) async fn materialize_temp_codex_home_dir(
    provider: CliProvider,
    host_codex_dir: Option<PathBuf>,
) -> Result<Option<TempCodexHomeDir>, (ExecutionStatus, CliErrorCode, String)> {
    if provider != CliProvider::Codex {
        return Ok(None);
    }
    tokio::task::spawn_blocking(move || TempCodexHomeDir::create(host_codex_dir.as_deref()))
        .await
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("temporary Codex home dir join failure: {err}"),
            )
        })?
        .map(Some)
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("failed to create temporary Codex home dir: {err}"),
            )
        })
}

pub(crate) fn inject_mcp_bridge_env_if_needed(
    child_env: &mut BTreeMap<String, OsString>,
    provider: CliProvider,
    options: &CliRunSupervisionOptions,
) {
    if provider == CliProvider::Codex
        && options
            .mounted_mcp_servers
            .iter()
            .any(|srv| srv.uses_bridge_auth)
        && let Some(token) = options.mcp_bridge_token.as_deref()
    {
        child_env.insert(MCP_BRIDGE_TOKEN_ENV.to_owned(), OsString::from(token));
    }
}

async fn materialize_temp_output_schema(
    request: &CliRunRequest,
) -> Result<Option<TempOutputSchemaFile>, (ExecutionStatus, CliErrorCode, String)> {
    if request.provider != CliProvider::Codex {
        return Ok(None);
    }
    let Some(schema) = request.output_json_schema.clone() else {
        return Ok(None);
    };
    tokio::task::spawn_blocking(move || TempOutputSchemaFile::write_schema(&schema))
        .await
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("temporary output schema join failure: {err}"),
            )
        })?
        .map(Some)
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("failed to create temporary output schema file: {err}"),
            )
        })
}

struct PreparedTempGuards {
    schema: Option<TempOutputSchemaFile>,
    mcp_config: Option<TempMcpConfigFile>,
    agy_gemini_dir: Option<TempAgyGeminiDir>,
    codex_home_dir: Option<TempCodexHomeDir>,
}

async fn materialize_launch_temp_guards(
    request: &CliRunRequest,
    options: &CliRunSupervisionOptions,
    workspace_bound: bool,
    validated_image_paths: &[PathBuf],
    agy_home_dir: Option<PathBuf>,
    host_codex_dir: Option<PathBuf>,
) -> Result<PreparedTempGuards, (ExecutionStatus, CliErrorCode, String)> {
    let schema = materialize_temp_output_schema(request).await?;
    let mcp_config =
        materialize_temp_mcp_config(request, options, workspace_bound, validated_image_paths)
            .await?;
    let agy_gemini_dir =
        materialize_temp_agy_gemini_dir(request.provider, agy_home_dir, options).await?;
    let codex_home_dir = materialize_temp_codex_home_dir(request.provider, host_codex_dir).await?;
    Ok(PreparedTempGuards {
        schema,
        mcp_config,
        agy_gemini_dir,
        codex_home_dir,
    })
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
    let binary_path = resolve_binary_for_run(
        request.provider,
        request.binary_override.as_deref(),
        configured_path,
        excluded_root,
    )
    .await?;

    let bound_workspace =
        workspace_bound.then_some((effective_cwd.as_path(), effective_cwd.as_path()));
    let mut child_env = build_scrubbed_env_from_with_excluded(
        std::env::vars_os(),
        validated_env_ctx,
        bound_workspace,
        options.home_override.as_deref(),
        excluded_root,
    );
    inject_mcp_bridge_env_if_needed(&mut child_env, request.provider, options);
    let agy_home_dir = child_env.get("HOME").map(PathBuf::from);
    let host_codex_dir = resolve_host_codex_dir(&child_env);
    let guards = materialize_launch_temp_guards(
        request,
        options,
        workspace_bound,
        &validated_image_paths,
        agy_home_dir.clone(),
        host_codex_dir,
    )
    .await?;
    if let Some(codex_dir) = guards.codex_home_dir.as_ref() {
        child_env.insert(
            "CODEX_HOME".to_owned(),
            codex_dir.path().as_os_str().to_os_string(),
        );
    }
    let launch_options = CliLaunchOptions {
        catalog_policy: options.catalog_policy.as_ref(),
        output_schema_file: guards.schema.as_ref().map(TempOutputSchemaFile::path),
        output_json_schema: request.output_json_schema.as_ref(),
        resume_provider_session_id: request.resume_provider_session_id.as_deref(),
        mounted_mcp_servers: &options.mounted_mcp_servers,
        mcp_config_file: guards.mcp_config.as_ref().map(TempMcpConfigFile::path),
        agy_gemini_dir: guards.agy_gemini_dir.as_ref().map(TempAgyGeminiDir::path),
    };
    let launch_cmd = build_cli_launch_command_with_options(
        request.provider,
        &request.model_id,
        &request.effect,
        request.approval_mode,
        request.enable_web_search,
        workspace_bound,
        request.effective_timeout_ms(),
        &validated_image_paths,
        excluded_root,
        &launch_options,
        &request.prompt,
    );
    Ok(PreparedLaunchPlan {
        effective_cwd,
        temp_cwd_guard,
        temp_schema_guard: guards.schema,
        temp_mcp_config_guard: guards.mcp_config,
        temp_agy_gemini_dir_guard: guards.agy_gemini_dir,
        temp_codex_home_dir_guard: guards.codex_home_dir,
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
#[allow(clippy::too_many_lines)]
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
        drop(plan.temp_codex_home_dir_guard);
        drop(plan.temp_agy_gemini_dir_guard);
        drop(plan.temp_mcp_config_guard);
        drop(plan.temp_schema_guard);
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
        first_event_timeout: options.first_event_timeout_ms.map(Duration::from_millis),
    };
    let agy_gemini_dir = plan
        .temp_agy_gemini_dir_guard
        .as_ref()
        .map(|guard| guard.path().to_path_buf());
    let mcp_turn_guard = match begin_mcp_turn_authorization(
        &options,
        options.mcp_session_handle_id.as_deref().unwrap_or(""),
    )
    .await
    {
        Ok(guard) => guard,
        Err(detail) => {
            drop(plan.temp_codex_home_dir_guard);
            drop(plan.temp_agy_gemini_dir_guard);
            drop(plan.temp_mcp_config_guard);
            drop(plan.temp_schema_guard);
            drop(plan.temp_cwd_guard);
            return build_error_response(
                &request,
                workspace_bound,
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                Some(detail.to_owned()),
                started_at,
            );
        }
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
        agy_gemini_dir,
        timing,
        &cancel_token,
        live_tx.as_ref(),
        options.runner_instance_id.clone(),
        options.process_spawned_tx.as_ref(),
        started_at,
    ))
    .await;

    drop(mcp_turn_guard);
    drop(plan.temp_codex_home_dir_guard);
    drop(plan.temp_agy_gemini_dir_guard);
    drop(plan.temp_mcp_config_guard);
    drop(plan.temp_schema_guard);
    drop(plan.temp_cwd_guard);
    response
}

pub(crate) fn resolve_effective_cwd(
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

pub(crate) async fn resolve_binary_for_run(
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
    fn spawn(
        pending: Option<(pipe::Sender, Vec<u8>)>,
    ) -> (Self, Option<tokio::sync::oneshot::Receiver<()>>) {
        let Some((mut stdin_tx, payload)) = pending else {
            return (Self { handle: None }, None);
        };
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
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
    agy_gemini_dir: Option<PathBuf>,
    timing: ChildTimingConfig,
    cancel_token: &CancellationToken,
    live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    runner_instance_id: Option<String>,
    process_spawned_tx: Option<&mpsc::Sender<ProcessOwnershipIdentity>>,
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

    if start_time != IMMEDIATE_EXIT_START_TIME
        && let Some(tx) = process_spawned_tx
    {
        let _ = tx.send(handle.ownership().clone()).await;
    }

    let (stdin_writer_guard, mut prompt_delivered_rx) = StdinWriterGuard::spawn(pending_stdin);
    let mut saw_first_event = false;
    let mut first_event_sleep = if prompt_delivered_rx.is_none() {
        timing
            .first_event_timeout
            .map(|dur| Box::pin(tokio::time::sleep(dur)))
    } else {
        None
    };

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
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let leader_exited = !handle.has_pinned_child();
    let mut termination_reason: Option<TerminationReason> = None;
    let mut agy_watchdog = AgyIdleWatchdog::new(request.provider);

    let mut projector = LiveCliStreamProjector::new(request.provider, agy_home_dir.clone())
        .with_agy_gemini_dir(agy_gemini_dir.clone());
    let mut live_seq: u64 = 0;

    let timeout_sleep = request
        .effective_timeout_ms()
        .map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
    let mut timeout_sleep = timeout_sleep;
    let mut leader_poll_backoff = LEADER_POLL_INITIAL_INTERVAL;
    let mut leader_poll_sleep = Box::pin(tokio::time::sleep(leader_poll_backoff));
    let mut eof_initial_check_done = false;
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

        let agy_idle_deadline = agy_watchdog.next_deadline(timing);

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
                if let Some(idle_ms) =
                    agy_watchdog.on_idle_deadline(&mut projector, &mut live_seq, live_tx)
                {
                    termination_reason = Some(TerminationReason::AgyBackgroundIdleStall { idle_ms });
                    break;
                }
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
                        if n > 0 {
                            saw_first_event = true;
                            first_event_sleep = None;
                        }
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
                        agy_watchdog.on_stdout_bytes(accepted);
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
                        leader_poll_backoff = LEADER_POLL_INITIAL_INTERVAL;
                        leader_poll_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + leader_poll_backoff);
                        agy_watchdog.on_stderr_bytes(accepted, &mut projector, &mut agy_poll);
                        if n > remaining {
                            stderr_truncated = true;
                            termination_reason = Some(TerminationReason::OutputLimit);
                            break;
                        }
                    }
                }
            }
            _ = agy_poll.tick(), if request.provider == CliProvider::Agy => {
                agy_watchdog.on_poll_tick(&mut projector, &mut live_seq, live_tx);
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

    let bounded_stderr = build_bounded_stderr_diagnostic(&stderr_buf);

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
            | TerminationReason::FirstEventTimedOut { .. }
            | TerminationReason::OutputLimit => None,
        } && let Some(recovered) = try_recover_agy_completed_response(
            request,
            &stdout_buf,
            agy_home_dir.as_deref(),
            agy_gemini_dir.as_deref(),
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
                        request.effective_timeout_ms().unwrap_or(0)
                    ))
                }),
            ),
            TerminationReason::FirstEventTimedOut { timeout_ms } => (
                CliErrorCode::CliTimeout,
                Some(format!(
                    "CLI startup stalled: no first event received within {timeout_ms}ms after prompt delivery"
                )),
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
            None,
            diagnostic,
            None,
            projector.current_reasoning_summary(),
            None,
            Vec::new(),
            None,
            false,
        );
    }

    let parsed = match request.provider {
        CliProvider::Codex => parse_codex_output(&stdout_buf),
        CliProvider::Agy => parse_agy_output_with_gemini_dir(
            &stdout_buf,
            agy_home_dir.as_deref(),
            agy_gemini_dir.as_deref(),
        ),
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
            None,
            Some("CLI assistant reply exceeded character limit".to_owned()),
            None,
            projector.current_reasoning_summary(),
            None,
            Vec::new(),
            None,
            false,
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
                agy_gemini_dir.as_deref(),
                reasoning_summary.clone(),
                "agy root turn completed prior to --print-timeout".to_owned(),
                &proc_meta,
            )
        {
            return recovered;
        }
        let (execution_status, error_code, rate_limit) = resolve_cli_failure(
            raw_diagnostic.as_deref(),
            parsed.rate_limit_kind,
            parsed.rate_limit,
        );
        return build_child_response(
            request,
            &proc_meta,
            execution_status,
            Some(error_code),
            rate_limit,
            raw_diagnostic
                .or_else(|| exit_code.map(|code| format!("CLI exited with non-zero code {code}"))),
            None,
            reasoning_summary,
            parsed.usage_receipt,
            parsed.events,
            parsed.provider_session_id,
            false,
        );
    }

    if !parsed.terminal_success || parsed.reply.is_none() {
        return build_child_response(
            request,
            &proc_meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputMissing),
            None,
            raw_diagnostic.or_else(|| Some("CLI exited without an assistant reply".to_owned())),
            None,
            reasoning_summary,
            parsed.usage_receipt,
            parsed.events,
            parsed.provider_session_id,
            false,
        );
    }

    build_child_response(
        request,
        &proc_meta,
        ExecutionStatus::Completed,
        None,
        None,
        parsed.diagnostic,
        parsed.reply,
        reasoning_summary,
        parsed.usage_receipt,
        parsed.events,
        parsed.provider_session_id,
        false,
    )
}

pub(crate) struct ChildProcessMeta {
    pub(crate) workspace_bound: bool,
    pub(crate) exit_code: Option<i32>,
    pub(crate) pid: u32,
    pub(crate) pgid: u32,
    pub(crate) boot_id: String,
    pub(crate) start_time: String,
    pub(crate) reclamation: ProcessReclamationOutcome,
    pub(crate) stdout_truncated: bool,
    pub(crate) stderr_truncated: bool,
    pub(crate) latency_ms: u64,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_child_response(
    request: &CliRunRequest,
    meta: &ChildProcessMeta,
    execution_status: ExecutionStatus,
    error_code: Option<CliErrorCode>,
    rate_limit: Option<CliRateLimitDetail>,
    diagnostic: Option<String>,
    reply: Option<String>,
    reasoning_summary: Option<String>,
    usage_receipt: Option<CliExecutionUsageReceipt>,
    events: Vec<crate::types::CliEventMetadata>,
    provider_session_id: Option<String>,
    warm_hit: bool,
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
        rate_limit,
        diagnostic: diagnostic.map(|d| truncate_prefix_chars(&d, MAX_DIAGNOSTIC_CHARS)),
        exit_code: meta.exit_code,
        reply,
        reasoning_summary,
        usage_receipt,
        events,
        pid: (meta.start_time != IMMEDIATE_EXIT_START_TIME).then_some(meta.pid),
        pgid: (meta.start_time != IMMEDIATE_EXIT_START_TIME).then_some(meta.pgid),
        boot_id: (meta.start_time != IMMEDIATE_EXIT_START_TIME).then(|| meta.boot_id.clone()),
        process_start_time: (meta.start_time != IMMEDIATE_EXIT_START_TIME)
            .then(|| meta.start_time.clone()),
        stdout_truncated: meta.stdout_truncated,
        stderr_truncated: meta.stderr_truncated,
        latency_ms: meta.latency_ms,
        provider_session_id,
        warm_hit,
        session_trace: None,
    }
}

pub(crate) fn try_recover_agy_completed_response(
    request: &CliRunRequest,
    stdout_buf: &[u8],
    agy_home_dir: Option<&Path>,
    agy_gemini_dir: Option<&Path>,
    projector_reasoning: Option<String>,
    diagnostic_note: String,
    meta: &ChildProcessMeta,
) -> Option<CliRunResponse> {
    if request.provider != CliProvider::Agy {
        return None;
    }
    let Ok(parsed) =
        parse_agy_recovery_output_with_gemini_dir(stdout_buf, agy_home_dir, agy_gemini_dir)
    else {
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
            None,
            Some("CLI assistant reply exceeded character limit".to_owned()),
            None,
            projector_reasoning,
            None,
            Vec::new(),
            None,
            false,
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
        None,
        Some(diagnostic_note),
        Some(reply),
        parsed.reasoning_summary.or(projector_reasoning),
        parsed.usage_receipt,
        parsed.events,
        parsed.provider_session_id,
        false,
    ))
}

pub(crate) fn build_bounded_stderr_diagnostic(stderr_buf: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr_buf).trim().to_owned();
    (!text.is_empty()).then(|| truncate_prefix_chars(&text, MAX_DIAGNOSTIC_CHARS))
}

/// Shared AGY background-idle watchdog monitoring stderr idle markers,
/// stdout activity resets, and `transcript.jsonl` / task-log progress.
pub(crate) struct AgyIdleWatchdog {
    provider: CliProvider,
    stderr_pending_line: Vec<u8>,
    idle_since: Option<tokio::time::Instant>,
    reply_ready: bool,
}

impl AgyIdleWatchdog {
    pub(crate) const fn new(provider: CliProvider) -> Self {
        Self {
            provider,
            stderr_pending_line: Vec::new(),
            idle_since: None,
            reply_ready: false,
        }
    }

    pub(crate) fn next_deadline(&self, timing: ChildTimingConfig) -> Option<tokio::time::Instant> {
        self.idle_since.map(|since| {
            let budget = if self.reply_ready {
                timing.idle_after_response
            } else {
                timing.idle_stall
            };
            since + budget
        })
    }

    pub(crate) fn on_stdout_bytes(&mut self, bytes: &[u8]) {
        if self.provider == CliProvider::Agy && bytes.iter().any(|b| !b.is_ascii_whitespace()) {
            self.idle_since = None;
            self.reply_ready = false;
        }
    }

    pub(crate) fn on_stderr_bytes(
        &mut self,
        accepted: &[u8],
        projector: &mut LiveCliStreamProjector,
        agy_poll: &mut tokio::time::Interval,
    ) {
        if self.provider == CliProvider::Agy
            && scan_stderr_for_agy_idle(accepted, &mut self.stderr_pending_line)
            && self.idle_since.is_none()
        {
            self.idle_since = Some(tokio::time::Instant::now());
            self.reply_ready = projector.check_agy_reply_ready();
            agy_poll.reset();
        }
    }

    pub(crate) fn on_poll_tick(
        &mut self,
        projector: &mut LiveCliStreamProjector,
        live_seq: &mut u64,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    ) {
        let _ = self.poll_inner(projector, live_seq, live_tx, false);
    }

    pub(crate) fn on_idle_deadline(
        &mut self,
        projector: &mut LiveCliStreamProjector,
        live_seq: &mut u64,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
    ) -> Option<u64> {
        self.poll_inner(projector, live_seq, live_tx, true)
    }

    fn poll_inner(
        &mut self,
        projector: &mut LiveCliStreamProjector,
        live_seq: &mut u64,
        live_tx: Option<&mpsc::Sender<StreamOutboundEvent>>,
        on_deadline: bool,
    ) -> Option<u64> {
        let (maybe_evt, transcript_advanced) =
            projector.poll_transcript_with_progress(*live_seq + 1);
        if let Some(evt) = maybe_evt {
            *live_seq += 1;
            if let Some(tx) = live_tx {
                let _ = tx.try_send(StreamOutboundEvent::Live(evt));
            }
            self.idle_since = None;
            self.reply_ready = false;
            return None;
        }
        let should_refresh = if on_deadline {
            transcript_advanced && !self.reply_ready
        } else {
            transcript_advanced && self.idle_since.is_some()
        };
        if should_refresh {
            if projector.check_agy_reply_ready() {
                self.reply_ready = true;
            } else {
                self.idle_since = Some(tokio::time::Instant::now());
                self.reply_ready = false;
            }
            return None;
        }
        if on_deadline {
            Some(self.idle_since.map_or(0, |since| {
                u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
            }))
        } else {
            None
        }
    }
}

pub(crate) fn format_agy_idle_stall_diagnostic(idle_ms: u64, stderr_diag: Option<&str>) -> String {
    match stderr_diag.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => format!(
            "agy halted on stalled background task(s) with no response after {idle_ms}ms ({raw})"
        ),
        None => {
            format!("agy halted on stalled background task(s) with no response after {idle_ms}ms")
        }
    }
}

pub(crate) fn scan_stderr_for_agy_idle(mut bytes: &[u8], pending_line: &mut Vec<u8>) -> bool {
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

pub(crate) fn build_error_response(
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
        rate_limit: None,
        diagnostic: diagnostic.map(|d| truncate_prefix_chars(&d, MAX_DIAGNOSTIC_CHARS)),
        exit_code: None,
        reply: None,
        reasoning_summary: None,
        usage_receipt: None,
        events: Vec::new(),
        pid: None,
        pgid: None,
        boot_id: None,
        process_start_time: None,
        stdout_truncated: false,
        stderr_truncated: false,
        latency_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
        provider_session_id: None,
        warm_hit: false,
        session_trace: None,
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
            cancel_on_disconnect: None,
            priority_lane: None,
            acquire_timeout_ms: None,
            output_json_schema: None,
            session_key: None,
            keep_alive_ttl_ms: None,
            resume_provider_session_id: None,
            mcp_profile_hash: None,
            mcp_mount_policy: None,
            driver_epoch: None,
            first_event_timeout_ms: None,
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

    #[tokio::test]
    async fn supervise_cli_run_codex_isolates_codex_home_with_empty_config_and_cleans_up()
    -> TestResult {
        let dir = TempIsolatedCwd::new("heterarchy-codex-home-proc-")?;
        let fake_home = dir.path().join("home");
        let host_codex = fake_home.join(".codex");
        fs::create_dir_all(&host_codex)?;
        fs::write(
            host_codex.join("config.toml"),
            "[mcp_servers.codegraph]\ncommand = \"codegraph\"\n",
        )?;
        fs::write(host_codex.join("auth.json"), r#"{"token":"host-ok"}"#)?;

        let script = dir.path().join("mock-codex");
        fs::write(
            &script,
            "#!/bin/sh\n\
             [ -n \"$CODEX_HOME\" ] || exit 11\n\
             [ ! -s \"$CODEX_HOME/config.toml\" ] || exit 12\n\
             [ -f \"$CODEX_HOME/auth.json\" ] || exit 13\n\
             printf '{\"type\":\"item.completed\",\"item\":{\"id\":\"m1\",\"type\":\"agent_message\",\"text\":\"%s\"}}\\n' \"$CODEX_HOME\"\n",
        )?;
        let mut perms = fs::metadata(&script)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms)?;
        let script_str = script.to_str().ok_or("utf8")?;

        let req = make_mock_codex_request("run-codex-home-isolation", script_str, 5_000);
        let options = CliRunSupervisionOptions {
            home_override: Some(fake_home.clone()),
            ..CliRunSupervisionOptions::default()
        };
        let response = supervise_cli_run(
            req,
            ValidatedEnvContext::default(),
            options,
            CancellationToken::new(),
            None,
        )
        .await;
        assert_eq!(response.execution_status, ExecutionStatus::Completed);
        let isolated_codex_home = response.reply.ok_or("missing reply")?;
        assert_ne!(Path::new(&isolated_codex_home), host_codex.as_path());
        assert!(!Path::new(&isolated_codex_home).exists());
        Ok(())
    }
}
