//! `/bin/ps` process-table inspection and the cached OS boot identifier.

use std::fs;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use super::{IMMEDIATE_EXIT_START_TIME, ProcessError, ProcessOwnershipIdentity};

const PS_BINARY: &str = "/bin/ps";
const MACOS_SYSCTL_BINARY: &str = "/usr/sbin/sysctl";
const LINUX_BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

static CACHED_BOOT_ID: OnceLock<String> = OnceLock::new();

#[derive(Debug)]
pub(super) struct ObservedProcessLeader {
    pid: u32,
    pub(super) pgid: u32,
    pub(super) is_zombie: bool,
    pub(super) start_time: String,
}

impl ObservedProcessLeader {
    /// Whether this process is still the one recorded in `ownership`, not a reused pid.
    pub(super) fn matches(&self, ownership: &ProcessOwnershipIdentity) -> bool {
        self.pid == ownership.pid
            && self.pgid == ownership.pgid
            && (ownership.start_time == IMMEDIATE_EXIT_START_TIME
                || self.start_time == ownership.start_time)
    }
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
        let raw = fs::read_to_string(LINUX_BOOT_ID_PATH).map_err(|err| {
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

/// `lstart` follows the locale and time zone, yet it is stored and compared across Runner restarts.
fn run_ps(args: &[&str]) -> Result<std::process::Output, ProcessError> {
    Command::new(PS_BINARY)
        .args(args)
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .stdin(Stdio::null())
        .output()
        .map_err(|err| {
            ProcessError::ProcessProbeFailed(format!(
                "failed to execute {PS_BINARY} {}: {err}",
                args.join(" ")
            ))
        })
}

fn is_zombie_state(state: &str) -> bool {
    state.starts_with(['Z', 'z'])
}

pub(super) fn inspect_process_leader(
    pid: u32,
) -> Result<Option<ObservedProcessLeader>, ProcessError> {
    #[cfg(target_os = "linux")]
    if let Some(linux_obs) = inspect_linux_proc_leader(pid) {
        return Ok(linux_obs);
    }

    let output = run_ps(&["-o", "pid=,pgid=,state=,lstart=", "-p", &pid.to_string()])?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let Some(row) = stdout.lines().map(str::trim).find(|line| !line.is_empty()) else {
        if stderr.trim().is_empty() || stderr.contains("process id too large") {
            return Ok(None);
        }
        return Err(ProcessError::ProcessProbeFailed(format!(
            "{PS_BINARY} failed for pid {pid}: {}",
            stderr.trim()
        )));
    };
    parse_ps_leader_row(row)
        .map(Some)
        .ok_or_else(|| ProcessError::ProcessProbeParse(row.to_owned()))
}

/// Parse `pid pgid state lstart`, where `lstart` itself contains spaces.
fn parse_ps_leader_row(row: &str) -> Option<ObservedProcessLeader> {
    let (pid, rest) = row.split_once(char::is_whitespace)?;
    let (group, rest) = rest.trim_start().split_once(char::is_whitespace)?;
    let (state, start_time) = rest.trim_start().split_once(char::is_whitespace)?;
    let start_time = start_time.trim();
    (!start_time.is_empty()).then_some(ObservedProcessLeader {
        pid: pid.parse().ok()?,
        pgid: group.parse().ok()?,
        is_zombie: is_zombie_state(state),
        start_time: start_time.to_owned(),
    })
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
        is_zombie: is_zombie_state(state),
        start_time: format!("proc-ticks:{start_ticks}"),
    }))
}

/// Count the members of `target_pgid` that still execute (zombies excluded).
pub(super) fn count_live_group_members(target_pgid: u32) -> Result<usize, ProcessError> {
    let output = run_ps(&["-axo", "pgid=,state="])?;
    if !output.status.success() {
        return Err(ProcessError::ProcessProbeFailed(format!(
            "{PS_BINARY} -axo exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let mut live = 0;
    for row in String::from_utf8_lossy(&output.stdout).lines() {
        let mut tokens = row.split_whitespace();
        let Some(pgid) = tokens.next() else {
            continue;
        };
        let (Ok(pgid), Some(state)) = (pgid.parse::<u32>(), tokens.next()) else {
            return Err(ProcessError::ProcessProbeParse(row.to_owned()));
        };
        live += usize::from(pgid == target_pgid && !is_zombie_state(state));
    }
    Ok(live)
}
