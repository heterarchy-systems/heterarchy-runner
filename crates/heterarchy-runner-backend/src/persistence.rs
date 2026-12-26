//! Private runtime state directory holding the CLI config, the active process
//! ledger used by the boot-time orphan sweep, and protected-run receipt journals.

mod receipt_journal;

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use heterarchy_runner_core::{CliConfig, ProcessOwnershipIdentity};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub(crate) use self::receipt_journal::{
    MAX_RECEIPT_JOURNAL_RECORDS, ProtectedReceiptSpillStore, SpillHandle,
};

const CLI_CONFIG_FILE_NAME: &str = "cli_config.json";
const ACTIVE_PROCESSES_FILE_NAME: &str = "active_processes.json";

/// Persisted active child process group record used for crash-restart orphan sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveProcessLedgerEntry {
    pub run_id: String,
    pub pid: u32,
    pub pgid: u32,
    pub boot_id: String,
    pub start_time: String,
}

impl ActiveProcessLedgerEntry {
    #[must_use]
    pub fn from_ownership(run_id: String, identity: ProcessOwnershipIdentity) -> Self {
        Self {
            run_id,
            pid: identity.pid,
            pgid: identity.pgid,
            boot_id: identity.boot_id,
            start_time: identity.start_time,
        }
    }

    #[must_use]
    pub fn to_ownership_identity(&self) -> ProcessOwnershipIdentity {
        ProcessOwnershipIdentity {
            pid: self.pid,
            pgid: self.pgid,
            boot_id: self.boot_id.clone(),
            start_time: self.start_time.clone(),
        }
    }
}

fn invalid_input(message: impl Into<Box<dyn Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn invalid_data(message: impl Into<Box<dyn Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn permission_denied(message: impl Into<Box<dyn Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// Validated local runtime state directory owning persisted Runner files.
#[derive(Debug)]
pub(crate) struct RuntimeStateDir {
    root: PathBuf,
    owner_uid: u32,
}

impl RuntimeStateDir {
    /// Prepare a private, non-symlink runtime state directory, creating it if absent.
    ///
    /// # Errors
    /// Returns [`io::Error`] if the path is relative, contains NUL bytes, cannot
    /// be created, is a symlink/non-directory, or is not owner-only and owned by
    /// the same user as `home_override` (or `HOME` when unset).
    pub(crate) fn prepare(dir: &Path, home_override: Option<&Path>) -> io::Result<Self> {
        if dir.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(invalid_input("state_dir cannot contain NUL bytes"));
        }
        if !dir.is_absolute() {
            return Err(invalid_input("state_dir must be an absolute path"));
        }
        if let Err(error) = fs::symlink_metadata(dir) {
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error);
            }
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }

        let metadata = fs::symlink_metadata(dir)?;
        if !metadata.file_type().is_dir() {
            return Err(invalid_input(format!(
                "state_dir {} must be a real directory",
                dir.display()
            )));
        }
        let home_metadata = match home_override {
            Some(home) => fs::metadata(home)?,
            None => fs::metadata(
                std::env::var_os("HOME").ok_or_else(|| permission_denied("HOME is unavailable"))?,
            )?,
        };
        if !home_metadata.is_dir() || metadata.uid() != home_metadata.uid() {
            return Err(permission_denied(
                "state_dir must be owned by the HOME directory owner",
            ));
        }
        if metadata.mode() & 0o777 != 0o700 {
            return Err(permission_denied("state_dir must have mode 0700"));
        }
        Ok(Self {
            root: dir.to_path_buf(),
            owner_uid: metadata.uid(),
        })
    }

    /// Load the persisted [`CliConfig`] if present, failing closed on I/O or malformed JSON.
    pub(crate) fn load_cli_config(&self) -> io::Result<Option<CliConfig>> {
        self.load_json(CLI_CONFIG_FILE_NAME)
    }

    pub(crate) fn save_cli_config(&self, config: &CliConfig) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(config).map_err(invalid_data)?;
        self.replace_file(CLI_CONFIG_FILE_NAME, &bytes)
    }

    /// Load recorded process entries for the boot-time orphan sweep, failing closed on I/O or
    /// malformed JSON.
    pub(crate) fn load_active_processes(&self) -> io::Result<Vec<ActiveProcessLedgerEntry>> {
        Ok(self
            .load_json(ACTIVE_PROCESSES_FILE_NAME)?
            .unwrap_or_default())
    }

    pub(crate) fn save_active_processes(
        &self,
        entries: &[ActiveProcessLedgerEntry],
    ) -> io::Result<()> {
        let bytes = serde_json::to_vec(entries).map_err(invalid_data)?;
        self.replace_file(ACTIVE_PROCESSES_FILE_NAME, &bytes)
    }

    fn load_json<T: DeserializeOwned>(&self, file_name: &str) -> io::Result<Option<T>> {
        let path = self.root.join(file_name);
        let raw = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|err| invalid_data(format!("malformed persisted {}: {err}", path.display())))
    }

    /// Replace `file_name` through a synced private temporary file, so a crash leaves the old or
    /// the new content, never a partial one.
    fn replace_file(&self, file_name: &str, bytes: &[u8]) -> io::Result<()> {
        let tmp_path = self
            .root
            .join(format!(".{file_name}.tmp.{}", Uuid::new_v4()));
        let result = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .and_then(|mut file| {
                file.write_all(bytes)?;
                file.sync_all()
            })
            .and_then(|()| fs::rename(&tmp_path, self.root.join(file_name)));
        if result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn state_directory_creation_is_private_and_symlink_is_rejected() -> TestResult {
        let temp = heterarchy_runner_core::TempIsolatedCwd::new("runner-private-state-")?;
        let state_path = temp.path().join("state");
        let _state_dir = RuntimeStateDir::prepare(&state_path, None)?;
        assert_eq!(
            fs::symlink_metadata(&state_path)?.permissions().mode() & 0o777,
            0o700
        );

        let link_path = temp.path().join("state-link");
        symlink(&state_path, &link_path)?;
        let error = RuntimeStateDir::prepare(&link_path, None)
            .err()
            .ok_or("state directory symlink was accepted")?;
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        Ok(())
    }

    #[test]
    fn preexisting_state_directory_with_group_access_is_rejected_unchanged() -> TestResult {
        let temp = heterarchy_runner_core::TempIsolatedCwd::new("runner-state-mode-")?;
        let state_path = temp.path().join("state");
        fs::create_dir(&state_path)?;
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o750))?;

        let error = RuntimeStateDir::prepare(&state_path, None)
            .err()
            .ok_or("group-accessible state directory was accepted")?;
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            fs::symlink_metadata(&state_path)?.permissions().mode() & 0o777,
            0o750
        );
        Ok(())
    }
}
