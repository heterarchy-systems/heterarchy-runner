//! Durable local state storage for `heterarchy-runner`: atomic `CliConfig`
//! persistence, active process ledger with boot-time orphan sweep support, and
//! append-only spilled `Reaped` protected-run receipt journaling.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use heterarchy_runner_core::{CliConfig, ProcessOwnershipIdentity, ProtectedProcessIdentity};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const CLI_CONFIG_FILE_NAME: &str = "cli_config.json";
const ACTIVE_PROCESSES_FILE_NAME: &str = "active_processes.json";
const RECEIPT_JOURNAL_PREFIX: &str = "protected_receipts_";
const RECEIPT_JOURNAL_SUFFIX: &str = ".jsonl";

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

/// Summary of the boot-time orphan `-pgid` reclamation sweep performed on startup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootSweepReport {
    pub swept_run_ids: Vec<String>,
    pub skipped_count: usize,
    pub failed_run_ids: Vec<String>,
}

/// Validated local runtime state directory owning persisted Runner files.
#[derive(Debug)]
pub(crate) struct RuntimeStateDir {
    root: PathBuf,
}

impl RuntimeStateDir {
    /// Prepare and validate the runtime state directory, creating it if absent.
    ///
    /// # Errors
    /// Returns [`io::Error`] if the path contains NUL bytes, cannot be created,
    /// or points to a non-directory entry.
    pub(crate) fn prepare(dir: &Path) -> io::Result<Self> {
        if dir.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "state_dir cannot contain NUL bytes",
            ));
        }
        fs::create_dir_all(dir)?;
        let metadata = fs::metadata(dir)?;
        if !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("state_dir {} is not a directory", dir.display()),
            ));
        }
        Ok(Self {
            root: dir.to_path_buf(),
        })
    }

    #[must_use]
    pub(crate) fn receipt_journal_path(&self, runner_instance_id: &str) -> PathBuf {
        self.root.join(format!(
            "{RECEIPT_JOURNAL_PREFIX}{runner_instance_id}{RECEIPT_JOURNAL_SUFFIX}"
        ))
    }

    /// Remove stale receipt journals belonging to previous Runner daemon instances.
    pub(crate) fn cleanup_stale_receipt_journals(&self, current_instance_id: &str) {
        let current_name =
            format!("{RECEIPT_JOURNAL_PREFIX}{current_instance_id}{RECEIPT_JOURNAL_SUFFIX}");
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if name.starts_with(RECEIPT_JOURNAL_PREFIX)
                && name.ends_with(RECEIPT_JOURNAL_SUFFIX)
                && name != current_name
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// Load persisted [`CliConfig`] if present and valid.
    #[must_use]
    pub(crate) fn load_cli_config(&self) -> Option<CliConfig> {
        let path = self.root.join(CLI_CONFIG_FILE_NAME);
        let raw = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return None,
            Err(err) => {
                tracing::warn!(path = %path.display(), %err, "failed to read persisted cli_config.json");
                return None;
            }
        };
        match serde_json::from_slice::<CliConfig>(&raw) {
            Ok(config) => Some(config),
            Err(err) => {
                tracing::warn!(path = %path.display(), %err, "ignoring malformed persisted cli_config.json");
                None
            }
        }
    }

    /// Atomically persist [`CliConfig`] to `<state_dir>/cli_config.json`.
    ///
    /// # Errors
    /// Returns [`io::Error`] if serialization or atomic file replacement fails.
    pub(crate) fn save_cli_config(&self, config: &CliConfig) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(config)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        atomic_write_file(&self.root, CLI_CONFIG_FILE_NAME, &bytes)
    }

    /// Load previously recorded active process entries for boot-time orphan sweep.
    #[must_use]
    pub(crate) fn load_active_processes(&self) -> Vec<ActiveProcessLedgerEntry> {
        let path = self.root.join(ACTIVE_PROCESSES_FILE_NAME);
        let raw = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Vec::new(),
            Err(err) => {
                tracing::warn!(path = %path.display(), %err, "failed to read persisted active_processes.json");
                return Vec::new();
            }
        };
        match serde_json::from_slice::<Vec<ActiveProcessLedgerEntry>>(&raw) {
            Ok(entries) => entries,
            Err(err) => {
                tracing::warn!(path = %path.display(), %err, "ignoring malformed persisted active_processes.json");
                Vec::new()
            }
        }
    }

    /// Atomically persist the current active process ledger snapshot.
    ///
    /// # Errors
    /// Returns [`io::Error`] if serialization or atomic file replacement fails.
    pub(crate) fn save_active_processes(
        &self,
        entries: &[ActiveProcessLedgerEntry],
    ) -> io::Result<()> {
        let bytes = serde_json::to_vec(entries)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        atomic_write_file(&self.root, ACTIVE_PROCESSES_FILE_NAME, &bytes)
    }
}

fn atomic_write_file(dir: &Path, file_name: &str, bytes: &[u8]) -> io::Result<()> {
    let tmp_name = format!(".{file_name}.tmp.{}", Uuid::new_v4());
    let tmp_path = dir.join(tmp_name);
    let target_path = dir.join(file_name);

    let write_result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, &target_path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

/// Compact handle pointing to a spilled terminal `Reaped` receipt record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpillHandle {
    File { offset: u64, len: u32 },
    InMemory(usize),
}

#[derive(Debug, Serialize, Deserialize)]
struct SpilledReceiptRecord {
    run_id: String,
    process_identity: Option<ProtectedProcessIdentity>,
}

#[derive(Debug)]
enum SpillBackend {
    File {
        path: PathBuf,
        file: Option<File>,
    },
    InMemory {
        records: Vec<Option<ProtectedProcessIdentity>>,
    },
}

/// Bounded-memory overflow store for terminal `Reaped` protected-run receipts.
#[derive(Debug)]
pub(crate) struct ProtectedReceiptSpillStore {
    backend: SpillBackend,
}

impl ProtectedReceiptSpillStore {
    #[must_use]
    pub(crate) const fn file(path: PathBuf) -> Self {
        Self {
            backend: SpillBackend::File { path, file: None },
        }
    }

    #[must_use]
    pub(crate) const fn in_memory() -> Self {
        Self {
            backend: SpillBackend::InMemory {
                records: Vec::new(),
            },
        }
    }

    /// Persist a terminal `Reaped` receipt record and return its lookup handle.
    ///
    /// # Errors
    /// Returns [`io::Error`] if writing or flushing the journal fails.
    pub(crate) fn spill(
        &mut self,
        run_id: &str,
        process_identity: Option<&ProtectedProcessIdentity>,
    ) -> io::Result<SpillHandle> {
        match &mut self.backend {
            SpillBackend::File { path, file } => {
                let handle = if let Some(existing) = file.as_mut() {
                    existing
                } else {
                    let opened = OpenOptions::new()
                        .create(true)
                        .read(true)
                        .write(true)
                        .truncate(false)
                        .open(&*path)?;
                    file.insert(opened)
                };
                let record = SpilledReceiptRecord {
                    run_id: run_id.to_owned(),
                    process_identity: process_identity.cloned(),
                };
                let mut encoded = serde_json::to_vec(&record)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                encoded.push(b'\n');
                let len = u32::try_from(encoded.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "spilled receipt exceeds u32")
                })?;
                let offset = handle.seek(SeekFrom::End(0))?;
                handle.write_all(&encoded)?;
                handle.flush()?;
                Ok(SpillHandle::File { offset, len })
            }
            SpillBackend::InMemory { records } => {
                let idx = records.len();
                records.push(process_identity.cloned());
                Ok(SpillHandle::InMemory(idx))
            }
        }
    }

    /// Read back a previously spilled `Reaped` receipt's process identity.
    ///
    /// # Errors
    /// Returns [`io::Error`] if seeking, reading, or decoding the journal record fails.
    pub(crate) fn read(
        &mut self,
        handle: SpillHandle,
    ) -> io::Result<Option<ProtectedProcessIdentity>> {
        match (&mut self.backend, handle) {
            (SpillBackend::File { path, file }, SpillHandle::File { offset, len }) => {
                let reader = if let Some(existing) = file.as_mut() {
                    existing
                } else {
                    let opened = OpenOptions::new().read(true).write(true).open(&*path)?;
                    file.insert(opened)
                };
                let len_usize = usize::try_from(len).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid spilled record length")
                })?;
                reader.seek(SeekFrom::Start(offset))?;
                let mut buf = vec![0_u8; len_usize];
                reader.read_exact(&mut buf)?;
                let decoded: SpilledReceiptRecord = serde_json::from_slice(&buf)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                Ok(decoded.process_identity)
            }
            (SpillBackend::InMemory { records }, SpillHandle::InMemory(idx)) => {
                Ok(records.get(idx).cloned().flatten())
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "spill handle does not match store backend",
            )),
        }
    }
}
