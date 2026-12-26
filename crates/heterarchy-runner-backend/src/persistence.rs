//! Durable local state storage for `heterarchy-runner`: atomic `CliConfig`
//! persistence, active process ledger with boot-time orphan sweep support, and
//! append-only spilled `Reaped` protected-run receipt journaling.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use heterarchy_runner_core::{
    CliConfig, ProcessOwnershipIdentity, ProtectedProcessIdentity, validate_run_id,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const CLI_CONFIG_FILE_NAME: &str = "cli_config.json";
const ACTIVE_PROCESSES_FILE_NAME: &str = "active_processes.json";
const RECEIPT_JOURNAL_PREFIX: &str = "protected_receipts_";
const RECEIPT_JOURNAL_SUFFIX: &str = ".jsonl";
pub(crate) const MAX_RECOVERED_UNKNOWN_RECEIPTS: usize = 4_096;
pub(crate) const MAX_SPILLED_REAPED_RECEIPTS: usize = 4_096;
const MAX_RECEIPT_JOURNAL_RECORDS: usize = MAX_RECOVERED_UNKNOWN_RECEIPTS;
const MAX_RECEIPT_JOURNAL_RECORD_BYTES: usize = 1_024;
const MAX_RECEIPT_JOURNAL_BYTES: u64 =
    (MAX_RECEIPT_JOURNAL_RECORDS * MAX_RECEIPT_JOURNAL_RECORD_BYTES) as u64;
const MAX_PREVIOUS_RECEIPT_JOURNALS: usize = 8;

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

/// Validated local runtime state directory owning persisted Runner files.
#[derive(Debug)]
pub(crate) struct RuntimeStateDir {
    root: PathBuf,
    home_override: Option<PathBuf>,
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
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "state_dir cannot contain NUL bytes",
            ));
        }
        if !dir.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "state_dir must be an absolute path",
            ));
        }

        let existed = match fs::symlink_metadata(dir) {
            Ok(metadata) => {
                if !metadata.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("state_dir {} must be a real directory", dir.display()),
                    ));
                }
                true
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        if !existed {
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }

        let metadata = fs::symlink_metadata(dir)?;
        if !metadata.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("state_dir {} must be a real directory", dir.display()),
            ));
        }
        let home_metadata = resolve_owner_home_metadata(home_override)?;
        if !home_metadata.is_dir() || metadata.uid() != home_metadata.uid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "state_dir must be owned by the HOME directory owner",
            ));
        }
        if metadata.mode() & 0o777 != 0o700 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "state_dir must have mode 0700",
            ));
        }
        Ok(Self {
            root: dir.to_path_buf(),
            home_override: home_override.map(Path::to_path_buf),
        })
    }

    #[must_use]
    pub(crate) fn receipt_journal_path(&self, runner_instance_id: &str) -> PathBuf {
        self.root.join(format!(
            "{RECEIPT_JOURNAL_PREFIX}{runner_instance_id}{RECEIPT_JOURNAL_SUFFIX}"
        ))
    }

    /// Read bounded prior-instance receipt identifiers as unknown evidence.
    ///
    /// Every prior-instance record is downgraded to an identifier only. Its old
    /// outcome and process identity cannot authorize a current run.
    ///
    /// # Errors
    /// Returns [`io::Error`] for an unreadable, unsafe, malformed, oversized, or
    /// excessive set of prior journals so their evidence is never silently lost.
    pub(crate) fn load_previous_receipt_run_ids(
        &self,
        current_instance_id: &str,
    ) -> io::Result<BTreeSet<String>> {
        let mut run_ids = BTreeSet::new();
        for candidate in self.previous_receipt_journal_candidates(current_instance_id)? {
            Self::read_previous_receipt_journal(&candidate, &mut run_ids)?;
        }
        Ok(run_ids)
    }

    fn previous_receipt_journal_candidates(
        &self,
        current_instance_id: &str,
    ) -> io::Result<Vec<PathBuf>> {
        let current_name =
            format!("{RECEIPT_JOURNAL_PREFIX}{current_instance_id}{RECEIPT_JOURNAL_SUFFIX}");
        let mut candidates = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if !name.starts_with(RECEIPT_JOURNAL_PREFIX)
                || !name.ends_with(RECEIPT_JOURNAL_SUFFIX)
                || name == current_name
            {
                continue;
            }
            let Some(instance_id) = name
                .strip_prefix(RECEIPT_JOURNAL_PREFIX)
                .and_then(|value| value.strip_suffix(RECEIPT_JOURNAL_SUFFIX))
            else {
                continue;
            };
            if Uuid::parse_str(instance_id).is_err() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid prior receipt journal name {name:?}"),
                ));
            }
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "prior receipt journal {} is not a regular file",
                        path.display()
                    ),
                ));
            }
            self.validate_private_file(&path, &metadata)?;
            if metadata.len() > MAX_RECEIPT_JOURNAL_BYTES || metadata.nlink() != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "prior receipt journal {} exceeds safe bounds",
                        path.display()
                    ),
                ));
            }
            if candidates.len() >= MAX_PREVIOUS_RECEIPT_JOURNALS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many prior receipt journals to recover safely",
                ));
            }
            candidates.push(path);
        }
        Ok(candidates)
    }

    fn read_previous_receipt_journal(
        candidate: &Path,
        run_ids: &mut BTreeSet<String>,
    ) -> io::Result<()> {
        let mut file = File::open(candidate)?;
        let mut bytes = Vec::new();
        std::io::Read::by_ref(&mut file)
            .take(MAX_RECEIPT_JOURNAL_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECEIPT_JOURNAL_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("prior receipt journal {} is oversized", candidate.display()),
            ));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        if !bytes.ends_with(b"\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "prior receipt journal {} has a partial record",
                    candidate.display()
                ),
            ));
        }
        for line in bytes[..bytes.len() - 1].split(|byte| *byte == b'\n') {
            if line.is_empty() || line.len() > MAX_RECEIPT_JOURNAL_RECORD_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "prior receipt journal {} has an invalid record size",
                        candidate.display()
                    ),
                ));
            }
            let record: SpilledReceiptRecord = serde_json::from_slice(line).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "prior receipt journal {} has invalid JSON: {error}",
                        candidate.display()
                    ),
                )
            })?;
            validate_run_id(record.run_id()).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "prior receipt journal {} has an invalid run_id: {error}",
                        candidate.display()
                    ),
                )
            })?;
            run_ids.insert(record.into_run_id());
            if run_ids.len() > MAX_RECOVERED_UNKNOWN_RECEIPTS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "prior receipt journal {} exceeds the unknown-evidence recovery bound",
                        candidate.display()
                    ),
                ));
            }
        }
        Ok(())
    }

    fn validate_private_file(&self, path: &Path, metadata: &fs::Metadata) -> io::Result<()> {
        let home_metadata = resolve_owner_home_metadata(self.home_override.as_deref())?;
        if !home_metadata.is_dir() || metadata.uid() != home_metadata.uid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("receipt journal {} has an unexpected owner", path.display()),
            ));
        }
        if metadata.mode() & 0o777 != 0o600 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("receipt journal {} must have mode 0600", path.display()),
            ));
        }
        Ok(())
    }

    /// Remove previous journals only after their identifiers have been copied
    /// into the current journal as `Unknown` records.
    pub(crate) fn cleanup_stale_receipt_journals(
        &self,
        current_instance_id: &str,
    ) -> io::Result<()> {
        let current_name =
            format!("{RECEIPT_JOURNAL_PREFIX}{current_instance_id}{RECEIPT_JOURNAL_SUFFIX}");
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if name.starts_with(RECEIPT_JOURNAL_PREFIX)
                && name.ends_with(RECEIPT_JOURNAL_SUFFIX)
                && name != current_name
            {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    /// Load persisted [`CliConfig`] if present, failing closed on I/O or malformed JSON.
    ///
    /// # Errors
    /// Returns [`io::Error`] if `cli_config.json` exists but cannot be read or parsed.
    pub(crate) fn load_cli_config(&self) -> io::Result<Option<CliConfig>> {
        let path = self.root.join(CLI_CONFIG_FILE_NAME);
        let raw = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let config = serde_json::from_slice::<CliConfig>(&raw).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed persisted {}: {err}", path.display()),
            )
        })?;
        Ok(Some(config))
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

    /// Load previously recorded active process entries for boot-time orphan sweep,
    /// failing closed on I/O or malformed JSON.
    ///
    /// # Errors
    /// Returns [`io::Error`] if `active_processes.json` exists but cannot be read or parsed.
    pub(crate) fn load_active_processes(&self) -> io::Result<Vec<ActiveProcessLedgerEntry>> {
        let path = self.root.join(ACTIVE_PROCESSES_FILE_NAME);
        let raw = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        serde_json::from_slice::<Vec<ActiveProcessLedgerEntry>>(&raw).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed persisted {}: {err}", path.display()),
            )
        })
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

fn resolve_owner_home_metadata(home_override: Option<&Path>) -> io::Result<fs::Metadata> {
    if let Some(override_path) = home_override {
        return fs::metadata(override_path);
    }
    let home = std::env::var_os("HOME")
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "HOME is unavailable"))?;
    fs::metadata(home)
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
#[serde(tag = "outcome", rename_all = "snake_case")]
enum SpilledReceiptRecord {
    Unknown {
        run_id: String,
    },
    Reaped {
        run_id: String,
        #[serde(default)]
        process_identity: Option<ProtectedProcessIdentity>,
    },
}

impl SpilledReceiptRecord {
    fn unknown(run_id: &str) -> Self {
        Self::Unknown {
            run_id: run_id.to_owned(),
        }
    }

    fn reaped(run_id: &str, process_identity: Option<&ProtectedProcessIdentity>) -> Self {
        Self::Reaped {
            run_id: run_id.to_owned(),
            process_identity: process_identity.cloned(),
        }
    }

    fn run_id(&self) -> &str {
        match self {
            Self::Unknown { run_id } | Self::Reaped { run_id, .. } => run_id,
        }
    }

    fn into_run_id(self) -> String {
        match self {
            Self::Unknown { run_id } | Self::Reaped { run_id, .. } => run_id,
        }
    }
}

#[derive(Debug)]
enum SpillBackend {
    File { path: PathBuf, file: Option<File> },
    InMemory { records: Vec<SpilledReceiptRecord> },
}

/// Bounded-memory overflow store for terminal `Reaped` protected-run receipts.
#[derive(Debug)]
pub(crate) struct ProtectedReceiptSpillStore {
    backend: SpillBackend,
    records_written: usize,
    record_limit: usize,
    failed: bool,
}

impl ProtectedReceiptSpillStore {
    #[must_use]
    pub(crate) const fn file(path: PathBuf) -> Self {
        Self {
            backend: SpillBackend::File { path, file: None },
            records_written: 0,
            record_limit: MAX_RECEIPT_JOURNAL_RECORDS,
            failed: false,
        }
    }

    #[must_use]
    pub(crate) const fn in_memory() -> Self {
        Self {
            backend: SpillBackend::InMemory {
                records: Vec::new(),
            },
            records_written: 0,
            record_limit: MAX_SPILLED_REAPED_RECEIPTS,
            failed: false,
        }
    }

    /// Copy a bounded batch of prior-instance run IDs as `Unknown` records.
    ///
    /// # Errors
    /// Returns [`io::Error`] if the batch exceeds journal bounds or cannot be
    /// durably appended as one operation.
    pub(crate) fn record_unknown_run_ids(&mut self, run_ids: &BTreeSet<String>) -> io::Result<()> {
        if run_ids.is_empty() {
            return Ok(());
        }
        if self.failed {
            return Err(io::Error::other("protected receipt journal is unavailable"));
        }
        if self.records_written.saturating_add(run_ids.len()) > self.record_limit {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "prior unknown receipt records exceed the journal bound",
            ));
        }
        let mut encoded = Vec::new();
        for run_id in run_ids {
            let mut record = serde_json::to_vec(&SpilledReceiptRecord::unknown(run_id))
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            record.push(b'\n');
            if record.len() > MAX_RECEIPT_JOURNAL_RECORD_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "prior unknown receipt record exceeds its size bound",
                ));
            }
            encoded.extend_from_slice(&record);
        }
        if encoded.len() as u64 > MAX_RECEIPT_JOURNAL_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "prior unknown receipt batch exceeds the journal byte bound",
            ));
        }
        let result = match &mut self.backend {
            SpillBackend::File { path, file } => {
                let handle = if let Some(existing) = file.as_mut() {
                    existing
                } else {
                    let opened = OpenOptions::new()
                        .create_new(true)
                        .read(true)
                        .write(true)
                        .mode(0o600)
                        .open(&*path)?;
                    file.insert(opened)
                };
                let offset = handle.seek(SeekFrom::End(0))?;
                if let Err(error) = handle.write_all(&encoded).and_then(|()| handle.sync_all()) {
                    let _ = handle.set_len(offset);
                    let _ = handle.sync_all();
                    Err(error)
                } else {
                    Ok(())
                }
            }
            SpillBackend::InMemory { records } => {
                records.extend(
                    run_ids
                        .iter()
                        .map(|run_id| SpilledReceiptRecord::unknown(run_id)),
                );
                Ok(())
            }
        };
        match result {
            Ok(()) => {
                self.records_written += run_ids.len();
                Ok(())
            }
            Err(error) => {
                self.failed = true;
                Err(error)
            }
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
        self.append_record(SpilledReceiptRecord::reaped(run_id, process_identity))
    }

    fn append_record(&mut self, record: SpilledReceiptRecord) -> io::Result<SpillHandle> {
        if self.failed {
            return Err(io::Error::other("protected receipt journal is unavailable"));
        }
        if self.records_written >= self.record_limit {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "protected receipt journal reached its record bound",
            ));
        }
        let mut encoded = serde_json::to_vec(&record)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        encoded.push(b'\n');
        if encoded.len() > MAX_RECEIPT_JOURNAL_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "protected receipt journal record exceeds its size bound",
            ));
        }
        let result = match &mut self.backend {
            SpillBackend::File { path, file } => {
                let handle = if let Some(existing) = file.as_mut() {
                    existing
                } else {
                    let opened = OpenOptions::new()
                        .create_new(true)
                        .read(true)
                        .write(true)
                        .mode(0o600)
                        .open(&*path)?;
                    file.insert(opened)
                };
                let len = u32::try_from(encoded.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "spilled receipt exceeds u32")
                })?;
                let offset = handle.seek(SeekFrom::End(0))?;
                let write_result = handle.write_all(&encoded).and_then(|()| handle.sync_all());
                if let Err(error) = write_result {
                    let _ = handle.set_len(offset);
                    let _ = handle.sync_all();
                    Err(error)
                } else {
                    Ok(SpillHandle::File { offset, len })
                }
            }
            SpillBackend::InMemory { records } => {
                let idx = records.len();
                records.push(record);
                Ok(SpillHandle::InMemory(idx))
            }
        };
        match result {
            Ok(handle) => {
                self.records_written += 1;
                Ok(handle)
            }
            Err(error) => {
                self.failed = true;
                Err(error)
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
                    let metadata = fs::symlink_metadata(&*path)?;
                    if !metadata.file_type().is_file() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "protected receipt journal is not a regular file",
                        ));
                    }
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
                match decoded {
                    SpilledReceiptRecord::Reaped {
                        process_identity, ..
                    } => Ok(process_identity),
                    SpilledReceiptRecord::Unknown { .. } => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "receipt handle does not refer to a current Reaped record",
                    )),
                }
            }
            (SpillBackend::InMemory { records }, SpillHandle::InMemory(idx)) => {
                match records.get(idx) {
                    Some(SpilledReceiptRecord::Reaped {
                        process_identity, ..
                    }) => Ok(process_identity.clone()),
                    _ => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "receipt handle does not refer to a current Reaped record",
                    )),
                }
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "spill handle does not match store backend",
            )),
        }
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

    #[test]
    fn receipt_journal_is_private_and_unknown_records_cannot_read_as_reaped() -> TestResult {
        let temp = heterarchy_runner_core::TempIsolatedCwd::new("runner-private-receipts-")?;
        let state_dir = RuntimeStateDir::prepare(&temp.path().join("state"), None)?;
        let path = state_dir.receipt_journal_path(&Uuid::new_v4().to_string());
        let mut store = ProtectedReceiptSpillStore::file(path.clone());

        let unknown_handle = store.append_record(SpilledReceiptRecord::unknown("prior-run"))?;
        assert!(store.read(unknown_handle).is_err());
        let reaped_handle = store.spill("current-run", None)?;
        assert_eq!(store.read(reaped_handle)?, None);
        assert_eq!(
            fs::symlink_metadata(path)?.permissions().mode() & 0o777,
            0o600
        );
        Ok(())
    }
}
