//! Append-only journal of protected-run receipts spilled out of memory, and recovery of the
//! journals left by earlier Runner instances.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use heterarchy_runner_core::{ProtectedProcessIdentity, validate_run_id};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{RuntimeStateDir, invalid_data, permission_denied};

const RECEIPT_JOURNAL_PREFIX: &str = "protected_receipts_";
const RECEIPT_JOURNAL_SUFFIX: &str = ".jsonl";
/// Bound shared by recovered and newly spilled receipts, so one journal can always hold both.
pub(crate) const MAX_RECEIPT_JOURNAL_RECORDS: usize = 4_096;
const MAX_RECEIPT_JOURNAL_RECORD_BYTES: usize = 1_024;
const MAX_RECEIPT_JOURNAL_BYTES: u64 =
    (MAX_RECEIPT_JOURNAL_RECORDS * MAX_RECEIPT_JOURNAL_RECORD_BYTES) as u64;
const MAX_PREVIOUS_RECEIPT_JOURNALS: usize = 8;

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

impl RuntimeStateDir {
    #[must_use]
    pub(crate) fn receipt_journal_path(&self, runner_instance_id: &str) -> PathBuf {
        self.root.join(format!(
            "{RECEIPT_JOURNAL_PREFIX}{runner_instance_id}{RECEIPT_JOURNAL_SUFFIX}"
        ))
    }

    /// Carry run IDs from earlier instances into `store` as `Unknown` evidence, then retire their
    /// journals. An old outcome or process identity cannot authorize a current run.
    ///
    /// # Errors
    /// Returns [`io::Error`] for an unreadable, unsafe, malformed, or excessive set of journals, or
    /// when the copy cannot be written. No journal is removed before its IDs are durable.
    pub(crate) fn recover_previous_receipts(
        &self,
        current_instance_id: &str,
        store: &mut ProtectedReceiptSpillStore,
    ) -> io::Result<BTreeSet<String>> {
        let journals = self.previous_receipt_journals(current_instance_id)?;
        let mut run_ids = BTreeSet::new();
        for journal in &journals {
            read_run_ids(journal, &mut run_ids).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("prior receipt journal {}: {error}", journal.display()),
                )
            })?;
        }
        if !run_ids.is_empty() {
            let records: Vec<_> = run_ids
                .iter()
                .map(|run_id| SpilledReceiptRecord::Unknown {
                    run_id: run_id.clone(),
                })
                .collect();
            store.append(&records)?;
        }
        for journal in journals {
            fs::remove_file(journal)?;
        }
        Ok(run_ids)
    }

    fn previous_receipt_journals(&self, current_instance_id: &str) -> io::Result<Vec<PathBuf>> {
        let mut journals = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(instance_id) = file_name.to_str().and_then(|name| {
                name.strip_prefix(RECEIPT_JOURNAL_PREFIX)?
                    .strip_suffix(RECEIPT_JOURNAL_SUFFIX)
            }) else {
                continue;
            };
            if instance_id == current_instance_id {
                continue;
            }
            let path = entry.path();
            if Uuid::parse_str(instance_id).is_err() {
                return Err(invalid_data(format!(
                    "invalid prior receipt journal name {}",
                    path.display()
                )));
            }
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.uid() != self.owner_uid || metadata.mode() & 0o777 != 0o600 {
                return Err(permission_denied(format!(
                    "receipt journal {} must have mode 0600 and the state_dir owner",
                    path.display()
                )));
            }
            if !metadata.file_type().is_file()
                || metadata.nlink() != 1
                || metadata.len() > MAX_RECEIPT_JOURNAL_BYTES
            {
                return Err(invalid_data(format!(
                    "prior receipt journal {} is not a regular file within safe bounds",
                    path.display()
                )));
            }
            journals.push(path);
        }
        if journals.len() > MAX_PREVIOUS_RECEIPT_JOURNALS {
            return Err(invalid_data(
                "too many prior receipt journals to recover safely",
            ));
        }
        Ok(journals)
    }
}

fn read_run_ids(journal: &Path, run_ids: &mut BTreeSet<String>) -> io::Result<()> {
    let mut bytes = Vec::new();
    File::open(journal)?
        .take(MAX_RECEIPT_JOURNAL_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECEIPT_JOURNAL_BYTES {
        return Err(invalid_data("oversized"));
    }
    if bytes.is_empty() {
        return Ok(());
    }
    let Some(complete) = bytes.strip_suffix(b"\n") else {
        return Err(invalid_data("ends with a partial record"));
    };
    for line in complete.split(|byte| *byte == b'\n') {
        if line.is_empty() || line.len() > MAX_RECEIPT_JOURNAL_RECORD_BYTES {
            return Err(invalid_data("invalid record size"));
        }
        let (SpilledReceiptRecord::Unknown { run_id }
        | SpilledReceiptRecord::Reaped { run_id, .. }) = serde_json::from_slice(line)?;
        validate_run_id(&run_id)
            .map_err(|error| invalid_data(format!("invalid run_id: {error}")))?;
        run_ids.insert(run_id);
        if run_ids.len() > MAX_RECEIPT_JOURNAL_RECORDS {
            return Err(invalid_data("exceeds the unknown-evidence recovery bound"));
        }
    }
    Ok(())
}

/// Location of one spilled record inside its store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SpillHandle {
    offset: u64,
    len: usize,
}

#[derive(Debug)]
enum SpillBackend {
    File { path: PathBuf, file: Option<File> },
    InMemory(io::Cursor<Vec<u8>>),
}

/// Bounded overflow store for terminal `Reaped` protected-run receipts.
#[derive(Debug)]
pub(crate) struct ProtectedReceiptSpillStore {
    backend: SpillBackend,
    records_written: usize,
    failed: bool,
}

impl ProtectedReceiptSpillStore {
    #[must_use]
    pub(crate) const fn file(path: PathBuf) -> Self {
        Self::new(SpillBackend::File { path, file: None })
    }

    #[must_use]
    pub(crate) const fn in_memory() -> Self {
        Self::new(SpillBackend::InMemory(io::Cursor::new(Vec::new())))
    }

    const fn new(backend: SpillBackend) -> Self {
        Self {
            backend,
            records_written: 0,
            failed: false,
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
        self.append(&[SpilledReceiptRecord::Reaped {
            run_id: run_id.to_owned(),
            process_identity: process_identity.cloned(),
        }])
    }

    /// Append all `records` durably or none of them; a failed write disables the store.
    fn append(&mut self, records: &[SpilledReceiptRecord]) -> io::Result<SpillHandle> {
        if self.failed {
            return Err(io::Error::other("protected receipt journal is unavailable"));
        }
        let records_written = self.records_written.saturating_add(records.len());
        if records_written > MAX_RECEIPT_JOURNAL_RECORDS {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "protected receipt journal reached its record bound",
            ));
        }
        let mut encoded = Vec::new();
        for record in records {
            let start = encoded.len();
            serde_json::to_writer(&mut encoded, record)?;
            encoded.push(b'\n');
            if encoded.len() - start > MAX_RECEIPT_JOURNAL_RECORD_BYTES {
                return Err(invalid_data(
                    "protected receipt journal record exceeds its size bound",
                ));
            }
        }
        let offset = match &mut self.backend {
            SpillBackend::File { path, file } => {
                let file = match file {
                    Some(file) => file,
                    None => file.insert(
                        OpenOptions::new()
                            .create_new(true)
                            .read(true)
                            .write(true)
                            .mode(0o600)
                            .open(path)?,
                    ),
                };
                let offset = file.seek(SeekFrom::End(0))?;
                if let Err(error) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
                    let _ = file.set_len(offset);
                    let _ = file.sync_all();
                    self.failed = true;
                    return Err(error);
                }
                offset
            }
            SpillBackend::InMemory(buffer) => {
                let offset = buffer.seek(SeekFrom::End(0))?;
                buffer.write_all(&encoded)?;
                offset
            }
        };
        self.records_written = records_written;
        Ok(SpillHandle {
            offset,
            len: encoded.len(),
        })
    }

    /// Read back a previously spilled `Reaped` receipt's process identity.
    ///
    /// # Errors
    /// Returns [`io::Error`] if seeking, reading, or decoding the journal record fails.
    pub(crate) fn read(
        &mut self,
        handle: SpillHandle,
    ) -> io::Result<Option<ProtectedProcessIdentity>> {
        let mut encoded = vec![0_u8; handle.len];
        match &mut self.backend {
            SpillBackend::File { file, .. } => {
                let file = file
                    .as_mut()
                    .ok_or_else(|| io::Error::other("protected receipt journal is not open"))?;
                file.seek(SeekFrom::Start(handle.offset))?;
                file.read_exact(&mut encoded)?;
            }
            SpillBackend::InMemory(buffer) => {
                buffer.seek(SeekFrom::Start(handle.offset))?;
                buffer.read_exact(&mut encoded)?;
            }
        }
        match serde_json::from_slice(&encoded)? {
            SpilledReceiptRecord::Reaped {
                process_identity, ..
            } => Ok(process_identity),
            SpilledReceiptRecord::Unknown { .. } => Err(invalid_data(
                "receipt handle does not refer to a current Reaped record",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn receipt_journal_is_private_and_unknown_records_cannot_read_as_reaped()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = heterarchy_runner_core::TempIsolatedCwd::new("runner-private-receipts-")?;
        let state_dir = RuntimeStateDir::prepare(&temp.path().join("state"), None)?;
        let path = state_dir.receipt_journal_path(&Uuid::new_v4().to_string());
        let mut store = ProtectedReceiptSpillStore::file(path.clone());

        let unknown_handle = store.append(&[SpilledReceiptRecord::Unknown {
            run_id: "prior-run".to_owned(),
        }])?;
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
