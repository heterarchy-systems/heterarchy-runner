//! RAII isolated `/tmp` working directories, private JSON files, and Codex homes.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use uuid::Uuid;

const CODEX_SEED_AUTH_FILES: [(&str, u64); 3] = [
    ("auth.json", 256 * 1024),
    ("version.json", 64 * 1024),
    ("installation_id", 64 * 1024),
];

/// RAII temporary isolated working directory created strictly under `/tmp`
/// (never under an excluded build root, even when ambient `TMPDIR` points there).
#[derive(Debug)]
pub struct TempIsolatedCwd {
    path: PathBuf,
}

impl TempIsolatedCwd {
    /// Create a fresh directory `/tmp/<prefix><uuid>`.
    ///
    /// # Errors
    /// Returns an I/O error if `/tmp` creation fails.
    pub fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let dir = Path::new("/tmp").join(format!("{prefix}{}", Uuid::new_v4()));
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    /// [`Self::new`] restricted to the owner (`0o700`).
    pub(super) fn new_private(prefix: &str) -> std::io::Result<Self> {
        let dir = Self::new(prefix)?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        Ok(dir)
    }

    /// Path to the created isolated working directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempIsolatedCwd {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Owner-only (`0o600`) JSON file in a private `/tmp` directory, removed on drop.
///
/// Config payloads travel by file so bridge tokens never appear in process `argv`.
#[derive(Debug)]
pub(crate) struct TempJsonFile {
    path: PathBuf,
    _dir: TempIsolatedCwd,
}

impl TempJsonFile {
    /// Write `payload` to `file_name` inside a fresh private directory.
    ///
    /// # Errors
    /// Returns an I/O error if directory/file creation, permission hardening, or write fails.
    pub(crate) fn write(
        file_name: &str,
        payload: &serde_json::Value,
    ) -> Result<Self, std::io::Error> {
        let dir = TempIsolatedCwd::new_private("heterarchy-runner-json-")?;
        let path = dir.path().join(file_name);
        write_private_file(&path, &serde_json::to_vec(payload)?)?;
        Ok(Self { path, _dir: dir })
    }

    /// Path to the materialized file.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

pub(super) fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Read a regular, non-symlink file of at most `max_bytes` together with its modification time.
pub(super) fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
) -> Option<(Vec<u8>, Option<SystemTime>)> {
    if !fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut bytes = Vec::new();
    let read = file.take(max_bytes + 1).read_to_end(&mut bytes).ok()?;
    (u64::try_from(read).ok()? <= max_bytes).then(|| (bytes, meta.modified().ok()))
}

/// Whether `path` is a directory itself rather than a symlink to one.
pub(super) fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

/// Copy the listed auth files from `src_dir`, skipping missing, oversized, and symlinked ones.
pub(super) fn seed_auth_files(
    src_dir: &Path,
    dst_dir: &Path,
    files: &[(&str, u64)],
) -> std::io::Result<()> {
    if !is_real_dir(src_dir) {
        return Ok(());
    }
    for (file_name, max_bytes) in files {
        if let Some((bytes, _)) = read_bounded_regular_file(&src_dir.join(file_name), *max_bytes) {
            write_private_file(&dst_dir.join(file_name), &bytes)?;
        }
    }
    Ok(())
}

/// Isolated `CODEX_HOME` in a private `/tmp` directory, so `codex` keeps the host login but never
/// deep-merges ambient `$HOME/.codex/config.toml` tables. Removed on drop.
#[derive(Debug)]
pub(crate) struct TempCodexHomeDir(TempIsolatedCwd);

impl TempCodexHomeDir {
    /// Write an empty `config.toml` and copy the bounded auth files found in `host_codex_dir`.
    ///
    /// # Errors
    /// Returns an I/O error if directory/file creation, permission hardening, or
    /// writing fails.
    pub(crate) fn create(host_codex_dir: Option<&Path>) -> std::io::Result<Self> {
        let dir = TempIsolatedCwd::new_private("heterarchy-runner-codex-home-")?;
        write_private_file(&dir.path().join("config.toml"), b"")?;
        if let Some(host_codex_dir) = host_codex_dir {
            seed_auth_files(host_codex_dir, dir.path(), &CODEX_SEED_AUTH_FILES)?;
        }
        Ok(Self(dir))
    }

    /// Root path to assign to `CODEX_HOME` in the child environment.
    pub(crate) fn path(&self) -> &Path {
        self.0.path()
    }
}
