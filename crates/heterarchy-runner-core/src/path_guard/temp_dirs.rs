//! RAII isolated `/tmp` working directories, schema/MCP config files, and Codex homes.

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

fn write_isolated_json_file(
    prefix: &str,
    file_name: &str,
    payload: &serde_json::Value,
) -> Result<(TempIsolatedCwd, PathBuf), std::io::Error> {
    let dir = TempIsolatedCwd::new(prefix)?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let file_path = dir.path().join(file_name);
    let encoded = serde_json::to_vec(payload)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    fs::write(&file_path, encoded)?;
    fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600))?;
    Ok((dir, file_path))
}

/// RAII temporary JSON Schema file created strictly inside a private `/tmp` directory
/// (`0o700` dir, `0o600` file) for CLI flags such as `codex --output-schema <file>`.
#[derive(Debug)]
pub struct TempOutputSchemaFile {
    dir: TempIsolatedCwd,
    file_path: PathBuf,
}

impl TempOutputSchemaFile {
    /// Materialize a JSON Schema object into an isolated `/tmp` file cleaned up on drop.
    ///
    /// # Errors
    /// Returns an I/O error if directory/file creation, permission hardening, or write fails.
    pub fn write_schema(schema: &serde_json::Value) -> Result<Self, std::io::Error> {
        let (dir, file_path) =
            write_isolated_json_file("heterarchy-runner-schema-", "output-schema.json", schema)?;
        Ok(Self { dir, file_path })
    }

    /// Path to the materialized temporary JSON Schema file.
    #[must_use]
    pub fn path(&self) -> &Path {
        let _ = &self.dir;
        &self.file_path
    }
}

/// RAII temporary MCP configuration / settings JSON file created strictly inside a
/// private `/tmp` directory (`0o700` dir, `0o600` file) so capability headers never
/// appear in process `argv` and files are cleaned up on every exit/cancel/drop path.
#[derive(Debug)]
pub struct TempMcpConfigFile {
    dir: TempIsolatedCwd,
    file_path: PathBuf,
}

impl TempMcpConfigFile {
    /// Materialize a JSON configuration object into a `0o600` temp file cleaned up on drop.
    ///
    /// # Errors
    /// Returns an I/O error if directory/file creation, permission hardening, or write fails.
    pub fn write_json(
        file_name: &str,
        payload: &serde_json::Value,
    ) -> Result<Self, std::io::Error> {
        let (dir, file_path) =
            write_isolated_json_file("heterarchy-runner-mcp-", file_name, payload)?;
        Ok(Self { dir, file_path })
    }

    /// Path to the materialized temporary MCP JSON configuration file.
    #[must_use]
    pub fn path(&self) -> &Path {
        let _ = &self.dir;
        &self.file_path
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

pub(super) fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    read_bounded_regular_file_with_mtime(path, max_bytes).map(|(bytes, _)| bytes)
}

pub(super) fn read_bounded_regular_file_with_mtime(
    path: &Path,
    max_bytes: u64,
) -> Option<(Vec<u8>, Option<SystemTime>)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file() || opened_meta.len() > max_bytes {
        return None;
    }
    let modified = opened_meta.modified().ok();
    let mut buf = Vec::new();
    let read_limit = max_bytes.saturating_add(1);
    file.take(read_limit).read_to_end(&mut buf).ok()?;
    let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    if buf.len() > max_usize {
        return None;
    }
    Some((buf, modified))
}

fn seed_codex_host_auth_files(
    host_codex_dir: &Path,
    dst_root: &Path,
) -> Result<(), std::io::Error> {
    let Ok(src_dir_meta) = fs::symlink_metadata(host_codex_dir) else {
        return Ok(());
    };
    if !src_dir_meta.file_type().is_dir() {
        return Ok(());
    }
    for (file_name, max_bytes) in CODEX_SEED_AUTH_FILES {
        let src_path = host_codex_dir.join(file_name);
        let Some(bytes) = read_bounded_regular_file(&src_path, max_bytes) else {
            continue;
        };
        write_private_file(&dst_root.join(file_name), &bytes)?;
    }
    Ok(())
}

/// RAII temporary isolated Codex `CODEX_HOME` directory created strictly inside a
/// private `/tmp` directory (`0o700` dir, `0o600` empty `config.toml` and bounded
/// auth files) so `codex` never deep-merges ambient `$HOME/.codex/config.toml`
/// tables while preserving login auth state and cleaning up automatically on drop.
#[derive(Debug)]
pub struct TempCodexHomeDir {
    dir: TempIsolatedCwd,
}

impl TempCodexHomeDir {
    /// Materialize an isolated `CODEX_HOME` directory containing an empty
    /// `config.toml` (`0o600`) and bounded non-symlink regular auth files
    /// (`auth.json` <= 256 KiB, `version.json` <= 64 KiB, `installation_id` <= 64 KiB)
    /// seeded from `host_codex_dir` when present.
    ///
    /// # Errors
    /// Returns an I/O error if directory/file creation, permission hardening, or
    /// writing fails.
    pub fn create(host_codex_dir: Option<&Path>) -> Result<Self, std::io::Error> {
        let dir = TempIsolatedCwd::new("heterarchy-runner-codex-home-")?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;

        write_private_file(&dir.path().join("config.toml"), b"")?;

        if let Some(src_codex) = host_codex_dir {
            seed_codex_host_auth_files(src_codex, dir.path())?;
        }

        Ok(Self { dir })
    }

    /// Root path to assign to `CODEX_HOME` in the child environment.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.dir.path()
    }
}
