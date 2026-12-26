//! CLI executable path, permission, and Mach-O/ELF/`#!` header validation.

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::excluded_roots::ExcludedPrefixes;
use super::{has_control_bytes, is_clean_absolute_path};
use crate::types::{CliProvider, InvalidCliPathError};

const CODEX_CODE_MODE_HOST_BINARY: &str = "codex-code-mode-host";

const MACHO_ELF_MAGICS: [[u8; 4]; 6] = [
    [0xCF, 0xFA, 0xED, 0xFE], // Mach-O 64-bit LE
    [0xCE, 0xFA, 0xED, 0xFE], // Mach-O 32-bit LE
    [0xFE, 0xED, 0xFA, 0xCF], // Mach-O 64-bit BE
    [0xFE, 0xED, 0xFA, 0xCE], // Mach-O 32-bit BE
    [0xCA, 0xFE, 0xBA, 0xBE], // Mach-O Universal
    *b"\x7fELF",              // ELF
];

/// Validate a non-null CLI executable path while enforcing an optional runtime
/// `configured_excluded_root` alongside environment excluded build roots.
///
/// # Errors
/// Returns [`InvalidCliPathError`] when any path, exclusion, permission, or header check fails.
pub fn validate_cli_executable_path_with_excluded(
    raw: &str,
    configured_excluded_root: Option<&Path>,
) -> Result<PathBuf, InvalidCliPathError> {
    if raw.is_empty() || raw.trim() != raw || has_control_bytes(raw) {
        return Err(InvalidCliPathError::new(
            "CLI path must be non-empty and free of leading/trailing whitespace or control bytes",
        ));
    }
    let path = Path::new(raw);
    if !is_clean_absolute_path(path) {
        return Err(InvalidCliPathError::new(
            "CLI path must be a clean absolute path without '..' segments",
        ));
    }
    let excluded = ExcludedPrefixes::active(configured_excluded_root);
    if excluded.reached_by(path) {
        return Err(InvalidCliPathError::new(
            "CLI path must not reside under an excluded build root",
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|err| InvalidCliPathError::new(format!("CLI path is not accessible: {err}")))?;
    if excluded.contains(&canonical) {
        return Err(InvalidCliPathError::new(
            "CLI path target resolves inside an excluded build root",
        ));
    }
    let metadata = fs::metadata(&canonical)
        .map_err(|err| InvalidCliPathError::new(format!("CLI target metadata failed: {err}")))?;
    let magic = read_magic(&canonical);
    let problem = if !metadata.is_file() {
        "CLI path is not a regular file"
    } else if metadata.len() == 0 {
        "CLI file is empty"
    } else if metadata.permissions().mode() & 0o111 == 0 {
        "CLI file is not executable"
    } else if !magic.starts_with(b"#!") && !is_native_binary(&magic) {
        "CLI file is not a native Mach-O/ELF binary or #! script"
    } else {
        return Ok(canonical);
    };
    Err(InvalidCliPathError::new(format!(
        "{problem}: {}",
        canonical.display()
    )))
}

/// Validate an executable path for `provider`; a native `codex` also needs its code-mode host.
///
/// # Errors
/// Returns [`InvalidCliPathError`] when base path checks fail or `codex-code-mode-host` is absent.
pub fn validate_provider_executable_path(
    provider: CliProvider,
    raw: &str,
    configured_excluded_root: Option<&Path>,
) -> Result<PathBuf, InvalidCliPathError> {
    let canonical = validate_cli_executable_path_with_excluded(raw, configured_excluded_root)?;
    if provider == CliProvider::Codex
        && !has_codex_runtime_companion(&canonical, configured_excluded_root)
    {
        return Err(InvalidCliPathError::new(format!(
            "native codex binary requires an executable {CODEX_CODE_MODE_HOST_BINARY} in the same directory: {}",
            canonical.display()
        )));
    }
    Ok(canonical)
}

/// Whether `codex` at `path` is a script launcher or has its code-mode host in the same directory.
pub(crate) fn has_codex_runtime_companion(
    path: &Path,
    configured_excluded_root: Option<&Path>,
) -> bool {
    !is_native_binary(&read_magic(path))
        || path
            .with_file_name(CODEX_CODE_MODE_HOST_BINARY)
            .to_str()
            .is_some_and(|companion| {
                validate_cli_executable_path_with_excluded(companion, configured_excluded_root)
                    .is_ok()
            })
}

/// First bytes of `path`; empty when it cannot be read.
fn read_magic(path: &Path) -> Vec<u8> {
    let mut magic = Vec::with_capacity(4);
    if let Ok(file) = fs::File::open(path) {
        let _ = file.take(4).read_to_end(&mut magic);
    }
    magic
}

fn is_native_binary(magic: &[u8]) -> bool {
    MACHO_ELF_MAGICS.iter().any(|known| known == magic)
}
