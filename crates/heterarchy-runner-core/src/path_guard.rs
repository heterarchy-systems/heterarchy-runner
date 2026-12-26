//! Path confinement for workspaces, attached images, and CLI executables, plus isolated `/tmp`
//! working directory lifecycle.

mod agy_oauth;
mod excluded_roots;
mod executable;
mod temp_dirs;

#[cfg(test)]
mod tests;

pub(crate) use agy_oauth::TempAgyGeminiDir;
pub(crate) use excluded_roots::{
    DEFAULT_SAFE_SEARCH_PATH, active_excluded_build_roots, excluded_build_roots_with_lookup,
    is_allowed_tmpdir_with_roots, scrub_search_path_with_roots,
};
pub use excluded_roots::{is_excluded_build_path, parse_excluded_build_root};
pub(crate) use executable::has_codex_runtime_companion;
pub use executable::{
    validate_cli_executable_path_with_excluded, validate_provider_executable_path,
};
pub use temp_dirs::TempIsolatedCwd;
pub(crate) use temp_dirs::{TempCodexHomeDir, TempJsonFile};

use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use crate::types::{MAX_ATTACHED_IMAGE_BYTES, MAX_ATTACHED_IMAGES, MAX_TOTAL_ATTACHED_IMAGE_BYTES};
use excluded_roots::ExcludedPrefixes;

fn has_control_bytes(raw: &str) -> bool {
    raw.contains(['\0', '\n', '\r'])
}

fn is_clean_absolute_path(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|part| part == Component::ParentDir)
}

/// Validate an optional `workspace_path` for CLI execution while enforcing an
/// optional runtime `configured_excluded_root`.
///
/// # Errors
/// Returns a human-readable diagnostic string when validation fails.
pub fn validate_workspace_dir_with_excluded(
    raw: &str,
    configured_excluded_root: Option<&Path>,
) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_control_bytes(trimmed) {
        return Err("workspace_path must be a non-empty clean directory path".to_owned());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(format!("workspace_path must be absolute: {trimmed}"));
    }
    let excluded = ExcludedPrefixes::active(configured_excluded_root);
    if excluded.reached_by(path) {
        return Err(format!(
            "workspace_path inside excluded build root is prohibited: {trimmed}"
        ));
    }
    let metadata = fs::metadata(path)
        .map_err(|_| format!("workspace_path directory does not exist: {trimmed}"))?;
    if !metadata.is_dir() {
        return Err(format!("workspace_path is not a directory: {trimmed}"));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|err| format!("failed to canonicalize workspace_path {trimmed}: {err}"))?;
    if excluded.contains(&canonical) {
        return Err(format!(
            "workspace_path resolves inside excluded build root: {}",
            canonical.display()
        ));
    }
    Ok(canonical)
}

/// Validate local raster image paths attached to a CLI run while enforcing an
/// optional runtime `configured_excluded_root`.
///
/// # Errors
/// Returns a diagnostic message when any limit, path, exclusion, symlink, size,
/// or magic header check fails.
pub fn validate_image_paths_with_excluded(
    raw_paths: &[String],
    configured_excluded_root: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    if raw_paths.len() > MAX_ATTACHED_IMAGES {
        return Err(format!(
            "at most {MAX_ATTACHED_IMAGES} image_paths are permitted per run"
        ));
    }
    let excluded = ExcludedPrefixes::active(configured_excluded_root);
    let mut validated = Vec::with_capacity(raw_paths.len());
    let mut total_bytes = 0_u64;
    for raw in raw_paths {
        let (canonical, byte_len) = validate_single_image_path(raw, &excluded)?;
        total_bytes = total_bytes.saturating_add(byte_len);
        if total_bytes > MAX_TOTAL_ATTACHED_IMAGE_BYTES {
            return Err(format!(
                "combined image_paths byte length exceeds {MAX_TOTAL_ATTACHED_IMAGE_BYTES} bytes"
            ));
        }
        validated.push(canonical);
    }
    Ok(validated)
}

fn validate_single_image_path(
    raw: &str,
    excluded: &ExcludedPrefixes,
) -> Result<(PathBuf, u64), String> {
    if raw.is_empty() || raw.trim() != raw || has_control_bytes(raw) {
        return Err(
            "image_path must be a non-empty clean path without surrounding whitespace or control bytes"
                .to_owned(),
        );
    }
    let path = Path::new(raw);
    if !is_clean_absolute_path(path) {
        return Err(format!(
            "image_path must be a clean absolute path without '..' segments: {raw}"
        ));
    }
    if excluded.reached_by(path) {
        return Err(format!(
            "image_path inside excluded build root is prohibited: {raw}"
        ));
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| format!("image_path does not exist or cannot be inspected: {raw}"))?;
    if metadata.file_type().is_symlink() {
        return Err(format!("image_path cannot be a symlink: {raw}"));
    }
    if !metadata.is_file() {
        return Err(format!("image_path must be a regular file: {raw}"));
    }
    let byte_len = metadata.len();
    if !(1..=MAX_ATTACHED_IMAGE_BYTES).contains(&byte_len) {
        return Err(format!(
            "image_path must be 1..={MAX_ATTACHED_IMAGE_BYTES} bytes: {raw}"
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|err| format!("failed to canonicalize image_path {raw}: {err}"))?;
    if excluded.contains(&canonical) {
        return Err(format!(
            "image_path resolves inside excluded build root: {}",
            canonical.display()
        ));
    }
    if !has_allowed_raster_image_magic(&canonical)
        .map_err(|err| format!("failed to inspect image_path header {raw}: {err}"))?
    {
        return Err(format!(
            "image_path must have a valid PNG, JPEG, WebP, or GIF magic header: {raw}"
        ));
    }
    Ok((canonical, byte_len))
}

fn has_allowed_raster_image_magic(path: &Path) -> std::io::Result<bool> {
    let mut magic = Vec::with_capacity(12);
    fs::File::open(path)?.take(12).read_to_end(&mut magic)?;
    Ok([
        &b"\x89PNG\r\n\x1a\n"[..],
        b"\xFF\xD8\xFF",
        b"GIF87a",
        b"GIF89a",
    ]
    .iter()
    .any(|known| magic.starts_with(known))
        || (magic.len() == 12 && magic.starts_with(b"RIFF") && magic.ends_with(b"WEBP")))
}
