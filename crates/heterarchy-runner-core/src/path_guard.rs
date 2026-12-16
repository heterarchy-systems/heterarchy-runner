//! Path confinement, configurable excluded build-root enforcement, CLI executable
//! header verification, and isolated `/tmp` working directory lifecycle.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};

use uuid::Uuid;

use crate::types::{
    EXCLUDED_BUILD_ROOT_ENV, InvalidCliPathError, MAX_ATTACHED_IMAGE_BYTES, MAX_ATTACHED_IMAGES,
    MAX_TOTAL_ATTACHED_IMAGE_BYTES, RUST_BUILD_ROOT_ENV,
};

const MAX_SYMLINK_HOPS: usize = 40;
const MAX_BEARER_FILE_BYTES: u64 = 4_096;
const MAX_AGY_SEED_FILE_BYTES: u64 = 64 * 1024;
const AGY_SEED_AUTH_FILES: [(&str, &str); 5] = [
    ("antigravity-cli", "jetski_state.pbtxt"),
    ("antigravity-cli", "installation_id"),
    ("antigravity", "antigravity_state.pbtxt"),
    ("antigravity", "onboarding.json"),
    ("antigravity", "installation_id"),
];
const CODEX_SEED_AUTH_FILES: [(&str, u64); 3] = [
    ("auth.json", 256 * 1024),
    ("version.json", 64 * 1024),
    ("installation_id", 64 * 1024),
];
const CODEX_CODE_MODE_HOST_BINARY: &str = "codex-code-mode-host";
pub(crate) const DEFAULT_SAFE_SEARCH_PATH: &str = "/usr/bin:/bin";

const MACHO_ELF_MAGICS: [[u8; 4]; 6] = [
    [0xCF, 0xFA, 0xED, 0xFE], // Mach-O 64-bit LE
    [0xCE, 0xFA, 0xED, 0xFE], // Mach-O 32-bit LE
    [0xFE, 0xED, 0xFA, 0xCF], // Mach-O 64-bit BE
    [0xFE, 0xED, 0xFA, 0xCE], // Mach-O 32-bit BE
    [0xCA, 0xFE, 0xBA, 0xBE], // Mach-O Universal
    *b"\x7fELF",              // ELF
];

/// Validate and normalize an optional `excluded_build_root` setting.
///
/// Empty or whitespace-only values clear the override (`Ok(None)`). Non-empty
/// values must be clean absolute POSIX paths (`/` prefix, not `/` itself, free
/// of NUL/control bytes and `.`/`..` segments) and are normalized without a
/// trailing slash.
///
/// # Errors
/// Returns [`InvalidCliPathError`] if a non-empty value violates path safety rules.
pub fn parse_excluded_build_root(raw: &str) -> Result<Option<PathBuf>, InvalidCliPathError> {
    if raw.as_bytes().contains(&0) {
        return Err(InvalidCliPathError::new(
            "excluded_build_root cannot contain NUL bytes",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed
        .as_bytes()
        .iter()
        .any(|byte| matches!(byte, b'\n' | b'\r'))
    {
        return Err(InvalidCliPathError::new(
            "excluded_build_root cannot contain control characters",
        ));
    }
    if !trimmed.starts_with('/') {
        return Err(InvalidCliPathError::new(
            "excluded_build_root must be an absolute POSIX path starting with '/'",
        ));
    }
    if trimmed
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(InvalidCliPathError::new(
            "excluded_build_root must not contain '.' or '..' segments",
        ));
    }
    let mut normalized = PathBuf::from("/");
    let mut has_normal = false;
    for component in Path::new(trimmed).components() {
        match component {
            Component::RootDir => {}
            Component::Normal(part) => {
                normalized.push(part);
                has_normal = true;
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(InvalidCliPathError::new(
                    "excluded_build_root must be a clean absolute POSIX path",
                ));
            }
        }
    }
    if !has_normal {
        return Err(InvalidCliPathError::new(
            "excluded_build_root cannot be '/'",
        ));
    }
    Ok(Some(normalized))
}

/// Return all active excluded build roots from the optional runtime override plus
/// `HETERARCHY_EXCLUDED_BUILD_ROOT` and `HETERARCHY_RUST_BUILD_ROOT`.
#[must_use]
pub fn active_excluded_build_roots(configured: Option<&Path>) -> Vec<PathBuf> {
    let env_pair = [
        (
            EXCLUDED_BUILD_ROOT_ENV,
            std::env::var_os(EXCLUDED_BUILD_ROOT_ENV),
        ),
        (RUST_BUILD_ROOT_ENV, std::env::var_os(RUST_BUILD_ROOT_ENV)),
    ];
    active_excluded_build_roots_from_pairs(
        configured,
        env_pair
            .into_iter()
            .filter_map(|(key, val)| val.map(|os| (OsString::from(key), os))),
    )
}

pub(crate) fn active_excluded_build_roots_from_pairs<I>(
    configured: Option<&Path>,
    env_vars: I,
) -> Vec<PathBuf>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut roots = Vec::new();
    let mut push_unique = |candidate: PathBuf| {
        if !roots.contains(&candidate) {
            roots.push(candidate);
        }
    };

    if let Some(cfg_path) = configured
        && let Some(cfg_str) = cfg_path.to_str()
        && let Ok(Some(valid)) = parse_excluded_build_root(cfg_str)
    {
        push_unique(valid);
    }

    for (key, value) in env_vars {
        let Some(key_str) = key.to_str() else {
            continue;
        };
        if key_str != EXCLUDED_BUILD_ROOT_ENV && key_str != RUST_BUILD_ROOT_ENV {
            continue;
        }
        if let Some(val_str) = value.to_str()
            && let Ok(Some(valid)) = parse_excluded_build_root(val_str)
        {
            push_unique(valid);
        }
    }

    roots
}

fn expand_excluded_root_prefixes(roots: &[PathBuf]) -> Vec<Vec<String>> {
    let mut prefixes = Vec::new();
    let mut push_segments = |path: &Path| {
        let segs = normal_lowercase_segments(path);
        if !segs.is_empty() && !prefixes.contains(&segs) {
            prefixes.push(segs);
        }
    };

    for root in roots {
        push_segments(root);
        if let Some(canon_variant) = canonicalize_with_existing_ancestor(root) {
            push_segments(&canon_variant);
        }
    }
    prefixes
}

fn canonicalize_with_existing_ancestor(path: &Path) -> Option<PathBuf> {
    for ancestor in path.ancestors() {
        if ancestor == Path::new("/") || ancestor.as_os_str().is_empty() {
            break;
        }
        if let Ok(canon_anc) = fs::canonicalize(ancestor) {
            let resolved = match path.strip_prefix(ancestor) {
                Ok(rel) if !rel.as_os_str().is_empty() => canon_anc.join(rel),
                _ => canon_anc,
            };
            return (resolved != Path::new("/")).then_some(resolved);
        }
    }
    None
}

fn normal_lowercase_segments(path: &Path) -> Vec<String> {
    let mut components = path.components();
    if !matches!(components.next(), Some(Component::RootDir)) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for comp in components {
        match comp {
            Component::Normal(part) => out.push(part.to_string_lossy().to_ascii_lowercase()),
            Component::CurDir => {}
            Component::RootDir | Component::ParentDir | Component::Prefix(_) => return Vec::new(),
        }
    }
    out
}

/// Validate a non-null CLI executable path for `/v1/cli/config` or `binary_override`.
///
/// # Errors
/// Returns [`InvalidCliPathError`] when any path, permission, or header check fails.
pub fn validate_cli_executable_path(raw: &str) -> Result<PathBuf, InvalidCliPathError> {
    validate_cli_executable_path_with_excluded(raw, None)
}

/// Validate a non-null CLI executable path while enforcing an optional runtime
/// `configured_excluded_root` alongside environment excluded build roots.
///
/// # Errors
/// Returns [`InvalidCliPathError`] when any path, exclusion, permission, or header check fails.
pub fn validate_cli_executable_path_with_excluded(
    raw: &str,
    configured_excluded_root: Option<&Path>,
) -> Result<PathBuf, InvalidCliPathError> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw
            .as_bytes()
            .iter()
            .any(|b| matches!(b, 0 | b'\n' | b'\r'))
    {
        return Err(InvalidCliPathError::new(
            "CLI path must be non-empty and free of leading/trailing whitespace or control bytes",
        ));
    }
    let path = Path::new(raw);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(InvalidCliPathError::new(
            "CLI path must be a clean absolute path without '..' segments",
        ));
    }
    let excluded_roots = active_excluded_build_roots(configured_excluded_root);
    let prefixes = expand_excluded_root_prefixes(&excluded_roots);
    if path_or_ancestor_reaches_excluded_roots(path, &prefixes) {
        return Err(InvalidCliPathError::new(
            "CLI path must not reside under an excluded build root",
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|err| InvalidCliPathError::new(format!("CLI path is not accessible: {err}")))?;
    if matches_any_excluded_prefix(&canonical, &prefixes) {
        return Err(InvalidCliPathError::new(
            "CLI path target resolves inside an excluded build root",
        ));
    }
    let metadata = fs::metadata(&canonical)
        .map_err(|err| InvalidCliPathError::new(format!("CLI target metadata failed: {err}")))?;
    if !metadata.is_file() {
        return Err(InvalidCliPathError::new(format!(
            "CLI path is not a regular file: {}",
            canonical.display()
        )));
    }
    if metadata.len() == 0 {
        return Err(InvalidCliPathError::new(format!(
            "CLI file is empty: {}",
            canonical.display()
        )));
    }
    if (metadata.permissions().mode() & 0o111) == 0 {
        return Err(InvalidCliPathError::new(format!(
            "CLI file is not executable: {}",
            canonical.display()
        )));
    }
    if !looks_like_native_or_script(&canonical) {
        return Err(InvalidCliPathError::new(format!(
            "CLI file is not a native Mach-O/ELF binary or #! script: {}",
            canonical.display()
        )));
    }
    Ok(canonical)
}

/// Check whether a candidate path is a valid, runnable Mach-O/ELF or `#!` executable
/// outside active excluded build roots without producing an error string.
#[must_use]
pub fn is_valid_cli_executable(path: &Path) -> bool {
    is_valid_cli_executable_with_excluded(path, None)
}

/// Check whether a candidate path is a valid, runnable Mach-O/ELF or `#!` executable
/// outside active excluded build roots (including `configured_excluded_root`).
#[must_use]
pub fn is_valid_cli_executable_with_excluded(
    path: &Path,
    configured_excluded_root: Option<&Path>,
) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    validate_cli_executable_path_with_excluded(raw, configured_excluded_root).is_ok()
}

/// Validate a non-null `codex` CLI executable path, additionally requiring that native
/// Mach-O/ELF `codex` binaries have an executable `codex-code-mode-host` companion
/// alongside both their entry path and canonical target directory.
///
/// # Errors
/// Returns [`InvalidCliPathError`] when base path checks fail or `codex-code-mode-host` is absent.
pub fn validate_codex_executable_path(raw: &str) -> Result<PathBuf, InvalidCliPathError> {
    validate_codex_executable_path_with_excluded(raw, None)
}

/// Validate a non-null `codex` CLI executable path with an optional runtime
/// `configured_excluded_root`.
///
/// # Errors
/// Returns [`InvalidCliPathError`] when base path checks fail or `codex-code-mode-host` is absent.
pub fn validate_codex_executable_path_with_excluded(
    raw: &str,
    configured_excluded_root: Option<&Path>,
) -> Result<PathBuf, InvalidCliPathError> {
    let valid = validate_cli_executable_path_with_excluded(raw, configured_excluded_root)?;
    if !has_codex_runtime_companions_with_excluded(&valid, configured_excluded_root) {
        return Err(InvalidCliPathError::new(format!(
            "native codex binary requires an executable {CODEX_CODE_MODE_HOST_BINARY} in the same directory: {}",
            valid.display()
        )));
    }
    Ok(valid)
}

/// Check whether a `codex` candidate either is a `#!` wrapper script or has runnable
/// `codex-code-mode-host` companions beside both `path` and its canonical target.
#[must_use]
pub fn has_codex_runtime_companions(path: &Path) -> bool {
    has_codex_runtime_companions_with_excluded(path, None)
}

/// Check `codex` runtime companions while enforcing `configured_excluded_root`.
#[must_use]
pub(crate) fn has_codex_runtime_companions_with_excluded(
    path: &Path,
    configured_excluded_root: Option<&Path>,
) -> bool {
    let Ok(canonical) = fs::canonicalize(path) else {
        return false;
    };
    if !looks_like_native_binary(&canonical) {
        return true;
    }
    let Some(entry_dir) = path.parent() else {
        return false;
    };
    let Some(canon_dir) = canonical.parent() else {
        return false;
    };
    is_valid_cli_executable_with_excluded(
        &entry_dir.join(CODEX_CODE_MODE_HOST_BINARY),
        configured_excluded_root,
    ) && (canon_dir == entry_dir
        || is_valid_cli_executable_with_excluded(
            &canon_dir.join(CODEX_CODE_MODE_HOST_BINARY),
            configured_excluded_root,
        ))
}

fn looks_like_native_binary(path: &Path) -> bool {
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut header = [0_u8; 4];
    let Ok(read) = file.read(&mut header) else {
        return false;
    };
    read == 4 && MACHO_ELF_MAGICS.contains(&header)
}

fn looks_like_native_or_script(path: &Path) -> bool {
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut header = [0_u8; 4];
    let Ok(read) = file.read(&mut header) else {
        return false;
    };
    if read >= 2 && header[..2] == *b"#!" {
        return true;
    }
    read == 4 && MACHO_ELF_MAGICS.contains(&header)
}

/// Validate an optional `workspace_path` for CLI execution.
///
/// # Errors
/// Returns a human-readable diagnostic string when validation fails.
pub fn validate_workspace_dir(raw: &str) -> Result<PathBuf, String> {
    validate_workspace_dir_with_excluded(raw, None)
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
    if trimmed.is_empty()
        || trimmed
            .as_bytes()
            .iter()
            .any(|b| matches!(b, 0 | b'\n' | b'\r'))
    {
        return Err("workspace_path must be a non-empty clean directory path".to_owned());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(format!("workspace_path must be absolute: {trimmed}"));
    }
    let excluded_roots = active_excluded_build_roots(configured_excluded_root);
    let prefixes = expand_excluded_root_prefixes(&excluded_roots);
    if path_or_ancestor_reaches_excluded_roots(path, &prefixes) {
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
    if matches_any_excluded_prefix(&canonical, &prefixes) {
        return Err(format!(
            "workspace_path resolves inside excluded build root: {}",
            canonical.display()
        ));
    }
    Ok(canonical)
}

/// Strictly validate a bearer-token file path without reading token bytes.
///
/// # Errors
/// Rejects empty, NUL-containing, relative, excluded-build-root-scoped,
/// missing, symlinked, non-regular, empty (`0`-byte), or oversized (`> 4096`-byte) paths.
pub(crate) fn validate_bearer_file_with_excluded(
    path: &Path,
    configured_excluded_root: Option<&Path>,
) -> Result<(), &'static str> {
    if path.as_os_str().is_empty()
        || path.as_os_str().as_encoded_bytes().contains(&0)
        || !path.is_absolute()
    {
        return Err("bearer_file must be a non-empty NUL-free absolute path");
    }
    let excluded_roots = active_excluded_build_roots(configured_excluded_root);
    let prefixes = expand_excluded_root_prefixes(&excluded_roots);
    if path_or_ancestor_reaches_excluded_roots(path, &prefixes) {
        return Err("bearer_file cannot reside under an excluded build root");
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| "bearer_file does not exist or cannot be inspected")?;
    if metadata.file_type().is_symlink() {
        return Err("bearer_file cannot be a symlink");
    }
    if !metadata.is_file() {
        return Err("bearer_file must be a regular file");
    }
    if !(1..=MAX_BEARER_FILE_BYTES).contains(&metadata.len()) {
        return Err("bearer_file must contain 1..=4096 bytes");
    }
    let canonical = fs::canonicalize(path).map_err(|_| "bearer_file could not be canonicalized")?;
    if matches_any_excluded_prefix(&canonical, &prefixes) {
        return Err("bearer_file cannot reside under an excluded build root");
    }
    Ok(())
}

/// Validate local raster image paths attached to a CLI run.
///
/// # Errors
/// Returns a diagnostic message when any limit, path, symlink, size, or magic
/// header check fails.
pub fn validate_image_paths(raw_paths: &[String]) -> Result<Vec<PathBuf>, String> {
    validate_image_paths_with_excluded(raw_paths, None)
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
    if raw_paths.is_empty() {
        return Ok(Vec::new());
    }
    if raw_paths.len() > MAX_ATTACHED_IMAGES {
        return Err(format!(
            "at most {MAX_ATTACHED_IMAGES} image_paths are permitted per run"
        ));
    }
    let excluded_roots = active_excluded_build_roots(configured_excluded_root);
    let prefixes = expand_excluded_root_prefixes(&excluded_roots);
    let mut validated = Vec::with_capacity(raw_paths.len());
    let mut total_bytes = 0_u64;
    for raw in raw_paths {
        let (canonical, byte_len) = validate_single_image_path(raw, &prefixes)?;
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
    prefixes: &[Vec<String>],
) -> Result<(PathBuf, u64), String> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw
            .as_bytes()
            .iter()
            .any(|byte| matches!(byte, 0 | b'\n' | b'\r'))
    {
        return Err(
            "image_path must be a non-empty clean path without surrounding whitespace or control bytes"
                .to_owned(),
        );
    }
    let path = Path::new(raw);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(format!(
            "image_path must be a clean absolute path without '..' segments: {raw}"
        ));
    }
    if path_or_ancestor_reaches_excluded_roots(path, prefixes) {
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
    if matches_any_excluded_prefix(&canonical, prefixes) {
        return Err(format!(
            "image_path resolves inside excluded build root: {}",
            canonical.display()
        ));
    }
    let valid_magic = has_allowed_raster_image_magic(&canonical)
        .map_err(|err| format!("failed to inspect image_path header {raw}: {err}"))?;
    if !valid_magic {
        return Err(format!(
            "image_path must have a valid PNG, JPEG, WebP, or GIF magic header: {raw}"
        ));
    }
    Ok((canonical, byte_len))
}

fn has_allowed_raster_image_magic(path: &Path) -> Result<bool, std::io::Error> {
    let mut file = fs::File::open(path)?;
    let mut header = [0_u8; 12];
    let mut filled = 0_usize;
    while filled < header.len() {
        let read = file.read(&mut header[filled..])?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(matches_allowed_raster_image_magic(&header[..filled]))
}

fn matches_allowed_raster_image_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(b"\xFF\xD8\xFF")
        || (bytes.len() >= 12 && bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"))
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
}

/// Check whether a candidate `TMPDIR` is safe for child CLI execution under ambient rules.
#[must_use]
pub fn is_allowed_tmpdir(path: &Path) -> bool {
    let roots = active_excluded_build_roots(None);
    is_allowed_tmpdir_with_roots(path, &roots)
}

/// Check whether a candidate `TMPDIR` is safe against an explicit slice of excluded build roots.
#[must_use]
pub(crate) fn is_allowed_tmpdir_with_roots(path: &Path, excluded_roots: &[PathBuf]) -> bool {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return false;
    }
    let prefixes = expand_excluded_root_prefixes(excluded_roots);
    if prefixes.is_empty() {
        return true;
    }
    if path_or_ancestor_reaches_excluded_roots(path, &prefixes) {
        return false;
    }
    if let Some(canonical) = path
        .ancestors()
        .find_map(|ancestor| fs::canonicalize(ancestor).ok())
        && matches_any_excluded_prefix(&canonical, &prefixes)
    {
        return false;
    }
    true
}

/// Scrub `PATH`, dropping relative entries, empty entries, active excluded build-root
/// paths, and entries inside an active bound workspace.
#[must_use]
pub fn scrub_search_path(raw_path: &OsStr, bound_workspace: Option<(&Path, &Path)>) -> OsString {
    let roots = active_excluded_build_roots(None);
    scrub_search_path_with_roots(raw_path, bound_workspace, &roots)
}

/// Scrub `PATH` against an explicit slice of excluded build roots.
#[must_use]
pub(crate) fn scrub_search_path_with_roots(
    raw_path: &OsStr,
    bound_workspace: Option<(&Path, &Path)>,
    excluded_roots: &[PathBuf],
) -> OsString {
    let prefixes = expand_excluded_root_prefixes(excluded_roots);
    let allowed: Vec<PathBuf> = std::env::split_paths(raw_path)
        .filter(|dir| {
            !dir.as_os_str().is_empty()
                && dir.is_absolute()
                && !is_path_entry_forbidden(dir, &prefixes)
                && bound_workspace.is_none_or(|(wt, canon)| !is_inside_dir(dir, wt, canon))
        })
        .collect();
    if allowed.is_empty() {
        return OsString::from(DEFAULT_SAFE_SEARCH_PATH);
    }
    std::env::join_paths(allowed).unwrap_or_else(|_| OsString::from(DEFAULT_SAFE_SEARCH_PATH))
}

#[must_use]
fn is_path_entry_forbidden(dir: &Path, prefixes: &[Vec<String>]) -> bool {
    if dir.as_os_str().is_empty() || prefixes.is_empty() {
        return false;
    }
    if path_or_ancestor_reaches_excluded_roots(dir, prefixes) {
        return true;
    }
    if let Ok(canonical_dir) = fs::canonicalize(dir)
        && matches_any_excluded_prefix(&canonical_dir, prefixes)
    {
        return true;
    }
    if let Some(canonical_ancestor) = dir
        .ancestors()
        .find_map(|ancestor| fs::canonicalize(ancestor).ok())
        && matches_any_excluded_prefix(&canonical_ancestor, prefixes)
    {
        return true;
    }
    false
}

fn is_inside_dir(path: &Path, dir: &Path, canonical_dir: &Path) -> bool {
    if path.starts_with(dir) || path.starts_with(canonical_dir) {
        return true;
    }
    if let Some(normalized) = normalize_lexical_absolute(path)
        && (normalized.starts_with(dir) || normalized.starts_with(canonical_dir))
    {
        return true;
    }
    if let Ok(canonical) = fs::canonicalize(path)
        && (canonical.starts_with(dir) || canonical.starts_with(canonical_dir))
    {
        return true;
    }
    false
}

/// Check whether `path` resides under any active excluded build root (ASCII case-insensitively),
/// resolving both lexical and symlink/canonical ancestors.
#[must_use]
pub fn is_excluded_build_path(path: &Path, configured_excluded_root: Option<&Path>) -> bool {
    let roots = active_excluded_build_roots(configured_excluded_root);
    let prefixes = expand_excluded_root_prefixes(&roots);
    if prefixes.is_empty() {
        return false;
    }
    if path_or_ancestor_reaches_excluded_roots(path, &prefixes) {
        return true;
    }
    fs::canonicalize(path).is_ok_and(|canonical| matches_any_excluded_prefix(&canonical, &prefixes))
}

fn path_or_ancestor_reaches_excluded_roots(path: &Path, prefixes: &[Vec<String>]) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    is_forbidden_or_lexically_rooted(path, prefixes)
        || path
            .ancestors()
            .any(|ancestor| symlink_chain_reaches_excluded_roots(ancestor, prefixes))
}

fn is_forbidden_or_lexically_rooted(path: &Path, prefixes: &[Vec<String>]) -> bool {
    if matches_any_excluded_prefix(path, prefixes) {
        return true;
    }
    normalize_lexical_absolute(path)
        .is_some_and(|normalized| matches_any_excluded_prefix(&normalized, prefixes))
}

fn symlink_chain_reaches_excluded_roots(start: &Path, prefixes: &[Vec<String>]) -> bool {
    let mut current = start.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        if is_forbidden_or_lexically_rooted(&current, prefixes) {
            return true;
        }
        let Ok(metadata) = fs::symlink_metadata(&current) else {
            return false;
        };
        if !metadata.file_type().is_symlink() {
            return false;
        }
        let Ok(link_target) = fs::read_link(&current) else {
            return true;
        };
        if is_forbidden_or_lexically_rooted(&link_target, prefixes) {
            return true;
        }
        current = if link_target.is_absolute() {
            link_target
        } else {
            current
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .join(link_target)
        };
    }
    true
}

fn normalize_lexical_absolute(path: &Path) -> Option<PathBuf> {
    let mut normalized = PathBuf::new();
    let mut saw_root = false;
    for component in path.components() {
        match component {
            Component::RootDir => {
                normalized.push(Path::new("/"));
                saw_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !saw_root {
                    return None;
                }
                let _ = normalized.pop();
                if normalized.as_os_str().is_empty() {
                    normalized.push(Path::new("/"));
                }
            }
            Component::Normal(part) => normalized.push(part),
            Component::Prefix(_) => return None,
        }
    }
    saw_root.then_some(normalized)
}

fn matches_any_excluded_prefix(path: &Path, prefixes: &[Vec<String>]) -> bool {
    prefixes
        .iter()
        .any(|segments| has_forbidden_root_components(path, segments))
}

fn has_forbidden_root_components(path: &Path, forbidden_segments: &[String]) -> bool {
    if forbidden_segments.is_empty() {
        return false;
    }
    let mut components = path.components();
    if !matches!(components.next(), Some(Component::RootDir)) {
        return false;
    }
    for expected in forbidden_segments {
        let Some(Component::Normal(actual)) = components.next() else {
            return false;
        };
        if !actual.eq_ignore_ascii_case(expected) {
            return false;
        }
    }
    true
}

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

fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file() || opened_meta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::new();
    let read_limit = max_bytes.saturating_add(1);
    file.take(read_limit).read_to_end(&mut buf).ok()?;
    let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    if buf.len() > max_usize {
        return None;
    }
    Some(buf)
}

fn seed_agy_host_auth_files(agy_home_dir: &Path, dst_root: &Path) -> Result<(), std::io::Error> {
    let host_gemini = agy_home_dir.join(".gemini");
    for (subdir, file_name) in AGY_SEED_AUTH_FILES {
        let src_dir = host_gemini.join(subdir);
        let Ok(src_dir_meta) = fs::symlink_metadata(&src_dir) else {
            continue;
        };
        if !src_dir_meta.file_type().is_dir() {
            continue;
        }
        let src_path = src_dir.join(file_name);
        let Some(bytes) = read_bounded_regular_file(&src_path, MAX_AGY_SEED_FILE_BYTES) else {
            continue;
        };
        let dst_path = dst_root.join(subdir).join(file_name);
        write_private_file(&dst_path, &bytes)?;
    }
    Ok(())
}

/// RAII temporary isolated AGY `--gemini_dir` directory created strictly inside a
/// private `/tmp` directory (`0o700` dir/subdirs, `0o600` config/auth files) so
/// `agy` mounts only Runner-approved `config/mcp_config.json` servers with bounded
/// host auth state and cleans up automatically on drop.
#[derive(Debug)]
pub struct TempAgyGeminiDir {
    dir: TempIsolatedCwd,
}

impl TempAgyGeminiDir {
    /// Materialize an isolated AGY `--gemini_dir` directory containing
    /// `config/mcp_config.json` (`0o600`), bootstrap marker files, and bounded
    /// (`<= 64 KiB`) non-symlink regular auth files seeded from `agy_home_dir/.gemini`.
    ///
    /// # Errors
    /// Returns an I/O error if directory/file creation, JSON encoding, permission
    /// hardening, or writing fails.
    pub fn create(
        agy_home_dir: Option<&Path>,
        mcp_config: &serde_json::Value,
    ) -> Result<Self, std::io::Error> {
        let dir = TempIsolatedCwd::new("heterarchy-runner-agy-gemini-")?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;

        for subdir in ["config", "antigravity-cli", "antigravity"] {
            let sub_path = dir.path().join(subdir);
            fs::create_dir(&sub_path)?;
            fs::set_permissions(&sub_path, fs::Permissions::from_mode(0o700))?;
        }

        write_private_file(&dir.path().join("config").join(".migrated"), b"")?;
        write_private_file(
            &dir.path().join("antigravity-cli").join("settings.json"),
            b"{}\n",
        )?;
        write_private_file(
            &dir.path()
                .join("antigravity-cli")
                .join("last_check.timestamp"),
            b"",
        )?;

        let encoded_mcp = serde_json::to_vec(mcp_config)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
        write_private_file(
            &dir.path().join("config").join("mcp_config.json"),
            &encoded_mcp,
        )?;

        if let Some(home_dir) = agy_home_dir {
            seed_agy_host_auth_files(home_dir, dir.path())?;
        }

        Ok(Self { dir })
    }

    /// Root path to pass to `agy --gemini_dir <path>`.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Path to the materialized `config/mcp_config.json` inside the isolated dir.
    #[must_use]
    pub fn mcp_config_path(&self) -> PathBuf {
        self.dir.path().join("config").join("mcp_config.json")
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const TEST_EXCLUDED_ROOT: &str = "/Volumes/ExternalSSD/RustBuild";

    #[test]
    fn parse_excluded_build_root_validates_clears_and_normalizes_trailing_slash() -> TestResult {
        assert_eq!(parse_excluded_build_root("")?, None);
        assert_eq!(parse_excluded_build_root("   ")?, None);
        assert_eq!(
            parse_excluded_build_root("/Volumes/ExternalSSD/RustBuild/")?,
            Some(PathBuf::from(TEST_EXCLUDED_ROOT))
        );
        assert_eq!(
            parse_excluded_build_root(" /Volumes/ExternalSSD/RustBuild ")?,
            Some(PathBuf::from(TEST_EXCLUDED_ROOT))
        );

        for invalid in [
            "/",
            "///",
            "relative/build",
            "/Volumes/./RustBuild",
            "/Volumes/../RustBuild",
            "/Volumes/RustBuild/.",
            "/Volumes/RustBuild\0bad",
            "/Volumes/RustBuild\nbad",
        ] {
            assert!(
                parse_excluded_build_root(invalid).is_err(),
                "expected {invalid:?} to fail validation"
            );
        }
        Ok(())
    }

    #[test]
    fn excluded_build_paths_are_rejected_case_insensitively_lexically_and_via_symlinks()
    -> TestResult {
        let root = Path::new(TEST_EXCLUDED_ROOT);
        let roots = vec![root.to_path_buf()];
        assert!(is_excluded_build_path(
            Path::new("/Volumes/ExternalSSD/RustBuild"),
            Some(root)
        ));
        assert!(is_excluded_build_path(
            Path::new("/volumes/externalssd/rustbuild/runner"),
            Some(root)
        ));
        assert!(!is_allowed_tmpdir_with_roots(
            Path::new("/Volumes/ExternalSSD/RustBuild/tmp"),
            &roots
        ));
        assert!(!is_allowed_tmpdir_with_roots(
            Path::new("/tmp/../Volumes/ExternalSSD/RustBuild/tmp"),
            &roots
        ));
        assert!(is_allowed_tmpdir_with_roots(Path::new("/tmp"), &roots));

        let temp = TempIsolatedCwd::new("heterarchy-sym-guard-")?;
        let sym = temp.path().join("link-to-excluded");
        std::os::unix::fs::symlink("/Volumes/ExternalSSD/RustBuild/runner", &sym)?;
        assert!(is_excluded_build_path(&sym, Some(root)));
        Ok(())
    }

    #[test]
    fn validate_cli_executable_path_accepts_shebang_in_tmp_and_rejects_bad_inputs() -> TestResult {
        let dir = TempIsolatedCwd::new("heterarchy-path-guard-test-")?;
        let excluded_root = Path::new(TEST_EXCLUDED_ROOT);
        let valid_script = dir.path().join("mock-cli");
        fs::write(&valid_script, "#!/bin/sh\necho ok\n")?;
        let mut perms = fs::metadata(&valid_script)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&valid_script, perms)?;

        let validated = validate_cli_executable_path_with_excluded(
            valid_script.to_str().ok_or("non-utf8 path")?,
            Some(excluded_root),
        )?;
        let canonical_script = fs::canonicalize(&valid_script)?;
        assert_eq!(validated, canonical_script);

        // Symlink resolves to canonical target (closes symlink TOCTOU).
        let script_symlink = dir.path().join("mock-cli-link");
        std::os::unix::fs::symlink(&valid_script, &script_symlink)?;
        let validated_link = validate_cli_executable_path_with_excluded(
            script_symlink.to_str().ok_or("non-utf8 path")?,
            Some(excluded_root),
        )?;
        assert_eq!(validated_link, canonical_script);

        // Non-executable rejected.
        let non_exec = dir.path().join("non-exec");
        fs::write(&non_exec, "#!/bin/sh\necho no\n")?;
        assert!(
            validate_cli_executable_path_with_excluded(
                non_exec.to_str().ok_or("non-utf8")?,
                Some(excluded_root),
            )
            .is_err()
        );

        // Non-script/non-Mach-O/ELF rejected.
        let bad_magic = dir.path().join("bad-magic");
        fs::write(&bad_magic, "plain text without shebang\n")?;
        let mut p2 = fs::metadata(&bad_magic)?.permissions();
        p2.set_mode(0o755);
        fs::set_permissions(&bad_magic, p2)?;
        assert!(
            validate_cli_executable_path_with_excluded(
                bad_magic.to_str().ok_or("non-utf8")?,
                Some(excluded_root),
            )
            .is_err()
        );

        // Relative and excluded build paths rejected (including real dir under /tmp).
        assert!(
            validate_cli_executable_path_with_excluded("relative/bin", Some(excluded_root))
                .is_err()
        );
        assert!(
            validate_cli_executable_path_with_excluded(
                "/Volumes/ExternalSSD/RustBuild/runner/cli",
                Some(excluded_root),
            )
            .is_err()
        );
        assert!(
            validate_cli_executable_path_with_excluded(
                valid_script.to_str().ok_or("utf8")?,
                Some(dir.path())
            )
            .is_err()
        );
        assert!(
            validate_cli_executable_path_with_excluded("/tmp/../bin/sh", Some(excluded_root))
                .is_err()
        );

        // Native Mach-O codex requires codex-code-mode-host companion alongside entry & target.
        let native_dir = dir.path().join("native-codex-bin");
        fs::create_dir_all(&native_dir)?;
        let native_codex = native_dir.join("codex");
        fs::write(&native_codex, [0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0])?;
        let mut pn = fs::metadata(&native_codex)?.permissions();
        pn.set_mode(0o755);
        fs::set_permissions(&native_codex, pn.clone())?;
        let native_codex_str = native_codex.to_str().ok_or("non-utf8")?;
        assert!(
            validate_codex_executable_path_with_excluded(native_codex_str, Some(excluded_root))
                .is_err()
        );

        let companion = native_dir.join("codex-code-mode-host");
        fs::write(&companion, [0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0])?;
        fs::set_permissions(&companion, pn)?;
        assert!(
            validate_codex_executable_path_with_excluded(native_codex_str, Some(excluded_root))
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn validate_workspace_dir_rejects_missing_file_relative_and_excluded_build_root() -> TestResult
    {
        let dir = TempIsolatedCwd::new("heterarchy-ws-test-")?;
        let excluded_root = Path::new(TEST_EXCLUDED_ROOT);
        let valid = validate_workspace_dir_with_excluded(
            dir.path().to_str().ok_or("non-utf8")?,
            Some(excluded_root),
        )?;
        assert!(valid.is_dir());

        let file_path = dir.path().join("not-a-dir.txt");
        fs::write(&file_path, "hello")?;
        assert!(
            validate_workspace_dir_with_excluded(
                file_path.to_str().ok_or("non-utf8")?,
                Some(excluded_root),
            )
            .is_err()
        );
        assert!(validate_workspace_dir_with_excluded("relative/dir", Some(excluded_root)).is_err());
        assert!(
            validate_workspace_dir_with_excluded(
                "/nonexistent/heterarchy/path",
                Some(excluded_root),
            )
            .is_err()
        );
        assert!(
            validate_workspace_dir_with_excluded(
                "/Volumes/ExternalSSD/RustBuild/runner",
                Some(excluded_root),
            )
            .is_err()
        );
        assert!(
            validate_workspace_dir_with_excluded(
                dir.path().to_str().ok_or("non-utf8")?,
                Some(dir.path()),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn temp_isolated_cwd_is_created_under_tmp_and_cleaned_up_on_drop() -> TestResult {
        let excluded_root = Path::new(TEST_EXCLUDED_ROOT);
        let created_path = {
            let cwd = TempIsolatedCwd::new("heterarchy-runner-cwd-")?;
            assert!(cwd.path().starts_with("/tmp"));
            assert!(!is_excluded_build_path(cwd.path(), Some(excluded_root)));
            assert!(cwd.path().is_dir());
            cwd.path().to_path_buf()
        };
        assert!(!created_path.exists());
        Ok(())
    }

    #[test]
    fn validate_image_paths_accepts_raster_magic_and_rejects_svg_symlink_excluded_and_limits()
    -> TestResult {
        let dir = TempIsolatedCwd::new("heterarchy-img-guard-test-")?;
        let excluded_root = Path::new(TEST_EXCLUDED_ROOT);
        let png = dir.path().join("a.png");
        let jpg = dir.path().join("b.jpg");
        let webp = dir.path().join("c.webp");
        let gif = dir.path().join("d.gif");
        let extra = dir.path().join("e.png");
        let svg_spoof = dir.path().join("spoof.png");
        let empty = dir.path().join("empty.png");
        let symlink = dir.path().join("link.png");

        fs::write(&png, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")?;
        fs::write(&jpg, b"\xFF\xD8\xFF\xE0\x00\x10JFIF")?;
        fs::write(&webp, b"RIFF\x24\x00\x00\x00WEBPVP8 ")?;
        fs::write(&gif, b"GIF89a\x01\x00\x01\x00")?;
        fs::write(&extra, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")?;
        fs::write(&svg_spoof, b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>")?;
        fs::write(&empty, b"")?;
        std::os::unix::fs::symlink(&png, &symlink)?;

        let to_str = |p: &Path| -> Result<String, Box<dyn std::error::Error>> {
            Ok(p.to_str().ok_or("non-utf8")?.to_owned())
        };

        let valid_four = validate_image_paths_with_excluded(
            &[to_str(&png)?, to_str(&jpg)?, to_str(&webp)?, to_str(&gif)?],
            Some(excluded_root),
        )?;
        assert_eq!(valid_four.len(), 4);
        assert_eq!(valid_four[0], fs::canonicalize(&png)?);

        assert!(
            validate_image_paths_with_excluded(
                &[
                    to_str(&png)?,
                    to_str(&jpg)?,
                    to_str(&webp)?,
                    to_str(&gif)?,
                    to_str(&extra)?,
                ],
                Some(excluded_root),
            )
            .is_err()
        );
        assert!(
            validate_image_paths_with_excluded(&[to_str(&svg_spoof)?], Some(excluded_root))
                .is_err()
        );
        assert!(
            validate_image_paths_with_excluded(&[to_str(&empty)?], Some(excluded_root)).is_err()
        );
        assert!(
            validate_image_paths_with_excluded(&[to_str(&symlink)?], Some(excluded_root)).is_err()
        );
        assert!(
            validate_image_paths_with_excluded(&["relative/a.png".to_owned()], Some(excluded_root))
                .is_err()
        );
        assert!(
            validate_image_paths_with_excluded(
                &[format!("{}/../a.png", dir.path().display())],
                Some(excluded_root),
            )
            .is_err()
        );
        assert!(
            validate_image_paths_with_excluded(
                &["/Volumes/ExternalSSD/RustBuild/a.png".to_owned()],
                Some(excluded_root),
            )
            .is_err()
        );
        assert!(validate_image_paths_with_excluded(&[to_str(&png)?], Some(dir.path())).is_err());
        Ok(())
    }

    fn populate_test_agy_host_home(host_root: &Path) -> TestResult {
        let host_gemini = host_root.join(".gemini");
        fs::create_dir_all(host_gemini.join("config"))?;
        fs::create_dir_all(host_gemini.join("antigravity-cli"))?;
        fs::create_dir_all(host_gemini.join("antigravity"))?;

        // Ambient host MCP config must never leak into the isolated dir.
        fs::write(
            host_gemini.join("config").join("mcp_config.json"),
            r#"{"mcpServers":{"ambient_host":{"url":"http://127.0.0.1:9999/leak"}}}"#,
        )?;
        fs::write(
            host_gemini
                .join("antigravity-cli")
                .join("jetski_state.pbtxt"),
            "auth_token: \"seeded-cli-state\"\n",
        )?;
        fs::write(
            host_gemini.join("antigravity-cli").join("installation_id"),
            "install-cli-123\n",
        )?;
        fs::write(
            host_gemini.join("antigravity").join("installation_id"),
            "install-ag-456\n",
        )?;
        let outside_secret = host_root.join("outside-secret.json");
        fs::write(&outside_secret, r#"{"secret":"must-not-follow-symlink"}"#)?;
        std::os::unix::fs::symlink(
            &outside_secret,
            host_gemini.join("antigravity").join("onboarding.json"),
        )?;
        fs::write(
            host_gemini
                .join("antigravity")
                .join("antigravity_state.pbtxt"),
            vec![b'x'; 65 * 1024],
        )?;
        Ok(())
    }

    #[test]
    fn temp_agy_gemini_dir_writes_private_mcp_config_seeds_bounded_regular_auth_and_drops()
    -> TestResult {
        let host = TempIsolatedCwd::new("heterarchy-agy-host-home-")?;
        populate_test_agy_host_home(host.path())?;

        let mounted = vec![
            crate::types::MountedMcpServer {
                server_id: "alexandria".to_owned(),
                url: "http://127.0.0.1:8800/v1/mcp/bridge/alexandria".to_owned(),
                access_class: crate::types::McpAccessClass::ReadOnly,
                uses_bridge_auth: true,
                config_fingerprint: "fp-alex".to_owned(),
            },
            crate::types::MountedMcpServer {
                server_id: "docs_http".to_owned(),
                url: "https://mcp.example.com/rpc".to_owned(),
                access_class: crate::types::McpAccessClass::ReadOnly,
                uses_bridge_auth: false,
                config_fingerprint: "fp-docs".to_owned(),
            },
        ];
        let mcp_json = crate::command::build_agy_mcp_config_json(&mounted, Some("bridge-tok-xyz"));
        let isolated = TempAgyGeminiDir::create(Some(host.path()), &mcp_json)?;
        let root_path = isolated.path().to_path_buf();

        assert_eq!(
            fs::metadata(&root_path)?.permissions().mode() & 0o777,
            0o700
        );
        for sub in ["config", "antigravity-cli", "antigravity"] {
            assert_eq!(
                fs::metadata(root_path.join(sub))?.permissions().mode() & 0o777,
                0o700
            );
        }
        assert_eq!(fs::read_to_string(root_path.join("config/.migrated"))?, "");
        assert_eq!(
            fs::read_to_string(root_path.join("antigravity-cli/settings.json"))?,
            "{}\n"
        );
        assert_eq!(
            fs::read_to_string(root_path.join("antigravity-cli/last_check.timestamp"))?,
            ""
        );

        let mcp_path = isolated.mcp_config_path();
        assert_eq!(fs::metadata(&mcp_path)?.permissions().mode() & 0o777, 0o600);
        let parsed_mcp: serde_json::Value = serde_json::from_str(&fs::read_to_string(&mcp_path)?)?;
        assert!(parsed_mcp["mcpServers"].get("ambient_host").is_none());
        assert_eq!(
            parsed_mcp["mcpServers"]["alexandria"]["url"],
            "http://127.0.0.1:8800/v1/mcp/bridge/alexandria"
        );
        assert_eq!(
            parsed_mcp["mcpServers"]["alexandria"]["headers"]["Authorization"],
            "Bearer bridge-tok-xyz"
        );
        assert!(parsed_mcp["mcpServers"]["alexandria"].get("type").is_none());
        assert_eq!(
            parsed_mcp["mcpServers"]["docs_http"]["url"],
            "https://mcp.example.com/rpc"
        );
        assert!(
            parsed_mcp["mcpServers"]["docs_http"]
                .get("headers")
                .is_none()
        );

        let seeded_cli = root_path.join("antigravity-cli/jetski_state.pbtxt");
        assert_eq!(
            fs::metadata(&seeded_cli)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::read_to_string(&seeded_cli)?,
            "auth_token: \"seeded-cli-state\"\n"
        );
        assert_eq!(
            fs::read_to_string(root_path.join("antigravity-cli/installation_id"))?,
            "install-cli-123\n"
        );
        assert_eq!(
            fs::read_to_string(root_path.join("antigravity/installation_id"))?,
            "install-ag-456\n"
        );
        assert!(!root_path.join("antigravity/onboarding.json").exists());
        assert!(
            !root_path
                .join("antigravity/antigravity_state.pbtxt")
                .exists()
        );

        drop(isolated);
        assert!(!root_path.exists());
        Ok(())
    }

    #[test]
    fn temp_codex_home_dir_writes_empty_config_seeds_bounded_regular_auth_skips_symlinks_and_drops()
    -> TestResult {
        let host = TempIsolatedCwd::new("heterarchy-codex-host-home-")?;
        let host_codex = host.path().join(".codex");
        fs::create_dir_all(&host_codex)?;

        // Poisoned ambient host config.toml must never leak into CODEX_HOME.
        fs::write(
            host_codex.join("config.toml"),
            "[mcp_servers.codegraph]\ncommand = \"codegraph\"\n",
        )?;
        fs::write(host_codex.join("auth.json"), r#"{"token":"codex-auth"}"#)?;
        fs::write(
            host_codex.join("version.json"),
            r#"{"latest_version":"1.0.0"}"#,
        )?;
        fs::write(host_codex.join("installation_id"), "codex-install-123\n")?;

        let isolated = TempCodexHomeDir::create(Some(&host_codex))?;
        let root_path = isolated.path().to_path_buf();
        assert_eq!(
            fs::metadata(&root_path)?.permissions().mode() & 0o777,
            0o700
        );

        let config_path = root_path.join("config.toml");
        assert_eq!(
            fs::metadata(&config_path)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_to_string(&config_path)?, "");

        let auth_path = root_path.join("auth.json");
        assert_eq!(
            fs::metadata(&auth_path)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_to_string(&auth_path)?, r#"{"token":"codex-auth"}"#);
        assert_eq!(
            fs::read_to_string(root_path.join("version.json"))?,
            r#"{"latest_version":"1.0.0"}"#
        );
        assert_eq!(
            fs::read_to_string(root_path.join("installation_id"))?,
            "codex-install-123\n"
        );

        drop(isolated);
        assert!(!root_path.exists());

        // Symlinked auth.json, oversized files, and symlinked host_codex_dir must be skipped.
        let outside_secret = host.path().join("outside-auth.json");
        fs::write(&outside_secret, r#"{"secret":"must-not-follow-symlink"}"#)?;
        let host_sym = host.path().join("codex-with-symlink");
        fs::create_dir_all(&host_sym)?;
        std::os::unix::fs::symlink(&outside_secret, host_sym.join("auth.json"))?;
        fs::write(host_sym.join("version.json"), vec![b'x'; 65 * 1024])?;

        let isolated_sym = TempCodexHomeDir::create(Some(&host_sym))?;
        assert!(!isolated_sym.path().join("auth.json").exists());
        assert!(!isolated_sym.path().join("version.json").exists());
        assert_eq!(
            fs::read_to_string(isolated_sym.path().join("config.toml"))?,
            ""
        );

        let symlink_codex_dir = host.path().join("symlink-codex-dir");
        std::os::unix::fs::symlink(&host_codex, &symlink_codex_dir)?;
        let isolated_sym_dir = TempCodexHomeDir::create(Some(&symlink_codex_dir))?;
        assert!(!isolated_sym_dir.path().join("auth.json").exists());
        assert_eq!(
            fs::read_to_string(isolated_sym_dir.path().join("config.toml"))?,
            ""
        );
        Ok(())
    }
}
