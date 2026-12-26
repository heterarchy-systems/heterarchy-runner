//! Path confinement, configurable excluded build-root enforcement, CLI executable
//! header verification, and isolated `/tmp` working directory lifecycle.

mod agy_oauth;
mod temp_dirs;

#[cfg(test)]
mod tests;

pub use agy_oauth::TempAgyGeminiDir;
pub use temp_dirs::{TempCodexHomeDir, TempIsolatedCwd, TempMcpConfigFile, TempOutputSchemaFile};

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};

use crate::types::{
    EXCLUDED_BUILD_ROOT_ENV, InvalidCliPathError, MAX_ATTACHED_IMAGE_BYTES, MAX_ATTACHED_IMAGES,
    MAX_TOTAL_ATTACHED_IMAGE_BYTES, RUST_BUILD_ROOT_ENV,
};

const MAX_SYMLINK_HOPS: usize = 40;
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
        match value.to_str() {
            Some(val_str) => match parse_excluded_build_root(val_str) {
                Ok(Some(valid)) => push_unique(valid),
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        env_var = key_str,
                        %err,
                        "ignoring malformed excluded build root environment variable"
                    );
                }
            },
            None => {
                tracing::warn!(
                    env_var = key_str,
                    "ignoring non-UTF-8 excluded build root environment variable"
                );
            }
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
/// outside active excluded build roots (including `configured_excluded_root`).
#[must_use]
pub(crate) fn is_valid_cli_executable_with_excluded(
    path: &Path,
    configured_excluded_root: Option<&Path>,
) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    validate_cli_executable_path_with_excluded(raw, configured_excluded_root).is_ok()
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
