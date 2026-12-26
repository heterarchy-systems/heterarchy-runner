//! Excluded build roots: configuration, containment checks, and `PATH`/`TMPDIR` scrubbing.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Component, Path, PathBuf};

use super::{has_control_bytes, is_clean_absolute_path};
use crate::types::{EXCLUDED_BUILD_ROOT_ENV, InvalidCliPathError, RUST_BUILD_ROOT_ENV};

const MAX_SYMLINK_HOPS: usize = 40;
pub(crate) const DEFAULT_SAFE_SEARCH_PATH: &str = "/usr/bin:/bin";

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
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let reject = |message: &str| Err(InvalidCliPathError::new(message));
    if has_control_bytes(trimmed) {
        return reject("excluded_build_root cannot contain NUL bytes or control characters");
    }
    if !trimmed.starts_with('/') {
        return reject("excluded_build_root must be an absolute POSIX path starting with '/'");
    }
    if trimmed
        .split('/')
        .any(|segment| matches!(segment, "." | ".."))
    {
        return reject("excluded_build_root must not contain '.' or '..' segments");
    }
    let normalized: PathBuf = Path::new(trimmed).components().collect();
    if normalized == Path::new("/") {
        return reject("excluded_build_root cannot be '/'");
    }
    Ok(Some(normalized))
}

/// Return all active excluded build roots from the optional runtime override plus
/// `HETERARCHY_EXCLUDED_BUILD_ROOT` and `HETERARCHY_RUST_BUILD_ROOT`.
#[must_use]
pub(crate) fn active_excluded_build_roots(configured: Option<&Path>) -> Vec<PathBuf> {
    excluded_build_roots_with_lookup(configured, |key| std::env::var_os(key))
}

/// [`active_excluded_build_roots`] with the two environment variables read through `lookup`.
pub(crate) fn excluded_build_roots_with_lookup(
    configured: Option<&Path>,
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(Ok(Some(valid))) = configured
        .and_then(Path::to_str)
        .map(parse_excluded_build_root)
    {
        roots.push(valid);
    }
    for env_var in [EXCLUDED_BUILD_ROOT_ENV, RUST_BUILD_ROOT_ENV] {
        let Some(value) = lookup(env_var) else {
            continue;
        };
        let parsed = value.to_str().map_or_else(
            || Err(InvalidCliPathError::new("value is not UTF-8")),
            parse_excluded_build_root,
        );
        match parsed {
            Ok(Some(valid)) if !roots.contains(&valid) => roots.push(valid),
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(env_var, %err, "ignoring malformed excluded build root environment variable");
            }
        }
    }
    roots
}

/// Lowercased segments of each excluded root, in its written and its canonical form.
pub(super) struct ExcludedPrefixes(Vec<Vec<String>>);

impl ExcludedPrefixes {
    pub(super) fn active(configured: Option<&Path>) -> Self {
        Self::new(&active_excluded_build_roots(configured))
    }

    fn new(roots: &[PathBuf]) -> Self {
        let mut prefixes = Vec::new();
        for path in roots.iter().cloned().chain(
            roots
                .iter()
                .filter_map(|root| canonicalize_existing_part(root)),
        ) {
            let segments: Vec<String> = path
                .components()
                .skip(1)
                .map(|part| part.as_os_str().to_string_lossy().to_ascii_lowercase())
                .collect();
            if !segments.is_empty() && !prefixes.contains(&segments) {
                prefixes.push(segments);
            }
        }
        Self(prefixes)
    }

    /// Whether `path`, its lexical normal form, or any symlink on the way to it enters a root.
    pub(super) fn reached_by(&self, path: &Path) -> bool {
        !self.0.is_empty()
            && path
                .ancestors()
                .any(|ancestor| self.symlink_chain_enters(ancestor))
    }

    /// Whether an already canonical `path` lies in a root.
    pub(super) fn contains(&self, path: &Path) -> bool {
        self.0.iter().any(|segments| {
            let mut components = path.components();
            components.next() == Some(Component::RootDir)
                && segments.iter().all(|expected| {
                    components
                        .next()
                        .is_some_and(|actual| actual.as_os_str().eq_ignore_ascii_case(expected))
                })
        })
    }

    /// [`Self::reached_by`] plus the canonical location of the nearest existing ancestor.
    fn reached_by_or_resolves_into(&self, path: &Path) -> bool {
        self.reached_by(path)
            || path
                .ancestors()
                .find_map(|ancestor| fs::canonicalize(ancestor).ok())
                .is_some_and(|canonical| self.contains(&canonical))
    }

    fn contains_lexically(&self, path: &Path) -> bool {
        self.contains(path)
            || normalize_lexical_absolute(path).is_some_and(|normalized| self.contains(&normalized))
    }

    fn symlink_chain_enters(&self, start: &Path) -> bool {
        let mut current = start.to_path_buf();
        for _ in 0..MAX_SYMLINK_HOPS {
            if self.contains_lexically(&current) {
                return true;
            }
            if !fs::symlink_metadata(&current).is_ok_and(|meta| meta.is_symlink()) {
                return false;
            }
            let Ok(link_target) = fs::read_link(&current) else {
                return true;
            };
            // `join` keeps an absolute target as is.
            current = current
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .join(link_target);
        }
        true
    }
}

fn canonicalize_existing_part(path: &Path) -> Option<PathBuf> {
    path.ancestors().find_map(|ancestor| {
        let canonical = fs::canonicalize(ancestor).ok()?;
        Some(canonical.join(path.strip_prefix(ancestor).ok()?))
    })
}

/// Check whether `path` resides under any active excluded build root (ASCII case-insensitively),
/// resolving both lexical and symlink/canonical ancestors.
#[must_use]
pub fn is_excluded_build_path(path: &Path, configured_excluded_root: Option<&Path>) -> bool {
    ExcludedPrefixes::active(configured_excluded_root).reached_by_or_resolves_into(path)
}

/// Check whether a candidate `TMPDIR` is safe against an explicit slice of excluded build roots.
#[must_use]
pub(crate) fn is_allowed_tmpdir_with_roots(path: &Path, excluded_roots: &[PathBuf]) -> bool {
    is_clean_absolute_path(path)
        && !ExcludedPrefixes::new(excluded_roots).reached_by_or_resolves_into(path)
}

/// Scrub `PATH` against an explicit slice of excluded build roots.
#[must_use]
pub(crate) fn scrub_search_path_with_roots(
    raw_path: &OsStr,
    bound_workspace: Option<(&Path, &Path)>,
    excluded_roots: &[PathBuf],
) -> OsString {
    let prefixes = ExcludedPrefixes::new(excluded_roots);
    let allowed: Vec<PathBuf> = std::env::split_paths(raw_path)
        .filter(|dir| {
            dir.is_absolute()
                && !prefixes.reached_by_or_resolves_into(dir)
                && bound_workspace
                    .is_none_or(|(written, canonical)| !is_inside_dir(dir, written, canonical))
        })
        .collect();
    std::env::join_paths(allowed)
        .ok()
        .filter(|joined| !joined.is_empty())
        .unwrap_or_else(|| OsString::from(DEFAULT_SAFE_SEARCH_PATH))
}

fn is_inside_dir(path: &Path, dir: &Path, canonical_dir: &Path) -> bool {
    let inside =
        |candidate: &Path| candidate.starts_with(dir) || candidate.starts_with(canonical_dir);
    inside(path)
        || normalize_lexical_absolute(path).is_some_and(|normalized| inside(&normalized))
        || fs::canonicalize(path).is_ok_and(|canonical| inside(&canonical))
}

fn normalize_lexical_absolute(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        if component == Component::ParentDir {
            // Popping `/` leaves `/`.
            normalized.pop();
        } else if component != Component::CurDir {
            normalized.push(component);
        }
    }
    Some(normalized)
}
