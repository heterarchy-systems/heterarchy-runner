//! Allowlisted child environment scrubbing and `HETERARCHY_*` context injection.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::Path;

use crate::path_guard::{
    DEFAULT_SAFE_SEARCH_PATH, active_excluded_build_roots_from_pairs, is_allowed_tmpdir_with_roots,
    scrub_search_path_with_roots,
};
use crate::types::{EXCLUDED_BUILD_ROOT_ENV, RUST_BUILD_ROOT_ENV, ValidatedEnvContext};

/// Host environment variable allowlist retained after `env_clear()`.
/// `USER` and `LOGNAME` are required by macOS Keychain-backed CLIs (such as
/// Claude Code) to resolve the current user's credential entry.
pub(super) const ALLOWLISTED_HOST_ENV_KEYS: [&str; 6] =
    ["HOME", "LANG", "LOGNAME", "PATH", "TMPDIR", "USER"];

/// Build the allowlisted, scrubbed base child environment without any run-specific
/// `HETERARCHY_*` context variables (used by probes and MCP stdio subprocesses).
#[must_use]
pub fn build_scrubbed_env_base_from_with_excluded<I, K, V>(
    host_env: I,
    bound_workspace: Option<(&Path, &Path)>,
    home_override: Option<&Path>,
    configured_excluded_root: Option<&Path>,
) -> BTreeMap<String, OsString>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: Into<OsString>,
{
    let host_pairs: Vec<(OsString, OsString)> = host_env
        .into_iter()
        .map(|(k, v)| (k.as_ref().to_os_string(), v.into()))
        .collect();

    let mut env_for_roots = Vec::new();
    let mut saw_excluded_env = false;
    let mut saw_rust_build_env = false;
    for (key, val) in &host_pairs {
        if key == EXCLUDED_BUILD_ROOT_ENV {
            saw_excluded_env = true;
            env_for_roots.push((key.clone(), val.clone()));
        } else if key == RUST_BUILD_ROOT_ENV {
            saw_rust_build_env = true;
            env_for_roots.push((key.clone(), val.clone()));
        }
    }
    if !saw_excluded_env && let Some(val) = std::env::var_os(EXCLUDED_BUILD_ROOT_ENV) {
        env_for_roots.push((OsString::from(EXCLUDED_BUILD_ROOT_ENV), val));
    }
    if !saw_rust_build_env && let Some(val) = std::env::var_os(RUST_BUILD_ROOT_ENV) {
        env_for_roots.push((OsString::from(RUST_BUILD_ROOT_ENV), val));
    }
    let excluded_roots =
        active_excluded_build_roots_from_pairs(configured_excluded_root, env_for_roots);

    let mut env = BTreeMap::new();
    let mut raw_search_path: Option<OsString> = None;
    let mut sanitized_tmpdir: Option<OsString> = None;

    for (raw_key, value) in host_pairs {
        let Some(key) = raw_key.to_str() else {
            continue;
        };
        if value.is_empty() || value.as_encoded_bytes().contains(&0) {
            continue;
        }
        if key == "PATH" {
            raw_search_path = Some(value);
            continue;
        }
        if key == "TMPDIR" {
            if is_allowed_tmpdir_with_roots(Path::new(&value), &excluded_roots) {
                sanitized_tmpdir = Some(value);
            } else {
                sanitized_tmpdir = Some(OsString::from("/tmp"));
            }
            continue;
        }
        if ALLOWLISTED_HOST_ENV_KEYS.contains(&key) {
            env.insert(key.to_owned(), value);
        }
    }

    if let Some(home) = home_override {
        env.insert("HOME".to_owned(), home.as_os_str().to_os_string());
    }
    if !env.contains_key("USER") {
        let fallback_user = env.get("LOGNAME").cloned().or_else(|| {
            env.get("HOME")
                .and_then(|raw| derive_username_from_home(Path::new(raw)))
        });
        if let Some(user) = fallback_user {
            env.insert("USER".to_owned(), user);
        }
    }

    let effective_path = raw_search_path.as_deref().map_or_else(
        || OsString::from(DEFAULT_SAFE_SEARCH_PATH),
        |raw| scrub_search_path_with_roots(raw, bound_workspace, &excluded_roots),
    );
    env.insert("PATH".to_owned(), effective_path);
    env.insert(
        "TMPDIR".to_owned(),
        sanitized_tmpdir.unwrap_or_else(|| OsString::from("/tmp")),
    );
    env
}

/// Build the scrubbed child environment with non-secret `HETERARCHY_*` context while
/// enforcing an optional runtime `configured_excluded_root` alongside
/// `HETERARCHY_EXCLUDED_BUILD_ROOT` and `HETERARCHY_RUST_BUILD_ROOT`.
#[must_use]
pub fn build_scrubbed_env_from_with_excluded<I, K, V>(
    host_env: I,
    context: &ValidatedEnvContext,
    bound_workspace: Option<(&Path, &Path)>,
    home_override: Option<&Path>,
    configured_excluded_root: Option<&Path>,
) -> BTreeMap<String, OsString>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: Into<OsString>,
{
    let mut env = build_scrubbed_env_base_from_with_excluded(
        host_env,
        bound_workspace,
        home_override,
        configured_excluded_root,
    );
    insert_env_context_vars(&mut env, context);
    env
}

fn insert_env_context_vars(env: &mut BTreeMap<String, OsString>, context: &ValidatedEnvContext) {
    if let Some(workspace_id) = &context.workspace_id {
        env.insert(
            "HETERARCHY_WORKSPACE_ID".to_owned(),
            OsString::from(workspace_id),
        );
    }
    if let Some(dag_run_id) = &context.dag_run_id {
        env.insert(
            "HETERARCHY_DAG_RUN_ID".to_owned(),
            OsString::from(dag_run_id),
        );
    }
    if let Some(dag_member_id) = &context.dag_member_id {
        env.insert(
            "HETERARCHY_DAG_MEMBER_ID".to_owned(),
            OsString::from(dag_member_id),
        );
    }
    if let Some(addr) = context.orchestration_backend_addr {
        env.insert(
            "HETERARCHY_ORCHESTRATION_BACKEND_ADDR".to_owned(),
            OsString::from(addr.to_string()),
        );
    }
}

fn derive_username_from_home(home: &Path) -> Option<OsString> {
    let parent = home.parent()?;
    if parent != Path::new("/Users") && parent != Path::new("/home") {
        return None;
    }
    let name = home.file_name()?.to_str()?.trim();
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    Some(OsString::from(name))
}
