//! Allowlisted child environment scrubbing and `HETERARCHY_*` context injection.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::Path;

use crate::path_guard::{
    DEFAULT_SAFE_SEARCH_PATH, excluded_build_roots_with_lookup, is_allowed_tmpdir_with_roots,
    scrub_search_path_with_roots,
};
use crate::types::ValidatedEnvContext;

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

    let excluded_roots = excluded_build_roots_with_lookup(configured_excluded_root, |env_var| {
        host_pairs
            .iter()
            .find(|(name, _)| name == env_var)
            .map(|(_, value)| value.clone())
            .or_else(|| std::env::var_os(env_var))
    });

    let mut env = BTreeMap::new();
    let mut tmpdir = OsString::from("/tmp");
    let mut search_path = OsString::from(DEFAULT_SAFE_SEARCH_PATH);
    for (key, value) in host_pairs {
        if value.is_empty() || value.as_encoded_bytes().contains(&0) {
            continue;
        }
        match key.to_str() {
            Some("PATH") => {
                search_path =
                    scrub_search_path_with_roots(&value, bound_workspace, &excluded_roots);
            }
            Some("TMPDIR") => {
                if is_allowed_tmpdir_with_roots(Path::new(&value), &excluded_roots) {
                    tmpdir = value;
                }
            }
            // macOS Keychain-backed CLIs resolve their credential entry through `USER`/`LOGNAME`.
            Some(name @ ("HOME" | "LANG" | "LOGNAME" | "USER")) => {
                env.insert(name.to_owned(), value);
            }
            _ => {}
        }
    }
    env.insert("PATH".to_owned(), search_path);
    env.insert("TMPDIR".to_owned(), tmpdir);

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

    env
}

/// Build the scrubbed child environment with non-secret `HETERARCHY_*` context while
/// enforcing an optional runtime `configured_excluded_root` alongside
/// `HETERARCHY_EXCLUDED_BUILD_ROOT` and `HETERARCHY_RUST_BUILD_ROOT`.
#[must_use]
pub(crate) fn build_scrubbed_env_from_with_excluded<I, K, V>(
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
    let context_vars = [
        ("HETERARCHY_WORKSPACE_ID", context.workspace_id.clone()),
        ("HETERARCHY_DAG_RUN_ID", context.dag_run_id.clone()),
        ("HETERARCHY_DAG_MEMBER_ID", context.dag_member_id.clone()),
        (
            "HETERARCHY_ORCHESTRATION_BACKEND_ADDR",
            context
                .orchestration_backend_addr
                .map(|addr| addr.to_string()),
        ),
    ];
    for (key, value) in context_vars {
        if let Some(value) = value {
            env.insert(key.to_owned(), OsString::from(value));
        }
    }
    env
}

fn derive_username_from_home(home: &Path) -> Option<OsString> {
    let parent = home.parent()?;
    if parent != Path::new("/Users") && parent != Path::new("/home") {
        return None;
    }
    let name = home.file_name()?.to_str()?.trim();
    (!name.is_empty()).then(|| OsString::from(name))
}
