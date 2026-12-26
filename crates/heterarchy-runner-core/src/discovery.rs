//! CLI executable discovery (`PATH`, login shell, well-known directories) and
//! `codex`/`agy`/`claude` capability & login probing (`/v1/cli/settings`).

use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::command::build_scrubbed_env_base_from_with_excluded;
use crate::path_guard::{
    active_excluded_build_roots, has_codex_runtime_companions_with_excluded,
    is_excluded_build_path, is_valid_cli_executable_with_excluded, scrub_search_path_with_roots,
    validate_cli_executable_path_with_excluded, validate_codex_executable_path_with_excluded,
};
use crate::process::run_isolated_probe_command;
use crate::types::{
    CliLoginState, CliPathOverrideState, CliProvider, CliResolutionSource, CliSettingsResponse,
    CliToolStatus, truncate_prefix_chars,
};

const SYSTEM_CLI_DIRECTORIES: [&str; 2] = ["/opt/homebrew/bin", "/usr/local/bin"];
const LOGIN_SHELL_TIMEOUT: Duration = Duration::from_millis(4_000);
const PROBE_TIMEOUT: Duration = Duration::from_millis(6_000);
const PROBE_LINE_MAX_CHARS: usize = 200;
const PROBE_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Return well-known local directories that commonly install `codex` or `agy`.
#[must_use]
pub fn known_cli_directories(home_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = SYSTEM_CLI_DIRECTORIES.iter().map(PathBuf::from).collect();
    if let Some(home) = home_dir {
        dirs.push(
            home.join(".local")
                .join("share")
                .join("heterarchy-orchestration")
                .join("bin"),
        );
        dirs.push(home.join(".local").join("bin"));
        dirs.push(home.join(".cargo").join("bin"));
        dirs.push(home.join(".npm-global").join("bin"));
        dirs.push(home.join(".antigravity").join("bin"));
    }
    dirs
}

fn is_valid_provider_executable(
    provider: CliProvider,
    path: &Path,
    configured_excluded_root: Option<&Path>,
) -> bool {
    is_valid_cli_executable_with_excluded(path, configured_excluded_root)
        && (provider != CliProvider::Codex
            || has_codex_runtime_companions_with_excluded(path, configured_excluded_root))
}

fn validate_provider_executable_path(
    provider: CliProvider,
    raw: &str,
    configured_excluded_root: Option<&Path>,
) -> Result<PathBuf, crate::types::InvalidCliPathError> {
    match provider {
        CliProvider::Codex => {
            validate_codex_executable_path_with_excluded(raw, configured_excluded_root)
        }
        CliProvider::Agy | CliProvider::Claude => {
            validate_cli_executable_path_with_excluded(raw, configured_excluded_root)
        }
    }
}

/// Resolve all valid candidate executables for `provider` while enforcing an
/// optional runtime `configured_excluded_root`.
#[must_use]
pub fn collect_cli_candidates_with_excluded(
    provider: CliProvider,
    login_paths: &BTreeMap<String, PathBuf>,
    ambient_path: Option<&OsStr>,
    home_dir: Option<&Path>,
    configured_excluded_root: Option<&Path>,
) -> Vec<(String, CliResolutionSource)> {
    let mut ordered = Vec::new();
    let mut seen_canonical = HashSet::new();
    let excluded_roots = active_excluded_build_roots(configured_excluded_root);

    let mut push_candidate = |candidate: PathBuf, source: CliResolutionSource| {
        if is_excluded_build_path(&candidate, configured_excluded_root)
            || !is_valid_provider_executable(provider, &candidate, configured_excluded_root)
        {
            return;
        }
        let Ok(canonical) = fs::canonicalize(&candidate) else {
            return;
        };
        if is_excluded_build_path(&canonical, configured_excluded_root)
            || !seen_canonical.insert(canonical)
        {
            return;
        }
        if let Some(text) = candidate.to_str() {
            ordered.push((text.to_owned(), source));
        }
    };

    if let Some(raw_path) = ambient_path {
        let clean_path = scrub_search_path_with_roots(raw_path, None, &excluded_roots);
        for dir in std::env::split_paths(&clean_path) {
            for name in provider.binary_names() {
                push_candidate(dir.join(name), CliResolutionSource::Path);
            }
        }
    }

    for name in provider.binary_names() {
        if let Some(path) = login_paths.get(*name) {
            push_candidate(path.clone(), CliResolutionSource::LoginShell);
        }
    }

    for dir in known_cli_directories(home_dir) {
        for name in provider.binary_names() {
            push_candidate(dir.join(name), CliResolutionSource::KnownDir);
        }
    }

    ordered
}

/// Resolve the effective executable path for `provider` while enforcing an
/// optional runtime `configured_excluded_root` and optional `home_override`.
#[must_use]
pub fn resolve_effective_cli_binary_with_excluded(
    provider: CliProvider,
    configured_path: Option<&str>,
    configured_excluded_root: Option<&Path>,
    home_override: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(raw) = configured_path
        && let Ok(valid) =
            validate_provider_executable_path(provider, raw.trim(), configured_excluded_root)
    {
        return Some(valid);
    }
    let home = home_override
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from));
    let ambient_path = std::env::var_os("PATH");
    let candidates_no_shell = collect_cli_candidates_with_excluded(
        provider,
        &BTreeMap::new(),
        ambient_path.as_deref(),
        home.as_deref(),
        configured_excluded_root,
    );
    if let Some((first, _)) = candidates_no_shell.first() {
        return Some(PathBuf::from(first));
    }
    let login_paths = resolve_login_shell_paths_blocking(configured_excluded_root, home_override);
    let candidates = collect_cli_candidates_with_excluded(
        provider,
        &login_paths,
        ambient_path.as_deref(),
        home.as_deref(),
        configured_excluded_root,
    );
    candidates.first().map(|(path, _)| PathBuf::from(path))
}

/// Probe `codex`, `agy`, and `claude` CLI settings while enforcing an optional
/// runtime `configured_excluded_root` and optional `home_override`.
pub async fn inspect_cli_settings_with_excluded(
    configured_codex: CliPathOverrideState,
    configured_agy: CliPathOverrideState,
    configured_claude: CliPathOverrideState,
    configured_excluded_root: Option<PathBuf>,
    home_override: Option<PathBuf>,
) -> CliSettingsResponse {
    let excluded_ref = configured_excluded_root.as_deref();
    let home_override_ref = home_override.as_deref();
    let login_paths = resolve_login_shell_paths_async(excluded_ref, home_override_ref).await;
    let ambient_path = std::env::var_os("PATH");
    let home_dir = home_override
        .clone()
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from));

    let (codex_status, agy_status, claude_status) = tokio::join!(
        build_tool_status(
            CliProvider::Codex,
            configured_codex,
            &login_paths,
            ambient_path.as_deref(),
            home_dir.as_deref(),
            home_override_ref,
            excluded_ref,
        ),
        build_tool_status(
            CliProvider::Agy,
            configured_agy,
            &login_paths,
            ambient_path.as_deref(),
            home_dir.as_deref(),
            home_override_ref,
            excluded_ref,
        ),
        build_tool_status(
            CliProvider::Claude,
            configured_claude,
            &login_paths,
            ambient_path.as_deref(),
            home_dir.as_deref(),
            home_override_ref,
            excluded_ref,
        ),
    );

    CliSettingsResponse {
        tools: vec![codex_status, agy_status, claude_status],
        detected_at_ms: epoch_ms(),
    }
}

async fn build_tool_status(
    provider: CliProvider,
    configured_override: CliPathOverrideState,
    login_paths: &BTreeMap<String, PathBuf>,
    ambient_path: Option<&OsStr>,
    home_dir: Option<&Path>,
    home_override: Option<&Path>,
    configured_excluded_root: Option<&Path>,
) -> CliToolStatus {
    let candidates = collect_cli_candidates_with_excluded(
        provider,
        login_paths,
        ambient_path,
        home_dir,
        configured_excluded_root,
    );
    let mut notes = Vec::new();
    let mut effective_path: Option<String> = None;
    let mut source = CliResolutionSource::NotFound;

    let configured_path = match configured_override {
        CliPathOverrideState::Valid(raw) => {
            if validate_provider_executable_path(provider, raw.trim(), configured_excluded_root)
                .is_ok()
            {
                effective_path = Some(raw.trim().to_owned());
                source = CliResolutionSource::Configured;
            } else {
                source = CliResolutionSource::ConfiguredInvalid;
                notes.push(format!("Configured path is not runnable: {raw}"));
            }
            Some(raw)
        }
        CliPathOverrideState::ExcludedByQuery { raw_path } => {
            source = CliResolutionSource::ConfiguredInvalid;
            notes.push(format!(
                "Configured path is excluded by excluded_build_root query: {raw_path}"
            ));
            Some(raw_path)
        }
        CliPathOverrideState::Unset => None,
    };

    if effective_path.is_none()
        && let Some((cand_path, cand_source)) = candidates.first()
    {
        effective_path = Some(cand_path.clone());
        source = *cand_source;
    }

    let (version, login_state, login_detail) = match effective_path.as_deref() {
        Some(eff) => {
            probe_provider_version_and_login(provider, eff, configured_excluded_root, home_override)
                .await
        }
        None => (
            None,
            CliLoginState::Unknown,
            "No runnable CLI executable found.".to_owned(),
        ),
    };

    CliToolStatus {
        tool: provider,
        display_name: provider.display_name().to_owned(),
        configured_path,
        effective_path: effective_path.clone(),
        source,
        detected_candidates: candidates.into_iter().map(|(p, _)| p).collect(),
        executable_valid: effective_path.is_some(),
        version,
        login_state,
        login_detail,
        json_stream_mode: provider.json_stream_mode().to_owned(),
        notes,
    }
}

async fn probe_provider_version_and_login(
    provider: CliProvider,
    eff: &str,
    configured_excluded_root: Option<&Path>,
    home_override: Option<&Path>,
) -> (Option<String>, CliLoginState, String) {
    match provider {
        CliProvider::Codex => {
            let (ver_code, ver_line) =
                probe_cli_first_line(eff, &["--version"], configured_excluded_root, home_override)
                    .await;
            let version = (ver_code == 0 && !ver_line.is_empty()).then_some(ver_line);
            let (login_code, login_line) = probe_cli_first_line(
                eff,
                &["login", "status"],
                configured_excluded_root,
                home_override,
            )
            .await;
            let login_state = if login_code == 0 {
                CliLoginState::LoggedIn
            } else {
                CliLoginState::LoggedOut
            };
            let login_detail = if login_line.is_empty() {
                "codex login status returned no output".to_owned()
            } else {
                login_line
            };
            (version, login_state, login_detail)
        }
        CliProvider::Agy => {
            // agy starts a language server when executed; verify binary header without launching.
            (
                None,
                CliLoginState::Unknown,
                "agy starts a language server on execution; verified binary format without probing. Login state is checked at run time.".to_owned(),
            )
        }
        CliProvider::Claude => {
            let ((ver_code, ver_line), (auth_state, auth_detail)) = tokio::join!(
                probe_cli_first_line(eff, &["--version"], configured_excluded_root, home_override),
                probe_claude_auth_status(eff, configured_excluded_root, home_override),
            );
            let version = (ver_code == 0 && !ver_line.is_empty()).then_some(ver_line);
            (version, auth_state, auth_detail)
        }
    }
}

async fn probe_cli_first_line(
    executable: &str,
    args: &[&str],
    configured_excluded_root: Option<&Path>,
    home_override: Option<&Path>,
) -> (i32, String) {
    let env = build_probe_env(configured_excluded_root, home_override);
    let arg_vec: Vec<OsString> = args.iter().map(OsString::from).collect();
    let Ok((code, stdout, stderr)) = run_isolated_probe_command(
        PathBuf::from(executable),
        arg_vec,
        PathBuf::from("/tmp"),
        env,
        PROBE_TIMEOUT,
        PROBE_MAX_OUTPUT_BYTES,
    )
    .await
    else {
        return (-1, String::new());
    };

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    let first = combined
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    (code, truncate_prefix_chars(first, PROBE_LINE_MAX_CHARS))
}

async fn probe_claude_auth_status(
    executable: &str,
    configured_excluded_root: Option<&Path>,
    home_override: Option<&Path>,
) -> (CliLoginState, String) {
    let env = build_probe_env(configured_excluded_root, home_override);
    let arg_vec = vec![
        OsString::from("auth"),
        OsString::from("status"),
        OsString::from("--json"),
    ];
    let Ok((code, stdout, _stderr)) = run_isolated_probe_command(
        PathBuf::from(executable),
        arg_vec,
        PathBuf::from("/tmp"),
        env,
        PROBE_TIMEOUT,
        PROBE_MAX_OUTPUT_BYTES,
    )
    .await
    else {
        return (
            CliLoginState::Unknown,
            "claude auth status probe failed or timed out".to_owned(),
        );
    };
    parse_claude_auth_status(code, &stdout)
}

fn parse_claude_auth_status(exit_code: i32, stdout: &[u8]) -> (CliLoginState, String) {
    if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(stdout) {
        if let Some(logged_in) = map.get("loggedIn").and_then(Value::as_bool) {
            let auth_method = non_empty_str_field(&map, "authMethod");
            if !logged_in {
                let detail = match auth_method {
                    Some(method) => format!("Not logged in to Claude Code ({method})"),
                    None => "Not logged in to Claude Code (run `claude auth login`)".to_owned(),
                };
                return (
                    CliLoginState::LoggedOut,
                    truncate_prefix_chars(&detail, PROBE_LINE_MAX_CHARS),
                );
            }
            let subscription = non_empty_str_field(&map, "subscriptionType");
            let plan_tier = non_empty_str_field(&map, "planTier");
            let plan_summary = match (subscription, plan_tier) {
                (Some(sub), Some(tier)) if !sub.eq_ignore_ascii_case(tier) => {
                    Some(format!("{sub} / {tier}"))
                }
                (Some(sub), _) => Some(sub.to_owned()),
                (None, Some(tier)) => Some(tier.to_owned()),
                (None, None) => None,
            };
            let detail = match (auth_method, plan_summary) {
                (Some(method), Some(plan)) => format!("Logged in via {method} ({plan})"),
                (Some(method), None) => format!("Logged in via {method}"),
                (None, Some(plan)) => format!("Logged in ({plan})"),
                (None, None) => "Logged in to Claude Code".to_owned(),
            };
            return (
                CliLoginState::LoggedIn,
                truncate_prefix_chars(&detail, PROBE_LINE_MAX_CHARS),
            );
        }
        return (
            CliLoginState::Unknown,
            "claude auth status returned unrecognized JSON".to_owned(),
        );
    }
    if exit_code == 0 {
        (
            CliLoginState::Unknown,
            "claude auth status returned non-JSON output".to_owned(),
        )
    } else {
        (
            CliLoginState::LoggedOut,
            format!("claude auth status exited with code {exit_code}"),
        )
    }
}

fn non_empty_str_field<'a>(map: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

async fn resolve_login_shell_paths_async(
    configured_excluded_root: Option<&Path>,
    home_override: Option<&Path>,
) -> BTreeMap<String, PathBuf> {
    let Some(shell) = detect_user_login_shell() else {
        return BTreeMap::new();
    };
    let env = build_probe_env(configured_excluded_root, home_override);
    let args = vec![
        OsString::from("-lic"),
        OsString::from("command -v agy antigravity codex claude"),
    ];
    let Ok((_code, stdout, _stderr)) = run_isolated_probe_command(
        shell,
        args,
        PathBuf::from("/tmp"),
        env,
        LOGIN_SHELL_TIMEOUT,
        PROBE_MAX_OUTPUT_BYTES,
    )
    .await
    else {
        return BTreeMap::new();
    };
    parse_login_shell_output(&stdout, configured_excluded_root)
}

fn resolve_login_shell_paths_blocking(
    configured_excluded_root: Option<&Path>,
    home_override: Option<&Path>,
) -> BTreeMap<String, PathBuf> {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return resolve_login_shell_paths_sync(configured_excluded_root, home_override);
    };
    if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
        tokio::task::block_in_place(|| {
            handle.block_on(resolve_login_shell_paths_async(
                configured_excluded_root,
                home_override,
            ))
        })
    } else {
        resolve_login_shell_paths_sync(configured_excluded_root, home_override)
    }
}

fn resolve_login_shell_paths_sync(
    configured_excluded_root: Option<&Path>,
    home_override: Option<&Path>,
) -> BTreeMap<String, PathBuf> {
    let Some(shell) = detect_user_login_shell() else {
        return BTreeMap::new();
    };
    let env = build_probe_env(configured_excluded_root, home_override);
    let Ok(output) = std::process::Command::new(shell)
        .args(["-lic", "command -v agy antigravity codex claude"])
        .current_dir("/tmp")
        .env_clear()
        .envs(env)
        .stdin(std::process::Stdio::null())
        .output()
    else {
        return BTreeMap::new();
    };
    parse_login_shell_output(&output.stdout, configured_excluded_root)
}

fn detect_user_login_shell() -> Option<PathBuf> {
    let raw = std::env::var_os("SHELL")
        .and_then(|s| s.into_string().ok())
        .unwrap_or_default();
    let trimmed = raw.trim();
    let shell_path = if trimmed.starts_with('/') && Path::new(trimmed).is_file() {
        PathBuf::from(trimmed)
    } else {
        PathBuf::from("/bin/zsh")
    };
    shell_path.is_file().then_some(shell_path)
}

fn parse_login_shell_output(
    stdout: &[u8],
    configured_excluded_root: Option<&Path>,
) -> BTreeMap<String, PathBuf> {
    let mut found = BTreeMap::new();
    let text = String::from_utf8_lossy(stdout);
    for raw_line in text.lines() {
        let candidate = raw_line.trim();
        if !candidate.starts_with('/') {
            continue;
        }
        let path = PathBuf::from(candidate);
        let Some(name) = path.file_name().and_then(OsStr::to_str) else {
            continue;
        };
        if matches!(name, "codex" | "agy" | "antigravity" | "claude")
            && !is_excluded_build_path(&path, configured_excluded_root)
        {
            found.entry(name.to_owned()).or_insert(path);
        }
    }
    found
}

pub(crate) fn build_probe_env(
    configured_excluded_root: Option<&Path>,
    home_override: Option<&Path>,
) -> BTreeMap<String, OsString> {
    let mut env = build_scrubbed_env_base_from_with_excluded(
        std::env::vars_os(),
        None,
        home_override,
        configured_excluded_root,
    );
    // Preserve standard CLI search directories in PATH for probe child execution.
    let current_path = env
        .get("PATH")
        .cloned()
        .unwrap_or_else(|| OsString::from("/usr/bin:/bin"));
    let mut entries: Vec<PathBuf> = std::env::split_paths(&current_path).collect();
    for sys_dir in SYSTEM_CLI_DIRECTORIES {
        let pb = PathBuf::from(sys_dir);
        if !entries.contains(&pb) {
            entries.push(pb);
        }
    }
    if let Ok(joined) = std::env::join_paths(entries) {
        env.insert("PATH".to_owned(), joined);
    }
    env
}

#[must_use]
pub(crate) fn epoch_ms() -> u64 {
    let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return 0;
    };
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::path_guard::TempIsolatedCwd;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn collect_cli_candidates_discovers_and_deduplicates_without_excluded_entries() -> TestResult {
        let dir = TempIsolatedCwd::new("heterarchy-disc-test-")?;
        let excluded_dir = dir.path().join("excluded-build");
        fs::create_dir_all(&excluded_dir)?;
        let excluded_codex = excluded_dir.join("codex");
        fs::write(&excluded_codex, "#!/bin/sh\necho excluded\n")?;
        let mut excl_perms = fs::metadata(&excluded_codex)?.permissions();
        excl_perms.set_mode(0o755);
        fs::set_permissions(&excluded_codex, excl_perms)?;

        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir)?;
        let mock_codex = bin_dir.join("codex");
        fs::write(&mock_codex, "#!/bin/sh\necho codex 1.0.0\n")?;
        let mut perms = fs::metadata(&mock_codex)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&mock_codex, perms)?;

        let path_val = format!(
            "{}:{}",
            excluded_dir.to_str().ok_or("utf8")?,
            bin_dir.to_str().ok_or("utf8")?
        );
        let mut login_paths = BTreeMap::new();
        login_paths.insert("codex".to_owned(), mock_codex.clone());

        let mock_codex_str = mock_codex.to_str().ok_or("utf8")?.to_owned();
        let excluded_prefix = excluded_dir.to_str().ok_or("utf8")?.to_owned();
        let candidates = collect_cli_candidates_with_excluded(
            CliProvider::Codex,
            &login_paths,
            Some(OsStr::new(&path_val)),
            None,
            Some(&excluded_dir),
        );
        assert!(!candidates.is_empty());
        assert_eq!(
            candidates[0],
            (mock_codex_str.clone(), CliResolutionSource::Path)
        );
        assert_eq!(
            candidates
                .iter()
                .filter(|(path, _)| path == &mock_codex_str)
                .count(),
            1
        );
        assert!(
            candidates
                .iter()
                .all(|(path, _)| !path.starts_with(&excluded_prefix))
        );
        Ok(())
    }

    #[tokio::test]
    async fn inspect_cli_settings_probes_configured_codex_and_skips_executing_agy() -> TestResult {
        let dir = TempIsolatedCwd::new("heterarchy-settings-test-")?;
        let mock_codex = dir.path().join("mock-codex");
        fs::write(
            &mock_codex,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'codex-cli 0.9.1'; exit 0; fi\nif [ \"$1\" = \"login\" ] && [ \"$2\" = \"status\" ]; then echo 'Logged in as test@example.com'; exit 0; fi\nexit 1\n",
        )?;
        let mut p1 = fs::metadata(&mock_codex)?.permissions();
        p1.set_mode(0o755);
        fs::set_permissions(&mock_codex, p1)?;

        let marker_file = dir.path().join("agy-executed-marker");
        let mock_agy = dir.path().join("mock-agy");
        fs::write(
            &mock_agy,
            format!("#!/bin/sh\ntouch \"{}\"\n", marker_file.display()),
        )?;
        let mut p2 = fs::metadata(&mock_agy)?.permissions();
        p2.set_mode(0o755);
        fs::set_permissions(&mock_agy, p2)?;

        let mock_claude = dir.path().join("mock-claude");
        fs::write(
            &mock_claude,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo '2.1.333 (Claude Code)'; exit 0; fi\nif [ \"$1\" = \"auth\" ] && [ \"$2\" = \"status\" ] && [ \"$3\" = \"--json\" ]; then echo '{\"loggedIn\":true,\"authMethod\":\"claude.ai\",\"subscriptionType\":\"max\",\"planTier\":\"max_20x\",\"email\":\"secret@example.com\",\"orgId\":\"org-secret\"}'; exit 0; fi\nexit 1\n",
        )?;
        let mut p3 = fs::metadata(&mock_claude)?.permissions();
        p3.set_mode(0o755);
        fs::set_permissions(&mock_claude, p3)?;

        let resp = inspect_cli_settings_with_excluded(
            CliPathOverrideState::Valid(mock_codex.to_str().ok_or("utf8")?.to_owned()),
            CliPathOverrideState::Valid(mock_agy.to_str().ok_or("utf8")?.to_owned()),
            CliPathOverrideState::Valid(mock_claude.to_str().ok_or("utf8")?.to_owned()),
            None,
            None,
        )
        .await;
        assert_eq!(resp.tools.len(), 3);

        let codex = &resp.tools[0];
        assert_eq!(codex.tool, CliProvider::Codex);
        assert_eq!(codex.source, CliResolutionSource::Configured);
        assert!(codex.executable_valid);
        assert_eq!(codex.version.as_deref(), Some("codex-cli 0.9.1"));
        assert_eq!(codex.login_state, CliLoginState::LoggedIn);
        assert_eq!(codex.login_detail, "Logged in as test@example.com");

        let agy = &resp.tools[1];
        assert_eq!(agy.tool, CliProvider::Agy);
        assert_eq!(agy.source, CliResolutionSource::Configured);
        assert!(agy.executable_valid);
        assert_eq!(agy.login_state, CliLoginState::Unknown);
        assert!(!marker_file.exists());

        let claude = &resp.tools[2];
        assert_eq!(claude.tool, CliProvider::Claude);
        assert_eq!(claude.source, CliResolutionSource::Configured);
        assert!(claude.executable_valid);
        assert_eq!(claude.version.as_deref(), Some("2.1.333 (Claude Code)"));
        assert_eq!(claude.login_state, CliLoginState::LoggedIn);
        assert_eq!(
            claude.login_detail,
            "Logged in via claude.ai (max / max_20x)"
        );
        assert!(!claude.login_detail.contains("secret@example.com"));
        assert!(!claude.login_detail.contains("org-secret"));

        let (logged_out_state, _) =
            parse_claude_auth_status(1, br#"{"loggedIn":false,"authMethod":"claude.ai"}"#);
        assert_eq!(logged_out_state, CliLoginState::LoggedOut);
        Ok(())
    }
}
