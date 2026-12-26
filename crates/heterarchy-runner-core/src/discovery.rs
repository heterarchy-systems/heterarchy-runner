//! CLI executable discovery (`PATH`, login shell, well-known directories) and
//! `codex`/`agy`/`claude` capability & login probing (`/v1/cli/settings`).

use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::command::build_scrubbed_env_base_from_with_excluded;
use crate::path_guard::{
    active_excluded_build_roots, has_codex_runtime_companion, is_excluded_build_path,
    scrub_search_path_with_roots, validate_provider_executable_path,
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

/// Well-known local directories that commonly install the supported CLIs.
fn known_cli_directories(home_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = SYSTEM_CLI_DIRECTORIES.iter().map(PathBuf::from).collect();
    if let Some(home) = home_dir {
        dirs.extend(
            [
                ".local/share/heterarchy-orchestration/bin",
                ".local/bin",
                ".cargo/bin",
                ".npm-global/bin",
                ".antigravity/bin",
            ]
            .map(|dir| home.join(dir)),
        );
    }
    dirs
}

/// Resolve all valid candidate executables for `provider` while enforcing an
/// optional runtime `configured_excluded_root`.
fn collect_cli_candidates_with_excluded(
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
        let Some(text) = candidate.to_str() else {
            return;
        };
        let Ok(canonical) =
            validate_provider_executable_path(provider, text, configured_excluded_root)
        else {
            return;
        };
        // `codex` starts from the candidate path, so its companion must also sit there.
        if (provider != CliProvider::Codex
            || has_codex_runtime_companion(&candidate, configured_excluded_root))
            && seen_canonical.insert(canonical)
        {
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
///
/// Must run on a `spawn_blocking` thread: it reads the filesystem and may wait for a login shell.
#[must_use]
pub(crate) fn resolve_effective_cli_binary_with_excluded(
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
    let first_candidate = |login_paths: &BTreeMap<String, PathBuf>| {
        collect_cli_candidates_with_excluded(
            provider,
            login_paths,
            ambient_path.as_deref(),
            home.as_deref(),
            configured_excluded_root,
        )
        .into_iter()
        .next()
        .map(|(path, _)| PathBuf::from(path))
    };
    // Starting a login shell is slow, so ask it only when nothing else matches.
    first_candidate(&BTreeMap::new()).or_else(|| {
        let env = build_probe_env(configured_excluded_root, home_override);
        first_candidate(
            &tokio::runtime::Handle::current()
                .block_on(resolve_login_shell_paths(&env, configured_excluded_root)),
        )
    })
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
    let excluded_root = configured_excluded_root.as_deref();
    let env = build_probe_env(excluded_root, home_override.as_deref());
    let login_paths = resolve_login_shell_paths(&env, excluded_root).await;
    let ambient_path = std::env::var_os("PATH");
    let home_dir = home_override.or_else(|| std::env::var_os("HOME").map(PathBuf::from));
    let status = |provider, configured| {
        let candidates = collect_cli_candidates_with_excluded(
            provider,
            &login_paths,
            ambient_path.as_deref(),
            home_dir.as_deref(),
            excluded_root,
        );
        build_tool_status(provider, configured, candidates, excluded_root, &env)
    };
    let (codex, agy, claude) = tokio::join!(
        status(CliProvider::Codex, configured_codex),
        status(CliProvider::Agy, configured_agy),
        status(CliProvider::Claude, configured_claude),
    );
    CliSettingsResponse {
        tools: vec![codex, agy, claude],
        detected_at_ms: epoch_ms(),
    }
}

async fn build_tool_status(
    provider: CliProvider,
    configured_override: CliPathOverrideState,
    candidates: Vec<(String, CliResolutionSource)>,
    configured_excluded_root: Option<&Path>,
    env: &BTreeMap<String, OsString>,
) -> CliToolStatus {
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
        Some(executable) => probe_provider_version_and_login(provider, executable, env).await,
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
    executable: &str,
    env: &BTreeMap<String, OsString>,
) -> (Option<String>, CliLoginState, String) {
    match provider {
        CliProvider::Codex => {
            let version = probe_version(executable, env).await;
            let (login_code, login_line) =
                probe_first_line(executable, &["login", "status"], env).await;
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
        // agy starts a language server when executed; verify binary header without launching.
        CliProvider::Agy => (
            None,
            CliLoginState::Unknown,
            "agy starts a language server on execution; verified binary format without probing. Login state is checked at run time.".to_owned(),
        ),
        CliProvider::Claude => {
            let (version, (login_state, login_detail)) = tokio::join!(
                probe_version(executable, env),
                probe_claude_auth_status(executable, env),
            );
            (version, login_state, login_detail)
        }
    }
}

async fn run_probe(
    executable: impl Into<PathBuf>,
    args: &[&str],
    env: &BTreeMap<String, OsString>,
    timeout: Duration,
) -> Option<(i32, Vec<u8>, Vec<u8>)> {
    run_isolated_probe_command(
        executable.into(),
        args.iter().map(OsString::from).collect(),
        PathBuf::from("/tmp"),
        env.clone(),
        timeout,
        PROBE_MAX_OUTPUT_BYTES,
    )
    .await
    .ok()
}

async fn probe_version(executable: &str, env: &BTreeMap<String, OsString>) -> Option<String> {
    let (code, line) = probe_first_line(executable, &["--version"], env).await;
    (code == 0 && !line.is_empty()).then_some(line)
}

async fn probe_first_line(
    executable: &str,
    args: &[&str],
    env: &BTreeMap<String, OsString>,
) -> (i32, String) {
    let Some((code, stdout, stderr)) = run_probe(executable, args, env, PROBE_TIMEOUT).await else {
        return (-1, String::new());
    };
    let stdout = String::from_utf8_lossy(&stdout);
    let stderr = String::from_utf8_lossy(&stderr);
    let first = stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or_default();
    (code, truncate_prefix_chars(first, PROBE_LINE_MAX_CHARS))
}

async fn probe_claude_auth_status(
    executable: &str,
    env: &BTreeMap<String, OsString>,
) -> (CliLoginState, String) {
    match run_probe(
        executable,
        &["auth", "status", "--json"],
        env,
        PROBE_TIMEOUT,
    )
    .await
    {
        Some((code, stdout, _)) => parse_claude_auth_status(code, &stdout),
        None => (
            CliLoginState::Unknown,
            "claude auth status probe failed or timed out".to_owned(),
        ),
    }
}

fn parse_claude_auth_status(exit_code: i32, stdout: &[u8]) -> (CliLoginState, String) {
    let Ok(status @ Value::Object(_)) = serde_json::from_slice::<Value>(stdout) else {
        return if exit_code == 0 {
            (
                CliLoginState::Unknown,
                "claude auth status returned non-JSON output".to_owned(),
            )
        } else {
            (
                CliLoginState::LoggedOut,
                format!("claude auth status exited with code {exit_code}"),
            )
        };
    };
    let field = |key| {
        status
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    let auth_method = field("authMethod");
    let (login_state, detail) = match status.get("loggedIn").and_then(Value::as_bool) {
        None => (
            CliLoginState::Unknown,
            "claude auth status returned unrecognized JSON".to_owned(),
        ),
        Some(false) => (
            CliLoginState::LoggedOut,
            match auth_method {
                Some(method) => format!("Not logged in to Claude Code ({method})"),
                None => "Not logged in to Claude Code (run `claude auth login`)".to_owned(),
            },
        ),
        Some(true) => {
            let plan = match (field("subscriptionType"), field("planTier")) {
                (Some(sub), Some(tier)) if !sub.eq_ignore_ascii_case(tier) => {
                    Some(format!("{sub} / {tier}"))
                }
                (sub, tier) => sub.or(tier).map(str::to_owned),
            };
            let detail = match (auth_method, plan) {
                (Some(method), Some(plan)) => format!("Logged in via {method} ({plan})"),
                (Some(method), None) => format!("Logged in via {method}"),
                (None, Some(plan)) => format!("Logged in ({plan})"),
                (None, None) => "Logged in to Claude Code".to_owned(),
            };
            (CliLoginState::LoggedIn, detail)
        }
    };
    (
        login_state,
        truncate_prefix_chars(&detail, PROBE_LINE_MAX_CHARS),
    )
}

async fn resolve_login_shell_paths(
    env: &BTreeMap<String, OsString>,
    configured_excluded_root: Option<&Path>,
) -> BTreeMap<String, PathBuf> {
    let Some(shell) = detect_user_login_shell() else {
        return BTreeMap::new();
    };
    let args = ["-lic", "command -v agy antigravity codex claude"];
    match run_probe(shell, &args, env, LOGIN_SHELL_TIMEOUT).await {
        Some((_, stdout, _)) => parse_login_shell_output(&stdout, configured_excluded_root),
        None => BTreeMap::new(),
    }
}

fn detect_user_login_shell() -> Option<PathBuf> {
    std::env::var_os("SHELL")
        .map(PathBuf::from)
        .filter(|shell| shell.is_absolute() && shell.is_file())
        .or_else(|| Some(PathBuf::from("/bin/zsh")).filter(|shell| shell.is_file()))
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
    // Keep the standard CLI directories searchable for the probe child.
    let mut entries: Vec<PathBuf> = env
        .get("PATH")
        .map(|path| std::env::split_paths(path).collect())
        .unwrap_or_default();
    for sys_dir in SYSTEM_CLI_DIRECTORIES.map(PathBuf::from) {
        if !entries.contains(&sys_dir) {
            entries.push(sys_dir);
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
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::path_guard::TempIsolatedCwd;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn write_script(path: &Path, body: &str) -> std::io::Result<()> {
        fs::write(path, body)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
    }

    #[test]
    fn collect_cli_candidates_discovers_and_deduplicates_without_excluded_entries() -> TestResult {
        let dir = TempIsolatedCwd::new("heterarchy-disc-test-")?;
        let excluded_dir = dir.path().join("excluded-build");
        fs::create_dir_all(&excluded_dir)?;
        let excluded_codex = excluded_dir.join("codex");
        write_script(&excluded_codex, "#!/bin/sh\necho excluded\n")?;

        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir)?;
        let mock_codex = bin_dir.join("codex");
        write_script(&mock_codex, "#!/bin/sh\necho codex 1.0.0\n")?;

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
        write_script(
            &mock_codex,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'codex-cli 0.9.1'; exit 0; fi\nif [ \"$1\" = \"login\" ] && [ \"$2\" = \"status\" ]; then echo 'Logged in as test@example.com'; exit 0; fi\nexit 1\n",
        )?;

        let marker_file = dir.path().join("agy-executed-marker");
        let mock_agy = dir.path().join("mock-agy");
        write_script(
            &mock_agy,
            &format!("#!/bin/sh\ntouch \"{}\"\n", marker_file.display()),
        )?;

        let mock_claude = dir.path().join("mock-claude");
        write_script(
            &mock_claude,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo '2.1.333 (Claude Code)'; exit 0; fi\nif [ \"$1\" = \"auth\" ] && [ \"$2\" = \"status\" ] && [ \"$3\" = \"--json\" ]; then echo '{\"loggedIn\":true,\"authMethod\":\"claude.ai\",\"subscriptionType\":\"max\",\"planTier\":\"max_20x\",\"email\":\"secret@example.com\",\"orgId\":\"org-secret\"}'; exit 0; fi\nexit 1\n",
        )?;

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
