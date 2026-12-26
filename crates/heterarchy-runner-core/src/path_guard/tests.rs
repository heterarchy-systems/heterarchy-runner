use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::agy_oauth::AGY_OAUTH_TOKENS_FILE;
use super::*;
use crate::types::CliProvider;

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
fn excluded_build_paths_are_rejected_case_insensitively_lexically_and_via_symlinks() -> TestResult {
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
    const NATIVE: &[u8] = &[0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0];
    let dir = TempIsolatedCwd::new("heterarchy-path-guard-test-")?;
    let excluded_root = Some(Path::new(TEST_EXCLUDED_ROOT));
    let write = |name: &str, body: &[u8], mode| -> std::io::Result<String> {
        let path = dir.path().join(name);
        fs::write(&path, body)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        Ok(path.display().to_string())
    };
    let script = write("mock-cli", b"#!/bin/sh\necho ok\n", 0o755)?;
    let canonical_script = fs::canonicalize(&script)?;
    // A symlink resolves to its canonical target (closes symlink TOCTOU).
    let link = dir.path().join("mock-cli-link").display().to_string();
    std::os::unix::fs::symlink(&script, &link)?;
    for accepted in [&script, &link] {
        assert_eq!(
            validate_cli_executable_path_with_excluded(accepted, excluded_root)?,
            canonical_script
        );
    }

    for rejected in [
        &write("non-exec", b"#!/bin/sh\necho no\n", 0o644)?,
        &write("bad-magic", b"plain text without shebang\n", 0o755)?,
        "relative/bin",
        "/Volumes/ExternalSSD/RustBuild/runner/cli",
        "/tmp/../bin/sh",
    ] {
        assert!(
            validate_cli_executable_path_with_excluded(rejected, excluded_root).is_err(),
            "expected {rejected:?} to be rejected"
        );
    }
    assert!(validate_cli_executable_path_with_excluded(&script, Some(dir.path())).is_err());

    let codex = write("codex", NATIVE, 0o755)?;
    let validate_codex =
        || validate_provider_executable_path(CliProvider::Codex, &codex, excluded_root);
    assert!(validate_codex().is_err());
    write("codex-code-mode-host", NATIVE, 0o755)?;
    assert!(validate_codex().is_ok());
    Ok(())
}

#[test]
fn validate_workspace_dir_rejects_missing_file_relative_and_excluded_build_root() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-ws-test-")?;
    let excluded_root = Some(Path::new(TEST_EXCLUDED_ROOT));
    let workspace = dir.path().display().to_string();
    assert_eq!(
        validate_workspace_dir_with_excluded(&workspace, excluded_root)?,
        fs::canonicalize(dir.path())?
    );

    let file_path = dir.path().join("not-a-dir.txt");
    fs::write(&file_path, "hello")?;
    for rejected in [
        file_path.to_str().ok_or("non-utf8")?,
        "relative/dir",
        "/nonexistent/heterarchy/path",
        "/Volumes/ExternalSSD/RustBuild/runner",
    ] {
        assert!(
            validate_workspace_dir_with_excluded(rejected, excluded_root).is_err(),
            "expected {rejected:?} to be rejected"
        );
    }
    assert!(validate_workspace_dir_with_excluded(&workspace, Some(dir.path())).is_err());
    Ok(())
}

#[test]
fn validate_image_paths_accepts_raster_magic_and_rejects_svg_symlink_excluded_and_limits()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-img-guard-test-")?;
    let excluded_root = Path::new(TEST_EXCLUDED_ROOT);
    let write = |name: &str, body: &[u8]| -> std::io::Result<String> {
        let path = dir.path().join(name);
        fs::write(&path, body)?;
        Ok(path.display().to_string())
    };
    let png = write("a.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")?;
    let mut images = vec![
        png.clone(),
        write("b.jpg", b"\xFF\xD8\xFF\xE0\x00\x10JFIF")?,
        write("c.webp", b"RIFF\x24\x00\x00\x00WEBPVP8 ")?,
        write("d.gif", b"GIF89a\x01\x00\x01\x00")?,
    ];
    let symlink = dir.path().join("link.png");
    std::os::unix::fs::symlink(&png, &symlink)?;

    let validated = validate_image_paths_with_excluded(&images, Some(excluded_root))?;
    assert_eq!(validated.len(), MAX_ATTACHED_IMAGES);
    assert_eq!(validated[0], fs::canonicalize(&png)?);

    images.push(png.clone());
    assert!(validate_image_paths_with_excluded(&images, Some(excluded_root)).is_err());
    for bad in [
        write("spoof.png", b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>")?,
        write("empty.png", b"")?,
        symlink.display().to_string(),
        "relative/a.png".to_owned(),
        format!("{}/../a.png", dir.path().display()),
        "/Volumes/ExternalSSD/RustBuild/a.png".to_owned(),
    ] {
        assert!(validate_image_paths_with_excluded(&[bad], Some(excluded_root)).is_err());
    }
    assert!(validate_image_paths_with_excluded(&[png], Some(dir.path())).is_err());
    Ok(())
}

fn mode(path: impl AsRef<Path>) -> std::io::Result<u32> {
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

/// Host `~/.gemini` with both AGY app directories, plus their OAuth token file paths.
fn agy_host(prefix: &str) -> std::io::Result<(TempIsolatedCwd, PathBuf, PathBuf)> {
    let host = TempIsolatedCwd::new(prefix)?;
    let gemini = host.path().join(".gemini");
    let [cli, app] = ["antigravity-cli", "antigravity"].map(|subdir| gemini.join(subdir));
    fs::create_dir_all(&cli)?;
    fs::create_dir_all(&app)?;
    Ok((
        host,
        cli.join(AGY_OAUTH_TOKENS_FILE),
        app.join(AGY_OAUTH_TOKENS_FILE),
    ))
}

fn read_json(path: &Path) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

#[test]
fn temp_agy_gemini_dir_writes_private_mcp_config_seeds_bounded_regular_auth_and_drops() -> TestResult
{
    let (host, _, app_tokens) = agy_host("heterarchy-agy-host-home-")?;
    let gemini = host.path().join(".gemini");
    let outside_secret = host.path().join("outside-secret.json");
    let oauth = r#"{"sky-backcraft":{"access_token":"seeded-mcp-oauth"}}"#;
    fs::write(&app_tokens, oauth)?;
    fs::write(
        gemini.join("antigravity-cli/jetski_state.pbtxt"),
        "cli-state",
    )?;
    fs::write(gemini.join("antigravity-cli/installation_id"), "cli-id")?;
    fs::write(gemini.join("antigravity/installation_id"), "app-id")?;
    fs::write(&outside_secret, r#"{"secret":"must-not-follow-symlink"}"#)?;
    std::os::unix::fs::symlink(&outside_secret, gemini.join("antigravity/onboarding.json"))?;
    fs::write(
        gemini.join("antigravity/antigravity_state.pbtxt"),
        vec![b'x'; 65 * 1024],
    )?;

    let mcp_json =
        serde_json::json!({"mcpServers": {"alexandria": {"url": "http://127.0.0.1:1/x"}}});
    let isolated = TempAgyGeminiDir::create(Some(host.path()), &mcp_json)?;
    let root = isolated.path().to_path_buf();

    for dir in ["", "config", "antigravity-cli", "antigravity"] {
        assert_eq!(mode(root.join(dir))?, 0o700, "{dir}");
    }
    for (file, contents) in [
        ("config/mcp_config.json", mcp_json.to_string().as_str()),
        ("config/.migrated", ""),
        ("antigravity-cli/settings.json", "{}\n"),
        ("antigravity-cli/last_check.timestamp", ""),
        ("antigravity-cli/jetski_state.pbtxt", "cli-state"),
        ("antigravity-cli/installation_id", "cli-id"),
        ("antigravity/installation_id", "app-id"),
        ("antigravity/mcp_oauth_tokens.json", oauth),
        ("antigravity-cli/mcp_oauth_tokens.json", oauth),
    ] {
        assert_eq!(fs::read_to_string(root.join(file))?, contents, "{file}");
        assert_eq!(mode(root.join(file))?, 0o600, "{file}");
    }
    assert!(!root.join("antigravity/onboarding.json").exists());
    assert!(!root.join("antigravity/antigravity_state.pbtxt").exists());

    drop(isolated);
    assert!(!root.exists());
    Ok(())
}

#[test]
fn temp_agy_gemini_dir_writes_back_rotated_oauth_tokens_and_rejects_corrupt_or_symlink()
-> TestResult {
    let (host, cli_tokens, app_tokens) = agy_host("heterarchy-agy-oauth-wb-")?;
    fs::write(&cli_tokens, r#"{"refresh":"r1"}"#)?;
    fs::write(&app_tokens, r#"{"refresh":"a1"}"#)?;

    let isolated = TempAgyGeminiDir::create(Some(host.path()), &serde_json::json!({}))?;
    let staged = |subdir: &str| isolated.path().join(subdir).join(AGY_OAUTH_TOKENS_FILE);
    fs::write(staged("antigravity-cli"), r#"{"refresh":"r2"}"#)?;
    fs::write(staged("antigravity"), "not-json")?;
    drop(isolated);
    assert_eq!(fs::read_to_string(&cli_tokens)?, r#"{"refresh":"r2"}"#);
    assert_eq!(mode(&cli_tokens)?, 0o600);
    assert_eq!(fs::read_to_string(&app_tokens)?, r#"{"refresh":"a1"}"#);

    let (sym_host, sym_tokens, _) = agy_host("heterarchy-agy-oauth-sym-")?;
    let outside = sym_host.path().join("outside.json");
    fs::write(&outside, r#"{"keep":"me"}"#)?;
    std::os::unix::fs::symlink(&outside, &sym_tokens)?;
    let isolated = TempAgyGeminiDir::create(Some(sym_host.path()), &serde_json::json!({}))?;
    fs::write(
        isolated
            .path()
            .join("antigravity-cli")
            .join(AGY_OAUTH_TOKENS_FILE),
        r#"{"refresh":"evil"}"#,
    )?;
    drop(isolated);
    assert_eq!(fs::read_to_string(&outside)?, r#"{"keep":"me"}"#);
    Ok(())
}

fn oauth_entry(client_id: &str, refresh_token: &str, expiry: &str) -> Value {
    serde_json::json!({
        "client_id": client_id,
        "token": {"refresh_token": refresh_token, "expiry": expiry},
    })
}

#[test]
fn temp_agy_gemini_dir_merges_fresher_oauth_entry_and_syncs_matching_client_id_rotation()
-> TestResult {
    const SHARED: &str = "https://shared.example/mcp";
    const APP_ONLY: &str = "https://app-only.example/mcp";
    const MISMATCH: &str = "https://mismatch.example/mcp";
    let (host, cli_tokens, app_tokens) = agy_host("heterarchy-agy-oauth-merge-")?;
    let cli_initial = serde_json::json!({
        SHARED: oauth_entry("old-cid", "old-r1", "2026-12-17T23:56:39.366453+09:00"),
        MISMATCH: oauth_entry("cli-only-cid", "cli-m1", "2026-12-21T12:00:00+09:00"),
    });
    let app_initial = serde_json::json!({
        SHARED: oauth_entry("fresh-cid", "fresh-r1", "2026-12-21T23:31:42.64633+09:00"),
        APP_ONLY: oauth_entry("other-cid", "other-r1", "2026-12-22T22:29:38.700101+09:00"),
        MISMATCH: oauth_entry("app-different-cid", "app-keep", "2026-12-21T11:00:00+09:00"),
    });
    fs::write(&cli_tokens, cli_initial.to_string())?;
    fs::write(&app_tokens, app_initial.to_string())?;

    let isolated = TempAgyGeminiDir::create(Some(host.path()), &serde_json::json!({}))?;
    let staged_path = isolated
        .path()
        .join("antigravity-cli")
        .join(AGY_OAUTH_TOKENS_FILE);
    let mut staged = read_json(&staged_path)?;
    assert_eq!(staged[SHARED], app_initial[SHARED]);
    assert_eq!(staged[APP_ONLY], app_initial[APP_ONLY]);
    assert_eq!(staged[MISMATCH], cli_initial[MISMATCH]);

    staged[SHARED] = oauth_entry("fresh-cid", "r2", "2026-12-22T00:31:42+09:00");
    staged[MISMATCH] = oauth_entry("cli-only-cid", "cli-m2", "2026-12-22T12:00:00+09:00");
    fs::write(&staged_path, staged.to_string())?;
    drop(isolated);

    assert_eq!(read_json(&cli_tokens)?, staged);
    let app_after = read_json(&app_tokens)?;
    assert_eq!(app_after[SHARED], staged[SHARED]);
    assert_eq!(app_after[APP_ONLY], app_initial[APP_ONLY]);
    assert_eq!(app_after[MISMATCH], app_initial[MISMATCH]);
    Ok(())
}

#[test]
fn concurrent_agy_runs_keep_each_others_rotated_oauth_entries() -> TestResult {
    const FIRST: &str = "https://first.example/mcp";
    const SECOND: &str = "https://second.example/mcp";
    const HOST: &str = "https://host.example/mcp";
    const OLD: &str = "2026-12-21T12:00:00Z";
    const NEW: &str = "2026-12-22T12:00:00Z";
    const NEWEST: &str = "2026-12-23T12:00:00Z";
    let (host, tokens, _) = agy_host("heterarchy-agy-oauth-race-")?;
    let initial = serde_json::json!({
        FIRST: oauth_entry("cid-1", "first-old", OLD),
        SECOND: oauth_entry("cid-2", "second-old", OLD),
        HOST: oauth_entry("cid-3", "host-old", OLD),
    });
    fs::write(&tokens, initial.to_string())?;

    let run = || TempAgyGeminiDir::create(Some(host.path()), &serde_json::json!({}));
    let (first, second) = (run()?, run()?);
    for (isolated, rotated) in [
        (&first, vec![(FIRST, "first-new")]),
        (&second, vec![(SECOND, "second-new"), (HOST, "host-run")]),
    ] {
        let path = isolated
            .path()
            .join("antigravity-cli")
            .join(AGY_OAUTH_TOKENS_FILE);
        let mut staged = read_json(&path)?;
        for (server, refresh) in rotated {
            staged[server]["token"] = serde_json::json!({"refresh_token": refresh, "expiry": NEW});
        }
        fs::write(&path, staged.to_string())?;
    }
    let mut expected = initial;
    expected[HOST] = oauth_entry("cid-3", "host-newest", NEWEST);
    fs::write(&tokens, expected.to_string())?;
    drop(first);
    drop(second);

    expected[FIRST] = oauth_entry("cid-1", "first-new", NEW);
    expected[SECOND] = oauth_entry("cid-2", "second-new", NEW);
    assert_eq!(read_json(&tokens)?, expected);
    Ok(())
}

#[test]
fn temp_codex_home_dir_writes_empty_config_seeds_bounded_regular_auth_skips_symlinks_and_drops()
-> TestResult {
    let host = TempIsolatedCwd::new("heterarchy-codex-host-home-")?;
    let host_codex = host.path().join(".codex");
    fs::create_dir_all(&host_codex)?;
    for (file, contents) in [
        ("config.toml", "[mcp_servers.codegraph]\n"),
        ("auth.json", "codex-auth"),
        ("version.json", "1.0.0"),
        ("installation_id", "codex-install-123"),
    ] {
        fs::write(host_codex.join(file), contents)?;
    }

    let isolated = TempCodexHomeDir::create(Some(&host_codex))?;
    let root = isolated.path().to_path_buf();
    assert_eq!(mode(&root)?, 0o700);
    for (file, contents) in [
        ("config.toml", ""),
        ("auth.json", "codex-auth"),
        ("version.json", "1.0.0"),
        ("installation_id", "codex-install-123"),
    ] {
        assert_eq!(fs::read_to_string(root.join(file))?, contents, "{file}");
        assert_eq!(mode(root.join(file))?, 0o600, "{file}");
    }
    drop(isolated);
    assert!(!root.exists());

    let unsafe_codex = host.path().join("codex-with-symlink");
    fs::create_dir_all(&unsafe_codex)?;
    std::os::unix::fs::symlink(host_codex.join("auth.json"), unsafe_codex.join("auth.json"))?;
    fs::write(unsafe_codex.join("version.json"), vec![b'x'; 65 * 1024])?;
    let linked_codex = host.path().join("symlink-codex-dir");
    std::os::unix::fs::symlink(&host_codex, &linked_codex)?;
    for host_dir in [&unsafe_codex, &linked_codex] {
        let isolated = TempCodexHomeDir::create(Some(host_dir))?;
        assert_eq!(fs::read_to_string(isolated.path().join("config.toml"))?, "");
        assert!(!isolated.path().join("auth.json").exists());
        assert!(!isolated.path().join("version.json").exists());
    }
    Ok(())
}
