use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::agy_oauth::AGY_OAUTH_TOKENS_FILE;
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

    let non_exec = dir.path().join("non-exec");
    fs::write(&non_exec, "#!/bin/sh\necho no\n")?;
    assert!(
        validate_cli_executable_path_with_excluded(
            non_exec.to_str().ok_or("non-utf8")?,
            Some(excluded_root),
        )
        .is_err()
    );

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

    assert!(
        validate_cli_executable_path_with_excluded("relative/bin", Some(excluded_root)).is_err()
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
        validate_cli_executable_path_with_excluded("/tmp/../bin/sh", Some(excluded_root)).is_err()
    );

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
        validate_codex_executable_path_with_excluded(native_codex_str, Some(excluded_root)).is_ok()
    );
    Ok(())
}

#[test]
fn validate_workspace_dir_rejects_missing_file_relative_and_excluded_build_root() -> TestResult {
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
        validate_workspace_dir_with_excluded("/nonexistent/heterarchy/path", Some(excluded_root))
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
    for bad in [
        to_str(&svg_spoof)?,
        to_str(&empty)?,
        to_str(&symlink)?,
        "relative/a.png".to_owned(),
        format!("{}/../a.png", dir.path().display()),
        "/Volumes/ExternalSSD/RustBuild/a.png".to_owned(),
    ] {
        assert!(validate_image_paths_with_excluded(&[bad], Some(excluded_root)).is_err());
    }
    assert!(validate_image_paths_with_excluded(&[to_str(&png)?], Some(dir.path())).is_err());
    Ok(())
}

fn populate_test_agy_host_home(host_root: &Path) -> TestResult {
    let host_gemini = host_root.join(".gemini");
    fs::create_dir_all(host_gemini.join("config"))?;
    fs::create_dir_all(host_gemini.join("antigravity-cli"))?;
    fs::create_dir_all(host_gemini.join("antigravity"))?;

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
    fs::write(
        host_gemini.join("antigravity").join(AGY_OAUTH_TOKENS_FILE),
        r#"{"sky-backcraft":{"access_token":"seeded-mcp-oauth"}}"#,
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
fn temp_agy_gemini_dir_writes_private_mcp_config_seeds_bounded_regular_auth_and_drops() -> TestResult
{
    let host = TempIsolatedCwd::new("heterarchy-agy-host-home-")?;
    populate_test_agy_host_home(host.path())?;

    let mcp_json = serde_json::json!({"mcpServers":{"alexandria":{"url":"http://127.0.0.1:8800/v1/mcp/bridge/alexandria"}}});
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

    let mcp_path = root_path.join("config").join("mcp_config.json");
    assert_eq!(fs::metadata(&mcp_path)?.permissions().mode() & 0o777, 0o600);
    let parsed_mcp: Value = serde_json::from_str(&fs::read_to_string(&mcp_path)?)?;
    assert!(parsed_mcp["mcpServers"].get("ambient_host").is_none());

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
    for oauth_sub in ["antigravity", "antigravity-cli"] {
        let seeded_oauth = root_path.join(oauth_sub).join(AGY_OAUTH_TOKENS_FILE);
        assert_eq!(
            fs::metadata(&seeded_oauth)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::read_to_string(&seeded_oauth)?,
            r#"{"sky-backcraft":{"access_token":"seeded-mcp-oauth"}}"#
        );
    }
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
fn temp_agy_gemini_dir_writes_back_rotated_oauth_tokens_and_rejects_corrupt_or_symlink()
-> TestResult {
    let host = TempIsolatedCwd::new("heterarchy-agy-oauth-wb-")?;
    let cli_dir = host.path().join(".gemini").join("antigravity-cli");
    let app_dir = host.path().join(".gemini").join("antigravity");
    fs::create_dir_all(&cli_dir)?;
    fs::create_dir_all(&app_dir)?;
    let initial_cli = r#"{"refresh":"r1"}"#;
    let initial_app = r#"{"refresh":"a1"}"#;
    fs::write(cli_dir.join(AGY_OAUTH_TOKENS_FILE), initial_cli)?;
    fs::write(app_dir.join(AGY_OAUTH_TOKENS_FILE), initial_app)?;

    let isolated = TempAgyGeminiDir::create(Some(host.path()), &serde_json::json!({}))?;
    let rotated_cli = r#"{"refresh":"r2"}"#;
    fs::write(
        isolated
            .path()
            .join("antigravity-cli")
            .join(AGY_OAUTH_TOKENS_FILE),
        rotated_cli,
    )?;
    fs::write(
        isolated
            .path()
            .join("antigravity")
            .join(AGY_OAUTH_TOKENS_FILE),
        "not-json",
    )?;
    drop(isolated);
    assert_eq!(
        fs::read_to_string(cli_dir.join(AGY_OAUTH_TOKENS_FILE))?,
        rotated_cli
    );
    assert_eq!(
        fs::metadata(cli_dir.join(AGY_OAUTH_TOKENS_FILE))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_to_string(app_dir.join(AGY_OAUTH_TOKENS_FILE))?,
        initial_app
    );

    let outside = host.path().join("outside.json");
    fs::write(&outside, r#"{"keep":"me"}"#)?;
    let sym_host = TempIsolatedCwd::new("heterarchy-agy-oauth-sym-")?;
    let sym_cli_dir = sym_host.path().join(".gemini").join("antigravity-cli");
    fs::create_dir_all(&sym_cli_dir)?;
    std::os::unix::fs::symlink(&outside, sym_cli_dir.join(AGY_OAUTH_TOKENS_FILE))?;
    let isolated_sym = TempAgyGeminiDir::create(Some(sym_host.path()), &serde_json::json!({}))?;
    fs::write(
        isolated_sym
            .path()
            .join("antigravity-cli")
            .join(AGY_OAUTH_TOKENS_FILE),
        r#"{"refresh":"evil"}"#,
    )?;
    drop(isolated_sym);
    assert_eq!(fs::read_to_string(&outside)?, r#"{"keep":"me"}"#);
    Ok(())
}

fn write_oauth_merge_fixtures(cli_dir: &Path, app_dir: &Path) -> TestResult {
    let cli_initial = serde_json::json!({
        "https://skybackcraft.store/mcp": {
            "client_id": "old-cid",
            "token": {
                "refresh_token": "old-r1",
                "expiry": "2026-12-17T23:56:39.366453+09:00"
            }
        },
        "https://mismatch.example/mcp": {
            "client_id": "cli-only-cid",
            "token": {
                "refresh_token": "cli-m1",
                "expiry": "2026-12-21T12:00:00+09:00"
            }
        }
    });
    let app_initial = serde_json::json!({
        "https://skybackcraft.store/mcp": {
            "client_id": "fresh-cid",
            "token": {
                "refresh_token": "fresh-r1",
                "expiry": "2026-12-21T23:31:42.64633+09:00"
            }
        },
        "https://other.example/mcp": {
            "client_id": "other-cid",
            "token": {
                "refresh_token": "other-r1",
                "expiry": "2026-12-22T22:29:38.700101+09:00"
            }
        },
        "https://mismatch.example/mcp": {
            "client_id": "app-different-cid",
            "token": {
                "refresh_token": "app-keep",
                "expiry": "2026-12-21T11:00:00+09:00"
            }
        }
    });
    fs::write(
        cli_dir.join(AGY_OAUTH_TOKENS_FILE),
        serde_json::to_vec(&cli_initial)?,
    )?;
    fs::write(
        app_dir.join(AGY_OAUTH_TOKENS_FILE),
        serde_json::to_vec(&app_initial)?,
    )?;
    Ok(())
}

#[test]
fn temp_agy_gemini_dir_merges_fresher_oauth_entry_and_syncs_matching_client_id_rotation()
-> TestResult {
    let host = TempIsolatedCwd::new("heterarchy-agy-oauth-merge-")?;
    let cli_dir = host.path().join(".gemini").join("antigravity-cli");
    let app_dir = host.path().join(".gemini").join("antigravity");
    fs::create_dir_all(&cli_dir)?;
    fs::create_dir_all(&app_dir)?;
    write_oauth_merge_fixtures(&cli_dir, &app_dir)?;

    let isolated = TempAgyGeminiDir::create(Some(host.path()), &serde_json::json!({}))?;
    let staged_cli_path = isolated
        .path()
        .join("antigravity-cli")
        .join(AGY_OAUTH_TOKENS_FILE);
    let mut staged_cli: Value = serde_json::from_slice(&fs::read(&staged_cli_path)?)?;
    assert_eq!(
        staged_cli["https://skybackcraft.store/mcp"]["client_id"],
        "fresh-cid"
    );
    assert_eq!(
        staged_cli["https://other.example/mcp"]["client_id"],
        "other-cid"
    );
    assert_eq!(
        staged_cli["https://mismatch.example/mcp"]["client_id"],
        "cli-only-cid"
    );

    staged_cli["https://skybackcraft.store/mcp"]["token"]["refresh_token"] =
        serde_json::json!("r2");
    staged_cli["https://skybackcraft.store/mcp"]["token"]["expiry"] =
        serde_json::json!("2026-12-22T00:31:42+09:00");
    staged_cli["https://mismatch.example/mcp"]["token"]["refresh_token"] =
        serde_json::json!("cli-m2");
    staged_cli["https://mismatch.example/mcp"]["token"]["expiry"] =
        serde_json::json!("2026-12-22T12:00:00+09:00");
    fs::write(&staged_cli_path, serde_json::to_vec(&staged_cli)?)?;
    drop(isolated);

    let host_cli_after: Value =
        serde_json::from_slice(&fs::read(cli_dir.join(AGY_OAUTH_TOKENS_FILE))?)?;
    let host_app_after: Value =
        serde_json::from_slice(&fs::read(app_dir.join(AGY_OAUTH_TOKENS_FILE))?)?;
    assert_eq!(
        host_cli_after["https://skybackcraft.store/mcp"]["token"]["refresh_token"],
        "r2"
    );
    assert_eq!(
        host_app_after["https://skybackcraft.store/mcp"]["token"]["refresh_token"],
        "r2"
    );
    assert_eq!(
        host_app_after["https://other.example/mcp"]["token"]["refresh_token"],
        "other-r1"
    );
    assert_eq!(
        host_app_after["https://mismatch.example/mcp"]["client_id"],
        "app-different-cid"
    );
    assert_eq!(
        host_app_after["https://mismatch.example/mcp"]["token"]["refresh_token"],
        "app-keep"
    );
    Ok(())
}

#[test]
fn temp_codex_home_dir_writes_empty_config_seeds_bounded_regular_auth_skips_symlinks_and_drops()
-> TestResult {
    let host = TempIsolatedCwd::new("heterarchy-codex-host-home-")?;
    let host_codex = host.path().join(".codex");
    fs::create_dir_all(&host_codex)?;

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
