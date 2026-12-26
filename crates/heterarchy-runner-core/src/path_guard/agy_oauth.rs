//! Isolated AGY `--gemini_dir` staging, cross-directory OAuth token merging,
//! and atomic symlink-safe rotation write-back on drop.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::{Map, Value};
use uuid::Uuid;

use super::temp_dirs::{
    TempIsolatedCwd, read_bounded_regular_file, read_bounded_regular_file_with_mtime,
    write_private_file,
};
use crate::quota::parse_rfc3339_unix_sec;

const MAX_AGY_SEED_FILE_BYTES: u64 = 64 * 1024;
pub(super) const AGY_OAUTH_TOKENS_FILE: &str = "mcp_oauth_tokens.json";
const AGY_SEED_AUTH_FILES: [(&str, &str); 5] = [
    ("antigravity-cli", "jetski_state.pbtxt"),
    ("antigravity-cli", "installation_id"),
    ("antigravity", "antigravity_state.pbtxt"),
    ("antigravity", "onboarding.json"),
    ("antigravity", "installation_id"),
];

fn expiry_from_json_object(obj: &Map<String, Value>) -> Option<i64> {
    for key in ["expiry", "expires_at", "expiresAt"] {
        if let Some(val) = obj.get(key) {
            if let Some(raw) = val.as_str() {
                if let Some(ts) = parse_rfc3339_unix_sec(raw, true) {
                    return Some(ts);
                }
            } else if let Some(ts) = val.as_i64() {
                return Some(ts);
            }
        }
    }
    None
}

fn extract_oauth_entry_expiry_utc(entry: &Value) -> Option<i64> {
    let obj = entry.as_object()?;
    obj.get("token")
        .and_then(Value::as_object)
        .and_then(expiry_from_json_object)
        .or_else(|| expiry_from_json_object(obj))
}

fn extract_oauth_entry_client_id(entry: &Value) -> Option<&str> {
    let obj = entry.as_object()?;
    obj.get("client_id")
        .or_else(|| obj.get("clientId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|cid| !cid.is_empty())
}

fn is_fresher_oauth_entry(
    candidate: &Value,
    candidate_mtime: Option<SystemTime>,
    current: &Value,
    current_mtime: Option<SystemTime>,
) -> bool {
    match (
        extract_oauth_entry_expiry_utc(candidate),
        extract_oauth_entry_expiry_utc(current),
    ) {
        (Some(cand), Some(curr)) if cand != curr => cand > curr,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        _ => match (candidate_mtime, current_mtime) {
            (Some(cand), Some(curr)) => cand > curr,
            _ => false,
        },
    }
}

fn merge_oauth_token_objects(
    primary: &Map<String, Value>,
    primary_mtime: Option<SystemTime>,
    secondary: &Map<String, Value>,
    secondary_mtime: Option<SystemTime>,
) -> Map<String, Value> {
    let mut merged = primary.clone();
    for (key, sec_val) in secondary {
        if !sec_val.is_object() {
            continue;
        }
        match merged.get(key) {
            None => {
                merged.insert(key.clone(), sec_val.clone());
            }
            Some(curr_val)
                if curr_val.is_object()
                    && is_fresher_oauth_entry(
                        sec_val,
                        secondary_mtime,
                        curr_val,
                        primary_mtime,
                    ) =>
            {
                merged.insert(key.clone(), sec_val.clone());
            }
            Some(_) => {}
        }
    }
    merged
}

fn read_host_oauth_tokens(
    host_gemini: &Path,
    subdir: &str,
) -> Option<(Vec<u8>, Option<SystemTime>)> {
    let src_dir = host_gemini.join(subdir);
    let src_dir_meta = fs::symlink_metadata(&src_dir).ok()?;
    if !src_dir_meta.file_type().is_dir() {
        return None;
    }
    read_bounded_regular_file_with_mtime(
        &src_dir.join(AGY_OAUTH_TOKENS_FILE),
        MAX_AGY_SEED_FILE_BYTES,
    )
}

fn parse_oauth_json_object(bytes: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(bytes).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

fn write_oauth_pair(
    dst_root: &Path,
    cli_bytes: &[u8],
    app_bytes: &[u8],
) -> Result<(), std::io::Error> {
    write_private_file(
        &dst_root.join("antigravity-cli").join(AGY_OAUTH_TOKENS_FILE),
        cli_bytes,
    )?;
    write_private_file(
        &dst_root.join("antigravity").join(AGY_OAUTH_TOKENS_FILE),
        app_bytes,
    )
}

fn seed_merged_oauth_subdir(
    dst_root: &Path,
    subdir: &str,
    original_bytes: &[u8],
    original_map: &Map<String, Value>,
    original_mtime: Option<SystemTime>,
    peer_map: &Map<String, Value>,
    peer_mtime: Option<SystemTime>,
) -> Result<(), std::io::Error> {
    let merged = merge_oauth_token_objects(original_map, original_mtime, peer_map, peer_mtime);
    let dst_path = dst_root.join(subdir).join(AGY_OAUTH_TOKENS_FILE);
    if merged == *original_map {
        write_private_file(&dst_path, original_bytes)
    } else {
        let encoded = serde_json::to_vec(&merged)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        write_private_file(&dst_path, &encoded)
    }
}

fn seed_agy_oauth_tokens_files(host_gemini: &Path, dst_root: &Path) -> Result<(), std::io::Error> {
    let cli = read_host_oauth_tokens(host_gemini, "antigravity-cli");
    let app = read_host_oauth_tokens(host_gemini, "antigravity");
    match (cli, app) {
        (None, None) => Ok(()),
        (Some((bytes, _)), None) | (None, Some((bytes, _))) => {
            write_oauth_pair(dst_root, &bytes, &bytes)
        }
        (Some((cli_bytes, cli_mtime)), Some((app_bytes, app_mtime))) => {
            match (
                parse_oauth_json_object(&cli_bytes),
                parse_oauth_json_object(&app_bytes),
            ) {
                (Some(cli_map), Some(app_map)) => {
                    seed_merged_oauth_subdir(
                        dst_root,
                        "antigravity-cli",
                        &cli_bytes,
                        &cli_map,
                        cli_mtime,
                        &app_map,
                        app_mtime,
                    )?;
                    seed_merged_oauth_subdir(
                        dst_root,
                        "antigravity",
                        &app_bytes,
                        &app_map,
                        app_mtime,
                        &cli_map,
                        cli_mtime,
                    )
                }
                (Some(_), None) => write_oauth_pair(dst_root, &cli_bytes, &cli_bytes),
                (None, Some(_)) => write_oauth_pair(dst_root, &app_bytes, &app_bytes),
                (None, None) => write_oauth_pair(dst_root, &cli_bytes, &app_bytes),
            }
        }
    }
}

fn atomic_write_private_oauth_file(host_subdir: &Path, bytes: &[u8]) {
    let Ok(sub_meta) = fs::symlink_metadata(host_subdir) else {
        return;
    };
    if !sub_meta.file_type().is_dir() {
        return;
    }
    let target_path = host_subdir.join(AGY_OAUTH_TOKENS_FILE);
    if let Ok(target_meta) = fs::symlink_metadata(&target_path)
        && !target_meta.file_type().is_file()
    {
        return;
    }
    let tmp_path = host_subdir.join(format!(".mcp_oauth_tokens.{}.tmp", Uuid::new_v4()));
    let write_result = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, &target_path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
}

fn sync_rotated_oauth_entries_to_peer(
    host_gemini: &Path,
    peer_subdir: &str,
    updated_obj: &Map<String, Value>,
) {
    let Some((peer_bytes, _)) = read_host_oauth_tokens(host_gemini, peer_subdir) else {
        return;
    };
    let Some(mut peer_obj) = parse_oauth_json_object(&peer_bytes) else {
        return;
    };
    let mut changed = false;
    for (key, updated_entry) in updated_obj {
        let Some(updated_cid) = extract_oauth_entry_client_id(updated_entry) else {
            continue;
        };
        let Some(peer_entry) = peer_obj.get(key) else {
            continue;
        };
        if extract_oauth_entry_client_id(peer_entry) != Some(updated_cid)
            || peer_entry == updated_entry
        {
            continue;
        }
        if let (Some(peer_exp), Some(updated_exp)) = (
            extract_oauth_entry_expiry_utc(peer_entry),
            extract_oauth_entry_expiry_utc(updated_entry),
        ) && peer_exp > updated_exp
        {
            continue;
        }
        peer_obj.insert(key.clone(), updated_entry.clone());
        changed = true;
    }
    if changed && let Ok(encoded) = serde_json::to_vec(&peer_obj) {
        atomic_write_private_oauth_file(&host_gemini.join(peer_subdir), &encoded);
    }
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
    seed_agy_oauth_tokens_files(&host_gemini, dst_root)
}

/// RAII temporary isolated AGY `--gemini_dir` directory created strictly inside a
/// private `/tmp` directory (`0o700` dir/subdirs, `0o600` config/auth files) so
/// `agy` mounts only Runner-approved `config/mcp_config.json` servers with bounded
/// host auth state and cleans up automatically on drop.
#[derive(Debug)]
pub struct TempAgyGeminiDir {
    dir: TempIsolatedCwd,
    host_gemini_dir: Option<PathBuf>,
    seeded_oauth_snapshots: [(&'static str, Option<Vec<u8>>); 2],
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

        let host_gemini_dir = if let Some(home_dir) = agy_home_dir {
            seed_agy_host_auth_files(home_dir, dir.path())?;
            Some(home_dir.join(".gemini"))
        } else {
            None
        };
        let seeded_oauth_snapshots = [
            (
                "antigravity-cli",
                read_bounded_regular_file(
                    &dir.path()
                        .join("antigravity-cli")
                        .join(AGY_OAUTH_TOKENS_FILE),
                    MAX_AGY_SEED_FILE_BYTES,
                ),
            ),
            (
                "antigravity",
                read_bounded_regular_file(
                    &dir.path().join("antigravity").join(AGY_OAUTH_TOKENS_FILE),
                    MAX_AGY_SEED_FILE_BYTES,
                ),
            ),
        ];

        Ok(Self {
            dir,
            host_gemini_dir,
            seeded_oauth_snapshots,
        })
    }

    /// Root path to pass to `agy --gemini_dir <path>`.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for TempAgyGeminiDir {
    fn drop(&mut self) {
        let Some(host_gemini) = self.host_gemini_dir.as_deref() else {
            return;
        };
        let Ok(gemini_meta) = fs::symlink_metadata(host_gemini) else {
            return;
        };
        if !gemini_meta.file_type().is_dir() {
            return;
        }
        for (subdir, original_bytes) in &self.seeded_oauth_snapshots {
            let staged_path = self.dir.path().join(subdir).join(AGY_OAUTH_TOKENS_FILE);
            let Some(updated_bytes) =
                read_bounded_regular_file(&staged_path, MAX_AGY_SEED_FILE_BYTES)
            else {
                continue;
            };
            if original_bytes.as_deref() == Some(updated_bytes.as_slice()) {
                continue;
            }
            let Some(updated_obj) = parse_oauth_json_object(&updated_bytes) else {
                continue;
            };
            atomic_write_private_oauth_file(&host_gemini.join(subdir), &updated_bytes);
            let peer_subdir = if *subdir == "antigravity-cli" {
                "antigravity"
            } else {
                "antigravity-cli"
            };
            sync_rotated_oauth_entries_to_peer(host_gemini, peer_subdir, &updated_obj);
        }
    }
}
