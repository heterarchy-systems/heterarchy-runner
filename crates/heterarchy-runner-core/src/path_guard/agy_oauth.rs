//! Isolated AGY `--gemini_dir` staging, cross-directory OAuth token merging,
//! and atomic symlink-safe rotation write-back on drop.

use std::fs;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use serde_json::{Map, Value};
use uuid::Uuid;

use super::temp_dirs::{
    TempIsolatedCwd, is_real_dir, read_bounded_regular_file, seed_auth_files, write_private_file,
};
use crate::rfc3339::parse_rfc3339_unix_sec;

const MAX_AGY_SEED_FILE_BYTES: u64 = 64 * 1024;
pub(super) const AGY_OAUTH_TOKENS_FILE: &str = "mcp_oauth_tokens.json";
/// `agy` keeps one copy of its OAuth tokens per app; both must stay in step.
const AGY_OAUTH_SUBDIRS: [&str; 2] = ["antigravity-cli", "antigravity"];
/// Serializes the read-merge-write of the host token files between runs of this process.
static HOST_OAUTH_WRITE_BACK: Mutex<()> = Mutex::new(());
const AGY_CLI_SEED_FILES: [(&str, u64); 2] = [
    ("jetski_state.pbtxt", MAX_AGY_SEED_FILE_BYTES),
    ("installation_id", MAX_AGY_SEED_FILE_BYTES),
];
const AGY_APP_SEED_FILES: [(&str, u64); 3] = [
    ("antigravity_state.pbtxt", MAX_AGY_SEED_FILE_BYTES),
    ("onboarding.json", MAX_AGY_SEED_FILE_BYTES),
    ("installation_id", MAX_AGY_SEED_FILE_BYTES),
];

fn expiry_from_json_object(obj: &Map<String, Value>) -> Option<i64> {
    ["expiry", "expires_at", "expiresAt"]
        .into_iter()
        .find_map(|key| match obj.get(key)? {
            Value::String(raw) => parse_rfc3339_unix_sec(raw, true),
            other => other.as_i64(),
        })
}

fn extract_oauth_entry_expiry_utc(entry: &Value) -> Option<i64> {
    let obj = entry.as_object()?;
    obj.get("token")
        .and_then(Value::as_object)
        .and_then(expiry_from_json_object)
        .or_else(|| expiry_from_json_object(obj))
}

fn extract_oauth_entry_client_id(entry: &Value) -> Option<&str> {
    let client_id = entry.get("client_id").or_else(|| entry.get("clientId"))?;
    Some(client_id.as_str()?.trim()).filter(|id| !id.is_empty())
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

struct HostOauthTokens {
    bytes: Vec<u8>,
    modified: Option<SystemTime>,
    entries: Option<Map<String, Value>>,
}

fn read_host_oauth_tokens(host_gemini: &Path, subdir: &str) -> Option<HostOauthTokens> {
    let src_dir = host_gemini.join(subdir);
    if !is_real_dir(&src_dir) {
        return None;
    }
    let (bytes, modified) = read_bounded_regular_file(
        &src_dir.join(AGY_OAUTH_TOKENS_FILE),
        MAX_AGY_SEED_FILE_BYTES,
    )?;
    let entries = parse_oauth_json_object(&bytes);
    Some(HostOauthTokens {
        bytes,
        modified,
        entries,
    })
}

fn parse_oauth_json_object(bytes: &[u8]) -> Option<Map<String, Value>> {
    serde_json::from_slice(bytes).ok()
}

/// Token file to stage for one app: its own entries plus any the peer app holds fresher.
/// A missing or corrupt file is replaced by the peer's.
fn staged_oauth_bytes(
    own: Option<&HostOauthTokens>,
    peer: Option<&HostOauthTokens>,
) -> std::io::Result<Option<Vec<u8>>> {
    let (Some(own), Some(peer)) = (own, peer) else {
        return Ok(own.or(peer).map(|tokens| tokens.bytes.clone()));
    };
    let (Some(own_entries), Some(peer_entries)) = (&own.entries, &peer.entries) else {
        let usable = if own.entries.is_none() && peer.entries.is_some() {
            peer
        } else {
            own
        };
        return Ok(Some(usable.bytes.clone()));
    };
    let mut merged = own_entries.clone();
    for (key, candidate) in peer_entries.iter().filter(|(_, entry)| entry.is_object()) {
        let replace = merged.get(key).is_none_or(|current| {
            current.is_object()
                && is_fresher_oauth_entry(candidate, peer.modified, current, own.modified)
        });
        if replace {
            merged.insert(key.clone(), candidate.clone());
        }
    }
    if merged == *own_entries {
        return Ok(Some(own.bytes.clone()));
    }
    Ok(Some(serde_json::to_vec(&merged)?))
}

fn atomic_write_private_oauth_file(host_subdir: &Path, bytes: &[u8]) {
    let target_path = host_subdir.join(AGY_OAUTH_TOKENS_FILE);
    let target_is_replaceable =
        fs::symlink_metadata(&target_path).map_or(true, |meta| meta.is_file());
    if !is_real_dir(host_subdir) || !target_is_replaceable {
        return;
    }
    let tmp_path = host_subdir.join(format!(".mcp_oauth_tokens.{}.tmp", Uuid::new_v4()));
    let write_result = write_private_file(&tmp_path, bytes)
        .and_then(|()| fs::File::open(&tmp_path)?.sync_all())
        .and_then(|()| fs::rename(&tmp_path, &target_path));
    if let Err(err) = write_result {
        tracing::warn!(%err, "failed to write rotated AGY OAuth tokens back to the host");
        let _ = fs::remove_file(&tmp_path);
    }
}

/// Whether `current` is known to expire after `candidate`, so `candidate` must not replace it.
fn expires_later(current: &Value, candidate: &Value) -> bool {
    matches!(
        (
            extract_oauth_entry_expiry_utc(current),
            extract_oauth_entry_expiry_utc(candidate),
        ),
        (Some(current), Some(candidate)) if current > candidate
    )
}

/// Merge one app's token file into the host's current one and return the entries `agy` rotated.
/// Entries the run did not touch keep the host's value, which another run may have rotated.
fn write_back_oauth_entries(
    host_gemini: &Path,
    subdir: &str,
    staged: Option<&[u8]>,
    updated_bytes: &[u8],
) -> Option<Map<String, Value>> {
    let updated = parse_oauth_json_object(updated_bytes)?;
    let staged = staged.and_then(parse_oauth_json_object).unwrap_or_default();
    let host = read_host_oauth_tokens(host_gemini, subdir).and_then(|tokens| tokens.entries);

    let mut merged = host.unwrap_or_default();
    // An entry `agy` removed goes only while the host still holds the value it was staged with.
    merged.retain(|key, entry| updated.contains_key(key) || staged.get(key) != Some(entry));
    for (key, entry) in &updated {
        let replace = merged
            .get(key)
            .is_none_or(|current| staged.get(key) != Some(entry) && !expires_later(current, entry));
        if replace {
            merged.insert(key.clone(), entry.clone());
        }
    }
    let encoded = if merged == updated {
        updated_bytes.to_vec()
    } else {
        serde_json::to_vec(&merged).ok()?
    };
    atomic_write_private_oauth_file(&host_gemini.join(subdir), &encoded);

    let mut rotated = updated;
    rotated.retain(|key, entry| staged.get(key) != Some(entry));
    Some(rotated)
}

fn sync_rotated_oauth_entries_to_peer(
    host_gemini: &Path,
    peer_subdir: &str,
    updated_obj: &Map<String, Value>,
) {
    let Some(mut peer_obj) =
        read_host_oauth_tokens(host_gemini, peer_subdir).and_then(|tokens| tokens.entries)
    else {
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
            || expires_later(peer_entry, updated_entry)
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

/// Isolated AGY `--gemini_dir` in a private `/tmp` directory, so `agy` mounts only
/// Runner-approved MCP servers while keeping the host login.
///
/// On drop, OAuth tokens that `agy` rotated are written back to the host before removal.
#[derive(Debug)]
pub(crate) struct TempAgyGeminiDir {
    dir: TempIsolatedCwd,
    host_gemini_dir: Option<PathBuf>,
    staged_oauth: [Option<Vec<u8>>; 2],
}

impl TempAgyGeminiDir {
    /// Write `config/mcp_config.json` and bootstrap markers, and copy bounded (`<= 64 KiB`)
    /// non-symlink auth files from `agy_home_dir/.gemini`.
    ///
    /// # Errors
    /// Returns an I/O error if directory/file creation, JSON encoding, permission
    /// hardening, or writing fails.
    pub(crate) fn create(agy_home_dir: Option<&Path>, mcp_config: &Value) -> std::io::Result<Self> {
        let dir = TempIsolatedCwd::new_private("heterarchy-runner-agy-gemini-")?;
        let root = dir.path();
        for subdir in ["config", "antigravity-cli", "antigravity"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(root.join(subdir))?;
        }
        write_private_file(&root.join("config/.migrated"), b"")?;
        write_private_file(&root.join("antigravity-cli/settings.json"), b"{}\n")?;
        write_private_file(&root.join("antigravity-cli/last_check.timestamp"), b"")?;
        write_private_file(
            &root.join("config/mcp_config.json"),
            &serde_json::to_vec(mcp_config)?,
        )?;

        let host_gemini_dir = agy_home_dir.map(|home| home.join(".gemini"));
        let mut staged_oauth = [None, None];
        if let Some(host_gemini) = &host_gemini_dir {
            let [cli_dir, app_dir] = AGY_OAUTH_SUBDIRS;
            seed_auth_files(
                &host_gemini.join(cli_dir),
                &root.join(cli_dir),
                &AGY_CLI_SEED_FILES,
            )?;
            seed_auth_files(
                &host_gemini.join(app_dir),
                &root.join(app_dir),
                &AGY_APP_SEED_FILES,
            )?;
            let [cli, app] =
                AGY_OAUTH_SUBDIRS.map(|subdir| read_host_oauth_tokens(host_gemini, subdir));
            staged_oauth = [
                staged_oauth_bytes(cli.as_ref(), app.as_ref())?,
                staged_oauth_bytes(app.as_ref(), cli.as_ref())?,
            ];
            for (subdir, staged) in AGY_OAUTH_SUBDIRS.iter().zip(&staged_oauth) {
                if let Some(bytes) = staged {
                    write_private_file(&root.join(subdir).join(AGY_OAUTH_TOKENS_FILE), bytes)?;
                }
            }
        }
        Ok(Self {
            dir,
            host_gemini_dir,
            staged_oauth,
        })
    }

    /// Root path to pass to `agy --gemini_dir <path>`.
    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for TempAgyGeminiDir {
    fn drop(&mut self) {
        let Some(host_gemini) = self.host_gemini_dir.as_deref() else {
            return;
        };
        if !is_real_dir(host_gemini) {
            return;
        }
        let _write_back = HOST_OAUTH_WRITE_BACK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let [cli_dir, app_dir] = AGY_OAUTH_SUBDIRS;
        for ((subdir, peer_subdir), staged) in [(cli_dir, app_dir), (app_dir, cli_dir)]
            .into_iter()
            .zip(&self.staged_oauth)
        {
            let staged_path = self.dir.path().join(subdir).join(AGY_OAUTH_TOKENS_FILE);
            let Some((updated_bytes, _)) =
                read_bounded_regular_file(&staged_path, MAX_AGY_SEED_FILE_BYTES)
            else {
                continue;
            };
            if staged.as_ref() == Some(&updated_bytes) {
                continue;
            }
            if let Some(rotated) =
                write_back_oauth_entries(host_gemini, subdir, staged.as_deref(), &updated_bytes)
            {
                sync_rotated_oauth_entries_to_peer(host_gemini, peer_subdir, &rotated);
            }
        }
    }
}
