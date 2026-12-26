//! Antigravity (`agy`) `transcript.jsonl` thinking tailing, task-log byte
//! progress sensing, and terminal planner reply recovery.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde_json::Value;
use uuid::Uuid;

use super::{json_objects, string_field};
use crate::types::MAX_CLI_STDOUT_BYTES;

const MAX_SCANNED_TASK_LOGS: usize = 64;
const MAX_TRANSCRIPT_READ_BYTES: u64 = MAX_CLI_STDOUT_BYTES as u64;

/// Roots holding AGY conversation state. The isolated `--gemini_dir` is searched first;
/// `home` falls back to `$HOME`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AgyDirs<'a> {
    pub(crate) home: Option<&'a Path>,
    pub(crate) gemini: Option<&'a Path>,
}

fn conversation_system_dirs(conversation_id: Option<&str>, dirs: AgyDirs<'_>) -> Vec<PathBuf> {
    // Parsing as a UUID also keeps a hostile id from escaping the `brain` directory.
    let Some(id) = conversation_id.and_then(|raw| Uuid::parse_str(raw.trim()).ok()) else {
        return Vec::new();
    };
    let home_gemini = dirs
        .home
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .map(|home| home.join(".gemini"));
    dirs.gemini
        .map(Path::to_path_buf)
        .into_iter()
        .chain(home_gemini)
        .flat_map(|root| ["antigravity-cli", "antigravity"].map(|sub| root.join(sub)))
        .map(|root| {
            root.join("brain")
                .join(id.hyphenated().to_string())
                .join(".system_generated")
        })
        .collect()
}

fn open_transcript(conversation_id: Option<&str>, dirs: AgyDirs<'_>) -> Option<File> {
    conversation_system_dirs(conversation_id, dirs)
        .into_iter()
        .map(|dir| dir.join("logs").join("transcript.jsonl"))
        .find(|candidate| candidate.is_file())
        .and_then(|path| File::open(path).ok())
}

fn read_bounded_from(mut file: File, offset: u64) -> Option<Vec<u8>> {
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut chunk = Vec::new();
    file.take(MAX_TRANSCRIPT_READ_BYTES)
        .read_to_end(&mut chunk)
        .ok()?;
    Some(chunk)
}

/// Read thinking from the complete transcript lines past `byte_offset`, returning the next offset.
pub(super) fn read_agy_conversation_thinking(
    conversation_id: Option<&str>,
    byte_offset: u64,
    dirs: AgyDirs<'_>,
) -> (Vec<String>, u64) {
    let complete = open_transcript(conversation_id, dirs)
        .and_then(|file| read_bounded_from(file, byte_offset))
        .and_then(|mut chunk| {
            let last_newline = chunk.iter().rposition(|byte| *byte == b'\n')?;
            chunk.truncate(last_newline + 1);
            Some(chunk)
        });
    let Some(complete) = complete else {
        return (Vec::new(), byte_offset);
    };
    let thoughts = json_objects(&complete)
        .filter(|obj| {
            obj.get("type")
                .and_then(Value::as_str)
                .is_none_or(|step_type| step_type == "PLANNER_RESPONSE")
        })
        .filter_map(|obj| string_field(&obj, &["thinking"]))
        .collect();
    let read = u64::try_from(complete.len()).unwrap_or(0);
    (thoughts, byte_offset.saturating_add(read))
}

pub(super) fn measure_agy_task_log_bytes(conversation_id: Option<&str>, dirs: AgyDirs<'_>) -> u64 {
    conversation_system_dirs(conversation_id, dirs)
        .into_iter()
        .filter_map(|dir| std::fs::read_dir(dir.join("tasks")).ok())
        .flat_map(|entries| entries.flatten().take(MAX_SCANNED_TASK_LOGS))
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "log"))
        .filter_map(|entry| entry.metadata().ok())
        .filter(std::fs::Metadata::is_file)
        .map(|meta| meta.len())
        .fold(0, u64::saturating_add)
}

/// Return the reply of the last `PLANNER_RESPONSE` when it is done and awaits no tool call.
pub(super) fn read_agy_terminal_planner_reply(
    conversation_id: Option<&str>,
    dirs: AgyDirs<'_>,
) -> Option<String> {
    let file = open_transcript(conversation_id, dirs)?;
    let len = file.metadata().map_or(0, |meta| meta.len());
    let offset = len.saturating_sub(MAX_TRANSCRIPT_READ_BYTES);
    let chunk = read_bounded_from(file, offset)?;
    let complete = if offset > 0 {
        &chunk[chunk.iter().position(|byte| *byte == b'\n')? + 1..]
    } else {
        &chunk[..]
    };

    let mut latest_reply = None;
    for obj in json_objects(complete) {
        match obj.get("type").and_then(Value::as_str) {
            Some("USER_INPUT") => latest_reply = None,
            Some("PLANNER_RESPONSE") => {
                let done = obj
                    .get("status")
                    .and_then(Value::as_str)
                    .is_some_and(|status| status.eq_ignore_ascii_case("DONE"));
                let calls_tools = obj
                    .get("tool_calls")
                    .and_then(Value::as_array)
                    .is_some_and(|calls| !calls.is_empty());
                latest_reply = (done && !calls_tools)
                    .then(|| string_field(&obj, &["content", "response", "text"]))
                    .flatten();
            }
            _ => {}
        }
    }
    latest_reply
}
