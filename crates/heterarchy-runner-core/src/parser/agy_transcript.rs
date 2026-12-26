//! Antigravity (`agy`) `transcript.jsonl` thinking tailing, task-log byte
//! progress sensing, and terminal planner reply recovery from `transcript_full.jsonl`. The
//! readers block; async code goes through [`read_conversation`].

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

use serde_json::Value;
use uuid::Uuid;

use super::{json_objects, string_field};
use crate::types::MAX_CLI_STDOUT_BYTES;

const MAX_SCANNED_TASK_LOGS: usize = 64;
const MAX_TRANSCRIPT_READ_BYTES: u64 = MAX_CLI_STDOUT_BYTES as u64;

/// Roots holding AGY conversation state. The isolated `--gemini_dir` is searched first;
/// `home` falls back to `$HOME`.
#[derive(Debug, Clone, Default)]
pub(crate) struct AgyDirs {
    pub(crate) home: Option<PathBuf>,
    pub(crate) gemini: Option<PathBuf>,
}

/// Run `read` on the blocking pool; `None` without a usable conversation id.
pub(super) async fn read_conversation<T: Send + 'static>(
    conversation_id: Option<&str>,
    dirs: &AgyDirs,
    read: impl FnOnce(Uuid, &AgyDirs) -> T + Send + 'static,
) -> Option<T> {
    // Parsing as a UUID also keeps a hostile id from escaping the `brain` directory.
    let id = Uuid::parse_str(conversation_id?.trim()).ok()?;
    let dirs = dirs.clone();
    tokio::task::spawn_blocking(move || read(id, &dirs))
        .await
        .inspect_err(|err| tracing::error!(%err, "AGY conversation read did not finish"))
        .ok()
}

fn conversation_system_dirs(id: Uuid, dirs: &AgyDirs) -> Vec<PathBuf> {
    let home_gemini = dirs
        .home
        .clone()
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .map(|home| home.join(".gemini"));
    dirs.gemini
        .clone()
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

fn open_transcript(id: Uuid, dirs: &AgyDirs, file_name: &str) -> Option<File> {
    conversation_system_dirs(id, dirs)
        .into_iter()
        .map(|dir| dir.join("logs").join(file_name))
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
    id: Uuid,
    byte_offset: u64,
    dirs: &AgyDirs,
) -> (Vec<String>, u64) {
    let complete = open_transcript(id, dirs, "transcript.jsonl")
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

pub(super) fn measure_agy_task_log_bytes(id: Uuid, dirs: &AgyDirs) -> u64 {
    conversation_system_dirs(id, dirs)
        .into_iter()
        .filter_map(|dir| std::fs::read_dir(dir.join("tasks")).ok())
        .flat_map(|entries| entries.flatten().take(MAX_SCANNED_TASK_LOGS))
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "log"))
        .filter_map(|entry| entry.metadata().ok())
        .filter(std::fs::Metadata::is_file)
        .map(|meta| meta.len())
        .fold(0, u64::saturating_add)
}

/// Return this turn's final reply when the transcript proves one; a turn that announced no input
/// step has no proof.
pub(super) async fn read_agy_final_reply(
    conversation_id: Option<&str>,
    input_step: Option<u64>,
    dirs: &AgyDirs,
) -> Option<String> {
    let input_step = input_step?;
    read_conversation(conversation_id, dirs, move |id, dirs| {
        read_agy_terminal_planner_reply(id, input_step, dirs)
    })
    .await
    .flatten()
}

/// Return the reply of the last `PLANNER_RESPONSE` when it comes after `input_step`, is done,
/// awaits no tool call and no later message woke the agent again. `transcript.jsonl` cuts long
/// replies, so only the full file counts, and only when its last line is whole: a torn step may
/// be that later message.
fn read_agy_terminal_planner_reply(id: Uuid, input_step: u64, dirs: &AgyDirs) -> Option<String> {
    let file = open_transcript(id, dirs, "transcript_full.jsonl")?;
    let len = file.metadata().map_or(0, |meta| meta.len());
    let offset = len.saturating_sub(MAX_TRANSCRIPT_READ_BYTES);
    let chunk = read_bounded_from(file, offset)?;
    if !chunk.ends_with(b"\n") {
        return None;
    }
    let complete = if offset > 0 {
        &chunk[chunk.iter().position(|byte| *byte == b'\n')? + 1..]
    } else {
        &chunk[..]
    };

    let mut latest_reply = None;
    for obj in json_objects(complete) {
        match obj.get("type").and_then(Value::as_str) {
            Some("USER_INPUT" | "SYSTEM_MESSAGE") => latest_reply = None,
            Some("PLANNER_RESPONSE") => {
                let done = obj
                    .get("status")
                    .and_then(Value::as_str)
                    .is_some_and(|status| status.eq_ignore_ascii_case("DONE"));
                let calls_tools = obj
                    .get("tool_calls")
                    .and_then(Value::as_array)
                    .is_some_and(|calls| !calls.is_empty());
                let this_turn = obj
                    .get("step_index")
                    .and_then(Value::as_u64)
                    .is_some_and(|step| step > input_step);
                latest_reply = (this_turn && done && !calls_tools)
                    .then(|| string_field(&obj, &["content", "response", "text"]))
                    .flatten();
            }
            _ => {}
        }
    }
    latest_reply
}
