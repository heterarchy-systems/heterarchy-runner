//! Antigravity (`agy`) `transcript.jsonl` thinking tailing, task-log byte
//! progress sensing, and terminal planner reply recovery.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde_json::Value;
use uuid::Uuid;

use super::string_field;
use crate::types::MAX_CLI_STDOUT_BYTES;

fn agy_conversation_system_dirs(
    conversation_id: &str,
    home_dir: Option<&Path>,
    gemini_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let Ok(parsed) = Uuid::parse_str(conversation_id.trim()) else {
        return Vec::new();
    };
    let canonical_id = parsed.hyphenated().to_string();
    let mut dirs = Vec::with_capacity(4);
    let push_gemini_root = |out: &mut Vec<PathBuf>, root: &Path| {
        for sub in ["antigravity-cli", "antigravity"] {
            out.push(
                root.join(sub)
                    .join("brain")
                    .join(&canonical_id)
                    .join(".system_generated"),
            );
        }
    };
    if let Some(gdir) = gemini_dir {
        push_gemini_root(&mut dirs, gdir);
    }
    let env_home;
    let base_home = if let Some(dir) = home_dir {
        Some(dir)
    } else {
        env_home = std::env::var_os("HOME").map(PathBuf::from);
        env_home.as_deref()
    };
    if let Some(base_home) = base_home {
        push_gemini_root(&mut dirs, &base_home.join(".gemini"));
    }
    dirs
}

pub(super) fn read_agy_conversation_thinking_with_gemini_dir(
    conversation_id: Option<&str>,
    byte_offset: u64,
    home_dir: Option<&Path>,
    gemini_dir: Option<&Path>,
) -> (Vec<String>, u64) {
    let Some(raw_cid) = conversation_id else {
        return (Vec::new(), byte_offset);
    };
    let Some(transcript_path) = agy_conversation_system_dirs(raw_cid, home_dir, gemini_dir)
        .into_iter()
        .map(|dir| dir.join("logs").join("transcript.jsonl"))
        .find(|candidate| candidate.is_file())
    else {
        return (Vec::new(), byte_offset);
    };
    let Ok(mut file) = File::open(transcript_path) else {
        return (Vec::new(), byte_offset);
    };
    if file.seek(SeekFrom::Start(byte_offset)).is_err() {
        return (Vec::new(), byte_offset);
    }
    let mut chunk = Vec::new();
    let mut bounded = file.take(u64::try_from(MAX_CLI_STDOUT_BYTES).unwrap_or(u64::MAX));
    if bounded.read_to_end(&mut chunk).is_err() {
        return (Vec::new(), byte_offset);
    }
    let Some(last_newline) = chunk.iter().rposition(|b| *b == b'\n') else {
        return (Vec::new(), byte_offset);
    };
    let complete_bytes = &chunk[..=last_newline];
    let thoughts = parse_transcript_thinking_lines(complete_bytes);
    let next_offset = byte_offset.saturating_add(u64::try_from(complete_bytes.len()).unwrap_or(0));
    (thoughts, next_offset)
}

pub(super) fn measure_agy_task_log_bytes_with_gemini_dir(
    conversation_id: Option<&str>,
    home_dir: Option<&Path>,
    gemini_dir: Option<&Path>,
) -> u64 {
    const MAX_SCANNED_TASK_LOGS: usize = 64;
    let Some(raw_cid) = conversation_id else {
        return 0;
    };
    let mut total: u64 = 0;
    for dir in agy_conversation_system_dirs(raw_cid, home_dir, gemini_dir)
        .into_iter()
        .map(|sys_dir| sys_dir.join("tasks"))
    {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten().take(MAX_SCANNED_TASK_LOGS) {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            if entry.path().extension().and_then(|ext| ext.to_str()) != Some("log") {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

pub(super) fn read_agy_terminal_planner_reply_with_gemini_dir(
    conversation_id: Option<&str>,
    home_dir: Option<&Path>,
    gemini_dir: Option<&Path>,
) -> Option<String> {
    let raw_cid = conversation_id?;
    let transcript_path = agy_conversation_system_dirs(raw_cid, home_dir, gemini_dir)
        .into_iter()
        .map(|dir| dir.join("logs").join("transcript.jsonl"))
        .find(|candidate| candidate.is_file())?;
    let mut file = File::open(transcript_path).ok()?;
    let cap = u64::try_from(MAX_CLI_STDOUT_BYTES).unwrap_or(u64::MAX);
    let len = file.metadata().map_or(0, |meta| meta.len());
    let seek_from = len.saturating_sub(cap);
    if seek_from > 0 && file.seek(SeekFrom::Start(seek_from)).is_err() {
        return None;
    }
    let mut chunk = Vec::new();
    let mut bounded = file.take(cap);
    if bounded.read_to_end(&mut chunk).is_err() {
        return None;
    }
    let tail_slice = if seek_from > 0 {
        chunk
            .iter()
            .position(|b| *b == b'\n')
            .map_or(&[][..], |idx| &chunk[idx + 1..])
    } else {
        &chunk[..]
    };
    parse_transcript_terminal_reply(tail_slice)
}

fn parse_transcript_terminal_reply(raw_chunk: &[u8]) -> Option<String> {
    let mut latest_reply: Option<String> = None;
    for raw_line in raw_chunk.split(|b| *b == b'\n') {
        let trimmed = raw_line.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(trimmed) else {
            continue;
        };
        let Some(step_type) = obj.get("type").and_then(Value::as_str) else {
            continue;
        };
        if step_type == "USER_INPUT" {
            latest_reply = None;
            continue;
        }
        if step_type != "PLANNER_RESPONSE" {
            continue;
        }
        let status_done = obj
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("DONE"));
        let has_tool_calls = matches!(
            obj.get("tool_calls"),
            Some(Value::Array(calls)) if !calls.is_empty()
        );
        if status_done && !has_tool_calls {
            latest_reply = string_field(&obj, &["content", "response", "text"]);
        } else {
            latest_reply = None;
        }
    }
    latest_reply
}

fn parse_transcript_thinking_lines(raw_chunk: &[u8]) -> Vec<String> {
    let mut extracted = Vec::new();
    for raw_line in raw_chunk.split(|b| *b == b'\n') {
        let trimmed = raw_line.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(trimmed) else {
            continue;
        };
        if let Some(step_type) = obj.get("type").and_then(Value::as_str)
            && step_type != "PLANNER_RESPONSE"
        {
            continue;
        }
        if let Some(thinking) = obj.get("thinking").and_then(Value::as_str) {
            let cleaned = thinking.trim();
            if !cleaned.is_empty() {
                extracted.push(cleaned.to_owned());
            }
        }
    }
    extracted
}
