//! Stateful live SSE event projector for Codex, Antigravity (`agy`), and Claude Code streams.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use serde_json::{Map, Value};

use super::agy_transcript::{
    measure_agy_task_log_bytes_with_gemini_dir, read_agy_conversation_thinking_with_gemini_dir,
    read_agy_terminal_planner_reply_with_gemini_dir,
};
use super::providers::claude_content_blocks;
use super::{
    append_distinct_blocks, extract_reasoning_summary, join_bounded_summaries, string_field,
};
use crate::types::{
    CliActionKind, CliLiveEvent, MAX_CLI_SUMMARY_CHARS, MAX_STREAM_DETAIL_CHARS,
    MAX_STREAM_TEXT_PREVIEW_CHARS, truncate_prefix_chars, truncate_suffix_chars,
};

const EXACT_ACTION_MAP: [(&str, CliActionKind, &str); 38] = [
    ("web_search", CliActionKind::Search, "웹 검색 중"),
    ("web_search_call", CliActionKind::Search, "웹 검색 중"),
    ("websearch", CliActionKind::Search, "웹 검색 중"),
    ("search_web", CliActionKind::Search, "웹 검색 중"),
    ("webfetch", CliActionKind::Search, "웹 페이지 열람 중"),
    (
        "read_url_content",
        CliActionKind::Search,
        "웹 페이지 열람 중",
    ),
    (
        "command_execution",
        CliActionKind::Files,
        "프로젝트 파일 확인 중",
    ),
    ("local_shell_call", CliActionKind::Files, "명령 실행 중"),
    ("bash", CliActionKind::Files, "명령 실행 중"),
    ("run_command", CliActionKind::Files, "프로젝트 파일 확인 중"),
    ("file_change", CliActionKind::Files, "프로젝트 파일 수정 중"),
    ("edit", CliActionKind::Files, "프로젝트 파일 수정 중"),
    ("write", CliActionKind::Files, "프로젝트 파일 수정 중"),
    (
        "notebookedit",
        CliActionKind::Files,
        "프로젝트 파일 수정 중",
    ),
    ("file_read", CliActionKind::Files, "프로젝트 파일 읽는 중"),
    ("read", CliActionKind::Files, "프로젝트 파일 읽는 중"),
    ("read_file", CliActionKind::Files, "프로젝트 파일 읽는 중"),
    ("view_file", CliActionKind::Files, "프로젝트 파일 읽는 중"),
    ("grep", CliActionKind::Files, "프로젝트 코드 검색 중"),
    ("grep_search", CliActionKind::Files, "프로젝트 코드 검색 중"),
    ("glob", CliActionKind::Files, "프로젝트 구조 탐색 중"),
    (
        "find_by_name",
        CliActionKind::Files,
        "프로젝트 구조 탐색 중",
    ),
    ("list_dir", CliActionKind::Files, "프로젝트 폴더 확인 중"),
    ("reasoning", CliActionKind::Thinking, "추론 정리 중"),
    ("thinking", CliActionKind::Thinking, "추론 정리 중"),
    ("agent_message", CliActionKind::Writing, "발언 작성 중"),
    ("agent_response", CliActionKind::Writing, "발언 작성 중"),
    ("result", CliActionKind::Writing, "최종 발언 정리 중"),
    ("mcp_tool_call", CliActionKind::Tool, "외부 도구 호출 중"),
    ("custom_tool_call", CliActionKind::Tool, "도구 호출 중"),
    ("code_mode", CliActionKind::Tool, "코드 도구 실행 중"),
    ("js_repl", CliActionKind::Tool, "스크립트 실행 중"),
    ("tool_call", CliActionKind::Tool, "도구 호출 중"),
    ("function_call", CliActionKind::Tool, "도구 호출 중"),
    ("turn.started", CliActionKind::Lifecycle, "CLI 실행 시작"),
    ("thread.started", CliActionKind::Lifecycle, "세션 준비 중"),
    ("turn.completed", CliActionKind::Lifecycle, "발언 완료"),
    ("init", CliActionKind::Lifecycle, "세션 준비 중"),
];

const MAX_CLAUDE_TRACKED_TOOL_IDS: usize = 512;

#[derive(Debug)]
struct AgyProjectorState {
    home_dir: Option<PathBuf>,
    gemini_dir: Option<PathBuf>,
    conversation_id: Option<String>,
    transcript_offset: u64,
    task_log_bytes: u64,
    seen_tool_steps: HashSet<i64>,
    text_chunks: Vec<String>,
    has_stdout_reply: bool,
    has_terminal_transcript_reply: bool,
}

#[derive(Debug, Default)]
struct ClaudeProjectorState {
    tool_names_by_id: HashMap<String, String>,
}

#[derive(Debug)]
enum ProviderProjectorState {
    Codex,
    Agy(AgyProjectorState),
    Claude(ClaudeProjectorState),
}

/// Provider-discriminated initialization config for [`LiveCliStreamProjector`].
#[derive(Debug)]
pub(crate) enum ProjectorProviderConfig {
    Codex,
    Agy {
        home_dir: Option<PathBuf>,
        gemini_dir: Option<PathBuf>,
    },
    Claude,
}

/// Stateful per-run projector turning CLI JSONL lines and `agy` transcript
/// updates into live [`CliLiveEvent`] payloads.
#[derive(Debug)]
pub(crate) struct LiveCliStreamProjector {
    state: ProviderProjectorState,
    thinking_blocks: Vec<String>,
}

impl LiveCliStreamProjector {
    /// Initialize a live projector for the given provider configuration.
    #[must_use]
    pub(crate) fn new(config: ProjectorProviderConfig) -> Self {
        let state = match config {
            ProjectorProviderConfig::Codex => ProviderProjectorState::Codex,
            ProjectorProviderConfig::Agy {
                home_dir,
                gemini_dir,
            } => ProviderProjectorState::Agy(AgyProjectorState {
                home_dir,
                gemini_dir,
                conversation_id: None,
                transcript_offset: 0,
                task_log_bytes: 0,
                seen_tool_steps: HashSet::new(),
                text_chunks: Vec::new(),
                has_stdout_reply: false,
                has_terminal_transcript_reply: false,
            }),
            ProjectorProviderConfig::Claude => {
                ProviderProjectorState::Claude(ClaudeProjectorState::default())
            }
        };
        Self {
            state,
            thinking_blocks: Vec::new(),
        }
    }

    /// Decode and project one raw stdout JSONL line into zero or more live events,
    /// advancing `next_sequence` for each emitted event.
    pub fn project_line_events(
        &mut self,
        raw_line: &[u8],
        next_sequence: &mut u64,
    ) -> Vec<CliLiveEvent> {
        let trimmed = raw_line.trim_ascii();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let Ok(Value::Object(event)) = serde_json::from_slice::<Value>(trimmed) else {
            return Vec::new();
        };
        match &mut self.state {
            ProviderProjectorState::Codex => {
                if let Some(evt) =
                    project_codex_event(&event, *next_sequence + 1, &mut self.thinking_blocks)
                {
                    *next_sequence += 1;
                    vec![evt]
                } else {
                    Vec::new()
                }
            }
            ProviderProjectorState::Agy(agy) => {
                if let Some(evt) =
                    project_agy_event(agy, &event, *next_sequence + 1, &mut self.thinking_blocks)
                {
                    *next_sequence += 1;
                    vec![evt]
                } else {
                    Vec::new()
                }
            }
            ProviderProjectorState::Claude(claude) => {
                project_claude_events(claude, &event, next_sequence, &mut self.thinking_blocks)
            }
        }
    }

    /// Decode and project one raw stdout JSONL line, returning the first projected event.
    #[cfg(test)]
    pub fn project_line(&mut self, raw_line: &[u8], sequence: u64) -> Option<CliLiveEvent> {
        let mut seq = sequence.saturating_sub(1);
        self.project_line_events(raw_line, &mut seq)
            .into_iter()
            .next()
    }

    /// Poll `agy`'s `transcript.jsonl` for new entries, returning both an optional
    /// thinking event and whether the transcript byte offset advanced.
    pub fn poll_transcript_with_progress(&mut self, sequence: u64) -> (Option<CliLiveEvent>, bool) {
        let ProviderProjectorState::Agy(agy) = &mut self.state else {
            return (None, false);
        };
        if agy.conversation_id.is_none() {
            return (None, false);
        }
        let empty = Map::new();
        let (thinking_changed, offset_advanced) =
            sync_agy_transcript(agy, &empty, &empty, &mut self.thinking_blocks);
        if !thinking_changed {
            return (None, offset_advanced);
        }
        (
            Some(CliLiveEvent {
                sequence,
                event_type: "step_update".to_owned(),
                item_type: Some("thinking".to_owned()),
                status: Some("ACTIVE".to_owned()),
                action_kind: CliActionKind::Thinking,
                action_label: "추론 정리 중".to_owned(),
                detail: None,
                reasoning_summary: join_bounded_summaries(&self.thinking_blocks),
                text_preview: None,
            }),
            offset_advanced,
        )
    }

    /// Return whether an `agy` run already produced a substantive assistant reply
    /// via stdout events or a terminal `PLANNER_RESPONSE` in `transcript.jsonl`.
    pub fn check_agy_reply_ready(&mut self) -> bool {
        let ProviderProjectorState::Agy(agy) = &mut self.state else {
            return false;
        };
        if agy.has_stdout_reply || !agy.text_chunks.is_empty() || agy.has_terminal_transcript_reply
        {
            return true;
        }
        if read_agy_terminal_planner_reply_with_gemini_dir(
            agy.conversation_id.as_deref(),
            agy.home_dir.as_deref(),
            agy.gemini_dir.as_deref(),
        )
        .is_some()
        {
            agy.has_terminal_transcript_reply = true;
            return true;
        }
        false
    }

    /// Return the accumulated reasoning summary collected during live streaming.
    #[must_use]
    pub fn current_reasoning_summary(&self) -> Option<String> {
        join_bounded_summaries(&self.thinking_blocks)
    }
}

fn sync_agy_transcript(
    agy: &mut AgyProjectorState,
    event: &Map<String, Value>,
    nested: &Map<String, Value>,
    thinking_blocks: &mut Vec<String>,
) -> (bool, bool) {
    let cid = string_field(event, &["conversation_id"])
        .or_else(|| string_field(nested, &["conversation_id"]))
        .or_else(|| agy.conversation_id.clone());
    agy.conversation_id.clone_from(&cid);
    let prev_offset = agy.transcript_offset;
    let (new_thoughts, next_offset) = read_agy_conversation_thinking_with_gemini_dir(
        cid.as_deref(),
        agy.transcript_offset,
        agy.home_dir.as_deref(),
        agy.gemini_dir.as_deref(),
    );
    agy.transcript_offset = next_offset;
    let next_task_bytes = measure_agy_task_log_bytes_with_gemini_dir(
        cid.as_deref(),
        agy.home_dir.as_deref(),
        agy.gemini_dir.as_deref(),
    );
    let task_bytes_advanced = next_task_bytes > agy.task_log_bytes;
    agy.task_log_bytes = agy.task_log_bytes.max(next_task_bytes);
    let offset_advanced = (next_offset > prev_offset) || task_bytes_advanced;
    let thinking_changed = append_distinct_blocks(thinking_blocks, new_thoughts);
    (thinking_changed, offset_advanced)
}

fn project_codex_event(
    event: &Map<String, Value>,
    sequence: u64,
    thinking_blocks: &mut Vec<String>,
) -> Option<CliLiveEvent> {
    let event_type = string_field(event, &["type"])?;
    let empty = Map::new();
    let item = event
        .get("item")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let item_type = string_field(item, &["type"]);
    let status_val = string_field(event, &["status"]).or_else(|| string_field(item, &["status"]));
    let (action_kind, action_label) = classify_live_action(&event_type, item_type.as_deref());

    if action_kind == CliActionKind::Thinking {
        let thought = extract_reasoning_summary(item, true)
            .or_else(|| extract_reasoning_summary(event, false));
        if let Some(text) = thought {
            append_distinct_blocks(thinking_blocks, vec![text]);
        }
    }
    let text_preview = if action_kind == CliActionKind::Writing {
        extract_raw_writing_text(item)
    } else {
        None
    };

    Some(CliLiveEvent {
        sequence,
        event_type: truncate_prefix_chars(&event_type, 120),
        item_type: item_type.map(|s| truncate_prefix_chars(&s, 120)),
        status: status_val.map(|s| truncate_prefix_chars(&s, 80)),
        action_kind,
        action_label: action_label.to_owned(),
        detail: extract_action_detail(item, action_kind),
        reasoning_summary: join_bounded_summaries(thinking_blocks),
        text_preview,
    })
}

fn project_agy_event(
    agy: &mut AgyProjectorState,
    event: &Map<String, Value>,
    sequence: u64,
    thinking_blocks: &mut Vec<String>,
) -> Option<CliLiveEvent> {
    let event_type = string_field(event, &["event", "type"])?;
    let nested = if event_type == "result" {
        event.get("result")
    } else {
        event.get("step_update")
    }
    .and_then(Value::as_object)
    .unwrap_or(event);

    let (has_new_transcript_thought, _) = sync_agy_transcript(agy, event, nested, thinking_blocks);
    let raw_step_type = string_field(nested, &["step_type", "type"]);
    let step_index = nested.get("step_index").and_then(Value::as_i64);
    let status_val =
        string_field(event, &["status"]).or_else(|| string_field(nested, &["status", "state"]));
    let state_upper = status_val
        .as_deref()
        .unwrap_or_default()
        .to_ascii_uppercase();

    if should_skip_duplicate_agy_tool(
        raw_step_type.as_deref(),
        step_index,
        &state_upper,
        &mut agy.seen_tool_steps,
    ) && !has_new_transcript_thought
    {
        return None;
    }

    let (step_type, detail_payload) = resolve_agy_step_target(nested);
    let (action_kind, action_label) = classify_live_action(&event_type, step_type.as_deref());

    if let Some(inline_thought) =
        extract_reasoning_summary(nested, action_kind == CliActionKind::Thinking)
            .or_else(|| extract_reasoning_summary(event, false))
    {
        append_distinct_blocks(thinking_blocks, vec![inline_thought]);
    }

    let text_preview = if action_kind == CliActionKind::Writing {
        if string_field(nested, &["response", "text", "content", "text_delta"]).is_some() {
            agy.has_stdout_reply = true;
        }
        accumulate_agy_writing_text(nested, &mut agy.text_chunks)
    } else {
        None
    };
    let (effective_kind, effective_label) =
        if action_kind == CliActionKind::Writing && text_preview.is_none() {
            (CliActionKind::Thinking, "추론 정리 중")
        } else {
            (action_kind, action_label)
        };

    Some(CliLiveEvent {
        sequence,
        event_type: truncate_prefix_chars(&event_type, 120),
        item_type: step_type.map(|s| truncate_prefix_chars(&s, 120)),
        status: status_val.map(|s| truncate_prefix_chars(&s, 80)),
        action_kind: effective_kind,
        action_label: effective_label.to_owned(),
        detail: extract_action_detail(detail_payload, effective_kind),
        reasoning_summary: join_bounded_summaries(thinking_blocks),
        text_preview,
    })
}

fn project_claude_events(
    claude: &mut ClaudeProjectorState,
    event: &Map<String, Value>,
    next_sequence: &mut u64,
    thinking_blocks: &mut Vec<String>,
) -> Vec<CliLiveEvent> {
    let Some(event_type) = string_field(event, &["type"]) else {
        return Vec::new();
    };
    let subtype = string_field(event, &["subtype"]);
    match event_type.as_str() {
        "system" => {
            if !matches!(subtype.as_deref(), Some("init" | "status")) {
                return Vec::new();
            }
            let (action_kind, action_label) = classify_live_action(&event_type, subtype.as_deref());
            *next_sequence += 1;
            vec![CliLiveEvent {
                sequence: *next_sequence,
                event_type: truncate_prefix_chars(&event_type, 120),
                item_type: subtype.as_deref().map(|s| truncate_prefix_chars(s, 120)),
                status: subtype.map(|s| truncate_prefix_chars(&s, 80)),
                action_kind,
                action_label: action_label.to_owned(),
                detail: None,
                reasoning_summary: join_bounded_summaries(thinking_blocks),
                text_preview: None,
            }]
        }
        "assistant" => project_claude_assistant(claude, event, next_sequence, thinking_blocks),
        "user" => project_claude_user_tool_results(claude, event, next_sequence, thinking_blocks),
        "result" => {
            let is_error = event
                .get("is_error")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let (action_kind, action_label, text_preview) = if is_error {
                (CliActionKind::Lifecycle, "CLI 작업 진행 중", None)
            } else {
                let preview = event
                    .get("result")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| truncate_suffix_chars(s, MAX_STREAM_TEXT_PREVIEW_CHARS));
                (CliActionKind::Writing, "최종 발언 정리 중", preview)
            };
            *next_sequence += 1;
            vec![CliLiveEvent {
                sequence: *next_sequence,
                event_type: "result".to_owned(),
                item_type: subtype.as_deref().map(|s| truncate_prefix_chars(s, 120)),
                status: subtype.map(|s| truncate_prefix_chars(&s, 80)),
                action_kind,
                action_label: action_label.to_owned(),
                detail: None,
                reasoning_summary: join_bounded_summaries(thinking_blocks),
                text_preview,
            }]
        }
        "rate_limit_event" => {
            let Some(rl_status) = event
                .get("rate_limit_info")
                .and_then(Value::as_object)
                .and_then(|info| string_field(info, &["status"]))
            else {
                return Vec::new();
            };
            if !rl_status.eq_ignore_ascii_case("rejected") {
                return Vec::new();
            }
            *next_sequence += 1;
            vec![CliLiveEvent {
                sequence: *next_sequence,
                event_type: "rate_limit_event".to_owned(),
                item_type: Some("rate_limit".to_owned()),
                status: Some(truncate_prefix_chars(&rl_status, 80)),
                action_kind: CliActionKind::Lifecycle,
                action_label: "CLI 작업 진행 중".to_owned(),
                detail: None,
                reasoning_summary: join_bounded_summaries(thinking_blocks),
                text_preview: None,
            }]
        }
        _ => Vec::new(),
    }
}

fn project_claude_assistant(
    claude: &mut ClaudeProjectorState,
    event: &Map<String, Value>,
    next_sequence: &mut u64,
    thinking_blocks: &mut Vec<String>,
) -> Vec<CliLiveEvent> {
    let Some(blocks) = claude_content_blocks(event) else {
        return Vec::new();
    };
    let mut saw_thinking = false;
    let mut tools: Vec<(String, &Map<String, Value>)> = Vec::new();
    let mut text_parts: Vec<String> = Vec::new();
    let empty = Map::new();

    for block in blocks {
        let Some(block_type) = block.get("type").and_then(Value::as_str) else {
            continue;
        };
        match block_type {
            "thinking" => {
                if let Some(thought) = string_field(block, &["thinking", "text"]) {
                    let bounded = truncate_prefix_chars(&thought, MAX_CLI_SUMMARY_CHARS);
                    append_distinct_blocks(thinking_blocks, vec![bounded]);
                    saw_thinking = true;
                }
            }
            "tool_use" => {
                let name = string_field(block, &["name"]).unwrap_or_else(|| "tool_use".to_owned());
                if let Some(tool_id) = string_field(block, &["id"])
                    && claude.tool_names_by_id.len() < MAX_CLAUDE_TRACKED_TOOL_IDS
                {
                    claude.tool_names_by_id.insert(tool_id, name.clone());
                }
                let input = block
                    .get("input")
                    .and_then(Value::as_object)
                    .unwrap_or(&empty);
                tools.push((name, input));
            }
            "text" => {
                if let Some(text) = block.get("text").and_then(Value::as_str)
                    && !text.trim().is_empty()
                {
                    text_parts.push(text.to_owned());
                }
            }
            _ => {}
        }
    }

    let reasoning_summary = join_bounded_summaries(thinking_blocks);
    let mut emitted = Vec::new();
    for (tool_name, input) in tools {
        let (action_kind, action_label) = classify_live_action("assistant", Some(&tool_name));
        *next_sequence += 1;
        emitted.push(CliLiveEvent {
            sequence: *next_sequence,
            event_type: "assistant".to_owned(),
            item_type: Some(truncate_prefix_chars(&tool_name, 120)),
            status: None,
            action_kind,
            action_label: action_label.to_owned(),
            detail: extract_action_detail(input, action_kind),
            reasoning_summary: reasoning_summary.clone(),
            text_preview: None,
        });
    }
    if !text_parts.is_empty() {
        let joined = text_parts.join("\n\n");
        *next_sequence += 1;
        emitted.push(CliLiveEvent {
            sequence: *next_sequence,
            event_type: "assistant".to_owned(),
            item_type: Some("text".to_owned()),
            status: None,
            action_kind: CliActionKind::Writing,
            action_label: "발언 작성 중".to_owned(),
            detail: None,
            reasoning_summary: reasoning_summary.clone(),
            text_preview: Some(truncate_suffix_chars(
                &joined,
                MAX_STREAM_TEXT_PREVIEW_CHARS,
            )),
        });
    } else if emitted.is_empty() && saw_thinking {
        *next_sequence += 1;
        emitted.push(CliLiveEvent {
            sequence: *next_sequence,
            event_type: "assistant".to_owned(),
            item_type: Some("thinking".to_owned()),
            status: None,
            action_kind: CliActionKind::Thinking,
            action_label: "추론 정리 중".to_owned(),
            detail: None,
            reasoning_summary,
            text_preview: None,
        });
    }
    emitted
}

fn project_claude_user_tool_results(
    claude: &ClaudeProjectorState,
    event: &Map<String, Value>,
    next_sequence: &mut u64,
    thinking_blocks: &[String],
) -> Vec<CliLiveEvent> {
    let Some(blocks) = claude_content_blocks(event) else {
        return Vec::new();
    };
    let reasoning_summary = join_bounded_summaries(thinking_blocks);
    let mut emitted = Vec::new();
    for block in blocks {
        if block.get("type").and_then(Value::as_str) != Some("tool_result") {
            continue;
        }
        let tool_name = string_field(block, &["tool_use_id"])
            .and_then(|id| claude.tool_names_by_id.get(&id).cloned())
            .unwrap_or_else(|| "tool_result".to_owned());
        let is_error = block
            .get("is_error")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let (action_kind, default_label) = classify_live_action("tool_result", Some(&tool_name));
        let action_label = if is_error {
            "도구 호출 오류"
        } else {
            default_label
        };
        let detail = extract_claude_tool_result_summary(block.get("content"));
        *next_sequence += 1;
        emitted.push(CliLiveEvent {
            sequence: *next_sequence,
            event_type: "tool_result".to_owned(),
            item_type: Some(truncate_prefix_chars(&tool_name, 120)),
            status: Some(if is_error { "error" } else { "completed" }.to_owned()),
            action_kind,
            action_label: action_label.to_owned(),
            detail,
            reasoning_summary: reasoning_summary.clone(),
            text_preview: None,
        });
    }
    emitted
}

fn extract_claude_tool_result_summary(content: Option<&Value>) -> Option<String> {
    let raw = match content? {
        Value::String(text) => text.clone(),
        Value::Array(items) => {
            let parts: Vec<&str> = items
                .iter()
                .filter_map(Value::as_object)
                .filter_map(|item| item.get("text").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                return None;
            }
            parts.join(" ")
        }
        _ => return None,
    };
    let single_line: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.is_empty() {
        return None;
    }
    Some(truncate_prefix_chars(&single_line, MAX_STREAM_DETAIL_CHARS))
}

fn classify_live_action(
    event_type: &str,
    item_type: Option<&str>,
) -> (CliActionKind, &'static str) {
    let token = item_type.unwrap_or(event_type).trim().to_ascii_lowercase();
    for (exact, kind, label) in EXACT_ACTION_MAP {
        if token == exact {
            return (kind, label);
        }
    }
    if ["search", "web", "browser", "fetch", "url"]
        .iter()
        .any(|kw| token.contains(kw))
    {
        return (CliActionKind::Search, "웹 검색 중");
    }
    if [
        "file", "read", "grep", "find", "command", "shell", "list_dir", "view",
    ]
    .iter()
    .any(|kw| token.contains(kw))
    {
        return (CliActionKind::Files, "프로젝트 파일 확인 중");
    }
    if ["reason", "think"].iter().any(|kw| token.contains(kw)) {
        return (CliActionKind::Thinking, "추론 정리 중");
    }
    if ["message", "response", "reply"]
        .iter()
        .any(|kw| token.contains(kw))
    {
        return (CliActionKind::Writing, "발언 작성 중");
    }
    if ["tool", "mcp", "skill"].iter().any(|kw| token.contains(kw)) {
        return (CliActionKind::Tool, "도구 호출 중");
    }
    (CliActionKind::Lifecycle, "CLI 작업 진행 중")
}

fn extract_action_detail(
    payload: &Map<String, Value>,
    action_kind: CliActionKind,
) -> Option<String> {
    let raw = match action_kind {
        CliActionKind::Search => {
            string_field(payload, &["query", "Query", "search_query", "url", "Url"]).or_else(|| {
                payload
                    .get("action")
                    .and_then(Value::as_object)
                    .and_then(|action| string_field(action, &["query", "search_query", "url"]))
            })
        }
        CliActionKind::Files => string_field(
            payload,
            &[
                "Path",
                "path",
                "file_path",
                "notebook_path",
                "pattern",
                "DirectoryPath",
                "CommandLine",
                "command",
                "cmd",
            ],
        )
        .or_else(|| extract_command_array(payload.get("command")))
        .or_else(|| extract_file_change_paths(payload))
        .or_else(|| {
            payload
                .get("action")
                .and_then(Value::as_object)
                .and_then(|action| {
                    string_field(action, &["command", "cmd", "path", "file_path"])
                        .or_else(|| extract_command_array(action.get("command")))
                })
        }),
        CliActionKind::Tool => extract_tool_detail(payload),
        CliActionKind::Thinking | CliActionKind::Writing | CliActionKind::Lifecycle => return None,
    }?;
    let single_line: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.is_empty() {
        return None;
    }
    Some(truncate_prefix_chars(&single_line, MAX_STREAM_DETAIL_CHARS))
}

fn extract_command_array(value: Option<&Value>) -> Option<String> {
    let parts: Vec<&str> = value?
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn extract_file_change_paths(payload: &Map<String, Value>) -> Option<String> {
    let paths: Vec<String> = payload
        .get("changes")?
        .as_array()?
        .iter()
        .filter_map(Value::as_object)
        .filter_map(|entry| string_field(entry, &["path", "file_path"]))
        .take(4)
        .collect();
    if paths.is_empty() {
        None
    } else {
        Some(paths.join(", "))
    }
}

fn extract_tool_detail(payload: &Map<String, Value>) -> Option<String> {
    let server = string_field(payload, &["server", "server_name"]);
    let tool = string_field(payload, &["tool", "tool_name", "name"]);
    match (server, tool) {
        (Some(srv), Some(name)) => Some(format!("{srv}.{name}")),
        (_, Some(name)) => Some(name),
        (Some(srv), None) => Some(srv),
        (None, None) => string_field(payload, &["code", "input", "summary", "text"]),
    }
}

fn extract_raw_writing_text(payload: &Map<String, Value>) -> Option<String> {
    for field in ["text", "response", "content", "text_delta"] {
        if let Some(Value::String(candidate)) = payload.get(field)
            && !candidate.is_empty()
        {
            return Some(truncate_suffix_chars(
                candidate,
                MAX_STREAM_TEXT_PREVIEW_CHARS,
            ));
        }
    }
    None
}

fn accumulate_agy_writing_text(
    nested: &Map<String, Value>,
    chunks: &mut Vec<String>,
) -> Option<String> {
    if let Some(Value::String(delta)) = nested.get("text_delta")
        && !delta.is_empty()
    {
        chunks.push(delta.clone());
    }
    let snapshot = if chunks.is_empty() {
        extract_raw_writing_text(nested)
    } else {
        Some(chunks.concat())
    }?;
    if snapshot.trim().is_empty() {
        return None;
    }
    Some(truncate_suffix_chars(
        &snapshot,
        MAX_STREAM_TEXT_PREVIEW_CHARS,
    ))
}

fn resolve_agy_step_target(nested: &Map<String, Value>) -> (Option<String>, &Map<String, Value>) {
    let step_type = string_field(nested, &["step_type", "type"]);
    let tool_name = string_field(nested, &["tool_name"]);
    if let Some(tool_info) = nested.get("tool_info").and_then(Value::as_object) {
        let detail_payload = tool_info
            .get("parameters")
            .and_then(Value::as_object)
            .unwrap_or(tool_info);
        return (tool_name.or(step_type), detail_payload);
    }
    (tool_name.or(step_type), nested)
}

fn should_skip_duplicate_agy_tool(
    raw_step_type: Option<&str>,
    step_index: Option<i64>,
    state_upper: &str,
    seen_tool_steps: &mut HashSet<i64>,
) -> bool {
    let (Some("tool"), Some(idx)) = (raw_step_type, step_index) else {
        return false;
    };
    if state_upper == "ACTIVE" {
        seen_tool_steps.insert(idx);
        return false;
    }
    state_upper == "DONE" && seen_tool_steps.contains(&idx)
}
