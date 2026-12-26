//! Stateful live SSE event projector for Codex, Antigravity (`agy`), and Claude Code streams.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use serde_json::{Map, Value};

use super::agy_transcript::{
    AgyDirs, measure_agy_task_log_bytes, read_agy_conversation_thinking,
    read_agy_terminal_planner_reply,
};
use super::providers::claude_content_blocks;
use super::{ReasoningLog, contains_any, extract_reasoning_summary, into_object, string_field};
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

/// Fallback classification by substring, tried in order after [`EXACT_ACTION_MAP`].
const KEYWORD_ACTION_MAP: [(&[&str], (CliActionKind, &str)); 5] = [
    (
        &["search", "web", "browser", "fetch", "url"],
        (CliActionKind::Search, "웹 검색 중"),
    ),
    (
        &[
            "file", "read", "grep", "find", "command", "shell", "list_dir", "view",
        ],
        (CliActionKind::Files, "프로젝트 파일 확인 중"),
    ),
    (&["reason", "think"], THINKING_ACTION),
    (
        &["message", "response", "reply"],
        (CliActionKind::Writing, "발언 작성 중"),
    ),
    (
        &["tool", "mcp", "skill"],
        (CliActionKind::Tool, "도구 호출 중"),
    ),
];

const MAX_CLAUDE_TRACKED_TOOL_IDS: usize = 512;
const THINKING_ACTION: (CliActionKind, &str) = (CliActionKind::Thinking, "추론 정리 중");
const GENERIC_ACTION: (CliActionKind, &str) = (CliActionKind::Lifecycle, "CLI 작업 진행 중");

#[derive(Debug, Default)]
struct AgyProjectorState {
    home_dir: Option<PathBuf>,
    gemini_dir: Option<PathBuf>,
    conversation_id: Option<String>,
    transcript_offset: u64,
    task_log_bytes: u64,
    seen_tool_steps: HashSet<i64>,
    /// Trailing window of the streamed reply; empty until the first delta arrives.
    streamed_reply: String,
    has_reply: bool,
}

impl AgyProjectorState {
    fn dirs(&self) -> AgyDirs<'_> {
        AgyDirs {
            home: self.home_dir.as_deref(),
            gemini: self.gemini_dir.as_deref(),
        }
    }
}

#[derive(Debug)]
enum ProviderProjectorState {
    Codex,
    Agy(AgyProjectorState),
    Claude {
        tool_names_by_id: HashMap<String, String>,
    },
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
    reasoning: ReasoningLog,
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
                ..AgyProjectorState::default()
            }),
            ProjectorProviderConfig::Claude => ProviderProjectorState::Claude {
                tool_names_by_id: HashMap::new(),
            },
        };
        Self {
            state,
            reasoning: ReasoningLog::default(),
        }
    }

    /// Decode and project one raw stdout JSONL line into zero or more live events,
    /// advancing `next_sequence` for each emitted event.
    pub(crate) fn project_line_events(
        &mut self,
        raw_line: &[u8],
        next_sequence: &mut u64,
    ) -> Vec<CliLiveEvent> {
        let Some(event) = serde_json::from_slice(raw_line.trim_ascii())
            .ok()
            .and_then(into_object)
        else {
            return Vec::new();
        };
        let reasoning = &mut self.reasoning;
        let mut events = match &mut self.state {
            ProviderProjectorState::Codex => Vec::from_iter(project_codex_event(&event, reasoning)),
            ProviderProjectorState::Agy(agy) => {
                Vec::from_iter(project_agy_event(agy, &event, reasoning))
            }
            ProviderProjectorState::Claude { tool_names_by_id } => {
                project_claude_events(tool_names_by_id, &event, reasoning)
            }
        };
        for event in &mut events {
            *next_sequence += 1;
            event.sequence = *next_sequence;
        }
        events
    }

    /// Poll `agy`'s `transcript.jsonl` for new entries, returning both an optional
    /// thinking event and whether the transcript or a task log advanced.
    pub(crate) fn poll_transcript_with_progress(
        &mut self,
        sequence: u64,
    ) -> (Option<CliLiveEvent>, bool) {
        let ProviderProjectorState::Agy(agy) = &mut self.state else {
            return (None, false);
        };
        if agy.conversation_id.is_none() {
            return (None, false);
        }
        let (thinking_changed, advanced) = sync_agy_transcript(agy, &mut self.reasoning);
        let event = thinking_changed.then(|| CliLiveEvent {
            sequence,
            item_type: Some("thinking".to_owned()),
            status: Some("ACTIVE".to_owned()),
            ..live_event("step_update", THINKING_ACTION, &self.reasoning)
        });
        (event, advanced)
    }

    /// Return whether an `agy` run already produced a substantive assistant reply
    /// via stdout events or a terminal `PLANNER_RESPONSE` in `transcript.jsonl`.
    pub(crate) fn check_agy_reply_ready(&mut self) -> bool {
        let ProviderProjectorState::Agy(agy) = &mut self.state else {
            return false;
        };
        agy.has_reply = agy.has_reply
            || read_agy_terminal_planner_reply(agy.conversation_id.as_deref(), agy.dirs())
                .is_some();
        agy.has_reply
    }

    /// Return the accumulated reasoning summary collected during live streaming.
    #[must_use]
    pub(crate) fn current_reasoning_summary(&self) -> Option<String> {
        self.reasoning.summary()
    }
}

/// Event skeleton shared by every projection; the projector stamps `sequence` on emission.
fn live_event(
    event_type: &str,
    (action_kind, action_label): (CliActionKind, &str),
    reasoning: &ReasoningLog,
) -> CliLiveEvent {
    CliLiveEvent {
        sequence: 0,
        event_type: truncate_prefix_chars(event_type, 120),
        item_type: None,
        status: None,
        action_kind,
        action_label: action_label.to_owned(),
        detail: None,
        reasoning_summary: reasoning.summary(),
        text_preview: None,
    }
}

/// Fold new transcript thinking into `reasoning`; returns whether it changed and whether the
/// transcript or a task log advanced.
fn sync_agy_transcript(agy: &mut AgyProjectorState, reasoning: &mut ReasoningLog) -> (bool, bool) {
    let conversation_id = agy.conversation_id.as_deref();
    let (thoughts, next_offset) =
        read_agy_conversation_thinking(conversation_id, agy.transcript_offset, agy.dirs());
    let task_log_bytes = measure_agy_task_log_bytes(conversation_id, agy.dirs());
    let advanced = next_offset > agy.transcript_offset || task_log_bytes > agy.task_log_bytes;
    agy.transcript_offset = next_offset;
    agy.task_log_bytes = agy.task_log_bytes.max(task_log_bytes);
    let mut changed = false;
    for thought in &thoughts {
        changed |= reasoning.push(thought);
    }
    (changed, advanced)
}

fn project_codex_event(
    event: &Map<String, Value>,
    reasoning: &mut ReasoningLog,
) -> Option<CliLiveEvent> {
    let event_type = string_field(event, &["type"])?;
    let empty = Map::new();
    let item = event
        .get("item")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let item_type = string_field(item, &["type"]);
    let status_val = string_field(event, &["status"]).or_else(|| string_field(item, &["status"]));
    let action = classify_live_action(&event_type, item_type.as_deref());
    let action_kind = action.0;

    if action_kind == CliActionKind::Thinking
        && let Some(thought) = extract_reasoning_summary(item, true)
            .or_else(|| extract_reasoning_summary(event, false))
    {
        reasoning.push(&thought);
    }
    Some(CliLiveEvent {
        item_type: item_type.map(|s| truncate_prefix_chars(&s, 120)),
        status: status_val.map(|s| truncate_prefix_chars(&s, 80)),
        detail: extract_action_detail(item, action_kind),
        text_preview: (action_kind == CliActionKind::Writing)
            .then(|| extract_raw_writing_text(item))
            .flatten(),
        ..live_event(&event_type, action, reasoning)
    })
}

fn project_agy_event(
    agy: &mut AgyProjectorState,
    event: &Map<String, Value>,
    reasoning: &mut ReasoningLog,
) -> Option<CliLiveEvent> {
    let event_type = string_field(event, &["event", "type"])?;
    let nested = if event_type == "result" {
        event.get("result")
    } else {
        event.get("step_update")
    }
    .and_then(Value::as_object)
    .unwrap_or(event);

    agy.conversation_id = string_field(event, &["conversation_id"])
        .or_else(|| string_field(nested, &["conversation_id"]))
        .or_else(|| agy.conversation_id.take());
    let (has_new_transcript_thought, _) = sync_agy_transcript(agy, reasoning);
    let step_type = string_field(nested, &["step_type", "type"]);
    let step_index = nested.get("step_index").and_then(Value::as_i64);
    let status_val =
        string_field(event, &["status"]).or_else(|| string_field(nested, &["status", "state"]));

    if should_skip_duplicate_agy_tool(
        step_type.as_deref(),
        step_index,
        status_val.as_deref().unwrap_or_default(),
        &mut agy.seen_tool_steps,
    ) && !has_new_transcript_thought
    {
        return None;
    }

    let step_type = string_field(nested, &["tool_name"]).or(step_type);
    let mut action = classify_live_action(&event_type, step_type.as_deref());
    if let Some(thought) = extract_reasoning_summary(nested, action.0 == CliActionKind::Thinking)
        .or_else(|| extract_reasoning_summary(event, false))
    {
        reasoning.push(&thought);
    }

    let mut text_preview = None;
    if action.0 == CliActionKind::Writing {
        agy.has_reply |=
            string_field(nested, &["response", "text", "content", "text_delta"]).is_some();
        text_preview = accumulate_agy_writing_text(nested, agy);
        if text_preview.is_none() {
            action = THINKING_ACTION;
        }
    }
    let tool_info = nested.get("tool_info").and_then(Value::as_object);
    let detail_payload = tool_info
        .and_then(|info| info.get("parameters"))
        .and_then(Value::as_object)
        .or(tool_info)
        .unwrap_or(nested);

    Some(CliLiveEvent {
        item_type: step_type.map(|s| truncate_prefix_chars(&s, 120)),
        status: status_val.map(|s| truncate_prefix_chars(&s, 80)),
        detail: extract_action_detail(detail_payload, action.0),
        text_preview,
        ..live_event(&event_type, action, reasoning)
    })
}

fn project_claude_events(
    tool_names_by_id: &mut HashMap<String, String>,
    event: &Map<String, Value>,
    reasoning: &mut ReasoningLog,
) -> Vec<CliLiveEvent> {
    let Some(event_type) = string_field(event, &["type"]) else {
        return Vec::new();
    };
    let subtype = string_field(event, &["subtype"]);
    let item_type = subtype.as_deref().map(|s| truncate_prefix_chars(s, 120));
    let status = subtype.as_deref().map(|s| truncate_prefix_chars(s, 80));
    let projected = match event_type.as_str() {
        "assistant" => return project_claude_assistant(tool_names_by_id, event, reasoning),
        "user" => return project_claude_tool_results(tool_names_by_id, event, reasoning),
        "system" if matches!(subtype.as_deref(), Some("init" | "status")) => CliLiveEvent {
            item_type,
            status,
            ..live_event(
                &event_type,
                classify_live_action(&event_type, subtype.as_deref()),
                reasoning,
            )
        },
        "result" => {
            let is_error = event.get("is_error").and_then(Value::as_bool) == Some(true);
            CliLiveEvent {
                item_type,
                status,
                text_preview: event
                    .get("result")
                    .and_then(Value::as_str)
                    .filter(|text| !is_error && !text.trim().is_empty())
                    .map(|text| truncate_suffix_chars(text, MAX_STREAM_TEXT_PREVIEW_CHARS)),
                ..live_event(
                    &event_type,
                    if is_error {
                        GENERIC_ACTION
                    } else {
                        (CliActionKind::Writing, "최종 발언 정리 중")
                    },
                    reasoning,
                )
            }
        }
        "rate_limit_event" => {
            let rejected = event
                .get("rate_limit_info")
                .and_then(Value::as_object)
                .and_then(|info| string_field(info, &["status"]))
                .filter(|status| status.eq_ignore_ascii_case("rejected"));
            let Some(rejected) = rejected else {
                return Vec::new();
            };
            CliLiveEvent {
                item_type: Some("rate_limit".to_owned()),
                status: Some(rejected),
                ..live_event(&event_type, GENERIC_ACTION, reasoning)
            }
        }
        _ => return Vec::new(),
    };
    vec![projected]
}

fn project_claude_assistant(
    tool_names_by_id: &mut HashMap<String, String>,
    event: &Map<String, Value>,
    reasoning: &mut ReasoningLog,
) -> Vec<CliLiveEvent> {
    let mut saw_thinking = false;
    let mut tools = Vec::new();
    let mut texts = Vec::new();
    for block in claude_content_blocks(event) {
        match block.get("type").and_then(Value::as_str) {
            Some("thinking") => {
                if let Some(thought) = string_field(block, &["thinking", "text"]) {
                    reasoning.push(&truncate_prefix_chars(&thought, MAX_CLI_SUMMARY_CHARS));
                    saw_thinking = true;
                }
            }
            Some("tool_use") => {
                let name = string_field(block, &["name"]).unwrap_or_else(|| "tool_use".to_owned());
                if let Some(tool_id) = string_field(block, &["id"])
                    && tool_names_by_id.len() < MAX_CLAUDE_TRACKED_TOOL_IDS
                {
                    tool_names_by_id.insert(tool_id, name.clone());
                }
                tools.push((name, block.get("input").and_then(Value::as_object)));
            }
            Some("text") => texts.extend(
                block
                    .get("text")
                    .and_then(Value::as_str)
                    .filter(|text| !text.trim().is_empty()),
            ),
            _ => {}
        }
    }

    let mut events: Vec<CliLiveEvent> = tools
        .into_iter()
        .map(|(name, input)| {
            let action = classify_live_action("assistant", Some(&name));
            CliLiveEvent {
                item_type: Some(truncate_prefix_chars(&name, 120)),
                detail: input.and_then(|input| extract_action_detail(input, action.0)),
                ..live_event("assistant", action, reasoning)
            }
        })
        .collect();
    if !texts.is_empty() {
        events.push(CliLiveEvent {
            item_type: Some("text".to_owned()),
            text_preview: Some(truncate_suffix_chars(
                &texts.join("\n\n"),
                MAX_STREAM_TEXT_PREVIEW_CHARS,
            )),
            ..live_event(
                "assistant",
                (CliActionKind::Writing, "발언 작성 중"),
                reasoning,
            )
        });
    } else if events.is_empty() && saw_thinking {
        events.push(CliLiveEvent {
            item_type: Some("thinking".to_owned()),
            ..live_event("assistant", THINKING_ACTION, reasoning)
        });
    }
    events
}

fn project_claude_tool_results(
    tool_names_by_id: &HashMap<String, String>,
    event: &Map<String, Value>,
    reasoning: &ReasoningLog,
) -> Vec<CliLiveEvent> {
    claude_content_blocks(event)
        .filter(|block| block.get("type").and_then(Value::as_str) == Some("tool_result"))
        .map(|block| {
            let tool_id = string_field(block, &["tool_use_id"]);
            let tool_name = tool_id
                .and_then(|id| tool_names_by_id.get(&id))
                .map_or("tool_result", String::as_str);
            let is_error = block.get("is_error").and_then(Value::as_bool) == Some(true);
            let (action_kind, default_label) = classify_live_action("tool_result", Some(tool_name));
            let (status, action_label) = if is_error {
                ("error", "도구 호출 오류")
            } else {
                ("completed", default_label)
            };
            CliLiveEvent {
                item_type: Some(truncate_prefix_chars(tool_name, 120)),
                status: Some(status.to_owned()),
                detail: extract_claude_tool_result_summary(block.get("content")),
                ..live_event("tool_result", (action_kind, action_label), reasoning)
            }
        })
        .collect()
}

/// Collapse whitespace to one line and cap it for the event `detail` field.
fn single_line_detail(raw: &str) -> Option<String> {
    let single_line = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    (!single_line.is_empty()).then(|| truncate_prefix_chars(&single_line, MAX_STREAM_DETAIL_CHARS))
}

fn extract_claude_tool_result_summary(content: Option<&Value>) -> Option<String> {
    match content? {
        Value::String(text) => single_line_detail(text),
        Value::Array(items) => {
            let parts: Vec<&str> = items
                .iter()
                .filter_map(|item| item.get("text").and_then(Value::as_str))
                .collect();
            single_line_detail(&parts.join(" "))
        }
        _ => None,
    }
}

fn classify_live_action(
    event_type: &str,
    item_type: Option<&str>,
) -> (CliActionKind, &'static str) {
    let token = item_type.unwrap_or(event_type).trim().to_ascii_lowercase();
    if let Some((_, kind, label)) = EXACT_ACTION_MAP.iter().find(|(exact, ..)| token == *exact) {
        return (*kind, label);
    }
    KEYWORD_ACTION_MAP
        .iter()
        .find(|(keywords, _)| contains_any(&token, keywords))
        .map_or(GENERIC_ACTION, |(_, action)| *action)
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
    single_line_detail(&raw)
}

fn extract_command_array(value: Option<&Value>) -> Option<String> {
    let parts: Vec<&str> = value?
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    (!parts.is_empty()).then(|| parts.join(" "))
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
    (!paths.is_empty()).then(|| paths.join(", "))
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
    ["text", "response", "content", "text_delta"]
        .iter()
        .filter_map(|field| payload.get(*field).and_then(Value::as_str))
        .find(|text| !text.is_empty())
        .map(|text| truncate_suffix_chars(text, MAX_STREAM_TEXT_PREVIEW_CHARS))
}

fn accumulate_agy_writing_text(
    nested: &Map<String, Value>,
    agy: &mut AgyProjectorState,
) -> Option<String> {
    if let Some(delta) = nested.get("text_delta").and_then(Value::as_str)
        && !delta.is_empty()
    {
        agy.has_reply = true;
        agy.streamed_reply.push_str(delta);
        if agy.streamed_reply.len() > 8 * MAX_STREAM_TEXT_PREVIEW_CHARS {
            agy.streamed_reply =
                truncate_suffix_chars(&agy.streamed_reply, MAX_STREAM_TEXT_PREVIEW_CHARS);
        }
    }
    let preview = if agy.streamed_reply.is_empty() {
        extract_raw_writing_text(nested)?
    } else {
        truncate_suffix_chars(&agy.streamed_reply, MAX_STREAM_TEXT_PREVIEW_CHARS)
    };
    (!preview.trim().is_empty()).then_some(preview)
}

/// An `ACTIVE` tool step already announced the call; its `DONE` twin adds nothing.
fn should_skip_duplicate_agy_tool(
    step_type: Option<&str>,
    step_index: Option<i64>,
    status: &str,
    seen_tool_steps: &mut HashSet<i64>,
) -> bool {
    let (Some("tool"), Some(index)) = (step_type, step_index) else {
        return false;
    };
    if status.eq_ignore_ascii_case("ACTIVE") {
        seen_tool_steps.insert(index);
        return false;
    }
    status.eq_ignore_ascii_case("DONE") && seen_tool_steps.contains(&index)
}
