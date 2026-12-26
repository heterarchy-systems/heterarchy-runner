//! Token usage, cost, and AGY context-window receipt accumulation across CLI providers.

use std::collections::HashSet;

use serde_json::{Map, Value};

use crate::types::{CliExecutionUsageReceipt, CodexContextUsage, truncate_prefix_chars};

const MAX_OBSERVED_MODEL_CHARS: usize = 128;

#[derive(Debug, Clone, Default)]
struct TokenTotals {
    input: Option<u64>,
    cached_input: Option<u64>,
    output: Option<u64>,
    reasoning: Option<u64>,
    total: Option<u64>,
}

impl TokenTotals {
    fn is_empty(&self) -> bool {
        self.input.is_none()
            && self.cached_input.is_none()
            && self.output.is_none()
            && self.reasoning.is_none()
            && self.total.is_none()
    }

    fn accumulate(&mut self, next: &Self) {
        add_opt(&mut self.input, next.input);
        add_opt(&mut self.cached_input, next.cached_input);
        add_opt(&mut self.output, next.output);
        add_opt(&mut self.reasoning, next.reasoning);
        add_opt(&mut self.total, next.total);
    }

    fn fill_missing_from(&mut self, fallback: &Self) {
        self.input = self.input.or(fallback.input);
        self.cached_input = self.cached_input.or(fallback.cached_input);
        self.output = self.output.or(fallback.output);
        self.reasoning = self.reasoning.or(fallback.reasoning);
        self.total = self.total.or(fallback.total);
    }

    fn effective_total(&self) -> Option<u64> {
        self.total
            .or_else(|| {
                self.input
                    .map(|input| input.saturating_add(self.output.unwrap_or(0)))
            })
            .filter(|total| *total > 0)
    }
}

fn add_opt(target: &mut Option<u64>, delta: Option<u64>) {
    if let Some(value) = delta {
        *target = Some(target.unwrap_or(0).saturating_add(value));
    }
}

/// Shared execution usage accumulator populated by Codex, AGY, and Claude parsers.
#[derive(Debug, Default)]
pub(in crate::parser) struct UsageReceiptAccumulator {
    observed_model_id: Option<String>,
    authoritative_tokens: Option<TokenTotals>,
    accumulated_tokens: TokenTotals,
    seen_tool_keys: HashSet<String>,
    seen_message_ids: HashSet<String>,
    tool_call_count: u64,
    explicit_tool_call_count: Option<u64>,
    total_cost_usd: Option<f64>,
    observed_context_window: Option<u64>,
    last_step_total_tokens: Option<u64>,
    last_step_index: Option<i64>,
    result_total_tokens: Option<u64>,
    result_num_turns: Option<u64>,
}

impl UsageReceiptAccumulator {
    fn record_context_window(&mut self, obj: &Map<String, Value>) {
        if let Some(window) = extract_u64_field(
            obj,
            &[
                "model_context_window",
                "modelContextWindow",
                "context_window",
                "contextWindow",
            ],
        )
        .filter(|value| *value > 0)
        {
            self.observed_context_window = Some(window);
        }
    }

    pub(in crate::parser) fn set_model_if_absent(&mut self, candidate: Option<String>) {
        if self.observed_model_id.is_none() {
            self.set_model(candidate);
        }
    }

    pub(in crate::parser) fn set_model(&mut self, candidate: Option<String>) {
        if let Some(raw) = candidate {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                self.observed_model_id =
                    Some(truncate_prefix_chars(trimmed, MAX_OBSERVED_MODEL_CHARS));
            }
        }
    }

    pub(in crate::parser) fn record_tool_call(&mut self, dedup_key: Option<&str>) {
        if let Some(key) = dedup_key
            && !key.is_empty()
            && !self.seen_tool_keys.insert(key.to_owned())
        {
            return;
        }
        self.tool_call_count = self.tool_call_count.saturating_add(1);
    }

    pub(in crate::parser) fn record_explicit_tool_count(&mut self, count: Option<u64>) {
        if let Some(value) = count {
            self.explicit_tool_call_count =
                Some(self.explicit_tool_call_count.unwrap_or(0).max(value));
        }
    }

    pub(in crate::parser) fn set_cost(&mut self, cost: Option<f64>) {
        if let Some(value) = cost
            && value.is_finite()
            && value >= 0.0
        {
            self.total_cost_usd = Some(value);
        }
    }

    pub(in crate::parser) fn fold_codex_event(
        &mut self,
        event: &Map<String, Value>,
        event_type: &str,
    ) {
        self.set_model(
            crate::parser::string_field(event, &["model", "model_id"]).or_else(|| {
                event
                    .get("response")
                    .and_then(Value::as_object)
                    .and_then(|r| crate::parser::string_field(r, &["model", "model_id"]))
            }),
        );
        if let Some(item) = event.get("item").and_then(Value::as_object) {
            self.set_model_if_absent(crate::parser::string_field(item, &["model", "model_id"]));
            if event_type == "item.completed"
                && let Some(item_type) = item.get("type").and_then(Value::as_str)
                && !matches!(item_type, "agent_message" | "reasoning")
            {
                let item_id = item.get("id").and_then(Value::as_str);
                self.record_tool_call(item_id);
            }
        }
        if event_type == "turn.completed" {
            if let Some(usage) = event.get("usage").and_then(Value::as_object) {
                let parsed = parse_usage_object(usage);
                if !parsed.is_empty() {
                    self.accumulated_tokens.accumulate(&parsed);
                }
                self.set_cost(extract_cost_usd(usage));
            }
            self.set_cost(extract_cost_usd(event));
        }
    }

    pub(in crate::parser) fn fold_agy_event(
        &mut self,
        event: &Map<String, Value>,
        event_type: &str,
        step_update: &Map<String, Value>,
        result_obj: &Map<String, Value>,
    ) {
        if event_type == "init" {
            let init_obj = event
                .get("init")
                .and_then(Value::as_object)
                .unwrap_or(event);
            self.set_model_if_absent(
                crate::parser::string_field(init_obj, &["model", "model_id"])
                    .or_else(|| crate::parser::string_field(event, &["model", "model_id"])),
            );
            self.record_context_window(init_obj);
            self.record_context_window(event);
        }
        if event_type == "step_update" {
            self.set_model_if_absent(crate::parser::string_field(
                step_update,
                &["model", "model_id"],
            ));
            self.record_context_window(step_update);
            if let Some(idx) = step_update.get("step_index").and_then(Value::as_i64) {
                self.last_step_index = Some(idx);
            }
            let step_type = step_update.get("step_type").and_then(Value::as_str);
            let has_tool = step_type == Some("tool")
                || step_update
                    .get("tool_name")
                    .and_then(Value::as_str)
                    .is_some();
            if has_tool {
                let dedup = step_update
                    .get("step_index")
                    .and_then(Value::as_i64)
                    .map(|idx| format!("agy-step:{idx}"));
                self.record_tool_call(dedup.as_deref());
            }
            if let Some(usage) = find_usage_object(step_update) {
                self.record_context_window(usage);
                let parsed = parse_usage_object(usage);
                if !parsed.is_empty() {
                    if let Some(step_total) = parsed.effective_total() {
                        self.last_step_total_tokens = Some(step_total);
                    }
                    self.accumulated_tokens.accumulate(&parsed);
                }
            }
        }
        if event_type == "result" {
            self.set_model(
                crate::parser::string_field(result_obj, &["model", "model_id"])
                    .or_else(|| crate::parser::string_field(event, &["model", "model_id"])),
            );
            self.record_context_window(result_obj);
            self.record_context_window(event);
            if let Some(num_turns) = extract_u64_field(result_obj, &["num_turns", "numTurns"])
                .or_else(|| extract_u64_field(event, &["num_turns", "numTurns"]))
            {
                self.result_num_turns = Some(num_turns);
            }
            if let Some(usage) = find_usage_object(result_obj).or_else(|| find_usage_object(event))
            {
                self.record_context_window(usage);
                let parsed = parse_usage_object(usage);
                if !parsed.is_empty() {
                    if let Some(result_total) = parsed.effective_total() {
                        self.result_total_tokens = Some(result_total);
                    }
                    self.authoritative_tokens = Some(parsed);
                }
                self.set_cost(extract_cost_usd(usage));
                self.record_explicit_tool_count(extract_u64_field(
                    usage,
                    &["tool_calls", "tool_call_count", "toolCalls"],
                ));
            }
            self.set_cost(extract_cost_usd(result_obj).or_else(|| extract_cost_usd(event)));
            self.record_explicit_tool_count(
                extract_u64_field(result_obj, &["tool_calls", "tool_call_count", "toolCalls"])
                    .or_else(|| {
                        result_obj
                            .get("stats")
                            .and_then(Value::as_object)
                            .and_then(|s| {
                                extract_u64_field(
                                    s,
                                    &["tool_calls", "tool_call_count", "toolCalls"],
                                )
                            })
                    }),
            );
        }
    }

    pub(in crate::parser) fn fold_claude_event(
        &mut self,
        event: &Map<String, Value>,
        event_type: &str,
    ) {
        match event_type {
            "system" => {
                self.set_model_if_absent(crate::parser::string_field(
                    event,
                    &["model", "model_id"],
                ));
            }
            "assistant" => {
                if let Some(message) = event.get("message").and_then(Value::as_object) {
                    self.set_model(crate::parser::string_field(message, &["model"]));
                    let msg_id = message.get("id").and_then(Value::as_str);
                    let fresh_msg =
                        msg_id.is_none_or(|id| self.seen_message_ids.insert(id.to_owned()));
                    if fresh_msg
                        && let Some(usage) = message.get("usage").and_then(Value::as_object)
                    {
                        let parsed = parse_usage_object(usage);
                        if !parsed.is_empty() {
                            self.accumulated_tokens.accumulate(&parsed);
                        }
                    }
                    if let Some(blocks) = message.get("content").and_then(Value::as_array) {
                        for block in blocks.iter().filter_map(Value::as_object) {
                            if block.get("type").and_then(Value::as_str) == Some("tool_use") {
                                let id = block.get("id").and_then(Value::as_str);
                                self.record_tool_call(id);
                            }
                        }
                    }
                }
            }
            "result" => {
                self.set_cost(extract_cost_usd(event));
                if let Some(usage) = event.get("usage").and_then(Value::as_object) {
                    let parsed = parse_usage_object(usage);
                    if !parsed.is_empty() {
                        self.authoritative_tokens = Some(parsed);
                    }
                }
                if let Some(model_usage) = event.get("modelUsage").and_then(Value::as_object) {
                    let mut summed = TokenTotals::default();
                    let mut summed_cost: f64 = 0.0;
                    let mut saw_cost = false;
                    for (model_name, entry) in model_usage {
                        self.set_model_if_absent(Some(model_name.clone()));
                        if let Some(obj) = entry.as_object() {
                            let parsed = parse_usage_object(obj);
                            if !parsed.is_empty() {
                                summed.accumulate(&parsed);
                            }
                            if let Some(cost) = extract_cost_usd(obj) {
                                summed_cost += cost;
                                saw_cost = true;
                            }
                        }
                    }
                    if !summed.is_empty() {
                        match self.authoritative_tokens.as_mut() {
                            Some(existing) => existing.fill_missing_from(&summed),
                            None => self.authoritative_tokens = Some(summed),
                        }
                    }
                    if self.total_cost_usd.is_none() && saw_cost {
                        self.set_cost(Some(summed_cost));
                    }
                }
            }
            _ => {}
        }
    }

    pub(in crate::parser) fn finish(self) -> Option<CliExecutionUsageReceipt> {
        self.finish_with_context_usage(None)
    }

    pub(in crate::parser) fn finish_for_agy(
        self,
        conversation_id: Option<&str>,
        observed_at_ms: u64,
    ) -> Option<CliExecutionUsageReceipt> {
        let thread_id = conversation_id.map(str::trim).filter(|id| !id.is_empty());
        let last_total_tokens = self
            .last_step_total_tokens
            .or(self.result_total_tokens)
            .filter(|total| *total > 0);
        let model_context_window = resolve_agy_context_window(
            self.observed_context_window,
            self.observed_model_id.as_deref(),
        )
        .filter(|window| *window > 0);
        let context_usage = match (thread_id, last_total_tokens, model_context_window) {
            (Some(tid), Some(total), Some(window)) if observed_at_ms > 0 && total <= window => {
                let turn_id = if let Some(idx) = self.last_step_index {
                    format!("agy-step-{idx}")
                } else if let Some(turns) = self.result_num_turns {
                    format!("agy-turn-{turns}")
                } else {
                    "agy-turn-result".to_owned()
                };
                Some(CodexContextUsage {
                    thread_id: tid.to_owned(),
                    turn_id,
                    last_total_tokens: total,
                    model_context_window: window,
                    observed_at_ms,
                })
            }
            _ => None,
        };
        self.finish_with_context_usage(context_usage)
    }

    fn finish_with_context_usage(
        self,
        context_usage: Option<CodexContextUsage>,
    ) -> Option<CliExecutionUsageReceipt> {
        let mut tokens = self.authoritative_tokens.unwrap_or_default();
        if !self.accumulated_tokens.is_empty() {
            tokens.fill_missing_from(&self.accumulated_tokens);
        }
        let tool_call_count = self
            .tool_call_count
            .max(self.explicit_tool_call_count.unwrap_or(0));
        let receipt = CliExecutionUsageReceipt {
            observed_model_id: self.observed_model_id,
            input_tokens: tokens.input,
            cached_input_tokens: tokens.cached_input,
            output_tokens: tokens.output,
            reasoning_tokens: tokens.reasoning,
            tool_call_count,
            total_cost_usd: self.total_cost_usd,
            codex_quota_update: None,
            context_usage,
        };
        (!receipt.is_empty()).then_some(receipt)
    }
}

fn resolve_agy_context_window(
    observed_window: Option<u64>,
    observed_model_id: Option<&str>,
) -> Option<u64> {
    if let Some(window) = observed_window.filter(|value| *value > 0) {
        return Some(window);
    }
    let normalized = crate::command::normalize_agy_model_id_with_policy(observed_model_id?, None)
        .to_ascii_lowercase();
    (normalized.starts_with("gemini-4-")
        || normalized.starts_with("gemini-helium")
        || normalized.starts_with("gemini-pro-orchestrator"))
    .then_some(1_000_000)
}

fn find_usage_object(obj: &Map<String, Value>) -> Option<&Map<String, Value>> {
    for key in ["usage", "token_usage", "tokenUsage", "stats"] {
        if let Some(map) = obj.get(key).and_then(Value::as_object) {
            return Some(map.get("usage").and_then(Value::as_object).unwrap_or(map));
        }
    }
    None
}

fn parse_usage_object(usage: &Map<String, Value>) -> TokenTotals {
    let input = extract_u64_field(
        usage,
        &[
            "input_tokens",
            "inputTokens",
            "prompt_tokens",
            "promptTokens",
            "promptTokenCount",
        ],
    );
    let cached_input = extract_u64_field(
        usage,
        &[
            "cached_input_tokens",
            "cachedInputTokens",
            "cache_read_input_tokens",
            "cacheReadInputTokens",
            "cache_read_tokens",
            "cacheReadTokens",
            "cached_tokens",
            "cachedTokens",
            "cachedContentTokenCount",
        ],
    )
    .or_else(|| {
        usage
            .get("input_tokens_details")
            .or_else(|| usage.get("prompt_tokens_details"))
            .and_then(Value::as_object)
            .and_then(|d| extract_u64_field(d, &["cached_tokens", "cachedTokens"]))
    });
    let output = extract_u64_field(
        usage,
        &[
            "output_tokens",
            "outputTokens",
            "completion_tokens",
            "completionTokens",
            "candidatesTokenCount",
        ],
    );
    let reasoning = extract_u64_field(
        usage,
        &[
            "reasoning_tokens",
            "reasoningTokens",
            "reasoning_output_tokens",
            "thoughts_tokens",
            "thoughtsTokenCount",
            "thinking_tokens",
            "thinkingTokens",
        ],
    )
    .or_else(|| {
        usage
            .get("output_tokens_details")
            .or_else(|| usage.get("completion_tokens_details"))
            .and_then(Value::as_object)
            .and_then(|d| {
                extract_u64_field(
                    d,
                    &["reasoning_tokens", "reasoningTokens", "thoughts_tokens"],
                )
            })
    });
    let total = extract_u64_field(usage, &["total_tokens", "totalTokens", "totalTokenCount"]);

    TokenTotals {
        input,
        cached_input,
        output,
        reasoning,
        total,
    }
}

fn extract_u64_field(obj: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|key| obj.get(*key).and_then(Value::as_u64))
}

fn extract_cost_usd(obj: &Map<String, Value>) -> Option<f64> {
    ["total_cost_usd", "cost_usd", "totalCostUsd", "costUSD"]
        .iter()
        .find_map(|key| {
            obj.get(*key)
                .and_then(Value::as_f64)
                .filter(|value| value.is_finite() && *value >= 0.0)
        })
}
