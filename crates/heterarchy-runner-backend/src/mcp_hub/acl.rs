//! MCP JSON-RPC control short-circuits, tool schema fingerprinting, and Zero-Trust ACL checks.

use std::sync::Arc;

use heterarchy_runner_core::{
    McpProbedToolSchema, McpServerRegistration, McpToolAccess, PinnedMcpTool, canonical_json_bytes,
    is_mutating_tool_name, sha256_canonical_json_hex, sha256_hex,
};
use serde_json::{Map, Value, json};

use super::{McpBridgeReply, McpHubError};

const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;
pub(super) const MAX_AVAILABLE_TOOLS_PER_SERVER: usize = 64;

/// One named entry of a live `tools/list` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ObservedMcpTool {
    pub(super) name: String,
    pub(super) input_schema_hash: String,
    /// `destructiveHint: true`.
    pub(super) destructive: bool,
    /// `readOnlyHint: false`.
    pub(super) non_readonly: bool,
}

impl ObservedMcpTool {
    pub(super) fn probed_schema(&self) -> McpProbedToolSchema {
        let writes = is_mutating_tool_name(&self.name) || self.destructive || self.non_readonly;
        McpProbedToolSchema {
            tool_name: self.name.clone(),
            input_schema_hash: self.input_schema_hash.clone(),
            suggested_access: if writes {
                McpToolAccess::Write
            } else {
                McpToolAccess::Read
            },
        }
    }

    fn is_listed_for(&self, pinned_tools: &[PinnedMcpTool], read_only_tools: bool) -> bool {
        let pin = pinned_tools.iter().find(|pin| pin.tool_name == self.name);
        if pin.is_some_and(|pin| pin.input_schema_hash != self.input_schema_hash) {
            return false;
        }
        if read_only_tools {
            // An operator-reviewed READ pin outranks `readOnlyHint: false`, never a destructive
            // hint or a mutating name.
            pin.is_some_and(|pin| pin.access == McpToolAccess::Read)
                && !is_mutating_tool_name(&self.name)
                && !self.destructive
        } else {
            pinned_tools.is_empty() || pin.is_some()
        }
    }
}

/// Answer or absorb non-standard agy methods that strict stdio servers would choke on.
pub(super) fn handle_control_mcp_method(
    method: Option<&str>,
    caller_id: Option<&Value>,
) -> Option<McpBridgeReply> {
    match (method, caller_id) {
        (Some("server/discover"), Some(id)) => Some(McpBridgeReply::Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": "Method not found",
            }
        }))),
        (Some("notifications/roots/list_changed"), None) => Some(McpBridgeReply::Accepted),
        _ => None,
    }
}

/// Fingerprint every named tool of a `tools/list` response, in response order.
pub(super) fn observe_tools(response: &Value) -> Arc<[ObservedMcpTool]> {
    let empty_schema = json!({});
    let hint = |tool: &Value, name: &str| {
        tool.get("annotations")
            .and_then(|annotations| annotations.get(name))
            .and_then(Value::as_bool)
    };
    response["result"]["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|tool| {
            Some(ObservedMcpTool {
                name: tool.get("name")?.as_str()?.to_owned(),
                input_schema_hash: sha256_canonical_json_hex(
                    tool.get("inputSchema").unwrap_or(&empty_schema),
                ),
                destructive: hint(tool, "destructiveHint") == Some(true),
                non_readonly: hint(tool, "readOnlyHint") == Some(false),
            })
        })
        .collect()
}

/// Count the tools the policy exposes and list their sorted, deduplicated, bounded names.
pub(super) fn filter_observed_tools_for_policy(
    observed: &[ObservedMcpTool],
    pinned_tools: &[PinnedMcpTool],
    read_only_tools: bool,
) -> (usize, Vec<String>) {
    let mut names: Vec<String> = observed
        .iter()
        .filter(|tool| tool.is_listed_for(pinned_tools, read_only_tools))
        .map(|tool| tool.name.clone())
        .collect();
    let count = names.len();
    names.retain(|name| !name.trim().is_empty());
    names.sort();
    names.dedup();
    names.truncate(MAX_AVAILABLE_TOOLS_PER_SERVER);
    (count, names)
}

/// Remove unnamed and policy-hidden tools from the response `observed` was built from.
pub(super) fn filter_tools_list_response(
    response: &mut Value,
    observed: &[ObservedMcpTool],
    pinned_tools: &[PinnedMcpTool],
    read_only_tools: bool,
) {
    let Some(tools) = response
        .get_mut("result")
        .and_then(|result| result.get_mut("tools"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    let mut observed = observed.iter();
    tools.retain(|tool| {
        tool.get("name").is_some_and(Value::is_string)
            && observed
                .next()
                .is_some_and(|tool| tool.is_listed_for(pinned_tools, read_only_tools))
    });
}

/// Return the trimmed tool name of a `tools/call` request, if it names one.
pub(crate) fn called_tool_name(request: &Value) -> Option<&str> {
    if request.get("method").and_then(Value::as_str) != Some("tools/call") {
        return None;
    }
    let name = request.get("params")?.get("name")?.as_str()?.trim();
    (!name.is_empty()).then_some(name)
}

/// Authorize one `tools/call` and report whether it must run as a fenced write.
pub(super) fn authorize_mcp_tool_call(
    tool_name: &str,
    registration: &McpServerRegistration,
    read_only_tools: bool,
    observed: &[ObservedMcpTool],
) -> Result<bool, McpHubError> {
    // A server may list one name twice, so any unsafe hint counts and the last schema wins.
    let mut schema_hash = None;
    let (mut destructive, mut non_readonly) = (false, false);
    for tool in observed.iter().filter(|tool| tool.name == tool_name) {
        schema_hash = Some(tool.input_schema_hash.as_str());
        destructive |= tool.destructive;
        non_readonly |= tool.non_readonly;
    }
    let pin = registration
        .pinned_tools
        .iter()
        .find(|pin| pin.tool_name == tool_name);
    if pin.is_some_and(|pin| schema_hash != Some(pin.input_schema_hash.as_str())) {
        return Err(McpHubError::ToolSchemaMismatch {
            server_id: registration.server_id.clone(),
            tool_name: tool_name.to_owned(),
        });
    }
    let unsafe_call = destructive || is_mutating_tool_name(tool_name);
    if read_only_tools {
        if unsafe_call || pin.is_none_or(|pin| pin.access != McpToolAccess::Read) {
            return Err(McpHubError::ToolDenied(format!(
                "read-only capability denied tool {tool_name:?} on MCP server {:?}",
                registration.server_id
            )));
        }
        return Ok(false);
    }
    if !registration.pinned_tools.is_empty() && pin.is_none() {
        return Err(McpHubError::ToolDenied(format!(
            "unpinned tool {tool_name:?} denied on MCP server {:?}",
            registration.server_id
        )));
    }
    Ok(unsafe_call || pin.map_or(non_readonly, |pin| pin.access == McpToolAccess::Write))
}

/// Use the caller's idempotency key, or derive one from the exact call within its run.
pub(super) fn resolve_write_idempotency_key(
    run_id: &str,
    server_id: &str,
    tool_name: &str,
    caller_id: &Value,
    request: &Map<String, Value>,
    idempotency_header: Option<&str>,
) -> String {
    let params = request.get("params");
    let explicit = idempotency_header
        .or_else(|| params?.get("_idempotency_key")?.as_str())
        .map(str::trim)
        .filter(|key| !key.is_empty() && key.len() <= MAX_IDEMPOTENCY_KEY_BYTES);
    if let Some(key) = explicit {
        return key.to_owned();
    }
    let no_arguments = json!({});
    let arguments = params
        .and_then(|params| params.get("arguments"))
        .unwrap_or(&no_arguments);
    let mut material = format!("{run_id}:{server_id}:{tool_name}:{caller_id}:").into_bytes();
    material.extend_from_slice(&canonical_json_bytes(arguments));
    sha256_hex(&material)
}
