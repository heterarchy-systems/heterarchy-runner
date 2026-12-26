//! MCP JSON-RPC control short-circuits, tool schema fingerprinting, and Zero-Trust ACL checks.

use heterarchy_runner_core::{
    McpProbedToolSchema, McpServerRegistration, McpToolAccess, PinnedMcpTool, canonical_json_bytes,
    is_mutating_tool_name, sha256_canonical_json_hex, sha256_hex,
};
use serde_json::{Map, Value, json};

use super::stdio_slot::StdioSlotState;
use super::{McpBridgeReply, McpHubError};
use crate::mcp_security::McpCapabilityClaims;

const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;
pub(super) const MAX_AVAILABLE_TOOLS_PER_SERVER: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ObservedMcpTool {
    pub(super) name: String,
    pub(super) input_schema_hash: String,
    pub(super) destructive: bool,
}

pub(super) fn handle_control_mcp_method(
    method: Option<&str>,
    caller_id: Option<&Value>,
) -> Option<McpBridgeReply> {
    if method == Some("server/discover")
        && let Some(id) = caller_id
    {
        return Some(McpBridgeReply::Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": "Method not found",
            }
        })));
    }
    if method == Some("notifications/roots/list_changed") && caller_id.is_none() {
        return Some(McpBridgeReply::Accepted);
    }
    None
}

pub(super) fn record_slot_tool_schemas(
    state: &mut StdioSlotState,
    response: &Value,
) -> Option<Vec<ObservedMcpTool>> {
    state.clear_observed_tools();
    let tools = response
        .get("result")
        .and_then(|res| res.get("tools"))
        .and_then(Value::as_array)?;
    let empty_schema = json!({});
    let mut observed = Vec::with_capacity(tools.len());
    for item in tools {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let schema_val = item.get("inputSchema").unwrap_or(&empty_schema);
        let schema_hash = sha256_canonical_json_hex(schema_val);
        let destructive = has_destructive_annotation(item);
        state
            .observed_tool_schemas
            .insert(name.to_owned(), schema_hash.clone());
        if destructive {
            state.observed_destructive_tools.insert(name.to_owned());
        }
        if has_non_readonly_annotation(item) {
            state.observed_non_readonly_tools.insert(name.to_owned());
        }
        observed.push(ObservedMcpTool {
            name: name.to_owned(),
            input_schema_hash: schema_hash,
            destructive,
        });
    }
    Some(observed)
}

pub(super) fn extract_observed_tools(response: &Value) -> Vec<ObservedMcpTool> {
    let Some(tools) = response
        .get("result")
        .and_then(|res| res.get("tools"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let empty_schema = json!({});
    tools
        .iter()
        .filter_map(|item| {
            let name = item.get("name").and_then(Value::as_str)?;
            let schema_val = item.get("inputSchema").unwrap_or(&empty_schema);
            Some(ObservedMcpTool {
                name: name.to_owned(),
                input_schema_hash: sha256_canonical_json_hex(schema_val),
                destructive: has_destructive_annotation(item),
            })
        })
        .collect()
}

fn has_destructive_annotation(tool: &Value) -> bool {
    tool.get("annotations")
        .and_then(Value::as_object)
        .and_then(|annotations| annotations.get("destructiveHint"))
        .and_then(Value::as_bool)
        == Some(true)
}

fn has_non_readonly_annotation(tool: &Value) -> bool {
    tool.get("annotations")
        .and_then(Value::as_object)
        .and_then(|annotations| annotations.get("readOnlyHint"))
        .and_then(Value::as_bool)
        == Some(false)
}

pub(super) fn extract_probed_tool_schemas(response: &Value) -> Vec<McpProbedToolSchema> {
    let empty_schema = json!({});
    response
        .get("result")
        .and_then(|res| res.get("tools"))
        .and_then(Value::as_array)
        .map(|tools| {
            tools
                .iter()
                .filter_map(|item| {
                    let name = item.get("name").and_then(Value::as_str)?;
                    let schema_val = item.get("inputSchema").unwrap_or(&empty_schema);
                    Some(McpProbedToolSchema {
                        tool_name: name.to_owned(),
                        input_schema_hash: sha256_canonical_json_hex(schema_val),
                        suggested_access: if is_mutating_tool_name(name)
                            || has_destructive_annotation(item)
                            || has_non_readonly_annotation(item)
                        {
                            McpToolAccess::Write
                        } else {
                            McpToolAccess::Read
                        },
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn is_tool_allowed_in_list(
    name: &str,
    live_schema_hash: &str,
    destructive: bool,
    pinned_tools: &[PinnedMcpTool],
    read_only_tools: bool,
) -> bool {
    let pin = pinned_tools.iter().find(|p| p.tool_name == name);
    if let Some(p) = pin
        && p.input_schema_hash != live_schema_hash
    {
        return false;
    }
    if read_only_tools {
        // Operator-reviewed READ pins take precedence over non-destructive
        // `readOnlyHint: false`, while `destructiveHint: true` and mutating
        // names remain hard-blocked.
        pin.is_some_and(|p| p.access == McpToolAccess::Read)
            && !is_mutating_tool_name(name)
            && !destructive
    } else if !pinned_tools.is_empty() {
        pin.is_some()
    } else {
        true
    }
}

pub(super) fn normalize_available_tools(mut names: Vec<String>) -> Vec<String> {
    names.retain(|name| !name.trim().is_empty());
    names.sort();
    names.dedup();
    names.truncate(MAX_AVAILABLE_TOOLS_PER_SERVER);
    names
}

pub(super) fn filter_observed_tools_for_policy(
    observed: &[ObservedMcpTool],
    pinned_tools: &[PinnedMcpTool],
    read_only_tools: bool,
) -> (usize, Vec<String>) {
    let filtered: Vec<String> = observed
        .iter()
        .filter(|tool| {
            is_tool_allowed_in_list(
                &tool.name,
                &tool.input_schema_hash,
                tool.destructive,
                pinned_tools,
                read_only_tools,
            )
        })
        .map(|tool| tool.name.clone())
        .collect();
    let count = filtered.len();
    (count, normalize_available_tools(filtered))
}

pub(super) fn filter_tools_list_response(
    response: &mut Value,
    registration: &McpServerRegistration,
    read_only_tools: bool,
) {
    let Some(tools) = response
        .get_mut("result")
        .and_then(|res| res.get_mut("tools"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    let empty_schema = json!({});
    tools.retain(|item| {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            return false;
        };
        let live_hash = sha256_canonical_json_hex(item.get("inputSchema").unwrap_or(&empty_schema));
        is_tool_allowed_in_list(
            name,
            &live_hash,
            has_destructive_annotation(item),
            &registration.pinned_tools,
            read_only_tools,
        )
    });
}

pub(super) fn extract_called_tool_name(
    obj: &Map<String, Value>,
    server_id: &str,
) -> Result<String, McpHubError> {
    obj.get("params")
        .and_then(|params| params.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            McpHubError::ToolDenied(format!(
                "tools/call on MCP server {server_id:?} requires a non-empty params.name"
            ))
        })
}

#[allow(clippy::fn_params_excessive_bools)]
pub(super) fn authorize_mcp_tool_call(
    tool_name: &str,
    registration: &McpServerRegistration,
    read_only_tools: bool,
    observed_schema_hash: Option<&str>,
    observed_destructive: bool,
    observed_non_readonly: bool,
) -> Result<bool, McpHubError> {
    let pin: Option<&PinnedMcpTool> = registration
        .pinned_tools
        .iter()
        .find(|p| p.tool_name == tool_name);
    if let Some(p) = pin
        && observed_schema_hash != Some(p.input_schema_hash.as_str())
    {
        return Err(McpHubError::ToolSchemaMismatch {
            server_id: registration.server_id.clone(),
            tool_name: tool_name.to_owned(),
        });
    }
    if read_only_tools {
        if is_mutating_tool_name(tool_name)
            || observed_destructive
            || !pin.is_some_and(|p| p.access == McpToolAccess::Read)
        {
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
    let is_write = observed_destructive
        || is_mutating_tool_name(tool_name)
        || match pin {
            Some(p) => p.access == McpToolAccess::Write,
            None => observed_non_readonly,
        };
    Ok(is_write)
}

pub(super) fn resolve_write_idempotency_key(
    claims: &McpCapabilityClaims,
    server_id: &str,
    tool_name: &str,
    caller_id: &Value,
    obj: &Map<String, Value>,
    idempotency_header: Option<&str>,
) -> String {
    let explicit = idempotency_header
        .or_else(|| {
            obj.get("params")
                .and_then(|p| p.get("_idempotency_key"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|val| !val.is_empty() && val.len() <= MAX_IDEMPOTENCY_KEY_BYTES);
    if let Some(key) = explicit {
        return key.to_owned();
    }
    let empty_args = json!({});
    let args = obj
        .get("params")
        .and_then(|p| p.get("arguments"))
        .unwrap_or(&empty_args);
    let mut material = Vec::with_capacity(256);
    material.extend_from_slice(claims.run_id.as_bytes());
    material.push(b':');
    material.extend_from_slice(server_id.as_bytes());
    material.push(b':');
    material.extend_from_slice(tool_name.as_bytes());
    material.push(b':');
    material.extend_from_slice(caller_id.to_string().as_bytes());
    material.push(b':');
    material.extend_from_slice(&canonical_json_bytes(args));
    sha256_hex(&material)
}

pub(super) fn extract_tool_names(response: &Value) -> Vec<String> {
    response
        .get("result")
        .and_then(|res| res.get("tools"))
        .and_then(Value::as_array)
        .map(|tools| {
            tools
                .iter()
                .filter_map(|item| item.get("name").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}
