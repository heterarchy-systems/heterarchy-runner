//! MCP registrations, stdio server mocks and authorized bridge turns.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::http::{Method, StatusCode};
use heterarchy_runner_backend::McpCapabilityClaims;
use heterarchy_runner_core::{
    CapabilityScope, DriverEpoch, McpTurnActivationState, McpTurnAuthorizationContext,
    compute_mcp_tool_acl_digest,
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    TestError, TestResult, TestServer, assert_error_envelope, bearer_header,
    http_json_with_headers, scripts,
};

/// `(tool_name, input_schema_hash, access)`
pub type Pin<'a> = (&'a str, &'a str, &'a str);

pub fn stdio_server(id: &str, command: &Path, access_class: &str, pins: &[Pin<'_>]) -> Value {
    let pins: Vec<Value> = pins
        .iter()
        .map(|(tool, hash, access)| {
            json!({"tool_name": tool, "input_schema_hash": hash, "access": access})
        })
        .collect();
    json!({
        "server_id": id, "transport": "stdio", "command": command, "args": [],
        "access_class": access_class, "enabled": true, "pinned_tools": pins
    })
}

pub fn http_server(id: &str, url: &str, access_class: &str) -> Value {
    json!({
        "server_id": id, "transport": "streamable_http", "url": url,
        "access_class": access_class, "enabled": true
    })
}

pub fn tools_list() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
}

pub fn tool_call(name: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name}})
}

pub fn write_mcp_server(
    dir: &Path,
    name: &str,
    tools_json: &str,
    call_result_json: &str,
) -> TestResult<PathBuf> {
    scripts::write_executable(
        dir,
        name,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([^,}}]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"mock","version":"1.0"}}}}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"tools":{tools_json}}}}}\n' "$id"
      ;;
    *'"method":"tools/call"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{call_result_json}}}\n' "$id"
      ;;
  esac
done
"#
        ),
    )
}

/// Logs one line per `initialize` to `$1`; tool calls return the child pid and its secret.
pub fn write_counting_mcp_server(dir: &Path) -> TestResult<PathBuf> {
    scripts::write_executable(
        dir,
        "mock-counting-mcp",
        r#"#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf 'init\n' >> "$1"
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"mock","version":"1.0"}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"read_doc"},{"name":"search_notes"}]}}\n' "$id"
      ;;
    *'"method":"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"pid":%d,"secret":"%s"}}\n' "$id" "$$" "${MCP_SECRET_TOKEN:-missing}"
      ;;
  esac
done
"#,
    )
}

pub fn interactive_scope(driver_epoch: i64) -> TestResult<CapabilityScope> {
    Ok(CapabilityScope::Interactive {
        workspace_id: None,
        driver_epoch: Some(DriverEpoch::try_from(driver_epoch)?),
    })
}

/// A signed capability bound to a live turn; dropping it revokes the turn.
pub struct McpTurn {
    addr: SocketAddr,
    pub token: String,
    bearer: String,
    _activation: Arc<McpTurnActivationState>,
}

impl McpTurn {
    pub fn activate(
        server: &TestServer,
        run_id: &str,
        scope: CapabilityScope,
        read_only_tools: bool,
        server_id: &str,
    ) -> TestResult<Self> {
        let servers = server.state.cli_config()?.mcp_servers;
        let registration = servers
            .iter()
            .find(|registration| registration.server_id == server_id)
            .ok_or("test MCP turn references an unregistered server")?;
        let server_ids = vec![server_id.to_owned()];
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let claims = McpCapabilityClaims {
            run_id: run_id.to_owned(),
            scope,
            role: if read_only_tools {
                "researcher"
            } else {
                "worker"
            }
            .to_owned(),
            read_only_tools,
            tool_acl_digest: compute_mcp_tool_acl_digest(&servers, &server_ids, read_only_tools),
            server_ids,
            exp: now + 300,
            nonce: Uuid::now_v7().to_string(),
        };
        let hub = server.state.mcp_hub();
        let token = hub.issue_capability_token(&claims)?;
        let bearer = format!("Bearer {token}");
        let context = McpTurnAuthorizationContext {
            run_id: claims.run_id,
            scope: claims.scope,
            role: claims.role,
            read_only_tools,
            server_ids: claims.server_ids,
            tool_acl_digest: claims.tool_acl_digest,
            server_config_fingerprints: vec![(
                server_id.to_owned(),
                registration.config_fingerprint(),
            )],
            expires_at_epoch_sec: claims.exp,
            nonce: claims.nonce.clone(),
        };
        let activation = Arc::new(McpTurnActivationState::new());
        if !hub.bind_active_turn(claims.nonce, context, Arc::clone(&activation))
            || !activation.activate()
        {
            return Err("test MCP turn could not be activated".into());
        }
        Ok(Self {
            addr: server.addr,
            token,
            bearer,
            _activation: activation,
        })
    }

    pub async fn post(
        &self,
        server_id: &str,
        extra_headers: &[(&str, &str)],
        payload: &Value,
    ) -> TestResult<(StatusCode, Bytes)> {
        let mut headers = vec![bearer_header(&self.bearer)];
        headers.extend_from_slice(extra_headers);
        http_json_with_headers(
            self.addr,
            Method::POST,
            &format!("/v1/mcp/bridge/{server_id}"),
            &headers,
            Some(payload),
        )
        .await
    }

    pub async fn post_ok(&self, server_id: &str, payload: &Value) -> TestResult<Value> {
        let (status, bytes) = self.post(server_id, &[], payload).await?;
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub async fn assert_refused(
        &self,
        server_id: &str,
        extra_headers: &[(&str, &str)],
        payload: &Value,
        status: StatusCode,
        code: &str,
    ) -> TestResult {
        let (actual, bytes) = self.post(server_id, extra_headers, payload).await?;
        assert_error_envelope(actual, &bytes, status, code)?;
        Ok(())
    }

    /// Names in the ACL-filtered `tools/list` reply.
    pub async fn visible_tools(&self, server_id: &str) -> TestResult<Vec<String>> {
        let reply = self.post_ok(server_id, &tools_list()).await?;
        let tools = reply["result"]["tools"]
            .as_array()
            .ok_or("missing tools array")?;
        tools
            .iter()
            .map(|tool| Ok::<_, TestError>(tool["name"].as_str().ok_or("unnamed tool")?.to_owned()))
            .collect()
    }
}
