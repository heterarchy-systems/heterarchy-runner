//! Focused boundary integration tests for:
//! 1. P0 DAG write-intent internal auth (`WriteIntentLedgerWire`, Bearer auth, zero child secret exposure)
//! 2. Fail-fast `400 INVALID_WRITE_INTENT_CONTEXT` admission before process spawn or slot acquisition
//! 3. RC-2 operator `READ` pin precedence over non-destructive `readOnlyHint: false`
//! 4. Live SSE `started.mounted_mcp_servers`, `mcp_bridge` events, and `final.mcp_receipt`
//! 5. P1 fail-closed HTTP boundaries (`/healthz` state mode, `INVALID_EXCLUDED_BUILD_ROOT`, `INVALID_LAST_EVENT_ID`)

mod support;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use heterarchy_runner_core::{
    CapabilityScope, CliActionKind, CliLiveEvent, DriverEpoch, ExecutionStatus, HealthResponse,
    McpServerProbeResponse, ProtectedRunOutcome, RuntimeStateModeKind, TempIsolatedCwd,
    sha256_canonical_json_hex,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use uuid::Uuid;

use support::{
    TestError, TestResult, TestServer, assert_error_envelope, collect_sse_stream, http_json,
    http_json_with_headers, issue_and_activate_mcp_turn, open_sse_stream, post_mcp_bridge,
    post_run_json, put_cli_config, write_executable_script, write_mock_acl_mcp_script,
};

#[derive(Debug, Clone)]
struct RecordedWriteIntentRpc {
    path: String,
    authorization: Option<String>,
    body: Value,
}

async fn spawn_mock_orchestration_ledger_server() -> Result<
    (
        SocketAddr,
        Arc<Mutex<Vec<RecordedWriteIntentRpc>>>,
        JoinHandle<()>,
    ),
    TestError,
> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let recorded = Arc::new(Mutex::new(Vec::<RecordedWriteIntentRpc>::new()));
    let recorded_for_task = Arc::clone(&recorded);
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut chunk = [0_u8; 4096];
            let (mut header_end, mut content_len) = (None, 0_usize);
            while let Ok(n) = sock.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    for line in String::from_utf8_lossy(&raw[..pos]).lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
                if header_end.is_some_and(|end| raw.len() >= end + content_len) {
                    break;
                }
            }
            let Some(end) = header_end else { continue };
            let head = String::from_utf8_lossy(&raw[..end - 4]);
            let mut lines = head.lines();
            let path = lines
                .next()
                .and_then(|req_line| req_line.split_whitespace().nth(1))
                .unwrap_or("")
                .to_owned();
            let authorization = lines.find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("authorization")
                    .then(|| v.trim().to_owned())
            });
            let body: Value = serde_json::from_slice(&raw[end..raw.len().min(end + content_len)])
                .unwrap_or(Value::Null);
            let reply_json = if path.ends_with("/begin") {
                let intent_id = body["intent_id"].as_str().unwrap_or("intent-fallback");
                json!({"outcome": "ACCEPTED", "intent_id": intent_id})
            } else {
                json!({"ok": true})
            };
            if let Ok(mut guard) = recorded_for_task.lock() {
                guard.push(RecordedWriteIntentRpc {
                    path,
                    authorization,
                    body,
                });
            }
            let reply_str = reply_json.to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_str}",
                reply_str.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    Ok((addr, recorded, handle))
}

fn write_trader_mcp_script(dir: &Path) -> Result<(PathBuf, String), TestError> {
    let order_schema = json!({"type": "object", "properties": {"qty": {"type": "integer"}}});
    let order_hash = sha256_canonical_json_hex(&order_schema);
    let script = write_mock_acl_mcp_script(
        dir,
        "mock-trader-mcp",
        "trader",
        r#"[{"name":"place_order","inputSchema":{"type":"object","properties":{"qty":{"type":"integer"}}}}]"#,
        r#"{"order_id":"ord-777"}"#,
    )?;
    Ok((script, order_hash))
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn dag_write_intent_ledger_auth_end_to_end_and_zero_child_secret_exposure() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-dag-wi-e2e-")?;
    let (mock_mcp, order_hash) = write_trader_mcp_script(dir.path())?;
    let (orch_addr, recorded_rpcs, orch_task) = spawn_mock_orchestration_ledger_server().await?;
    let env_log = dir.path().join("child-env.txt");
    let fake_codex = write_executable_script(
        dir.path(),
        "fake-codex-mcp-writer",
        &format!(
            r#"#!/bin/sh
env > "{}"
bridge_url=""
for a in "$@"; do
  case "$a" in
    mcp_servers.trader.url=*)
      bridge_url=$(printf '%s' "$a" | sed -E 's/^mcp_servers\.trader\.url="(.*)"$/\1/')
      ;;
  esac
done
/usr/bin/curl -sS -X POST "$bridge_url" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $HETERARCHY_MCP_BRIDGE_TOKEN" \
  -d '{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{}}}}' >/dev/null
call_resp=$(/usr/bin/curl -sS -X POST "$bridge_url" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $HETERARCHY_MCP_BRIDGE_TOKEN" \
  -H "Idempotency-Key: dag-ord-1" \
  -d '{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"place_order","arguments":{{"qty":2}}}}}}')
safe_resp=$(printf '%s' "$call_resp" | tr '"' "'")
printf '{{"type":"item.completed","item":{{"type":"agent_message","text":"call=%s"}}}}\n' "$safe_resp"
printf '{{"type":"turn.completed"}}\n'
"#,
            env_log.display()
        ),
    )?;

    let server = TestServer::start(4, None).await?;
    put_cli_config(
        server.addr,
        &json!({
            "mcp_servers": [{
                "server_id": "trader",
                "transport": "stdio",
                "command": mock_mcp.to_string_lossy(),
                "args": [],
                "access_class": "write_capable",
                "enabled": true,
                "pinned_tools": [{"tool_name": "place_order", "input_schema_hash": order_hash, "access": "WRITE"}]
            }]
        }),
    )
    .await?;

    let (workspace_id, dag_run_id) = (Uuid::now_v7().to_string(), Uuid::now_v7().to_string());
    let internal_token = "orch-internal-secret-per-boot-987654321";

    let (run_st, resp) = post_run_json(
        server.addr,
        json!({
            "run_id": "dag-wi-e2e-1",
            "provider": "codex",
            "binary_override": fake_codex.to_string_lossy(),
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "workspace-write",
            "prompt": "execute order",
            "driver_epoch": 3,
            "env_context": {
                "workspace_id": workspace_id,
                "dag_run_id": dag_run_id,
                "dag_member_id": "worker-1",
                "orchestration_backend_addr": orch_addr.to_string()
            },
            "write_intent_ledger": {
                "orchestration_backend_addr": orch_addr.to_string(),
                "internal_token": internal_token,
                "dag_run_id": dag_run_id,
                "workspace_id": workspace_id
            },
            "mcp_mount_policy": {"server_ids": ["trader"], "require_read_only_mcp": false, "role": "worker"}
        }),
    )
    .await?;
    assert_eq!(run_st, StatusCode::OK);
    assert_eq!(resp.execution_status, ExecutionStatus::Completed);
    assert!(resp.reply.as_deref().is_some_and(|t| t.contains("ord-777")));

    // 1. Child CLI env must NEVER receive HETERARCHY_ORCHESTRATION_BEARER_FILE or internal_token.
    let child_env_dump = fs::read_to_string(&env_log)?;
    assert!(!child_env_dump.contains("HETERARCHY_ORCHESTRATION_BEARER_FILE"));
    assert!(!child_env_dump.contains(internal_token));

    // 2. Orchestration received begin -> Sent -> Confirmed with exact Bearer internal_token.
    let rpcs = recorded_rpcs
        .lock()
        .map_err(|_| "recorded_rpcs lock poisoned")?
        .clone();
    assert_eq!(rpcs.len(), 3, "expected begin + Sent + Confirmed: {rpcs:?}");
    let expected_auth = format!("Bearer {internal_token}");
    for rpc in &rpcs {
        assert_eq!(rpc.authorization.as_deref(), Some(expected_auth.as_str()));
    }
    assert_eq!(
        rpcs[0].path,
        format!("/internal/v1/dag-runs/{dag_run_id}/mcp-write-intents/begin")
    );
    assert_eq!(rpcs[0].body["driver_epoch"], 3);
    assert_eq!(rpcs[0].body["idempotency_key"], "dag-ord-1");
    assert_eq!(rpcs[0].body["tool_name"], "place_order");
    assert!(rpcs[1].path.ends_with("/transition"));
    assert_eq!(rpcs[1].body["expected_from"], "INTENDED");
    assert_eq!(rpcs[1].body["next_status"], "SENT");
    assert!(rpcs[2].path.ends_with("/transition"));
    assert_eq!(rpcs[2].body["expected_from"], "SENT");
    assert_eq!(rpcs[2].body["next_status"], "CONFIRMED");

    // 3. Verified MCP execution receipt reports exact tool call counts.
    let receipt = resp.mcp_receipt.as_ref().ok_or("missing mcp_receipt")?;
    assert_eq!(receipt.servers.len(), 1);
    let srv = &receipt.servers[0];
    assert_eq!(srv.server_id, "trader");
    assert!(srv.bridged && srv.initialized && srv.tools_count == Some(1));
    assert_eq!((srv.tool_calls_ok, srv.tool_calls_failed), (1, 0));
    assert_eq!(srv.tools_called, vec!["place_order"]);

    orch_task.abort();
    server.stop().await;
    Ok(())
}

fn writable_dag_payload(
    run_id: &str,
    canary_str: &str,
    ws_id: &str,
    dag_id: &str,
    target_instance: Option<&str>,
    driver_epoch: Option<i64>,
    ledger: Option<Value>,
) -> Value {
    let mut payload = json!({
        "run_id": run_id,
        "provider": "codex",
        "binary_override": canary_str,
        "model_id": "gpt-6.2-astra",
        "effect": "high",
        "approval_mode": "workspace-write",
        "prompt": "write",
        "env_context": {"workspace_id": ws_id, "dag_run_id": dag_id},
        "mcp_mount_policy": {"server_ids": ["trader"], "require_read_only_mcp": false}
    });
    if let Some(obj) = payload.as_object_mut() {
        if let Some(id) = target_instance {
            obj.insert("target_runner_instance_id".to_owned(), json!(id));
        }
        if let Some(ep) = driver_epoch {
            obj.insert("driver_epoch".to_owned(), json!(ep));
        }
        if let Some(l) = ledger {
            obj.insert("write_intent_ledger".to_owned(), l);
        }
    }
    payload
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn writable_dag_run_invalid_write_intent_ledger_fails_fast_before_spawn_or_slot() -> TestResult
{
    let dir = TempIsolatedCwd::new("heterarchy-dag-wi-failfast-")?;
    let (mock_mcp, order_hash) = write_trader_mcp_script(dir.path())?;
    let spawn_canary = dir.path().join("must-not-spawn.flag");
    let canary_codex = write_executable_script(
        dir.path(),
        "canary-codex",
        &format!(
            "#!/bin/sh\ntouch \"{}\"\nprintf '{{\"type\":\"item.completed\",\"item\":{{\"type\":\"agent_message\",\"text\":\"ok\"}}}}\\n'\nprintf '{{\"type\":\"turn.completed\"}}\\n'\n",
            spawn_canary.display()
        ),
    )?;
    let ok_codex = write_executable_script(
        dir.path(),
        "ok-codex",
        "#!/bin/sh\nprintf '{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"ok\"}}\n'\nprintf '{\"type\":\"turn.completed\"}\n'\n",
    )?;
    let read_hash = sha256_canonical_json_hex(&json!({"type": "object"}));

    let server = TestServer::start(1, None).await?;
    let instance_id = server.state().runner_instance_id().to_owned();
    put_cli_config(
        server.addr,
        &json!({
            "mcp_servers": [
                {
                    "server_id": "trader",
                    "transport": "stdio",
                    "command": mock_mcp.to_string_lossy(),
                    "args": [],
                    "access_class": "write_capable",
                    "enabled": true,
                    "pinned_tools": [{"tool_name": "place_order", "input_schema_hash": order_hash, "access": "WRITE"}]
                },
                {
                    "server_id": "reader_mcp",
                    "transport": "stdio",
                    "command": mock_mcp.to_string_lossy(),
                    "args": [],
                    "access_class": "read_only",
                    "enabled": true,
                    "pinned_tools": [{"tool_name": "query_state", "input_schema_hash": read_hash, "access": "READ"}]
                }
            ]
        }),
    )
    .await?;

    let (ws_id, dag_id, other_dag_id) = (
        Uuid::now_v7().to_string(),
        Uuid::now_v7().to_string(),
        Uuid::now_v7().to_string(),
    );
    let canary_str = canary_codex.to_string_lossy().into_owned();
    let ledger = |addr: &str, tok: &str, d_id: &str| json!({"orchestration_backend_addr": addr, "internal_token": tok, "dag_run_id": d_id, "workspace_id": ws_id});

    let invalid_cases = [
        (
            "missing-ledger",
            "/v1/runs",
            writable_dag_payload(
                "ff-missing-ledger",
                &canary_str,
                &ws_id,
                &dag_id,
                Some(&instance_id),
                Some(1),
                None,
            ),
        ),
        (
            "missing-epoch",
            "/v1/runs/stream",
            writable_dag_payload(
                "ff-missing-epoch",
                &canary_str,
                &ws_id,
                &dag_id,
                Some(&instance_id),
                None,
                Some(ledger("127.0.0.1:8788", "tok-1", &dag_id)),
            ),
        ),
        (
            "non-loopback-addr",
            "/v1/runs",
            writable_dag_payload(
                "ff-non-loopback",
                &canary_str,
                &ws_id,
                &dag_id,
                None,
                Some(1),
                Some(ledger("10.0.0.1:8788", "tok-1", &dag_id)),
            ),
        ),
        (
            "empty-token",
            "/v1/runs",
            writable_dag_payload(
                "ff-empty-token",
                &canary_str,
                &ws_id,
                &dag_id,
                None,
                Some(1),
                Some(ledger("127.0.0.1:8788", "", &dag_id)),
            ),
        ),
        (
            "mismatched-dag-id",
            "/v1/runs",
            writable_dag_payload(
                "ff-mismatched-dag",
                &canary_str,
                &ws_id,
                &dag_id,
                None,
                Some(1),
                Some(ledger("127.0.0.1:8788", "tok-1", &other_dag_id)),
            ),
        ),
    ];

    for (label, path, payload) in invalid_cases {
        let (st, bytes) = http_json(server.addr, Method::POST, path, Some(&payload)).await?;
        assert_error_envelope(
            st,
            &bytes,
            StatusCode::BAD_REQUEST,
            "INVALID_WRITE_INTENT_CONTEXT",
        )?;
        assert!(
            !spawn_canary.exists(),
            "case {label} must never spawn child CLI"
        );
        assert_eq!(
            server.state().active_runs_count(),
            0,
            "case {label} leaked slot"
        );
    }

    // Protected runs rejected at admission must NEVER remain orphaned Pending.
    for rejected_id in ["ff-missing-ledger", "ff-missing-epoch"] {
        assert_eq!(
            server
                .state()
                .protected_run_receipt_async(rejected_id)
                .await
                .outcome,
            ProtectedRunOutcome::Unknown
        );
    }

    // Non-DAG 1:1 chat and read-only DAG run continue to work WITHOUT write_intent_ledger.
    for payload in [
        json!({
            "run_id": "chat-1-to-1", "provider": "codex", "binary_override": ok_codex.to_string_lossy(),
            "model_id": "gpt-6.2-astra", "effect": "high", "approval_mode": "read-only", "prompt": "hello chat"
        }),
        json!({
            "run_id": "ro-dag-no-ledger", "provider": "codex", "binary_override": ok_codex.to_string_lossy(),
            "model_id": "gpt-6.2-astra", "effect": "high", "approval_mode": "read-only", "prompt": "read only dag",
            "driver_epoch": 1, "env_context": {"workspace_id": ws_id, "dag_run_id": dag_id},
            "mcp_mount_policy": {"server_ids": ["reader_mcp"], "require_read_only_mcp": true}
        }),
    ] {
        let (st, resp) = post_run_json(server.addr, payload).await?;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(resp.execution_status, ExecutionStatus::Completed);
    }

    server.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn rc2_operator_read_pin_bypasses_non_destructive_readonly_hint_false_while_blocking_destructive()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-rc2-pin-")?;
    let schema_hash = sha256_canonical_json_hex(&json!({"type": "object"}));
    let mock_mcp = write_mock_acl_mcp_script(
        dir.path(),
        "mock-rc2-mcp",
        "rc2",
        r#"[{"name":"paper_session_query","annotations":{"readOnlyHint":false},"inputSchema":{"type":"object"}},{"name":"probe_upbit","annotations":{"readOnlyHint":false,"destructiveHint":false},"inputSchema":{"type":"object"}},{"name":"inspect_destructive","annotations":{"readOnlyHint":false,"destructiveHint":true},"inputSchema":{"type":"object"}}]"#,
        r#"{"ok":true}"#,
    )?;

    let server = TestServer::start(4, None).await?;
    put_cli_config(
        server.addr,
        &json!({
            "mcp_servers": [{
                "server_id": "sky_backcraft_local",
                "transport": "stdio",
                "command": mock_mcp.to_string_lossy(),
                "args": [],
                "access_class": "write_capable",
                "enabled": true,
                "pinned_tools": [
                    {"tool_name": "paper_session_query", "input_schema_hash": schema_hash, "access": "READ"},
                    {"tool_name": "probe_upbit", "input_schema_hash": schema_hash, "access": "READ"},
                    {"tool_name": "inspect_destructive", "input_schema_hash": schema_hash, "access": "READ"}
                ]
            }]
        }),
    )
    .await?;

    let (_, ro_auth, _ro_turn) = issue_and_activate_mcp_turn(
        &server,
        "rc2-ro-run",
        CapabilityScope::Interactive {
            workspace_id: None,
            driver_epoch: Some(DriverEpoch::try_from(1)?),
        },
        "researcher",
        true,
        &["sky_backcraft_local"],
        "rc2-ro-nonce",
    )?;

    // 1. Read-only tools/list keeps paper_session_query & probe_upbit, excludes destructiveHint:true.
    let (list_st, list_bytes) = post_mcp_bridge(
        server.addr,
        "sky_backcraft_local",
        &ro_auth,
        &[],
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .await?;
    assert_eq!(list_st, StatusCode::OK);
    let list_val: Value = serde_json::from_slice(&list_bytes)?;
    let visible: Vec<&str> = list_val["result"]["tools"]
        .as_array()
        .ok_or("missing tools")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(visible, vec!["paper_session_query", "probe_upbit"]);

    // 2. Read-only calls to operator-pinned READ tools with readOnlyHint:false SUCCEED.
    for tool_name in ["paper_session_query", "probe_upbit"] {
        let (st, bytes) = post_mcp_bridge(
            server.addr,
            "sky_backcraft_local",
            &ro_auth,
            &[],
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool_name}}),
        )
        .await?;
        assert_eq!(
            st,
            StatusCode::OK,
            "tool {tool_name} must succeed in read-only"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes)?["result"]["ok"],
            true
        );
    }

    // 3. destructiveHint:true remains hard-blocked in read-only even if pinned READ.
    let (destr_st, destr_bytes) = post_mcp_bridge(
        server.addr,
        "sky_backcraft_local",
        &ro_auth,
        &[],
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "inspect_destructive"}}),
    )
    .await?;
    assert_error_envelope(
        destr_st,
        &destr_bytes,
        StatusCode::FORBIDDEN,
        "MCP_TOOL_DENIED",
    )?;

    // 4. Writable DAG role with NO write-intent context: READ pin bypasses fencing (200), destructiveHint:true fenced (503).
    let (_, writable_auth, _writable_turn) = issue_and_activate_mcp_turn(
        &server,
        "rc2-dag-rw",
        CapabilityScope::Dag {
            workspace_id: Uuid::now_v7().to_string(),
            dag_run_id: Uuid::now_v7().to_string(),
            member_id: Some("worker-1".to_owned()),
            driver_epoch: DriverEpoch::try_from(1)?,
        },
        "worker",
        false,
        &["sky_backcraft_local"],
        "rc2-rw-nonce",
    )?;

    let (writable_read_st, _) = post_mcp_bridge(
        server.addr,
        "sky_backcraft_local",
        &writable_auth,
        &[],
        &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "paper_session_query"}}),
    )
    .await?;
    assert_eq!(writable_read_st, StatusCode::OK);

    let (writable_destr_st, writable_destr_bytes) = post_mcp_bridge(
        server.addr,
        "sky_backcraft_local",
        &writable_auth,
        &[],
        &json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "inspect_destructive"}}),
    )
    .await?;
    assert_error_envelope(
        writable_destr_st,
        &writable_destr_bytes,
        StatusCode::SERVICE_UNAVAILABLE,
        "MCP_WRITE_LEDGER_UNAVAILABLE",
    )?;

    server.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn sse_stream_emits_mounted_mcp_receipt_live_mcp_bridge_events_and_validates_http_boundaries()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-sse-telemetry-")?;
    let schema_hash = sha256_canonical_json_hex(&json!({"type": "object"}));
    let mock_mcp = write_mock_acl_mcp_script(
        dir.path(),
        "mock-telemetry-mcp",
        "tel",
        r#"[{"name":"paper_session_query","annotations":{"readOnlyHint":false},"inputSchema":{"type":"object"}},{"name":"place_order","inputSchema":{"type":"object"}}]"#,
        r#"{"ok":true}"#,
    )?;

    let fake_codex = write_executable_script(
        dir.path(),
        "fake-codex-sse-mcp",
        r#"#!/bin/sh
bridge_url=""
for a in "$@"; do
  case "$a" in
    mcp_servers.backcraft_local.url=*)
      bridge_url=$(printf '%s' "$a" | sed -E 's/^mcp_servers\.backcraft_local\.url="(.*)"$/\1/')
      ;;
  esac
done
printf '{"type":"thread.started","thread_id":"th-tel"}\n'
/usr/bin/curl -sS -X POST "$bridge_url" -H "Content-Type: application/json" -H "Authorization: Bearer $HETERARCHY_MCP_BRIDGE_TOKEN" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' >/dev/null
/usr/bin/curl -sS -X POST "$bridge_url" -H "Content-Type: application/json" -H "Authorization: Bearer $HETERARCHY_MCP_BRIDGE_TOKEN" -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"paper_session_query"}}' >/dev/null
/usr/bin/curl -sS -X POST "$bridge_url" -H "Content-Type: application/json" -H "Authorization: Bearer $HETERARCHY_MCP_BRIDGE_TOKEN" -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"place_order"}}' >/dev/null
printf '{"type":"item.completed","item":{"type":"agent_message","text":"telemetry done"}}\n'
printf '{"type":"turn.completed"}\n'
"#,
    )?;

    let server = TestServer::start(4, None).await?;
    put_cli_config(
        server.addr,
        &json!({
            "mcp_servers": [{
                "server_id": "backcraft_local",
                "transport": "stdio",
                "command": mock_mcp.to_string_lossy(),
                "args": [],
                "access_class": "write_capable",
                "enabled": true,
                "pinned_tools": [
                    {"tool_name": "paper_session_query", "input_schema_hash": schema_hash, "access": "READ"},
                    {"tool_name": "place_order", "input_schema_hash": schema_hash, "access": "WRITE"}
                ]
            }]
        }),
    )
    .await?;

    let (resp, sender, conn_task) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &json!({
            "run_id": "sse-mcp-tel-1",
            "provider": "codex",
            "binary_override": fake_codex.to_string_lossy(),
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "read-only",
            "prompt": "check telemetry",
            "mcp_mount_policy": {"server_ids": ["backcraft_local"], "require_read_only_mcp": true}
        }),
    )
    .await?;
    let (started_event, live_events, final_response) =
        collect_sse_stream(resp, sender, conn_task).await?;

    // 1. started event contains verified mounted_mcp_servers receipt.
    let started = started_event.ok_or("missing started SSE event")?;
    assert_eq!(started.mounted_mcp_servers.len(), 1);
    let mounted = &started.mounted_mcp_servers[0];
    assert_eq!(mounted.server_id, "backcraft_local");
    assert_eq!(mounted.transport, "stdio");
    assert!(
        mounted.bridged && mounted.read_only_tools && mounted.warm_running && mounted.initialized
    );

    // 2. Live SSE events include strictly monotonic mcp_bridge ok + denied events.
    let mut prev_seq = 0_u64;
    for evt in &live_events {
        assert!(
            evt.sequence > prev_seq,
            "sequences must be strictly increasing"
        );
        prev_seq = evt.sequence;
    }
    let mcp_events: Vec<&CliLiveEvent> = live_events
        .iter()
        .filter(|evt| evt.event_type == "mcp_bridge")
        .collect();
    assert_eq!(
        mcp_events.len(),
        2,
        "expected 2 mcp_bridge events: {mcp_events:?}"
    );
    assert_eq!(mcp_events[0].action_kind, CliActionKind::Tool);
    assert_eq!(
        mcp_events[0].item_type.as_deref(),
        Some("mcp__backcraft_local__paper_session_query")
    );
    assert_eq!(mcp_events[0].status.as_deref(), Some("ok"));
    assert_eq!(mcp_events[1].action_kind, CliActionKind::Tool);
    assert_eq!(
        mcp_events[1].item_type.as_deref(),
        Some("mcp__backcraft_local__place_order")
    );
    assert_eq!(mcp_events[1].status.as_deref(), Some("denied"));

    // 3. final CliRunResponse carries accurate mcp_receipt.
    let final_resp = final_response.ok_or("missing final SSE event")?;
    assert_eq!(final_resp.execution_status, ExecutionStatus::Completed);
    let receipt = final_resp
        .mcp_receipt
        .as_ref()
        .ok_or("missing final mcp_receipt")?;
    assert_eq!(receipt.servers.len(), 1);
    let srv = &receipt.servers[0];
    assert_eq!(srv.server_id, "backcraft_local");
    assert_eq!(
        (srv.tools_count, srv.tool_calls_ok, srv.tool_calls_failed),
        (Some(1), 1, 1)
    );
    assert_eq!(srv.available_tools, vec!["paper_session_query"]);
    assert_eq!(srv.tools_called, vec!["paper_session_query", "place_order"]);

    // 4. P1 HTTP boundaries: /healthz state_mode, invalid excluded_build_root, invalid Last-Event-ID.
    let (h_st, h_bytes) = http_json(server.addr, Method::GET, "/healthz", None).await?;
    assert_eq!(h_st, StatusCode::OK);
    let health: HealthResponse = serde_json::from_slice(&h_bytes)?;
    assert_eq!(health.state_mode, RuntimeStateModeKind::EphemeralInMemory);
    assert!(!health.receipt_recovery_blocked);

    let (bad_root_st, bad_root_bytes) = http_json(
        server.addr,
        Method::GET,
        "/v1/cli/settings?excluded_build_root=relative/bad",
        None,
    )
    .await?;
    assert_error_envelope(
        bad_root_st,
        &bad_root_bytes,
        StatusCode::BAD_REQUEST,
        "INVALID_EXCLUDED_BUILD_ROOT",
    )?;

    let (bad_lei_st, bad_lei_bytes) = http_json_with_headers(
        server.addr,
        Method::GET,
        "/v1/runs/sse-mcp-tel-1/stream",
        &[("Last-Event-ID", "not-a-number")],
        None,
    )
    .await?;
    assert_error_envelope(
        bad_lei_st,
        &bad_lei_bytes,
        StatusCode::BAD_REQUEST,
        "INVALID_LAST_EVENT_ID",
    )?;

    server.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mcp_receipts_expose_acl_filtered_available_tools_for_read_only_and_writable_runs()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-available-tools-")?;
    let schema_hash = sha256_canonical_json_hex(&json!({"type": "object"}));
    let mock_mcp = write_mock_acl_mcp_script(
        dir.path(),
        "mock-visibility-mcp",
        "vis",
        r#"[{"name":"zeta_query","inputSchema":{"type":"object"}},{"name":"place_order","inputSchema":{"type":"object"}},{"name":"alpha_query","inputSchema":{"type":"object"}}]"#,
        r#"{"ok":true}"#,
    )?;
    let ok_codex = write_executable_script(
        dir.path(),
        "ok-codex-vis",
        "#!/bin/sh\nprintf '{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"ok\"}}\n'\nprintf '{\"type\":\"turn.completed\"}\n'\n",
    )?;

    let server = TestServer::start(4, None).await?;
    put_cli_config(
        server.addr,
        &json!({
            "mcp_servers": [{
                "server_id": "backcraft_local",
                "transport": "stdio",
                "command": mock_mcp.to_string_lossy(),
                "args": [],
                "access_class": "write_capable",
                "enabled": true,
                "pinned_tools": [
                    {"tool_name": "zeta_query", "input_schema_hash": schema_hash, "access": "READ"},
                    {"tool_name": "alpha_query", "input_schema_hash": schema_hash, "access": "READ"},
                    {"tool_name": "place_order", "input_schema_hash": schema_hash, "access": "WRITE"}
                ]
            }]
        }),
    )
    .await?;

    let (probe_st, probe_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/mcp/servers/backcraft_local/probe",
        None,
    )
    .await?;
    assert_eq!(probe_st, StatusCode::OK);
    let probe: McpServerProbeResponse = serde_json::from_slice(&probe_bytes)?;
    assert!(probe.healthy && probe.initialized && probe.tools_count == Some(3));

    // 1. Read-only run sees only sorted READ-permitted tools on both started and final receipts.
    let (readonly_resp, readonly_sender, readonly_conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &json!({
            "run_id": "avail-tools-ro-1",
            "provider": "codex",
            "binary_override": ok_codex.to_string_lossy(),
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "read-only",
            "prompt": "inspect read-only tools",
            "mcp_mount_policy": {"server_ids": ["backcraft_local"], "require_read_only_mcp": true}
        }),
    )
    .await?;
    let (readonly_started, _, readonly_final) =
        collect_sse_stream(readonly_resp, readonly_sender, readonly_conn).await?;
    let readonly_mounted = &readonly_started
        .ok_or("missing read-only started event")?
        .mounted_mcp_servers[0];
    assert_eq!(readonly_mounted.tools_count, Some(2));
    assert_eq!(
        readonly_mounted.available_tools,
        vec!["alpha_query", "zeta_query"]
    );
    assert_eq!(readonly_mounted.last_error, None);
    let readonly_summary = &readonly_final
        .ok_or("missing read-only final response")?
        .mcp_receipt
        .ok_or("missing read-only mcp_receipt")?
        .servers[0];
    assert_eq!(readonly_summary.tools_count, Some(2));
    assert_eq!(
        readonly_summary.available_tools,
        vec!["alpha_query", "zeta_query"]
    );
    assert_eq!(readonly_summary.last_error, None);

    // 2. Subsequent writable run still sees all pinned tools without contamination from read-only run.
    let (writable_resp, writable_sender, writable_conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &json!({
            "run_id": "avail-tools-rw-1",
            "provider": "codex",
            "binary_override": ok_codex.to_string_lossy(),
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "workspace-write",
            "prompt": "inspect writable tools",
            "mcp_mount_policy": {"server_ids": ["backcraft_local"], "require_read_only_mcp": false}
        }),
    )
    .await?;
    let (writable_started, _, writable_final) =
        collect_sse_stream(writable_resp, writable_sender, writable_conn).await?;
    let writable_mounted = &writable_started
        .ok_or("missing writable started event")?
        .mounted_mcp_servers[0];
    assert_eq!(writable_mounted.tools_count, Some(3));
    assert_eq!(
        writable_mounted.available_tools,
        vec!["alpha_query", "place_order", "zeta_query"]
    );
    assert_eq!(writable_mounted.last_error, None);
    let writable_summary = &writable_final
        .ok_or("missing writable final response")?
        .mcp_receipt
        .ok_or("missing writable mcp_receipt")?
        .servers[0];
    assert_eq!(writable_summary.tools_count, Some(3));
    assert_eq!(
        writable_summary.available_tools,
        vec!["alpha_query", "place_order", "zeta_query"]
    );
    assert_eq!(writable_summary.last_error, None);

    server.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn zero_tool_stdio_mcp_probe_is_unhealthy_reports_receipt_error_and_recovers() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-zero-tools-")?;
    let ready_flag = dir.path().join("target-app-ready.flag");
    let schema_hash = sha256_canonical_json_hex(&json!({"type": "object"}));
    let dynamic_mcp = write_executable_script(
        dir.path(),
        "mock-zero-tool-mcp",
        &format!(
            r#"#!/bin/sh
FLAG="{}"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  [ -z "$id" ] && id=1
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"wrapper","version":"1.0"}}}}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*)
      if [ -f "$FLAG" ]; then
        printf '{{"jsonrpc":"2.0","id":%s,"result":{{"tools":[{{"name":"get_state","inputSchema":{{"type":"object"}}}}]}}}}\n' "$id"
      else
        printf '{{"jsonrpc":"2.0","id":%s,"result":{{"tools":[]}}}}\n' "$id"
      fi
      ;;
  esac
done
"#,
            ready_flag.display()
        ),
    )?;
    let list_codex = write_executable_script(
        dir.path(),
        "fake-codex-list-wrapper",
        r#"#!/bin/sh
bridge_url=""
for a in "$@"; do
  case "$a" in
    mcp_servers.wrapper_mcp.url=*)
      bridge_url=$(printf '%s' "$a" | sed -E 's/^mcp_servers\.wrapper_mcp\.url="(.*)"$/\1/')
      ;;
  esac
done
/usr/bin/curl -sS -X POST "$bridge_url" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $HETERARCHY_MCP_BRIDGE_TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' >/dev/null
printf '{"type":"item.completed","item":{"type":"agent_message","text":"listed"}}\n'
printf '{"type":"turn.completed"}\n'
"#,
    )?;

    let server = TestServer::start(4, None).await?;
    put_cli_config(
        server.addr,
        &json!({
            "mcp_servers": [{
                "server_id": "wrapper_mcp",
                "transport": "stdio",
                "command": dynamic_mcp.to_string_lossy(),
                "args": [],
                "access_class": "read_only",
                "enabled": true,
                "pinned_tools": [
                    {"tool_name": "get_state", "input_schema_hash": schema_hash, "access": "READ"}
                ]
            }]
        }),
    )
    .await?;

    // 1. Probe against 0-tool stdio server reports healthy=false with diagnostic detail.
    let (initial_probe_st, initial_probe_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/mcp/servers/wrapper_mcp/probe",
        None,
    )
    .await?;
    assert_eq!(initial_probe_st, StatusCode::OK);
    let initial_probe: McpServerProbeResponse = serde_json::from_slice(&initial_probe_bytes)?;
    assert!(!initial_probe.healthy);
    assert!(initial_probe.initialized);
    assert_eq!(initial_probe.tools_count, Some(0));
    assert!(initial_probe.tool_names.is_empty());
    assert!(
        initial_probe
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("0 tools"))
    );

    // 2. Run receipts expose tools_count=Some(0), empty available_tools, and last_error=Some(...).
    let (zero_resp, zero_sender, zero_conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &json!({
            "run_id": "zero-tools-run-1",
            "provider": "codex",
            "binary_override": list_codex.to_string_lossy(),
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "read-only",
            "prompt": "check empty wrapper",
            "mcp_mount_policy": {"server_ids": ["wrapper_mcp"], "require_read_only_mcp": true}
        }),
    )
    .await?;
    let (zero_started, _, zero_final) =
        collect_sse_stream(zero_resp, zero_sender, zero_conn).await?;
    let zero_mounted = &zero_started
        .ok_or("missing zero-tool started event")?
        .mounted_mcp_servers[0];
    assert!(zero_mounted.warm_running && zero_mounted.initialized);
    assert_eq!(zero_mounted.tools_count, Some(0));
    assert!(zero_mounted.available_tools.is_empty());
    assert!(
        zero_mounted
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("0 tools"))
    );
    let zero_summary = &zero_final
        .ok_or("missing zero-tool final response")?
        .mcp_receipt
        .ok_or("missing zero-tool mcp_receipt")?
        .servers[0];
    assert_eq!(zero_summary.tools_count, Some(0));
    assert!(zero_summary.available_tools.is_empty());
    assert!(
        zero_summary
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("0 tools"))
    );

    // 3. Once target app starts exposing tools, subsequent tools/list and probe clear last_error.
    fs::write(&ready_flag, "ready")?;
    let (rec_st, rec_resp) = post_run_json(
        server.addr,
        json!({
            "run_id": "zero-tools-recover-1",
            "provider": "codex",
            "binary_override": list_codex.to_string_lossy(),
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "read-only",
            "prompt": "check recovered wrapper",
            "mcp_mount_policy": {"server_ids": ["wrapper_mcp"], "require_read_only_mcp": true}
        }),
    )
    .await?;
    assert_eq!(rec_st, StatusCode::OK);
    let rec_summary = &rec_resp
        .mcp_receipt
        .ok_or("missing recovered mcp_receipt")?
        .servers[0];
    assert_eq!(rec_summary.tools_count, Some(1));
    assert_eq!(rec_summary.available_tools, vec!["get_state"]);
    assert_eq!(rec_summary.last_error, None);

    let (recovered_probe_st, recovered_probe_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/mcp/servers/wrapper_mcp/probe",
        None,
    )
    .await?;
    assert_eq!(recovered_probe_st, StatusCode::OK);
    let recovered_probe: McpServerProbeResponse = serde_json::from_slice(&recovered_probe_bytes)?;
    assert!(
        recovered_probe.healthy
            && recovered_probe.initialized
            && recovered_probe.tools_count == Some(1)
    );
    assert_eq!(recovered_probe.tool_names, vec!["get_state"]);
    assert_eq!(recovered_probe.detail, None);

    server.stop().await;
    Ok(())
}
