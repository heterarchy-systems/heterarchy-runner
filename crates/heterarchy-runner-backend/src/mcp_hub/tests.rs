use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use heterarchy_runner_core::{
    CapabilityScope, DriverEpoch, McpAccessClass, McpScope, McpServerRegistration, McpToolAccess,
    McpTransportConfig, McpTurnActivationState, McpTurnAuthorizationContext, MountedMcpServer,
    PinnedMcpTool, ProcessLedgerSink, TempIsolatedCwd, compute_mcp_tool_acl_digest,
    sha256_canonical_json_hex,
};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use super::acl::{
    MAX_AVAILABLE_TOOLS_PER_SERVER, ObservedMcpTool, authorize_mcp_tool_call,
    filter_observed_tools_for_policy, filter_tools_list_response, observe_tools,
};
use super::streamable_http::decode_streamable_http_reply;
use super::write_fence::{FreezeWritesCommand, MAX_INTENTS_PER_RUN};
use super::{
    ActiveMcpCall, DriverEpochRegistrationError, McpBridgeReply, McpHubError, McpHubRuntimeContext,
    RunnerMcpHub, ZERO_TOOLS_RECEIPT_ERROR,
};
use crate::loopback_http::HttpJsonResponse;
use crate::mcp_security::{HubWriteIntentStatus, McpCapabilityClaims};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn test_epoch(raw: i64) -> Result<DriverEpoch, McpHubError> {
    DriverEpoch::new(raw)
        .ok_or_else(|| McpHubError::InvalidPayload("invalid test epoch".to_owned()))
}

fn registration(server_id: &str, transport: McpTransportConfig) -> McpServerRegistration {
    McpServerRegistration {
        server_id: server_id.to_owned(),
        transport,
        access_class: McpAccessClass::ReadOnly,
        enabled: true,
        scope: McpScope::Global,
        workspace_ids: Vec::new(),
        pinned_tools: Vec::new(),
    }
}

fn stdio(command: &str) -> McpTransportConfig {
    McpTransportConfig::Stdio {
        command: command.to_owned(),
        args: Vec::new(),
        env: BTreeMap::new(),
    }
}

fn read_pin(tool_name: &str, input_schema_hash: String) -> PinnedMcpTool {
    PinnedMcpTool {
        tool_name: tool_name.to_owned(),
        input_schema_hash,
        access: McpToolAccess::Read,
    }
}

fn read_only_claims(server_id: &str) -> McpCapabilityClaims {
    McpCapabilityClaims {
        run_id: "hub-test-run".to_owned(),
        scope: CapabilityScope::Interactive {
            workspace_id: Some("synthetic-workspace".to_owned()),
            driver_epoch: None,
        },
        role: "researcher".to_owned(),
        read_only_tools: true,
        server_ids: vec![server_id.to_owned()],
        tool_acl_digest: "0".repeat(64),
        exp: u64::MAX,
        nonce: "synthetic-nonce".to_owned(),
    }
}

async fn forward(
    hub: &RunnerMcpHub,
    registration: &McpServerRegistration,
    active_turn: &McpTurnActivationState,
    payload: Value,
) -> Result<McpBridgeReply, McpHubError> {
    let claims = read_only_claims(&registration.server_id);
    let runtime = McpHubRuntimeContext {
        excluded_build_root: None,
        home_override: None,
        termination_grace: Duration::from_secs(1),
        live_config: Arc::default(),
    };
    let call = ActiveMcpCall {
        claims: &claims,
        registration,
        idempotency_header: None,
        runtime: &runtime,
        ledger_sink: &ProcessLedgerSink::Untracked,
        active_turn,
    };
    hub.forward_active_json_rpc(call, &payload).await
}

fn json_reply(reply: McpBridgeReply) -> Result<Value, &'static str> {
    match reply {
        McpBridgeReply::Json(value) => Ok(value),
        McpBridgeReply::Accepted => Err("expected a JSON-RPC reply"),
    }
}

#[test]
fn unsafe_tool_annotations_demote_read_pins_and_no_pin_calls_to_write() -> TestResult {
    let read_schema = json!({
        "type": "object",
        "properties": {"query": {"type": "string"}}
    });
    let read_hash = sha256_canonical_json_hex(&read_schema);
    let mut response = json!({
        "result": {
            "tools": [
                {
                    "name": "read_report",
                    "inputSchema": read_schema,
                    "annotations": {"readOnlyHint": false, "destructiveHint": true}
                },
                {
                    "name": "delete_report",
                    "inputSchema": {"type": "object"},
                    "annotations": {"readOnlyHint": true}
                }
            ]
        }
    });
    let observed = observe_tools(&response);
    assert_eq!(observed.len(), 2);
    assert!(
        observed
            .iter()
            .all(|tool| tool.probed_schema().suggested_access == McpToolAccess::Write)
    );

    let mut registration = registration("reporting", stdio("/bin/true"));
    registration.access_class = McpAccessClass::WriteCapable;
    registration.pinned_tools = vec![read_pin("read_report", read_hash)];

    filter_tools_list_response(&mut response, &observed, &registration.pinned_tools, true);
    assert_eq!(response["result"]["tools"], json!([]));
    assert!(matches!(
        authorize_mcp_tool_call("read_report", &registration, true, &observed),
        Err(McpHubError::ToolDenied(_))
    ));
    assert!(authorize_mcp_tool_call(
        "read_report",
        &registration,
        false,
        &observed
    )?);

    registration.pinned_tools.clear();
    let non_readonly_only = [ObservedMcpTool {
        name: "read_report".to_owned(),
        input_schema_hash: String::new(),
        destructive: false,
        non_readonly: true,
    }];
    assert!(authorize_mcp_tool_call(
        "read_report",
        &registration,
        false,
        &non_readonly_only
    )?);
    Ok(())
}

fn write_strict_agy_mcp_fixture(
    dir: &Path,
) -> Result<(PathBuf, McpServerRegistration), Box<dyn std::error::Error>> {
    let stdin_log = dir.join("child_stdin.log");
    let script = dir.join("strict-stdio-mcp");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
LOG="{}"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG"
  case "$line" in
    *'"method":"server/discover"'*|*'"method":"notifications/roots/list_changed"'*)
      printf 'unexpected non-standard agy method on stdio pipe\n' >&2
      exit 9
      ;;
  esac
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":"2025-03-26","capabilities":{{}}}}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"tools":[{{"name":"search_notes"}}]}}}}\n' "$id"
      ;;
  esac
done
"#,
            stdin_log.display()
        ),
    )?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    let registration = registration("alexandria", stdio(&script.to_string_lossy()));
    Ok((stdin_log, registration))
}

#[tokio::test]
async fn forward_json_rpc_short_circuits_agy_discover_and_roots_list_changed() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-hub-agy-")?;
    let (stdin_log, registration) = write_strict_agy_mcp_fixture(dir.path())?;
    let hub = RunnerMcpHub::default();
    let turn = McpTurnActivationState::new();
    assert!(turn.activate());

    let discover = json!({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}});
    assert_eq!(
        json_reply(forward(&hub, &registration, &turn, discover).await?)?,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"code": -32601, "message": "Method not found"}
        })
    );
    assert!(!stdin_log.exists());

    let initialize = json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}});
    let initialized = json_reply(forward(&hub, &registration, &turn, initialize).await?)?;
    assert_eq!(initialized["id"], 2);
    assert!(initialized["result"].is_object());

    let roots_changed = json!({"jsonrpc": "2.0", "method": "notifications/roots/list_changed"});
    assert!(matches!(
        forward(&hub, &registration, &turn, roots_changed).await?,
        McpBridgeReply::Accepted
    ));

    let list = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}});
    let listed = json_reply(forward(&hub, &registration, &turn, list).await?)?;
    assert_eq!(listed["id"], 3);
    assert!(listed["result"]["tools"].is_array());

    hub.shutdown(Duration::from_secs(2)).await;

    let child_log = fs::read_to_string(&stdin_log)?;
    assert!(!child_log.contains("server/discover"));
    assert!(!child_log.contains("notifications/roots/list_changed"));
    assert!(child_log.contains("tools/list"));
    Ok(())
}

#[tokio::test]
async fn server_messages_sharing_the_request_id_are_not_taken_for_its_reply() -> TestResult {
    let sse = |body: &'static str| HttpJsonResponse {
        status: StatusCode::OK,
        content_type: Some("text/event-stream".to_owned()),
        body: body.into(),
    };
    let ping = r#"data: {"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let mixed: &str = concat!(
        r#"data: {"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        "\n",
        r#"data: {"jsonrpc":"2.0","id":"other","result":{"ok":true}}"#,
        "\n",
        r#"data: {"jsonrpc":"2.0","method":"notifications/progress"}"#,
        "\n",
    );
    let decoded = decode_streamable_http_reply(&sse(mixed), Some(&json!(1)))?;
    assert_eq!(
        json_reply(decoded)?,
        json!({"jsonrpc": "2.0", "id": 1, "result": {"ok": true}})
    );
    assert!(decode_streamable_http_reply(&sse(ping), Some(&json!(1))).is_err());

    let dir = TempIsolatedCwd::new("heterarchy-mcp-hub-ping-")?;
    let script = dir.path().join("pinging-mcp");
    fs::write(
        &script,
        r#"#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  [ -n "$id" ] || continue
  printf '{"jsonrpc":"2.0","id":%s,"method":"ping"}\n' "$id"
  printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[]}}\n' "$id"
done
"#,
    )?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    let hub = RunnerMcpHub::default();
    let turn = McpTurnActivationState::new();
    assert!(turn.activate());
    let registration = registration("pinging", stdio(&script.to_string_lossy()));
    let list = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}});
    let listed = json_reply(forward(&hub, &registration, &turn, list).await?)?;
    assert_eq!(
        listed,
        json!({"jsonrpc": "2.0", "id": 7, "result": {"tools": []}})
    );
    hub.shutdown(Duration::from_secs(2)).await;
    Ok(())
}

#[test]
fn local_write_intent_buffer_never_evicts_unresolved_intents() -> TestResult {
    let hub = RunnerMcpHub::default();
    let begin = |key: &str| hub.begin_local_write_intent("run-sat", 1, key, "srv", "place_order");
    for idx in 0..MAX_INTENTS_PER_RUN {
        let intent = begin(&format!("k-{idx}"))?;
        hub.transition_local_write_intent(&intent, HubWriteIntentStatus::Sent, None, 1_001);
    }
    assert!(matches!(
        begin("k-overflow"),
        Err(McpHubError::WriteLedgerUnavailable(_))
    ));

    let first = hub.list_run_write_intents("run-sat")?.1.swap_remove(0);
    hub.transition_local_write_intent(&first, HubWriteIntentStatus::Confirmed, None, 1_003);
    begin("k-after-confirm")?;
    let (_, intents) = hub.list_run_write_intents("run-sat")?;
    assert_eq!(intents.len(), MAX_INTENTS_PER_RUN);
    assert!(intents.iter().all(|i| i.intent_id != first.intent_id));
    Ok(())
}

#[tokio::test]
async fn bridge_waiting_on_slot_is_rejected_after_turn_unbinds() -> TestResult {
    let server_id = "slot-late";
    let hub = Arc::new(RunnerMcpHub::default());
    let slot = hub.get_or_create_slot(server_id);
    let held_gate = slot.gate.lock().await;
    let activation = Arc::new(McpTurnActivationState::new());
    assert!(activation.activate());
    let task = tokio::spawn({
        let (hub, activation) = (Arc::clone(&hub), Arc::clone(&activation));
        let registration = registration(server_id, stdio("/path-that-must-not-spawn"));
        let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}});
        async move { forward(&hub, &registration, &activation, list).await }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!task.is_finished());
    activation.close();
    drop(held_gate);
    assert!(matches!(task.await?, Err(McpHubError::InactiveTurn)));
    assert!(!slot.snapshot_telemetry().initialized);
    Ok(())
}

#[tokio::test]
async fn active_turn_is_revoked_when_registered_server_changes() -> TestResult {
    let server_id = "active-registration";
    let registration = registration(server_id, stdio("/bin/true"));
    let registrations = [registration.clone()];
    let server_ids = vec![server_id.to_owned()];
    let activation = Arc::new(McpTurnActivationState::new());
    let hub = RunnerMcpHub::default();
    let handle = "opaque-process-handle".to_owned();
    assert!(hub.bind_active_turn(
        handle.clone(),
        McpTurnAuthorizationContext {
            run_id: "active-registration-run".to_owned(),
            scope: CapabilityScope::Interactive {
                workspace_id: Some("synthetic-workspace".to_owned()),
                driver_epoch: Some(test_epoch(4)?),
            },
            role: "WORKER".to_owned(),
            read_only_tools: true,
            server_ids: server_ids.clone(),
            tool_acl_digest: compute_mcp_tool_acl_digest(&registrations, &server_ids, true),
            server_config_fingerprints: vec![(
                server_id.to_owned(),
                registration.config_fingerprint(),
            )],
            expires_at_epoch_sec: u64::MAX,
            nonce: "active-registration-nonce".to_owned(),
        },
        Arc::clone(&activation),
    ));
    assert!(activation.activate());
    assert!(hub.active_turn(&handle).is_some());

    let mut changed = registration;
    changed.transport = stdio("/bin/false");
    hub.reconcile_config(&[changed], Duration::from_millis(1))
        .await;
    assert!(activation.is_closed());
    assert!(hub.active_turn(&handle).is_none());
    Ok(())
}

async fn spawn_mock_streamable_http_mcp()
-> Result<(SocketAddr, JoinHandle<()>), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 8192];
            let Ok(n) = sock.read(&mut buf).await else {
                continue;
            };
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let body = if req_text.contains("\"tools/list\"") {
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "tools": [
                            {"name": "get_item", "inputSchema": {"properties": {"id": {"type": "string"}}, "type": "object"}},
                            {"name": "delete_item", "inputSchema": {"type": "object"}}
                        ]
                    }
                })
            } else {
                json!({"jsonrpc": "2.0", "id": 1, "result": {"ok": true}})
            };
            let payload = body.to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    Ok((addr, task))
}

#[tokio::test]
async fn streamable_http_enforces_acl_pinning_and_fails_closed_on_https() -> TestResult {
    let get_schema = json!({"type": "object", "properties": {"id": {"type": "string"}}});
    let (addr, server_task) = spawn_mock_streamable_http_mcp().await?;
    let hub = RunnerMcpHub::default();
    let turn = McpTurnActivationState::new();
    assert!(turn.activate());
    let mut registration = registration(
        "local_http",
        McpTransportConfig::StreamableHttp {
            url: format!("http://{addr}/mcp"),
        },
    );
    registration.access_class = McpAccessClass::WriteCapable;
    registration.pinned_tools = vec![read_pin("get_item", sha256_canonical_json_hex(&get_schema))];
    let call = |id: i64, tool: &str| json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool}});
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}});

    let listed = json_reply(forward(&hub, &registration, &turn, list.clone()).await?)?;
    let names: Vec<_> = listed["result"]["tools"]
        .as_array()
        .ok_or("missing tools")?
        .iter()
        .map(|tool| &tool["name"])
        .collect();
    assert_eq!(names, ["get_item"]);

    let called = json_reply(forward(&hub, &registration, &turn, call(2, "get_item")).await?)?;
    assert_eq!(called["id"], 2);
    assert_eq!(called["result"]["ok"], true);
    assert!(matches!(
        forward(&hub, &registration, &turn, call(3, "delete_item")).await,
        Err(McpHubError::ToolDenied(_))
    ));

    registration.transport = McpTransportConfig::StreamableHttp {
        url: "https://mcp.example.com/mcp".to_owned(),
    };
    assert!(matches!(
        forward(&hub, &registration, &turn, list).await,
        Err(McpHubError::TlsNotSupported { .. })
    ));
    server_task.abort();
    Ok(())
}

#[test]
fn conditional_write_fence_rejects_stale_owner_without_freezing_replacement()
-> Result<(), McpHubError> {
    let hub = RunnerMcpHub::default();
    let first = hub.apply_freeze_command(
        "run-epoch-fence",
        FreezeWritesCommand::AdvanceEpochFence {
            expected_driver_epoch: test_epoch(3)?,
        },
    )?;
    assert_eq!(first.highest_epoch, 3);
    assert!(!first.frozen);

    let advance = |epoch| hub.check_or_advance_driver_epoch("run-epoch-fence", epoch);
    assert_eq!(advance(test_epoch(4)?), Ok(()));
    assert_eq!(
        advance(test_epoch(3)?),
        Err(DriverEpochRegistrationError::Stale {
            requested: 3,
            current: 4
        })
    );
    hub.begin_local_write_intent(
        "run-epoch-fence",
        4,
        "replacement-write",
        "test-server",
        "write",
    )?;
    assert!(matches!(
        hub.apply_freeze_command(
            "run-epoch-fence",
            FreezeWritesCommand::AdvanceEpochFence {
                expected_driver_epoch: test_epoch(3)?,
            },
        ),
        Err(McpHubError::StaleDriverEpoch {
            requested: 3,
            current: Some(4),
        })
    ));
    let replacement = hub.list_run_write_intents("run-epoch-fence")?.0;
    assert_eq!(replacement.highest_epoch, 4);
    assert!(!replacement.frozen);

    let operator_frozen = hub.apply_freeze_command(
        "run-epoch-fence",
        FreezeWritesCommand::OperatorFreeze {
            min_driver_epoch: Some(test_epoch(4)?),
        },
    )?;
    assert!(operator_frozen.frozen);
    assert_eq!(advance(test_epoch(5)?), Ok(()));
    assert!(hub.list_run_write_intents("run-epoch-fence")?.0.frozen);
    Ok(())
}

#[tokio::test]
async fn transition_orchestration_write_intent_fails_closed_on_http_error_and_unreachable()
-> TestResult {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use crate::mcp_security::{
        DagWriteIntentContext, TransitionError, transition_orchestration_write_intent,
    };

    // 1. Mock Orchestration returning HTTP 500 must return Err (never silent Ok(())).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let err_addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0_u8; 2048];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });

    let context = |addr| {
        DagWriteIntentContext::new(
            "123e4567-e89b-12d3-a456-426614174000",
            "123e4567-e89b-12d3-a456-426614174001",
            addr,
            "super-secret-internal-token".to_owned(),
        )
    };
    let ctx_500 = context(err_addr)?;
    let debug = format!("{ctx_500:?}");
    assert!(!debug.contains("super-secret-internal-token") && debug.contains("[REDACTED]"));
    let (from, to) = (HubWriteIntentStatus::Intended, HubWriteIntentStatus::Sent);
    let rejected =
        transition_orchestration_write_intent(&ctx_500, "intent-500", from, to, None, 1_000).await;
    assert!(matches!(
        rejected,
        Err(TransitionError::Rejected(StatusCode::INTERNAL_SERVER_ERROR))
    ));
    server.await?;

    // 2. Unreachable loopback port must return Err (never silent Ok(())).
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let ctx_dead = context(dead_listener.local_addr()?)?;
    drop(dead_listener);
    let unreachable =
        transition_orchestration_write_intent(&ctx_dead, "intent-dead", from, to, None, 1_001)
            .await;
    assert!(matches!(unreachable, Err(TransitionError::Transport(_))));
    Ok(())
}

#[test]
fn available_tools_filtering_bounds_deduplicates_and_flags_initialized_zero_tool_slots() {
    let empty_hash = sha256_canonical_json_hex(&json!({}));
    let mut observed: Vec<ObservedMcpTool> = (0..70)
        .rev()
        .map(|idx| ObservedMcpTool {
            name: format!("tool_{idx:02}"),
            input_schema_hash: empty_hash.clone(),
            destructive: false,
            non_readonly: false,
        })
        .collect();
    observed.push(ObservedMcpTool {
        name: "tool_00".to_owned(),
        input_schema_hash: empty_hash,
        destructive: false,
        non_readonly: false,
    });
    let (count, available) = filter_observed_tools_for_policy(&observed, &[], false);
    assert_eq!(count, 71);
    assert_eq!(available.len(), MAX_AVAILABLE_TOOLS_PER_SERVER);
    assert_eq!(available.first().map(String::as_str), Some("tool_00"));
    assert_eq!(available.last().map(String::as_str), Some("tool_63"));

    let hub = RunnerMcpHub::default();
    let slot = hub.get_or_create_slot("empty_stdio");
    slot.update_telemetry(|t| {
        t.warm_running = true;
        t.initialized = true;
        t.record_observed_tools(Arc::default(), ZERO_TOOLS_RECEIPT_ERROR);
    });
    let mounted = vec![MountedMcpServer {
        server_id: "empty_stdio".to_owned(),
        url: "http://127.0.0.1:8800/v1/mcp/bridge/empty_stdio".to_owned(),
        access_class: McpAccessClass::ReadOnly,
        uses_bridge_auth: true,
        config_fingerprint: "fp".to_owned(),
        read_tool_pins: Vec::new(),
    }];
    let registrations = [registration("empty_stdio", stdio("/bin/true"))];
    let receipt_items = hub.snapshot_mounted_receipt_items(&mounted, &registrations, true);
    assert_eq!(receipt_items.len(), 1);
    assert_eq!(receipt_items[0].tools_count, Some(0));
    assert!(receipt_items[0].available_tools.is_empty());
    assert_eq!(
        receipt_items[0].last_error.as_deref(),
        Some(ZERO_TOOLS_RECEIPT_ERROR)
    );
}
