use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use heterarchy_runner_core::{
    CapabilityScope, DriverEpoch, McpAccessClass, McpScope, McpServerRegistration, McpToolAccess,
    McpTransportConfig, McpTurnActivationState, McpTurnAuthorizationContext, MountedMcpServer,
    PinnedMcpTool, ProcessLedgerSink, TempIsolatedCwd, compute_mcp_tool_acl_digest,
    sha256_canonical_json_hex,
};
use serde_json::json;
use tokio::task::JoinHandle;

use super::acl::{
    MAX_AVAILABLE_TOOLS_PER_SERVER, ObservedMcpTool, authorize_mcp_tool_call,
    extract_probed_tool_schemas, filter_observed_tools_for_policy, filter_tools_list_response,
    record_slot_tool_schemas,
};
use super::stdio_slot::StdioSlotState;
use super::write_fence::{FreezeWritesCommand, MAX_INTENTS_PER_RUN};
use super::{
    McpBridgeReply, McpHubError, McpHubRuntimeContext, RunnerMcpHub, ZERO_TOOLS_RECEIPT_ERROR,
};
use crate::mcp_security::{HubWriteIntentStatus, McpCapabilityClaims};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn test_epoch(raw: i64) -> Result<DriverEpoch, McpHubError> {
    DriverEpoch::new(raw)
        .ok_or_else(|| McpHubError::InvalidPayload("invalid test epoch".to_owned()))
}

#[test]
fn unsafe_tool_annotations_demote_read_pins_and_no_pin_calls_to_write() -> TestResult {
    let read_schema = json!({
        "type": "object",
        "properties": {"query": {"type": "string"}}
    });
    let read_hash = sha256_canonical_json_hex(&read_schema);
    let observed_tools = json!({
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
    let probed = extract_probed_tool_schemas(&observed_tools);
    assert_eq!(probed.len(), 2);
    assert!(
        probed
            .iter()
            .all(|tool| tool.suggested_access == McpToolAccess::Write)
    );
    let mut slot_state = StdioSlotState::default();
    record_slot_tool_schemas(&mut slot_state, &observed_tools);
    let observed_hash = slot_state
        .observed_tool_schemas
        .get("read_report")
        .map(String::as_str);
    let observed_destructive = slot_state
        .observed_destructive_tools
        .contains("read_report");
    let observed_non_readonly = slot_state
        .observed_non_readonly_tools
        .contains("read_report");

    let registration = McpServerRegistration {
        server_id: "reporting".to_owned(),
        transport: McpTransportConfig::Stdio {
            command: "/bin/true".to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
        },
        access_class: McpAccessClass::WriteCapable,
        enabled: true,
        scope: McpScope::Global,
        workspace_ids: Vec::new(),
        pinned_tools: vec![PinnedMcpTool {
            tool_name: "read_report".to_owned(),
            input_schema_hash: read_hash,
            access: McpToolAccess::Read,
        }],
    };

    let mut scoped = observed_tools;
    filter_tools_list_response(&mut scoped, &registration, true);
    assert_eq!(scoped["result"]["tools"].as_array().map(Vec::len), Some(0));
    assert!(matches!(
        authorize_mcp_tool_call(
            "read_report",
            &registration,
            true,
            observed_hash,
            observed_destructive,
            observed_non_readonly,
        ),
        Err(McpHubError::ToolDenied(_))
    ));
    assert!(authorize_mcp_tool_call(
        "read_report",
        &registration,
        false,
        observed_hash,
        observed_destructive,
        observed_non_readonly,
    )?);

    let unpinned_registration = McpServerRegistration {
        pinned_tools: Vec::new(),
        ..registration
    };
    assert!(authorize_mcp_tool_call(
        "read_report",
        &unpinned_registration,
        false,
        None,
        false,
        true,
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
    let registration = McpServerRegistration {
        server_id: "alexandria".to_owned(),
        transport: McpTransportConfig::Stdio {
            command: script.to_string_lossy().into_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
        },
        access_class: McpAccessClass::ReadOnly,
        scope: McpScope::Global,
        workspace_ids: Vec::new(),
        pinned_tools: Vec::new(),
        enabled: true,
    };
    Ok((stdin_log, registration))
}

#[tokio::test]
async fn forward_json_rpc_short_circuits_agy_discover_and_roots_list_changed() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-hub-agy-")?;
    let (stdin_log, registration) = write_strict_agy_mcp_fixture(dir.path())?;
    let hub = RunnerMcpHub::new();
    let runtime = McpHubRuntimeContext {
        excluded_build_root: None,
        home_override: None,
        termination_grace: Duration::from_secs(2),
    };

    let discover = hub
        .forward_json_rpc(
            &registration,
            json!({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}}),
            &runtime,
            &ProcessLedgerSink::Untracked,
        )
        .await?;
    let McpBridgeReply::Json(discover_body) = discover else {
        return Err("expected JSON-RPC -32601 reply for server/discover".into());
    };
    assert_eq!(discover_body["jsonrpc"], "2.0");
    assert_eq!(discover_body["id"], 1);
    assert_eq!(discover_body["error"]["code"], -32601);
    assert_eq!(discover_body["error"]["message"], "Method not found");
    assert!(!stdin_log.exists());

    let init = hub
        .forward_json_rpc(
            &registration,
            json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}}),
            &runtime,
            &ProcessLedgerSink::Untracked,
        )
        .await?;
    assert!(
        matches!(init, McpBridgeReply::Json(ref v) if v["id"] == 2 && v.get("result").is_some())
    );

    let tools_before = hub
        .forward_json_rpc(
            &registration,
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}),
            &runtime,
            &ProcessLedgerSink::Untracked,
        )
        .await?;
    assert!(matches!(
        tools_before,
        McpBridgeReply::Json(ref v) if v["id"] == 3 && v["result"]["tools"][0]["name"] == "search_notes"
    ));

    let roots_changed = hub
        .forward_json_rpc(
            &registration,
            json!({"jsonrpc": "2.0", "method": "notifications/roots/list_changed"}),
            &runtime,
            &ProcessLedgerSink::Untracked,
        )
        .await?;
    assert!(matches!(roots_changed, McpBridgeReply::Accepted));

    let tools_after = hub
        .forward_json_rpc(
            &registration,
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}),
            &runtime,
            &ProcessLedgerSink::Untracked,
        )
        .await?;
    assert!(matches!(
        tools_after,
        McpBridgeReply::Json(ref v) if v["id"] == 4 && v["result"]["tools"][0]["name"] == "search_notes"
    ));

    hub.shutdown(Duration::from_secs(2)).await;

    let child_log = fs::read_to_string(&stdin_log)?;
    assert!(!child_log.contains("server/discover"));
    assert!(!child_log.contains("notifications/roots/list_changed"));
    assert!(child_log.contains("tools/list"));
    Ok(())
}

#[test]
fn local_write_intent_buffer_never_evicts_unresolved_intents() -> TestResult {
    let hub = RunnerMcpHub::new();
    for idx in 0..MAX_INTENTS_PER_RUN {
        let id = hub.begin_local_write_intent(
            "run-sat",
            1,
            &format!("k-{idx}"),
            "srv",
            "place_order",
            1_000,
        )?;
        hub.transition_local_write_intent("run-sat", &id, HubWriteIntentStatus::Sent, None, 1_001);
    }
    let err = hub
        .begin_local_write_intent("run-sat", 1, "k-overflow", "srv", "place_order", 1_002)
        .err()
        .ok_or("expected WriteLedgerUnavailable when all intents are unresolved")?;
    assert!(matches!(err, McpHubError::WriteLedgerUnavailable(_)));

    let first_id = hub.list_run_write_intents("run-sat")?.1[0]
        .intent_id
        .clone();
    hub.transition_local_write_intent(
        "run-sat",
        &first_id,
        HubWriteIntentStatus::Confirmed,
        None,
        1_003,
    );
    let _new_id =
        hub.begin_local_write_intent("run-sat", 1, "k-after-confirm", "srv", "place_order", 1_004)?;
    let (_, intents) = hub.list_run_write_intents("run-sat")?;
    assert_eq!(intents.len(), MAX_INTENTS_PER_RUN);
    assert!(intents.iter().all(|i| i.intent_id != first_id));
    Ok(())
}

#[tokio::test]
async fn bridge_waiting_on_slot_is_rejected_after_turn_unbinds() -> TestResult {
    let server_id = "slot-late";
    let hub = Arc::new(RunnerMcpHub::new());
    let slot = hub.get_or_create_slot(server_id);
    let held_gate = slot.gate.lock().await;
    let activation = Arc::new(McpTurnActivationState::new());
    assert!(activation.activate());
    let registration = McpServerRegistration {
        server_id: server_id.to_owned(),
        transport: McpTransportConfig::Stdio {
            command: "/path-that-must-not-spawn".to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
        },
        access_class: McpAccessClass::ReadOnly,
        enabled: true,
        scope: McpScope::Global,
        workspace_ids: Vec::new(),
        pinned_tools: Vec::new(),
    };
    let claims = McpCapabilityClaims {
        run_id: "slot-late-run".to_owned(),
        scope: CapabilityScope::Interactive {
            workspace_id: Some("synthetic-workspace".to_owned()),
            driver_epoch: None,
        },
        role: "WORKER".to_owned(),
        read_only_tools: true,
        server_ids: vec![server_id.to_owned()],
        tool_acl_digest: "synthetic-digest".to_owned(),
        exp: u64::MAX,
        nonce: "synthetic-nonce".to_owned(),
    };
    let runtime = McpHubRuntimeContext {
        excluded_build_root: None,
        home_override: None,
        termination_grace: Duration::from_millis(100),
    };
    let hub_for_task = Arc::clone(&hub);
    let activation_for_task = Arc::clone(&activation);
    let task = tokio::spawn(async move {
        hub_for_task
            .forward_active_json_rpc(
                &claims,
                &registration,
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
                None,
                &runtime,
                &ProcessLedgerSink::Untracked,
                activation_for_task,
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!task.is_finished());
    activation.close();
    drop(held_gate);
    assert!(matches!(task.await?, Err(McpHubError::InactiveTurn)));
    assert!(!slot.snapshot_telemetry().initialized);
    hub.shutdown(Duration::from_millis(100)).await;
    Ok(())
}

#[tokio::test]
async fn active_turn_is_revoked_when_registered_server_changes() -> TestResult {
    let server_id = "active-registration";
    let registration = McpServerRegistration {
        server_id: server_id.to_owned(),
        transport: McpTransportConfig::Stdio {
            command: "/bin/true".to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
        },
        access_class: McpAccessClass::ReadOnly,
        enabled: true,
        scope: McpScope::Global,
        workspace_ids: Vec::new(),
        pinned_tools: Vec::new(),
    };
    let registrations = [registration.clone()];
    let server_ids = vec![server_id.to_owned()];
    let activation = Arc::new(McpTurnActivationState::new());
    let hub = RunnerMcpHub::new();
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
    if let McpTransportConfig::Stdio { command, .. } = &mut changed.transport {
        *command = "/bin/false".to_owned();
    }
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
#[allow(clippy::too_many_lines)]
async fn streamable_http_enforces_acl_pinning_and_fails_closed_on_https() -> TestResult {
    let get_schema = json!({"type": "object", "properties": {"id": {"type": "string"}}});
    let get_hash = sha256_canonical_json_hex(&get_schema);
    let (addr, server_task) = spawn_mock_streamable_http_mcp().await?;
    let hub = RunnerMcpHub::new();
    let runtime = McpHubRuntimeContext {
        excluded_build_root: None,
        home_override: None,
        termination_grace: Duration::from_secs(1),
    };
    let http_reg = McpServerRegistration {
        server_id: "local_http".to_owned(),
        transport: McpTransportConfig::StreamableHttp {
            url: format!("http://{addr}/mcp"),
        },
        access_class: McpAccessClass::WriteCapable,
        scope: McpScope::Global,
        workspace_ids: Vec::new(),
        pinned_tools: vec![PinnedMcpTool {
            tool_name: "get_item".to_owned(),
            input_schema_hash: get_hash,
            access: McpToolAccess::Read,
        }],
        enabled: true,
    };
    let ro_claims = McpCapabilityClaims {
        run_id: "http-ro-run".to_owned(),
        scope: CapabilityScope::Interactive {
            workspace_id: None,
            driver_epoch: Some(test_epoch(1)?),
        },
        role: "researcher".to_owned(),
        read_only_tools: true,
        server_ids: vec!["local_http".to_owned()],
        tool_acl_digest: "0".repeat(64),
        exp: u64::MAX,
        nonce: "n1".to_owned(),
    };
    let active_turn = McpTurnActivationState::new();
    assert!(active_turn.activate());

    let listed = hub
        .forward_authorized_json_rpc_inner(
            &ro_claims,
            &http_reg,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
            None,
            &runtime,
            &ProcessLedgerSink::Untracked,
            &active_turn,
        )
        .await?;
    let McpBridgeReply::Json(list_val) = listed else {
        return Err("expected tools/list json reply".into());
    };
    let names: Vec<&str> = list_val["result"]["tools"]
        .as_array()
        .ok_or("missing tools")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names, vec!["get_item"]);

    let ok_call = hub
        .forward_authorized_json_rpc_inner(
            &ro_claims,
            &http_reg,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_item"}}),
            None,
            &runtime,
            &ProcessLedgerSink::Untracked,
            &active_turn,
        )
        .await?;
    assert!(
        matches!(ok_call, McpBridgeReply::Json(v) if v["id"] == 2 && v["result"]["ok"] == true)
    );

    let denied = hub
        .forward_authorized_json_rpc_inner(
            &ro_claims,
            &http_reg,
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "delete_item"}}),
            None,
            &runtime,
            &ProcessLedgerSink::Untracked,
            &active_turn,
        )
        .await;
    assert!(matches!(denied, Err(McpHubError::ToolDenied(_))));

    let tls_reg = McpServerRegistration {
        server_id: "remote_https".to_owned(),
        transport: McpTransportConfig::StreamableHttp {
            url: "https://mcp.example.com/mcp".to_owned(),
        },
        ..http_reg
    };
    let tls_err = hub
        .forward_authorized_json_rpc_inner(
            &ro_claims,
            &tls_reg,
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}),
            None,
            &runtime,
            &ProcessLedgerSink::Untracked,
            &active_turn,
        )
        .await;
    assert!(matches!(tls_err, Err(McpHubError::TlsNotSupported { .. })));

    server_task.abort();
    Ok(())
}

#[test]
fn conditional_write_fence_rejects_stale_owner_without_freezing_replacement()
-> Result<(), McpHubError> {
    let hub = RunnerMcpHub::new();
    let first = hub.apply_freeze_command(
        "run-epoch-fence",
        FreezeWritesCommand::AdvanceEpochFence {
            expected_driver_epoch: test_epoch(3)?,
        },
    )?;
    assert_eq!(first.highest_epoch, 3);
    assert!(!first.frozen);

    assert!(
        hub.with_driver_epoch_registration("run-epoch-fence", Some(test_epoch(4)?), || ())
            .is_ok()
    );
    hub.begin_local_write_intent(
        "run-epoch-fence",
        4,
        "replacement-write",
        "test-server",
        "write",
        1,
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
    assert!(
        hub.with_driver_epoch_registration("run-epoch-fence", Some(test_epoch(5)?), || ())
            .is_ok()
    );
    assert!(hub.list_run_write_intents("run-epoch-fence")?.0.frozen);
    Ok(())
}

#[tokio::test]
async fn transition_orchestration_write_intent_fails_closed_on_http_error_and_unreachable()
-> TestResult {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use crate::mcp_security::{DagWriteIntentContext, transition_orchestration_write_intent};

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

    let ctx_500 = DagWriteIntentContext::new(
        "123e4567-e89b-12d3-a456-426614174000",
        "123e4567-e89b-12d3-a456-426614174001",
        err_addr,
        "super-secret-internal-token".to_owned(),
    )?;
    assert!(!format!("{ctx_500:?}").contains("super-secret-internal-token"));
    assert!(format!("{ctx_500:?}").contains("[REDACTED]"));

    let http_err = transition_orchestration_write_intent(
        &ctx_500,
        "intent-500",
        HubWriteIntentStatus::Intended,
        HubWriteIntentStatus::Sent,
        None,
        1_000,
    )
    .await
    .err()
    .ok_or("expected HTTP 500 transition to return Err")?;
    assert!(http_err.contains("500"), "unexpected error: {http_err}");
    let _ = server.await;

    // 2. Unreachable loopback port must return Err (never silent Ok(())).
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = dead_listener.local_addr()?;
    drop(dead_listener);
    let ctx_dead = DagWriteIntentContext::new(
        "123e4567-e89b-12d3-a456-426614174000",
        "123e4567-e89b-12d3-a456-426614174001",
        dead_addr,
        "super-secret-internal-token".to_owned(),
    )?;
    assert!(
        transition_orchestration_write_intent(
            &ctx_dead,
            "intent-dead",
            HubWriteIntentStatus::Sent,
            HubWriteIntentStatus::Unknown,
            Some("network down"),
            1_001,
        )
        .await
        .is_err()
    );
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
        })
        .collect();
    observed.push(ObservedMcpTool {
        name: "tool_00".to_owned(),
        input_schema_hash: empty_hash,
        destructive: false,
    });
    let (count, available) = filter_observed_tools_for_policy(&observed, &[], false);
    assert_eq!(count, 71);
    assert_eq!(available.len(), MAX_AVAILABLE_TOOLS_PER_SERVER);
    assert_eq!(available.first().map(String::as_str), Some("tool_00"));
    assert_eq!(available.last().map(String::as_str), Some("tool_63"));

    let hub = RunnerMcpHub::new();
    let slot = hub.get_or_create_slot("empty_stdio");
    slot.update_telemetry(|t| {
        t.warm_running = true;
        t.initialized = true;
        t.tools_count = Some(0);
        t.last_error = None;
    });
    let mounted = vec![MountedMcpServer {
        server_id: "empty_stdio".to_owned(),
        url: "http://127.0.0.1:8800/v1/mcp/bridge/empty_stdio".to_owned(),
        access_class: McpAccessClass::ReadOnly,
        uses_bridge_auth: true,
        config_fingerprint: "fp".to_owned(),
        read_tool_pins: Vec::new(),
    }];
    let receipt_items = hub.snapshot_mounted_receipt_items(&mounted, &[], true);
    assert_eq!(receipt_items.len(), 1);
    assert_eq!(receipt_items[0].tools_count, Some(0));
    assert!(receipt_items[0].available_tools.is_empty());
    assert_eq!(
        receipt_items[0].last_error.as_deref(),
        Some(ZERO_TOOLS_RECEIPT_ERROR)
    );
}
