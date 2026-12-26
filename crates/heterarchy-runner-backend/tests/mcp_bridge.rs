//! `/v1/mcp/*`: probes, the shared stdio daemon, bridge authorization, tool ACLs and write fencing.

mod support;

use std::fs;
use std::net::SocketAddr;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use heterarchy_runner_backend::RunWriteFenceSummary;
use heterarchy_runner_core::{
    CapabilityScope, DriverEpoch, McpServerProbeResponse, TempIsolatedCwd,
    sha256_canonical_json_hex,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use uuid::Uuid;

use support::mcp::{self, McpTurn, interactive_scope, tool_call, tools_list};
use support::scripts::{with_prelude, write_executable};
use support::{
    TestResult, TestServer, assert_refused, get_ok, http_json, http_json_with_headers,
    is_pid_alive, ok_json, put_cli_config, read_process_ledger, wait_for_pid_death,
};

const WORKSPACE: &str = "123e4567-e89b-12d3-a456-426614174000";

async fn diagnostic_probe(
    addr: SocketAddr,
    server_id: &str,
    query: &str,
    registration: &Value,
) -> TestResult<(StatusCode, Value)> {
    let path = format!("/v1/mcp/servers/{server_id}/diagnostic-probe{query}");
    let (status, body) = http_json(addr, Method::POST, &path, Some(registration)).await?;
    // A malformed query is refused by the extractor with a plain-text body.
    Ok((status, serde_json::from_slice(&body).unwrap_or_default()))
}

fn remote_workspace_server() -> Value {
    let mut registration = mcp::http_server(
        "probe-target",
        "https://provider.example.invalid/mcp",
        "read_only",
    );
    registration["scope"] = json!("workspace");
    registration["workspace_ids"] = json!([WORKSPACE]);
    registration
}

#[tokio::test]
async fn diagnostic_probe_requires_the_exact_scoped_credential_free_registration() -> TestResult {
    let server = TestServer::start(2).await?;
    let registered = remote_workspace_server();
    put_cli_config(server.addr, &json!({"mcp_servers": [&registered]})).await?;

    let with = |field: &str, value: Value| {
        let mut changed = registered.clone();
        changed[field] = value;
        changed
    };
    let mut with_env = mcp::stdio_server("probe-target", "/bin/echo".as_ref(), "read_only", &[]);
    with_env["env"] = json!({"MCP_TOKEN": "test-only-secret"});
    with_env["scope"] = json!("workspace");
    with_env["workspace_ids"] = json!([WORKSPACE]);

    let scoped = format!("?workspace_id={WORKSPACE}");
    let other = "?workspace_id=123e4567-e89b-12d3-a456-426614174001";
    let repeated = format!("{scoped}&workspace_id={WORKSPACE}");
    let (conflict, bad_request) = (StatusCode::CONFLICT, StatusCode::BAD_REQUEST);
    for (query, body, expected) in [
        (other, registered.clone(), conflict),
        (
            &scoped,
            with("url", json!("https://stale.example.invalid/mcp")),
            conflict,
        ),
        (
            &scoped,
            with("server_id", json!("another-server")),
            bad_request,
        ),
        (
            &scoped,
            with("workspace_ids", json!([WORKSPACE, WORKSPACE])),
            bad_request,
        ),
        (
            &scoped,
            with(
                "url",
                json!("https://user:secret@provider.example.invalid/mcp"),
            ),
            bad_request,
        ),
        (&scoped, with_env, bad_request),
        ("?workspace_id=not-a-uuid", registered.clone(), bad_request),
        (&repeated, registered.clone(), bad_request),
    ] {
        let (status, _) = diagnostic_probe(server.addr, "probe-target", query, &body).await?;
        assert_eq!(status, expected, "{query} {body}");
    }
    server.stop().await;
    Ok(())
}

/// Answer exactly one HTTP request with a fixed response.
async fn spawn_one_shot_http(
    status_line: &'static str,
    body: &'static str,
) -> TestResult<(SocketAddr, JoinHandle<std::io::Result<()>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let _ = stream.read(&mut [0_u8; 4096]).await?;
        let response = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await
    });
    Ok((addr, task))
}

#[tokio::test]
async fn diagnostic_probe_reports_only_a_coarse_status() -> TestResult {
    let server = TestServer::start(2).await?;
    let (auth_addr, auth_task) = spawn_one_shot_http("401 Unauthorized", "").await?;
    let (invalid_addr, invalid_task) = spawn_one_shot_http("200 OK", "{}").await?;
    let offline_addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let local = |id: &str, addr: SocketAddr| {
        mcp::http_server(id, &format!("http://{addr}/mcp"), "read_only")
    };
    let scoped = format!("?workspace_id={WORKSPACE}");
    for (server_id, query, registration, expected) in [
        (
            "probe-target",
            scoped.as_str(),
            remote_workspace_server(),
            "unverified",
        ),
        (
            "auth-server",
            "",
            local("auth-server", auth_addr),
            "auth_pending",
        ),
        (
            "invalid-server",
            "",
            local("invalid-server", invalid_addr),
            "unavailable",
        ),
        (
            "offline-server",
            "",
            local("offline-server", offline_addr),
            "unavailable",
        ),
    ] {
        put_cli_config(server.addr, &json!({"mcp_servers": [&registration]})).await?;
        assert_eq!(
            diagnostic_probe(server.addr, server_id, query, &registration).await?,
            (
                StatusCode::OK,
                json!({"serverId": server_id, "status": expected, "toolsCount": null})
            )
        );
    }
    auth_task.await??;
    invalid_task.await??;
    server.stop().await;
    Ok(())
}

async fn probe(addr: SocketAddr, server_id: &str) -> TestResult<McpServerProbeResponse> {
    let path = format!("/v1/mcp/servers/{server_id}/probe");
    ok_json(addr, Method::POST, &path, None).await
}

#[tokio::test]
async fn one_stdio_daemon_is_shared_by_concurrent_callers_and_drained_on_removal() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-hub-")?;
    let state_dir = dir.path().join("state");
    let init_log = dir.path().join("init.log");
    let server = TestServer::start_with_state_dir(4, &state_dir).await?;
    let addr = server.addr;
    let mut registration = mcp::stdio_server(
        "alexandria",
        &mcp::write_counting_mcp_server(dir.path())?,
        "read_only",
        &[],
    );
    registration["args"] = json!([init_log]);
    registration["env"] = json!({"MCP_SECRET_TOKEN": "top-secret-42"});
    let catalog = json!({"mcp_servers": [registration]});
    put_cli_config(addr, &catalog).await?;

    let probed = probe(addr, "alexandria").await?;
    assert!(probed.healthy && probed.initialized);
    assert_eq!(probed.tool_names, ["read_doc", "search_notes"]);
    let daemon_pid = probed.pid.ok_or("missing pre-warmed MCP pid")?;
    assert!(
        read_process_ledger(&state_dir)?
            .iter()
            .any(|entry| entry.pid == daemon_pid)
    );

    let turn = McpTurn::activate(
        &server,
        "hub-turn",
        interactive_scope(1)?,
        false,
        "alexandria",
    )?;
    let bridge_path = "/v1/mcp/bridge/alexandria";
    let unauthorized: [&[(&str, &str)]; 2] = [&[], &[("Authorization", "Bearer wrong-token")]];
    for headers in unauthorized {
        let (status, _) = http_json_with_headers(
            addr,
            Method::POST,
            bridge_path,
            headers,
            Some(&tools_list()),
        )
        .await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // Both header forms authorize, and concurrent callers keep their own JSON-RPC ids.
    let with_id = |mut payload: Value, id: Value| {
        payload["id"] = id;
        payload
    };
    let initialize =
        json!({"jsonrpc": "2.0", "id": "caller-a", "method": "initialize", "params": {}});
    let (call_a, call_b) = (
        with_id(tool_call("read_doc"), json!("call-a")),
        with_id(tool_call("read_doc"), json!(100)),
    );
    let token_header = [("X-Runner-Mcp-Token", turn.token.as_str())];
    let (init_a, reply_a, reply_b) = tokio::join!(
        turn.post_ok("alexandria", &initialize),
        turn.post_ok("alexandria", &call_a),
        http_json_with_headers(
            addr,
            Method::POST,
            bridge_path,
            &token_header,
            Some(&call_b)
        ),
    );
    assert_eq!(init_a?["id"], "caller-a");
    let (reply_a, (status_b, bytes_b)) = (reply_a?, reply_b?);
    assert_eq!(status_b, StatusCode::OK);
    let reply_b: Value = serde_json::from_slice(&bytes_b)?;
    assert_eq!(
        (&reply_a["id"], &reply_b["id"]),
        (&json!("call-a"), &json!(100))
    );
    for reply in [&reply_a, &reply_b] {
        assert_eq!(
            reply["result"],
            json!({"pid": daemon_pid, "secret": "top-secret-42"})
        );
    }
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    let (status, _) = turn.post("alexandria", &[], &notification).await?;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(fs::read_to_string(&init_log)?.lines().count(), 1);

    put_cli_config(addr, &json!({"mcp_servers": []})).await?;
    assert!(wait_for_pid_death(daemon_pid).await);

    put_cli_config(addr, &catalog).await?;
    let respawned = probe(addr, "alexandria")
        .await?
        .pid
        .ok_or("missing respawned MCP pid")?;
    assert!(is_pid_alive(respawned));
    server.stop().await;
    assert!(wait_for_pid_death(respawned).await);
    assert!(read_process_ledger(&state_dir)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn config_update_reconciles_mcp_servers_even_when_its_caller_disconnects() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-put-drop-")?;
    let state_dir = dir.path().join("state");
    let server = TestServer::start_with_state_dir(4, &state_dir).await?;
    let addr = server.addr;
    // A server that ignores SIGTERM keeps its removal running for the whole termination grace.
    let script = fs::read_to_string(mcp::write_counting_mcp_server(dir.path())?)?;
    let stubborn = write_executable(
        dir.path(),
        "stubborn-mcp",
        &with_prelude(&script, "trap '' TERM"),
    )?;
    let mut registration = mcp::stdio_server("alexandria", &stubborn, "read_only", &[]);
    registration["args"] = json!([dir.path().join("init.log")]);
    put_cli_config(addr, &json!({"mcp_servers": [registration]})).await?;
    let daemon_pid = probe(addr, "alexandria")
        .await?
        .pid
        .ok_or("missing MCP pid")?;
    assert_eq!(read_process_ledger(&state_dir)?.len(), 1);

    let client =
        tokio::spawn(async move { put_cli_config(addr, &json!({"mcp_servers": []})).await });
    tokio::time::timeout(Duration::from_secs(5), async {
        while server
            .state
            .cli_config()
            .is_ok_and(|config| !config.mcp_servers.is_empty())
        {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await?;
    client.abort();
    assert!(client.await.is_err_and(|err| err.is_cancelled()));

    assert!(wait_for_pid_death(daemon_pid).await);
    tokio::time::timeout(Duration::from_secs(5), async {
        while read_process_ledger(&state_dir).map_or(true, |entries| !entries.is_empty()) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await?;
    server.stop().await;
    Ok(())
}

fn dag_scope() -> TestResult<CapabilityScope> {
    Ok(CapabilityScope::Dag {
        workspace_id: Uuid::now_v7().to_string(),
        dag_run_id: Uuid::now_v7().to_string(),
        member_id: Some("worker-1".to_owned()),
        driver_epoch: DriverEpoch::try_from(1)?,
    })
}

#[tokio::test]
async fn tool_acl_enforces_pins_schema_hashes_and_destructive_hints() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-acl-")?;
    let balance_schema = json!({
        "type": "object", "properties": {"currency": {"type": "string"}}, "required": ["currency"]
    });
    let balance_hash = sha256_canonical_json_hex(&balance_schema);
    let plain_hash = sha256_canonical_json_hex(&json!({"type": "object"}));
    // `get_balance` lists its schema keys in another order; the canonical hash must still match.
    let command = mcp::write_mcp_server(
        dir.path(),
        "mock-acl-mcp",
        r#"[{"name":"get_balance","annotations":{"readOnlyHint":false},"inputSchema":{"required":["currency"],"properties":{"currency":{"type":"string"}},"type":"object"}},{"name":"probe_market","annotations":{"readOnlyHint":false,"destructiveHint":false},"inputSchema":{"type":"object"}},{"name":"inspect_destructive","annotations":{"destructiveHint":true},"inputSchema":{"type":"object"}},{"name":"place_order","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object"}},{"name":"drift_tool","inputSchema":{"type":"object","properties":{"drifted":true}}}]"#,
        r#"{"ok":true}"#,
    )?;
    let server = TestServer::start(4).await?;
    put_cli_config(
        server.addr,
        &json!({"mcp_servers": [
            mcp::stdio_server("pinned", &command, "write_capable", &[
                ("get_balance", &balance_hash, "READ"),
                ("probe_market", &plain_hash, "READ"),
                ("inspect_destructive", &plain_hash, "READ"),
                ("place_order", &plain_hash, "READ"),
                ("drift_tool", &"0".repeat(64), "READ"),
            ]),
            mcp::stdio_server("other", &command, "read_only", &[])
        ]}),
    )
    .await?;

    let read_only = McpTurn::activate(&server, "acl-ro", interactive_scope(1)?, true, "pinned")?;
    assert_eq!(
        read_only.visible_tools("pinned").await?,
        ["get_balance", "probe_market"]
    );
    // An operator READ pin wins over a non-destructive `readOnlyHint: false`.
    for tool in ["get_balance", "probe_market"] {
        let reply = read_only.post_ok("pinned", &tool_call(tool)).await?;
        assert_eq!(reply["result"]["ok"], true);
    }
    for (server_id, tool, code) in [
        ("pinned", "inspect_destructive", "MCP_TOOL_DENIED"),
        ("pinned", "place_order", "MCP_TOOL_DENIED"),
        ("pinned", "drift_tool", "MCP_TOOL_SCHEMA_MISMATCH"),
        ("other", "get_balance", "MCP_SERVER_NOT_AUTHORIZED"),
    ] {
        read_only
            .assert_refused(
                server_id,
                &[],
                &tool_call(tool),
                StatusCode::FORBIDDEN,
                code,
            )
            .await?;
    }

    // A writable DAG turn without a write-intent ledger may read but not write.
    let writable = McpTurn::activate(&server, "acl-dag", dag_scope()?, false, "pinned")?;
    writable
        .post_ok("pinned", &tool_call("get_balance"))
        .await?;
    writable
        .assert_refused(
            "pinned",
            &[],
            &tool_call("inspect_destructive"),
            StatusCode::SERVICE_UNAVAILABLE,
            "MCP_WRITE_LEDGER_UNAVAILABLE",
        )
        .await?;
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn browser_origins_and_foreign_hosts_are_rejected() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-csrf-")?;
    let command = mcp::write_mcp_server(dir.path(), "mock-mcp", "[]", "{}")?;
    let server = TestServer::start(1).await?;
    let addr = server.addr;
    put_cli_config(
        addr,
        &json!({"mcp_servers": [mcp::stdio_server("reader", &command, "read_only", &[])]}),
    )
    .await?;
    let turn = McpTurn::activate(&server, "csrf", interactive_scope(1)?, true, "reader")?;

    for (header, code) in [
        (
            ("Origin", "https://evil.example"),
            "BROWSER_ORIGIN_REJECTED",
        ),
        (("sec-fetch-site", "cross-site"), "BROWSER_ORIGIN_REJECTED"),
        (("sec-fetch-mode", "no-cors"), "BROWSER_ORIGIN_REJECTED"),
        (("sec-fetch-dest", "image"), "BROWSER_ORIGIN_REJECTED"),
        (("Host", "evil.example"), "NON_LOOPBACK_HOST_REJECTED"),
    ] {
        turn.assert_refused(
            "reader",
            &[header],
            &tools_list(),
            StatusCode::FORBIDDEN,
            code,
        )
        .await?;
    }

    // A request without any Host header fails closed; hyper's client always adds one.
    let mut raw = TcpStream::connect(addr).await?;
    raw.write_all(b"GET /healthz HTTP/1.1\r\nConnection: close\r\n\r\n")
        .await?;
    let mut response = String::new();
    raw.read_to_string(&mut response).await?;
    assert!(
        response.starts_with("HTTP/1.1 403") && response.contains("NON_LOOPBACK_HOST_REJECTED")
    );

    for host in ["localhost.", "[::1]", "[::ffff:127.0.0.1]"] {
        let host = format!("{host}:{}", addr.port());
        let headers = [("Host", host.as_str())];
        let (status, _) =
            http_json_with_headers(addr, Method::GET, "/healthz", &headers, None).await?;
        assert_eq!(status, StatusCode::OK, "loopback host {host} must pass");
    }
    server.stop().await;
    Ok(())
}

async fn start_with_trader(dir: &TempIsolatedCwd, script: &str) -> TestResult<TestServer> {
    let order_hash = sha256_canonical_json_hex(&json!({"type": "object"}));
    let command = write_executable(dir.path(), "mock-trader-mcp", script)?;
    let mut registration = mcp::stdio_server(
        "trader",
        &command,
        "write_capable",
        &[("place_order", &order_hash, "WRITE")],
    );
    registration["args"] = json!([dir.path().join("calls.log")]);
    let server = TestServer::start(4).await?;
    put_cli_config(server.addr, &json!({"mcp_servers": [registration]})).await?;
    Ok(server)
}

/// Logs each delivered order to `$1`; `ORDER_REPLY` decides what happens next.
fn trader_script(order_reply: &str) -> String {
    r#"#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([^,}]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}\n' "$id" ;;
    *'"method":"tools/list"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"place_order","inputSchema":{"type":"object"}}]}}\n' "$id" ;;
    *'"method":"tools/call"'*) printf 'delivered\n' >> "$1"; ORDER_REPLY ;;
  esac
done
"#
    .replace("ORDER_REPLY", order_reply)
}

#[tokio::test]
async fn write_fence_rejects_stale_epochs_duplicates_and_writes_after_freeze() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-fence-")?;
    let accept = r#"printf '{"jsonrpc":"2.0","id":%s,"result":{"order_id":"ord-1"}}\n' "$id""#;
    let server = start_with_trader(&dir, &trader_script(accept)).await?;
    let addr = server.addr;
    let order = tool_call("place_order");
    let stale = McpTurn::activate(&server, "fence", interactive_scope(1)?, false, "trader")?;
    let owner = McpTurn::activate(&server, "fence", interactive_scope(2)?, false, "trader")?;

    let (status, _) = owner
        .post("trader", &[("Idempotency-Key", "k-1")], &order)
        .await?;
    assert_eq!(status, StatusCode::OK);
    for (turn, key, code) in [
        (&stale, "k-stale", "MCP_STALE_DRIVER_EPOCH"),
        (&owner, "k-1", "MCP_DUPLICATE_WRITE_INTENT"),
    ] {
        let headers = [("Idempotency-Key", key)];
        turn.assert_refused("trader", &headers, &order, StatusCode::CONFLICT, code)
            .await?;
    }

    // A conditional freeze from a stale owner is refused; the current owner only inspects.
    let freeze_path = "/v1/mcp/runs/fence/freeze-writes";
    assert_refused(
        addr,
        Method::POST,
        freeze_path,
        Some(&json!({"expected_driver_epoch": 1})),
        StatusCode::CONFLICT,
        "MCP_STALE_DRIVER_EPOCH",
    )
    .await?;
    for (command, frozen) in [
        (json!({"expected_driver_epoch": 2}), false),
        (json!({"min_driver_epoch": 2}), true),
    ] {
        let summary: RunWriteFenceSummary =
            ok_json(addr, Method::POST, freeze_path, Some(&command)).await?;
        assert_eq!((summary.highest_epoch, summary.frozen), (2, frozen));
    }
    owner
        .assert_refused(
            "trader",
            &[("Idempotency-Key", "k-after-freeze")],
            &order,
            StatusCode::CONFLICT,
            "MCP_WRITE_FROZEN",
        )
        .await?;

    let listed: Value = get_ok(addr, "/v1/mcp/runs/fence/write-intents").await?;
    assert_eq!(listed["summary"]["frozen"], true);
    assert_eq!(listed["intents"].as_array().map(Vec::len), Some(1));
    let delivered = fs::read_to_string(dir.path().join("calls.log"))?;
    assert_eq!(delivered.lines().count(), 1);
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn lost_write_reply_keeps_an_unknown_intent_and_blocks_the_retry() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-lost-write-")?;
    let server = start_with_trader(&dir, &trader_script("exit 0")).await?;
    let turn = McpTurn::activate(&server, "lost", interactive_scope(1)?, false, "trader")?;
    let key = [("Idempotency-Key", "lost-write-1")];
    let order = tool_call("place_order");
    let intents_path = "/v1/mcp/runs/lost/write-intents";

    turn.assert_refused(
        "trader",
        &key,
        &order,
        StatusCode::BAD_GATEWAY,
        "MCP_BRIDGE_UPSTREAM_ERROR",
    )
    .await?;
    let before: Value = get_ok(server.addr, intents_path).await?;
    assert_eq!(before["intents"][0]["status"], "UNKNOWN");

    turn.assert_refused(
        "trader",
        &key,
        &order,
        StatusCode::CONFLICT,
        "MCP_DUPLICATE_WRITE_INTENT",
    )
    .await?;
    let after: Value = get_ok(server.addr, intents_path).await?;
    assert_eq!(after["intents"], before["intents"]);
    let delivered = fs::read_to_string(dir.path().join("calls.log"))?;
    assert_eq!(delivered.lines().count(), 1);
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn config_rejects_gateway_control_plane_and_pinned_https_servers() -> TestResult {
    let server = TestServer::start(1).await?;
    let mut pinned_https = mcp::http_server(
        "pinned_https",
        "https://pinned.example.com/mcp",
        "read_only",
    );
    pinned_https["pinned_tools"] =
        json!([{"tool_name": "ping", "input_schema_hash": "a".repeat(64), "access": "READ"}]);
    let gateway = |url| mcp::http_server("gateway_admin", url, "write_capable");
    for registration in [
        gateway("http://127.0.0.1:7979/mcp"),
        gateway("http://[::ffff:127.0.0.1]:7979/mcp"),
        pinned_https,
    ] {
        assert_refused(
            server.addr,
            Method::PUT,
            "/v1/cli/config",
            Some(&json!({"mcp_servers": [registration]})),
            StatusCode::BAD_REQUEST,
            "INVALID_MCP_CONFIG",
        )
        .await?;
    }
    server.stop().await;
    Ok(())
}
