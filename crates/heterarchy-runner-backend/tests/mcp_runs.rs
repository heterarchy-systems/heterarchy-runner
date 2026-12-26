//! MCP servers mounted into runs: scope policy, private CLI configs, receipts, telemetry and the
//! orchestration write-intent ledger.

mod support;

use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{Method, StatusCode};
use axum::{Json, Router};
use heterarchy_runner_core::{
    ExecutionStatus, McpServerProbeResponse, ProtectedRunOutcome, TempIsolatedCwd,
    sha256_canonical_json_hex,
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use uuid::Uuid;

use support::mcp;
use support::scripts::{self, write_executable};
use support::sse::stream_run;
use support::{
    HangingCli, TestResult, TestServer, assert_refused, cancel_run, get_ok, ok_json, post_run_json,
    put_cli_config, run_body, wait_for_pid_death,
};

fn mounted_run(run_id: &str, codex: &Path, approval_mode: &str, policy: Value) -> Value {
    let mut body = run_body(run_id, "codex", codex, "use the tools");
    body["approval_mode"] = json!(approval_mode);
    body["mcp_mount_policy"] = policy;
    body
}

fn plain_schema_hash() -> String {
    sha256_canonical_json_hex(&json!({"type": "object"}))
}

/// Codex mock that calls `tools/list` and then every tool in `calls` through its mounted bridge.
fn write_bridge_calling_codex(
    dir: &Path,
    server_id: &str,
    calls: &[&str],
    prelude: &str,
) -> TestResult<PathBuf> {
    let mut requests = format!("post '{}' none\n", mcp::tools_list());
    for tool in calls {
        writeln!(requests, "post '{}' dag-ord-1", mcp::tool_call(tool))?;
    }
    write_executable(
        dir,
        "bridge-codex",
        &format!(
            r#"#!/bin/sh
{prelude}
for a in "$@"; do
  case "$a" in mcp_servers.{server_id}.url=*) url=$(printf '%s' "${{a#*=}}" | tr -d '"') ;; esac
done
post() {{
  last=$(/usr/bin/curl -sS -X POST "$url" -H "Content-Type: application/json" \
    -H "Authorization: Bearer $HETERARCHY_MCP_BRIDGE_TOKEN" -H "Idempotency-Key: $2" -d "$1" | tr '"' "'")
}}
{requests}printf '{{"type":"item.completed","item":{{"type":"agent_message","text":"last=%s"}}}}\n' "$last"
printf '{{"type":"turn.completed"}}\n'
"#
        ),
    )
}

fn write_config_inspecting_claude(dir: &Path) -> TestResult<PathBuf> {
    write_executable(
        dir,
        "inspecting-claude",
        r#"#!/bin/sh
cfg=""; prev=""
for a in "$@"; do [ "$prev" = "--mcp-config" ] && cfg="$a"; prev="$a"; done
mode=$(stat -f '%Lp' "$cfg" 2>/dev/null || stat -c '%a' "$cfg")
has_auth=0; grep -q 'Authorization' "$cfg" && has_auth=1
argv_safe=$(printf '%s' "$*" | tr '"' "'")
printf '{"type":"result","subtype":"success","is_error":false,"result":"%s|mode=%s auth=%s|%s"}\n' "$cfg" "$mode" "$has_auth" "$argv_safe"
"#,
    )
}

fn write_config_inspecting_agy(dir: &Path) -> TestResult<PathBuf> {
    write_executable(
        dir,
        "inspecting-agy",
        r#"#!/bin/sh
first="$1"; cfg=""; gdir=""; prev=""
for a in "$@"; do
  [ "$prev" = "--settings" ] && cfg="$a"
  [ "$prev" = "--gemini_dir" ] && gdir="$a"
  prev="$a"
done
mcp_cfg="$gdir/config/mcp_config.json"
mode_of() { stat -f '%Lp' "$1" 2>/dev/null || stat -c '%a' "$1"; }
has() { if grep -Fq "$1" "$2"; then echo 1; else echo 0; fi; }
markers=0; [ -f "$gdir/config/.migrated" ] && [ -f "$gdir/antigravity-cli/settings.json" ] && [ -f "$gdir/antigravity-cli/last_check.timestamp" ] && markers=1
argv_safe=$(printf '%s' "$*" | tr '"' "'")
printf '{"event":"result","result":{"status":"SUCCESS","response":"%s|%s|first=%s mode=%s mcp_mode=%s allow=%s mcp_deny=%s write_deny=%s mcp_servers=%s url=%s auth=%s markers=%s|%s"}}\n' \
  "$cfg" "$gdir" "$first" "$(mode_of "$cfg")" "$(mode_of "$mcp_cfg")" "$(has 'mcp(ro_stdio/*)' "$cfg")" "$(has 'mcp(*)' "$cfg")" "$(has 'write_file(*)' "$cfg")" "$(has mcpServers "$cfg")" "$(has /v1/mcp/bridge/ro_stdio "$mcp_cfg")" "$(has 'Bearer ' "$mcp_cfg")" "$markers" "$argv_safe"
"#,
    )
}

#[tokio::test]
async fn mounts_reach_every_cli_through_private_temporary_configs_without_leaking_secrets()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-mounts-")?;
    let state_dir = dir.path().join("state");
    let secret = "super-secret-value-123";
    let codex = write_executable(dir.path(), "echo-codex", scripts::CODEX_ECHO_ARGV)?;
    let claude = write_config_inspecting_claude(dir.path())?;
    let agy = write_config_inspecting_agy(dir.path())?;
    let mut stdio = mcp::stdio_server(
        "ro_stdio",
        &mcp::write_counting_mcp_server(dir.path())?,
        "read_only",
        &[],
    );
    stdio["args"] = json!([dir.path().join("init.log")]);
    stdio["env"] = json!({"MCP_SECRET_TOKEN": secret});
    let remote = mcp::http_server("rw_http", "https://mcp.example.com/rpc", "write_capable");
    let server = TestServer::start_with_state_dir(4, &state_dir).await?;
    let addr = server.addr;
    let config_path = "/v1/cli/config";

    // Secrets are redacted in every response, yet survive a GET -> PUT round trip on 0600 disk.
    let echoed: Value = ok_json(
        addr,
        Method::PUT,
        config_path,
        Some(&json!({"mcp_servers": [stdio, remote]})),
    )
    .await?;
    let listed: Value = get_ok(addr, "/v1/mcp/servers").await?;
    let fetched: Value = get_ok(addr, config_path).await?;
    for response in [&echoed, &listed, &fetched] {
        assert!(!response.to_string().contains(secret));
    }
    assert!(echoed.to_string().contains("[REDACTED]"));
    assert!(listed.to_string().contains("MCP_SECRET_TOKEN"));
    put_cli_config(addr, &fetched).await?;
    let on_disk = state_dir.join("cli_config.json");
    assert_eq!(fs::metadata(&on_disk)?.permissions().mode() & 0o777, 0o600);
    assert!(fs::read_to_string(&on_disk)?.contains(secret));

    let mounted = post_run_json(
        addr,
        mounted_run(
            "mount-codex",
            &codex,
            "workspace-write",
            json!({"server_ids": ["ro_stdio", "rw_http"]}),
        ),
    )
    .await?;
    let reply = mounted.reply.ok_or("missing codex reply")?;
    let (token, argv) = reply
        .strip_prefix("tok=")
        .and_then(|rest| rest.split_once(" argv="))
        .ok_or("malformed codex reply")?;
    assert!(token.starts_with("v1.") && !argv.contains(token));
    assert!(argv.contains("mcp_servers.ro_stdio.bearer_token_env_var="));

    let read_only_mount = |run_id: &str, provider: &str, bin: &Path| {
        let mut body = run_body(run_id, provider, bin, "hi");
        body["approval_mode"] = json!("read-only");
        body["mcp_mount_policy"] = json!({"server_ids": ["ro_stdio"]});
        body
    };
    let mounted = post_run_json(addr, read_only_mount("mount-claude", "claude", &claude)).await?;
    let reply = mounted.reply.ok_or("missing claude reply")?;
    let [config, facts, argv] = reply.splitn(3, '|').collect::<Vec<_>>()[..] else {
        return Err(format!("malformed claude reply: {reply}").into());
    };
    assert_eq!(facts, "mode=600 auth=1");
    assert!(argv.contains("mcp__ro_stdio__*") && !argv.contains("--safe-mode"));
    assert!(!config.is_empty() && !Path::new(config).exists());

    let mounted = post_run_json(addr, read_only_mount("mount-agy", "agy", &agy)).await?;
    let reply = mounted.reply.ok_or("missing agy reply")?;
    let [settings, gemini_dir, facts, argv] = reply.splitn(4, '|').collect::<Vec<_>>()[..] else {
        return Err(format!("malformed agy reply: {reply}").into());
    };
    assert_eq!(
        facts,
        "first=--gemini_dir mode=600 mcp_mode=600 allow=1 mcp_deny=0 write_deny=1 mcp_servers=0 url=1 auth=1 markers=1"
    );
    assert!(!argv.contains("v1."));
    for temporary in [settings, gemini_dir] {
        assert!(!temporary.is_empty() && !Path::new(temporary).exists());
    }
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn changed_mount_policy_replaces_the_warm_process_and_its_private_gemini_dir() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-warm-")?;
    let gdir_log = dir.path().join("gemini-dirs.txt");
    let agy = write_executable(
        dir.path(),
        "warm-agy",
        &format!(
            r#"#!/bin/sh
gdir=""; prev=""
for a in "$@"; do [ "$prev" = "--gemini_dir" ] && gdir="$a"; prev="$a"; done
printf '%s\n' "$gdir" >> '{}'
while IFS= read -r line; do
  mcp=0; grep -Fq '/v1/mcp/bridge/reader' "$gdir/config/mcp_config.json" 2>/dev/null && mcp=1
  printf '{{"event":"result","result":{{"status":"SUCCESS","response":"mcp=%s"}}}}\n' "$mcp"
done
"#,
            gdir_log.display()
        ),
    )?;
    let command = mcp::write_mcp_server(dir.path(), "mock-mcp", r#"[{"name":"read_doc"}]"#, "{}")?;
    let server = TestServer::start(4).await?;
    put_cli_config(
        server.addr,
        &json!({"mcp_servers": [mcp::stdio_server("reader", &command, "read_only", &[])]}),
    )
    .await?;

    let turn = |run_id: &str, mount: bool| {
        let mut body = run_body(run_id, "agy", &agy, "turn");
        body["session_key"] = json!("warm-room");
        if mount {
            body["mcp_mount_policy"] = json!({"server_ids": ["reader"]});
        }
        post_run_json(server.addr, body)
    };
    let bare = turn("warm-1", false).await?;
    let mounted = turn("warm-2", true).await?;
    let reused = turn("warm-3", true).await?;
    for (response, expected) in [(&bare, "mcp=0"), (&mounted, "mcp=1"), (&reused, "mcp=1")] {
        assert_eq!(response.reply.as_deref(), Some(expected));
    }
    let bare_pid = bare.pid.ok_or("missing bare pid")?;
    let mounted_pid = mounted.pid.ok_or("missing mounted pid")?;
    assert!(!mounted.warm_hit && mounted_pid != bare_pid);
    assert!(wait_for_pid_death(bare_pid).await);
    assert!(reused.warm_hit && reused.pid == Some(mounted_pid));

    let logged = fs::read_to_string(&gdir_log)?;
    let [bare_dir, mounted_dir] = logged.lines().map(Path::new).collect::<Vec<_>>()[..] else {
        return Err(format!("expected two spawns: {logged}").into());
    };
    assert!(!bare_dir.exists() && mounted_dir.exists());
    server.stop().await;
    assert!(wait_for_pid_death(mounted_pid).await);
    assert!(!mounted_dir.exists());
    Ok(())
}

#[tokio::test]
async fn run_that_waited_for_a_slot_does_not_start_a_server_removed_meanwhile() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-stale-prewarm-")?;
    let init_log = dir.path().join("init.log");
    let holder = HangingCli::write(dir.path(), "holder")?;
    let codex = write_executable(dir.path(), "fast-codex", scripts::CODEX_OK)?;
    let command = mcp::write_counting_mcp_server(dir.path())?;
    let mut reader = mcp::stdio_server("reader", &command, "read_only", &[]);
    reader["args"] = json!([init_log]);
    let server = TestServer::start(1).await?;
    let addr = server.addr;
    put_cli_config(addr, &json!({"mcp_servers": [reader]})).await?;

    let held_body = run_body("holder", "codex", &holder.bin, "hang");
    let held = tokio::spawn(async move { post_run_json(addr, held_body).await });
    holder.running_pids().await?;
    let mut body = mounted_run(
        "queued",
        &codex,
        "read-only",
        json!({"server_ids": ["reader"]}),
    );
    body["acquire_timeout_ms"] = json!(10_000);
    // A protected run shows when it has read the config and is waiting: its receipt is pending.
    body["target_runner_instance_id"] = json!(server.state.runner_instance_id());
    let queued = tokio::spawn(async move { post_run_json(addr, body).await });
    tokio::time::timeout(Duration::from_secs(5), async {
        while server
            .state
            .protected_run_receipt_async("queued")
            .await
            .outcome
            != ProtectedRunOutcome::Pending
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;

    put_cli_config(addr, &json!({"mcp_servers": []})).await?;
    assert!(cancel_run(addr, "holder").await?);
    held.await??;
    let response = queued.await??;
    assert_eq!(response.reply.as_deref(), Some("codex-ok"), "{response:?}");
    assert!(!init_log.exists(), "a removed server was started");
    server.stop().await;
    Ok(())
}

/// Return the ids whose `mcp_servers.<id>.url=` appears in the echoed argv, in argv order.
async fn mounted_ids(addr: SocketAddr, body: Value) -> TestResult<Vec<String>> {
    let response = post_run_json(addr, body).await?;
    assert_eq!(response.execution_status, ExecutionStatus::Completed);
    let argv = response.reply.ok_or("missing echoed argv")?;
    Ok(argv
        .split("mcp_servers.")
        .skip(1)
        .filter_map(|rest| Some(rest.split_once(".url=")?.0))
        .filter(|id| !id.contains(['.', '=', ' ']))
        .map(ToOwned::to_owned)
        .collect())
}

#[tokio::test]
async fn scope_auto_mounts_only_matching_servers_and_explicit_policies_stay_in_scope() -> TestResult
{
    let dir = TempIsolatedCwd::new("heterarchy-mcp-scope-")?;
    let codex = write_executable(dir.path(), "echo-codex", scripts::CODEX_ECHO_ARGV)?;
    let (home_ws, other_ws) = (
        "2d89ddca-c911-4263-bd0a-b3322ee6d9ef",
        "fa4d3418-6e8c-4ffe-8a6a-b645a7c20a34",
    );
    let remote = |id: &str, access: &str| {
        mcp::http_server(id, &format!("https://{id}.example.com/mcp"), access)
    };
    let scoped = |mut registration: Value| {
        registration["scope"] = json!("workspace");
        registration["workspace_ids"] = json!([home_ws]);
        registration
    };
    let mut disabled = scoped(remote("ws_off", "read_only"));
    disabled["enabled"] = json!(false);
    let server = TestServer::start(4).await?;
    let addr = server.addr;
    put_cli_config(
        addr,
        &json!({"mcp_servers": [
            scoped(remote("ws_ro", "read_only")), remote("all_ro", "read_only"),
            remote("all_rw", "write_capable"), scoped(remote("ws_rw", "write_capable")), disabled
        ]}),
    )
    .await?;

    let body = |run_id: &str, mode: &str, workspace: Option<&str>, policy: Value| {
        let mut body = mounted_run(run_id, &codex, mode, policy);
        if let Some(id) = workspace {
            body["env_context"] = json!({"workspace_id": id});
        }
        body
    };
    let auto = json!({"scope_auto": true});
    for (run_id, mode, workspace, policy, expected) in [
        (
            "ro-home",
            "read-only",
            Some(home_ws),
            &auto,
            &["all_ro", "ws_ro"][..],
        ),
        ("ro-other", "read-only", Some(other_ws), &auto, &["all_ro"]),
        ("ro-none", "read-only", None, &auto, &["all_ro"]),
        (
            "rw-home",
            "workspace-write",
            Some(home_ws),
            &auto,
            &["all_ro", "all_rw", "ws_ro", "ws_rw"],
        ),
        ("omitted", "read-only", Some(home_ws), &Value::Null, &[]),
        (
            "explicit-empty",
            "read-only",
            Some(home_ws),
            &json!({"server_ids": []}),
            &[],
        ),
    ] {
        let mounted = mounted_ids(addr, body(run_id, mode, workspace, policy.clone())).await?;
        assert_eq!(mounted, expected, "{run_id}");
    }

    for (run_id, workspace) in [("scope-other", Some(other_ws)), ("scope-none", None)] {
        let refused = assert_refused(
            addr,
            Method::POST,
            "/v1/runs",
            Some(&body(
                run_id,
                "read-only",
                workspace,
                json!({"server_ids": ["ws_ro"]}),
            )),
            StatusCode::BAD_REQUEST,
            "INVALID_RUN_REQUEST",
        )
        .await?;
        assert!(refused.message.contains("out of scope for workspace"));
    }
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn read_only_runs_mount_write_capable_servers_only_through_read_pins() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-readpin-")?;
    let codex = write_executable(dir.path(), "echo-codex", scripts::CODEX_ECHO_ARGV)?;
    let command = mcp::write_mcp_server(dir.path(), "mock-mcp", "[]", "{}")?;
    let server = TestServer::start(4).await?;
    let addr = server.addr;
    put_cli_config(
        addr,
        &json!({"mcp_servers": [
            mcp::stdio_server("pinned", &command, "write_capable", &[("query_state", &plain_schema_hash(), "READ")]),
            mcp::stdio_server("unpinned", &command, "write_capable", &[]),
            mcp::http_server("remote_ro", "https://remote.example.com/mcp", "read_only"),
            mcp::http_server("remote_rw", "https://remote.example.com/rpc", "write_capable"),
            mcp::http_server("local_http", "http://127.0.0.1:1/mcp", "read_only")
        ]}),
    )
    .await?;

    let auto = post_run_json(
        addr,
        mounted_run("ro-auto", &codex, "read-only", json!({"scope_auto": true})),
    )
    .await?;
    let argv = auto.reply.ok_or("missing echoed argv")?;
    // Loopback servers go through the ACL bridge; remote https servers are mounted directly.
    for present in [
        "/v1/mcp/bridge/pinned",
        "query_state",
        "/v1/mcp/bridge/local_http",
        "https://remote.example.com/mcp",
    ] {
        assert!(argv.contains(present), "missing {present} in {argv}");
    }
    for absent in [
        "mcp_servers.unpinned.",
        "mcp_servers.remote_rw.",
        "/v1/mcp/bridge/remote_ro",
        "mcp_servers.remote_ro.bearer_token_env_var",
    ] {
        assert!(!argv.contains(absent), "unexpected {absent} in {argv}");
    }

    let bad_request = (StatusCode::BAD_REQUEST, "INVALID_RUN_REQUEST");
    for (run_id, policy, (status, code)) in [
        (
            "ro-unpinned",
            json!({"server_ids": ["unpinned"]}),
            bad_request,
        ),
        (
            "ro-remote-rw",
            json!({"server_ids": ["remote_rw"], "require_read_only_mcp": false}),
            bad_request,
        ),
        (
            "ro-digest",
            json!({"server_ids": ["pinned"], "tool_acl_digest": "deadbeef"}),
            (StatusCode::CONFLICT, "MCP_ACL_DIGEST_MISMATCH"),
        ),
    ] {
        assert_refused(
            addr,
            Method::POST,
            "/v1/runs",
            Some(&mounted_run(run_id, &codex, "read-only", policy)),
            status,
            code,
        )
        .await?;
    }
    server.stop().await;
    Ok(())
}

#[derive(Debug)]
struct RecordedRpc {
    path: String,
    authorization: Option<String>,
    body: Value,
}

type RecordedRpcs = Arc<Mutex<Vec<RecordedRpc>>>;

async fn record_ledger_rpc(
    State(recorded): State<RecordedRpcs>,
    request: Request,
) -> Result<Json<Value>, StatusCode> {
    let (parts, body) = request.into_parts();
    let bytes = body
        .collect()
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .to_bytes();
    let body: Value = serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
    let reply = json!({"outcome": "ACCEPTED", "intent_id": body["intent_id"]});
    recorded.lock().await.push(RecordedRpc {
        path: parts.uri.path().to_owned(),
        authorization: parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned),
        body,
    });
    Ok(Json(reply))
}

async fn spawn_mock_ledger() -> TestResult<(SocketAddr, RecordedRpcs, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let recorded = RecordedRpcs::default();
    let app = Router::new()
        .fallback(record_ledger_rpc)
        .with_state(Arc::clone(&recorded));
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((addr, recorded, task))
}

async fn put_trader(server: &TestServer, dir: &Path) -> TestResult {
    let command = mcp::write_mcp_server(
        dir,
        "mock-trader-mcp",
        r#"[{"name":"place_order","inputSchema":{"type":"object"}}]"#,
        r#"{"order_id":"ord-777"}"#,
    )?;
    let hash = plain_schema_hash();
    let trader = mcp::stdio_server(
        "trader",
        &command,
        "write_capable",
        &[("place_order", &hash, "WRITE")],
    );
    let reader = mcp::stdio_server(
        "reader",
        &command,
        "read_only",
        &[("query_state", &hash, "READ")],
    );
    put_cli_config(server.addr, &json!({"mcp_servers": [trader, reader]})).await?;
    Ok(())
}

/// Writable DAG run with a complete write-intent context; tests break single fields.
fn dag_write_run(run_id: &str, codex: &Path, ledger_addr: &str, token: &str) -> Value {
    let (workspace_id, dag_run_id) = (Uuid::now_v7(), Uuid::now_v7());
    let mut body = mounted_run(
        run_id,
        codex,
        "workspace-write",
        json!({"server_ids": ["trader"], "require_read_only_mcp": false, "role": "worker"}),
    );
    body["driver_epoch"] = json!(3);
    body["env_context"] = json!({
        "workspace_id": workspace_id, "dag_run_id": dag_run_id, "dag_member_id": "worker-1"
    });
    body["write_intent_ledger"] = json!({
        "orchestration_backend_addr": ledger_addr, "internal_token": token,
        "dag_run_id": dag_run_id, "workspace_id": workspace_id
    });
    body
}

#[tokio::test]
async fn dag_writes_are_recorded_in_the_ledger_without_exposing_its_token() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-ledger-")?;
    let (ledger_addr, recorded, ledger_task) = spawn_mock_ledger().await?;
    let env_log = dir.path().join("child-env.txt");
    let codex = write_bridge_calling_codex(
        dir.path(),
        "trader",
        &["place_order"],
        &format!("env > '{}'", env_log.display()),
    )?;
    let server = TestServer::start(4).await?;
    put_trader(&server, dir.path()).await?;

    let token = "orch-internal-secret-per-boot-987654321";
    let mut body = dag_write_run("dag-write", &codex, &ledger_addr.to_string(), token);
    body["env_context"]["orchestration_backend_addr"] = json!(ledger_addr.to_string());
    let dag_run_id = body["env_context"]["dag_run_id"]
        .as_str()
        .ok_or("missing dag_run_id")?
        .to_owned();
    let response = post_run_json(server.addr, body).await?;
    assert_eq!(response.execution_status, ExecutionStatus::Completed);
    assert!(
        response
            .reply
            .as_deref()
            .is_some_and(|reply| reply.contains("ord-777"))
    );

    let child_env = fs::read_to_string(&env_log)?;
    assert!(!child_env.contains("HETERARCHY_ORCHESTRATION_BEARER_FILE"));
    assert!(!child_env.contains(token));

    let rpcs = recorded.lock().await;
    let [begin, sent, confirmed] = &rpcs[..] else {
        return Err(format!("expected begin, SENT and CONFIRMED: {rpcs:?}").into());
    };
    let bearer = format!("Bearer {token}");
    for rpc in [begin, sent, confirmed] {
        assert_eq!(rpc.authorization.as_ref(), Some(&bearer));
    }
    assert_eq!(
        begin.path,
        format!("/internal/v1/dag-runs/{dag_run_id}/mcp-write-intents/begin")
    );
    assert_eq!(begin.body["driver_epoch"], 3);
    assert_eq!(begin.body["idempotency_key"], "dag-ord-1");
    assert_eq!(begin.body["tool_name"], "place_order");
    for (rpc, from, next) in [(sent, "INTENDED", "SENT"), (confirmed, "SENT", "CONFIRMED")] {
        assert!(rpc.path.ends_with("/transition"));
        assert_eq!(
            (&rpc.body["expected_from"], &rpc.body["next_status"]),
            (&json!(from), &json!(next))
        );
    }

    let receipt = response.mcp_receipt.ok_or("missing mcp_receipt")?;
    let [trader] = &receipt.servers[..] else {
        return Err("expected one server receipt".into());
    };
    assert_eq!(trader.server_id, "trader");
    assert!(trader.bridged && trader.initialized && trader.tools_count == Some(1));
    assert_eq!((trader.tool_calls_ok, trader.tool_calls_failed), (1, 0));
    assert_eq!(trader.tools_called, ["place_order"]);

    ledger_task.abort();
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn invalid_write_intent_context_is_refused_before_spawn_or_slot() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-failfast-")?;
    let canary = dir.path().join("spawned.flag");
    let codex = write_executable(
        dir.path(),
        "canary-codex",
        &scripts::with_prelude(scripts::CODEX_OK, &format!("touch '{}'", canary.display())),
    )?;
    let server = TestServer::start(1).await?;
    put_trader(&server, dir.path()).await?;

    let valid = |run_id: &str| dag_write_run(run_id, &codex, "127.0.0.1:1", "tok-1");
    let mut missing_ledger = valid("missing-ledger");
    missing_ledger["write_intent_ledger"] = Value::Null;
    let mut missing_epoch = valid("missing-epoch");
    missing_epoch["driver_epoch"] = Value::Null;
    for protected in [&mut missing_ledger, &mut missing_epoch] {
        protected["target_runner_instance_id"] = json!(server.state.runner_instance_id());
    }
    let mut remote_ledger = valid("remote-ledger");
    remote_ledger["write_intent_ledger"]["orchestration_backend_addr"] = json!("10.0.0.1:8788");
    let mut empty_token = valid("empty-token");
    empty_token["write_intent_ledger"]["internal_token"] = json!("");
    let mut foreign_dag = valid("foreign-dag");
    foreign_dag["write_intent_ledger"]["dag_run_id"] = json!(Uuid::now_v7());

    for (path, body) in [
        ("/v1/runs", missing_ledger),
        ("/v1/runs/stream", missing_epoch),
        ("/v1/runs", remote_ledger),
        ("/v1/runs", empty_token),
        ("/v1/runs", foreign_dag),
    ] {
        assert_refused(
            server.addr,
            Method::POST,
            path,
            Some(&body),
            StatusCode::BAD_REQUEST,
            "INVALID_WRITE_INTENT_CONTEXT",
        )
        .await?;
        let run_id = &body["run_id"];
        assert!(!canary.exists(), "{run_id} spawned a child");
        assert_eq!(server.state.active_runs_count(), 0, "{run_id} kept a slot");
    }
    // A protected run refused at admission must not stay Pending forever.
    for run_id in ["missing-ledger", "missing-epoch"] {
        let receipt = server.state.protected_run_receipt_async(run_id).await;
        assert_eq!(receipt.outcome, ProtectedRunOutcome::Unknown);
    }

    // Read-only DAG runs need no ledger.
    let mut read_only = valid("read-only-dag");
    read_only["write_intent_ledger"] = Value::Null;
    read_only["approval_mode"] = json!("read-only");
    read_only["mcp_mount_policy"] = json!({"server_ids": ["reader"]});
    let response = post_run_json(server.addr, read_only).await?;
    assert_eq!(response.execution_status, ExecutionStatus::Completed);
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn receipts_and_live_events_report_acl_filtered_tools_and_denied_calls() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-telemetry-")?;
    let command = mcp::write_mcp_server(
        dir.path(),
        "mock-telemetry-mcp",
        r#"[{"name":"zeta_query","inputSchema":{"type":"object"}},{"name":"place_order","inputSchema":{"type":"object"}},{"name":"alpha_query","inputSchema":{"type":"object"}}]"#,
        r#"{"ok":true}"#,
    )?;
    let codex = write_bridge_calling_codex(
        dir.path(),
        "market",
        &["alpha_query", "place_order"],
        "printf '{\"type\":\"thread.started\",\"thread_id\":\"th-tel\"}\\n'",
    )?;
    let hash = plain_schema_hash();
    let server = TestServer::start(4).await?;
    put_cli_config(
        server.addr,
        &json!({"mcp_servers": [mcp::stdio_server("market", &command, "write_capable", &[
            ("zeta_query", &hash, "READ"),
            ("alpha_query", &hash, "READ"),
            ("place_order", &hash, "WRITE"),
        ])]}),
    )
    .await?;

    // `started` lists tools only once a probe or an earlier turn observed them.
    let probed: McpServerProbeResponse = ok_json(
        server.addr,
        Method::POST,
        "/v1/mcp/servers/market/probe",
        None,
    )
    .await?;
    assert_eq!(probed.tools_count, Some(3));

    // The writable run comes second: a read-only run must not narrow the shared daemon's view.
    for (run_id, mode, visible, order_status, calls) in [
        (
            "tel-ro",
            "read-only",
            &["alpha_query", "zeta_query"][..],
            "denied",
            (1, 1),
        ),
        (
            "tel-rw",
            "workspace-write",
            &["alpha_query", "place_order", "zeta_query"],
            "ok",
            (2, 0),
        ),
    ] {
        let read_only = mode == "read-only";
        let policy = json!({"server_ids": ["market"], "require_read_only_mcp": read_only});
        let transcript =
            stream_run(server.addr, &mounted_run(run_id, &codex, mode, policy)).await?;

        let [mounted] = &transcript.started()?.mounted_mcp_servers[..] else {
            return Err("expected one mounted server".into());
        };
        assert_eq!(
            (mounted.server_id.as_str(), mounted.transport.as_str()),
            ("market", "stdio")
        );
        assert!(mounted.bridged && mounted.warm_running && mounted.initialized);
        assert_eq!(mounted.read_only_tools, read_only);
        assert_eq!(mounted.available_tools, visible);
        assert_eq!(mounted.tools_count, Some(visible.len()));
        assert_eq!(mounted.last_error, None);

        assert!(transcript.sequences().is_sorted_by(|a, b| a < b));
        let bridge_events: Vec<_> = transcript
            .events
            .iter()
            .filter(|event| event.event_type == "mcp_bridge")
            .map(|event| (event.item_type.as_deref(), event.status.as_deref()))
            .collect();
        assert_eq!(
            bridge_events,
            [
                (Some("mcp__market__alpha_query"), Some("ok")),
                (Some("mcp__market__place_order"), Some(order_status)),
            ]
        );

        let receipt = transcript.response.mcp_receipt.ok_or("missing receipt")?;
        let [summary] = &receipt.servers[..] else {
            return Err("expected one server receipt".into());
        };
        assert_eq!(summary.available_tools, visible);
        assert_eq!((summary.tool_calls_ok, summary.tool_calls_failed), calls);
        assert_eq!(summary.tools_called, ["alpha_query", "place_order"]);
        assert_eq!(
            summary.last_error.is_some(),
            read_only,
            "only the denied call is an error"
        );
    }
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn zero_tool_server_is_reported_unhealthy_until_it_exposes_tools() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-zero-tools-")?;
    let ready = dir.path().join("ready.flag");
    let command = write_executable(
        dir.path(),
        "mock-wrapper-mcp",
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  tools=""; [ -f "{}" ] && tools='{{"name":"get_state","inputSchema":{{"type":"object"}}}}'
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}}}}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"tools":[%s]}}}}\n' "$id" "$tools"
      ;;
  esac
done
"#,
            ready.display()
        ),
    )?;
    let codex = write_bridge_calling_codex(dir.path(), "wrapper", &[], "")?;
    let server = TestServer::start(4).await?;
    let addr = server.addr;
    put_cli_config(
        addr,
        &json!({"mcp_servers": [mcp::stdio_server(
            "wrapper", &command, "read_only", &[("get_state", &plain_schema_hash(), "READ")],
        )]}),
    )
    .await?;
    let probe_path = "/v1/mcp/servers/wrapper/probe";
    let run = |run_id: &str| {
        mounted_run(
            run_id,
            &codex,
            "read-only",
            json!({"server_ids": ["wrapper"]}),
        )
    };
    let reports_no_tools =
        |detail: Option<&str>| detail.is_some_and(|text| text.contains("0 tools"));

    let empty: McpServerProbeResponse = ok_json(addr, Method::POST, probe_path, None).await?;
    assert!(!empty.healthy && empty.initialized && empty.tools_count == Some(0));
    assert!(reports_no_tools(empty.detail.as_deref()));
    let transcript = stream_run(addr, &run("zero-tools")).await?;
    let mounted = &transcript.started()?.mounted_mcp_servers[0];
    assert_eq!(mounted.tools_count, Some(0));
    assert!(mounted.available_tools.is_empty() && reports_no_tools(mounted.last_error.as_deref()));
    let receipt = transcript.response.mcp_receipt.ok_or("missing receipt")?;
    assert_eq!(receipt.servers[0].tools_count, Some(0));
    assert!(reports_no_tools(receipt.servers[0].last_error.as_deref()));

    fs::write(&ready, "ready")?;
    let recovered = post_run_json(addr, run("tools-recovered")).await?;
    let receipt = recovered.mcp_receipt.ok_or("missing receipt")?;
    assert_eq!(receipt.servers[0].available_tools, ["get_state"]);
    assert_eq!(receipt.servers[0].last_error, None);
    let healthy: McpServerProbeResponse = ok_json(addr, Method::POST, probe_path, None).await?;
    assert!(healthy.healthy);
    assert_eq!(
        (healthy.tool_names, healthy.detail),
        (vec!["get_state".to_owned()], None)
    );
    server.stop().await;
    Ok(())
}
