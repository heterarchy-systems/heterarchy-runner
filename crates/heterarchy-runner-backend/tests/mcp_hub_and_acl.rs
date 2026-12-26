use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use axum::body::Bytes;
use axum::http::{Method, StatusCode};
use heterarchy_runner_backend::{ActiveProcessLedgerEntry, RunWriteFenceSummary};
use heterarchy_runner_core::{
    CapabilityScope, CliConfig, DriverEpoch, McpScope, McpServerProbeResponse, TempIsolatedCwd,
    is_pid_alive, sha256_canonical_json_hex,
};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use uuid::Uuid;

mod support;

use support::{
    TestError, TestResult, TestServer, assert_error_envelope, http_json, http_json_with_headers,
    http_status_with_host, issue_and_activate_mcp_turn, post_mcp_bridge, post_run_json,
    put_cli_config, wait_for_pid_death, write_config_mocks, write_executable_script,
    write_mock_acl_mcp_script, write_mock_stdio_mcp_script,
};

fn codex_run(
    run_id: &str,
    codex_bin: &str,
    approval_mode: &str,
    prompt: &str,
    workspace_id: Option<&str>,
    mcp_policy: Option<Value>,
) -> Value {
    let mut body = json!({
        "run_id": run_id,
        "provider": "codex",
        "binary_override": codex_bin,
        "model_id": "gpt-6.2-astra",
        "effect": "high",
        "approval_mode": approval_mode,
        "prompt": prompt
    });
    if let Some(obj) = body.as_object_mut() {
        if let Some(ws) = workspace_id {
            obj.insert("env_context".to_owned(), json!({"workspace_id": ws}));
        }
        if let Some(policy) = mcp_policy {
            obj.insert("mcp_mount_policy".to_owned(), policy);
        }
    }
    body
}

fn write_r2_inspecting_cli_scripts(
    dir: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf, PathBuf), TestError> {
    let claude_path_log = dir.join("claude_cfg_path.txt");
    let agy_path_log = dir.join("agy_cfg_path.txt");
    let fake_codex = write_executable_script(
        dir,
        "fake-r2-codex",
        r#"#!/bin/sh
argv_safe=$(printf '%s' "$*" | tr '"' "'")
printf '{"type":"item.completed","item":{"type":"agent_message","text":"tok=%s argv=%s"}}\n' "${HETERARCHY_MCP_BRIDGE_TOKEN:-missing}" "$argv_safe"
printf '{"type":"turn.completed"}\n'
"#,
    )?;
    let fake_claude = write_executable_script(
        dir,
        "fake-r2-claude",
        &format!(
            r#"#!/bin/sh
cfg=""; prev=""
for a in "$@"; do [ "$prev" = "--mcp-config" ] && cfg="$a"; prev="$a"; done
printf '%s' "$cfg" > '{}'
mode=$(stat -f '%Lp' "$cfg" 2>/dev/null || stat -c '%a' "$cfg")
has_auth=0; grep -q 'Authorization' "$cfg" && has_auth=1
argv_safe=$(printf '%s' "$*" | tr '"' "'")
printf '{{"type":"result","subtype":"success","is_error":false,"result":"mode=%s auth=%s argv=%s"}}\n' "$mode" "$has_auth" "$argv_safe"
"#,
            claude_path_log.display()
        ),
    )?;
    let fake_agy = write_executable_script(
        dir,
        "fake-r2-agy",
        &format!(
            r#"#!/bin/sh
first_flag="$1"; cfg=""; gdir=""; prev=""
for a in "$@"; do
  [ "$prev" = "--settings" ] && cfg="$a"
  [ "$prev" = "--gemini_dir" ] && gdir="$a"
  prev="$a"
done
printf '%s\n%s' "$cfg" "$gdir" > '{}'
mode=$(stat -f '%Lp' "$cfg" 2>/dev/null || stat -c '%a' "$cfg")
mcp_cfg="$gdir/config/mcp_config.json"
mcp_mode=$(stat -f '%Lp' "$mcp_cfg" 2>/dev/null || stat -c '%a' "$mcp_cfg")
has_allow=0; grep -Fq 'mcp(ro_stdio/*)' "$cfg" && has_allow=1
has_mcp_deny=0; grep -Fq 'mcp(*)' "$cfg" && has_mcp_deny=1
has_write_deny=0; grep -Fq 'write_file(*)' "$cfg" && has_write_deny=1
has_mcp_servers=0; grep -Fq 'mcpServers' "$cfg" && has_mcp_servers=1
has_mcp_auth=0; grep -Fq 'Bearer ' "$mcp_cfg" && grep -Fq '/v1/mcp/bridge/ro_stdio' "$mcp_cfg" && has_mcp_auth=1
has_markers=0; [ -f "$gdir/config/.migrated" ] && [ -f "$gdir/antigravity-cli/settings.json" ] && [ -f "$gdir/antigravity-cli/last_check.timestamp" ] && has_markers=1
argv_safe=$(printf '%s' "$*" | tr '"' "'")
printf '{{"event":"result","result":{{"status":"SUCCESS","response":"first=%s mode=%s mcp_mode=%s allow=%s mcp_deny=%s write_deny=%s mcp_servers=%s mcp_auth=%s markers=%s argv=%s"}}}}\n' "$first_flag" "$mode" "$mcp_mode" "$has_allow" "$has_mcp_deny" "$has_write_deny" "$has_mcp_servers" "$has_mcp_auth" "$has_markers" "$argv_safe"
"#,
            agy_path_log.display()
        ),
    )?;
    Ok((
        fake_codex,
        fake_claude,
        fake_agy,
        claude_path_log,
        agy_path_log,
    ))
}

async fn assert_r2_three_cli_mounts(
    addr: SocketAddr,
    fake_codex: &Path,
    fake_claude: &Path,
    fake_agy: &Path,
    claude_path_log: &Path,
    agy_path_log: &Path,
) -> TestResult {
    let (_, codex_resp) = post_run_json(
        addr,
        codex_run(
            "r2-codex-mount",
            &fake_codex.to_string_lossy(),
            "workspace-write",
            "hi",
            None,
            Some(json!({"server_ids": ["ro_stdio", "rw_http"]})),
        ),
    )
    .await?;
    let codex_reply = codex_resp.reply.as_deref().unwrap_or("");
    let (tok_part, argv_part) = codex_reply
        .split_once(" argv=")
        .ok_or("missing codex tok=/argv= delimiter")?;
    let codex_tok = tok_part.strip_prefix("tok=").ok_or("missing tok= prefix")?;
    assert!(codex_tok.starts_with("v1.") && codex_tok.split('.').count() == 3);
    assert!(!argv_part.contains(codex_tok));
    assert!(argv_part.contains("mcp_servers.ro_stdio.bearer_token_env_var="));

    let (_, claude_resp) = post_run_json(
        addr,
        json!({
            "run_id": "r2-claude-mount", "provider": "claude",
            "binary_override": fake_claude.to_string_lossy(), "model_id": "claude-sonnet-4-6",
            "effect": "high", "approval_mode": "read-only", "prompt": "hi",
            "mcp_mount_policy": {"server_ids": ["ro_stdio"]}
        }),
    )
    .await?;
    let claude_reply = claude_resp.reply.as_deref().unwrap_or("");
    assert!(claude_reply.contains("mode=600 auth=1") && !claude_reply.contains("--safe-mode"));
    assert!(claude_reply.contains("mcp__ro_stdio__*"));
    assert!(!PathBuf::from(fs::read_to_string(claude_path_log)?).exists());

    let (_, agy_resp) = post_run_json(
        addr,
        json!({
            "run_id": "r2-agy-mount", "provider": "agy",
            "binary_override": fake_agy.to_string_lossy(), "model_id": "gemini-4-hydrogen",
            "effect": "high", "approval_mode": "read-only", "prompt": "hi",
            "mcp_mount_policy": {"server_ids": ["ro_stdio"]}
        }),
    )
    .await?;
    let agy_reply = agy_resp.reply.as_deref().unwrap_or("");
    assert!(agy_reply.contains(
        "first=--gemini_dir mode=600 mcp_mode=600 allow=1 mcp_deny=0 write_deny=1 mcp_servers=0 mcp_auth=1 markers=1"
    ));
    assert!(
        !agy_reply
            .split_once(" argv=")
            .map_or("", |(_, a)| a)
            .contains("v1.")
    );
    let logged_agy_paths = fs::read_to_string(agy_path_log)?;
    let mut agy_lines = logged_agy_paths.lines();
    let agy_settings_path = PathBuf::from(agy_lines.next().unwrap_or(""));
    let agy_gemini_path = PathBuf::from(agy_lines.next().unwrap_or(""));
    assert!(!agy_settings_path.as_os_str().is_empty() && !agy_settings_path.exists());
    assert!(!agy_gemini_path.as_os_str().is_empty() && !agy_gemini_path.exists());
    Ok(())
}

#[tokio::test]
async fn r2_mcp_catalog_enforces_read_only_confinement_redacts_secrets_and_cleans_temp_configs()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r2-catalog")?;
    let state_dir = dir.path().join("state");
    let fake_mcp = write_mock_stdio_mcp_script(dir.path(), "mock-ro-mcp")?;
    let (fake_codex, fake_claude, fake_agy, claude_path_log, agy_path_log) =
        write_r2_inspecting_cli_scripts(dir.path())?;
    let server = TestServer::start_with_state_dir(4, state_dir.clone()).await?;

    let put_body = json!({
        "mcp_servers": [
            {
                "server_id": "ro_stdio", "transport": "stdio",
                "command": fake_mcp.to_string_lossy(),
                "args": [dir.path().join("init.log").to_string_lossy()],
                "env": {"MCP_SECRET_TOKEN": "super-secret-value-123"},
                "access_class": "read_only", "enabled": true
            },
            {
                "server_id": "rw_http", "transport": "streamable_http",
                "url": "https://mcp.example.com/rpc",
                "access_class": "write_capable", "enabled": true
            }
        ]
    });
    let (st, put_bytes) =
        http_json(server.addr, Method::PUT, "/v1/cli/config", Some(&put_body)).await?;
    assert_eq!(st, StatusCode::OK);
    let put_str = String::from_utf8(put_bytes.to_vec())?;
    assert!(!put_str.contains("super-secret-value-123") && put_str.contains("[REDACTED]"));

    // GET /v1/mcp/servers redacts values, and GET -> PUT round-trip keeps secret on 0o600 disk.
    let (list_st, list_bytes) =
        http_json(server.addr, Method::GET, "/v1/mcp/servers", None).await?;
    assert_eq!(list_st, StatusCode::OK);
    let list_str = String::from_utf8(list_bytes.to_vec())?;
    assert!(!list_str.contains("super-secret-value-123") && list_str.contains("MCP_SECRET_TOKEN"));

    let (get_st, get_bytes) = http_json(server.addr, Method::GET, "/v1/cli/config", None).await?;
    assert_eq!(get_st, StatusCode::OK);
    put_cli_config(server.addr, &serde_json::from_slice(&get_bytes)?).await?;
    let cfg_disk = state_dir.join("cli_config.json");
    assert_eq!(fs::metadata(&cfg_disk)?.permissions().mode() & 0o777, 0o600);
    assert!(fs::read_to_string(&cfg_disk)?.contains("super-secret-value-123"));

    // ReadOnly run rejects write_capable MCP even when require_read_only_mcp: false.
    let (ro_err_st, ro_err_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&codex_run(
            "r2-ro-reject",
            &fake_codex.to_string_lossy(),
            "read-only",
            "hi",
            None,
            Some(json!({"server_ids": ["rw_http"], "require_read_only_mcp": false})),
        )),
    )
    .await?;
    assert_error_envelope(
        ro_err_st,
        &ro_err_bytes,
        StatusCode::BAD_REQUEST,
        "INVALID_RUN_REQUEST",
    )?;

    assert_r2_three_cli_mounts(
        server.addr,
        &fake_codex,
        &fake_claude,
        &fake_agy,
        &claude_path_log,
        &agy_path_log,
    )
    .await?;
    server.stop().await;
    Ok(())
}

async fn run_parallel_bridge_multiplex_check(
    addr: SocketAddr,
    token: &str,
    bearer: &str,
    daemon_pid: u32,
    init_log: &Path,
) -> TestResult {
    let rpc_init =
        json!({"jsonrpc": "2.0", "id": "caller-a", "method": "initialize", "params": {}});
    let (unauth_st, _) = http_json(
        addr,
        Method::POST,
        "/v1/mcp/bridge/alexandria",
        Some(&rpc_init),
    )
    .await?;
    assert_eq!(unauth_st, StatusCode::UNAUTHORIZED);
    let (bad_tok_st, _) =
        post_mcp_bridge(addr, "alexandria", "Bearer wrong-token", &[], &rpc_init).await?;
    assert_eq!(bad_tok_st, StatusCode::UNAUTHORIZED);

    let bearer_owned = bearer.to_owned();
    let token_raw = token.to_owned();
    let call_a = tokio::spawn(async move {
        let (_, i_bytes) =
            post_mcp_bridge(addr, "alexandria", &bearer_owned, &[], &rpc_init).await?;
        let (n_st, _) = post_mcp_bridge(
            addr,
            "alexandria",
            &bearer_owned,
            &[],
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        )
        .await?;
        let (_, c_bytes) = post_mcp_bridge(
            addr,
            "alexandria",
            &bearer_owned,
            &[],
            &json!({"jsonrpc": "2.0", "id": "call-a", "method": "tools/call", "params": {"name": "read_doc"}}),
        )
        .await?;
        Ok::<_, TestError>((
            serde_json::from_slice::<Value>(&i_bytes)?,
            n_st,
            serde_json::from_slice::<Value>(&c_bytes)?,
        ))
    });
    let call_b = tokio::spawn(async move {
        let hdr = [("X-Runner-Mcp-Token", token_raw.as_str())];
        let (_, i_bytes) = http_json_with_headers(
            addr,
            Method::POST,
            "/v1/mcp/bridge/alexandria",
            &hdr,
            Some(&json!({"jsonrpc": "2.0", "id": 99, "method": "initialize", "params": {}})),
        )
        .await?;
        let (_, c_bytes) = http_json_with_headers(
            addr,
            Method::POST,
            "/v1/mcp/bridge/alexandria",
            &hdr,
            Some(&json!({"jsonrpc": "2.0", "id": 100, "method": "tools/call", "params": {"name": "read_doc"}})),
        )
        .await?;
        Ok::<_, TestError>((
            serde_json::from_slice::<Value>(&i_bytes)?,
            serde_json::from_slice::<Value>(&c_bytes)?,
        ))
    });
    let (init_a, note_st, res_a) = call_a.await??;
    let (init_b, res_b) = call_b.await??;
    assert_eq!(
        (&init_a["id"], &init_b["id"], note_st),
        (&json!("caller-a"), &json!(99), StatusCode::ACCEPTED)
    );
    assert_eq!(
        (&res_a["id"], &res_b["id"]),
        (&json!("call-a"), &json!(100))
    );
    assert_eq!(
        (&res_a["result"]["pid"], &res_b["result"]["pid"]),
        (&json!(daemon_pid), &json!(daemon_pid))
    );
    assert_eq!(res_a["result"]["secret"], "top-secret-42");
    assert_eq!(fs::read_to_string(init_log)?.lines().count(), 1);
    Ok(())
}

async fn assert_r2_warm_agy_isolation_and_gemini_dirs(
    addr: SocketAddr,
    dir: &Path,
) -> Result<(u32, PathBuf), TestError> {
    let warm_gdir_log = dir.join("warm_agy_gdir.txt");
    let fake_agy_warm = write_executable_script(
        dir,
        "fake-r2-agy-warm",
        &format!(
            r#"#!/bin/sh
gdir=""; prev=""
for a in "$@"; do [ "$prev" = "--gemini_dir" ] && gdir="$a"; prev="$a"; done
printf '%s\n' "$gdir" >> '{}'
while IFS= read -r line; do
  has_mcp=0
  [ -f "$gdir/config/mcp_config.json" ] && grep -Fq '/v1/mcp/bridge/alexandria' "$gdir/config/mcp_config.json" && has_mcp=1
  printf '{{"event":"result","result":{{"status":"SUCCESS","response":"pid=%d mcp=%s"}}}}\n' "$$" "$has_mcp"
done
"#,
            warm_gdir_log.display()
        ),
    )?;
    let agy_str = fake_agy_warm.to_string_lossy().into_owned();
    let (_, w1) = post_run_json(
        addr,
        json!({"run_id": "w-mcp-1", "provider": "agy", "binary_override": &agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t1", "session_key": "mcp-warm-room"}),
    )
    .await?;
    let (_, w2) = post_run_json(
        addr,
        json!({"run_id": "w-mcp-2", "provider": "agy", "binary_override": &agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t2", "session_key": "mcp-warm-room", "mcp_mount_policy": {"server_ids": ["alexandria"]}}),
    )
    .await?;
    let (_, w3) = post_run_json(
        addr,
        json!({"run_id": "w-mcp-3", "provider": "agy", "binary_override": &agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t3", "session_key": "mcp-warm-room", "mcp_mount_policy": {"server_ids": ["alexandria"]}}),
    )
    .await?;
    let (w1_pid, w2_pid) = (
        w1.pid.ok_or("missing w1 pid")?,
        w2.pid.ok_or("missing w2 pid")?,
    );
    assert!(!w2.warm_hit && w2_pid != w1_pid && wait_for_pid_death(w1_pid).await);
    assert!(w3.warm_hit && w3.pid == Some(w2_pid));
    assert!(w1.reply.as_deref().is_some_and(|r| r.contains("mcp=0")));
    assert!(w2.reply.as_deref().is_some_and(|r| r.contains("mcp=1")));
    assert!(w3.reply.as_deref().is_some_and(|r| r.contains("mcp=1")));
    let warm_gdirs: Vec<PathBuf> = fs::read_to_string(&warm_gdir_log)?
        .lines()
        .map(PathBuf::from)
        .collect();
    assert_eq!(warm_gdirs.len(), 2);
    assert!(!warm_gdirs[0].exists() && warm_gdirs[1].exists());
    Ok((w2_pid, warm_gdirs[1].clone()))
}

async fn post_mcp_diagnostic_probe(
    server: &TestServer,
    server_id: &str,
    workspace_id: Option<&str>,
    registration: &Value,
) -> Result<(StatusCode, Value), TestError> {
    let path = format!("/v1/mcp/servers/{server_id}/diagnostic-probe");
    let path = workspace_id.map_or(path.clone(), |id| format!("{path}?workspace_id={id}"));
    let (status, body) = http_json(server.addr, Method::POST, &path, Some(registration)).await?;
    Ok((status, serde_json::from_slice(&body)?))
}

#[tokio::test]
async fn mcp_diagnostic_probe_requires_one_exact_scoped_credential_free_registration() -> TestResult
{
    let server = TestServer::start(2, None).await?;
    let ws = "123e4567-e89b-12d3-a456-426614174000";
    let other_ws = "123e4567-e89b-12d3-a456-426614174001";
    let reg = json!({
        "server_id": "probe-target", "transport": "streamable_http",
        "url": "https://provider.example.invalid/mcp", "access_class": "read_only",
        "enabled": true, "scope": "workspace", "workspace_ids": [ws],
    });
    put_cli_config(server.addr, &json!({"mcp_servers": [&reg]})).await?;

    let mut mismatched_id = reg.clone();
    mismatched_id["server_id"] = json!("another-server");
    let mut stale_reg = reg.clone();
    stale_reg["url"] = json!("https://stale.example.invalid/mcp");
    let mut repeated_ws = reg.clone();
    repeated_ws["workspace_ids"] = json!([ws, ws]);
    let mut credentialed = reg.clone();
    credentialed["url"] = json!("https://user:secret@provider.example.invalid/mcp");
    let env_reg = json!({
        "server_id": "probe-target", "transport": "stdio", "command": "/bin/echo",
        "args": [], "env": {"MCP_TOKEN": "test-only-secret"}, "access_class": "read_only",
        "enabled": true, "scope": "workspace", "workspace_ids": [ws],
    });

    for (ws_query, body, expected) in [
        (Some(other_ws), &reg, StatusCode::CONFLICT),
        (Some(ws), &mismatched_id, StatusCode::BAD_REQUEST),
        (Some(ws), &stale_reg, StatusCode::CONFLICT),
        (Some(ws), &repeated_ws, StatusCode::BAD_REQUEST),
        (Some(ws), &credentialed, StatusCode::BAD_REQUEST),
        (Some(ws), &env_reg, StatusCode::BAD_REQUEST),
    ] {
        let (st, _) = post_mcp_diagnostic_probe(&server, "probe-target", ws_query, body).await?;
        assert_eq!(st, expected);
    }

    for bad_path in [
        "/v1/mcp/servers/probe-target/diagnostic-probe?workspace_id=not-a-uuid".to_owned(),
        format!(
            "/v1/mcp/servers/probe-target/diagnostic-probe?workspace_id={ws}&workspace_id={ws}"
        ),
    ] {
        let (st, _) = http_json(server.addr, Method::POST, &bad_path, Some(&reg)).await?;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    server.stop().await;
    Ok(())
}

async fn spawn_mcp_probe_reply(
    status_line: &'static str,
    body: &'static str,
) -> Result<(SocketAddr, JoinHandle<Result<(), std::io::Error>>), TestError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = [0_u8; 4096];
        let _ = stream.read(&mut request).await?;
        let response = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await?;
        Ok(())
    });
    Ok((addr, task))
}

#[tokio::test]
async fn mcp_diagnostic_probe_maps_unverified_https_auth_and_probe_failures_without_details()
-> TestResult {
    let server = TestServer::start(2, None).await?;
    let ws = "123e4567-e89b-12d3-a456-426614174000";
    let (auth_addr, auth_task) = spawn_mcp_probe_reply("401 Unauthorized", "").await?;
    let (invalid_addr, invalid_task) = spawn_mcp_probe_reply("200 OK", "{}").await?;
    let offline_listener = TcpListener::bind("127.0.0.1:0").await?;
    let offline_addr = offline_listener.local_addr()?;
    drop(offline_listener);

    let cases = [
        (
            "probe-target",
            Some(ws),
            json!({
                "server_id": "probe-target", "transport": "streamable_http",
                "url": "https://provider.example.invalid/mcp", "access_class": "read_only",
                "enabled": true, "scope": "workspace", "workspace_ids": [ws],
            }),
            "unverified",
        ),
        (
            "auth-server",
            None,
            json!({"server_id": "auth-server", "transport": "streamable_http", "url": format!("http://{auth_addr}/mcp"), "access_class": "read_only", "enabled": true}),
            "auth_pending",
        ),
        (
            "invalid-server",
            None,
            json!({"server_id": "invalid-server", "transport": "streamable_http", "url": format!("http://{invalid_addr}/mcp"), "access_class": "read_only", "enabled": true}),
            "unavailable",
        ),
        (
            "offline-server",
            None,
            json!({"server_id": "offline-server", "transport": "streamable_http", "url": format!("http://{offline_addr}/mcp"), "access_class": "read_only", "enabled": true}),
            "unavailable",
        ),
    ];

    for (server_id, workspace_id, reg, expected_status) in cases {
        put_cli_config(server.addr, &json!({"mcp_servers": [&reg]})).await?;
        let (st, resp) = post_mcp_diagnostic_probe(&server, server_id, workspace_id, &reg).await?;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            resp,
            json!({"serverId": server_id, "status": expected_status, "toolsCount": null})
        );
    }
    auth_task.await??;
    invalid_task.await??;
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn r2_mcp_hub_prewarms_single_stdio_daemon_multiplexes_bridge_auth_probes_and_isolates_warm_sessions()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r2-hub")?;
    let state_dir = dir.path().join("state");
    let init_log = dir.path().join("init_count.log");
    let fake_mcp = write_mock_stdio_mcp_script(dir.path(), "mock-alexandria-mcp")?;
    let server = TestServer::start_with_state_dir(4, state_dir.clone()).await?;

    let catalog_body = json!({
        "mcp_servers": [{
            "server_id": "alexandria", "transport": "stdio",
            "command": fake_mcp.to_string_lossy(),
            "args": [init_log.to_string_lossy()],
            "env": {"MCP_SECRET_TOKEN": "top-secret-42"},
            "access_class": "read_only", "enabled": true
        }]
    });
    put_cli_config(server.addr, &catalog_body).await?;

    // 1. Probe pre-warms stdio child once, lists tools, and records PID in active_processes.json.
    let (probe_st, probe_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/mcp/servers/alexandria/probe",
        None,
    )
    .await?;
    assert_eq!(probe_st, StatusCode::OK);
    let probe: McpServerProbeResponse = serde_json::from_slice(&probe_bytes)?;
    assert!(probe.healthy && probe.initialized && probe.tools_count == Some(2));
    assert_eq!(probe.tool_names, vec!["read_doc", "search_notes"]);
    let daemon_pid = probe.pid.ok_or("missing pre-warmed MCP pid")?;
    assert!(is_pid_alive(daemon_pid));
    let ledger_entries: Vec<ActiveProcessLedgerEntry> =
        serde_json::from_slice(&fs::read(state_dir.join("active_processes.json"))?)?;
    assert!(ledger_entries.iter().any(|e| e.pid == daemon_pid));

    // 2. Auth rejection + parallel bridge multiplexing share 1 daemon & 1 initialize.
    let (bridge_token, bridge_bearer, _active_turn) = issue_and_activate_mcp_turn(
        &server,
        "r2-multiplex",
        CapabilityScope::Interactive {
            workspace_id: None,
            driver_epoch: Some(DriverEpoch::try_from(1)?),
        },
        "worker",
        false,
        &["alexandria"],
        "n-multiplex",
    )?;
    run_parallel_bridge_multiplex_check(
        server.addr,
        &bridge_token,
        &bridge_bearer,
        daemon_pid,
        &init_log,
    )
    .await?;

    // 3. WarmSessionPool isolates & respawns warm processes + TempAgyGeminiDir when mcp_mount_policy changes.
    let (w2_pid, active_warm_gdir) =
        assert_r2_warm_agy_isolation_and_gemini_dirs(server.addr, dir.path()).await?;

    // 4. Removing server drains daemon; re-probing and stopping server cleans all -pgid & ledger.
    put_cli_config(server.addr, &json!({"mcp_servers": []})).await?;
    assert!(wait_for_pid_death(daemon_pid).await);

    put_cli_config(server.addr, &catalog_body).await?;
    let (_, p2_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/mcp/servers/alexandria/probe",
        None,
    )
    .await?;
    let daemon_pid_2 = serde_json::from_slice::<McpServerProbeResponse>(&p2_bytes)?
        .pid
        .ok_or("missing daemon_pid_2")?;
    assert!(is_pid_alive(daemon_pid_2));

    server.stop().await;
    assert!(wait_for_pid_death(daemon_pid_2).await && wait_for_pid_death(w2_pid).await);
    assert!(!active_warm_gdir.exists());
    let final_ledger: Vec<ActiveProcessLedgerEntry> =
        serde_json::from_slice(&fs::read(state_dir.join("active_processes.json"))?)?;
    assert!(final_ledger.is_empty());
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn put_cli_config_preserves_mcp_servers_and_catalog_policy_on_partial_sync_and_clears_on_explicit_empty()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-partial-put")?;
    let state_dir = dir.path().join("state");
    let init_log = dir.path().join("init.log");
    let fake_mcp = write_mock_stdio_mcp_script(dir.path(), "mock-partial-mcp")?;
    let (mock_codex, _, _, _) = write_config_mocks(dir.path())?;
    let server = TestServer::start_with_state_dir(4, state_dir.clone()).await?;

    put_cli_config(
        server.addr,
        &json!({
            "catalog_policy": {"catalog_version": "2026.12.14", "retired_model_ids": ["retired-check"], "models": []},
            "mcp_servers": [
                {"server_id": "global_stdio", "transport": "stdio", "command": fake_mcp.to_string_lossy(), "args": [init_log.to_string_lossy()], "env": {"MCP_SECRET_TOKEN": "keep-secret-99"}, "access_class": "read_only", "enabled": true, "scope": "global", "workspace_ids": []},
                {"server_id": "sky-backcraft", "transport": "streamable_http", "url": "https://skybackcraft.store/mcp", "access_class": "read_only", "enabled": true, "scope": "workspace", "workspace_ids": ["2d89ddca-c911-4263-bd0a-b3322ee6d9ef"]}
            ]
        }),
    )
    .await?;

    let (probe_st, probe_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/mcp/servers/global_stdio/probe",
        None,
    )
    .await?;
    assert_eq!(probe_st, StatusCode::OK);
    let daemon_pid = serde_json::from_slice::<McpServerProbeResponse>(&probe_bytes)?
        .pid
        .ok_or("missing pre-warmed stdio pid")?;
    assert!(is_pid_alive(daemon_pid));

    // Partial PUT preserves both mcp_servers & catalog_policy without restarting stdio daemon.
    let (sync_st, sync_bytes) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&json!({
            "codex_path": mock_codex.to_str().ok_or("utf8")?,
            "agy_path": null, "claude_path": null, "excluded_build_root": null
        })),
    )
    .await?;
    assert_eq!(sync_st, StatusCode::OK);
    let synced: CliConfig = serde_json::from_slice(&sync_bytes)?;
    assert_eq!(
        synced
            .catalog_policy
            .as_ref()
            .and_then(|p| p.catalog_version.as_deref()),
        Some("2026.12.14")
    );
    assert_eq!(synced.mcp_servers.len(), 2);
    assert_eq!(
        (synced.mcp_servers[0].scope, synced.mcp_servers[1].scope),
        (McpScope::Global, McpScope::Workspace)
    );
    assert_eq!(
        synced.mcp_servers[1].workspace_ids,
        vec!["2d89ddca-c911-4263-bd0a-b3322ee6d9ef"]
    );
    assert!(is_pid_alive(daemon_pid));
    assert!(fs::read_to_string(state_dir.join("cli_config.json"))?.contains("keep-secret-99"));

    for bad_server in [
        json!({"server_id": "bad_global", "transport": "streamable_http", "url": "https://mcp.example.com/rpc", "access_class": "read_only", "scope": "global", "workspace_ids": ["2d89ddca-c911-4263-bd0a-b3322ee6d9ef"]}),
        json!({"server_id": "bad_ws", "transport": "streamable_http", "url": "https://mcp.example.com/rpc", "access_class": "read_only", "scope": "workspace", "workspace_ids": []}),
    ] {
        let (st, bytes) = http_json(
            server.addr,
            Method::PUT,
            "/v1/cli/config",
            Some(&json!({"mcp_servers": [bad_server]})),
        )
        .await?;
        assert_error_envelope(st, &bytes, StatusCode::BAD_REQUEST, "INVALID_MCP_CONFIG")?;
    }

    // Explicit empty mcp_servers clears registrations and drains stdio daemons while keeping catalog_policy.
    let (clear_st, clear_bytes) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&json!({"mcp_servers": []})),
    )
    .await?;
    assert_eq!(clear_st, StatusCode::OK);
    let cleared: CliConfig = serde_json::from_slice(&clear_bytes)?;
    assert!(cleared.mcp_servers.is_empty());
    assert_eq!(
        cleared
            .catalog_policy
            .as_ref()
            .and_then(|p| p.catalog_version.as_deref()),
        Some("2026.12.14")
    );
    assert!(wait_for_pid_death(daemon_pid).await);

    server.stop().await;
    Ok(())
}

fn scoped_mcp_test_catalog_json(sky_ws: &str) -> Value {
    json!({
        "mcp_servers": [
            {"server_id": "sky_ro", "transport": "streamable_http", "url": "https://skybackcraft.store/mcp", "access_class": "read_only", "enabled": true, "scope": "workspace", "workspace_ids": [sky_ws]},
            {"server_id": "global_ro", "transport": "streamable_http", "url": "https://skyalxandria.store/mcp", "access_class": "read_only", "enabled": true, "scope": "global"},
            {"server_id": "global_rw", "transport": "streamable_http", "url": "https://write.example.com/mcp", "access_class": "write_capable", "enabled": true, "scope": "global"},
            {"server_id": "sky_rw", "transport": "streamable_http", "url": "https://skywrite.example.com/mcp", "access_class": "write_capable", "enabled": true, "scope": "workspace", "workspace_ids": [sky_ws]},
            {"server_id": "sky_disabled", "transport": "streamable_http", "url": "https://disabled.example.com/mcp", "access_class": "read_only", "enabled": false, "scope": "workspace", "workspace_ids": [sky_ws]}
        ]
    })
}

#[allow(clippy::too_many_lines)]
async fn assert_out_of_scope_and_mixed_read_pin_policy(
    addr: SocketAddr,
    codex_str: &str,
    sky_ws: &str,
    other_ws: &str,
) -> TestResult {
    for bare_body in [
        codex_run("ws-auto-none", codex_str, "read-only", "bare", None, None),
        codex_run(
            "ws-omitted-with-ws",
            codex_str,
            "read-only",
            "omitted",
            Some(sky_ws),
            None,
        ),
        codex_run(
            "ws-explicit-empty",
            codex_str,
            "read-only",
            "empty",
            Some(sky_ws),
            Some(json!({"server_ids": []})),
        ),
    ] {
        let (_, resp) = post_run_json(addr, bare_body).await?;
        let argv = resp.reply.as_deref().unwrap_or("");
        assert!(
            !argv.contains("mcp_servers.global_ro.url=")
                && !argv.contains("mcp_servers.sky_ro.url=")
        );
    }

    for oos_body in [
        codex_run(
            "ws-policy-oos-other",
            codex_str,
            "read-only",
            "deny",
            Some(other_ws),
            Some(json!({"server_ids": ["sky_ro"]})),
        ),
        codex_run(
            "ws-policy-oos-none",
            codex_str,
            "read-only",
            "deny",
            None,
            Some(json!({"server_ids": ["sky_ro"]})),
        ),
    ] {
        let (st, bytes) = http_json(addr, Method::POST, "/v1/runs", Some(&oos_body)).await?;
        let env =
            assert_error_envelope(st, &bytes, StatusCode::BAD_REQUEST, "INVALID_RUN_REQUEST")?;
        assert!(env.message.contains("out of scope for workspace"));
    }

    // Bridged write_capable stdio server with >=1 READ pin mounts on read-only turns; unpinned write_capable is rejected.
    put_cli_config(
        addr,
        &json!({
            "mcp_servers": [
                {
                    "server_id": "mixed_pinned", "transport": "stdio", "command": codex_str, "args": [],
                    "access_class": "write_capable", "enabled": true, "scope": "global",
                    "pinned_tools": [{"tool_name": "query_state", "input_schema_hash": "a".repeat(64), "access": "READ"}]
                },
                {
                    "server_id": "mixed_unpinned", "transport": "stdio", "command": codex_str, "args": [],
                    "access_class": "write_capable", "enabled": true, "scope": "global"
                }
            ]
        }),
    )
    .await?;
    let (_, mixed_ro_resp) = post_run_json(
        addr,
        codex_run(
            "ro-mixed-auto",
            codex_str,
            "read-only",
            "read",
            None,
            Some(json!({"scope_auto": true})),
        ),
    )
    .await?;
    let mixed_argv = mixed_ro_resp.reply.as_deref().unwrap_or("");
    assert!(
        mixed_argv.contains("mcp_servers.mixed_pinned.url=") && mixed_argv.contains("query_state")
    );
    assert!(!mixed_argv.contains("mcp_servers.mixed_unpinned.url="));
    let (rej_st, _) = http_json(
        addr,
        Method::POST,
        "/v1/runs",
        Some(&codex_run(
            "ro-mixed-explicit-deny",
            codex_str,
            "read-only",
            "deny",
            None,
            Some(json!({"server_ids": ["mixed_unpinned"]})),
        )),
    )
    .await?;
    assert_eq!(rej_st, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn orchestration_workspace_runs_automount_scoped_mcps_and_reject_out_of_scope_policy()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-ws-automount")?;
    let (fake_codex, _, _, _, _) = write_r2_inspecting_cli_scripts(dir.path())?;
    let server = TestServer::start(4, None).await?;
    let sky_ws = "2d89ddca-c911-4263-bd0a-b3322ee6d9ef";
    let other_ws = "fa4d3418-6e8c-4ffe-8a6a-b645a7c20a34";
    put_cli_config(server.addr, &scoped_mcp_test_catalog_json(sky_ws)).await?;
    let codex_str = fake_codex.to_string_lossy().into_owned();
    let auto = || Some(json!({"scope_auto": true}));

    // Read-only scope_auto in sky_ws mounts global_ro + sky_ro sorted, excluding write_capable & disabled.
    let (_, sky_ro) = post_run_json(
        server.addr,
        codex_run(
            "ws-auto-ro",
            &codex_str,
            "read-only",
            "inspect",
            Some(sky_ws),
            auto(),
        ),
    )
    .await?;
    let sky_ro_argv = sky_ro.reply.as_deref().unwrap_or("");
    assert!(
        sky_ro_argv
            .find("mcp_servers.global_ro.url=")
            .ok_or("missing global_ro")?
            < sky_ro_argv
                .find("mcp_servers.sky_ro.url=")
                .ok_or("missing sky_ro")?
    );
    assert!(
        sky_ro_argv.contains("https://skyalxandria.store/mcp")
            && sky_ro_argv.contains("https://skybackcraft.store/mcp")
    );
    for absent in [
        "/v1/mcp/bridge/global_ro",
        "/v1/mcp/bridge/sky_ro",
        "mcp_servers.global_rw.url=",
        "mcp_servers.sky_rw.url=",
        "mcp_servers.sky_disabled.url=",
    ] {
        assert!(!sky_ro_argv.contains(absent));
    }

    // Read-only without workspace & in other_ws mount only global_ro.
    for (run_id, ws) in [
        ("ws-auto-global-only", None),
        ("ws-auto-other", Some(other_ws)),
    ] {
        let (_, resp) = post_run_json(
            server.addr,
            codex_run(run_id, &codex_str, "read-only", "inspect", ws, auto()),
        )
        .await?;
        let argv = resp.reply.as_deref().unwrap_or("");
        assert!(argv.contains("mcp_servers.global_ro.url="));
        assert!(
            !argv.contains("mcp_servers.sky_ro.url=")
                && !argv.contains("mcp_servers.global_rw.url=")
        );
    }

    // Workspace-write scope_auto in sky_ws mounts read_only + write_capable matching servers.
    let (_, sky_write_resp) = post_run_json(
        server.addr,
        codex_run(
            "ws-auto-ww",
            &codex_str,
            "workspace-write",
            "build",
            Some(sky_ws),
            auto(),
        ),
    )
    .await?;
    let sky_write_argv = sky_write_resp.reply.as_deref().unwrap_or("");
    for present in [
        "mcp_servers.global_ro.url=",
        "mcp_servers.global_rw.url=",
        "mcp_servers.sky_ro.url=",
        "mcp_servers.sky_rw.url=",
    ] {
        assert!(sky_write_argv.contains(present));
    }
    assert!(!sky_write_argv.contains("mcp_servers.sky_disabled.url="));

    assert_out_of_scope_and_mixed_read_pin_policy(server.addr, &codex_str, sky_ws, other_ws)
        .await?;
    server.stop().await;
    Ok(())
}

async fn assert_csrf_and_host_boundaries(addr: SocketAddr, auth_header: &str) -> TestResult {
    for (hdr, val) in [
        ("Origin", "https://evil.example"),
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-mode", "no-cors"),
        ("sec-fetch-dest", "image"),
    ] {
        let (st, bytes) = post_mcp_bridge(
            addr,
            "backcraft_ro",
            auth_header,
            &[(hdr, val)],
            &json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {}}),
        )
        .await?;
        assert_error_envelope(st, &bytes, StatusCode::FORBIDDEN, "BROWSER_ORIGIN_REJECTED")?;
    }

    // Missing Host header fails closed with 403 NON_LOOPBACK_HOST_REJECTED.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut raw_stream = TcpStream::connect(addr).await?;
        raw_stream
            .write_all(b"GET /healthz HTTP/1.1\r\nConnection: close\r\n\r\n")
            .await?;
        let mut raw_resp = String::new();
        raw_stream.read_to_string(&mut raw_resp).await?;
        assert!(
            raw_resp.starts_with("HTTP/1.1 403") && raw_resp.contains("NON_LOOPBACK_HOST_REJECTED")
        );
    }

    assert_eq!(
        http_status_with_host(
            addr,
            Method::POST,
            "/v1/mcp/bridge/backcraft_ro",
            "evil.example:8800",
            &[
                ("Authorization", auth_header),
                ("Content-Type", "application/json")
            ],
            Bytes::from_static(br#"{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}"#),
        )
        .await?,
        StatusCode::FORBIDDEN
    );

    for good_host in [
        format!("localhost.:{}", addr.port()),
        format!("[::1]:{}", addr.port()),
        format!("[::ffff:127.0.0.1]:{}", addr.port()),
    ] {
        assert_eq!(
            http_status_with_host(addr, Method::GET, "/healthz", &good_host, &[], Bytes::new())
                .await?,
            StatusCode::OK,
            "loopback host {good_host} must pass"
        );
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn f5_mcp_tool_acl_pin_rugpull_7979_block_csrf_and_digest_contract() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-f5-acl-")?;
    let fake_codex = write_executable_script(
        dir.path(),
        "fake-f5-codex",
        "#!/bin/sh\nprintf '{\"type\":\"turn.completed\"}\\n'\n",
    )?;
    let expected_balance_hash = sha256_canonical_json_hex(&json!({
        "type": "object", "properties": {"currency": {"type": "string"}}, "required": ["currency"]
    }));
    let expected_order_hash = sha256_canonical_json_hex(&json!({
        "type": "object", "properties": {"market": {"type": "string"}}
    }));
    let mock_mcp = write_mock_acl_mcp_script(
        dir.path(),
        "mock-f5-acl-mcp",
        "f5-acl",
        r#"[{"name":"get_balance","inputSchema":{"required":["currency"],"properties":{"currency":{"type":"string"}},"type":"object"}},{"name":"place_order","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"market":{"type":"string"}}}},{"name":"drift_tool","inputSchema":{"type":"object","properties":{"drifted":true}}}]"#,
        r#"{"ok":true}"#,
    )?;

    let server = TestServer::start(4, None).await?;
    put_cli_config(
        server.addr,
        &json!({
            "mcp_servers": [
                {
                    "server_id": "backcraft_ro", "transport": "stdio",
                    "command": mock_mcp.to_string_lossy(), "args": [],
                    "access_class": "write_capable", "enabled": true,
                    "pinned_tools": [
                        {"tool_name": "get_balance", "input_schema_hash": expected_balance_hash, "access": "READ"},
                        {"tool_name": "place_order", "input_schema_hash": expected_order_hash, "access": "READ"},
                        {"tool_name": "drift_tool", "input_schema_hash": "0".repeat(64), "access": "READ"}
                    ]
                },
                {
                    "server_id": "other_ro", "transport": "stdio",
                    "command": mock_mcp.to_string_lossy(), "args": [],
                    "access_class": "read_only", "enabled": true
                }
            ]
        }),
    )
    .await?;

    // Registration validation rejects 7979/mcp gateway control plane URLs (including IPv4-mapped IPv6).
    for forbidden_url in [
        "http://127.0.0.1:7979/mcp",
        "http://[::ffff:127.0.0.1]:7979/mcp",
        "http://localhost.:7979/mcp/tools",
        "https://0.0.0.0:7979/mcp",
        "https://[::]:7979/mcp",
    ] {
        let (st, bytes) = http_json(
            server.addr,
            Method::PUT,
            "/v1/cli/config",
            Some(&json!({"mcp_servers": [{"server_id": "gateway_admin", "transport": "streamable_http", "url": forbidden_url, "access_class": "write_capable", "enabled": true}]})),
        )
        .await?;
        assert_error_envelope(st, &bytes, StatusCode::BAD_REQUEST, "INVALID_MCP_CONFIG")?;
    }

    let (_, auth_header, _ro_turn) = issue_and_activate_mcp_turn(
        &server,
        "f5-ro-run",
        CapabilityScope::Interactive {
            workspace_id: None,
            driver_epoch: Some(DriverEpoch::try_from(1)?),
        },
        "researcher",
        true,
        &["backcraft_ro"],
        "f5-acl-nonce",
    )?;

    // 1. tools/list filters out mutating `place_order` and rug-pulled `drift_tool`, keeping `get_balance`.
    let (list_st, list_bytes) = post_mcp_bridge(
        server.addr,
        "backcraft_ro",
        &auth_header,
        &[],
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .await?;
    assert_eq!(list_st, StatusCode::OK);
    let list_json: Value = serde_json::from_slice(&list_bytes)?;
    let visible: Vec<&str> = list_json["result"]["tools"]
        .as_array()
        .ok_or("missing tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(visible, vec!["get_balance"]);

    // 2. Pinned READ tool (`get_balance`) succeeds with canonical JSON key-order invariance.
    let (ok_st, ok_bytes) = post_mcp_bridge(
        server.addr,
        "backcraft_ro",
        &auth_header,
        &[],
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_balance"}}),
    )
    .await?;
    assert_eq!(ok_st, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&ok_bytes)?["result"]["ok"],
        true
    );

    // 3-5. Denied tool calls: spoofed mutating tool, rug-pulled schema drift, unauthorized server.
    for (server_id, tool_name, expected_code) in [
        ("backcraft_ro", "place_order", "MCP_TOOL_DENIED"),
        ("backcraft_ro", "drift_tool", "MCP_TOOL_SCHEMA_MISMATCH"),
        ("other_ro", "get_balance", "MCP_SERVER_NOT_AUTHORIZED"),
    ] {
        let (st, bytes) = post_mcp_bridge(
            server.addr,
            server_id,
            &auth_header,
            &[],
            &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": tool_name}}),
        )
        .await?;
        assert_error_envelope(st, &bytes, StatusCode::FORBIDDEN, expected_code)?;
    }

    assert_csrf_and_host_boundaries(server.addr, &auth_header).await?;

    // 7. Caller-supplied mismatched tool_acl_digest returns 409 MCP_ACL_DIGEST_MISMATCH.
    let (digest_st, digest_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&codex_run(
            "f5-bad-digest",
            &fake_codex.to_string_lossy(),
            "workspace-write",
            "hi",
            None,
            Some(json!({"server_ids": ["backcraft_ro"], "require_read_only_mcp": false, "tool_acl_digest": "deadbeef"})),
        )),
    )
    .await?;
    assert_error_envelope(
        digest_st,
        &digest_bytes,
        StatusCode::CONFLICT,
        "MCP_ACL_DIGEST_MISMATCH",
    )?;

    server.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn f5_write_intent_epoch_fencing_duplicate_freeze_and_list_contract() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-f5-write-")?;
    let order_hash = sha256_canonical_json_hex(
        &json!({"type": "object", "properties": {"qty": {"type": "integer"}}}),
    );
    let mock_mcp = write_mock_acl_mcp_script(
        dir.path(),
        "mock-f5-write-mcp",
        "f5-write",
        r#"[{"name":"place_order","inputSchema":{"type":"object","properties":{"qty":{"type":"integer"}}}}]"#,
        r#"{"order_id":"ord-1"}"#,
    )?;

    let server = TestServer::start(4, None).await?;
    put_cli_config(
        server.addr,
        &json!({
            "mcp_servers": [{
                "server_id": "trader", "transport": "stdio",
                "command": mock_mcp.to_string_lossy(), "args": [],
                "access_class": "write_capable", "enabled": true,
                "pinned_tools": [{"tool_name": "place_order", "input_schema_hash": order_hash, "access": "WRITE"}]
            }]
        }),
    )
    .await?;

    let order_call = |id: u32, qty: u32| json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "place_order", "arguments": {"qty": qty}}});

    // DAG write call without registered orchestration write-intent context fails closed (503).
    let (_, dag_auth, _dag_turn) = issue_and_activate_mcp_turn(
        &server,
        "f5-dag-no-ctx",
        CapabilityScope::Dag {
            workspace_id: Uuid::now_v7().to_string(),
            dag_run_id: Uuid::now_v7().to_string(),
            member_id: Some("w-1".to_owned()),
            driver_epoch: DriverEpoch::try_from(1)?,
        },
        "worker",
        false,
        &["trader"],
        "n-dag-no-ctx",
    )?;
    let (no_ctx_st, no_ctx_bytes) = post_mcp_bridge(
        server.addr,
        "trader",
        &dag_auth,
        &[("Idempotency-Key", "k-write-no-ctx")],
        &order_call(9, 1),
    )
    .await?;
    assert_error_envelope(
        no_ctx_st,
        &no_ctx_bytes,
        StatusCode::SERVICE_UNAVAILABLE,
        "MCP_WRITE_LEDGER_UNAVAILABLE",
    )?;

    let fence_run_id = "f5-local-fence";
    let (_, ep1_auth, _ep1_turn) = issue_and_activate_mcp_turn(
        &server,
        fence_run_id,
        CapabilityScope::Interactive {
            workspace_id: None,
            driver_epoch: Some(DriverEpoch::try_from(1)?),
        },
        "worker",
        false,
        &["trader"],
        "n-ep1",
    )?;
    let (_, ep2_auth, _ep2_turn) = issue_and_activate_mcp_turn(
        &server,
        fence_run_id,
        CapabilityScope::Interactive {
            workspace_id: None,
            driver_epoch: Some(DriverEpoch::try_from(2)?),
        },
        "worker",
        false,
        &["trader"],
        "n-ep2",
    )?;

    // Advance epoch watermark to 2 via epoch-2 write call.
    let (ok_st, _) = post_mcp_bridge(
        server.addr,
        "trader",
        &ep2_auth,
        &[("Idempotency-Key", "k-write-1")],
        &order_call(10, 1),
    )
    .await?;
    assert_eq!(ok_st, StatusCode::OK);

    // 1-2. Stale epoch-1 and duplicate Idempotency-Key fail with 409.
    for (auth, idem_key, expected_code) in [
        (ep1_auth.as_str(), "k-write-stale", "MCP_STALE_DRIVER_EPOCH"),
        (ep2_auth.as_str(), "k-write-1", "MCP_DUPLICATE_WRITE_INTENT"),
    ] {
        let (st, bytes) = post_mcp_bridge(
            server.addr,
            "trader",
            auth,
            &[("Idempotency-Key", idem_key)],
            &order_call(11, 1),
        )
        .await?;
        assert_error_envelope(st, &bytes, StatusCode::CONFLICT, expected_code)?;
    }

    // 3. Conditional freeze: stale expected_driver_epoch returns 409, current returns 200 unfrozen.
    let freeze_path = format!("/v1/mcp/runs/{fence_run_id}/freeze-writes");
    let (late_st, late_bytes) = http_json(
        server.addr,
        Method::POST,
        &freeze_path,
        Some(&json!({"expected_driver_epoch": 1})),
    )
    .await?;
    assert_error_envelope(
        late_st,
        &late_bytes,
        StatusCode::CONFLICT,
        "MCP_STALE_DRIVER_EPOCH",
    )?;

    let (curr_st, curr_bytes) = http_json(
        server.addr,
        Method::POST,
        &freeze_path,
        Some(&json!({"expected_driver_epoch": 2})),
    )
    .await?;
    assert_eq!(curr_st, StatusCode::OK);
    let curr_summary: RunWriteFenceSummary = serde_json::from_slice(&curr_bytes)?;
    assert_eq!(curr_summary.highest_epoch, 2);
    assert!(!curr_summary.frozen);

    // 4. Operator freeze seals future writes (`409 MCP_WRITE_FROZEN`) and is inspectable.
    let (frz_st, frz_bytes) = http_json(
        server.addr,
        Method::POST,
        &freeze_path,
        Some(&json!({"min_driver_epoch": 2})),
    )
    .await?;
    assert_eq!(frz_st, StatusCode::OK);
    let summary: RunWriteFenceSummary = serde_json::from_slice(&frz_bytes)?;
    assert!(summary.frozen && summary.highest_epoch >= 2);

    let (frozen_st, frozen_bytes) = post_mcp_bridge(
        server.addr,
        "trader",
        &ep2_auth,
        &[("Idempotency-Key", "k-write-after-freeze")],
        &order_call(13, 2),
    )
    .await?;
    assert_error_envelope(
        frozen_st,
        &frozen_bytes,
        StatusCode::CONFLICT,
        "MCP_WRITE_FROZEN",
    )?;

    let (wi_st, wi_bytes) = http_json(
        server.addr,
        Method::GET,
        &format!("/v1/mcp/runs/{fence_run_id}/write-intents"),
        None,
    )
    .await?;
    assert_eq!(wi_st, StatusCode::OK);
    let wi_json: Value = serde_json::from_slice(&wi_bytes)?;
    assert_eq!(wi_json["summary"]["frozen"], Value::Bool(true));
    assert_eq!(wi_json["intents"].as_array().map(Vec::len), Some(1));

    server.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn http_mcp_bridge_lost_write_reply_keeps_receipt_and_blocks_retry() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-mcp-lost-write-")?;
    let calls_path = dir.path().join("write-calls.log");
    let mock_mcp = write_executable_script(
        dir.path(),
        "mock-lost-write-mcp",
        r#"#!/bin/sh
LOG="$1"
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([^,}]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}\n' "$id" ;;
    *'"method":"notifications/initialized"'*) ;;
    *'"method":"tools/list"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"place_order","inputSchema":{"type":"object","properties":{"qty":{"type":"integer"}}}}]}}\n' "$id" ;;
    *'"method":"tools/call"'*) printf 'delivered\n' >> "$LOG"; exit 0 ;;
  esac
done
"#,
    )?;
    let order_hash = sha256_canonical_json_hex(
        &json!({"type": "object", "properties": {"qty": {"type": "integer"}}}),
    );
    let server = TestServer::start(4, None).await?;
    put_cli_config(
        server.addr,
        &json!({
            "mcp_servers": [{
                "server_id": "lost_write", "transport": "stdio",
                "command": mock_mcp.to_string_lossy(), "args": [calls_path.to_string_lossy()],
                "access_class": "write_capable", "enabled": true,
                "pinned_tools": [{"tool_name": "place_order", "input_schema_hash": order_hash, "access": "WRITE"}]
            }]
        }),
    )
    .await?;

    let (_, auth, _turn) = issue_and_activate_mcp_turn(
        &server,
        "lost-write-response",
        CapabilityScope::Interactive {
            workspace_id: None,
            driver_epoch: Some(DriverEpoch::try_from(1)?),
        },
        "worker",
        false,
        &["lost_write"],
        "lost-write-turn",
    )?;
    let payload = json!({"jsonrpc": "2.0", "id": "lost-write-call-1", "method": "tools/call", "params": {"name": "place_order", "arguments": {"qty": 1}}});
    let (first_st, first_bytes) = post_mcp_bridge(
        server.addr,
        "lost_write",
        &auth,
        &[("Idempotency-Key", "lost-write-1")],
        &payload,
    )
    .await?;
    assert_error_envelope(
        first_st,
        &first_bytes,
        StatusCode::BAD_GATEWAY,
        "MCP_BRIDGE_UPSTREAM_ERROR",
    )?;
    assert_eq!(fs::read_to_string(&calls_path)?.lines().count(), 1);

    let intents_path = "/v1/mcp/runs/lost-write-response/write-intents";
    let (before_st, before_bytes) = http_json(server.addr, Method::GET, intents_path, None).await?;
    assert_eq!(before_st, StatusCode::OK);
    let before: Value = serde_json::from_slice(&before_bytes)?;
    assert_eq!(before["intents"][0]["status"], "UNKNOWN");
    let receipt_id = before["intents"][0]["intent_id"]
        .as_str()
        .ok_or("missing receipt id")?
        .to_owned();

    let (retry_st, retry_bytes) = post_mcp_bridge(
        server.addr,
        "lost_write",
        &auth,
        &[("Idempotency-Key", "lost-write-1")],
        &payload,
    )
    .await?;
    assert_error_envelope(
        retry_st,
        &retry_bytes,
        StatusCode::CONFLICT,
        "MCP_DUPLICATE_WRITE_INTENT",
    )?;

    let (after_st, after_bytes) = http_json(server.addr, Method::GET, intents_path, None).await?;
    assert_eq!(after_st, StatusCode::OK);
    let after: Value = serde_json::from_slice(&after_bytes)?;
    assert_eq!(after["intents"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        (
            &after["intents"][0]["intent_id"],
            &after["intents"][0]["status"]
        ),
        (&json!(receipt_id), &json!("UNKNOWN"))
    );
    assert_eq!(fs::read_to_string(&calls_path)?.lines().count(), 1);
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn https_streamable_http_direct_mounts_unpinned_and_rejects_pinned_at_config() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-https-mount-")?;
    let (fake_codex, _, _, _, _) = write_r2_inspecting_cli_scripts(dir.path())?;
    let codex_str = fake_codex.to_string_lossy().into_owned();
    let server = TestServer::start(4, None).await?;
    let pin_hash = sha256_canonical_json_hex(&json!({"type": "object"}));

    put_cli_config(
        server.addr,
        &json!({
            "mcp_servers": [
                {"server_id": "oauth_ro", "transport": "streamable_http", "url": "https://oauth-ro.example.com/mcp", "access_class": "read_only", "enabled": true, "scope": "global"},
                {"server_id": "local_http", "transport": "streamable_http", "url": "http://127.0.0.1:18999/mcp", "access_class": "read_only", "enabled": true, "scope": "global"}
            ]
        }),
    )
    .await?;

    // Pinned https:// registrations are rejected at config time so they never route into TlsNotSupported.
    let (pin_st, pin_bytes) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&json!({
            "mcp_servers": [{
                "server_id": "pinned_https", "transport": "streamable_http",
                "url": "https://pinned.example.com/mcp", "access_class": "read_only", "enabled": true, "scope": "global",
                "pinned_tools": [{"tool_name": "ping", "input_schema_hash": pin_hash, "access": "READ"}]
            }]
        })),
    )
    .await?;
    assert_error_envelope(
        pin_st,
        &pin_bytes,
        StatusCode::BAD_REQUEST,
        "INVALID_MCP_CONFIG",
    )?;

    // Unpinned https:// mounts remote URL directly without bridge token; digest mismatch still 409.
    let (_, direct_resp) = post_run_json(
        server.addr,
        codex_run(
            "https-direct-unpinned",
            &codex_str,
            "read-only",
            "direct",
            None,
            Some(json!({"server_ids": ["oauth_ro"], "require_read_only_mcp": true})),
        ),
    )
    .await?;
    let direct_argv = direct_resp.reply.as_deref().unwrap_or("");
    assert!(direct_argv.contains("https://oauth-ro.example.com/mcp"));
    assert!(
        !direct_argv.contains("/v1/mcp/bridge/oauth_ro")
            && !direct_argv.contains("bearer_token_env_var")
    );

    let (digest_st, digest_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&codex_run("https-direct-bad-digest", &codex_str, "read-only", "bad-digest", None, Some(json!({"server_ids": ["oauth_ro"], "require_read_only_mcp": true, "tool_acl_digest": "deadbeef"})))),
    )
    .await?;
    assert_error_envelope(
        digest_st,
        &digest_bytes,
        StatusCode::CONFLICT,
        "MCP_ACL_DIGEST_MISMATCH",
    )?;

    // Loopback http:// StreamableHttp routes through the local bridge.
    let (_, http_resp) = post_run_json(
        server.addr,
        codex_run(
            "http-bridged",
            &codex_str,
            "read-only",
            "bridged",
            None,
            Some(json!({"server_ids": ["local_http"], "require_read_only_mcp": true})),
        ),
    )
    .await?;
    assert!(
        http_resp
            .reply
            .as_deref()
            .unwrap_or("")
            .contains("/v1/mcp/bridge/local_http")
    );

    server.stop().await;
    Ok(())
}
