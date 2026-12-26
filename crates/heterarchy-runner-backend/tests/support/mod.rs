#![allow(dead_code)]

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{Method, Request, StatusCode};
use heterarchy_runner_backend::mcp_security::current_epoch_sec;
use heterarchy_runner_backend::{
    DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS, DEFAULT_INTERACTIVE_RESERVED_SLOTS,
    DEFAULT_MAX_WARM_SESSIONS, McpCapabilityClaims, RunnerConfig, RunnerState, RuntimeStateMode,
    build_router,
};
use heterarchy_runner_core::{
    CapabilityScope, ChildTimingConfig, CliLiveEvent, CliRunResponse, CliRunStartedEvent,
    DEFAULT_WARM_SESSION_IDLE_TTL_MS, ErrorEnvelope, McpTurnActivationState,
    McpTurnAuthorizationContext, compute_mcp_tool_acl_digest, is_pid_alive,
};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub type TestError = Box<dyn Error + Send + Sync>;
pub type TestResult = Result<(), TestError>;

pub fn loopback_test_config(max_concurrent_runs: usize) -> RunnerConfig {
    let timing = ChildTimingConfig {
        termination_grace: Duration::from_millis(200),
        ..ChildTimingConfig::default()
    };
    RunnerConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        max_concurrent_runs,
        interactive_reserved_slots: DEFAULT_INTERACTIVE_RESERVED_SLOTS,
        per_provider_cap: None,
        default_background_acquire_timeout_ms: DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS,
        max_warm_sessions: DEFAULT_MAX_WARM_SESSIONS,
        warm_session_idle_ttl_ms: DEFAULT_WARM_SESSION_IDLE_TTL_MS,
        allow_non_loopback: false,
        home_override: None,
        state_mode: RuntimeStateMode::EphemeralInMemory,
        timing,
    }
}

pub struct TestServer {
    pub addr: SocketAddr,
    shutdown: CancellationToken,
    join: JoinHandle<()>,
    state: RunnerState,
}

impl TestServer {
    pub async fn start(
        max_concurrent_runs: usize,
        home_override: Option<PathBuf>,
    ) -> Result<Self, TestError> {
        Self::start_with_agy_idle_limits(max_concurrent_runs, home_override, None, None).await
    }

    pub async fn start_with_state_dir(
        max_concurrent_runs: usize,
        state_dir: PathBuf,
    ) -> Result<Self, TestError> {
        let mut config = loopback_test_config(max_concurrent_runs);
        config.state_mode = RuntimeStateMode::Persistent(state_dir);
        Self::start_with_config(config).await
    }

    pub async fn start_with_agy_idle_limits(
        max_concurrent_runs: usize,
        home_override: Option<PathBuf>,
        agy_idle_after_response_ms: Option<u64>,
        agy_idle_stall_ms: Option<u64>,
    ) -> Result<Self, TestError> {
        let mut config = loopback_test_config(max_concurrent_runs);
        config.home_override = home_override;
        if let Some(ms) = agy_idle_after_response_ms {
            config.timing.idle_after_response = Duration::from_millis(ms);
        }
        if let Some(ms) = agy_idle_stall_ms {
            config.timing.idle_stall = Duration::from_millis(ms);
        }
        Self::start_with_config(config).await
    }

    pub async fn start_with_config(config: RunnerConfig) -> Result<Self, TestError> {
        let state = RunnerState::new(&config)?;
        let listener = TcpListener::bind(config.bind_addr).await?;
        let addr = listener.local_addr()?;
        state.set_bound_addr(addr);
        let shutdown = CancellationToken::new();
        let trigger = shutdown.clone();
        let app = build_router(state.clone());
        let shutdown_state = state.clone();

        let join = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    trigger.cancelled().await;
                    shutdown_state.shutdown().await;
                })
                .await;
        });

        Ok(Self {
            addr,
            shutdown,
            join,
            state,
        })
    }

    pub fn state(&self) -> RunnerState {
        self.state.clone()
    }

    pub async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.join.await;
    }
}

pub fn activate_test_mcp_turn(
    server: &TestServer,
    claims: &McpCapabilityClaims,
) -> Result<Arc<McpTurnActivationState>, TestError> {
    let state = server.state();
    let config = state.cli_config()?;
    let mut fingerprints: Vec<_> = claims
        .server_ids
        .iter()
        .filter_map(|server_id| {
            config
                .mcp_servers
                .iter()
                .find(|registration| registration.server_id == *server_id)
                .map(|registration| (server_id.clone(), registration.config_fingerprint()))
        })
        .collect();
    if fingerprints.len() != claims.server_ids.len() {
        return Err("test MCP turn references an unregistered server".into());
    }
    fingerprints.sort_by(|left, right| left.0.cmp(&right.0));
    let activation = Arc::new(McpTurnActivationState::new());
    let context = McpTurnAuthorizationContext {
        run_id: claims.run_id.clone(),
        scope: claims.scope.clone(),
        role: claims.role.clone(),
        read_only_tools: claims.read_only_tools,
        server_ids: claims.server_ids.clone(),
        tool_acl_digest: claims.tool_acl_digest.clone(),
        server_config_fingerprints: fingerprints,
        expires_at_epoch_sec: claims.exp,
        nonce: claims.nonce.clone(),
    };
    if !state
        .mcp_hub()
        .bind_active_turn(claims.nonce.clone(), context, Arc::clone(&activation))
        || !activation.activate()
    {
        return Err("test MCP turn binding could not be activated".into());
    }
    Ok(activation)
}

pub fn write_executable_script(dir: &Path, name: &str, body: &str) -> Result<PathBuf, TestError> {
    let path = dir.join(name);
    fs::write(&path, body)?;
    let mut perms = fs::metadata(&path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms)?;
    Ok(path)
}

pub async fn http_json(
    addr: SocketAddr,
    method: Method,
    path_and_query: &str,
    json_body: Option<&Value>,
) -> Result<(StatusCode, Bytes), TestError> {
    http_json_with_headers(addr, method, path_and_query, &[], json_body).await
}

pub async fn http_json_with_headers(
    addr: SocketAddr,
    method: Method,
    path_and_query: &str,
    headers: &[(&str, &str)],
    json_body: Option<&Value>,
) -> Result<(StatusCode, Bytes), TestError> {
    let stream = TcpStream::connect(addr).await?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    let conn_task = tokio::spawn(conn);

    let body_bytes = match json_body {
        Some(val) => Bytes::from(serde_json::to_vec(val)?),
        None => Bytes::new(),
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(path_and_query)
        .header(axum::http::header::HOST, addr.to_string());
    if json_body.is_some() {
        builder = builder.header(axum::http::header::CONTENT_TYPE, "application/json");
    }
    for (name, val) in headers {
        builder = builder.header(*name, *val);
    }
    let req = builder.body(Full::new(body_bytes))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let collected = resp.into_body().collect().await?.to_bytes();
    drop(sender);
    conn_task.abort();
    Ok((status, collected))
}

pub async fn post_run_json(
    addr: SocketAddr,
    body: Value,
) -> Result<(StatusCode, CliRunResponse), TestError> {
    let (status, bytes) = http_json(addr, Method::POST, "/v1/runs", Some(&body)).await?;
    let resp: CliRunResponse = serde_json::from_slice(&bytes)?;
    Ok((status, resp))
}

pub async fn put_cli_config(addr: SocketAddr, body: &Value) -> TestResult {
    let (status, _) = http_json(addr, Method::PUT, "/v1/cli/config", Some(body)).await?;
    assert_eq!(status, StatusCode::OK);
    Ok(())
}

pub fn assert_error_envelope(
    status: StatusCode,
    bytes: &[u8],
    expected_status: StatusCode,
    expected_code: &str,
) -> Result<ErrorEnvelope, TestError> {
    assert_eq!(status, expected_status);
    let envelope: ErrorEnvelope = serde_json::from_slice(bytes)?;
    assert_eq!(
        envelope.code, expected_code,
        "unexpected error: {envelope:?}"
    );
    Ok(envelope)
}

pub fn issue_and_activate_mcp_turn(
    server: &TestServer,
    run_id: &str,
    scope: CapabilityScope,
    role: &str,
    read_only_tools: bool,
    server_ids: &[&str],
    nonce: &str,
) -> Result<(String, String, Arc<McpTurnActivationState>), TestError> {
    let cfg = server.state().cli_config()?;
    let ids: Vec<String> = server_ids.iter().map(|id| (*id).to_owned()).collect();
    let claims = McpCapabilityClaims {
        run_id: run_id.to_owned(),
        scope,
        role: role.to_owned(),
        read_only_tools,
        tool_acl_digest: compute_mcp_tool_acl_digest(&cfg.mcp_servers, &ids, read_only_tools),
        server_ids: ids,
        exp: current_epoch_sec().saturating_add(300),
        nonce: nonce.to_owned(),
    };
    let token = server.state().mcp_hub().issue_capability_token(&claims)?;
    let verified = server
        .state()
        .mcp_hub()
        .verify_capability_token(&token, current_epoch_sec())?;
    let activation = activate_test_mcp_turn(server, &verified)?;
    let bearer = format!("Bearer {token}");
    Ok((token, bearer, activation))
}

pub async fn post_mcp_bridge(
    addr: SocketAddr,
    server_id: &str,
    auth_header: &str,
    extra_headers: &[(&str, &str)],
    payload: &Value,
) -> Result<(StatusCode, Bytes), TestError> {
    let mut headers = Vec::with_capacity(extra_headers.len() + 1);
    headers.push(("Authorization", auth_header));
    headers.extend_from_slice(extra_headers);
    http_json_with_headers(
        addr,
        Method::POST,
        &format!("/v1/mcp/bridge/{server_id}"),
        &headers,
        Some(payload),
    )
    .await
}

pub async fn http_status_with_host(
    addr: SocketAddr,
    method: Method,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
    body_bytes: Bytes,
) -> Result<StatusCode, TestError> {
    let stream = TcpStream::connect(addr).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let conn_task = tokio::spawn(conn);
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(axum::http::header::HOST, host);
    for (name, val) in headers {
        builder = builder.header(*name, *val);
    }
    let resp = sender
        .send_request(builder.body(Full::new(body_bytes))?)
        .await?;
    let status = resp.status();
    conn_task.abort();
    Ok(status)
}

pub async fn collect_sse_stream<T>(
    resp: hyper::Response<hyper::body::Incoming>,
    _sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    conn: JoinHandle<T>,
) -> Result<
    (
        Option<CliRunStartedEvent>,
        Vec<CliLiveEvent>,
        Option<CliRunResponse>,
    ),
    TestError,
> {
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut buf = String::new();
    let mut started = None;
    let mut events = Vec::new();
    let mut final_resp = None;
    while let Some(frame) = next_sse_frame(&mut body, &mut buf).await? {
        match frame.event.as_str() {
            "started" => started = Some(serde_json::from_str(&frame.data)?),
            "cli_event" => events.push(serde_json::from_str(&frame.data)?),
            "final" => {
                final_resp = Some(serde_json::from_str(&frame.data)?);
                break;
            }
            _ => {}
        }
    }
    conn.abort();
    Ok((started, events, final_resp))
}

pub async fn wait_for_files(paths: &[&Path]) -> TestResult {
    tokio::time::timeout(Duration::from_secs(10), async {
        while paths.iter().any(|path| !path.exists()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}

pub fn read_pid_file(path: &Path) -> Result<u32, TestError> {
    Ok(fs::read_to_string(path)?.trim().parse()?)
}

pub fn write_mock_acl_mcp_script(
    dir: &Path,
    name: &str,
    server_name: &str,
    tools_json: &str,
    call_result_json: &str,
) -> Result<PathBuf, TestError> {
    write_executable_script(
        dir,
        name,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  [ -z "$line" ] && continue
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([^,}}]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"{server_name}","version":"1.0"}}}}}}\n' "$id"
      ;;
    *'"method":"notifications/initialized"'*) ;;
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

pub struct SseFrame {
    pub event: String,
    pub data: String,
}

pub async fn open_sse_stream(
    addr: SocketAddr,
    path: &str,
    json_body: &Value,
) -> Result<
    (
        hyper::Response<hyper::body::Incoming>,
        hyper::client::conn::http1::SendRequest<Full<Bytes>>,
        JoinHandle<Result<(), hyper::Error>>,
    ),
    TestError,
> {
    let stream = TcpStream::connect(addr).await?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    let conn_task = tokio::spawn(conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(axum::http::header::HOST, addr.to_string())
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(json_body)?)))?;
    let resp = sender.send_request(req).await?;
    Ok((resp, sender, conn_task))
}

pub async fn open_get_sse_stream(
    addr: SocketAddr,
    path: &str,
) -> Result<
    (
        hyper::Response<hyper::body::Incoming>,
        hyper::client::conn::http1::SendRequest<Full<Bytes>>,
        JoinHandle<()>,
    ),
    TestError,
> {
    let stream = TcpStream::connect(addr).await?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(axum::http::header::HOST, addr.to_string())
        .body(Full::new(Bytes::new()))?;
    let resp = sender.send_request(req).await?;
    Ok((resp, sender, conn_task))
}

pub async fn next_sse_frame(
    body: &mut hyper::body::Incoming,
    buffer: &mut String,
) -> Result<Option<SseFrame>, TestError> {
    loop {
        if let Some(idx) = buffer.find("\n\n") {
            let block = buffer[..idx].to_owned();
            buffer.drain(..idx + 2);
            let mut event_name = String::new();
            let mut data_lines = Vec::new();
            for line in block.lines() {
                if line.starts_with(':') || line.trim().is_empty() {
                    continue;
                }
                if let Some(ev) = line.strip_prefix("event:") {
                    ev.trim().clone_into(&mut event_name);
                } else if let Some(d) = line.strip_prefix("data:") {
                    data_lines.push(d.trim_start().to_owned());
                }
            }
            if event_name.is_empty() && data_lines.is_empty() {
                continue;
            }
            return Ok(Some(SseFrame {
                event: event_name,
                data: data_lines.join("\n"),
            }));
        }

        let Some(frame_res) = body.frame().await else {
            return Ok(None);
        };
        let frame = frame_res?;
        if let Some(data) = frame.data_ref() {
            buffer.push_str(&String::from_utf8_lossy(data));
        }
    }
}

pub async fn wait_for_pid_death(pid: u32) -> bool {
    for _ in 0..50 {
        if !is_pid_alive(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    !is_pid_alive(pid)
}

pub fn hang_mock_script(leader_pid_file: &Path, grandchild_pid_file: &Path) -> String {
    format!(
        r#"#!/bin/sh
echo $$ > "{}"
sleep 60 &
echo $! > "{}"
echo '{{"type":"thread.started","thread_id":"th-hang"}}'
wait
"#,
        leader_pid_file.display(),
        grandchild_pid_file.display()
    )
}

pub fn write_config_mocks(dir: &Path) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf), TestError> {
    let mock_codex = write_executable_script(
        dir,
        "mock-codex",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 1.2.3"; exit 0; fi
if [ "$1" = "login" ] && [ "$2" = "status" ]; then echo "Logged in (Pro)"; exit 0; fi
exit 1
"#,
    )?;
    let mock_agy = write_executable_script(dir, "mock-agy", "#!/bin/sh\nexit 0\n")?;
    let mock_claude = write_executable_script(
        dir,
        "mock-claude",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.1.333 (Claude Code)"; exit 0; fi
if [ "$1" = "auth" ] && [ "$2" = "status" ] && [ "$3" = "--json" ]; then
  echo '{"loggedIn":true,"authMethod":"claude.ai","subscriptionType":"max","planTier":"max_20x"}'
  exit 0
fi
exit 1
"#,
    )?;
    let plain_text = dir.join("not-a-script");
    fs::write(&plain_text, "just plain text\n")?;
    let mut perms = fs::metadata(&plain_text)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&plain_text, perms)?;
    Ok((mock_codex, mock_agy, mock_claude, plain_text))
}

pub fn quick_reply_mock_script(provider: &str) -> &'static str {
    match provider {
        "agy" => {
            "#!/bin/sh\n\
             printf '{\"event\":\"init\",\"conversation_id\":\"conv-fast\",\"init\":{\"model\":\"gemini-4-hydrogen\"}}\\n'\n\
             printf '{\"event\":\"result\",\"conversation_id\":\"conv-fast\",\"result\":{\"status\":\"SUCCESS\",\"response\":\"fast-agy-ok\"}}\\n'\n"
        }
        _ => {
            "#!/bin/sh\n\
             printf '{\"type\":\"thread.started\",\"thread_id\":\"t-fast\"}\\n'\n\
             printf '{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"fast-codex-ok\"}}\\n'\n\
             printf '{\"type\":\"turn.completed\"}\\n'\n"
        }
    }
}

pub fn warm_agy_mock_script() -> &'static str {
    "#!/bin/sh\n\
     RESUME=\"\"\n\
     while [ $# -gt 0 ]; do\n\
       case \"$1\" in\n\
         --resume) shift; RESUME=\"$1\" ;;\n\
       esac\n\
       shift\n\
     done\n\
     TURN=0\n\
     while IFS= read -r line; do\n\
       TURN=$((TURN + 1))\n\
       case \"$line\" in\n\
         *HANG_TURN*)\n\
           printf '{\"event\":\"step_update\",\"conversation_id\":\"conv-warm-1\",\"step_update\":{\"step_type\":\"thinking\",\"thought\":\"waiting\"}}\\n'\n\
           sleep 60\n\
           ;;\n\
       esac\n\
       printf '{\"event\":\"init\",\"conversation_id\":\"conv-warm-1\",\"init\":{\"model\":\"gemini-4-hydrogen\"}}\\n'\n\
       printf '{\"event\":\"result\",\"conversation_id\":\"conv-warm-1\",\"result\":{\"status\":\"SUCCESS\",\"response\":\"agy-pid=%s-turn=%s-resume=%s\"}}\\n' \"$$\" \"$TURN\" \"$RESUME\"\n\
     done\n"
}

pub fn write_mock_stdio_mcp_script(dir: &Path, name: &str) -> Result<PathBuf, TestError> {
    write_executable_script(
        dir,
        name,
        r#"#!/bin/sh
INIT_LOG="$1"
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf 'init\n' >> "$INIT_LOG"
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"mock-alexandria","version":"1.0"}}}\n' "$id"
      ;;
    *'"method":"notifications/initialized"'*)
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
