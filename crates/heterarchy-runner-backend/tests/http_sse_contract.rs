//! Loopback HTTP + SSE integration tests verifying `heterarchy-runner` wire contracts,
//! permission flag synthesis, configured excluded build-root guards, `agy` `transcript.jsonl`
//! thinking tailing, semaphore saturation, and `-pgid` group cleanup on disconnect & cancel.

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{Method, Request, StatusCode};
use heterarchy_runner_backend::mcp_security::current_epoch_sec;
use heterarchy_runner_backend::{
    ActiveProcessLedgerEntry, McpCapabilityClaims, RunWriteFenceSummary, RunnerConfig, RunnerState,
    build_router,
};
use heterarchy_runner_core::{
    CancelRunResponse, CliActionKind, CliConfig, CliErrorCode, CliLiveEvent, CliLoginState,
    CliProvider, CliQuotaState, CliQuotasResponse, CliRunResponse, CliRunStartedEvent,
    CliSettingsResponse, ErrorEnvelope, ExecutionStatus, HealthResponse, McpTurnActivationState,
    McpTurnAuthorizationContext, ProcessReclamationOutcome, ProtectedRunOutcome,
    ProtectedRunReceipt, ProviderSessionReplacementReason, ProviderSessionTraceOutcome,
    TempIsolatedCwd, compute_dynamic_first_event_timeout_ms, compute_mcp_tool_acl_digest,
    inspect_process_ownership, is_pid_alive, sha256_canonical_json_hex,
};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

struct TestServer {
    addr: SocketAddr,
    shutdown: CancellationToken,
    join: JoinHandle<()>,
    state: RunnerState,
}

impl TestServer {
    async fn start(
        max_concurrent_runs: usize,
        home_override: Option<PathBuf>,
    ) -> Result<Self, TestError> {
        Self::start_with_agy_idle_limits(max_concurrent_runs, home_override, None, None).await
    }

    async fn start_with_state_dir(
        max_concurrent_runs: usize,
        state_dir: PathBuf,
    ) -> Result<Self, TestError> {
        let mut config =
            RunnerConfig::for_loopback_test("127.0.0.1:0".parse()?, max_concurrent_runs)?
                .with_state_dir(state_dir);
        config.termination_grace_ms = Some(200);
        Self::start_with_config(config).await
    }

    async fn start_with_agy_idle_limits(
        max_concurrent_runs: usize,
        home_override: Option<PathBuf>,
        agy_idle_after_response_ms: Option<u64>,
        agy_idle_stall_ms: Option<u64>,
    ) -> Result<Self, TestError> {
        let mut config =
            RunnerConfig::for_loopback_test("127.0.0.1:0".parse()?, max_concurrent_runs)?;
        config.home_override = home_override;
        config.termination_grace_ms = Some(200);
        config.agy_idle_after_response_ms = agy_idle_after_response_ms;
        config.agy_idle_stall_ms = agy_idle_stall_ms;
        Self::start_with_config(config).await
    }

    async fn start_with_config(config: RunnerConfig) -> Result<Self, TestError> {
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

    fn state(&self) -> RunnerState {
        self.state.clone()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.join.await;
    }
}

fn activate_test_mcp_turn(
    server: &TestServer,
    claims: &McpCapabilityClaims,
) -> Result<Arc<McpTurnActivationState>, TestError> {
    let state = server.state();
    let config = state.cli_config();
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
        dag_run_id: claims.dag_run_id.clone(),
        member_id: claims.member_id.clone(),
        workspace_id: claims.workspace_id.clone(),
        role: claims.role.clone(),
        read_only_tools: claims.read_only_tools,
        driver_epoch: claims.driver_epoch,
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

fn write_executable_script(dir: &Path, name: &str, body: &str) -> Result<PathBuf, TestError> {
    let path = dir.join(name);
    fs::write(&path, body)?;
    let mut perms = fs::metadata(&path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms)?;
    Ok(path)
}

async fn http_json(
    addr: SocketAddr,
    method: Method,
    path_and_query: &str,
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
    let req = builder.body(Full::new(body_bytes))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let collected = resp.into_body().collect().await?.to_bytes();
    drop(sender);
    conn_task.abort();
    Ok((status, collected))
}

struct SseFrame {
    event: String,
    data: String,
}

async fn open_sse_stream(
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

async fn open_get_sse_stream(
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

async fn next_sse_frame(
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

async fn wait_for_pid_death(pid: u32) -> bool {
    for _ in 0..50 {
        if !is_pid_alive(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    !is_pid_alive(pid)
}

fn hang_mock_script(leader_pid_file: &Path, grandchild_pid_file: &Path) -> String {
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

async fn assert_invalid_cli_configs_rejected(
    addr: SocketAddr,
    plain_text_path: &str,
) -> TestResult {
    for bad_excluded in [
        "/",
        "relative/build-root",
        "/Volumes/../ExternalSSD/RustBuild",
        "/Volumes/./ExternalSSD/RustBuild",
    ] {
        let (st, err_bytes) = http_json(
            addr,
            Method::PUT,
            "/v1/cli/config",
            Some(&serde_json::json!({
                "codex_path": null,
                "agy_path": null,
                "excluded_build_root": bad_excluded,
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let env: ErrorEnvelope = serde_json::from_slice(&err_bytes)?;
        assert_eq!(env.code, "INVALID_CLI_PATH");
    }

    for bad in [
        "/Volumes/ExternalSSD/RustBuild/runner/fake-codex",
        "relative/codex",
        plain_text_path,
    ] {
        let (st, err_bytes) = http_json(
            addr,
            Method::PUT,
            "/v1/cli/config",
            Some(&serde_json::json!({
                "codex_path": bad,
                "agy_path": null,
                "excluded_build_root": "/Volumes/ExternalSSD/RustBuild",
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let env: ErrorEnvelope = serde_json::from_slice(&err_bytes)?;
        assert_eq!(env.code, "INVALID_CLI_PATH");
    }
    let (st_bad_claude, bad_claude_bytes) = http_json(
        addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "claude_path": "/Volumes/ExternalSSD/RustBuild/fake-claude",
            "excluded_build_root": "/Volumes/ExternalSSD/RustBuild",
        })),
    )
    .await?;
    assert_eq!(st_bad_claude, StatusCode::BAD_REQUEST);
    let bad_claude_env: ErrorEnvelope = serde_json::from_slice(&bad_claude_bytes)?;
    assert_eq!(bad_claude_env.code, "INVALID_CLI_PATH");
    Ok(())
}

fn write_config_quota_mocks(dir: &Path) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf), TestError> {
    let mock_codex = write_executable_script(
        dir,
        "mock-codex",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 1.2.3"; exit 0; fi
if [ "$1" = "login" ] && [ "$2" = "status" ]; then echo "Logged in (Pro)"; exit 0; fi
if [ "$1" = "app-server" ]; then
  while IFS= read -r line; do
    case "$line" in
      *initialize*) echo '{"id":1,"result":{"ok":true}}' ;;
      *rateLimits/read*) echo '{"id":2,"result":{"rateLimits":{"primary":{"usedPercent":15,"windowDurationMins":300,"resetsAt":1800000000}}}}'; exit 0 ;;
    esac
  done
fi
exit 1
"#,
    )?;
    let mock_agy = write_executable_script(
        dir,
        "mock-agy",
        r#"#!/bin/sh
if [ "$1" = "--print=/usage" ]; then
  echo '{"status":"SUCCESS","num_turns":0,"command":{"name":"usage","data":{"groups":[{"buckets":[{"id":"gemini-5h","remaining_fraction":0.9,"reset_time":"2026-11-22T12:00:00Z"}]}]}}}'
  exit 0
fi
exit 0
"#,
    )?;
    let mock_claude = write_executable_script(
        dir,
        "mock-claude",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.1.333 (Claude Code)"; exit 0; fi
if [ "$1" = "auth" ] && [ "$2" = "status" ] && [ "$3" = "--json" ]; then
  echo '{"loggedIn":true,"authMethod":"claude.ai","subscriptionType":"max","planTier":"max_20x"}'
  exit 0
fi
if [ "$1" = "-p" ]; then
  printf '%s\n' '{"type":"result","subtype":"success","is_error":false,"num_turns":0,"result":"Current session: 2% used · resets Dec 1, 2026 at 8:10pm (UTC)\nCurrent week (all models): 7% used · resets Dec 7, 2026 at 7pm (UTC)\nCurrent week (Fable): 14% used · resets Dec 7, 2026 at 7pm (UTC)"}'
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

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn config_settings_quotas_and_healthz_contract() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-cfg-")?;
    let (mock_codex, mock_agy, mock_claude, plain_text) = write_config_quota_mocks(dir.path())?;

    let server = TestServer::start(8, None).await?;

    let (status, bytes) = http_json(server.addr, Method::GET, "/healthz", None).await?;
    assert_eq!(status, StatusCode::OK);
    let health: HealthResponse = serde_json::from_slice(&bytes)?;
    assert_eq!(health.status, "alive");
    assert_eq!(health.service, "heterarchy-runner");
    assert!(!health.boot_id.is_empty());
    assert!(!health.runner_instance_id.is_empty());
    assert_eq!(health.active_runs, 0);
    assert_eq!(health.max_concurrent_runs, 8);

    assert_invalid_cli_configs_rejected(server.addr, plain_text.to_str().ok_or("utf8")?).await?;

    let (st, put_bytes) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "codex_path": mock_codex.to_str().ok_or("utf8")?,
            "agy_path": mock_agy.to_str().ok_or("utf8")?,
            "claude_path": mock_claude.to_str().ok_or("utf8")?,
            "excluded_build_root": "/Volumes/ExternalSSD/RustBuild/",
        })),
    )
    .await?;
    let canon_codex = fs::canonicalize(&mock_codex)?;
    let canon_agy = fs::canonicalize(&mock_agy)?;
    let canon_claude = fs::canonicalize(&mock_claude)?;
    assert_eq!(st, StatusCode::OK);
    let cfg: CliConfig = serde_json::from_slice(&put_bytes)?;
    assert_eq!(cfg.codex_path.as_deref(), canon_codex.to_str());
    assert_eq!(cfg.agy_path.as_deref(), canon_agy.to_str());
    assert_eq!(cfg.claude_path.as_deref(), canon_claude.to_str());
    assert_eq!(
        cfg.excluded_build_root.as_deref(),
        Some("/Volumes/ExternalSSD/RustBuild")
    );

    let (st, get_bytes) = http_json(server.addr, Method::GET, "/v1/cli/config", None).await?;
    assert_eq!(st, StatusCode::OK);
    let cfg_readback: CliConfig = serde_json::from_slice(&get_bytes)?;
    assert_eq!(cfg_readback, cfg);

    let (st, settings_bytes) =
        http_json(server.addr, Method::GET, "/v1/cli/settings", None).await?;
    assert_eq!(st, StatusCode::OK);
    let settings: CliSettingsResponse = serde_json::from_slice(&settings_bytes)?;
    assert_eq!(settings.tools.len(), 3);
    assert_eq!(
        settings.tools[0].version.as_deref(),
        Some("codex-cli 1.2.3")
    );
    assert_eq!(
        settings.tools[1].effective_path.as_deref(),
        canon_agy.to_str()
    );
    assert_eq!(settings.tools[2].tool, CliProvider::Claude);
    assert_eq!(
        settings.tools[2].effective_path.as_deref(),
        canon_claude.to_str()
    );
    assert_eq!(
        settings.tools[2].version.as_deref(),
        Some("2.1.333 (Claude Code)")
    );
    assert_eq!(settings.tools[2].login_state, CliLoginState::LoggedIn);

    let (cold_st, cold_bytes) = http_json(server.addr, Method::GET, "/v1/cli/quotas", None).await?;
    assert_eq!(cold_st, StatusCode::OK);
    let cold_quotas: CliQuotasResponse = serde_json::from_slice(&cold_bytes)?;
    assert_eq!(cold_quotas.codex_state, CliQuotaState::Unavailable);
    assert_eq!(cold_quotas.antigravity.state, CliQuotaState::Unavailable);
    assert_eq!(cold_quotas.claude.state, CliQuotaState::Unavailable);
    assert_eq!(cold_quotas.observed_at_ms, None);
    assert_eq!(cold_quotas.codex_observed_at_ms, None);
    assert_eq!(cold_quotas.antigravity.observed_at_ms, None);
    assert_eq!(cold_quotas.claude.observed_at_ms, None);

    // Passive-only /v1/cli/quotas never spawns subprocesses even with force_refresh=true.
    let (refresh_st, refresh_bytes) = http_json(
        server.addr,
        Method::GET,
        "/v1/cli/quotas?force_refresh=true",
        None,
    )
    .await?;
    assert_eq!(refresh_st, StatusCode::OK);
    let refreshed_quotas: CliQuotasResponse = serde_json::from_slice(&refresh_bytes)?;
    assert_eq!(refreshed_quotas.codex_state, CliQuotaState::Unavailable);
    assert_eq!(
        refreshed_quotas.antigravity.state,
        CliQuotaState::Unavailable
    );
    assert_eq!(refreshed_quotas.claude.state, CliQuotaState::Unavailable);
    assert_eq!(refreshed_quotas.observed_at_ms, None);
    assert_eq!(refreshed_quotas.codex_observed_at_ms, None);
    assert_eq!(refreshed_quotas.antigravity.observed_at_ms, None);
    assert_eq!(refreshed_quotas.claude.observed_at_ms, None);

    let (st, clear_bytes) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "codex_path": mock_codex.to_str().ok_or("utf8")?,
            "agy_path": mock_agy.to_str().ok_or("utf8")?,
            "claude_path": mock_claude.to_str().ok_or("utf8")?,
            "excluded_build_root": "   ",
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let cleared_cfg: CliConfig = serde_json::from_slice(&clear_bytes)?;
    assert_eq!(cleared_cfg.excluded_build_root, None);

    server.stop().await;
    Ok(())
}
async fn assert_protected_pre_cancel_fence(
    addr: SocketAddr,
    instance_id: &str,
    mock_codex_str: &str,
    dispatch_log: &Path,
) -> TestResult {
    let wrong_instance = Uuid::new_v4().to_string();
    let (status, wrong_bytes) = http_json(
        addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "wrong-instance-run",
            "target_runner_instance_id": wrong_instance,
            "provider": "codex",
            "binary_override": mock_codex_str,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "must not dispatch"
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    let wrong_error: ErrorEnvelope = serde_json::from_slice(&wrong_bytes)?;
    assert_eq!(wrong_error.code, "RUNNER_INSTANCE_MISMATCH");
    assert!(!dispatch_log.exists());

    let (status, cancel_bytes) = http_json(
        addr,
        Method::POST,
        "/v1/protected-runs/pre-cancelled-run/cancel",
        Some(&serde_json::json!({ "target_runner_instance_id": instance_id })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let pre_cancel: ProtectedRunReceipt = serde_json::from_slice(&cancel_bytes)?;
    assert_eq!(pre_cancel.outcome, ProtectedRunOutcome::NoDispatch);
    assert_eq!(pre_cancel.runner_instance_id, instance_id);

    let (status, receipt_bytes) = http_json(
        addr,
        Method::GET,
        &format!(
            "/v1/protected-runs/pre-cancelled-run/receipt?target_runner_instance_id={instance_id}"
        ),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let retained: ProtectedRunReceipt = serde_json::from_slice(&receipt_bytes)?;
    assert_eq!(retained.outcome, ProtectedRunOutcome::NoDispatch);

    let (status, delayed_bytes) = http_json(
        addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "pre-cancelled-run",
            "target_runner_instance_id": instance_id,
            "provider": "codex",
            "binary_override": mock_codex_str,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "must remain fenced"
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    let delayed_error: ErrorEnvelope = serde_json::from_slice(&delayed_bytes)?;
    assert_eq!(delayed_error.code, "PROTECTED_RUN_PRE_CANCELLED");
    assert!(!dispatch_log.exists());
    Ok(())
}

#[tokio::test]
async fn protected_run_binds_instance_and_preserves_pre_cancel_fence() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-protected-run-")?;
    let dispatch_log = dir.path().join("dispatches.log");
    let mock_codex = write_executable_script(
        dir.path(),
        "mock-protected-codex",
        &format!(
            "#!/bin/sh\necho dispatch >> '{}'\nsleep 0.1\necho '{{\"type\":\"item.completed\",\"item\":{{\"type\":\"agent_message\",\"text\":\"protected reply\"}}}}'\necho '{{\"type\":\"turn.completed\"}}'\n",
            dispatch_log.display()
        ),
    )?;
    let server = TestServer::start(2, None).await?;

    let (_, health_bytes) = http_json(server.addr, Method::GET, "/healthz", None).await?;
    let health: HealthResponse = serde_json::from_slice(&health_bytes)?;
    let mock_codex_str = mock_codex.to_str().ok_or("utf8")?;
    assert_protected_pre_cancel_fence(
        server.addr,
        &health.runner_instance_id,
        mock_codex_str,
        &dispatch_log,
    )
    .await?;

    let (status, bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "protected-completed-run",
            "target_runner_instance_id": health.runner_instance_id.clone(),
            "provider": "codex",
            "binary_override": mock_codex.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "complete once"
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let completed: CliRunResponse = serde_json::from_slice(&bytes)?;
    assert_eq!(completed.execution_status, ExecutionStatus::Completed);
    assert_eq!(
        completed.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );

    let (status, receipt_bytes) = http_json(
        server.addr,
        Method::GET,
        &format!(
            "/v1/protected-runs/protected-completed-run/receipt?target_runner_instance_id={}",
            health.runner_instance_id
        ),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let receipt: ProtectedRunReceipt = serde_json::from_slice(&receipt_bytes)?;
    assert_eq!(receipt.outcome, ProtectedRunOutcome::Reaped);
    assert_eq!(receipt.runner_instance_id, health.runner_instance_id);
    assert_eq!(receipt.run_id, completed.run_id);

    let (status, duplicate_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "protected-completed-run",
            "target_runner_instance_id": health.runner_instance_id.clone(),
            "provider": "codex",
            "binary_override": mock_codex.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "must not dispatch twice"
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    let duplicate: ErrorEnvelope = serde_json::from_slice(&duplicate_bytes)?;
    assert_eq!(duplicate.code, "DUPLICATE_RUN_ID");
    assert_eq!(fs::read_to_string(&dispatch_log)?.lines().count(), 1);

    server.stop().await;
    Ok(())
}
#[tokio::test]
async fn protected_shutdown_drains_process_group_before_receipt_completion() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-protected-shutdown-")?;
    let leader_pid_file = dir.path().join("leader.pid");
    let child_pid_file = dir.path().join("grandchild.pid");
    let mock_codex = write_executable_script(
        dir.path(),
        "mock-protected-hang",
        &hang_mock_script(&leader_pid_file, &child_pid_file),
    )?;
    let server = TestServer::start(1, None).await?;
    let (_, health_bytes) = http_json(server.addr, Method::GET, "/healthz", None).await?;
    let health: HealthResponse = serde_json::from_slice(&health_bytes)?;
    let state = server.state();
    let addr = server.addr;
    let instance_id = health.runner_instance_id.clone();

    let request = tokio::spawn(async move {
        http_json(
            addr,
            Method::POST,
            "/v1/runs",
            Some(&serde_json::json!({
                "run_id": "shutdown-protected-run",
                "target_runner_instance_id": instance_id,
                "provider": "codex",
                "binary_override": mock_codex.to_str().ok_or("utf8")?,
                "model_id": "gpt-6.2-astra",
                "effect": "high",
                "prompt": "wait for daemon shutdown"
            })),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        while !leader_pid_file.exists() || !child_pid_file.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let leader_pid: u32 = fs::read_to_string(&leader_pid_file)?.trim().parse()?;
    let child_pid: u32 = fs::read_to_string(&child_pid_file)?.trim().parse()?;
    assert!(is_pid_alive(leader_pid));
    assert!(is_pid_alive(child_pid));

    let wrong_instance = Uuid::new_v4().to_string();
    let (wrong_cancel_status, wrong_cancel_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/protected-runs/shutdown-protected-run/cancel",
        Some(&serde_json::json!({
            "target_runner_instance_id": wrong_instance
        })),
    )
    .await?;
    assert_eq!(wrong_cancel_status, StatusCode::CONFLICT);
    let wrong_cancel: ErrorEnvelope = serde_json::from_slice(&wrong_cancel_bytes)?;
    assert_eq!(wrong_cancel.code, "RUNNER_INSTANCE_MISMATCH");

    let (legacy_cancel_status, legacy_cancel_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs/shutdown-protected-run/cancel",
        None,
    )
    .await?;
    assert_eq!(legacy_cancel_status, StatusCode::OK);
    let legacy_cancel: CancelRunResponse = serde_json::from_slice(&legacy_cancel_bytes)?;
    assert!(!legacy_cancel.cancelled);
    assert!(is_pid_alive(leader_pid));

    server.stop().await;
    let (status, response_bytes) = request.await??;
    assert_eq!(status, StatusCode::OK);
    let response: CliRunResponse = serde_json::from_slice(&response_bytes)?;
    assert_eq!(response.error_code, Some(CliErrorCode::CliCancelled));
    assert_eq!(
        response.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    assert!(!is_pid_alive(leader_pid));
    assert!(!is_pid_alive(child_pid));
    assert_eq!(
        state
            .protected_run_receipt_async("shutdown-protected-run")
            .await
            .outcome,
        ProtectedRunOutcome::Reaped
    );
    Ok(())
}

#[tokio::test]
async fn protected_stream_started_event_is_bound_to_runner_instance() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-protected-stream-")?;
    let mock_codex = write_executable_script(
        dir.path(),
        "mock-protected-stream",
        "#!/bin/sh\necho '{\"type\":\"thread.started\",\"thread_id\":\"protected-stream\"}'\nsleep 0.1\necho '{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"stream reply\"}}'\necho '{\"type\":\"turn.completed\"}'\n",
    )?;
    let server = TestServer::start(2, None).await?;
    let (_, health_bytes) = http_json(server.addr, Method::GET, "/healthz", None).await?;
    let health: HealthResponse = serde_json::from_slice(&health_bytes)?;
    let instance_id = health.runner_instance_id.clone();

    let (response, _sender, connection) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &serde_json::json!({
            "run_id": "protected-stream-run",
            "target_runner_instance_id": instance_id,
            "provider": "codex",
            "binary_override": mock_codex.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "stream one turn"
        }),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let mut buffer = String::new();
    let mut final_response = None;
    while let Some(frame) = next_sse_frame(&mut body, &mut buffer).await? {
        if frame.event == "started" {
            let started: CliRunStartedEvent = serde_json::from_str(&frame.data)?;
            assert_eq!(started.run_id, "protected-stream-run");
            assert_eq!(
                started.runner_instance_id.as_deref(),
                Some(health.runner_instance_id.as_str())
            );
        } else if frame.event == "final" {
            final_response = Some(serde_json::from_str::<CliRunResponse>(&frame.data)?);
        }
    }
    connection.abort();
    let completed = final_response.ok_or("missing final protected SSE response")?;
    assert_eq!(completed.execution_status, ExecutionStatus::Completed);
    assert_eq!(
        completed.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );

    let receipt = server
        .state()
        .protected_run_receipt_async("protected-stream-run")
        .await;
    assert_eq!(receipt.outcome, ProtectedRunOutcome::Reaped);
    assert_eq!(receipt.runner_instance_id, health.runner_instance_id);
    server.stop().await;
    Ok(())
}
#[tokio::test]
async fn protected_cancel_stays_pending_until_process_group_is_reaped() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-protected-cancel-")?;
    let leader_pid_file = dir.path().join("leader.pid");
    let child_pid_file = dir.path().join("grandchild.pid");
    let mock_codex = write_executable_script(
        dir.path(),
        "mock-protected-cancel",
        &hang_mock_script(&leader_pid_file, &child_pid_file),
    )?;
    let server = TestServer::start(1, None).await?;
    let (_, health_bytes) = http_json(server.addr, Method::GET, "/healthz", None).await?;
    let health: HealthResponse = serde_json::from_slice(&health_bytes)?;
    let addr = server.addr;
    let instance_id = health.runner_instance_id.clone();

    let request = tokio::spawn(async move {
        http_json(
            addr,
            Method::POST,
            "/v1/runs",
            Some(&serde_json::json!({
                "run_id": "protected-cancel-run",
                "target_runner_instance_id": instance_id,
                "provider": "codex",
                "binary_override": mock_codex.to_str().ok_or("utf8")?,
                "model_id": "gpt-6.2-astra",
                "effect": "high",
                "prompt": "cancel this attempt"
            })),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        while !leader_pid_file.exists() || !child_pid_file.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let leader_pid: u32 = fs::read_to_string(&leader_pid_file)?.trim().parse()?;
    let child_pid: u32 = fs::read_to_string(&child_pid_file)?.trim().parse()?;
    assert!(is_pid_alive(leader_pid));
    assert!(is_pid_alive(child_pid));

    let (status, cancel_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/protected-runs/protected-cancel-run/cancel",
        Some(&serde_json::json!({
            "target_runner_instance_id": health.runner_instance_id.clone()
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let cancel: ProtectedRunReceipt = serde_json::from_slice(&cancel_bytes)?;
    assert_eq!(cancel.outcome, ProtectedRunOutcome::Pending);

    let (status, response_bytes) = request.await??;
    assert_eq!(status, StatusCode::OK);
    let response: CliRunResponse = serde_json::from_slice(&response_bytes)?;
    assert_eq!(response.error_code, Some(CliErrorCode::CliCancelled));
    assert_eq!(
        response.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    assert!(!is_pid_alive(leader_pid));
    assert!(!is_pid_alive(child_pid));

    let (status, receipt_bytes) = http_json(
        server.addr,
        Method::GET,
        &format!(
            "/v1/protected-runs/protected-cancel-run/receipt?target_runner_instance_id={}",
            health.runner_instance_id
        ),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let receipt: ProtectedRunReceipt = serde_json::from_slice(&receipt_bytes)?;
    assert_eq!(receipt.outcome, ProtectedRunOutcome::Reaped);
    server.stop().await;
    Ok(())
}
#[tokio::test]
async fn one_shot_codex_unbound_sanitizes_tmpdir_and_removes_isolated_cwd() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-codex-")?;
    let arg_log = dir.path().join("captured-args.txt");
    let env_log = dir.path().join("captured-env.txt");
    let cwd_log = dir.path().join("captured-cwd.txt");

    let mock_codex = write_executable_script(
        dir.path(),
        "mock-codex",
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$@" > "{}"
printf 'TMPDIR=%s\nPWD=%s\nWS=%s\n' "$TMPDIR" "$PWD" "$HETERARCHY_WORKSPACE_ID" > "{}"
pwd > "{}"
echo '{{"type":"thread.started","thread_id":"th-1"}}'
echo '{{"type":"item.completed","item":{{"type":"reasoning","text":"checked workspace"}}}}'
echo '{{"type":"item.completed","item":{{"type":"agent_message","text":"codex reply ok"}}}}'
echo '{{"type":"turn.completed"}}'
"#,
            arg_log.display(),
            env_log.display(),
            cwd_log.display()
        ),
    )?;

    let server = TestServer::start(4, None).await?;
    let ambient_tmpdir = std::env::var("TMPDIR").ok().filter(|raw| {
        let trimmed = raw.trim().trim_end_matches('/');
        !trimmed.is_empty()
            && trimmed.starts_with('/')
            && trimmed != "/tmp"
            && trimmed != "/private/tmp"
    });
    let excluded_root = ambient_tmpdir
        .as_deref()
        .unwrap_or("/Volumes/ExternalSSD/RustBuild");
    let (cfg_st, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "codex_path": null,
            "agy_path": null,
            "excluded_build_root": excluded_root,
        })),
    )
    .await?;
    assert_eq!(cfg_st, StatusCode::OK);
    let (st, bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "run-codex-1",
            "provider": "codex",
            "binary_override": mock_codex.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.3-astra",
            "effect": "ultra",
            "prompt": "hello",
            "env_context": { "workspace_id": "ws-42" }
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let resp: CliRunResponse = serde_json::from_slice(&bytes)?;
    assert_eq!(resp.execution_status, ExecutionStatus::Completed);
    assert_eq!(resp.reply.as_deref(), Some("codex reply ok"));
    assert_eq!(resp.reasoning_summary.as_deref(), Some("checked workspace"));
    assert!(!resp.workspace_bound);
    assert!(resp.pid.is_some());
    assert_eq!(resp.pgid, resp.pid);

    let captured_env = fs::read_to_string(&env_log)?;
    assert!(captured_env.contains("TMPDIR=/tmp\n"));
    assert!(captured_env.contains("WS=ws-42\n"));
    let isolated_cwd = fs::read_to_string(&cwd_log)?.trim().to_owned();
    assert!(isolated_cwd.contains("heterarchy-runner-cwd-"));
    assert!(!isolated_cwd.starts_with(excluded_root));
    assert!(!Path::new(&isolated_cwd).exists());
    let captured_args = fs::read_to_string(&arg_log)?;
    assert!(captured_args.contains("gpt-6.3-astra"));
    assert!(captured_args.contains("model_reasoning_effort=\"ultra\""));
    assert!(captured_args.contains("model_provider=\"openai\""));
    assert!(captured_args.contains("openai_base_url=\"\""));
    assert!(captured_args.contains("features.shell_tool=false"));

    server.stop().await;
    Ok(())
}
async fn assert_excluded_workspace_rejected(
    addr: SocketAddr,
    mock_agy_str: &str,
    excluded_root: &str,
    workspace_path: &str,
    run_id: &str,
) -> TestResult {
    let (st_cfg, _) = http_json(
        addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "codex_path": null,
            "agy_path": null,
            "excluded_build_root": excluded_root,
        })),
    )
    .await?;
    assert_eq!(st_cfg, StatusCode::OK);

    let (st, bytes) = http_json(
        addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": run_id,
            "provider": "agy",
            "binary_override": mock_agy_str,
            "model_id": "gemini-4-hydrogen",
            "effect": "high",
            "workspace_path": workspace_path,
            "prompt": "nope"
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let bad_ws: CliRunResponse = serde_json::from_slice(&bytes)?;
    assert_eq!(bad_ws.execution_status, ExecutionStatus::Failed);
    assert_eq!(bad_ws.error_code, Some(CliErrorCode::CliInvalidWorkspace));
    Ok(())
}

#[tokio::test]
async fn one_shot_agy_permissions_and_excluded_workspace_rejection() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-agy-ws-")?;
    let ws_dir = dir.path().join("workspace");
    fs::create_dir_all(&ws_dir)?;
    let excluded_existing_dir = dir.path().join("excluded-build-root");
    let excluded_existing_ws = excluded_existing_dir.join("runner");
    fs::create_dir_all(&excluded_existing_ws)?;
    let arg_log = dir.path().join("captured-args.txt");

    let mock_agy = write_executable_script(
        dir.path(),
        "mock-agy",
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$@" > "{}"
echo '{{"event":"init","conversation_id":"11111111-2222-4333-8444-555555555555","init":{{"model":"gemini-4-hydrogen"}}}}'
echo '{{"event":"result","conversation_id":"11111111-2222-4333-8444-555555555555","result":{{"status":"SUCCESS","response":"agy reply ok"}}}}'
"#,
            arg_log.display()
        ),
    )?;
    let mock_agy_str = mock_agy.to_str().ok_or("utf8")?;

    let server = TestServer::start(4, None).await?;
    let (st, bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "run-agy-settings",
            "provider": "agy",
            "binary_override": mock_agy_str,
            "model_id": "gemini-4-hydrogen",
            "effect": "ultra",
            "workspace_path": ws_dir.to_str().ok_or("utf8")?,
            "approval_mode": "read-only",
            "enable_web_search": true,
            "prompt": "inspect"
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let agy_resp: CliRunResponse = serde_json::from_slice(&bytes)?;
    assert_eq!(agy_resp.execution_status, ExecutionStatus::Completed);
    assert!(agy_resp.workspace_bound);
    let agy_args = fs::read_to_string(&arg_log)?;
    assert!(agy_args.contains("--settings"));
    assert!(agy_args.contains("command(rg)"));
    assert!(agy_args.contains("read_url(*)"));
    assert!(agy_args.contains("write_file(*)"));
    assert!(agy_args.contains("xhigh"));

    assert_excluded_workspace_rejected(
        server.addr,
        mock_agy_str,
        "/Volumes/ExternalSSD/RustBuild",
        "/Volumes/ExternalSSD/RustBuild/runner",
        "run-bad-ws",
    )
    .await?;
    assert_excluded_workspace_rejected(
        server.addr,
        mock_agy_str,
        excluded_existing_dir.to_str().ok_or("utf8")?,
        excluded_existing_ws.to_str().ok_or("utf8")?,
        "run-bad-existing-ws",
    )
    .await?;

    server.stop().await;
    Ok(())
}
fn write_error_classifier_mock(dir: &Path) -> Result<PathBuf, TestError> {
    write_executable_script(
        dir,
        "mock-codex",
        r#"#!/bin/sh
if printf '%s' "$*" | grep -q "AUTH_FAIL"; then
  echo "401 Unauthorized: login required" >&2
  exit 1
fi
if printf '%s' "$*" | grep -q "ROUTE_FAIL"; then
  echo '{"type":"turn.failed","error":{"message":"ECONNREFUSED route unavailable"}}'
  exit 1
fi
if printf '%s' "$*" | grep -q "MISSING_OUT"; then
  echo '{"type":"thread.started","thread_id":"th-empty"}'
  exit 0
fi
if printf '%s' "$*" | grep -q "SLEEP_LONG"; then
  sleep 5
  exit 0
fi
echo '{"type":"thread.started","thread_id":"th-ok"}'
echo '{"type":"item.completed","item":{"type":"agent_message","text":"ok"}}'
echo '{"type":"turn.completed"}'
"#,
    )
}

#[tokio::test]
async fn one_shot_runs_classify_auth_route_and_missing_output() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-err-")?;
    let mock_codex = write_error_classifier_mock(dir.path())?;
    let server = TestServer::start(2, None).await?;
    let _ = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "codex_path": mock_codex.to_str().ok_or("utf8")?,
            "agy_path": null,
        })),
    )
    .await?;

    let (_, auth_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "run-auth",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "AUTH_FAIL"
        })),
    )
    .await?;
    let auth_resp: CliRunResponse = serde_json::from_slice(&auth_bytes)?;
    assert_eq!(auth_resp.execution_status, ExecutionStatus::Unavailable);
    assert_eq!(auth_resp.error_code, Some(CliErrorCode::CliAuthRequired));

    let (_, route_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "run-route",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "ROUTE_FAIL"
        })),
    )
    .await?;
    let route_resp: CliRunResponse = serde_json::from_slice(&route_bytes)?;
    assert_eq!(route_resp.execution_status, ExecutionStatus::Failed);
    assert_eq!(
        route_resp.error_code,
        Some(CliErrorCode::CliRouteUnavailable)
    );

    let (_, missing_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "run-missing",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "MISSING_OUT"
        })),
    )
    .await?;
    let missing_resp: CliRunResponse = serde_json::from_slice(&missing_bytes)?;
    assert_eq!(missing_resp.execution_status, ExecutionStatus::Failed);
    assert_eq!(
        missing_resp.error_code,
        Some(CliErrorCode::CliOutputMissing)
    );

    server.stop().await;
    Ok(())
}
#[tokio::test]
async fn one_shot_runs_enforce_timeout_and_cli_busy_semaphore_saturation() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-busy-")?;
    let mock_codex = write_error_classifier_mock(dir.path())?;
    let server = TestServer::start(1, None).await?;
    let _ = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "codex_path": mock_codex.to_str().ok_or("utf8")?,
            "agy_path": null,
        })),
    )
    .await?;

    let (_, timeout_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "run-timeout",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "SLEEP_LONG",
            "timeout_ms": 200
        })),
    )
    .await?;
    let timeout_resp: CliRunResponse = serde_json::from_slice(&timeout_bytes)?;
    assert_eq!(timeout_resp.execution_status, ExecutionStatus::Failed);
    assert_eq!(timeout_resp.error_code, Some(CliErrorCode::CliTimeout));

    let addr = server.addr;
    let holder = tokio::spawn(async move {
        http_json(
            addr,
            Method::POST,
            "/v1/runs",
            Some(&serde_json::json!({
                "run_id": "run-holder",
                "provider": "codex",
                "model_id": "gpt-6.2-astra",
                "effect": "high",
                "prompt": "SLEEP_LONG",
                "timeout_ms": 700
            })),
        )
        .await
        .map(|(_, b)| b)
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let (_, h_bytes) = http_json(server.addr, Method::GET, "/healthz", None).await?;
    let health_busy: HealthResponse = serde_json::from_slice(&h_bytes)?;
    assert_eq!(health_busy.active_runs, 1);

    let (_, busy_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "run-busy-2",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "hello"
        })),
    )
    .await?;
    let busy_resp: CliRunResponse = serde_json::from_slice(&busy_bytes)?;
    assert_eq!(busy_resp.execution_status, ExecutionStatus::Unavailable);
    assert_eq!(busy_resp.error_code, Some(CliErrorCode::CliBusy));

    let _ = holder.await?;
    let (_, h_after) = http_json(server.addr, Method::GET, "/healthz", None).await?;
    let health_idle: HealthResponse = serde_json::from_slice(&h_after)?;
    assert_eq!(health_idle.active_runs, 0);

    server.stop().await;
    Ok(())
}
#[tokio::test]
async fn streaming_agy_transcript_thinking_tailing_emits_live_events() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-agy-sse-")?;
    let home_dir = dir.path().join("home");
    let cid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let logs_dir = home_dir
        .join(".gemini")
        .join("antigravity")
        .join("brain")
        .join(cid)
        .join(".system_generated")
        .join("logs");
    fs::create_dir_all(&logs_dir)?;
    let transcript_path = logs_dir.join("transcript.jsonl");

    let mock_agy = write_executable_script(
        dir.path(),
        "mock-agy-stream",
        &format!(
            r#"#!/bin/sh
echo '{{"event":"init","conversation_id":"{cid}","init":{{"model":"gemini-4-hydrogen"}}}}'
sleep 0.2
printf '%s\n' '{{"type":"PLANNER_RESPONSE","thinking":"Live thinking tailed from transcript"}}' > "{}"
sleep 1.0
echo '{{"event":"result","conversation_id":"{cid}","result":{{"status":"SUCCESS","response":"Streamed agy reply"}}}}'
"#,
            transcript_path.display()
        ),
    )?;

    let server = TestServer::start(4, Some(home_dir)).await?;
    let (resp, _sender, conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &serde_json::json!({
            "run_id": "run-agy-stream",
            "provider": "agy",
            "binary_override": mock_agy.to_str().ok_or("utf8")?,
            "model_id": "gemini-4-hydrogen",
            "effect": "high",
            "prompt": "think and reply"
        }),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        resp.headers()
            .get("x-accel-buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no")
    );

    let mut body = resp.into_body();
    let mut buf = String::new();
    let mut saw_started = false;
    let mut saw_transcript_thinking = false;
    let mut final_resp: Option<CliRunResponse> = None;

    while let Some(frame) = next_sse_frame(&mut body, &mut buf).await? {
        match frame.event.as_str() {
            "started" => {
                let s: CliRunStartedEvent = serde_json::from_str(&frame.data)?;
                assert_eq!(s.run_id, "run-agy-stream");
                saw_started = true;
            }
            "cli_event" => {
                let ev: CliLiveEvent = serde_json::from_str(&frame.data)?;
                if ev.action_kind == CliActionKind::Thinking
                    && ev
                        .reasoning_summary
                        .as_deref()
                        .is_some_and(|t| t.contains("Live thinking tailed from transcript"))
                {
                    saw_transcript_thinking = true;
                }
            }
            "final" => {
                final_resp = Some(serde_json::from_str(&frame.data)?);
                break;
            }
            _ => {}
        }
    }
    conn.abort();
    assert!(saw_started);
    assert!(saw_transcript_thinking);
    let final_agy = final_resp.ok_or("missing final SSE event")?;
    assert_eq!(final_agy.execution_status, ExecutionStatus::Completed);
    assert_eq!(final_agy.reply.as_deref(), Some("Streamed agy reply"));

    server.stop().await;
    Ok(())
}
#[tokio::test]
async fn streaming_sse_disconnect_kills_child_and_grandchild_pgid() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-drop-")?;
    let leader_pid_file = dir.path().join("leader.pid");
    let grandchild_pid_file = dir.path().join("grandchild.pid");
    let mock_codex_hang = write_executable_script(
        dir.path(),
        "mock-codex-hang",
        &hang_mock_script(&leader_pid_file, &grandchild_pid_file),
    )?;

    let server = TestServer::start(4, None).await?;
    let (resp, sender, conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &serde_json::json!({
            "run_id": "run-sse-drop",
            "provider": "codex",
            "binary_override": mock_codex_hang.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "hang"
        }),
    )
    .await?;

    let mut body = resp.into_body();
    let mut buf = String::new();
    let mut saw_live = false;
    while let Some(frame) = next_sse_frame(&mut body, &mut buf).await? {
        if frame.event == "cli_event" {
            saw_live = true;
            break;
        }
    }
    assert!(saw_live);
    let leader_pid: u32 = fs::read_to_string(&leader_pid_file)?.trim().parse()?;
    let gc_pid: u32 = fs::read_to_string(&grandchild_pid_file)?.trim().parse()?;
    assert!(is_pid_alive(leader_pid));
    assert!(is_pid_alive(gc_pid));

    drop(body);
    drop(sender);
    conn.abort();

    assert!(wait_for_pid_death(leader_pid).await);
    assert!(wait_for_pid_death(gc_pid).await);

    // The SSE task holds the permit through final cleanup, after the process group exits.
    tokio::time::timeout(Duration::from_millis(2500), async {
        loop {
            let (status, bytes) = http_json(server.addr, Method::GET, "/healthz", None).await?;
            assert_eq!(status, StatusCode::OK);
            let health: HealthResponse = serde_json::from_slice(&bytes)?;
            if health.active_runs == 0 {
                return TestResult::Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;

    server.stop().await;
    Ok(())
}
#[tokio::test]
async fn streaming_cancel_endpoint_kills_child_and_grandchild_pgid() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-cancel-")?;
    let leader_pid_file = dir.path().join("leader.pid");
    let grandchild_pid_file = dir.path().join("grandchild.pid");
    let mock_codex_hang = write_executable_script(
        dir.path(),
        "mock-codex-hang",
        &hang_mock_script(&leader_pid_file, &grandchild_pid_file),
    )?;

    let server = TestServer::start(4, None).await?;
    let (resp, _sender, conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &serde_json::json!({
            "run_id": "run-api-cancel",
            "provider": "codex",
            "binary_override": mock_codex_hang.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "hang"
        }),
    )
    .await?;

    let mut body = resp.into_body();
    let mut buf = String::new();
    while let Some(frame) = next_sse_frame(&mut body, &mut buf).await? {
        if frame.event == "cli_event" {
            break;
        }
    }
    let leader_pid: u32 = fs::read_to_string(&leader_pid_file)?.trim().parse()?;
    let gc_pid: u32 = fs::read_to_string(&grandchild_pid_file)?.trim().parse()?;
    assert!(is_pid_alive(leader_pid));
    assert!(is_pid_alive(gc_pid));

    let (st, cancel_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs/run-api-cancel/cancel",
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let cancel_ack: CancelRunResponse = serde_json::from_slice(&cancel_bytes)?;
    assert!(cancel_ack.cancelled);

    let mut cancelled_final: Option<CliRunResponse> = None;
    while let Some(frame) = next_sse_frame(&mut body, &mut buf).await? {
        if frame.event == "final" {
            cancelled_final = Some(serde_json::from_str(&frame.data)?);
            break;
        }
    }
    conn.abort();
    let cancelled_resp = cancelled_final.ok_or("missing cancelled final SSE frame")?;
    assert_eq!(cancelled_resp.execution_status, ExecutionStatus::Failed);
    assert_eq!(cancelled_resp.error_code, Some(CliErrorCode::CliCancelled));
    assert!(wait_for_pid_death(leader_pid).await);
    assert!(wait_for_pid_death(gc_pid).await);

    let (st, nope_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs/missing-run/cancel",
        None,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let nope: CancelRunResponse = serde_json::from_slice(&nope_bytes)?;
    assert!(!nope.cancelled);

    server.stop().await;
    Ok(())
}
#[tokio::test]
async fn one_shot_runs_enforce_output_limits_for_stdout_and_stderr() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-outlim-")?;
    let big_stdout_bin = write_executable_script(
        dir.path(),
        "mock-big-stdout",
        "#!/bin/sh\nyes aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | head -c 2200000\n",
    )?;
    let big_stderr_bin = write_executable_script(
        dir.path(),
        "mock-big-stderr",
        "#!/bin/sh\nyes eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee | head -c 300000 >&2\n",
    )?;

    let server = TestServer::start(2, None).await?;
    let (st_out, out_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "run-big-stdout",
            "provider": "codex",
            "binary_override": big_stdout_bin.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "flood stdout"
        })),
    )
    .await?;
    assert_eq!(st_out, StatusCode::OK);
    let out_resp: CliRunResponse = serde_json::from_slice(&out_bytes)?;
    assert_eq!(out_resp.execution_status, ExecutionStatus::Failed);
    assert_eq!(out_resp.error_code, Some(CliErrorCode::CliOutputLimit));
    assert!(out_resp.stdout_truncated);

    let (st_err, err_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "run-big-stderr",
            "provider": "codex",
            "binary_override": big_stderr_bin.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "flood stderr"
        })),
    )
    .await?;
    assert_eq!(st_err, StatusCode::OK);
    let err_resp: CliRunResponse = serde_json::from_slice(&err_bytes)?;
    assert_eq!(err_resp.execution_status, ExecutionStatus::Failed);
    assert_eq!(err_resp.error_code, Some(CliErrorCode::CliOutputLimit));
    assert!(err_resp.stderr_truncated);

    server.stop().await;
    Ok(())
}
#[tokio::test]
async fn streaming_sse_returns_final_cli_busy_when_semaphore_saturated() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-sse-busy-")?;
    let leader_pid_file = dir.path().join("leader.pid");
    let grandchild_pid_file = dir.path().join("grandchild.pid");
    let hang_bin = write_executable_script(
        dir.path(),
        "mock-codex-hold",
        &hang_mock_script(&leader_pid_file, &grandchild_pid_file),
    )?;

    let server = TestServer::start(1, None).await?;
    let (hold_resp, hold_sender, hold_conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &serde_json::json!({
            "run_id": "run-sse-hold",
            "provider": "codex",
            "binary_override": hang_bin.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "hold permit"
        }),
    )
    .await?;
    let mut hold_body = hold_resp.into_body();
    let mut hold_buf = String::new();
    while let Some(frame) = next_sse_frame(&mut hold_body, &mut hold_buf).await? {
        if frame.event == "cli_event" {
            break;
        }
    }

    let (busy_resp, _busy_sender, busy_conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &serde_json::json!({
            "run_id": "run-sse-busy",
            "provider": "codex",
            "binary_override": hang_bin.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "should be busy"
        }),
    )
    .await?;
    assert_eq!(busy_resp.status(), StatusCode::OK);
    let mut busy_body = busy_resp.into_body();
    let mut busy_buf = String::new();
    let busy_frame = next_sse_frame(&mut busy_body, &mut busy_buf)
        .await?
        .ok_or("missing CLI_BUSY final SSE frame")?;
    assert_eq!(busy_frame.event, "final");
    let parsed_busy: CliRunResponse = serde_json::from_str(&busy_frame.data)?;
    assert_eq!(parsed_busy.execution_status, ExecutionStatus::Unavailable);
    assert_eq!(parsed_busy.error_code, Some(CliErrorCode::CliBusy));
    busy_conn.abort();

    let (cancel_st, _) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs/run-sse-hold/cancel",
        None,
    )
    .await?;
    assert_eq!(cancel_st, StatusCode::OK);
    drop(hold_body);
    drop(hold_sender);
    hold_conn.abort();

    let leader_pid: u32 = fs::read_to_string(&leader_pid_file)?.trim().parse()?;
    let gc_pid: u32 = fs::read_to_string(&grandchild_pid_file)?.trim().parse()?;
    assert!(wait_for_pid_death(leader_pid).await);
    assert!(wait_for_pid_death(gc_pid).await);

    server.stop().await;
    Ok(())
}
#[tokio::test]
async fn one_shot_runs_forward_workspace_write_and_full_access_flags() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-perms-")?;
    let ws_dir = dir.path().join("ws");
    fs::create_dir(&ws_dir)?;
    let arg_log = dir.path().join("args.log");

    let codex_echo = write_executable_script(
        dir.path(),
        "mock-codex-echo",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\necho '{{\"type\":\"item.completed\",\"item\":{{\"type\":\"agent_message\",\"text\":\"ok\"}}}}'\n",
            arg_log.display()
        ),
    )?;
    let agy_echo = write_executable_script(
        dir.path(),
        "mock-agy-echo",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\necho '{{\"event\":\"result\",\"result\":{{\"status\":\"SUCCESS\",\"response\":\"ok\"}}}}'\n",
            arg_log.display()
        ),
    )?;

    let server = TestServer::start(4, None).await?;
    for (run_id, provider, bin, mode, search) in [
        ("perm-c-ww", "codex", &codex_echo, "workspace-write", true),
        ("perm-c-fa", "codex", &codex_echo, "full-access", false),
        ("perm-a-ww", "agy", &agy_echo, "workspace-write", false),
        ("perm-a-fa", "agy", &agy_echo, "full-access", false),
    ] {
        let (st, bytes) = http_json(
            server.addr,
            Method::POST,
            "/v1/runs",
            Some(&serde_json::json!({
                "run_id": run_id,
                "provider": provider,
                "binary_override": bin.to_str().ok_or("utf8")?,
                "model_id": "test-model",
                "effect": "high",
                "workspace_path": ws_dir.to_str().ok_or("utf8")?,
                "approval_mode": mode,
                "enable_web_search": search,
                "prompt": "check perms"
            })),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        let resp: CliRunResponse = serde_json::from_slice(&bytes)?;
        assert_eq!(resp.execution_status, ExecutionStatus::Completed);
        assert!(resp.workspace_bound);
    }

    let logged = fs::read_to_string(&arg_log)?;
    let lines: Vec<&str> = logged.lines().collect();
    assert_eq!(lines.len(), 4);
    assert!(lines[0].contains("--approve-for-me"));
    assert!(!lines[0].contains(" -s "));
    assert!(!lines[0].contains("--sandbox"));
    assert!(!lines[0].contains("workspace-write"));
    assert!(lines[0].contains("web_search=\"live\""));
    assert!(lines[1].contains("--dangerously-bypass-approvals-and-sandbox -s danger-full-access"));
    assert!(lines[1].contains("web_search=\"disabled\""));
    assert!(lines[2].contains("--mode accept-edits --sandbox"));
    assert!(lines[2].contains("--settings"));
    assert!(lines[2].contains("command(*)"));
    assert!(lines[2].contains("download_url(*)"));
    assert!(lines[2].contains("execute_url(*)"));
    assert!(lines[3].contains("--dangerously-skip-permissions"));
    assert!(!lines[3].contains("--mode auto"));

    server.stop().await;
    Ok(())
}
async fn setup_agy_idle_fixture(
    dir: &Path,
) -> Result<(TestServer, PathBuf, PathBuf, PathBuf), TestError> {
    let fake_home = dir.join("home");
    let cid_ready = "33333333-4444-4555-8666-777777777777";
    let cid_stall = "44444444-5555-4666-8777-888888888888";
    for (cid, transcript) in [
        (
            cid_ready,
            concat!(
                r#"{"type":"USER_INPUT","content":"go"}"#,
                "\n",
                r#"{"type":"PLANNER_RESPONSE","status":"DONE","thinking":"Synthesized evidence","content":"Completed analysis before hung task"}"#,
                "\n",
            ),
        ),
        (
            cid_stall,
            concat!(
                r#"{"type":"USER_INPUT","content":"go"}"#,
                "\n",
                r#"{"type":"PLANNER_RESPONSE","status":"DONE","thinking":"Running grep","content":"Intermediate step","tool_calls":[{"name":"run_command"}]}"#,
                "\n",
            ),
        ),
    ] {
        let logs = fake_home
            .join(".gemini")
            .join("antigravity-cli")
            .join("brain")
            .join(cid)
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&logs)?;
        fs::write(logs.join("transcript.jsonl"), transcript)?;
    }

    let ready_gc_pid = dir.join("ready-gc.pid");
    let stall_gc_pid = dir.join("stall-gc.pid");
    let mock_agy = write_executable_script(
        dir,
        "mock-agy-idle",
        &format!(
            r#"#!/bin/sh
if printf '%s' "$*" | grep -q "CASE_READY"; then
  sleep 30 &
  echo "$!" > {ready_pid}
  printf '{{"event":"init","conversation_id":"{cid_ready}"}}\n'
  printf 'root agent idle; waiting for 1 background task(s) to finish\n' >&2
  sleep 30
  exit 0
fi
if printf '%s' "$*" | grep -q "CASE_STALL"; then
  sleep 30 &
  echo "$!" > {stall_pid}
  printf '{{"event":"init","conversation_id":"{cid_stall}"}}\n'
  printf 'root agent idle; waiting for 1 background task(s) to finish\n' >&2
  sleep 30
  exit 0
fi
printf '{{"event":"init","conversation_id":"{cid_stall}"}}\n'
printf 'root agent idle; waiting for 1 background task(s) to finish\n' >&2
sleep 0.15
printf '{{"event":"result","conversation_id":"{cid_stall}","result":{{"status":"SUCCESS","response":"Background task finished in time"}}}}\n'
"#,
            ready_pid = ready_gc_pid.display(),
            stall_pid = stall_gc_pid.display(),
        ),
    )?;
    let server =
        TestServer::start_with_agy_idle_limits(2, Some(fake_home), Some(150), Some(450)).await?;
    Ok((server, mock_agy, ready_gc_pid, stall_gc_pid))
}

async fn post_agy_idle_case(
    addr: SocketAddr,
    bin_path: &Path,
    run_id: &str,
    prompt: &str,
) -> Result<CliRunResponse, TestError> {
    let bin_str = bin_path.to_str().ok_or("utf8")?;
    let (status, bytes) = http_json(
        addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": run_id,
            "provider": "agy",
            "binary_override": bin_str,
            "model_id": "gemini-4-carbon",
            "effect": "high",
            "prompt": prompt,
            "timeout_ms": 15000
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    Ok(serde_json::from_slice(&bytes)?)
}

#[tokio::test]
async fn agy_background_idle_watchdog_recovers_reply_or_times_out_stalled_tasks() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-agy-idle-")?;
    let (server, mock_agy, ready_gc_pid, stall_gc_pid) = setup_agy_idle_fixture(dir.path()).await?;

    // Case A: transcript already holds DONE terminal PLANNER_RESPONSE -> recovers reply fast and kills hung grandchild.
    let started_ready = std::time::Instant::now();
    let resp_ready =
        post_agy_idle_case(server.addr, &mock_agy, "agy-idle-ready", "CASE_READY").await?;
    assert!(started_ready.elapsed() < Duration::from_secs(4));
    assert_eq!(resp_ready.execution_status, ExecutionStatus::Completed);
    assert_eq!(resp_ready.error_code, None);
    assert_eq!(
        resp_ready.reply.as_deref(),
        Some("Completed analysis before hung task")
    );
    assert!(
        resp_ready
            .diagnostic
            .as_deref()
            .is_some_and(|d| d.contains("terminated stalled background task(s)"))
    );
    assert!(wait_for_pid_death(fs::read_to_string(&ready_gc_pid)?.trim().parse()?).await);

    // Case B: only pending tool_call PLANNER_RESPONSE exists -> times out well before 15s and kills hung grandchild.
    let started_stall = std::time::Instant::now();
    let resp_stall =
        post_agy_idle_case(server.addr, &mock_agy, "agy-idle-stall", "CASE_STALL").await?;
    assert!(started_stall.elapsed() < Duration::from_secs(4));
    assert_eq!(resp_stall.execution_status, ExecutionStatus::Failed);
    assert_eq!(resp_stall.error_code, Some(CliErrorCode::CliTimeout));
    assert_eq!(resp_stall.reply, None);
    assert!(resp_stall.diagnostic.as_deref().is_some_and(|d| {
        d.contains("root agent idle; waiting for 1 background task(s) to finish")
    }));
    assert!(wait_for_pid_death(fs::read_to_string(&stall_gc_pid)?.trim().parse()?).await);

    // Case C: child emits result after 150ms (< 450ms stall budget) -> completes normally without premature kill.
    let resp_resumed =
        post_agy_idle_case(server.addr, &mock_agy, "agy-idle-resumed", "CASE_RESUMED").await?;
    assert_eq!(resp_resumed.execution_status, ExecutionStatus::Completed);
    assert_eq!(
        resp_resumed.reply.as_deref(),
        Some("Background task finished in time")
    );

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn agy_background_idle_watchdog_extends_deadline_on_task_log_progress() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-agy-build-")?;
    let cid_build = "55555555-6666-4777-8888-999999999999";
    let fake_home_build = dir.path().join("home-build");
    let build_base = fake_home_build
        .join(".gemini")
        .join("antigravity-cli")
        .join("brain")
        .join(cid_build)
        .join(".system_generated");
    fs::create_dir_all(build_base.join("logs"))?;
    fs::create_dir_all(build_base.join("tasks"))?;
    fs::write(
        build_base.join("logs").join("transcript.jsonl"),
        concat!(
            r#"{"type":"USER_INPUT","content":"package app"}"#,
            "\n",
            r#"{"type":"PLANNER_RESPONSE","status":"DONE","thinking":"Packaging bundle","content":"Running build","tool_calls":[{"name":"run_command"}]}"#,
            "\n",
        ),
    )?;
    let task_log_path = build_base.join("tasks").join("task-1.log");
    let mock_agy_build = write_executable_script(
        dir.path(),
        "mock-agy-build-progress",
        &format!(
            r#"#!/bin/sh
printf '{{"event":"init","conversation_id":"{cid_build}"}}\n'
printf 'root agent idle; waiting for 1 background task(s) to finish\n' >&2
if printf '%s' "$*" | grep -q "CASE_ACTIVE_BUILD"; then
  sleep 0.65
  printf 'Compiling crate 1/3...\n' >> {task_log}
  sleep 0.65
  printf 'Signing app bundle...\n' >> {task_log}
  sleep 0.45
  printf '{{"event":"result","conversation_id":"{cid_build}","result":{{"status":"SUCCESS","response":"Packaged bundle cleanly"}}}}\n'
  exit 0
fi
sleep 0.65
printf 'Compiling crate 1/3...\n' >> {task_log}
sleep 10
exit 0
"#,
            task_log = task_log_path.display(),
        ),
    )?;
    let build_server =
        TestServer::start_with_agy_idle_limits(2, Some(fake_home_build), Some(150), Some(1150))
            .await?;
    let resp_build_ok = post_agy_idle_case(
        build_server.addr,
        &mock_agy_build,
        "agy-active-build-ok",
        "CASE_ACTIVE_BUILD",
    )
    .await?;
    assert_eq!(resp_build_ok.execution_status, ExecutionStatus::Completed);
    assert_eq!(
        resp_build_ok.reply.as_deref(),
        Some("Packaged bundle cleanly")
    );

    let resp_build_hung = post_agy_idle_case(
        build_server.addr,
        &mock_agy_build,
        "agy-active-build-then-hung",
        "CASE_BUILD_THEN_HANG",
    )
    .await?;
    assert_eq!(resp_build_hung.execution_status, ExecutionStatus::Failed);
    assert_eq!(resp_build_hung.error_code, Some(CliErrorCode::CliTimeout));
    build_server.stop().await;
    Ok(())
}
#[tokio::test]
async fn one_shot_runs_validate_and_forward_image_paths_for_codex_and_agy() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-images-")?;
    let media_dir = dir.path().join("media");
    fs::create_dir(&media_dir)?;
    let png = media_dir.join("shot.png");
    let webp = media_dir.join("clip.webp");
    let svg_spoof = media_dir.join("bad.png");
    fs::write(&png, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")?;
    fs::write(&webp, b"RIFF\x24\x00\x00\x00WEBPVP8 ")?;
    fs::write(&svg_spoof, b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>")?;

    let arg_log = dir.path().join("image-args.log");
    let codex_echo = write_executable_script(
        dir.path(),
        "mock-codex-img",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\necho '{{\"type\":\"item.completed\",\"item\":{{\"type\":\"agent_message\",\"text\":\"ok\"}}}}'\n",
            arg_log.display()
        ),
    )?;
    let agy_echo = write_executable_script(
        dir.path(),
        "mock-agy-img",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\necho '{{\"event\":\"result\",\"result\":{{\"status\":\"SUCCESS\",\"response\":\"ok\"}}}}'\n",
            arg_log.display()
        ),
    )?;

    let server = TestServer::start(4, None).await?;
    let png_str = png.to_str().ok_or("utf8")?;
    let webp_str = webp.to_str().ok_or("utf8")?;
    let spoof_str = svg_spoof.to_str().ok_or("utf8")?;

    let (st_codex, _) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "img-codex-ok",
            "provider": "codex",
            "binary_override": codex_echo.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "read-only",
            "image_paths": [png_str],
            "prompt": "inspect png"
        })),
    )
    .await?;
    assert_eq!(st_codex, StatusCode::OK);

    let (st_agy, _) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "img-agy-ok",
            "provider": "agy",
            "binary_override": agy_echo.to_str().ok_or("utf8")?,
            "model_id": "gemini-4-hydrogen",
            "effect": "high",
            "approval_mode": "read-only",
            "image_paths": [png_str, webp_str],
            "prompt": "inspect both"
        })),
    )
    .await?;
    assert_eq!(st_agy, StatusCode::OK);

    let (st_bad, bad_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "img-spoof-reject",
            "provider": "agy",
            "binary_override": agy_echo.to_str().ok_or("utf8")?,
            "model_id": "gemini-4-hydrogen",
            "effect": "high",
            "image_paths": [spoof_str],
            "prompt": "must reject"
        })),
    )
    .await?;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);
    let err: ErrorEnvelope = serde_json::from_slice(&bad_bytes)?;
    assert_eq!(err.code, "INVALID_RUN_REQUEST");

    let canonical_png = fs::canonicalize(&png)?;
    let canonical_media = fs::canonicalize(&media_dir)?;
    let logged = fs::read_to_string(&arg_log)?;
    let lines: Vec<&str> = logged.lines().collect();
    assert!(lines[0].contains(&format!("-i {} -- inspect png", canonical_png.display())));
    assert!(logged.contains(&format!("--add-dir {}", canonical_media.display())));
    assert!(logged.contains("--sandbox --settings"));
    assert!(!logged.contains("--mode plan"));
    assert!(logged.contains("[ATTACHED_IMAGES]"));

    server.stop().await;
    Ok(())
}
async fn assert_claude_sse_stream_run(addr: SocketAddr) -> TestResult {
    let (resp, _sender, conn_task) = open_sse_stream(
        addr,
        "/v1/runs/stream",
        &serde_json::json!({
            "run_id": "claude-stream-1",
            "provider": "claude",
            "model_id": "claude-fable-5-2",
            "effect": "extra",
            "approval_mode": "read-only",
            "prompt": "Stream OK"
        }),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut buf = String::new();
    let mut saw_started = false;
    let mut saw_read_tool = false;
    let mut final_resp: Option<CliRunResponse> = None;
    while let Some(frame) = next_sse_frame(&mut body, &mut buf).await? {
        match frame.event.as_str() {
            "started" => {
                let started: CliRunStartedEvent = serde_json::from_str(&frame.data)?;
                assert_eq!(started.provider, CliProvider::Claude);
                saw_started = true;
            }
            "cli_event" => {
                let live: CliLiveEvent = serde_json::from_str(&frame.data)?;
                if live.action_kind == CliActionKind::Files
                    && live.detail.as_deref() == Some("README.md")
                {
                    saw_read_tool = true;
                }
            }
            "final" => {
                final_resp = Some(serde_json::from_str(&frame.data)?);
                break;
            }
            _ => {}
        }
    }
    conn_task.abort();
    assert!(saw_started && saw_read_tool);
    let streamed = final_resp.ok_or("missing final SSE event")?;
    assert_eq!(streamed.execution_status, ExecutionStatus::Completed);
    assert_eq!(streamed.reply.as_deref(), Some("Claude reply OK"));
    Ok(())
}

#[tokio::test]
async fn claude_one_shot_and_streaming_runs_project_events_and_enforce_flags() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-claude-http-")?;
    let arg_log = dir.path().join("claude-args.log");
    let mock_claude = write_executable_script(
        dir.path(),
        "mock-claude-run",
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> "{}"
echo '{{"type":"system","subtype":"init","session_id":"s-http","model":"claude-sonnet-5-5","tools":[]}}'
echo '{{"type":"assistant","message":{{"content":[{{"type":"thinking","thinking":"Checking request"}},{{"type":"tool_use","id":"t1","name":"Read","input":{{"file_path":"README.md"}}}}]}}}}'
echo '{{"type":"result","subtype":"success","is_error":false,"result":"Claude reply OK"}}'
"#,
            arg_log.display()
        ),
    )?;

    let server = TestServer::start(4, None).await?;
    let (st_cfg, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "claude_path": mock_claude.to_str().ok_or("utf8")?,
        })),
    )
    .await?;
    assert_eq!(st_cfg, StatusCode::OK);

    let (st_run, run_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "claude-oneshot-1",
            "provider": "claude",
            "model_id": "claude-sonnet-5-5",
            "effect": "low",
            "approval_mode": "read-only",
            "prompt": "Reply OK"
        })),
    )
    .await?;
    assert_eq!(st_run, StatusCode::OK);
    let run_resp: CliRunResponse = serde_json::from_slice(&run_bytes)?;
    assert_eq!(run_resp.provider, CliProvider::Claude);
    assert_eq!(run_resp.execution_status, ExecutionStatus::Completed);
    assert_eq!(run_resp.reply.as_deref(), Some("Claude reply OK"));
    assert_eq!(
        run_resp.reasoning_summary.as_deref(),
        Some("Checking request")
    );

    assert_claude_sse_stream_run(server.addr).await?;

    let logged = fs::read_to_string(&arg_log)?;
    assert!(
        logged.contains(
            "--safe-mode --no-session-persistence --model claude-sonnet-5-5 --effort low"
        )
    );
    assert!(logged.contains("--model claude-fable-5-2 --effort xhigh"));
    assert!(logged.contains("--permission-mode dontAsk --permission-prompts none"));
    assert!(logged.contains("--disallowedTools WebSearch,WebFetch"));

    server.stop().await;
    Ok(())
}
async fn assert_claude_large_prompt_sse_stdin(
    addr: SocketAddr,
    mock_claude: &Path,
    large_prompt: &str,
    sentinel: &str,
    argv_log: &Path,
    stdin_capture: &Path,
) -> TestResult {
    let (resp, _sender, conn_task) = tokio::time::timeout(
        Duration::from_secs(10),
        open_sse_stream(
            addr,
            "/v1/runs/stream",
            &serde_json::json!({
                "run_id": "stdin-large-claude-sse",
                "provider": "claude",
                "binary_override": mock_claude.to_str().ok_or("utf8")?,
                "model_id": "claude-sonnet-5-5",
                "effect": "high",
                "approval_mode": "read-only",
                "prompt": large_prompt
            }),
        ),
    )
    .await??;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut buf = String::new();
    let mut saw_started = false;
    let mut final_resp: Option<CliRunResponse> = None;
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(frame) = next_sse_frame(&mut body, &mut buf).await? {
            match frame.event.as_str() {
                "started" => saw_started = true,
                "final" => {
                    final_resp = Some(serde_json::from_str(&frame.data)?);
                    break;
                }
                _ => {}
            }
        }
        Ok::<(), TestError>(())
    })
    .await??;
    conn_task.abort();
    assert!(saw_started);
    let streamed = final_resp.ok_or("missing final SSE event for large claude prompt")?;
    assert_eq!(streamed.execution_status, ExecutionStatus::Completed);
    assert_eq!(streamed.reply.as_deref(), Some("claude-stdin-ok"));
    assert_eq!(
        streamed.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );

    let claude_argv = fs::read_to_string(argv_log)?;
    assert!(claude_argv.starts_with("-p "));
    assert!(!claude_argv.contains(" -- "));
    assert!(!claude_argv.contains(sentinel));
    let captured = fs::read_to_string(stdin_capture)?;
    assert_eq!(captured, large_prompt);
    assert!(captured.ends_with(sentinel));
    Ok(())
}

async fn post_large_stdin_run(
    addr: SocketAddr,
    run_id: &str,
    provider: &str,
    binary: &Path,
    model_id: &str,
    prompt: &str,
) -> Result<CliRunResponse, TestError> {
    let (status, bytes) = tokio::time::timeout(
        Duration::from_secs(10),
        http_json(
            addr,
            Method::POST,
            "/v1/runs",
            Some(&serde_json::json!({
                "run_id": run_id,
                "provider": provider,
                "binary_override": binary.to_str().ok_or("utf8")?,
                "model_id": model_id,
                "effect": "high",
                "approval_mode": "read-only",
                "prompt": prompt
            })),
        ),
    )
    .await??;
    assert_eq!(status, StatusCode::OK);
    Ok(serde_json::from_slice(&bytes)?)
}

fn write_concurrent_stdin_mock(
    dir: &Path,
    name: &str,
    argv_log: &Path,
    stdin_capture: &Path,
    stdout_lines: &str,
) -> Result<PathBuf, TestError> {
    write_executable_script(
        dir,
        name,
        &format!(
            "#!/bin/sh\n# Emit >64 KiB on stderr BEFORE reading stdin so any synchronous stdin write deadlocks.\nhead -c 73728 /dev/zero | tr '\\0' 'e' >&2\nprintf '%s\\n' \"$*\" > \"{}\"\ncat > \"{}\"\n{stdout_lines}\n",
            argv_log.display(),
            stdin_capture.display(),
        ),
    )
}

async fn assert_agy_and_early_exit_large_stdin(
    addr: SocketAddr,
    dir: &Path,
    large_prompt: &str,
) -> TestResult {
    let agy_argv_log = dir.join("agy-argv.txt");
    let agy_stdin_capture = dir.join("agy-stdin.txt");
    let mock_agy = write_concurrent_stdin_mock(
        dir,
        "mock-agy-stdin",
        &agy_argv_log,
        &agy_stdin_capture,
        r#"echo '{"event":"result","conversation_id":"11111111-2222-4333-8444-555555555555","result":{"status":"SUCCESS","response":"agy-stdin-ok"}}'"#,
    )?;
    let agy_resp = post_large_stdin_run(
        addr,
        "stdin-large-agy",
        "agy",
        &mock_agy,
        "gemini-4-hydrogen",
        large_prompt,
    )
    .await?;
    assert_eq!(agy_resp.execution_status, ExecutionStatus::Completed);
    assert_eq!(agy_resp.reply.as_deref(), Some("agy-stdin-ok"));
    let agy_argv = fs::read_to_string(&agy_argv_log)?;
    assert!(agy_argv.contains("--input-format stream-json"));
    assert!(!agy_argv.contains("--print="));
    let agy_stdin = fs::read_to_string(&agy_stdin_capture)?;
    assert!(agy_stdin.ends_with('\n'));
    let agy_parsed: Value = serde_json::from_str(agy_stdin.trim_end_matches('\n'))?;
    assert_eq!(agy_parsed["event"].as_str(), Some("user"));
    assert_eq!(
        agy_parsed["message"]["content"].as_str(),
        Some(large_prompt)
    );

    // Early-exit child ignores stdin completely to verify BrokenPipe is handled cleanly.
    let mock_broken_pipe = write_executable_script(
        dir,
        "mock-codex-early-exit",
        "#!/bin/sh\necho '{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"early-exit-ok\"}}'\nexit 0\n",
    )?;
    let early_resp = post_large_stdin_run(
        addr,
        "stdin-large-early-exit",
        "codex",
        &mock_broken_pipe,
        "gpt-6.2-astra",
        large_prompt,
    )
    .await?;
    assert_eq!(early_resp.execution_status, ExecutionStatus::Completed);
    assert_eq!(early_resp.reply.as_deref(), Some("early-exit-ok"));
    assert_eq!(
        early_resp.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    Ok(())
}

#[tokio::test]
async fn large_prompt_over_100kib_streams_over_concurrent_stdin_without_pipe_deadlock() -> TestResult
{
    let dir = TempIsolatedCwd::new("heterarchy-large-stdin-")?;
    let sentinel = "TRAILING_SENTINEL_110K_OK";
    let large_prompt = format!("{}{sentinel}", "A".repeat(110 * 1024));
    assert!(large_prompt.len() > 100 * 1024);

    let codex_argv_log = dir.path().join("codex-argv.txt");
    let codex_stdin_capture = dir.path().join("codex-stdin.txt");
    let mock_codex = write_concurrent_stdin_mock(
        dir.path(),
        "mock-codex-stdin",
        &codex_argv_log,
        &codex_stdin_capture,
        r#"echo '{"type":"item.completed","item":{"type":"agent_message","text":"codex-stdin-ok"}}'"#,
    )?;

    let claude_argv_log = dir.path().join("claude-argv.txt");
    let claude_stdin_capture = dir.path().join("claude-stdin.txt");
    let mock_claude = write_concurrent_stdin_mock(
        dir.path(),
        "mock-claude-stdin",
        &claude_argv_log,
        &claude_stdin_capture,
        "echo '{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"s-stdin\",\"model\":\"claude-sonnet-5-5\",\"tools\":[]}'\necho '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"claude-stdin-ok\"}'",
    )?;

    let server = TestServer::start(4, None).await?;

    let codex_resp = post_large_stdin_run(
        server.addr,
        "stdin-large-codex",
        "codex",
        &mock_codex,
        "gpt-6.2-astra",
        &large_prompt,
    )
    .await?;
    assert_eq!(codex_resp.execution_status, ExecutionStatus::Completed);
    assert_eq!(codex_resp.reply.as_deref(), Some("codex-stdin-ok"));
    assert_eq!(
        codex_resp.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    let codex_argv = fs::read_to_string(&codex_argv_log)?;
    assert!(codex_argv.trim_end().ends_with(" -"));
    assert!(!codex_argv.contains(" -- "));
    assert!(!codex_argv.contains(sentinel));
    assert_eq!(fs::read_to_string(&codex_stdin_capture)?, large_prompt);

    assert_agy_and_early_exit_large_stdin(server.addr, dir.path(), &large_prompt).await?;
    assert_claude_large_prompt_sse_stdin(
        server.addr,
        &mock_claude,
        &large_prompt,
        sentinel,
        &claude_argv_log,
        &claude_stdin_capture,
    )
    .await?;

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn query_cannot_weaken_excluded_build_root_and_prefix_flag_injection_is_rejected()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-runner-sec-")?;
    let excluded_dir = dir.path().join("excluded-root");
    fs::create_dir_all(&excluded_dir)?;
    let canary_log = dir.path().join("canary.log");
    let forbidden_script = write_executable_script(
        &excluded_dir,
        "forbidden-cli",
        &format!(
            "#!/bin/sh\necho executed >> \"{}\"\nexit 0\n",
            canary_log.display()
        ),
    )?;
    let server = TestServer::start(4, None).await?;

    let excluded_canon = fs::canonicalize(&excluded_dir)?;
    let (st, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "excluded_build_root": excluded_canon.to_str().ok_or("utf8")?,
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let forbidden_str = forbidden_script.to_str().ok_or("utf8")?;
    for query in [
        format!("/v1/cli/quotas?excluded_build_root=&claude_path={forbidden_str}"),
        format!("/v1/cli/quotas?excluded_build_root=/tmp/other-root&claude_path={forbidden_str}"),
    ] {
        let (q_st, q_bytes) = http_json(server.addr, Method::GET, &query, None).await?;
        assert_eq!(q_st, StatusCode::OK);
        let quotas: CliQuotasResponse = serde_json::from_slice(&q_bytes)?;
        assert_eq!(quotas.claude.state, CliQuotaState::Unavailable);
        assert!(
            !canary_log.exists(),
            "forbidden script must never execute when query attempts to weaken excluded_build_root"
        );
    }

    for (provider, bad_model) in [
        ("agy", "agy/--dangerously-skip-permissions"),
        ("claude", "claude/--permission-mode"),
    ] {
        let (run_st, run_bytes) = http_json(
            server.addr,
            Method::POST,
            "/v1/runs",
            Some(&serde_json::json!({
                "run_id": format!("bad-model-{provider}"),
                "provider": provider,
                "model_id": bad_model,
                "effect": "high",
                "prompt": "hello"
            })),
        )
        .await?;
        assert_eq!(run_st, StatusCode::BAD_REQUEST);
        let env: ErrorEnvelope = serde_json::from_slice(&run_bytes)?;
        assert_eq!(env.code, "INVALID_RUN_REQUEST");
    }

    server.stop().await;
    Ok(())
}

async fn collect_replayed_sse_stream(
    addr: SocketAddr,
    path: &str,
) -> Result<(bool, Vec<u64>, Option<CliRunResponse>), TestError> {
    let (resp, _sender, conn) = open_get_sse_stream(addr, path).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut buf = String::new();
    let mut seqs = Vec::new();
    let mut saw_started = false;
    let mut final_resp = None;
    while let Some(frame) = next_sse_frame(&mut body, &mut buf).await? {
        match frame.event.as_str() {
            "started" => saw_started = true,
            "cli_event" => {
                let live: CliLiveEvent = serde_json::from_str(&frame.data)?;
                seqs.push(live.sequence);
            }
            "final" => {
                final_resp = Some(serde_json::from_str(&frame.data)?);
                break;
            }
            _ => {}
        }
    }
    conn.abort();
    Ok((saw_started, seqs, final_resp))
}

#[tokio::test]
async fn decoupled_sse_stream_survives_disconnect_and_replays_from_since_seq() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-replay-")?;
    let gate_file = dir.path().join("continue.gate");
    let mock_codex = write_executable_script(
        dir.path(),
        "mock-codex-replay",
        &format!(
            r#"#!/bin/sh
echo '{{"type":"thread.started","thread_id":"t-replay","model":"gpt-6.2-astra"}}'
while [ ! -f "{gate}" ]; do sleep 0.02; done
echo '{{"type":"item.completed","item":{{"id":"c1","type":"command_execution","command":"cargo check"}}}}'
echo '{{"type":"item.completed","item":{{"id":"m1","type":"agent_message","text":"Resumed cleanly"}}}}'
echo '{{"type":"turn.completed","usage":{{"input_tokens":800,"cached_input_tokens":500,"output_tokens":120,"reasoning_tokens":30}}}}'
"#,
            gate = gate_file.display()
        ),
    )?;

    let server = TestServer::start(4, None).await?;
    let (resp, sender, conn) = open_sse_stream(
        server.addr,
        "/v1/runs/stream",
        &serde_json::json!({
            "run_id": "run-decoupled-replay",
            "provider": "codex",
            "binary_override": mock_codex.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "stay alive across disconnect",
            "cancel_on_disconnect": false
        }),
    )
    .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    let mut body = resp.into_body();
    let mut buf = String::new();
    let mut first_seq = 0_u64;
    while let Some(frame) = next_sse_frame(&mut body, &mut buf).await? {
        if frame.event == "cli_event" {
            let live: CliLiveEvent = serde_json::from_str(&frame.data)?;
            first_seq = live.sequence;
            break;
        }
    }
    assert_eq!(first_seq, 1);

    drop(body);
    drop(sender);
    conn.abort();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(server.state().active_runs_count(), 1);
    fs::write(&gate_file, "go")?;

    let (saw_started, replayed_seqs, final_resp) = collect_replayed_sse_stream(
        server.addr,
        "/v1/runs/run-decoupled-replay/events?since_seq=1",
    )
    .await?;
    assert!(!saw_started, "since_seq > 0 replay must skip started frame");
    assert_eq!(replayed_seqs, vec![2, 3, 4]);
    let completed = final_resp.ok_or("missing replayed final response")?;
    assert_eq!(completed.execution_status, ExecutionStatus::Completed);
    assert_eq!(completed.reply.as_deref(), Some("Resumed cleanly"));
    let usage = completed
        .usage_receipt
        .as_ref()
        .ok_or("missing usage_receipt")?;
    assert_eq!(usage.observed_model_id.as_deref(), Some("gpt-6.2-astra"));
    assert_eq!(usage.input_tokens, Some(800));
    assert_eq!(usage.cached_input_tokens, Some(500));
    assert_eq!(usage.output_tokens, Some(120));
    assert_eq!(usage.reasoning_tokens, Some(30));
    assert_eq!(usage.tool_call_count, 1);

    let (_, tail_seqs, tail_final) = collect_replayed_sse_stream(
        server.addr,
        "/v1/runs/run-decoupled-replay/stream?since_seq=3",
    )
    .await?;
    assert_eq!(tail_seqs, vec![4]);
    assert!(tail_final.is_some());

    let (missing_st, missing_bytes) = http_json(
        server.addr,
        Method::GET,
        "/v1/runs/does-not-exist/events?since_seq=0",
        None,
    )
    .await?;
    assert_eq!(missing_st, StatusCode::NOT_FOUND);
    let env: ErrorEnvelope = serde_json::from_slice(&missing_bytes)?;
    assert_eq!(env.code, "RUN_NOT_FOUND");

    server.stop().await;
    Ok(())
}

struct TestChildGuard(std::process::Child);

impl TestChildGuard {
    fn id(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for TestChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_isolated_sleep(program: &Path, args: &[&str]) -> Result<TestChildGuard, TestError> {
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    Ok(TestChildGuard(child))
}

#[tokio::test]
async fn state_dir_persists_cli_config_and_boot_sweeps_only_verified_orphans() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-state-")?;
    let state_dir = dir.path().join("runner-state");
    let (mock_codex, mock_agy, mock_claude, _) = write_config_quota_mocks(dir.path())?;

    let server1 = TestServer::start_with_state_dir(4, state_dir.clone()).await?;
    let (put_st, _) = http_json(
        server1.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "codex_path": mock_codex.to_str().ok_or("utf8")?,
            "agy_path": mock_agy.to_str().ok_or("utf8")?,
            "claude_path": mock_claude.to_str().ok_or("utf8")?,
        })),
    )
    .await?;
    assert_eq!(put_st, StatusCode::OK);
    server1.stop().await;

    let gc_pid_file = dir.path().join("orphan-grandchild.pid");
    let orphan_script = write_executable_script(
        dir.path(),
        "orphan-leader",
        &format!(
            "#!/bin/sh\nsleep 60 &\necho $! > \"{}\"\nwait\n",
            gc_pid_file.display()
        ),
    )?;
    let orphan_child = spawn_isolated_sleep(&orphan_script, &[])?;
    let mismatch_start_child = spawn_isolated_sleep(Path::new("/bin/sleep"), &["60"])?;
    let mismatch_boot_child = spawn_isolated_sleep(Path::new("/bin/sleep"), &["60"])?;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !gc_pid_file.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let orphan_gc_pid: u32 = fs::read_to_string(&gc_pid_file)?.trim().parse()?;
    let orphan_owner = inspect_process_ownership(orphan_child.id())?.ok_or("orphan ownership")?;
    let mismatch_start_owner =
        inspect_process_ownership(mismatch_start_child.id())?.ok_or("mismatch start ownership")?;
    let mismatch_boot_owner =
        inspect_process_ownership(mismatch_boot_child.id())?.ok_or("mismatch boot ownership")?;

    let ledger = vec![
        ActiveProcessLedgerEntry::from_ownership("orphan-verified".to_owned(), orphan_owner),
        ActiveProcessLedgerEntry {
            run_id: "stale-start-time".to_owned(),
            pid: mismatch_start_owner.pid,
            pgid: mismatch_start_owner.pgid,
            boot_id: mismatch_start_owner.boot_id,
            start_time: "Thu Jan  1 00:00:00 1970".to_owned(),
        },
        ActiveProcessLedgerEntry {
            run_id: "stale-boot-id".to_owned(),
            pid: mismatch_boot_owner.pid,
            pgid: mismatch_boot_owner.pgid,
            boot_id: "different-boot-session".to_owned(),
            start_time: mismatch_boot_owner.start_time,
        },
    ];
    fs::write(
        state_dir.join("active_processes.json"),
        serde_json::to_vec(&ledger)?,
    )?;

    let server2 = TestServer::start_with_state_dir(4, state_dir.clone()).await?;
    let sweep = server2.state().boot_sweep_report().clone();
    let orphan_pid = orphan_child.id();
    drop(orphan_child);
    assert_eq!(sweep.swept_run_ids, vec!["orphan-verified".to_owned()]);
    assert_eq!(sweep.skipped_count, 2);
    assert!(sweep.failed_run_ids.is_empty());
    assert!(!is_pid_alive(orphan_pid));
    assert!(!is_pid_alive(orphan_gc_pid));
    assert!(is_pid_alive(mismatch_start_child.id()));
    assert!(is_pid_alive(mismatch_boot_child.id()));
    drop(mismatch_start_child);
    drop(mismatch_boot_child);

    let (get_st, get_bytes) = http_json(server2.addr, Method::GET, "/v1/cli/config", None).await?;
    assert_eq!(get_st, StatusCode::OK);
    let restored: CliConfig = serde_json::from_slice(&get_bytes)?;
    assert_eq!(
        restored.codex_path.as_deref(),
        fs::canonicalize(&mock_codex)?.to_str()
    );
    assert_eq!(
        restored.agy_path.as_deref(),
        fs::canonicalize(&mock_agy)?.to_str()
    );
    assert_eq!(
        restored.claude_path.as_deref(),
        fs::canonicalize(&mock_claude)?.to_str()
    );
    server2.stop().await;
    Ok(())
}

#[tokio::test]
async fn http_rate_limit_usage_receipt_and_quotas_force_refresh_contract() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-r4-")?;
    let mock_claude_quota = write_executable_script(
        dir.path(),
        "mock-claude-rl",
        concat!(
            "#!/bin/sh\n",
            "printf '%s\\n' '{\"type\":\"system\",\"subtype\":\"init\",\"model\":\"claude-sonnet-5-5\"}'\n",
            "printf '%s\\n' '{\"type\":\"rate_limit_event\",\"rate_limit_info\":{\"status\":\"rejected\",\"resetsAt\":1795309200,\"rateLimitType\":\"five_hour\"}}'\n",
            "printf '%s\\n' '{\"type\":\"result\",\"subtype\":\"error_during_execution\",\"is_error\":true,\"result\":\"5-hour limit reached\"}'\n",
            "exit 1\n",
        ),
    )?;
    let count_file = dir.path().join("quota-hits.txt");
    let mock_agy_quota = write_executable_script(
        dir.path(),
        "mock-agy-quota-cache",
        &format!(
            "#!/bin/sh\nc=0\nif [ -f \"{cf}\" ]; then c=$(cat \"{cf}\"); fi\nc=$((c + 1))\nprintf '%s' \"$c\" > \"{cf}\"\nprintf '{{\"status\":\"SUCCESS\",\"num_turns\":0,\"command\":{{\"name\":\"usage\",\"data\":{{\"groups\":[{{\"buckets\":[{{\"id\":\"gemini-5h\",\"remaining_fraction\":0.03,\"reset_time\":\"2026-11-22T12:00:00Z\"}}]}}]}}}}}}\\n'\n",
            cf = count_file.display()
        ),
    )?;

    let server = TestServer::start(4, None).await?;

    // Structured CLI_QUOTA_EXHAUSTED + rate_limit over POST /v1/runs.
    let (run_st, run_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "run-r4-claude-quota",
            "provider": "claude",
            "binary_override": mock_claude_quota.to_str().ok_or("utf8")?,
            "model_id": "claude-sonnet-5-5",
            "effect": "high",
            "prompt": "trigger quota"
        })),
    )
    .await?;
    assert_eq!(run_st, StatusCode::OK);
    let resp: CliRunResponse = serde_json::from_slice(&run_bytes)?;
    assert_eq!(resp.execution_status, ExecutionStatus::Unavailable);
    assert_eq!(resp.error_code, Some(CliErrorCode::CliQuotaExhausted));
    let rl = resp
        .rate_limit
        .as_ref()
        .ok_or("missing rate_limit detail")?;
    assert_eq!(rl.resets_at_sec, Some(1_795_309_200));
    assert_eq!(rl.window_kind.as_deref(), Some("five_hour"));

    // /v1/cli/quotas is strictly passive: never spawns subprocesses even with force_refresh=true,
    // and retains aged passive telemetry from finished/rate-limited CLI runs.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let agy_str = mock_agy_quota.to_str().ok_or("utf8")?;
    let base_q = format!("/v1/cli/quotas?codex_path=&claude_path=&agy_path={agy_str}");
    let (q0_st, q0_bytes) = http_json(server.addr, Method::GET, &base_q, None).await?;
    assert_eq!(q0_st, StatusCode::OK);
    let q0: CliQuotasResponse = serde_json::from_slice(&q0_bytes)?;
    assert_eq!(q0.claude.state, CliQuotaState::Limited);
    assert!(q0.claude.windows.is_empty());
    assert_eq!(q0.claude.error_code, Some(CliErrorCode::CliQuotaExhausted));
    assert_eq!(
        q0.claude
            .rate_limit
            .as_ref()
            .and_then(|detail| detail.window_kind.as_deref()),
        Some("five_hour")
    );
    assert!(q0.claude.observed_at_ms.is_some());
    assert!(!count_file.exists());

    let force_q = format!("{base_q}&force_refresh=true");
    let (q1_st, q1_bytes) = http_json(server.addr, Method::GET, &force_q, None).await?;
    assert_eq!(q1_st, StatusCode::OK);
    let q1: CliQuotasResponse = serde_json::from_slice(&q1_bytes)?;
    assert_eq!(q1.claude.state, CliQuotaState::Limited);
    assert_eq!(q1.antigravity.state, CliQuotaState::Unavailable);
    assert_eq!(q1.observed_at_ms, q0.observed_at_ms);
    assert_eq!(q1.claude.observed_at_ms, q0.claude.observed_at_ms);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!count_file.exists());

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn unprotected_blocking_post_runs_disconnect_cancels_pgid_and_clears_ledger() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-http-post-drop-")?;
    let state_dir = dir.path().join("runner-state");
    let leader_pid_file = dir.path().join("leader.pid");
    let grandchild_pid_file = dir.path().join("grandchild.pid");
    let mock_hang = write_executable_script(
        dir.path(),
        "mock-codex-blocking-drop",
        &hang_mock_script(&leader_pid_file, &grandchild_pid_file),
    )?;

    let server = TestServer::start_with_state_dir(4, state_dir.clone()).await?;
    let addr = server.addr;
    let bin_str = mock_hang.to_str().ok_or("utf8")?.to_owned();
    let client_task = tokio::spawn(async move {
        let _ = http_json(
            addr,
            Method::POST,
            "/v1/runs",
            Some(&serde_json::json!({
                "run_id": "run-blocking-drop",
                "provider": "codex",
                "binary_override": bin_str,
                "model_id": "gpt-6.2-astra",
                "effect": "high",
                "prompt": "hang until disconnect"
            })),
        )
        .await;
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        while !leader_pid_file.exists() || !grandchild_pid_file.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let leader_pid: u32 = fs::read_to_string(&leader_pid_file)?.trim().parse()?;
    let gc_pid: u32 = fs::read_to_string(&grandchild_pid_file)?.trim().parse()?;
    assert!(is_pid_alive(leader_pid));
    assert!(is_pid_alive(gc_pid));

    // Abort the blocking HTTP client mid-run to trigger handler future drop.
    client_task.abort();
    let _ = client_task.await;

    assert!(wait_for_pid_death(leader_pid).await);
    assert!(wait_for_pid_death(gc_pid).await);

    // Wait for the off-handler supervision task to finish removing the ledger entry.
    let ledger_path = state_dir.join("active_processes.json");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if server.state().active_runs_count() == 0
                && let Ok(raw) = fs::read(&ledger_path)
                && let Ok(entries) = serde_json::from_slice::<Vec<ActiveProcessLedgerEntry>>(&raw)
                && entries.is_empty()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await?;

    server.stop().await;
    Ok(())
}

fn quick_reply_mock_script(provider: &str) -> &'static str {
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

fn warm_agy_mock_script() -> &'static str {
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

fn warm_claude_mock_script() -> &'static str {
    "#!/bin/sh\n\
     TURN=0\n\
     while IFS= read -r line; do\n\
       TURN=$((TURN + 1))\n\
       printf '{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"claude-warm-1\",\"model\":\"claude-sonnet-5-5\"}\\n'\n\
       printf '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"session_id\":\"claude-warm-1\",\"result\":\"claude-pid=%s-turn=%s\"}\\n' \"$$\" \"$TURN\"\n\
     done\n"
}

fn warm_codex_app_server_mock_script() -> &'static str {
    "#!/bin/sh\n\
     if [ \"$1\" != \"app-server\" ] || [ \"$2\" != \"--listen\" ] || [ \"$3\" != \"stdio://\" ]; then\n\
       printf 'unexpected warm codex argv: %s %s %s\\n' \"$1\" \"$2\" \"$3\" >&2\n\
       exit 2\n\
     fi\n\
     TURN=0\n\
     while IFS= read -r line; do\n\
       case \"$line\" in\n\
         *'\"method\":\"initialize\"'*)\n\
           printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"codexHome\":\"/tmp\",\"platformFamily\":\"unix\",\"platformOs\":\"macos\",\"userAgent\":\"mock\"}}\\n'\n\
           ;;\n\
         *'\"method\":\"initialized\"'*)\n\
           ;;\n\
         *'\"method\":\"account/rateLimits/read\"'*)\n\
           REQUEST_ID=$(printf '%s' \"$line\" | sed -E 's/.*\"id\":([0-9]+).*/\\1/')\n\
           printf '{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"fixture does not support quota read\"}}\\n' \"$REQUEST_ID\"\n\
           ;;\n\
         *'\"method\":\"thread/start\"'*)\n\
           printf '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"thread\":{\"id\":\"thread-warm-42\"},\"model\":\"gpt-6.2-astra\",\"modelProvider\":\"openai\",\"cwd\":\"/tmp\",\"approvalPolicy\":\"never\",\"approvalsReviewer\":\"user\",\"sandbox\":{\"type\":\"readOnly\"}}}\\n'\n\
           ;;\n\
         *'\"method\":\"turn/start\"'*)\n\
           TURN=$((TURN + 1))\n\
           HAS_SCHEMA=\"no\"\n\
           case \"$line\" in\n\
             *'\"outputSchema\"'*) HAS_SCHEMA=\"yes\" ;;\n\
           esac\n\
           printf '{\"jsonrpc\":\"2.0\",\"method\":\"turn/started\",\"params\":{\"threadId\":\"thread-warm-42\",\"turn\":{\"id\":\"turn-%s\",\"status\":\"inProgress\",\"items\":[]}}}\\n' \"$TURN\"\n\
           printf '{\"jsonrpc\":\"2.0\",\"method\":\"thread/tokenUsage/updated\",\"params\":{\"threadId\":\"thread-warm-42\",\"turnId\":\"turn-%s\",\"tokenUsage\":{\"last\":{\"inputTokens\":120,\"cachedInputTokens\":80,\"outputTokens\":30,\"reasoningOutputTokens\":10,\"totalTokens\":150},\"total\":{\"inputTokens\":120,\"cachedInputTokens\":80,\"outputTokens\":30,\"reasoningOutputTokens\":10,\"totalTokens\":150}}}}\\n' \"$TURN\"\n\
           printf '{\"jsonrpc\":\"2.0\",\"method\":\"item/completed\",\"params\":{\"threadId\":\"thread-warm-42\",\"turnId\":\"turn-%s\",\"completedAtMs\":1,\"item\":{\"id\":\"msg-%s\",\"type\":\"agentMessage\",\"text\":\"codex-pid=%s-turn=%s-schema=%s\"}}}\\n' \"$TURN\" \"$TURN\" \"$$\" \"$TURN\" \"$HAS_SCHEMA\"\n\
           printf '{\"jsonrpc\":\"2.0\",\"method\":\"turn/completed\",\"params\":{\"threadId\":\"thread-warm-42\",\"turn\":{\"id\":\"turn-%s\",\"status\":\"completed\",\"items\":[]}}}\\n' \"$TURN\"\n\
           ;;\n\
       esac\n\
     done\n"
}

fn codex_quota_app_server_mock_script() -> &'static str {
    r#"#!/bin/sh
if [ "$1" != "app-server" ] || [ "$2" != "--listen" ] || [ "$3" != "stdio://" ]; then
  exit 2
fi
while IFS= read -r line; do
  REQUEST_ID=$(printf '%s' "$line" | sed -E 's/.*"id":([0-9]+).*/\1/')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"userAgent":"quota-test"}}\n' "$REQUEST_ID"
      ;;
    *'"method":"initialized"'*)
      ;;
    *'"method":"thread/start"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"thread":{"id":"thread-quota-1"}}}\n' "$REQUEST_ID"
      ;;
    *'"method":"account/rateLimits/read"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"accountId":"private-account-id","rateLimits":{"limitId":"codex","primary":{"usedPercent":23,"windowDurationMins":300,"resetsAt":1900000000},"secondary":{"usedPercent":47,"windowDurationMins":10080,"resetsAt":1900604800}},"rateLimitsByLimitId":{"other":{"primary":{"usedPercent":99,"windowDurationMins":60,"resetsAt":1900000000}}}}}\n' "$REQUEST_ID"
      ;;
    *'"method":"turn/start"'*)
      printf '{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thread-quota-1","turn":{"id":"turn-quota-1","status":"inProgress","items":[]}}}\n'
      printf '{"jsonrpc":"2.0","method":"account/rateLimits/updated","params":{"rateLimits":{"limitId":"codex","primary":{"usedPercent":24,"windowDurationMins":300,"resetsAt":1900000000},"secondary":null}}}\n'
      printf '{"jsonrpc":"2.0","method":"thread/tokenUsage/updated","params":{"threadId":"other-thread","turnId":"turn-quota-1","tokenUsage":{"last":{"inputTokens":5,"cachedInputTokens":0,"outputTokens":1,"reasoningOutputTokens":0,"totalTokens":6},"total":{"inputTokens":5,"cachedInputTokens":0,"outputTokens":1,"reasoningOutputTokens":0,"totalTokens":6},"modelContextWindow":4096}}}\n'
      printf '{"jsonrpc":"2.0","method":"thread/tokenUsage/updated","params":{"threadId":"thread-quota-1","turnId":"turn-quota-1","tokenUsage":{"last":{"inputTokens":120,"cachedInputTokens":80,"outputTokens":30,"reasoningOutputTokens":10,"totalTokens":150},"total":{"inputTokens":120,"cachedInputTokens":80,"outputTokens":30,"reasoningOutputTokens":10,"totalTokens":150},"modelContextWindow":8192}}}\n'
      printf '{"jsonrpc":"2.0","method":"item/completed","params":{"threadId":"thread-quota-1","turnId":"turn-quota-1","item":{"id":"msg-quota-1","type":"agentMessage","text":"quota-ok"}}}\n'
      printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"threadId":"thread-quota-1","turn":{"id":"turn-quota-1","status":"completed","items":[]}}}\n'
      ;;
  esac
done
"#
}

fn codex_eviction_resume_mock_script(
    resume_log: &Path,
    home_log: &Path,
    start_count_path: &Path,
) -> String {
    let script = r#"#!/bin/sh
if [ "$1" != "app-server" ] || [ "$2" != "--listen" ] || [ "$3" != "stdio://" ]; then
  exit 2
fi
printf '%s\n' "$CODEX_HOME" >> __HOME_LOG__
THREAD_ID=""
TURN=0
while IFS= read -r line; do
  REQUEST_ID=$(printf '%s' "$line" | sed -E 's/.*"id":([0-9]+).*/\1/')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"userAgent":"mock"}}\n'
      ;;
    *'"method":"initialized"'*)
      ;;
    *'"method":"thread/resume"'*)
      REQUESTED_THREAD=$(printf '%s' "$line" | sed -E 's/.*"threadId":"([^"]+)".*/\1/')
      printf '%s\n' "$REQUESTED_THREAD" >> __RESUME_LOG__
      if [ -f "$CODEX_HOME/thread.id" ] && [ "$(cat "$CODEX_HOME/thread.id")" = "$REQUESTED_THREAD" ]; then
        THREAD_ID="$REQUESTED_THREAD"
        printf '{"jsonrpc":"2.0","id":%s,"result":{"thread":{"id":"%s"}}}\n' "$REQUEST_ID" "$THREAD_ID"
      else
        printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"thread not found in isolated home"}}\n' "$REQUEST_ID"
      fi
      ;;
    *'"method":"thread/start"'*)
      if [ -f __START_COUNT__ ]; then COUNT=$(cat __START_COUNT__); else COUNT=0; fi
      COUNT=$((COUNT + 1))
      printf '%s' "$COUNT" > __START_COUNT__
      THREAD_ID="thread-eviction-$COUNT"
      printf '%s\n' "$THREAD_ID" > "$CODEX_HOME/thread.id"
      printf '{"jsonrpc":"2.0","id":%s,"result":{"thread":{"id":"%s"}}}\n' "$REQUEST_ID" "$THREAD_ID"
      ;;
    *'"method":"turn/start"'*)
      TURN=$((TURN + 1))
      printf '{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"%s","turn":{"id":"turn-%s","status":"inProgress","items":[]}}}\n' "$THREAD_ID" "$TURN"
      printf '{"jsonrpc":"2.0","method":"item/completed","params":{"threadId":"%s","turnId":"turn-%s","item":{"id":"msg-%s","type":"agentMessage","text":"codex-eviction-ok"}}}\n' "$THREAD_ID" "$TURN" "$TURN"
      printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"threadId":"%s","turn":{"id":"turn-%s","status":"completed","items":[]}}}\n' "$THREAD_ID" "$TURN"
      ;;
  esac
done
"#;
    let quote = |path: &Path| format!("'{}'", path.display());
    script
        .replace("__RESUME_LOG__", &quote(resume_log))
        .replace("__HOME_LOG__", &quote(home_log))
        .replace("__START_COUNT__", &quote(start_count_path))
}

async fn post_run_json(
    addr: std::net::SocketAddr,
    body: serde_json::Value,
) -> Result<(StatusCode, CliRunResponse), TestError> {
    let (status, bytes) = http_json(addr, Method::POST, "/v1/runs", Some(&body)).await?;
    let resp: CliRunResponse = serde_json::from_slice(&bytes)?;
    Ok((status, resp))
}

fn assert_session_trace(
    response: &CliRunResponse,
    previous_provider_session_id: Option<&str>,
    resume_attempted: bool,
    outcome: ProviderSessionTraceOutcome,
    replacement_reason: Option<ProviderSessionReplacementReason>,
) -> TestResult {
    let trace = response
        .session_trace
        .as_ref()
        .ok_or("missing session trace")?;
    assert_eq!(
        trace.previous_provider_session_id.as_deref(),
        previous_provider_session_id
    );
    assert_eq!(trace.resume_attempted, resume_attempted);
    assert_eq!(trace.outcome, outcome);
    assert_eq!(trace.replacement_reason, replacement_reason);
    Ok(())
}

fn lane_run_body(
    run_id: &str,
    provider: &str,
    bin: &Path,
    lane: &str,
    acquire_timeout_ms: Option<u64>,
) -> Result<serde_json::Value, TestError> {
    let model = if provider == "agy" {
        "gemini-4-hydrogen"
    } else {
        "gpt-6.2-astra"
    };
    let mut body = serde_json::json!({
        "run_id": run_id,
        "provider": provider,
        "binary_override": bin.to_str().ok_or("utf8")?,
        "model_id": model,
        "effect": "high",
        "priority_lane": lane,
        "prompt": "lane check"
    });
    if let Some(wait_ms) = acquire_timeout_ms
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("acquire_timeout_ms".to_owned(), serde_json::json!(wait_ms));
    }
    Ok(body)
}

#[tokio::test]
async fn r5_priority_lanes_protect_interactive_slots_support_bounded_queue_and_per_provider_cap()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r5-lanes-")?;
    let (p1_file, gc1_file) = (dir.path().join("bg1.pid"), dir.path().join("bg1-gc.pid"));
    let (p2_file, gc2_file) = (dir.path().join("bg2.pid"), dir.path().join("bg2-gc.pid"));
    let hang1 =
        write_executable_script(dir.path(), "hang-1", &hang_mock_script(&p1_file, &gc1_file))?;
    let hang2 =
        write_executable_script(dir.path(), "hang-2", &hang_mock_script(&p2_file, &gc2_file))?;
    let fast_agy = write_executable_script(dir.path(), "fast-agy", quick_reply_mock_script("agy"))?;
    let fast_codex =
        write_executable_script(dir.path(), "fast-codex", quick_reply_mock_script("codex"))?;

    let config =
        RunnerConfig::for_loopback_test("127.0.0.1:0".parse()?, 3)?.with_lane_policy(1, Some(2), 0);
    let server = TestServer::start_with_config(config).await?;
    let addr = server.addr;

    let bg1_body = lane_run_body("bg-holder-1", "codex", &hang1, "background_dag", None)?;
    let bg2_body = lane_run_body("bg-holder-2", "codex", &hang2, "background_dag", None)?;
    let bg1 = tokio::spawn(async move { post_run_json(addr, bg1_body).await });
    let bg2 = tokio::spawn(async move { post_run_json(addr, bg2_body).await });

    tokio::time::timeout(Duration::from_secs(10), async {
        while !p1_file.exists() || !p2_file.exists() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await?;

    // Background lane saturated -> immediate overflow gets CLI_BUSY.
    let (_, bg3) = post_run_json(
        addr,
        lane_run_body("bg-overflow-3", "agy", &fast_agy, "background_dag", Some(0))?,
    )
    .await?;
    assert_eq!(bg3.error_code, Some(CliErrorCode::CliBusy));

    // Per-provider cap (2) blocks 3rd Codex interactive; AGY interactive uses reserved slot!
    let (_, codex_cap) = post_run_json(
        addr,
        lane_run_body(
            "int-codex-capped",
            "codex",
            &fast_codex,
            "interactive",
            None,
        )?,
    )
    .await?;
    assert_eq!(codex_cap.error_code, Some(CliErrorCode::CliBusy));

    let (_, int_agy) = post_run_json(
        addr,
        lane_run_body("int-agy-reserved", "agy", &fast_agy, "interactive", None)?,
    )
    .await?;
    assert_eq!(int_agy.execution_status, ExecutionStatus::Completed);
    assert_eq!(int_agy.reply.as_deref(), Some("fast-agy-ok"));

    // Queued background_dag waits cleanly via acquire_timeout_ms and passes when bg-holder-1 cancels.
    let queued_body = lane_run_body(
        "bg-queued-4",
        "codex",
        &fast_codex,
        "background_dag",
        Some(5_000),
    )?;
    let queued = tokio::spawn(async move { post_run_json(addr, queued_body).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = http_json(addr, Method::POST, "/v1/runs/bg-holder-1/cancel", None).await?;
    let (_, queued_resp) = queued.await??;
    assert_eq!(queued_resp.execution_status, ExecutionStatus::Completed);
    assert_eq!(queued_resp.reply.as_deref(), Some("fast-codex-ok"));

    let _ = http_json(addr, Method::POST, "/v1/runs/bg-holder-2/cancel", None).await?;
    let _ = bg1.await;
    let _ = bg2.await;
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn r5_catalog_policy_ssot_and_output_json_schema_end_to_end_with_temp_file_cleanup()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r5-ssot-")?;
    let codex_mock = write_executable_script(
        dir.path(),
        "mock-codex-schema",
        "#!/bin/sh\n\
         SCHEMA_PATH=\"\"\n\
         while [ $# -gt 0 ]; do\n\
           if [ \"$1\" = \"--output-schema\" ]; then shift; SCHEMA_PATH=\"$1\"; fi\n\
           shift\n\
         done\n\
         if [ -z \"$SCHEMA_PATH\" ] || [ ! -f \"$SCHEMA_PATH\" ]; then printf 'missing schema\\n' >&2; exit 2; fi\n\
         printf '{\"type\":\"thread.started\",\"thread_id\":\"t-schema\"}\\n'\n\
         printf '{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"%s\"}}\\n' \"$SCHEMA_PATH\"\n\
         printf '{\"type\":\"turn.completed\"}\\n'\n",
    )?;
    let agy_mock = write_executable_script(
        dir.path(),
        "mock-agy-ssot",
        "#!/bin/sh\n\
         EFF=\"\"; SCHEMA=\"\"\n\
         while [ $# -gt 0 ]; do\n\
           case \"$1\" in --effort) shift; EFF=\"$1\" ;; --json-schema) shift; SCHEMA=\"$1\" ;; esac\n\
           shift\n\
         done\n\
         printf '{\"event\":\"result\",\"conversation_id\":\"c-ssot\",\"result\":{\"status\":\"SUCCESS\",\"response\":\"eff=%s;has_schema=%s\"}}\\n' \"$EFF\" \"$([ -n \"$SCHEMA\" ] && echo yes || echo no)\"\n",
    )?;

    let server = TestServer::start(4, None).await?;
    let (bad_cfg_st, bad_cfg_bytes) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({"catalog_policy": {"retired_model_ids": ["--inject"]}})),
    )
    .await?;
    assert_eq!(bad_cfg_st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<ErrorEnvelope>(&bad_cfg_bytes)?.code,
        "INVALID_CATALOG_POLICY"
    );

    let (cfg_st, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "codex_path": codex_mock.to_str().ok_or("utf8")?,
            "agy_path": agy_mock.to_str().ok_or("utf8")?,
            "catalog_policy": {
                "catalog_version": "2026.12.9",
                "retired_model_ids": ["custom-retired-model"],
                "models": [
                    {"id": "gemini-5-clamped", "provider": "agy", "effects": ["low", "medium"], "max_effect": "medium"}
                ]
            }
        })),
    )
    .await?;
    assert_eq!(cfg_st, StatusCode::OK);

    for bad_req in [
        serde_json::json!({"run_id": "r5-ret", "provider": "codex", "model_id": "custom-retired-model", "effect": "high", "prompt": "hi"}),
        serde_json::json!({"run_id": "r5-bad-s", "provider": "codex", "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "hi", "output_json_schema": "bad"}),
    ] {
        let (st, _) = http_json(server.addr, Method::POST, "/v1/runs", Some(&bad_req)).await?;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    let schema = serde_json::json!({"type": "object", "properties": {"verdict": {"type": "string"}}, "required": ["verdict"]});
    let (_, codex_resp) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "r5-codex-schema",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "verdict",
            "output_json_schema": schema
        }),
    )
    .await?;
    assert_eq!(codex_resp.execution_status, ExecutionStatus::Completed);
    let temp_schema_path = PathBuf::from(codex_resp.reply.as_deref().ok_or("missing schema path")?);
    assert!(
        !temp_schema_path.exists(),
        "temp schema file must be removed"
    );

    let (_, agy_resp) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "r5-agy-clamp",
            "provider": "agy",
            "model_id": "gemini-5-clamped",
            "effect": "xhigh",
            "prompt": "structured",
            "output_json_schema": schema
        }),
    )
    .await?;
    assert_eq!(agy_resp.execution_status, ExecutionStatus::Completed);
    assert_eq!(agy_resp.reply.as_deref(), Some("eff=medium;has_schema=yes"));

    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn r1_warm_session_reuses_live_process_across_turns_for_agy_claude_and_codex_app_server()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r1-warm-all-")?;
    let agy_bin = write_executable_script(dir.path(), "mock-agy-warm", warm_agy_mock_script())?;
    let claude_bin =
        write_executable_script(dir.path(), "mock-claude-warm", warm_claude_mock_script())?;
    let codex_bin = write_executable_script(
        dir.path(),
        "mock-codex-warm",
        warm_codex_app_server_mock_script(),
    )?;
    let server = TestServer::start(4, Some(dir.path().to_path_buf())).await?;
    let _ = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "codex_path": codex_bin.to_str().ok_or("utf8")?,
            "agy_path": agy_bin.to_str().ok_or("utf8")?,
            "claude_path": claude_bin.to_str().ok_or("utf8")?
        })),
    )
    .await?;

    // AGY multi-turn warm reuse.
    let (_, a1) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "w-a1", "provider": "agy", "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t1", "session_key": "room-agy"}),
    )
    .await?;
    let agy_pid = a1.pid.ok_or("missing agy pid")?;
    assert!(!a1.warm_hit && is_pid_alive(agy_pid));
    assert_eq!(a1.provider_session_id.as_deref(), Some("conv-warm-1"));
    assert_eq!(
        a1.process_reclamation,
        ProcessReclamationOutcome::WarmRetained
    );

    let (_, a2) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "w-a2", "provider": "agy", "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t2", "session_key": "room-agy"}),
    )
    .await?;
    assert!(a2.warm_hit && a2.pid == Some(agy_pid));
    assert_eq!(
        a2.reply.as_deref(),
        Some(format!("agy-pid={agy_pid}-turn=2-resume=").as_str())
    );

    // Claude multi-turn warm reuse.
    let (_, c1) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "w-c1", "provider": "claude", "model_id": "claude-sonnet-5-5", "effect": "high", "prompt": "t1", "session_key": "room-claude"}),
    )
    .await?;
    let claude_pid = c1.pid.ok_or("missing claude pid")?;
    assert!(!c1.warm_hit && c1.provider_session_id.as_deref() == Some("claude-warm-1"));

    let (_, c2) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "w-c2", "provider": "claude", "model_id": "claude-sonnet-5-5", "effect": "high", "prompt": "t2", "session_key": "room-claude"}),
    )
    .await?;
    assert!(c2.warm_hit && c2.pid == Some(claude_pid));
    assert_eq!(
        c2.reply.as_deref(),
        Some(format!("claude-pid={claude_pid}-turn=2").as_str())
    );

    // Codex app-server JSON-RPC multi-turn warm reuse + per-turn outputSchema + usage receipt.
    let schema = serde_json::json!({"type": "object", "required": ["answer"]});
    let (_, x1) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "w-x1", "provider": "codex", "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "t1", "session_key": "room-codex", "output_json_schema": schema}),
    )
    .await?;
    let codex_pid = x1.pid.ok_or("missing codex pid")?;
    assert!(!x1.warm_hit && x1.provider_session_id.as_deref() == Some("thread-warm-42"));
    assert_eq!(
        x1.reply.as_deref(),
        Some(format!("codex-pid={codex_pid}-turn=1-schema=yes").as_str())
    );
    assert_eq!(
        x1.usage_receipt.as_ref().and_then(|u| u.input_tokens),
        Some(120)
    );

    let (_, x2) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "w-x2", "provider": "codex", "model_id": "gpt-6.2-astra", "effect": "high", "prompt": "t2", "session_key": "room-codex"}),
    )
    .await?;
    assert!(x2.warm_hit && x2.pid == Some(codex_pid));
    assert_session_trace(
        &x2,
        Some("thread-warm-42"),
        false,
        ProviderSessionTraceOutcome::WarmProcessReused,
        None,
    )?;
    assert_eq!(
        x2.reply.as_deref(),
        Some(format!("codex-pid={codex_pid}-turn=2-schema=no").as_str())
    );

    server.stop().await;
    assert!(wait_for_pid_death(agy_pid).await);
    assert!(wait_for_pid_death(claude_pid).await);
    assert!(wait_for_pid_death(codex_pid).await);
    Ok(())
}

#[tokio::test]
async fn codex_app_server_rate_limits_and_scoped_context_usage_are_reported_from_observations()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-codex-quota-")?;
    let empty_home = dir.path().join("empty-home");
    fs::create_dir(&empty_home)?;
    assert!(!empty_home.join(".codex").exists());
    let codex_bin = write_executable_script(
        dir.path(),
        "mock-codex-quota",
        codex_quota_app_server_mock_script(),
    )?;
    let server = TestServer::start(2, Some(empty_home)).await?;
    let (config_status, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({"codex_path": codex_bin.to_string_lossy()})),
    )
    .await?;
    assert_eq!(config_status, StatusCode::OK);

    let (run_status, response) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "codex-quota-warm",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "report the observed quota",
            "session_key": "quota-session"
        }),
    )
    .await?;
    assert_eq!(run_status, StatusCode::OK);
    assert_eq!(response.execution_status, ExecutionStatus::Completed);
    assert_eq!(response.reply.as_deref(), Some("quota-ok"));

    let usage = response
        .usage_receipt
        .as_ref()
        .ok_or("missing usage receipt")?;
    let context = usage
        .context_usage
        .as_ref()
        .ok_or("missing scoped context usage")?;
    assert_eq!(context.thread_id, "thread-quota-1");
    assert_eq!(context.turn_id, "turn-quota-1");
    assert_eq!(context.last_total_tokens, 150);
    assert_eq!(context.model_context_window, 8192);
    let update = usage
        .codex_quota_update
        .as_ref()
        .ok_or("missing app-server account quota read")?;
    assert_eq!(
        update.primary.as_ref().map(|window| window.used_percent),
        Some(24)
    );
    assert_eq!(
        update.secondary.as_ref().map(|window| window.used_percent),
        Some(47)
    );

    let (quota_status, quota_bytes) =
        http_json(server.addr, Method::GET, "/v1/cli/quotas", None).await?;
    assert_eq!(quota_status, StatusCode::OK);
    let quotas: Value = serde_json::from_slice(&quota_bytes)?;
    assert_eq!(quotas["codex_state"], "available");
    assert_eq!(quotas["primary"]["used_percent"], 24);
    assert_eq!(quotas["secondary"]["used_percent"], 47);
    assert!(quotas["codex_account_observed_at_ms"].as_u64().is_some());
    assert!(quotas.get("codex_context_usage").is_none());
    let rendered = String::from_utf8(quota_bytes.to_vec())?;
    assert!(!rendered.contains("private-account-id"));
    assert!(!rendered.contains("rateLimitsByLimitId"));

    let pid = response.pid.ok_or("missing codex app-server pid")?;
    server.stop().await;
    assert!(wait_for_pid_death(pid).await);
    Ok(())
}

#[tokio::test]
async fn codex_eviction_reports_resume_replacement_after_isolated_home_removal() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r1-codex-eviction-")?;
    let fake_home = dir.path().join("fake-host-home");
    fs::create_dir_all(&fake_home)?;
    let resume_log = dir.path().join("resume-ids.txt");
    let home_log = dir.path().join("codex-homes.txt");
    let start_count = dir.path().join("thread-start-count.txt");
    let codex_bin = write_executable_script(
        dir.path(),
        "mock-codex-eviction",
        &codex_eviction_resume_mock_script(&resume_log, &home_log, &start_count),
    )?;
    let agy_bin = write_executable_script(dir.path(), "mock-agy-evictor", warm_agy_mock_script())?;

    let mut config = RunnerConfig::for_loopback_test("127.0.0.1:0".parse()?, 2)?
        .with_warm_session_policy(1, 10_000);
    config.home_override = Some(fake_home);
    config.termination_grace_ms = Some(200);
    let server = TestServer::start_with_config(config).await?;

    let (_, first) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "codex-eviction-1",
            "provider": "codex",
            "binary_override": codex_bin.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "first thread",
            "session_key": "room-codex-eviction"
        }),
    )
    .await?;
    let first_pid = first.pid.ok_or("missing first codex pid")?;
    assert_eq!(
        first.provider_session_id.as_deref(),
        Some("thread-eviction-1")
    );
    let first_home = PathBuf::from(
        fs::read_to_string(&home_log)?
            .lines()
            .next()
            .ok_or("missing first CODEX_HOME")?,
    );
    assert!(first_home.is_dir());

    let (_, other) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "codex-eviction-occupy",
            "provider": "agy",
            "binary_override": agy_bin.to_str().ok_or("utf8")?,
            "model_id": "gemini-4-hydrogen",
            "effect": "high",
            "prompt": "evict codex slot",
            "session_key": "room-other-provider"
        }),
    )
    .await?;
    let other_pid = other.pid.ok_or("missing eviction provider pid")?;
    assert!(wait_for_pid_death(first_pid).await);
    assert!(!first_home.exists());

    let (_, replacement) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "codex-eviction-2",
            "provider": "codex",
            "binary_override": codex_bin.to_str().ok_or("utf8")?,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "continue after eviction",
            "session_key": "room-codex-eviction"
        }),
    )
    .await?;
    let replacement_pid = replacement.pid.ok_or("missing replacement codex pid")?;
    assert_eq!(
        replacement.provider_session_id.as_deref(),
        Some("thread-eviction-2")
    );
    assert_eq!(
        fs::read_to_string(&resume_log)?.lines().collect::<Vec<_>>(),
        vec!["thread-eviction-1"]
    );
    let homes = fs::read_to_string(&home_log)?;
    let mut home_paths = homes.lines();
    assert_eq!(home_paths.next(), Some(first_home.to_str().ok_or("utf8")?));
    let second_home = PathBuf::from(home_paths.next().ok_or("missing replacement CODEX_HOME")?);
    assert!(home_paths.next().is_none());
    assert_ne!(first_home, second_home);
    assert!(second_home.is_dir());

    assert_session_trace(
        &replacement,
        Some("thread-eviction-1"),
        true,
        ProviderSessionTraceOutcome::Replaced,
        Some(ProviderSessionReplacementReason::EvictedIsolatedCodexHome),
    )?;

    server.stop().await;
    assert!(wait_for_pid_death(other_pid).await);
    assert!(wait_for_pid_death(replacement_pid).await);
    Ok(())
}

#[tokio::test]
async fn r1_warm_session_isolation_mismatch_ttl_eviction_lru_and_turn_cancel_drain_pgid()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r1-lifecycle-")?;
    let state_dir = dir.path().join("runner-state");
    let agy_bin = write_executable_script(dir.path(), "mock-agy-life", warm_agy_mock_script())?;
    let agy_str = agy_bin.to_str().ok_or("utf8")?;

    let config = RunnerConfig::for_loopback_test("127.0.0.1:0".parse()?, 4)?
        .with_state_dir(state_dir.clone())
        .with_warm_session_policy(2, 10_000);
    let server = TestServer::start_with_config(config).await?;

    // 1. Isolation mismatch (mcp_profile_hash) drains old -pgid and spawns fresh PID.
    let (_, iso1) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "iso-1", "provider": "agy", "binary_override": agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t1", "session_key": "iso-room", "mcp_profile_hash": "mcp-v1"}),
    )
    .await?;
    let pid1 = iso1.pid.ok_or("missing pid1")?;
    assert!(is_pid_alive(pid1));

    let (_, iso2) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "iso-2", "provider": "agy", "binary_override": agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t2", "session_key": "iso-room", "mcp_profile_hash": "mcp-v2"}),
    )
    .await?;
    let pid2 = iso2.pid.ok_or("missing pid2")?;
    assert!(!iso2.warm_hit && pid1 != pid2 && wait_for_pid_death(pid1).await);

    // 2. Idle TTL auto-sweeper reaps expired warm session + automatic cold --resume fallback!
    let (_, ttl_1) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "ttl-1", "provider": "agy", "binary_override": agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t1", "session_key": "lru-b", "keep_alive_ttl_ms": 180}),
    )
    .await?;
    let pid_b = ttl_1.pid.ok_or("missing pid_b")?;
    assert!(wait_for_pid_death(pid_b).await);

    let (_, ttl_resumed) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "ttl-2", "provider": "agy", "binary_override": agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "after ttl", "session_key": "lru-b"}),
    )
    .await?;
    assert!(!ttl_resumed.warm_hit);
    assert!(
        ttl_resumed
            .reply
            .as_deref()
            .is_some_and(|r| r.contains("resume=conv-warm-1"))
    );
    let pid_b2 = ttl_resumed.pid.ok_or("missing pid_b2")?;

    // 3. LRU eviction (max_warm_sessions = 2): opening "lru-c" evicts older "iso-room" (pid2).
    let (_, lru_c) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "lru-c-1", "provider": "agy", "binary_override": agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "evict oldest", "session_key": "lru-c"}),
    )
    .await?;
    let pid_c = lru_c.pid.ok_or("missing pid_c")?;
    assert!(wait_for_pid_death(pid2).await && is_pid_alive(pid_b2) && is_pid_alive(pid_c));

    // 4. Cancelling a hung turn on a warm session destroys and reaps its -pgid.
    let addr = server.addr;
    let agy_owned = agy_str.to_owned();
    let hung = tokio::spawn(async move {
        post_run_json(
            addr,
            serde_json::json!({"run_id": "warm-cancel", "provider": "agy", "binary_override": agy_owned, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "HANG_TURN", "session_key": "lru-c"}),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = http_json(addr, Method::POST, "/v1/runs/warm-cancel/cancel", None).await?;
    let (_, cancel_resp) = hung.await??;
    assert_eq!(cancel_resp.error_code, Some(CliErrorCode::CliCancelled));
    assert_eq!(
        cancel_resp.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    assert!(wait_for_pid_death(pid_c).await);

    server.stop().await;
    assert!(wait_for_pid_death(pid_b2).await);
    let ledger_path = state_dir.join("active_processes.json");
    if let Ok(raw) = fs::read(&ledger_path) {
        let entries: Vec<ActiveProcessLedgerEntry> = serde_json::from_slice(&raw)?;
        assert!(entries.is_empty());
    }
    Ok(())
}

async fn http_json_with_headers(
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

fn write_mock_stdio_mcp_script(dir: &Path, name: &str) -> Result<PathBuf, TestError> {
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
cfg=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--mcp-config" ]; then cfg="$a"; fi
  prev="$a"
done
printf '%s' "$cfg" > '{}'
mode=$(stat -f '%Lp' "$cfg" 2>/dev/null || stat -c '%a' "$cfg")
has_auth=0
grep -q 'Authorization' "$cfg" && has_auth=1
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
first_flag="$1"
cfg=""
gdir=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--settings" ]; then cfg="$a"; fi
  if [ "$prev" = "--gemini_dir" ]; then gdir="$a"; fi
  prev="$a"
done
printf '%s\n%s' "$cfg" "$gdir" > '{}'
mode=$(stat -f '%Lp' "$cfg" 2>/dev/null || stat -c '%a' "$cfg")
mcp_cfg="$gdir/config/mcp_config.json"
mcp_mode=$(stat -f '%Lp' "$mcp_cfg" 2>/dev/null || stat -c '%a' "$mcp_cfg")
has_allow=0
grep -Fq 'mcp(ro_stdio/*)' "$cfg" && has_allow=1
has_mcp_deny=0
grep -Fq 'mcp(*)' "$cfg" && has_mcp_deny=1
has_write_deny=0
grep -Fq 'write_file(*)' "$cfg" && has_write_deny=1
has_mcp_servers=0
grep -Fq 'mcpServers' "$cfg" && has_mcp_servers=1
has_mcp_auth=0
grep -Fq 'Bearer ' "$mcp_cfg" && grep -Fq '/v1/mcp/bridge/ro_stdio' "$mcp_cfg" && has_mcp_auth=1
has_markers=0
[ -f "$gdir/config/.migrated" ] && [ -f "$gdir/antigravity-cli/settings.json" ] && [ -f "$gdir/antigravity-cli/last_check.timestamp" ] && has_markers=1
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
        serde_json::json!({
            "run_id": "r2-codex-mount",
            "provider": "codex",
            "binary_override": fake_codex.to_string_lossy(),
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "workspace-write",
            "prompt": "hi",
            "mcp_mount_policy": {"server_ids": ["ro_stdio", "rw_http"]}
        }),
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
        serde_json::json!({
            "run_id": "r2-claude-mount",
            "provider": "claude",
            "binary_override": fake_claude.to_string_lossy(),
            "model_id": "claude-sonnet-4-6",
            "effect": "high",
            "approval_mode": "read-only",
            "prompt": "hi",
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
        serde_json::json!({
            "run_id": "r2-agy-mount",
            "provider": "agy",
            "binary_override": fake_agy.to_string_lossy(),
            "model_id": "gemini-4-hydrogen",
            "effect": "high",
            "approval_mode": "read-only",
            "prompt": "hi",
            "mcp_mount_policy": {"server_ids": ["ro_stdio"]}
        }),
    )
    .await?;
    let agy_reply = agy_resp.reply.as_deref().unwrap_or("");
    assert!(agy_reply.contains(
        "first=--gemini_dir mode=600 mcp_mode=600 allow=1 mcp_deny=0 write_deny=1 mcp_servers=0 mcp_auth=1 markers=1"
    ));
    let agy_argv_part = agy_reply.split_once(" argv=").map_or("", |(_, a)| a);
    assert!(!agy_argv_part.contains("v1."));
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

    let put_body = serde_json::json!({
        "mcp_servers": [
            {
                "server_id": "ro_stdio",
                "transport": "stdio",
                "command": fake_mcp.to_string_lossy(),
                "args": [dir.path().join("init.log").to_string_lossy()],
                "env": {"MCP_SECRET_TOKEN": "super-secret-value-123"},
                "access_class": "read_only",
                "enabled": true
            },
            {
                "server_id": "rw_http",
                "transport": "streamable_http",
                "url": "https://mcp.example.com/rpc",
                "access_class": "write_capable",
                "enabled": true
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
    let get_val: Value = serde_json::from_slice(&get_bytes)?;
    let (rt_st, _) = http_json(server.addr, Method::PUT, "/v1/cli/config", Some(&get_val)).await?;
    assert_eq!(rt_st, StatusCode::OK);
    let cfg_disk = state_dir.join("cli_config.json");
    assert_eq!(fs::metadata(&cfg_disk)?.permissions().mode() & 0o777, 0o600);
    assert!(fs::read_to_string(&cfg_disk)?.contains("super-secret-value-123"));

    // ReadOnly run rejects write_capable MCP even when require_read_only_mcp: false.
    let (ro_err_st, ro_err_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "r2-ro-reject",
            "provider": "codex",
            "binary_override": fake_codex.to_string_lossy(),
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "read-only",
            "prompt": "hi",
            "mcp_mount_policy": {"server_ids": ["rw_http"], "require_read_only_mcp": false}
        })),
    )
    .await?;
    assert_eq!(ro_err_st, StatusCode::BAD_REQUEST);
    let err_env: ErrorEnvelope = serde_json::from_slice(&ro_err_bytes)?;
    assert_eq!(err_env.code, "INVALID_RUN_REQUEST");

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
    daemon_pid: u32,
    init_log: &Path,
) -> TestResult {
    let rpc_init = serde_json::json!({"jsonrpc": "2.0", "id": "caller-a", "method": "initialize", "params": {}});
    let (unauth_st, _) = http_json(
        addr,
        Method::POST,
        "/v1/mcp/bridge/alexandria",
        Some(&rpc_init),
    )
    .await?;
    assert_eq!(unauth_st, StatusCode::UNAUTHORIZED);
    let (bad_tok_st, _) = http_json_with_headers(
        addr,
        Method::POST,
        "/v1/mcp/bridge/alexandria",
        &[("Authorization", "Bearer wrong-token")],
        Some(&rpc_init),
    )
    .await?;
    assert_eq!(bad_tok_st, StatusCode::UNAUTHORIZED);

    let bearer = format!("Bearer {token}");
    let token_raw = token.to_owned();
    let call_a = tokio::spawn(async move {
        let (_, i_bytes) = http_json_with_headers(
            addr, Method::POST, "/v1/mcp/bridge/alexandria",
            &[("Authorization", &bearer)],
            Some(&serde_json::json!({"jsonrpc": "2.0", "id": "caller-a", "method": "initialize", "params": {}})),
        ).await?;
        let (n_st, _) = http_json_with_headers(
            addr,
            Method::POST,
            "/v1/mcp/bridge/alexandria",
            &[("Authorization", &bearer)],
            Some(&serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"})),
        )
        .await?;
        let (_, c_bytes) = http_json_with_headers(
            addr, Method::POST, "/v1/mcp/bridge/alexandria",
            &[("Authorization", &bearer)],
            Some(&serde_json::json!({"jsonrpc": "2.0", "id": "call-a", "method": "tools/call", "params": {"name": "read_doc"}})),
        ).await?;
        Ok::<_, TestError>((
            serde_json::from_slice::<Value>(&i_bytes)?,
            n_st,
            serde_json::from_slice::<Value>(&c_bytes)?,
        ))
    });
    let call_b = tokio::spawn(async move {
        let (_, i_bytes) = http_json_with_headers(
            addr, Method::POST, "/v1/mcp/bridge/alexandria",
            &[("X-Runner-Mcp-Token", &token_raw)],
            Some(&serde_json::json!({"jsonrpc": "2.0", "id": 99, "method": "initialize", "params": {}})),
        ).await?;
        let (_, c_bytes) = http_json_with_headers(
            addr, Method::POST, "/v1/mcp/bridge/alexandria",
            &[("X-Runner-Mcp-Token", &token_raw)],
            Some(&serde_json::json!({"jsonrpc": "2.0", "id": 100, "method": "tools/call", "params": {"name": "read_doc"}})),
        ).await?;
        Ok::<_, TestError>((
            serde_json::from_slice::<Value>(&i_bytes)?,
            serde_json::from_slice::<Value>(&c_bytes)?,
        ))
    });
    let (init_a, note_st, res_a) = call_a.await??;
    let (init_b, res_b) = call_b.await??;
    assert_eq!(init_a["id"], "caller-a");
    assert_eq!(init_b["id"], 99);
    assert_eq!(note_st, StatusCode::ACCEPTED);
    assert_eq!(res_a["id"], "call-a");
    assert_eq!(res_b["id"], 100);
    assert_eq!(res_a["result"]["pid"], daemon_pid);
    assert_eq!(res_b["result"]["pid"], daemon_pid);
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
gdir=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--gemini_dir" ]; then gdir="$a"; fi
  prev="$a"
done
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
        serde_json::json!({"run_id": "w-mcp-1", "provider": "agy", "binary_override": &agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t1", "session_key": "mcp-warm-room"}),
    )
    .await?;
    let (_, w2) = post_run_json(
        addr,
        serde_json::json!({"run_id": "w-mcp-2", "provider": "agy", "binary_override": &agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t2", "session_key": "mcp-warm-room", "mcp_mount_policy": {"server_ids": ["alexandria"]}}),
    )
    .await?;
    let (_, w3) = post_run_json(
        addr,
        serde_json::json!({"run_id": "w-mcp-3", "provider": "agy", "binary_override": &agy_str, "model_id": "gemini-4-hydrogen", "effect": "high", "prompt": "t3", "session_key": "mcp-warm-room", "mcp_mount_policy": {"server_ids": ["alexandria"]}}),
    )
    .await?;
    let w1_pid = w1.pid.ok_or("missing w1 pid")?;
    let w2_pid = w2.pid.ok_or("missing w2 pid")?;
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
    assert!(!warm_gdirs[0].exists());
    assert!(warm_gdirs[1].exists());
    Ok((w2_pid, warm_gdirs[1].clone()))
}

async fn configure_mcp_registration_for_probe(
    server: &TestServer,
    registration: &Value,
) -> Result<StatusCode, TestError> {
    let config = serde_json::json!({"mcp_servers": [registration]});
    let (status, _) = http_json(server.addr, Method::PUT, "/v1/cli/config", Some(&config)).await?;
    Ok(status)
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
    let workspace_id = "123e4567-e89b-12d3-a456-426614174000";
    let other_workspace_id = "123e4567-e89b-12d3-a456-426614174001";
    let registration = serde_json::json!({
        "server_id": "probe-target",
        "transport": "streamable_http",
        "url": "https://provider.example.invalid/mcp",
        "access_class": "read_only",
        "enabled": true,
        "scope": "workspace",
        "workspace_ids": [workspace_id],
    });
    assert_eq!(
        configure_mcp_registration_for_probe(&server, &registration).await?,
        StatusCode::OK
    );

    let (scope_status, _) = post_mcp_diagnostic_probe(
        &server,
        "probe-target",
        Some(other_workspace_id),
        &registration,
    )
    .await?;
    assert_eq!(scope_status, StatusCode::CONFLICT);

    let mut mismatched_id = registration.clone();
    mismatched_id["server_id"] = serde_json::json!("another-server");
    let (mismatched_id_status, _) =
        post_mcp_diagnostic_probe(&server, "probe-target", Some(workspace_id), &mismatched_id)
            .await?;
    assert_eq!(mismatched_id_status, StatusCode::BAD_REQUEST);

    let mut stale_registration = registration.clone();
    stale_registration["url"] = serde_json::json!("https://stale.example.invalid/mcp");
    let (stale_status, _) = post_mcp_diagnostic_probe(
        &server,
        "probe-target",
        Some(workspace_id),
        &stale_registration,
    )
    .await?;
    assert_eq!(stale_status, StatusCode::CONFLICT);

    let mut repeated_workspace = registration.clone();
    repeated_workspace["workspace_ids"] = serde_json::json!([workspace_id, workspace_id]);
    let (repeated_status, _) = post_mcp_diagnostic_probe(
        &server,
        "probe-target",
        Some(workspace_id),
        &repeated_workspace,
    )
    .await?;
    assert_eq!(repeated_status, StatusCode::BAD_REQUEST);

    let (malformed_query_status, _) = http_json(
        server.addr,
        Method::POST,
        "/v1/mcp/servers/probe-target/diagnostic-probe?workspace_id=not-a-uuid",
        Some(&registration),
    )
    .await?;
    assert_eq!(malformed_query_status, StatusCode::BAD_REQUEST);
    let (repeated_query_status, _) = http_json(
        server.addr,
        Method::POST,
        &format!(
            "/v1/mcp/servers/probe-target/diagnostic-probe?workspace_id={workspace_id}&workspace_id={workspace_id}"
        ),
        Some(&registration),
    )
    .await?;
    assert_eq!(repeated_query_status, StatusCode::BAD_REQUEST);

    let mut credentialed_registration = registration.clone();
    credentialed_registration["url"] =
        serde_json::json!("https://user:secret@provider.example.invalid/mcp");
    let (url_credential_status, _) = post_mcp_diagnostic_probe(
        &server,
        "probe-target",
        Some(workspace_id),
        &credentialed_registration,
    )
    .await?;
    assert_eq!(url_credential_status, StatusCode::BAD_REQUEST);

    let env_registration = serde_json::json!({
        "server_id": "probe-target",
        "transport": "stdio",
        "command": "/bin/echo",
        "args": [],
        "env": {"MCP_TOKEN": "test-only-secret"},
        "access_class": "read_only",
        "enabled": true,
        "scope": "workspace",
        "workspace_ids": [workspace_id],
    });
    let (env_status, _) = post_mcp_diagnostic_probe(
        &server,
        "probe-target",
        Some(workspace_id),
        &env_registration,
    )
    .await?;
    assert_eq!(env_status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn mcp_diagnostic_probe_keeps_unsupported_https_unverified() -> TestResult {
    let server = TestServer::start(2, None).await?;
    let registration = serde_json::json!({
        "server_id": "probe-target",
        "transport": "streamable_http",
        "url": "https://provider.example.invalid/mcp",
        "access_class": "read_only",
        "enabled": true,
        "scope": "workspace",
        "workspace_ids": ["123e4567-e89b-12d3-a456-426614174000"],
    });
    assert_eq!(
        configure_mcp_registration_for_probe(&server, &registration).await?,
        StatusCode::OK
    );
    let (probe_status, response) = post_mcp_diagnostic_probe(
        &server,
        "probe-target",
        Some("123e4567-e89b-12d3-a456-426614174000"),
        &registration,
    )
    .await?;
    assert_eq!(probe_status, StatusCode::OK);
    assert_eq!(
        response,
        serde_json::json!({
            "serverId": "probe-target",
            "status": "unverified",
            "toolsCount": null,
        })
    );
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
async fn mcp_diagnostic_probe_maps_auth_and_probe_failures_without_details() -> TestResult {
    let server = TestServer::start(2, None).await?;
    let (auth_addr, auth_task) = spawn_mcp_probe_reply("401 Unauthorized", "").await?;
    let auth_registration = serde_json::json!({
        "server_id": "auth-server",
        "transport": "streamable_http",
        "url": format!("http://{auth_addr}/mcp"),
        "access_class": "read_only",
        "enabled": true,
    });
    assert_eq!(
        configure_mcp_registration_for_probe(&server, &auth_registration).await?,
        StatusCode::OK
    );
    let (auth_status, auth_response) =
        post_mcp_diagnostic_probe(&server, "auth-server", None, &auth_registration).await?;
    assert_eq!(auth_status, StatusCode::OK);
    assert_eq!(
        auth_response,
        serde_json::json!({
            "serverId": "auth-server",
            "status": "auth_pending",
            "toolsCount": null,
        })
    );
    auth_task.await??;

    let (invalid_addr, invalid_task) = spawn_mcp_probe_reply("200 OK", "{}").await?;
    let invalid_registration = serde_json::json!({
        "server_id": "invalid-server",
        "transport": "streamable_http",
        "url": format!("http://{invalid_addr}/mcp"),
        "access_class": "read_only",
        "enabled": true,
    });
    assert_eq!(
        configure_mcp_registration_for_probe(&server, &invalid_registration).await?,
        StatusCode::OK
    );
    let (invalid_status, invalid_response) =
        post_mcp_diagnostic_probe(&server, "invalid-server", None, &invalid_registration).await?;
    assert_eq!(invalid_status, StatusCode::OK);
    assert_eq!(
        invalid_response,
        serde_json::json!({
            "serverId": "invalid-server",
            "status": "unavailable",
            "toolsCount": null,
        })
    );
    invalid_task.await??;

    let offline_listener = TcpListener::bind("127.0.0.1:0").await?;
    let offline_addr = offline_listener.local_addr()?;
    drop(offline_listener);
    let offline_registration = serde_json::json!({
        "server_id": "offline-server",
        "transport": "streamable_http",
        "url": format!("http://{offline_addr}/mcp"),
        "access_class": "read_only",
        "enabled": true,
    });
    assert_eq!(
        configure_mcp_registration_for_probe(&server, &offline_registration).await?,
        StatusCode::OK
    );
    let (offline_status, offline_response) =
        post_mcp_diagnostic_probe(&server, "offline-server", None, &offline_registration).await?;
    assert_eq!(offline_status, StatusCode::OK);
    assert_eq!(
        offline_response,
        serde_json::json!({
            "serverId": "offline-server",
            "status": "unavailable",
            "toolsCount": null,
        })
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn r2_mcp_hub_prewarms_single_stdio_daemon_multiplexes_bridge_auth_probes_and_isolates_warm_sessions()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-r2-hub")?;
    let state_dir = dir.path().join("state");
    let init_log = dir.path().join("init_count.log");
    let fake_mcp = write_mock_stdio_mcp_script(dir.path(), "mock-alexandria-mcp")?;
    let server = TestServer::start_with_state_dir(4, state_dir.clone()).await?;

    let catalog_body = serde_json::json!({
        "mcp_servers": [{
            "server_id": "alexandria",
            "transport": "stdio",
            "command": fake_mcp.to_string_lossy(),
            "args": [init_log.to_string_lossy()],
            "env": {"MCP_SECRET_TOKEN": "top-secret-42"},
            "access_class": "read_only",
            "enabled": true
        }]
    });
    let (put_st, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&catalog_body),
    )
    .await?;
    assert_eq!(put_st, StatusCode::OK);

    // 1. Probe pre-warms stdio child once, lists tools, and records PID in active_processes.json.
    let (probe_st, probe_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/mcp/servers/alexandria/probe",
        None,
    )
    .await?;
    assert_eq!(probe_st, StatusCode::OK);
    let probe: heterarchy_runner_core::McpServerProbeResponse =
        serde_json::from_slice(&probe_bytes)?;
    assert!(probe.healthy && probe.initialized && probe.tools_count == Some(2));
    assert_eq!(probe.tool_names, vec!["read_doc", "search_notes"]);
    let daemon_pid = probe.pid.ok_or("missing pre-warmed MCP pid")?;
    assert!(is_pid_alive(daemon_pid));
    let ledger_entries: Vec<ActiveProcessLedgerEntry> =
        serde_json::from_slice(&fs::read(state_dir.join("active_processes.json"))?)?;
    assert!(ledger_entries.iter().any(|e| e.pid == daemon_pid));

    // 2. Auth rejection + parallel bridge multiplexing share 1 daemon & 1 initialize.
    let cfg_now = server.state().cli_config();
    let acl_digest =
        compute_mcp_tool_acl_digest(&cfg_now.mcp_servers, &["alexandria".to_owned()], false);
    let bridge_token = server
        .state()
        .mcp_hub()
        .issue_capability_token(&McpCapabilityClaims {
            run_id: "r2-multiplex".to_owned(),
            workspace_id: None,
            dag_run_id: None,
            member_id: None,
            role: "worker".to_owned(),
            read_only_tools: false,
            driver_epoch: 1,
            server_ids: vec!["alexandria".to_owned()],
            tool_acl_digest: acl_digest,
            exp: current_epoch_sec().saturating_add(300),
            nonce: "n-multiplex".to_owned(),
        })?;
    let bridge_claims = server
        .state()
        .mcp_hub()
        .verify_capability_token(&bridge_token, current_epoch_sec())?;
    let _active_turn = activate_test_mcp_turn(&server, &bridge_claims)?;
    run_parallel_bridge_multiplex_check(server.addr, &bridge_token, daemon_pid, &init_log).await?;

    // 3. WarmSessionPool isolates & respawns warm processes + TempAgyGeminiDir when mcp_mount_policy changes.
    let (w2_pid, active_warm_gdir) =
        assert_r2_warm_agy_isolation_and_gemini_dirs(server.addr, dir.path()).await?;

    // 4. Removing server drains daemon; re-probing and stopping server cleans all -pgid & ledger.
    let (remove_status, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({"mcp_servers": []})),
    )
    .await?;
    assert_eq!(remove_status, StatusCode::OK);
    assert!(wait_for_pid_death(daemon_pid).await);

    let (restore_status, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&catalog_body),
    )
    .await?;
    assert_eq!(restore_status, StatusCode::OK);
    let (_, p2_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/mcp/servers/alexandria/probe",
        None,
    )
    .await?;
    let p2: heterarchy_runner_core::McpServerProbeResponse = serde_json::from_slice(&p2_bytes)?;
    let daemon_pid_2 = p2.pid.ok_or("missing daemon_pid_2")?;
    assert!(is_pid_alive(daemon_pid_2));

    server.stop().await;
    assert!(wait_for_pid_death(daemon_pid_2).await && wait_for_pid_death(w2_pid).await);
    assert!(!active_warm_gdir.exists());
    let final_ledger: Vec<ActiveProcessLedgerEntry> =
        serde_json::from_slice(&fs::read(state_dir.join("active_processes.json"))?)?;
    assert!(final_ledger.is_empty());
    Ok(())
}

async fn assert_invalid_mcp_scope_configs_rejected(addr: SocketAddr) -> TestResult {
    for bad_server in [
        serde_json::json!({
            "server_id": "bad_global",
            "transport": "streamable_http",
            "url": "https://mcp.example.com/rpc",
            "access_class": "read_only",
            "scope": "global",
            "workspace_ids": ["2d89ddca-c911-4263-bd0a-b3322ee6d9ef"]
        }),
        serde_json::json!({
            "server_id": "bad_ws",
            "transport": "streamable_http",
            "url": "https://mcp.example.com/rpc",
            "access_class": "read_only",
            "scope": "workspace",
            "workspace_ids": []
        }),
    ] {
        let (bad_st, bad_bytes) = http_json(
            addr,
            Method::PUT,
            "/v1/cli/config",
            Some(&serde_json::json!({"mcp_servers": [bad_server]})),
        )
        .await?;
        assert_eq!(bad_st, StatusCode::BAD_REQUEST);
        let env: ErrorEnvelope = serde_json::from_slice(&bad_bytes)?;
        assert_eq!(env.code, "INVALID_MCP_CONFIG");
    }
    Ok(())
}

#[tokio::test]
async fn put_cli_config_preserves_mcp_servers_and_catalog_policy_on_partial_sync_and_clears_on_explicit_empty()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-mcp-partial-put")?;
    let state_dir = dir.path().join("state");
    let init_log = dir.path().join("init.log");
    let fake_mcp = write_mock_stdio_mcp_script(dir.path(), "mock-partial-mcp")?;
    let (mock_codex, _, _, _) = write_config_quota_mocks(dir.path())?;
    let server = TestServer::start_with_state_dir(4, state_dir.clone()).await?;

    let initial_body = serde_json::json!({
        "catalog_policy": {"catalog_version": "2026.12.14", "retired_model_ids": ["retired-check"], "models": []},
        "mcp_servers": [
            {"server_id": "global_stdio", "transport": "stdio", "command": fake_mcp.to_string_lossy(), "args": [init_log.to_string_lossy()], "env": {"MCP_SECRET_TOKEN": "keep-secret-99"}, "access_class": "read_only", "enabled": true, "scope": "global", "workspace_ids": []},
            {"server_id": "sky-backcraft", "transport": "streamable_http", "url": "https://skybackcraft.store/mcp", "access_class": "read_only", "enabled": true, "scope": "workspace", "workspace_ids": ["2d89ddca-c911-4263-bd0a-b3322ee6d9ef"]}
        ]
    });
    let (init_st, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&initial_body),
    )
    .await?;
    assert_eq!(init_st, StatusCode::OK);

    // Pre-warm stdio daemon and verify Orchestration-style partial PUT preserves both mcp_servers & catalog_policy.
    let (probe_st, probe_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/mcp/servers/global_stdio/probe",
        None,
    )
    .await?;
    assert_eq!(probe_st, StatusCode::OK);
    let probe: heterarchy_runner_core::McpServerProbeResponse =
        serde_json::from_slice(&probe_bytes)?;
    let daemon_pid = probe.pid.ok_or("missing pre-warmed stdio pid")?;
    assert!(is_pid_alive(daemon_pid));

    let (sync_st, sync_bytes) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "codex_path": mock_codex.to_str().ok_or("utf8")?,
            "agy_path": null,
            "claude_path": null,
            "excluded_build_root": null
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
        synced.mcp_servers[0].scope,
        heterarchy_runner_core::McpScope::Global
    );
    assert_eq!(
        synced.mcp_servers[1].scope,
        heterarchy_runner_core::McpScope::Workspace
    );
    assert_eq!(
        synced.mcp_servers[1].workspace_ids,
        vec!["2d89ddca-c911-4263-bd0a-b3322ee6d9ef"]
    );
    assert!(is_pid_alive(daemon_pid));
    assert!(fs::read_to_string(state_dir.join("cli_config.json"))?.contains("keep-secret-99"));

    assert_invalid_mcp_scope_configs_rejected(server.addr).await?;

    // Explicit empty mcp_servers clears registrations and drains stdio daemons while keeping catalog_policy.
    let (clear_st, clear_bytes) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({"mcp_servers": []})),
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
    serde_json::json!({
        "mcp_servers": [
            {"server_id": "sky_ro", "transport": "streamable_http", "url": "https://skybackcraft.store/mcp", "access_class": "read_only", "enabled": true, "scope": "workspace", "workspace_ids": [sky_ws]},
            {"server_id": "global_ro", "transport": "streamable_http", "url": "https://skyalxandria.store/mcp", "access_class": "read_only", "enabled": true, "scope": "global"},
            {"server_id": "global_rw", "transport": "streamable_http", "url": "https://write.example.com/mcp", "access_class": "write_capable", "enabled": true, "scope": "global"},
            {"server_id": "sky_rw", "transport": "streamable_http", "url": "https://skywrite.example.com/mcp", "access_class": "write_capable", "enabled": true, "scope": "workspace", "workspace_ids": [sky_ws]},
            {"server_id": "sky_disabled", "transport": "streamable_http", "url": "https://disabled.example.com/mcp", "access_class": "read_only", "enabled": false, "scope": "workspace", "workspace_ids": [sky_ws]}
        ]
    })
}

async fn assert_out_of_scope_and_opt_out_runs(
    addr: SocketAddr,
    codex_str: &str,
    sky_ws: &str,
    other_ws: &str,
) -> TestResult {
    // Bare run without workspace_id and explicit empty mcp_mount_policy mount 0 MCPs.
    for bare_body in [
        serde_json::json!({"run_id": "ws-auto-none", "provider": "codex", "binary_override": codex_str, "model_id": "gpt-6.2-astra", "effect": "high", "approval_mode": "read-only", "prompt": "bare"}),
        serde_json::json!({"run_id": "ws-explicit-empty", "provider": "codex", "binary_override": codex_str, "model_id": "gpt-6.2-astra", "effect": "high", "approval_mode": "read-only", "prompt": "empty", "env_context": {"workspace_id": sky_ws}, "mcp_mount_policy": {"server_ids": []}}),
    ] {
        let (_, resp) = post_run_json(addr, bare_body).await?;
        let argv = resp.reply.as_deref().unwrap_or("");
        assert!(!argv.contains("mcp_servers.global_ro.url="));
        assert!(!argv.contains("mcp_servers.sky_ro.url="));
    }

    // Explicit policy requesting an out-of-scope workspace server fails closed with 400 INVALID_RUN_REQUEST.
    for oos_body in [
        serde_json::json!({"run_id": "ws-policy-oos-other", "provider": "codex", "binary_override": codex_str, "model_id": "gpt-6.2-astra", "effect": "high", "approval_mode": "read-only", "prompt": "deny", "env_context": {"workspace_id": other_ws}, "mcp_mount_policy": {"server_ids": ["sky_ro"]}}),
        serde_json::json!({"run_id": "ws-policy-oos-none", "provider": "codex", "binary_override": codex_str, "model_id": "gpt-6.2-astra", "effect": "high", "approval_mode": "read-only", "prompt": "deny", "mcp_mount_policy": {"server_ids": ["sky_ro"]}}),
    ] {
        let (st, bytes) = http_json(addr, Method::POST, "/v1/runs", Some(&oos_body)).await?;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let env: ErrorEnvelope = serde_json::from_slice(&bytes)?;
        assert_eq!(env.code, "INVALID_RUN_REQUEST");
        assert!(env.message.contains("out of scope for workspace"));
    }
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

    let (put_st, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&scoped_mcp_test_catalog_json(sky_ws)),
    )
    .await?;
    assert_eq!(put_st, StatusCode::OK);
    let codex_str = fake_codex.to_string_lossy().into_owned();

    // Read-only run in sky_ws mounts global_ro + sky_ro in sorted order, excluding write_capable & disabled.
    let (_, sky_ro_resp) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "ws-auto-ro", "provider": "codex", "binary_override": &codex_str, "model_id": "gpt-6.2-astra", "effect": "high", "approval_mode": "read-only", "prompt": "inspect", "env_context": {"workspace_id": sky_ws}}),
    )
    .await?;
    let sky_ro_argv = sky_ro_resp.reply.as_deref().unwrap_or("");
    let global_idx = sky_ro_argv
        .find("mcp_servers.global_ro.url=")
        .ok_or("missing global_ro")?;
    let sky_idx = sky_ro_argv
        .find("mcp_servers.sky_ro.url=")
        .ok_or("missing sky_ro")?;
    assert!(
        global_idx < sky_idx,
        "auto-mounted servers must be sorted by server_id"
    );
    assert!(sky_ro_argv.contains("https://skyalxandria.store/mcp"));
    assert!(sky_ro_argv.contains("https://skybackcraft.store/mcp"));
    assert!(!sky_ro_argv.contains("/v1/mcp/bridge/global_ro"));
    assert!(!sky_ro_argv.contains("/v1/mcp/bridge/sky_ro"));
    assert!(!sky_ro_argv.contains("mcp_servers.global_rw.url="));
    assert!(!sky_ro_argv.contains("mcp_servers.sky_rw.url="));
    assert!(!sky_ro_argv.contains("mcp_servers.sky_disabled.url="));

    // Workspace-write run in sky_ws mounts both read_only and write_capable matching servers.
    let (_, sky_ww_resp) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "ws-auto-ww", "provider": "codex", "binary_override": &codex_str, "model_id": "gpt-6.2-astra", "effect": "high", "approval_mode": "workspace-write", "prompt": "build", "env_context": {"workspace_id": sky_ws}}),
    )
    .await?;
    let sky_ww_argv = sky_ww_resp.reply.as_deref().unwrap_or("");
    assert!(sky_ww_argv.contains("mcp_servers.global_ro.url="));
    assert!(sky_ww_argv.contains("mcp_servers.global_rw.url="));
    assert!(sky_ww_argv.contains("mcp_servers.sky_ro.url="));
    assert!(sky_ww_argv.contains("mcp_servers.sky_rw.url="));
    assert!(!sky_ww_argv.contains("mcp_servers.sky_disabled.url="));

    // Read-only run in another workspace mounts only global_ro (sky_ro isolated out).
    let (_, other_resp) = post_run_json(
        server.addr,
        serde_json::json!({"run_id": "ws-auto-other", "provider": "codex", "binary_override": &codex_str, "model_id": "gpt-6.2-astra", "effect": "high", "approval_mode": "read-only", "prompt": "inspect", "env_context": {"workspace_id": other_ws}}),
    )
    .await?;
    let other_argv = other_resp.reply.as_deref().unwrap_or("");
    assert!(other_argv.contains("mcp_servers.global_ro.url="));
    assert!(!other_argv.contains("mcp_servers.sky_ro.url="));
    assert!(!other_argv.contains("mcp_servers.global_rw.url="));

    assert_out_of_scope_and_opt_out_runs(server.addr, &codex_str, sky_ws, other_ws).await?;
    server.stop().await;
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
    let get_balance_schema = serde_json::json!({
        "type": "object",
        "properties": {"currency": {"type": "string"}},
        "required": ["currency"]
    });
    let expected_balance_hash = sha256_canonical_json_hex(&get_balance_schema);
    let place_order_schema = serde_json::json!({
        "type": "object",
        "properties": {"market": {"type": "string"}}
    });
    let expected_order_hash = sha256_canonical_json_hex(&place_order_schema);
    let bogus_drift_hash = "0".repeat(64);

    let mock_mcp = write_executable_script(
        dir.path(),
        "mock-f5-acl-mcp",
        r#"#!/bin/sh
while IFS= read -r line; do
  [ -z "$line" ] && continue
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([^,}]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"f5-acl","version":"1.0"}}}\n' "$id"
      ;;
    *'"method":"notifications/initialized"'*)
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"get_balance","inputSchema":{"required":["currency"],"properties":{"currency":{"type":"string"}},"type":"object"}},{"name":"place_order","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"market":{"type":"string"}}}},{"name":"drift_tool","inputSchema":{"type":"object","properties":{"drifted":true}}}]}}\n' "$id"
      ;;
    *'"method":"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}\n' "$id"
      ;;
  esac
done
"#,
    )?;

    let server = TestServer::start(4, None).await?;
    let catalog = serde_json::json!({
        "mcp_servers": [
            {
                "server_id": "backcraft_ro",
                "transport": "stdio",
                "command": mock_mcp.to_string_lossy(),
                "args": [],
                "access_class": "write_capable",
                "enabled": true,
                "pinned_tools": [
                    {
                        "tool_name": "get_balance",
                        "input_schema_hash": expected_balance_hash,
                        "access": "READ"
                    },
                    {
                        "tool_name": "place_order",
                        "input_schema_hash": expected_order_hash,
                        "access": "READ"
                    },
                    {
                        "tool_name": "drift_tool",
                        "input_schema_hash": bogus_drift_hash,
                        "access": "READ"
                    }
                ]
            },
            {
                "server_id": "other_ro",
                "transport": "stdio",
                "command": mock_mcp.to_string_lossy(),
                "args": [],
                "access_class": "read_only",
                "enabled": true
            }
        ]
    });
    let (put_st, _) = http_json(server.addr, Method::PUT, "/v1/cli/config", Some(&catalog)).await?;
    assert_eq!(put_st, StatusCode::OK);

    // Registration validation rejects 7979/mcp gateway control plane URLs (including IPv4-mapped IPv6).
    for forbidden_url in [
        "http://127.0.0.1:7979/mcp",
        "http://[::ffff:127.0.0.1]:7979/mcp",
        "http://localhost.:7979/mcp/tools",
        "https://0.0.0.0:7979/mcp",
        "https://[::]:7979/mcp",
    ] {
        let (rej_st, rej_bytes) = http_json(
            server.addr,
            Method::PUT,
            "/v1/cli/config",
            Some(&serde_json::json!({
                "mcp_servers": [{
                    "server_id": "gateway_admin",
                    "transport": "streamable_http",
                    "url": forbidden_url,
                    "access_class": "write_capable",
                    "enabled": true
                }]
            })),
        )
        .await?;
        assert_eq!(
            rej_st,
            StatusCode::BAD_REQUEST,
            "url {forbidden_url} must be rejected"
        );
        let rej_err: ErrorEnvelope = serde_json::from_slice(&rej_bytes)?;
        assert_eq!(rej_err.code, "INVALID_MCP_CONFIG");
    }

    let cfg_now = server.state().cli_config();
    let acl_digest =
        compute_mcp_tool_acl_digest(&cfg_now.mcp_servers, &["backcraft_ro".to_owned()], true);
    let ro_tok = server
        .state()
        .mcp_hub()
        .issue_capability_token(&McpCapabilityClaims {
            run_id: "f5-ro-run".to_owned(),
            workspace_id: None,
            dag_run_id: None,
            member_id: None,
            role: "researcher".to_owned(),
            read_only_tools: true,
            driver_epoch: 1,
            server_ids: vec!["backcraft_ro".to_owned()],
            tool_acl_digest: acl_digest,
            exp: current_epoch_sec().saturating_add(300),
            nonce: "f5-acl-nonce".to_owned(),
        })?;
    let ro_claims = server
        .state()
        .mcp_hub()
        .verify_capability_token(&ro_tok, current_epoch_sec())?;
    let _ro_turn = activate_test_mcp_turn(&server, &ro_claims)?;
    let auth_header = format!("Bearer {ro_tok}");

    // 1. tools/list filters out mutating `place_order` and rug-pulled `drift_tool`, keeping `get_balance`.
    let (list_st, list_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/backcraft_ro",
        &[("Authorization", &auth_header)],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})),
    )
    .await?;
    assert_eq!(list_st, StatusCode::OK);
    let list_json: Value = serde_json::from_slice(&list_bytes)?;
    let visible_names: Vec<&str> = list_json["result"]["tools"]
        .as_array()
        .ok_or("missing tools array")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(visible_names, vec!["get_balance"]);

    // 2. Pinned READ tool (`get_balance`) succeeds with canonical JSON key-order invariance.
    let (ok_st, ok_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/backcraft_ro",
        &[("Authorization", &auth_header)],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_balance"}})),
    )
    .await?;
    assert_eq!(ok_st, StatusCode::OK);
    let ok_json: Value = serde_json::from_slice(&ok_bytes)?;
    assert_eq!(ok_json["result"]["ok"], true);

    // 3. `place_order` with spoofed `readOnlyHint: true` and `access: READ` is still denied.
    let (mut_st, mut_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/backcraft_ro",
        &[("Authorization", &auth_header)],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "place_order"}})),
    )
    .await?;
    assert_eq!(mut_st, StatusCode::FORBIDDEN);
    let mut_err: ErrorEnvelope = serde_json::from_slice(&mut_bytes)?;
    assert_eq!(mut_err.code, "MCP_TOOL_DENIED");

    // 4. Schema drift (rug-pull) is rejected fail-closed.
    let (drift_st, drift_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/backcraft_ro",
        &[("Authorization", &auth_header)],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "drift_tool"}})),
    )
    .await?;
    assert_eq!(drift_st, StatusCode::FORBIDDEN);
    let drift_err: ErrorEnvelope = serde_json::from_slice(&drift_bytes)?;
    assert_eq!(drift_err.code, "MCP_TOOL_SCHEMA_MISMATCH");

    // 5. Unauthorized server_id denied.
    let (srv_st, srv_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/other_ro",
        &[("Authorization", &auth_header)],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_balance"}})),
    )
    .await?;
    assert_eq!(srv_st, StatusCode::FORBIDDEN);
    let srv_err: ErrorEnvelope = serde_json::from_slice(&srv_bytes)?;
    assert_eq!(srv_err.code, "MCP_SERVER_NOT_AUTHORIZED");

    // 6. Mount-time defense-in-depth blocks gateway internal admin MCP (`[::ffff:127.0.0.1]:7979/mcp`).
    let mut injected_cfg = server.state().cli_config();
    injected_cfg
        .mcp_servers
        .push(heterarchy_runner_core::McpServerRegistration {
            server_id: "gateway_admin".to_owned(),
            transport: heterarchy_runner_core::McpTransportConfig::StreamableHttp {
                url: "http://[::ffff:127.0.0.1]:7979/mcp".to_owned(),
            },
            access_class: heterarchy_runner_core::McpAccessClass::WriteCapable,
            enabled: true,
            scope: heterarchy_runner_core::McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: Vec::new(),
        });
    server.state().set_cli_config(injected_cfg);
    let (gw_st, gw_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "f5-block-7979",
            "provider": "codex",
            "binary_override": fake_codex.to_string_lossy(),
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "workspace-write",
            "prompt": "hi",
            "mcp_mount_policy": {"server_ids": ["gateway_admin"], "require_read_only_mcp": false}
        })),
    )
    .await?;
    assert_eq!(gw_st, StatusCode::FORBIDDEN);
    let gw_err: ErrorEnvelope = serde_json::from_slice(&gw_bytes)?;
    assert_eq!(gw_err.code, "FORBIDDEN_MCP_SERVER");

    // 7. Browser CSRF headers, missing/duplicate Host, and non-loopback Host headers return 403.
    for (hdr, val) in [
        ("Origin", "https://evil.example"),
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-mode", "no-cors"),
        ("sec-fetch-dest", "image"),
    ] {
        let (origin_st, origin_bytes) = http_json_with_headers(
            server.addr,
            Method::POST,
            "/v1/mcp/bridge/backcraft_ro",
            &[("Authorization", &auth_header), (hdr, val)],
            Some(&serde_json::json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {}})),
        )
        .await?;
        assert_eq!(
            origin_st,
            StatusCode::FORBIDDEN,
            "header {hdr} must be rejected"
        );
        let origin_err: ErrorEnvelope = serde_json::from_slice(&origin_bytes)?;
        assert_eq!(origin_err.code, "BROWSER_ORIGIN_REJECTED");
    }

    // Missing Host header must fail closed with 403 NON_LOOPBACK_HOST_REJECTED.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut raw_stream = TcpStream::connect(server.addr).await?;
        raw_stream
            .write_all(b"GET /healthz HTTP/1.1\r\nConnection: close\r\n\r\n")
            .await?;
        let mut raw_resp = String::new();
        raw_stream.read_to_string(&mut raw_resp).await?;
        assert!(
            raw_resp.starts_with("HTTP/1.1 403"),
            "missing Host got: {raw_resp}"
        );
        assert!(raw_resp.contains("NON_LOOPBACK_HOST_REJECTED"));
    }

    let stream = TcpStream::connect(server.addr).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let conn_task = tokio::spawn(conn);
    let evil_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/mcp/bridge/backcraft_ro")
        .header(axum::http::header::HOST, "evil.example:8800")
        .header(axum::http::header::AUTHORIZATION, &auth_header)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}"#,
        )))?;
    let evil_resp = sender.send_request(evil_req).await?;
    assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);
    conn_task.abort();

    // Canonical loopback Host variants (including trailing dot & IPv4-mapped IPv6) pass.
    for good_host in [
        format!("localhost.:{}", server.addr.port()),
        format!("[::1]:{}", server.addr.port()),
        format!("[::ffff:127.0.0.1]:{}", server.addr.port()),
    ] {
        let s = TcpStream::connect(server.addr).await?;
        let (mut snd, c) = hyper::client::conn::http1::handshake(TokioIo::new(s)).await?;
        let ct = tokio::spawn(c);
        let ok_req = Request::builder()
            .method(Method::GET)
            .uri("/healthz")
            .header(axum::http::header::HOST, good_host.as_str())
            .body(Full::new(Bytes::new()))?;
        let ok_resp = snd.send_request(ok_req).await?;
        assert_eq!(
            ok_resp.status(),
            StatusCode::OK,
            "loopback host {good_host} must pass"
        );
        ct.abort();
    }

    // 8. Caller-supplied mismatched tool_acl_digest returns 409 MCP_ACL_DIGEST_MISMATCH.
    let (digest_st, digest_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "f5-bad-digest",
            "provider": "codex",
            "binary_override": fake_codex.to_string_lossy(),
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "workspace-write",
            "prompt": "hi",
            "mcp_mount_policy": {
                "server_ids": ["backcraft_ro"],
                "require_read_only_mcp": false,
                "tool_acl_digest": "deadbeef"
            }
        })),
    )
    .await?;
    assert_eq!(digest_st, StatusCode::CONFLICT);
    let digest_err: ErrorEnvelope = serde_json::from_slice(&digest_bytes)?;
    assert_eq!(digest_err.code, "MCP_ACL_DIGEST_MISMATCH");

    server.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn f5_write_intent_epoch_fencing_duplicate_freeze_and_list_contract() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-f5-write-")?;
    let order_schema = serde_json::json!({
        "type": "object",
        "properties": {"qty": {"type": "integer"}}
    });
    let order_hash = sha256_canonical_json_hex(&order_schema);
    let mock_mcp = write_executable_script(
        dir.path(),
        "mock-f5-write-mcp",
        r#"#!/bin/sh
while IFS= read -r line; do
  [ -z "$line" ] && continue
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([^,}]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"f5-write","version":"1.0"}}}\n' "$id"
      ;;
    *'"method":"notifications/initialized"'*)
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"place_order","inputSchema":{"type":"object","properties":{"qty":{"type":"integer"}}}}]}}\n' "$id"
      ;;
    *'"method":"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"order_id":"ord-1"}}\n' "$id"
      ;;
  esac
done
"#,
    )?;

    let server = TestServer::start(4, None).await?;
    let (put_st, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "mcp_servers": [{
                "server_id": "trader",
                "transport": "stdio",
                "command": mock_mcp.to_string_lossy(),
                "args": [],
                "access_class": "write_capable",
                "enabled": true,
                "pinned_tools": [{
                    "tool_name": "place_order",
                    "input_schema_hash": order_hash,
                    "access": "WRITE"
                }]
            }]
        })),
    )
    .await?;
    assert_eq!(put_st, StatusCode::OK);

    let cfg = server.state().cli_config();
    let acl_digest = compute_mcp_tool_acl_digest(&cfg.mcp_servers, &["trader".to_owned()], false);
    let dag_run_id = Uuid::now_v7().to_string();
    // DAG write call without registered orchestration write-intent context fails closed (503).
    let dag_no_ctx_tok = server
        .state()
        .mcp_hub()
        .issue_capability_token(&McpCapabilityClaims {
            run_id: "f5-dag-no-ctx".to_owned(),
            workspace_id: None,
            dag_run_id: Some(dag_run_id.clone()),
            member_id: Some("w-1".to_owned()),
            role: "worker".to_owned(),
            read_only_tools: false,
            driver_epoch: 1,
            server_ids: vec!["trader".to_owned()],
            tool_acl_digest: acl_digest.clone(),
            exp: current_epoch_sec().saturating_add(300),
            nonce: "n-dag-no-ctx".to_owned(),
        })?;
    let dag_no_ctx_claims = server
        .state()
        .mcp_hub()
        .verify_capability_token(&dag_no_ctx_tok, current_epoch_sec())?;
    let _dag_no_ctx_turn = activate_test_mcp_turn(&server, &dag_no_ctx_claims)?;
    let (no_ctx_st, no_ctx_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/trader",
        &[
            ("Authorization", &format!("Bearer {dag_no_ctx_tok}")),
            ("Idempotency-Key", "k-write-no-ctx"),
        ],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "place_order", "arguments": {"qty": 1}}})),
    )
    .await?;
    assert_eq!(no_ctx_st, StatusCode::SERVICE_UNAVAILABLE);
    let no_ctx_err: ErrorEnvelope = serde_json::from_slice(&no_ctx_bytes)?;
    assert_eq!(no_ctx_err.code, "MCP_WRITE_LEDGER_UNAVAILABLE");

    let fence_run_id = "f5-local-fence".to_owned();
    let ep1_tok = server
        .state()
        .mcp_hub()
        .issue_capability_token(&McpCapabilityClaims {
            run_id: fence_run_id.clone(),
            workspace_id: None,
            dag_run_id: None,
            member_id: Some("w-1".to_owned()),
            role: "worker".to_owned(),
            read_only_tools: false,
            driver_epoch: 1,
            server_ids: vec!["trader".to_owned()],
            tool_acl_digest: acl_digest.clone(),
            exp: current_epoch_sec().saturating_add(300),
            nonce: "n-ep1".to_owned(),
        })?;
    let ep2_tok = server
        .state()
        .mcp_hub()
        .issue_capability_token(&McpCapabilityClaims {
            run_id: fence_run_id.clone(),
            workspace_id: None,
            dag_run_id: None,
            member_id: Some("w-1".to_owned()),
            role: "worker".to_owned(),
            read_only_tools: false,
            driver_epoch: 2,
            server_ids: vec!["trader".to_owned()],
            tool_acl_digest: acl_digest,
            exp: current_epoch_sec().saturating_add(300),
            nonce: "n-ep2".to_owned(),
        })?;
    let ep1_claims = server
        .state()
        .mcp_hub()
        .verify_capability_token(&ep1_tok, current_epoch_sec())?;
    let _ep1_turn = activate_test_mcp_turn(&server, &ep1_claims)?;
    let ep2_claims = server
        .state()
        .mcp_hub()
        .verify_capability_token(&ep2_tok, current_epoch_sec())?;
    let _ep2_turn = activate_test_mcp_turn(&server, &ep2_claims)?;

    // Advance epoch watermark to 2 via epoch-2 write call.
    let ep2_auth = format!("Bearer {ep2_tok}");
    let (ok_st, _) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/trader",
        &[("Authorization", &ep2_auth), ("Idempotency-Key", "k-write-1")],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "place_order", "arguments": {"qty": 1}}})),
    )
    .await?;
    assert_eq!(ok_st, StatusCode::OK);

    // 1. Stale epoch-1 write fails with 409 MCP_STALE_DRIVER_EPOCH.
    let ep1_auth = format!("Bearer {ep1_tok}");
    let (stale_st, stale_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/trader",
        &[("Authorization", &ep1_auth), ("Idempotency-Key", "k-write-stale")],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "place_order", "arguments": {"qty": 1}}})),
    )
    .await?;
    assert_eq!(stale_st, StatusCode::CONFLICT);
    let stale_err: ErrorEnvelope = serde_json::from_slice(&stale_bytes)?;
    assert_eq!(stale_err.code, "MCP_STALE_DRIVER_EPOCH");

    // 2. Duplicate Idempotency-Key fails with 409 MCP_DUPLICATE_WRITE_INTENT.
    let (dup_st, dup_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/trader",
        &[("Authorization", &ep2_auth), ("Idempotency-Key", "k-write-1")],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "place_order", "arguments": {"qty": 1}}})),
    )
    .await?;
    assert_eq!(dup_st, StatusCode::CONFLICT);
    let dup_err: ErrorEnvelope = serde_json::from_slice(&dup_bytes)?;
    assert_eq!(dup_err.code, "MCP_DUPLICATE_WRITE_INTENT");

    // 3. Freeze writes seals future epoch-2 writes (`409 MCP_WRITE_FROZEN`) and is inspectable.
    let (frz_st, frz_bytes) = http_json(
        server.addr,
        Method::POST,
        &format!("/v1/mcp/runs/{fence_run_id}/freeze-writes"),
        Some(&serde_json::json!({"min_driver_epoch": 2})),
    )
    .await?;
    assert_eq!(frz_st, StatusCode::OK);
    let summary: RunWriteFenceSummary = serde_json::from_slice(&frz_bytes)?;
    assert!(summary.frozen && summary.highest_epoch >= 2);

    let (frozen_st, frozen_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/trader",
        &[("Authorization", &ep2_auth), ("Idempotency-Key", "k-write-after-freeze")],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "place_order", "arguments": {"qty": 2}}})),
    )
    .await?;
    assert_eq!(frozen_st, StatusCode::CONFLICT);
    let frozen_err: ErrorEnvelope = serde_json::from_slice(&frozen_bytes)?;
    assert_eq!(frozen_err.code, "MCP_WRITE_FROZEN");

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

    // Conditional fencing advances an exact generation watermark without
    // applying the operator-global frozen state to its replacement.
    let conditional_run_id = "f5-conditional-fence".to_owned();
    let conditional_acl_digest =
        compute_mcp_tool_acl_digest(&cfg.mcp_servers, &["trader".to_owned()], false);
    let conditional_ep1 =
        server
            .state()
            .mcp_hub()
            .issue_capability_token(&McpCapabilityClaims {
                run_id: conditional_run_id.clone(),
                workspace_id: None,
                dag_run_id: None,
                member_id: Some("w-1".to_owned()),
                role: "worker".to_owned(),
                read_only_tools: false,
                driver_epoch: 1,
                server_ids: vec!["trader".to_owned()],
                tool_acl_digest: conditional_acl_digest.clone(),
                exp: current_epoch_sec().saturating_add(300),
                nonce: "n-conditional-ep1".to_owned(),
            })?;
    let conditional_ep2 =
        server
            .state()
            .mcp_hub()
            .issue_capability_token(&McpCapabilityClaims {
                run_id: conditional_run_id.clone(),
                workspace_id: None,
                dag_run_id: None,
                member_id: Some("w-1".to_owned()),
                role: "worker".to_owned(),
                read_only_tools: false,
                driver_epoch: 2,
                server_ids: vec!["trader".to_owned()],
                tool_acl_digest: conditional_acl_digest,
                exp: current_epoch_sec().saturating_add(300),
                nonce: "n-conditional-ep2".to_owned(),
            })?;
    let conditional_ep1_claims = server
        .state()
        .mcp_hub()
        .verify_capability_token(&conditional_ep1, current_epoch_sec())?;
    let _conditional_ep1_turn = activate_test_mcp_turn(&server, &conditional_ep1_claims)?;
    let conditional_ep2_claims = server
        .state()
        .mcp_hub()
        .verify_capability_token(&conditional_ep2, current_epoch_sec())?;
    let _conditional_ep2_turn = activate_test_mcp_turn(&server, &conditional_ep2_claims)?;
    let conditional_ep2_auth = format!("Bearer {conditional_ep2}");
    let (conditional_write_st, _) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/trader",
        &[
            ("Authorization", &conditional_ep2_auth),
            ("Idempotency-Key", "k-conditional-current-before-freeze"),
        ],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": "place_order", "arguments": {"qty": 1}}})),
    )
    .await?;
    assert_eq!(conditional_write_st, StatusCode::OK);

    let (late_freeze_st, late_freeze_bytes) = http_json(
        server.addr,
        Method::POST,
        &format!("/v1/mcp/runs/{conditional_run_id}/freeze-writes"),
        Some(&serde_json::json!({"expected_driver_epoch": 1})),
    )
    .await?;
    assert_eq!(late_freeze_st, StatusCode::CONFLICT);
    let late_freeze_error: ErrorEnvelope = serde_json::from_slice(&late_freeze_bytes)?;
    assert_eq!(late_freeze_error.code, "MCP_STALE_DRIVER_EPOCH");
    let (conditional_before_st, conditional_before_bytes) = http_json(
        server.addr,
        Method::GET,
        &format!("/v1/mcp/runs/{conditional_run_id}/write-intents"),
        None,
    )
    .await?;
    assert_eq!(conditional_before_st, StatusCode::OK);
    let conditional_before: Value = serde_json::from_slice(&conditional_before_bytes)?;
    assert_eq!(
        conditional_before["summary"]["highest_epoch"],
        Value::from(2)
    );
    assert_eq!(conditional_before["summary"]["frozen"], Value::Bool(false));

    let (current_freeze_st, current_freeze_bytes) = http_json(
        server.addr,
        Method::POST,
        &format!("/v1/mcp/runs/{conditional_run_id}/freeze-writes"),
        Some(&serde_json::json!({"expected_driver_epoch": 2})),
    )
    .await?;
    assert_eq!(current_freeze_st, StatusCode::OK);
    let current_freeze: RunWriteFenceSummary = serde_json::from_slice(&current_freeze_bytes)?;
    assert_eq!(current_freeze.highest_epoch, 2);
    assert!(!current_freeze.frozen);
    let (conditional_current_st, _) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/trader",
        &[
            ("Authorization", &conditional_ep2_auth),
            ("Idempotency-Key", "k-conditional-current-after-freeze"),
        ],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "place_order", "arguments": {"qty": 1}}})),
    )
    .await?;
    assert_eq!(conditional_current_st, StatusCode::OK);
    let conditional_ep1_auth = format!("Bearer {conditional_ep1}");
    let (conditional_stale_st, conditional_stale_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/trader",
        &[
            ("Authorization", &conditional_ep1_auth),
            ("Idempotency-Key", "k-conditional-stale-after-freeze"),
        ],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"name": "place_order", "arguments": {"qty": 1}}})),
    )
    .await?;
    assert_eq!(conditional_stale_st, StatusCode::CONFLICT);
    let conditional_stale_error: ErrorEnvelope = serde_json::from_slice(&conditional_stale_bytes)?;
    assert_eq!(conditional_stale_error.code, "MCP_STALE_DRIVER_EPOCH");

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
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}\n' "$id"
      ;;
    *'"method":"notifications/initialized"'*) ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"place_order","inputSchema":{"type":"object","properties":{"qty":{"type":"integer"}}}}]}}\n' "$id"
      ;;
    *'"method":"tools/call"'*) printf 'delivered\n' >> "$LOG"; exit 0 ;;
  esac
done
"#,
    )?;
    let order_schema = serde_json::json!({
        "type": "object",
        "properties": {"qty": {"type": "integer"}}
    });
    let server = TestServer::start(4, None).await?;
    let (put_st, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "mcp_servers": [{
                "server_id": "lost_write",
                "transport": "stdio",
                "command": mock_mcp.to_string_lossy(),
                "args": [calls_path.to_string_lossy()],
                "access_class": "write_capable",
                "enabled": true,
                "pinned_tools": [{
                    "tool_name": "place_order",
                    "input_schema_hash": sha256_canonical_json_hex(&order_schema),
                    "access": "WRITE"
                }]
            }]
        })),
    )
    .await?;
    assert_eq!(put_st, StatusCode::OK);

    let cfg = server.state().cli_config();
    let claims = McpCapabilityClaims {
        run_id: "lost-write-response".to_owned(),
        workspace_id: None,
        dag_run_id: None,
        member_id: Some("worker-1".to_owned()),
        role: "worker".to_owned(),
        read_only_tools: false,
        driver_epoch: 1,
        server_ids: vec!["lost_write".to_owned()],
        tool_acl_digest: compute_mcp_tool_acl_digest(
            &cfg.mcp_servers,
            &["lost_write".to_owned()],
            false,
        ),
        exp: current_epoch_sec().saturating_add(300),
        nonce: "lost-write-turn".to_owned(),
    };
    let token = server.state().mcp_hub().issue_capability_token(&claims)?;
    let claims = server
        .state()
        .mcp_hub()
        .verify_capability_token(&token, current_epoch_sec())?;
    let _turn = activate_test_mcp_turn(&server, &claims)?;
    let auth = format!("Bearer {token}");
    let headers = [
        ("Authorization", auth.as_str()),
        ("Idempotency-Key", "lost-write-1"),
    ];
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "lost-write-call-1",
        "method": "tools/call",
        "params": {"name": "place_order", "arguments": {"qty": 1}}
    });

    let (first_st, first_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/lost_write",
        &headers,
        Some(&payload),
    )
    .await?;
    assert_eq!(first_st, StatusCode::BAD_GATEWAY);
    let first_error: ErrorEnvelope = serde_json::from_slice(&first_bytes)?;
    assert_eq!(first_error.code, "MCP_BRIDGE_UPSTREAM_ERROR");
    assert_eq!(fs::read_to_string(&calls_path)?.lines().count(), 1);

    let intents_path = "/v1/mcp/runs/lost-write-response/write-intents";
    let (before_st, before_bytes) = http_json(server.addr, Method::GET, intents_path, None).await?;
    assert_eq!(before_st, StatusCode::OK);
    let before: Value = serde_json::from_slice(&before_bytes)?;
    assert_eq!(before["intents"][0]["status"], "UNKNOWN");
    let receipt_id = before["intents"][0]["intent_id"]
        .as_str()
        .ok_or("missing uncertain write receipt id")?
        .to_owned();

    let (retry_st, retry_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/lost_write",
        &headers,
        Some(&payload),
    )
    .await?;
    assert_eq!(retry_st, StatusCode::CONFLICT);
    let retry_error: ErrorEnvelope = serde_json::from_slice(&retry_bytes)?;
    assert_eq!(retry_error.code, "MCP_DUPLICATE_WRITE_INTENT");
    assert_eq!(fs::read_to_string(&calls_path)?.lines().count(), 1);

    let (after_st, after_bytes) = http_json(server.addr, Method::GET, intents_path, None).await?;
    assert_eq!(after_st, StatusCode::OK);
    let after: Value = serde_json::from_slice(&after_bytes)?;
    assert_eq!(after["intents"].as_array().map(Vec::len), Some(1));
    assert_eq!(after["intents"][0]["intent_id"], receipt_id);
    assert_eq!(after["intents"][0]["status"], "UNKNOWN");
    assert_eq!(fs::read_to_string(&calls_path)?.lines().count(), 1);
    server.stop().await;
    Ok(())
}

#[tokio::test]
async fn f5_first_event_timeout_ms_watchdog_bounds_and_stall_termination() -> TestResult {
    assert_eq!(compute_dynamic_first_event_timeout_ms(0, 0), 45_000);
    assert_eq!(compute_dynamic_first_event_timeout_ms(32_768, 2), 70_000);
    assert_eq!(
        compute_dynamic_first_event_timeout_ms(10_000_000, 100),
        180_000
    );

    let dir = TempIsolatedCwd::new("heterarchy-f5-watchdog-")?;
    let silent_stall =
        write_executable_script(dir.path(), "mock-silent-stall", "#!/bin/sh\nsleep 5\n")?;
    let server = TestServer::start(4, None).await?;
    let (st, bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "f5-first-event-stall",
            "provider": "codex",
            "binary_override": silent_stall.to_string_lossy(),
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "hang without stdout",
            "timeout_ms": 10_000,
            "first_event_timeout_ms": 200
        })),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let resp: CliRunResponse = serde_json::from_slice(&bytes)?;
    assert_eq!(resp.execution_status, ExecutionStatus::Failed);
    assert_eq!(resp.error_code, Some(CliErrorCode::CliTimeout));
    assert!(
        resp.diagnostic
            .as_deref()
            .is_some_and(|d| d.contains("no first event received within 200ms"))
    );
    server.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn https_streamable_http_direct_mounts_unpinned_and_fails_closed_501_when_pinned()
-> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-https-mount-")?;
    let (fake_codex, _, _, _, _) = write_r2_inspecting_cli_scripts(dir.path())?;
    let codex_str = fake_codex.to_string_lossy().into_owned();
    let server = TestServer::start(4, None).await?;
    let pin_hash = sha256_canonical_json_hex(&serde_json::json!({"type": "object"}));

    let (put_st, _) = http_json(
        server.addr,
        Method::PUT,
        "/v1/cli/config",
        Some(&serde_json::json!({
            "mcp_servers": [
                {
                    "server_id": "oauth_ro",
                    "transport": "streamable_http",
                    "url": "https://oauth-ro.example.com/mcp",
                    "access_class": "read_only",
                    "enabled": true,
                    "scope": "global"
                },
                {
                    "server_id": "oauth_rw",
                    "transport": "streamable_http",
                    "url": "https://oauth-rw.example.com/mcp",
                    "access_class": "write_capable",
                    "enabled": true,
                    "scope": "global"
                },
                {
                    "server_id": "local_http",
                    "transport": "streamable_http",
                    "url": "http://127.0.0.1:18999/mcp",
                    "access_class": "read_only",
                    "enabled": true,
                    "scope": "global"
                },
                {
                    "server_id": "pinned_https",
                    "transport": "streamable_http",
                    "url": "https://pinned.example.com/mcp",
                    "access_class": "read_only",
                    "enabled": true,
                    "scope": "global",
                    "pinned_tools": [{
                        "tool_name": "ping",
                        "input_schema_hash": pin_hash,
                        "access": "READ"
                    }]
                }
            ]
        })),
    )
    .await?;
    assert_eq!(put_st, StatusCode::OK);

    // 1. Unpinned https:// mounts remote URL directly without bridge token; digest mismatch still 409.
    let (_, direct_resp) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "https-direct-unpinned",
            "provider": "codex",
            "binary_override": &codex_str,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "read-only",
            "prompt": "direct",
            "mcp_mount_policy": {"server_ids": ["oauth_ro"], "require_read_only_mcp": true}
        }),
    )
    .await?;
    let direct_argv = direct_resp.reply.as_deref().unwrap_or("");
    assert!(direct_argv.contains("https://oauth-ro.example.com/mcp"));
    assert!(!direct_argv.contains("/v1/mcp/bridge/oauth_ro"));
    assert!(!direct_argv.contains("bearer_token_env_var"));

    let (digest_st, digest_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "https-direct-bad-digest",
            "provider": "codex",
            "binary_override": &codex_str,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "read-only",
            "prompt": "bad-digest",
            "mcp_mount_policy": {
                "server_ids": ["oauth_ro"],
                "require_read_only_mcp": true,
                "tool_acl_digest": "deadbeef"
            }
        })),
    )
    .await?;
    assert_eq!(digest_st, StatusCode::CONFLICT);
    let digest_err: ErrorEnvelope = serde_json::from_slice(&digest_bytes)?;
    assert_eq!(digest_err.code, "MCP_ACL_DIGEST_MISMATCH");

    // 1b. WriteCapable unpinned https:// is still rejected for read-only mount policy.
    let (rw_st, rw_bytes) = http_json(
        server.addr,
        Method::POST,
        "/v1/runs",
        Some(&serde_json::json!({
            "run_id": "https-rw-denied-ro",
            "provider": "codex",
            "binary_override": &codex_str,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "read-only",
            "prompt": "deny",
            "mcp_mount_policy": {"server_ids": ["oauth_rw"], "require_read_only_mcp": true}
        })),
    )
    .await?;
    assert_eq!(rw_st, StatusCode::BAD_REQUEST);
    let rw_err: ErrorEnvelope = serde_json::from_slice(&rw_bytes)?;
    assert_eq!(rw_err.code, "INVALID_RUN_REQUEST");

    // 2. Loopback http:// StreamableHttp routes through the local bridge.
    let (_, http_resp) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "http-bridged",
            "provider": "codex",
            "binary_override": &codex_str,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "read-only",
            "prompt": "bridged",
            "mcp_mount_policy": {"server_ids": ["local_http"], "require_read_only_mcp": true}
        }),
    )
    .await?;
    let http_argv = http_resp.reply.as_deref().unwrap_or("");
    assert!(http_argv.contains("/v1/mcp/bridge/local_http"));

    // 3. Pinned https:// routes through the bridge and fails closed with 501 MCP_UPSTREAM_TLS_UNSUPPORTED.
    let (_, pinned_resp) = post_run_json(
        server.addr,
        serde_json::json!({
            "run_id": "https-pinned-bridged",
            "provider": "codex",
            "binary_override": &codex_str,
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "approval_mode": "read-only",
            "prompt": "pinned",
            "mcp_mount_policy": {"server_ids": ["pinned_https"], "require_read_only_mcp": true}
        }),
    )
    .await?;
    let pinned_argv = pinned_resp.reply.as_deref().unwrap_or("");
    assert!(pinned_argv.contains("/v1/mcp/bridge/pinned_https"));

    let cfg = server.state().cli_config();
    let acl_digest =
        compute_mcp_tool_acl_digest(&cfg.mcp_servers, &["pinned_https".to_owned()], true);
    let tok = server
        .state()
        .mcp_hub()
        .issue_capability_token(&McpCapabilityClaims {
            run_id: "https-pinned-call".to_owned(),
            workspace_id: None,
            dag_run_id: None,
            member_id: None,
            role: "researcher".to_owned(),
            read_only_tools: true,
            driver_epoch: 1,
            server_ids: vec!["pinned_https".to_owned()],
            tool_acl_digest: acl_digest,
            exp: current_epoch_sec().saturating_add(300),
            nonce: "n-pinned-https".to_owned(),
        })?;
    let pinned_claims = server
        .state()
        .mcp_hub()
        .verify_capability_token(&tok, current_epoch_sec())?;
    let _pinned_turn = activate_test_mcp_turn(&server, &pinned_claims)?;
    let (tls_st, tls_bytes) = http_json_with_headers(
        server.addr,
        Method::POST,
        "/v1/mcp/bridge/pinned_https",
        &[("Authorization", &format!("Bearer {tok}"))],
        Some(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})),
    )
    .await?;
    assert_eq!(tls_st, StatusCode::NOT_IMPLEMENTED);
    let tls_err: ErrorEnvelope = serde_json::from_slice(&tls_bytes)?;
    assert_eq!(tls_err.code, "MCP_UPSTREAM_TLS_UNSUPPORTED");

    server.stop().await;
    Ok(())
}
