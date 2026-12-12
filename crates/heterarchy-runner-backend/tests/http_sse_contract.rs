//! Loopback HTTP + SSE integration tests verifying `heterarchy-runner` wire contracts,
//! permission flag synthesis, configured excluded build-root guards, `agy` `transcript.jsonl`
//! thinking tailing, semaphore saturation, and `-pgid` group cleanup on disconnect & cancel.

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{Method, Request, StatusCode};
use heterarchy_runner_backend::{RunnerConfig, RunnerState, build_router};
use heterarchy_runner_core::{
    CancelRunResponse, ClaudeQuotaBucket, CliActionKind, CliConfig, CliErrorCode, CliLiveEvent,
    CliLoginState, CliProvider, CliQuotaState, CliQuotasResponse, CliRunResponse,
    CliRunStartedEvent, CliSettingsResponse, ErrorEnvelope, ExecutionStatus, HealthResponse,
    ProcessReclamationOutcome, ProtectedRunOutcome, ProtectedRunReceipt, TempIsolatedCwd,
    is_pid_alive,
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

        let state = RunnerState::new(&config)?;
        let listener = TcpListener::bind(config.bind_addr).await?;
        let addr = listener.local_addr()?;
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
            state: state.clone(),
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

    let (st, quotas_bytes) = http_json(server.addr, Method::GET, "/v1/cli/quotas", None).await?;
    assert_eq!(st, StatusCode::OK);
    let quotas: CliQuotasResponse = serde_json::from_slice(&quotas_bytes)?;
    assert_eq!(quotas.primary.as_ref().map(|p| p.used_percent), Some(15));
    assert_eq!(quotas.antigravity.windows.len(), 1);
    assert_eq!(quotas.antigravity.windows[0].remaining_fraction, Some(0.9));
    assert_eq!(quotas.claude.state, CliQuotaState::Available);
    assert_eq!(quotas.claude.windows.len(), 3);
    assert_eq!(
        quotas.claude.windows[0].bucket,
        ClaudeQuotaBucket::AllModels
    );
    assert_eq!(quotas.claude.windows[0].duration_minutes, 300);
    assert_eq!(quotas.claude.windows[0].used_percent, 2);
    assert_eq!(quotas.claude.windows[2].bucket, ClaudeQuotaBucket::Fable);
    assert_eq!(quotas.claude.windows[2].used_percent, 14);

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
            .protected_run_receipt("shutdown-protected-run")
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

    let receipt = server.state().protected_run_receipt("protected-stream-run");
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

async fn http_with_headers(
    addr: SocketAddr,
    method: Method,
    path_and_query: &str,
    host_header: &str,
    extra_headers: &[(&str, &str)],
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
        .header("host", host_header);
    if json_body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    for (name, val) in extra_headers {
        builder = builder.header(*name, *val);
    }
    let req = builder.body(Full::new(body_bytes))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let collected = resp.into_body().collect().await?.to_bytes();
    drop(sender);
    let _ = conn_task.await;
    Ok((status, collected))
}

#[tokio::test]
async fn rejects_browser_csrf_headers_and_non_loopback_host_headers() -> TestResult {
    let server = TestServer::start(4, None).await?;
    let host_ok = format!("127.0.0.1:{}", server.addr.port());

    for (hdr, val) in [
        ("origin", "https://evil.example"),
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-mode", "no-cors"),
        ("sec-fetch-dest", "image"),
    ] {
        let (st, bytes) = http_with_headers(
            server.addr,
            Method::GET,
            "/v1/cli/settings",
            &host_ok,
            &[(hdr, val)],
            None,
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN, "header {hdr} must be rejected");
        let env: ErrorEnvelope = serde_json::from_slice(&bytes)?;
        assert_eq!(env.code, "BROWSER_ORIGIN_REJECTED");
    }

    for bad_host in [
        "evil.example:8800",
        "192.168.1.5:8800",
        "127.0.0.1.evil.com",
    ] {
        let (st, bytes) =
            http_with_headers(server.addr, Method::GET, "/healthz", bad_host, &[], None).await?;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "host {bad_host} must be rejected"
        );
        let env: ErrorEnvelope = serde_json::from_slice(&bytes)?;
        assert_eq!(env.code, "NON_LOOPBACK_HOST_REJECTED");
    }
    for good_host in [
        format!("localhost:{}", server.addr.port()),
        format!("[::1]:{}", server.addr.port()),
        host_ok,
    ] {
        let (st, _) =
            http_with_headers(server.addr, Method::GET, "/healthz", &good_host, &[], None).await?;
        assert_eq!(st, StatusCode::OK, "loopback host {good_host} must pass");
    }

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
