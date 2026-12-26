//! Shared fixtures: an in-process runner on an ephemeral loopback port plus a minimal HTTP client.

// Each integration-test binary compiles this module and uses only part of it.
#![allow(dead_code)]

pub mod mcp;
pub mod scripts;
pub mod sse;

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use axum::http::{Method, Request, Response, StatusCode};
use heterarchy_runner_backend::{
    ActiveProcessLedgerEntry, RunnerConfig, RunnerState, RuntimeStateMode, build_router,
};
use heterarchy_runner_core::{
    CancelRunResponse, CliConfig, CliRunResponse, ErrorEnvelope, TempIsolatedCwd,
};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub type TestError = Box<dyn Error + Send + Sync>;
pub type TestResult<T = ()> = Result<T, TestError>;

pub fn loopback_test_config(max_concurrent_runs: usize) -> TestResult<RunnerConfig> {
    let mut config = RunnerConfig::parse_from(Some("127.0.0.1:0"), None, false)?;
    config.max_concurrent_runs = max_concurrent_runs;
    config.timing.termination_grace = Duration::from_millis(200);
    Ok(config)
}

pub struct TestServer {
    pub addr: SocketAddr,
    pub state: RunnerState,
    shutdown: CancellationToken,
    join: JoinHandle<()>,
    // Keeps provider credentials and transcripts of the real user out of reach.
    _home: TempIsolatedCwd,
}

impl TestServer {
    pub async fn start(max_concurrent_runs: usize) -> TestResult<Self> {
        Self::start_with_config(loopback_test_config(max_concurrent_runs)?).await
    }

    pub async fn start_with_state_dir(
        max_concurrent_runs: usize,
        state_dir: &Path,
    ) -> TestResult<Self> {
        let mut config = loopback_test_config(max_concurrent_runs)?;
        config.state_mode = RuntimeStateMode::Persistent(state_dir.to_path_buf());
        Self::start_with_config(config).await
    }

    pub async fn start_with_config(mut config: RunnerConfig) -> TestResult<Self> {
        let home = TempIsolatedCwd::new("heterarchy-test-home-")?;
        config
            .home_override
            .get_or_insert_with(|| home.path().to_path_buf());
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
            state,
            shutdown,
            join,
            _home: home,
        })
    }

    pub async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.join.await;
    }
}

/// One in-flight HTTP/1 exchange; dropping it closes the client side of the connection.
struct Exchange {
    response: Option<Response<Incoming>>,
    _sender: SendRequest<Full<Bytes>>,
    connection: JoinHandle<Result<(), hyper::Error>>,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        self.connection.abort();
    }
}

impl Exchange {
    async fn send(
        addr: SocketAddr,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> TestResult<Self> {
        let io = TokioIo::new(TcpStream::connect(addr).await?);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await?;
        let connection = tokio::spawn(connection);
        let mut builder = Request::builder().method(method).uri(path);
        if !headers.iter().any(|(name, _)| HOST == *name) {
            builder = builder.header(HOST, addr.to_string());
        }
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let payload = match body {
            Some(value) => {
                builder = builder.header(CONTENT_TYPE, "application/json");
                Bytes::from(serde_json::to_vec(value)?)
            }
            None => Bytes::new(),
        };
        let response = sender
            .send_request(builder.body(Full::new(payload))?)
            .await?;
        Ok(Self {
            response: Some(response),
            _sender: sender,
            connection,
        })
    }

    fn take_response(&mut self) -> TestResult<Response<Incoming>> {
        self.response
            .take()
            .ok_or_else(|| "response taken twice".into())
    }
}

pub async fn http_json_with_headers(
    addr: SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> TestResult<(StatusCode, Bytes)> {
    let mut exchange = Exchange::send(addr, method, path, headers, body).await?;
    let response = exchange.take_response()?;
    let status = response.status();
    Ok((status, response.into_body().collect().await?.to_bytes()))
}

pub async fn http_json(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> TestResult<(StatusCode, Bytes)> {
    http_json_with_headers(addr, method, path, &[], body).await
}

/// Send a request that must succeed with `200 OK` and decode its JSON body.
pub async fn ok_json<T: DeserializeOwned>(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> TestResult<T> {
    let (status, bytes) = http_json(addr, method, path, body).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "{path}: {}",
        String::from_utf8_lossy(&bytes)
    );
    Ok(serde_json::from_slice(&bytes)?)
}

pub async fn get_ok<T: DeserializeOwned>(addr: SocketAddr, path: &str) -> TestResult<T> {
    ok_json(addr, Method::GET, path, None).await
}

pub async fn post_run_json(addr: SocketAddr, body: Value) -> TestResult<CliRunResponse> {
    ok_json(addr, Method::POST, "/v1/runs", Some(&body)).await
}

pub async fn cancel_run(addr: SocketAddr, run_id: &str) -> TestResult<bool> {
    let path = format!("/v1/runs/{run_id}/cancel");
    let response: CancelRunResponse = ok_json(addr, Method::POST, &path, None).await?;
    Ok(response.cancelled)
}

pub async fn put_cli_config(addr: SocketAddr, body: &Value) -> TestResult<CliConfig> {
    ok_json(addr, Method::PUT, "/v1/cli/config", Some(body)).await
}

/// Send a request that must be refused with `status` and the stable error `code`.
pub async fn assert_refused(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<&Value>,
    status: StatusCode,
    code: &str,
) -> TestResult<ErrorEnvelope> {
    let (actual, bytes) = http_json(addr, method, path, body).await?;
    assert_error_envelope(actual, &bytes, status, code)
}

pub fn assert_error_envelope(
    status: StatusCode,
    bytes: &[u8],
    expected_status: StatusCode,
    expected_code: &str,
) -> TestResult<ErrorEnvelope> {
    assert_eq!(
        status,
        expected_status,
        "{}",
        String::from_utf8_lossy(bytes)
    );
    let envelope: ErrorEnvelope = serde_json::from_slice(bytes)?;
    assert_eq!(
        envelope.code, expected_code,
        "unexpected error: {envelope:?}"
    );
    Ok(envelope)
}

/// Minimal valid run request; tests override single fields with `body["field"] = ...`.
pub fn run_body(run_id: &str, provider: &str, bin: &Path, prompt: &str) -> Value {
    let model_id = match provider {
        "agy" => "gemini-4-hydrogen",
        "claude" => "claude-sonnet-5-5",
        _ => "gpt-6.2-astra",
    };
    json!({
        "run_id": run_id,
        "provider": provider,
        "binary_override": bin,
        "model_id": model_id,
        "effect": "high",
        "prompt": prompt
    })
}

pub fn is_pid_alive(pid: u32) -> bool {
    Command::new("/bin/ps")
        .args(["-o", "state=", "-p", &pid.to_string()])
        .output()
        .is_ok_and(|out| {
            let state = String::from_utf8_lossy(&out.stdout);
            !state.trim().is_empty() && !state.trim_start().starts_with('Z')
        })
}

pub async fn wait_for_pid_death(pid: u32) -> bool {
    for _ in 0..50 {
        if !is_pid_alive(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

pub async fn wait_for_files(paths: &[&Path]) -> TestResult {
    // A shell redirection creates the file before writing it.
    let ready = |path: &&Path| fs::metadata(path).is_ok_and(|meta| meta.len() > 0);
    tokio::time::timeout(Duration::from_secs(10), async {
        while !paths.iter().all(ready) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}

pub fn read_pid_file(path: &Path) -> TestResult<u32> {
    Ok(fs::read_to_string(path)?.trim().parse()?)
}

pub fn read_process_ledger(state_dir: &Path) -> TestResult<Vec<ActiveProcessLedgerEntry>> {
    let raw = fs::read(state_dir.join("active_processes.json"))?;
    Ok(serde_json::from_slice(&raw)?)
}

/// Create the AGY state directory of one conversation with one planner step.
pub fn write_agy_transcript(
    home: &Path,
    conversation: &str,
    planner: &Value,
) -> TestResult<PathBuf> {
    let base = home
        .join(".gemini/antigravity-cli/brain")
        .join(conversation)
        .join(".system_generated");
    for sub in ["logs", "tasks"] {
        fs::create_dir_all(base.join(sub))?;
    }
    let input = json!({"type": "USER_INPUT", "step_index": 0, "content": "go"});
    fs::write(
        base.join("logs/transcript_full.jsonl"),
        format!("{input}\n{planner}\n"),
    )?;
    Ok(base)
}

/// CLI mock whose leader and background grandchild both outlive any test unless killed.
pub struct HangingCli {
    pub bin: PathBuf,
    leader_pid_file: PathBuf,
    grandchild_pid_file: PathBuf,
}

impl HangingCli {
    pub fn write(dir: &Path, name: &str) -> TestResult<Self> {
        let leader_pid_file = dir.join(format!("{name}-leader.pid"));
        let grandchild_pid_file = dir.join(format!("{name}-grandchild.pid"));
        let bin = scripts::write_executable(
            dir,
            name,
            &format!(
                r#"#!/bin/sh
echo $$ > "{}"
sleep 60 &
echo $! > "{}"
echo '{{"type":"thread.started","thread_id":"th-hang"}}'
wait
"#,
                leader_pid_file.display(),
                grandchild_pid_file.display()
            ),
        )?;
        Ok(Self {
            bin,
            leader_pid_file,
            grandchild_pid_file,
        })
    }

    /// Wait until the group runs and return `[leader, grandchild]`.
    pub async fn running_pids(&self) -> TestResult<[u32; 2]> {
        wait_for_files(&[&self.leader_pid_file, &self.grandchild_pid_file]).await?;
        let pids = [
            read_pid_file(&self.leader_pid_file)?,
            read_pid_file(&self.grandchild_pid_file)?,
        ];
        assert!(pids.into_iter().all(is_pid_alive));
        Ok(pids)
    }
}

pub async fn assert_all_die(pids: &[u32]) {
    for pid in pids {
        assert!(
            wait_for_pid_death(*pid).await,
            "process {pid} outlived its run"
        );
    }
}

pub fn bearer_header(value: &str) -> (&'static str, &str) {
    (AUTHORIZATION.as_str(), value)
}
