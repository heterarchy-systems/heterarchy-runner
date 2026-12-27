//! Codex `app-server --listen stdio://` JSON-RPC v2 framing, handshake, and quota bootstrap.

mod quota;
mod state;
mod turn;

pub(super) use quota::CodexWarmState;
pub(super) use turn::run_codex_rpc_turn;

use std::time::Duration;

use serde_json::{Map, Value};
use tokio::io::AsyncReadExt as _;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::TurnContext;
use super::process::LiveWarmProcess;
use crate::command::codex_sandbox_mode_str;
use crate::process::{MAX_LINE_BUFFER_BYTES, PipeLineRead, READ_CHUNK_BYTES, append_capped};
use crate::types::{CliErrorCode, MAX_CLI_STDERR_BYTES};

const CODEX_RPC_INIT_TIMEOUT: Duration = Duration::from_secs(15);
const CODEX_QUOTA_READ_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub(super) enum CodexInitError {
    /// Runner itself ended the handshake.
    Stopped(CliErrorCode, &'static str),
    Failed(String),
}

impl CodexInitError {
    const CANCELLED: Self = Self::Stopped(
        CliErrorCode::CliCancelled,
        "codex app-server initialization cancelled",
    );
    const TIMED_OUT: Self = Self::Stopped(
        CliErrorCode::CliTimeout,
        "codex app-server initialization timed out",
    );
}

struct RpcReply {
    body: Map<String, Value>,
    /// Thread announced by the reply itself or by a notification that preceded it.
    thread_id: Option<String>,
}

/// Handshake with a fresh app-server and return the resumed or newly started thread id.
pub(super) async fn initialize_codex_app_server(
    proc: &mut LiveWarmProcess,
    resume_session_id: Option<&str>,
    turn: TurnContext<'_>,
) -> Result<String, CodexInitError> {
    let budget = turn
        .request
        .effective_timeout_ms()
        .map_or(CODEX_RPC_INIT_TIMEOUT, |ms| {
            Duration::from_millis(ms).min(CODEX_RPC_INIT_TIMEOUT)
        });
    let deadline = Instant::now() + budget;
    let cancel = turn.cancel_token;

    let client_info = serde_json::json!({
        "clientInfo": {"name": "heterarchy-runner", "version": env!("CARGO_PKG_VERSION")}
    });
    let reply = call_rpc(proc, "initialize", client_info, deadline, cancel).await?;
    reject_rpc_error("initialize", &reply)?;
    let initialized = serde_json::json!({"jsonrpc": "2.0", "method": "initialized"});
    bounded(deadline, cancel, async {
        write_json_line(proc, &initialized)
            .await
            .map_err(|err| CodexInitError::Failed(format!("codex initialized write failed: {err}")))
    })
    .await?;

    let thread_params = serde_json::json!({
        "model": turn.spec.isolation.model_id,
        "cwd": proc.effective_cwd.to_string_lossy(),
        "sandbox": codex_sandbox_mode_str(turn.request.approval_mode),
        "approvalPolicy": "never",
    });
    if let Some(resume_id) = resume_session_id {
        let mut params = thread_params.clone();
        params["threadId"] = Value::from(resume_id);
        let reply = call_rpc(proc, "thread/resume", params, deadline, cancel).await?;
        if rpc_error_message(&reply.body).is_none()
            && let Some(thread_id) = reply.thread_id
        {
            bootstrap_codex_quota(proc, &thread_id, cancel).await;
            return Ok(thread_id);
        }
    }
    let mut params = thread_params;
    params["ephemeral"] = Value::Bool(false);
    let reply = call_rpc(proc, "thread/start", params, deadline, cancel).await?;
    reject_rpc_error("thread/start", &reply)?;
    let thread_id = reply.thread_id.ok_or_else(|| {
        CodexInitError::Failed("codex thread/start response omitted thread.id".to_owned())
    })?;
    bootstrap_codex_quota(proc, &thread_id, cancel).await;
    Ok(thread_id)
}

/// Ask for the account limits, leaving a slow answer to the first turn.
async fn bootstrap_codex_quota(
    proc: &mut LiveWarmProcess,
    thread_id: &str,
    cancel_token: &CancellationToken,
) {
    let params = serde_json::json!({"threadId": thread_id, "excludeResetCreditDetails": true});
    let deadline = Instant::now() + CODEX_QUOTA_READ_TIMEOUT;
    let _ = bounded(deadline, cancel_token, async {
        let rpc_id = send_rpc(proc, "account/rateLimits/read", params)
            .await
            .map_err(|err| CodexInitError::Failed(err.to_string()))?;
        proc.codex.expect_quota_read(rpc_id);
        let reply = wait_for_rpc_reply(proc, rpc_id).await?;
        proc.codex.fold_quota_read(&reply.body);
        Ok(())
    })
    .await;
}

/// Run one handshake step, its stdin writes included: a child that stops reading must not hold it.
async fn bounded<T>(
    deadline: Instant,
    cancel_token: &CancellationToken,
    step: impl Future<Output = Result<T, CodexInitError>>,
) -> Result<T, CodexInitError> {
    tokio::select! {
        biased;
        () = cancel_token.cancelled() => Err(CodexInitError::CANCELLED),
        () = tokio::time::sleep_until(deadline) => Err(CodexInitError::TIMED_OUT),
        done = step => done,
    }
}

async fn call_rpc(
    proc: &mut LiveWarmProcess,
    method: &str,
    params: Value,
    deadline: Instant,
    cancel_token: &CancellationToken,
) -> Result<RpcReply, CodexInitError> {
    bounded(deadline, cancel_token, async {
        let rpc_id = send_rpc(proc, method, params)
            .await
            .map_err(|err| CodexInitError::Failed(format!("codex {method} write failed: {err}")))?;
        wait_for_rpc_reply(proc, rpc_id).await
    })
    .await
}

fn reject_rpc_error(method: &str, reply: &RpcReply) -> Result<(), CodexInitError> {
    match rpc_error_message(&reply.body) {
        Some(message) => Err(CodexInitError::Failed(format!(
            "codex {method} error: {message}"
        ))),
        None => Ok(()),
    }
}

async fn send_rpc(proc: &mut LiveWarmProcess, method: &str, params: Value) -> std::io::Result<u64> {
    let rpc_id = proc.codex.next_rpc_id();
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": method,
        "params": params,
    });
    write_json_line(proc, &request).await?;
    Ok(rpc_id)
}

async fn write_json_line(proc: &mut LiveWarmProcess, value: &Value) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    proc.write_bytes(&line).await
}

async fn wait_for_rpc_reply(
    proc: &mut LiveWarmProcess,
    expected_id: u64,
) -> Result<RpcReply, CodexInitError> {
    let mut thread_id = None;
    let mut err_chunk = vec![0_u8; READ_CHUNK_BYTES];
    let mut stderr_eof = false;
    loop {
        let line = tokio::select! {
            biased;
            line = proc.stdout_reader.next_line(MAX_LINE_BUFFER_BYTES) => line,
            res = proc.stderr_rx.read(&mut err_chunk), if !stderr_eof => {
                match res {
                    Ok(n @ 1..) => {
                        append_capped(&mut proc.stderr, &err_chunk[..n], MAX_CLI_STDERR_BYTES);
                    }
                    Ok(0) | Err(_) => stderr_eof = true,
                }
                continue;
            }
        };
        let line = match line {
            PipeLineRead::Line(line) => line,
            PipeLineRead::Eof => {
                return Err(CodexInitError::Failed(
                    "codex app-server exited before completing handshake".to_owned(),
                ));
            }
            PipeLineRead::LineTooLong => {
                return Err(CodexInitError::Failed(
                    "codex app-server exceeded line buffer during handshake".to_owned(),
                ));
            }
        };
        let Ok(Value::Object(body)) = serde_json::from_slice::<Value>(&line) else {
            continue;
        };
        thread_id = announced_thread_id(&body).or(thread_id);
        if decline_server_request(proc, &body).await {
            continue;
        }
        if let Some(method) = body.get("method").and_then(Value::as_str) {
            let params = body.get("params").unwrap_or(&Value::Null);
            proc.codex.fold_account_notification(method, params);
        }
        if body.get("id").and_then(Value::as_u64) == Some(expected_id) {
            return Ok(RpcReply { body, thread_id });
        }
    }
}

/// Refuse a server-to-client request, which a headless Runner cannot answer; returns whether
/// `message` was one.
async fn decline_server_request(proc: &mut LiveWarmProcess, message: &Map<String, Value>) -> bool {
    let Some(request_id) = message.get("id") else {
        return false;
    };
    if !message.get("method").is_some_and(Value::is_string) {
        return false;
    }
    let refusal = serde_json::json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": -32601_i64,
            "message": "headless heterarchy-runner does not support interactive prompts"
        }
    });
    let _ = write_json_line(proc, &refusal).await;
    true
}

fn rpc_error_message(message: &Map<String, Value>) -> Option<&str> {
    let error = message.get("error")?;
    error
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| error.as_str())
}

fn announced_thread_id(message: &Map<String, Value>) -> Option<String> {
    ["result", "params"]
        .iter()
        .filter_map(|container| message.get(*container))
        .find_map(|inner| {
            inner
                .pointer("/thread/id")
                .or_else(|| inner.get("threadId"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
}
