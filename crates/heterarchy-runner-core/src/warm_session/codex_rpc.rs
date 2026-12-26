//! Codex `app-server --listen stdio://` JSON-RPC v2 handshake, quota bootstrap,
//! and multi-turn driver orchestration.

mod state;
mod turn;

pub(super) use turn::run_codex_rpc_turn;

use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value};
use tokio::io::AsyncReadExt as _;
use tokio_util::sync::CancellationToken;

use self::state::{
    account_rate_limits_update, merge_codex_quota_update, notification_quota_update,
};
use super::LiveWarmProcess;
use crate::command::codex_sandbox_mode_str;
use crate::discovery::epoch_ms;
use crate::process::{MAX_LINE_BUFFER_BYTES, PipeLineRead, READ_CHUNK_BYTES};
use crate::types::{ApprovalMode, CodexQuotaUpdate};

const CODEX_RPC_INIT_TIMEOUT: Duration = Duration::from_secs(15);
const CODEX_QUOTA_READ_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub(super) enum CodexInitError {
    Cancelled,
    TimedOut,
    Failed(String),
}

pub(super) async fn initialize_codex_app_server(
    proc: &mut LiveWarmProcess,
    model_id: &str,
    cwd: &Path,
    approval_mode: ApprovalMode,
    resume_session_id: Option<&str>,
    timeout_ms: Option<u64>,
    cancel_token: &CancellationToken,
) -> Result<String, CodexInitError> {
    let budget = timeout_ms.map_or(CODEX_RPC_INIT_TIMEOUT, |ms| {
        Duration::from_millis(ms).min(CODEX_RPC_INIT_TIMEOUT)
    });
    let deadline = tokio::time::Instant::now() + budget;

    let init_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1_u64,
        "method": "initialize",
        "params": {
            "clientInfo": {
                "name": "heterarchy-runner",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    });
    proc.write_json_line(&init_req)
        .await
        .map_err(|err| CodexInitError::Failed(format!("codex initialize write failed: {err}")))?;
    let init_resp = wait_for_rpc_response(proc, 1, deadline, cancel_token).await?;
    if let Some(err_msg) = extract_rpc_error_message(&init_resp) {
        return Err(CodexInitError::Failed(format!(
            "codex initialize error: {err_msg}"
        )));
    }

    let initialized_notif = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "initialized"
    });
    proc.write_json_line(&initialized_notif)
        .await
        .map_err(|err| CodexInitError::Failed(format!("codex initialized write failed: {err}")))?;

    if let Some(codex) = proc.codex_state_mut() {
        codex.next_rpc_id = 3;
    }
    let cwd_str = cwd.to_string_lossy();
    let sandbox = codex_sandbox_mode_str(approval_mode);
    if let Some(resume_id) = resume_session_id {
        let resume_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2_u64,
            "method": "thread/resume",
            "params": {
                "threadId": resume_id,
                "model": model_id,
                "cwd": cwd_str.as_ref(),
                "sandbox": sandbox,
                "approvalPolicy": "never"
            }
        });
        proc.write_json_line(&resume_req).await.map_err(|err| {
            CodexInitError::Failed(format!("codex thread/resume write failed: {err}"))
        })?;
        let resume_resp = wait_for_rpc_response(proc, 2, deadline, cancel_token).await?;
        if extract_rpc_error_message(&resume_resp).is_none()
            && let Some(thread_id) = extract_thread_id(&resume_resp)
        {
            bootstrap_codex_quota(proc, &thread_id, cancel_token).await;
            return Ok(thread_id);
        }
        // Fall back to starting a fresh thread if the persisted thread no longer exists.
        let start_id = proc.codex_state_mut().map_or(3, |codex| {
            let id = codex.next_rpc_id;
            codex.next_rpc_id += 1;
            id
        });
        return start_codex_thread(
            proc,
            start_id,
            model_id,
            cwd_str.as_ref(),
            sandbox,
            deadline,
            cancel_token,
        )
        .await;
    }

    let thread_id = start_codex_thread(
        proc,
        2,
        model_id,
        cwd_str.as_ref(),
        sandbox,
        deadline,
        cancel_token,
    )
    .await?;
    bootstrap_codex_quota(proc, &thread_id, cancel_token).await;
    Ok(thread_id)
}

async fn bootstrap_codex_quota(
    proc: &mut LiveWarmProcess,
    thread_id: &str,
    cancel_token: &CancellationToken,
) {
    if let Some(update) = read_codex_account_rate_limits(proc, thread_id, cancel_token).await
        && let Some(codex) = proc.codex_state_mut()
    {
        merge_codex_quota_update(&mut codex.quota_update, update);
    }
}

async fn start_codex_thread(
    proc: &mut LiveWarmProcess,
    rpc_id: u64,
    model_id: &str,
    cwd_str: &str,
    sandbox: &str,
    deadline: tokio::time::Instant,
    cancel_token: &CancellationToken,
) -> Result<String, CodexInitError> {
    let start_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "thread/start",
        "params": {
            "model": model_id,
            "cwd": cwd_str,
            "sandbox": sandbox,
            "approvalPolicy": "never",
            "ephemeral": false
        }
    });
    proc.write_json_line(&start_req)
        .await
        .map_err(|err| CodexInitError::Failed(format!("codex thread/start write failed: {err}")))?;
    let resp = wait_for_rpc_response(proc, rpc_id, deadline, cancel_token).await?;
    if let Some(err_msg) = extract_rpc_error_message(&resp) {
        return Err(CodexInitError::Failed(format!(
            "codex thread/start error: {err_msg}"
        )));
    }
    extract_thread_id(&resp).ok_or_else(|| {
        CodexInitError::Failed("codex thread/start response omitted thread.id".to_owned())
    })
}

async fn read_codex_account_rate_limits(
    proc: &mut LiveWarmProcess,
    thread_id: &str,
    cancel_token: &CancellationToken,
) -> Option<CodexQuotaUpdate> {
    let (rpc_id, notification_revision) = {
        let codex = proc.codex_state_mut()?;
        let rpc_id = codex.next_rpc_id;
        codex.next_rpc_id = codex.next_rpc_id.saturating_add(1);
        (rpc_id, codex.quota_notification_revision)
    };
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "account/rateLimits/read",
        "params": {
            "threadId": thread_id,
            "excludeResetCreditDetails": true
        }
    });
    proc.write_json_line(&request).await.ok()?;
    let deadline = tokio::time::Instant::now() + CODEX_QUOTA_READ_TIMEOUT;
    match wait_for_rpc_response(proc, rpc_id, deadline, cancel_token).await {
        Ok(response)
            if proc
                .codex_state_mut()
                .is_some_and(|c| c.quota_notification_revision == notification_revision) =>
        {
            account_rate_limits_update(&response)
        }
        Err(CodexInitError::TimedOut) => {
            if let Some(codex) = proc.codex_state_mut() {
                codex.pending_quota_read = Some(super::PendingCodexQuotaRead {
                    rpc_id,
                    notification_revision,
                });
            }
            None
        }
        Ok(_) | Err(CodexInitError::Cancelled | CodexInitError::Failed(_)) => None,
    }
}

async fn wait_for_rpc_response(
    proc: &mut LiveWarmProcess,
    expected_id: u64,
    deadline: tokio::time::Instant,
    cancel_token: &CancellationToken,
) -> Result<Map<String, Value>, CodexInitError> {
    let mut observed_thread_id: Option<String> = None;
    let mut err_chunk = vec![0_u8; READ_CHUNK_BYTES];
    let mut stderr_eof = false;
    loop {
        tokio::select! {
            biased;
            () = cancel_token.cancelled() => return Err(CodexInitError::Cancelled),
            () = tokio::time::sleep_until(deadline) => return Err(CodexInitError::TimedOut),
            line = proc.stdout_reader.next_line(MAX_LINE_BUFFER_BYTES) => {
                match line {
                    PipeLineRead::Line(bytes) => {
                        let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&bytes) else {
                            continue;
                        };
                        if let Some(tid) = extract_thread_id(&obj) {
                            observed_thread_id = Some(tid);
                        }
                        if let Some(method) = obj.get("method").and_then(Value::as_str) {
                            let empty = Map::new();
                            let params = obj
                                .get("params")
                                .and_then(Value::as_object)
                                .unwrap_or(&empty);
                            match method {
                                "account/rateLimits/updated" => {
                                    if let Some(codex) = proc.codex_state_mut() {
                                        codex.quota_notification_revision =
                                            codex.quota_notification_revision.saturating_add(1);
                                        if let Some(update) = notification_quota_update(params) {
                                            merge_codex_quota_update(
                                                &mut codex.quota_update,
                                                update,
                                            );
                                        }
                                    }
                                }
                                "account/updated" => {
                                    if let Some(codex) = proc.codex_state_mut() {
                                        codex.quota_notification_revision =
                                            codex.quota_notification_revision.saturating_add(1);
                                        merge_codex_quota_update(
                                            &mut codex.quota_update,
                                            CodexQuotaUpdate {
                                                clear_previous: true,
                                                observed_at_ms: epoch_ms(),
                                                ..CodexQuotaUpdate::default()
                                            },
                                        );
                                    }
                                }
                                _ => {}
                            }
                        }
                        if is_server_request(&obj) {
                            let _ = decline_server_request(proc, &obj).await;
                            continue;
                        }
                        if obj.get("id").and_then(Value::as_u64) == Some(expected_id) {
                            let mut response = obj;
                            if extract_thread_id(&response).is_none()
                                && let Some(tid) = observed_thread_id
                            {
                                response.insert(
                                    "fallback_thread_id".to_owned(),
                                    Value::String(tid),
                                );
                            }
                            return Ok(response);
                        }
                    }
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
                }
            }
            res = proc.stderr_rx.read(&mut err_chunk), if !stderr_eof => {
                if !matches!(res, Ok(n) if n > 0) {
                    stderr_eof = true;
                }
            }
        }
    }
}

fn is_server_request(obj: &Map<String, Value>) -> bool {
    obj.contains_key("id") && obj.get("method").and_then(Value::as_str).is_some()
}

async fn decline_server_request(
    proc: &mut LiveWarmProcess,
    obj: &Map<String, Value>,
) -> std::io::Result<()> {
    let Some(req_id) = obj.get("id") else {
        return Ok(());
    };
    let reply = serde_json::json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": -32601_i64,
            "message": "headless heterarchy-runner does not support interactive prompts"
        }
    });
    proc.write_json_line(&reply).await
}

fn extract_rpc_error_message(obj: &Map<String, Value>) -> Option<String> {
    let err = obj.get("error")?;
    if let Some(msg) = err
        .as_object()
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
    {
        return Some(msg.to_owned());
    }
    err.as_str().map(str::to_owned)
}

fn extract_nested_thread_id<'a>(obj: &'a Map<String, Value>, container: &str) -> Option<&'a str> {
    let inner = obj.get(container)?.as_object()?;
    inner
        .get("thread")
        .and_then(Value::as_object)
        .and_then(|t| t.get("id"))
        .and_then(Value::as_str)
        .or_else(|| inner.get("threadId").and_then(Value::as_str))
}

fn extract_thread_id(obj: &Map<String, Value>) -> Option<String> {
    extract_nested_thread_id(obj, "result")
        .or_else(|| extract_nested_thread_id(obj, "params"))
        .or_else(|| obj.get("fallback_thread_id").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
