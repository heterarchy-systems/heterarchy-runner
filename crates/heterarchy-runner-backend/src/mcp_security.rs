//! Signed per-request capability tokens and loopback orchestration write-intent
//! ledger client for Zero-Trust MCP bridge enforcement.

use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use heterarchy_runner_core::{
    base64url_decode_nopad, base64url_encode_nopad, constant_time_eq, hmac_sha256,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

const ORCHESTRATION_HTTP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_ORCHESTRATION_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_BEARER_FILE_BYTES: usize = 4096;

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Bounded HTTP/1.1 JSON POST response returned by [`send_http_json_post`].
pub(crate) struct HttpJsonResponse {
    pub status: StatusCode,
    pub content_type: Option<String>,
    pub body: Bytes,
}

/// Errors produced when verifying a presented capability bearer token.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum McpCapError {
    #[error("malformed MCP capability token")]
    Malformed,
    #[error("MCP capability token signature mismatch")]
    BadSignature,
    #[error("MCP capability token has expired")]
    Expired,
}

/// Signed claims scoped to one admitted CLI run and its allowed MCP server/ACL snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpCapabilityClaims {
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dag_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    pub role: String,
    pub read_only_tools: bool,
    pub driver_epoch: i64,
    pub server_ids: Vec<String>,
    pub tool_acl_digest: String,
    pub exp: u64,
    pub nonce: String,
}

/// Per-daemon HMAC-SHA256 signer/verifier for capability bearer tokens.
pub struct McpCapabilitySigner {
    secret: [u8; 32],
}

impl fmt::Debug for McpCapabilitySigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpCapabilitySigner")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl Default for McpCapabilitySigner {
    fn default() -> Self {
        Self::new()
    }
}

impl McpCapabilitySigner {
    /// Construct a signer seeded with 256 bits of fresh CSPRNG key material.
    #[must_use]
    pub fn new() -> Self {
        let mut secret = [0_u8; 32];
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        secret[..16].copy_from_slice(a.as_bytes());
        secret[16..].copy_from_slice(b.as_bytes());
        Self { secret }
    }

    /// Issue a signed `v1.<b64url(json)>.<b64url(hmac)>` capability token.
    ///
    /// # Errors
    /// Returns [`serde_json::Error`] if claim serialization fails.
    pub fn issue(&self, claims: &McpCapabilityClaims) -> Result<String, serde_json::Error> {
        let payload = serde_json::to_vec(claims)?;
        let encoded_payload = base64url_encode_nopad(&payload);
        let signing_input = format!("v1.{encoded_payload}");
        let sig = hmac_sha256(&self.secret, signing_input.as_bytes());
        let encoded_sig = base64url_encode_nopad(&sig);
        Ok(format!("{signing_input}.{encoded_sig}"))
    }

    /// Verify token syntax, HMAC signature in constant time, and expiration.
    ///
    /// # Errors
    /// Returns [`McpCapError`] on syntax errors, signature mismatch, or expiration.
    pub fn verify(
        &self,
        token: &str,
        now_epoch_sec: u64,
    ) -> Result<McpCapabilityClaims, McpCapError> {
        let mut parts = token.split('.');
        let (Some(version), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(McpCapError::Malformed);
        };
        if version != "v1" || payload_b64.is_empty() || sig_b64.is_empty() {
            return Err(McpCapError::Malformed);
        }
        let presented_sig = base64url_decode_nopad(sig_b64).ok_or(McpCapError::Malformed)?;
        if presented_sig.len() != 32 {
            return Err(McpCapError::BadSignature);
        }
        let signing_input = format!("v1.{payload_b64}");
        let expected_sig = hmac_sha256(&self.secret, signing_input.as_bytes());
        if !constant_time_eq(&expected_sig, &presented_sig) {
            return Err(McpCapError::BadSignature);
        }
        let payload_bytes = base64url_decode_nopad(payload_b64).ok_or(McpCapError::Malformed)?;
        let claims: McpCapabilityClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| McpCapError::Malformed)?;
        if claims.exp < now_epoch_sec {
            return Err(McpCapError::Expired);
        }
        Ok(claims)
    }
}

/// Lifecycle state of an external MCP write-intent recorded at the Runner hub boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HubWriteIntentStatus {
    Intended,
    Sent,
    Confirmed,
    Unknown,
    Reconciled,
}

impl HubWriteIntentStatus {
    /// Whether this intent represents an unresolved external side effect.
    #[must_use]
    pub const fn is_unresolved(self) -> bool {
        matches!(self, Self::Sent | Self::Unknown)
    }
}

/// Hub-tracked external write-intent audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubWriteIntent {
    pub intent_id: String,
    pub run_id: String,
    pub driver_epoch: i64,
    pub idempotency_key: String,
    pub server_id: String,
    pub tool_name: String,
    pub status: HubWriteIntentStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Fence and unresolved-write summary returned by write-freeze and inspection routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunWriteFenceSummary {
    pub run_id: String,
    pub frozen: bool,
    pub indeterminate: bool,
    pub highest_epoch: i64,
    pub unresolved_intents: usize,
}

/// Optional orchestration write-intent ledger wiring captured from `RunEnvContext`.
#[derive(Clone, Default)]
pub struct RunWriteContext {
    pub workspace_id: Option<String>,
    pub dag_run_id: Option<String>,
    pub orchestration_backend_addr: Option<SocketAddr>,
    pub bearer_file: Option<String>,
}

impl fmt::Debug for RunWriteContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RunWriteContext")
            .field("workspace_id", &self.workspace_id)
            .field("dag_run_id", &self.dag_run_id)
            .field(
                "orchestration_backend_addr",
                &self.orchestration_backend_addr,
            )
            .field(
                "bearer_file",
                &self.bearer_file.as_ref().map(|_| "[REDACTED_PATH]"),
            )
            .finish()
    }
}

/// Outcome of calling orchestration's `/internal/v1/dag-runs/{dag_run_id}/mcp-write-intents/begin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrchestrationBeginOutcome {
    Accepted { intent_id: String },
    Duplicate,
    StaleEpoch { current_epoch: Option<i64> },
    WriteFrozen,
    RunIndeterminate,
    TransportError(String),
}

#[derive(Serialize)]
struct BeginWriteIntentWire<'a> {
    intent_id: &'a str,
    workspace_id: &'a str,
    driver_epoch: i64,
    idempotency_key: &'a str,
    server_id: &'a str,
    tool_name: &'a str,
    created_at_ms: i64,
}

#[derive(Deserialize)]
struct BeginWriteIntentWireReply {
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    intent_id: Option<String>,
    #[serde(default)]
    current_epoch: Option<i64>,
    #[serde(default)]
    duplicate: bool,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Serialize)]
struct TransitionWriteIntentWire<'a> {
    expected_from: HubWriteIntentStatus,
    next_status: HubWriteIntentStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
    updated_at_ms: i64,
}

/// Current UNIX wall-clock timestamp in whole seconds.
#[must_use]
pub fn current_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs())
}

/// Current UNIX wall-clock timestamp in milliseconds.
#[must_use]
pub fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| i64::try_from(dur.as_millis()).unwrap_or(i64::MAX))
}

/// Record a pre-write intent durably on the Orchestration daemon before executing
/// a write-capable MCP call. Fail-closed on rejection or transport errors.
pub async fn begin_orchestration_write_intent(
    ctx: &RunWriteContext,
    intent_id: &str,
    driver_epoch: i64,
    idempotency_key: &str,
    server_id: &str,
    tool_name: &str,
    created_at_ms: i64,
) -> OrchestrationBeginOutcome {
    let (Some(addr), Some(bearer_path), Some(dag_run_id), Some(workspace_id)) = (
        ctx.orchestration_backend_addr,
        ctx.bearer_file.as_deref(),
        ctx.dag_run_id.as_deref(),
        ctx.workspace_id.as_deref(),
    ) else {
        return OrchestrationBeginOutcome::TransportError(
            "incomplete orchestration write-intent context".to_owned(),
        );
    };

    let bearer = match read_bearer_token_on_demand(Path::new(bearer_path)) {
        Ok(tok) => tok,
        Err(err) => return OrchestrationBeginOutcome::TransportError(err),
    };
    let path = format!("/internal/v1/dag-runs/{dag_run_id}/mcp-write-intents/begin");
    let body = match serde_json::to_vec(&BeginWriteIntentWire {
        intent_id,
        workspace_id,
        driver_epoch,
        idempotency_key,
        server_id,
        tool_name,
        created_at_ms,
    }) {
        Ok(bytes) => bytes,
        Err(err) => return OrchestrationBeginOutcome::TransportError(err.to_string()),
    };

    let (status, resp_bytes) = match send_orchestration_post(addr, &path, &bearer, body).await {
        Ok(res) => res,
        Err(err) => return OrchestrationBeginOutcome::TransportError(err),
    };

    let parsed = serde_json::from_slice::<BeginWriteIntentWireReply>(&resp_bytes).ok();
    if status.is_success() {
        if let Some(reply) = parsed {
            if reply.duplicate || reply.outcome.as_deref() == Some("DUPLICATE") {
                return OrchestrationBeginOutcome::Duplicate;
            }
            return OrchestrationBeginOutcome::Accepted {
                intent_id: reply.intent_id.unwrap_or_else(|| intent_id.to_owned()),
            };
        }
        return OrchestrationBeginOutcome::Accepted {
            intent_id: intent_id.to_owned(),
        };
    }

    match parsed.as_ref().and_then(|r| r.code.as_deref()) {
        Some("MCP_DUPLICATE_WRITE_INTENT") => OrchestrationBeginOutcome::Duplicate,
        Some("STALE_DRIVER_FENCING_EPOCH" | "MCP_STALE_DRIVER_EPOCH") => {
            OrchestrationBeginOutcome::StaleEpoch {
                current_epoch: parsed.and_then(|r| r.current_epoch),
            }
        }
        Some("WRITE_FROZEN" | "MCP_WRITE_FROZEN") => OrchestrationBeginOutcome::WriteFrozen,
        Some("RUN_INDETERMINATE" | "MCP_RUN_INDETERMINATE") => {
            OrchestrationBeginOutcome::RunIndeterminate
        }
        _ => {
            let msg = parsed.and_then(|r| r.message).unwrap_or_else(|| {
                format!("orchestration rejected write-intent with HTTP {status}")
            });
            OrchestrationBeginOutcome::TransportError(msg)
        }
    }
}

/// Best-effort durability update advancing a persisted write-intent (`Sent`, `Confirmed`, `Unknown`).
///
/// # Errors
/// Returns an error string when `bearer_file` is invalid/unreadable, `orchestration_backend_addr`
/// is non-loopback, serialization fails, or the orchestration daemon returns HTTP failure/timeout.
pub async fn transition_orchestration_write_intent(
    ctx: &RunWriteContext,
    intent_id: &str,
    expected_from: HubWriteIntentStatus,
    next_status: HubWriteIntentStatus,
    detail: Option<&str>,
    updated_at_ms: i64,
) -> Result<(), String> {
    let (Some(addr), Some(bearer_path), Some(dag_run_id)) = (
        ctx.orchestration_backend_addr,
        ctx.bearer_file.as_deref(),
        ctx.dag_run_id.as_deref(),
    ) else {
        return Ok(());
    };
    let bearer = read_bearer_token_on_demand(Path::new(bearer_path))?;
    let path =
        format!("/internal/v1/dag-runs/{dag_run_id}/mcp-write-intents/{intent_id}/transition");
    let body = serde_json::to_vec(&TransitionWriteIntentWire {
        expected_from,
        next_status,
        detail,
        updated_at_ms,
    })
    .map_err(|err| err.to_string())?;
    let (status, _) = send_orchestration_post(addr, &path, &bearer, body).await?;
    if !status.is_success() {
        return Err(format!(
            "orchestration write-intent transition returned HTTP {status}"
        ));
    }
    Ok(())
}

fn read_bearer_token_on_demand(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("failed inspecting bearer_file: {err}"))?;
    if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > MAX_BEARER_FILE_BYTES as u64 {
        return Err("bearer_file is invalid or oversized".to_owned());
    }
    let raw =
        fs::read_to_string(path).map_err(|err| format!("failed reading bearer_file: {err}"))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err("bearer_file contains empty or control-character token".to_owned());
    }
    Ok(trimmed.to_owned())
}

async fn send_orchestration_post(
    addr: SocketAddr,
    path: &str,
    bearer: &str,
    body: Vec<u8>,
) -> Result<(StatusCode, Bytes), String> {
    let auth_header = format!("Bearer {bearer}");
    let host_header = addr.to_string();
    let resp = send_http_json_post(
        addr,
        &host_header,
        path,
        &[(AUTHORIZATION.as_str(), auth_header.as_str())],
        body,
        ORCHESTRATION_HTTP_TIMEOUT,
        MAX_ORCHESTRATION_RESPONSE_BYTES,
    )
    .await
    .map_err(|err| {
        if err == "HTTP POST timed out" {
            "orchestration write-intent RPC timed out".to_owned()
        } else {
            err
        }
    })?;
    Ok((resp.status, resp.body))
}

/// Execute a bounded loopback HTTP/1.1 JSON POST while aborting the spawned
/// Hyper connection task automatically on drop, error, or timeout.
pub(crate) async fn send_http_json_post(
    addr: SocketAddr,
    host_header: &str,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<HttpJsonResponse, String> {
    if !addr.ip().to_canonical().is_loopback() || addr.port() == 0 {
        return Err("target HTTP address must be non-zero loopback".to_owned());
    }
    let len = body.len();
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(path_and_query)
        .header(HOST, host_header)
        .header(CONNECTION, "close")
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, len);
    for &(name, value) in extra_headers {
        builder = builder.header(name, value);
    }
    let req = builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|err| err.to_string())?;

    tokio::time::timeout(timeout, async move {
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|err| err.to_string())?;
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .handshake::<_, Full<Bytes>>(TokioIo::new(stream))
            .await
            .map_err(|err| err.to_string())?;
        let _conn_guard = AbortOnDrop(tokio::spawn(conn));
        let resp = sender
            .send_request(req)
            .await
            .map_err(|err| err.to_string())?;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|val| val.to_str().ok())
            .map(str::to_owned);
        let bytes = Limited::new(resp.into_body(), max_response_bytes)
            .collect()
            .await
            .map_err(|err| err.to_string())?
            .to_bytes();
        Ok(HttpJsonResponse {
            status,
            content_type,
            body: bytes,
        })
    })
    .await
    .map_err(|_| "HTTP POST timed out".to_owned())?
}
