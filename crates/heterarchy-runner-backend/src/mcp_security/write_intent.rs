//! External MCP write-intent records and the loopback client for orchestration's durable ledger.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use heterarchy_runner_core::WriteIntentLedgerWire;
use hyper::StatusCode;
use hyper::body::Bytes;
use hyper::header::AUTHORIZATION;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::loopback_http::send_http_json_post;

const ORCHESTRATION_HTTP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_ORCHESTRATION_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_INTERNAL_TOKEN_BYTES: usize = 4096;

/// Lifecycle state of an external MCP write-intent recorded at the Runner hub boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HubWriteIntentStatus {
    Intended,
    Sent,
    Confirmed,
    Unknown,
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

/// Validated internal-only orchestration write-intent ledger context for a DAG run.
///
/// Never forwarded to child CLI processes and always redacts `internal_token` in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct DagWriteIntentContext {
    pub workspace_id: String,
    pub dag_run_id: String,
    pub orchestration_backend_addr: SocketAddr,
    internal_token: String,
}

impl DagWriteIntentContext {
    /// Construct a validated [`DagWriteIntentContext`] from explicit components.
    ///
    /// # Errors
    /// Returns an error description if any identifier is empty, `orchestration_backend_addr`
    /// is not a non-zero loopback socket address, or `internal_token` is empty,
    /// oversized, padded with whitespace, or contains ASCII control characters.
    pub fn new(
        workspace_id: &str,
        dag_run_id: &str,
        orchestration_backend_addr: SocketAddr,
        internal_token: String,
    ) -> Result<Self, String> {
        let workspace_id = workspace_id.trim().to_owned();
        if workspace_id.is_empty() {
            return Err("write_intent_ledger.workspace_id must be non-empty".to_owned());
        }
        let dag_run_id = dag_run_id.trim().to_owned();
        if dag_run_id.is_empty() {
            return Err("write_intent_ledger.dag_run_id must be non-empty".to_owned());
        }
        if !orchestration_backend_addr.ip().to_canonical().is_loopback()
            || orchestration_backend_addr.port() == 0
        {
            return Err(
                "write_intent_ledger.orchestration_backend_addr must be a non-zero loopback address"
                    .to_owned(),
            );
        }
        if internal_token.is_empty()
            || internal_token != internal_token.trim()
            || internal_token.len() > MAX_INTERNAL_TOKEN_BYTES
            || internal_token.bytes().any(|b| b.is_ascii_control())
        {
            return Err(
                "write_intent_ledger.internal_token must be non-empty, <= 4096 bytes, and free of whitespace padding or control characters"
                    .to_owned(),
            );
        }
        Ok(Self {
            workspace_id,
            dag_run_id,
            orchestration_backend_addr,
            internal_token,
        })
    }

    /// Validate and lower an incoming [`WriteIntentLedgerWire`] envelope against
    /// the admitted run's `dag_run_id`, `workspace_id`, and optional `env_context` address.
    ///
    /// # Errors
    /// Returns an error description if any wire field is invalid or inconsistent.
    pub fn from_wire(
        wire: &WriteIntentLedgerWire,
        expected_dag_run_id: &str,
        expected_workspace_id: &str,
        env_orchestration_addr: Option<SocketAddr>,
    ) -> Result<Self, String> {
        let addr: SocketAddr = wire
            .orchestration_backend_addr
            .trim()
            .parse()
            .map_err(|_| {
                "write_intent_ledger.orchestration_backend_addr must be a valid loopback host:port"
                    .to_owned()
            })?;
        let ctx = Self::new(
            &wire.workspace_id,
            &wire.dag_run_id,
            addr,
            wire.internal_token.clone(),
        )?;
        if ctx.dag_run_id != expected_dag_run_id.trim() {
            return Err(
                "write_intent_ledger.dag_run_id does not match env_context.dag_run_id".to_owned(),
            );
        }
        if ctx.workspace_id != expected_workspace_id.trim() {
            return Err(
                "write_intent_ledger.workspace_id does not match env_context.workspace_id"
                    .to_owned(),
            );
        }
        if let Some(parsed_env) = env_orchestration_addr
            && parsed_env != ctx.orchestration_backend_addr
        {
            return Err(
                "write_intent_ledger.orchestration_backend_addr does not match env_context.orchestration_backend_addr"
                    .to_owned(),
            );
        }
        Ok(ctx)
    }
}

impl fmt::Debug for DagWriteIntentContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DagWriteIntentContext")
            .field("workspace_id", &self.workspace_id)
            .field("dag_run_id", &self.dag_run_id)
            .field(
                "orchestration_backend_addr",
                &self.orchestration_backend_addr,
            )
            .field("internal_token", &"[REDACTED]")
            .finish()
    }
}

/// Outcome of calling orchestration's `/internal/v1/dag-runs/{dag_run_id}/mcp-write-intents/begin`.
#[derive(Debug)]
pub(crate) enum OrchestrationBeginOutcome {
    Accepted,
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
    current_epoch: Option<i64>,
    #[serde(default)]
    duplicate: bool,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

/// Failure to persist a write-intent transition on the Orchestration daemon.
#[derive(Debug, Error)]
pub(crate) enum TransitionError {
    #[error("orchestration write-intent transition returned HTTP {0}")]
    Rejected(StatusCode),
    #[error("{0}")]
    Transport(String),
}

#[derive(Serialize)]
struct TransitionWriteIntentWire<'a> {
    expected_from: HubWriteIntentStatus,
    next_status: HubWriteIntentStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
    updated_at_ms: i64,
}

/// Record a pre-write intent durably on the Orchestration daemon before executing
/// a write-capable MCP call. Fail-closed on rejection or transport errors.
pub(crate) async fn begin_orchestration_write_intent(
    ctx: &DagWriteIntentContext,
    intent: &HubWriteIntent,
) -> OrchestrationBeginOutcome {
    let wire = BeginWriteIntentWire {
        intent_id: &intent.intent_id,
        workspace_id: &ctx.workspace_id,
        driver_epoch: intent.driver_epoch,
        idempotency_key: &intent.idempotency_key,
        server_id: &intent.server_id,
        tool_name: &intent.tool_name,
        created_at_ms: intent.created_at_ms,
    };
    let (status, body) = match send_orchestration_post(ctx, "begin", &wire).await {
        Ok(response) => response,
        Err(err) => return OrchestrationBeginOutcome::TransportError(err),
    };
    let reply = serde_json::from_slice::<BeginWriteIntentWireReply>(&body).ok();
    if status.is_success() {
        let duplicate = reply
            .is_some_and(|reply| reply.duplicate || reply.outcome.as_deref() == Some("DUPLICATE"));
        return if duplicate {
            OrchestrationBeginOutcome::Duplicate
        } else {
            OrchestrationBeginOutcome::Accepted
        };
    }
    let (code, message, current_epoch) = reply.map_or((None, None, None), |reply| {
        (reply.code, reply.message, reply.current_epoch)
    });
    match code.as_deref() {
        Some("MCP_DUPLICATE_WRITE_INTENT") => OrchestrationBeginOutcome::Duplicate,
        Some("STALE_DRIVER_FENCING_EPOCH" | "MCP_STALE_DRIVER_EPOCH") => {
            OrchestrationBeginOutcome::StaleEpoch { current_epoch }
        }
        Some("WRITE_FROZEN" | "MCP_WRITE_FROZEN") => OrchestrationBeginOutcome::WriteFrozen,
        Some("RUN_INDETERMINATE" | "MCP_RUN_INDETERMINATE") => {
            OrchestrationBeginOutcome::RunIndeterminate
        }
        _ => {
            OrchestrationBeginOutcome::TransportError(message.unwrap_or_else(|| {
                format!("orchestration rejected write-intent with HTTP {status}")
            }))
        }
    }
}

/// Advance a persisted write-intent (`Sent`, `Confirmed`, `Unknown`) on the Orchestration daemon.
///
/// # Errors
/// Returns [`TransitionError`] when the daemon rejects the transition, times out, or is
/// unreachable. Never silently succeeds.
pub(crate) async fn transition_orchestration_write_intent(
    ctx: &DagWriteIntentContext,
    intent_id: &str,
    expected_from: HubWriteIntentStatus,
    next_status: HubWriteIntentStatus,
    detail: Option<&str>,
    updated_at_ms: i64,
) -> Result<(), TransitionError> {
    let wire = TransitionWriteIntentWire {
        expected_from,
        next_status,
        detail,
        updated_at_ms,
    };
    let (status, _) = send_orchestration_post(ctx, &format!("{intent_id}/transition"), &wire)
        .await
        .map_err(TransitionError::Transport)?;
    if status.is_success() {
        Ok(())
    } else {
        Err(TransitionError::Rejected(status))
    }
}

async fn send_orchestration_post(
    ctx: &DagWriteIntentContext,
    action: &str,
    wire: &impl Serialize,
) -> Result<(StatusCode, Bytes), String> {
    let addr = ctx.orchestration_backend_addr;
    let path = format!(
        "/internal/v1/dag-runs/{}/mcp-write-intents/{action}",
        ctx.dag_run_id
    );
    let bearer = format!("Bearer {}", ctx.internal_token);
    let response = send_http_json_post(
        addr,
        &addr.to_string(),
        &path,
        &[(AUTHORIZATION.as_str(), &bearer)],
        serde_json::to_vec(wire).map_err(|err| err.to_string())?,
        ORCHESTRATION_HTTP_TIMEOUT,
        MAX_ORCHESTRATION_RESPONSE_BYTES,
    )
    .await
    .map_err(|err| format!("orchestration write-intent RPC failed: {err}"))?;
    Ok((response.status, response.body))
}
