//! Signed per-run capability tokens for Zero-Trust MCP bridge enforcement.

mod write_intent;

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use heterarchy_runner_core::{
    CapabilityScope, DriverEpoch, base64url_decode_nopad, base64url_encode_nopad, constant_time_eq,
    hmac_sha256,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub use self::write_intent::{
    DagWriteIntentContext, HubWriteIntent, HubWriteIntentStatus, RunWriteFenceSummary,
};
pub(crate) use self::write_intent::{
    OrchestrationBeginOutcome, TransitionError, begin_orchestration_write_intent,
    transition_orchestration_write_intent,
};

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
    pub scope: CapabilityScope,
    pub role: String,
    pub read_only_tools: bool,
    pub server_ids: Vec<String>,
    pub tool_acl_digest: String,
    pub exp: u64,
    pub nonce: String,
}

impl McpCapabilityClaims {
    /// Return the bound workspace ID when present.
    #[must_use]
    pub fn workspace_id(&self) -> Option<&str> {
        self.scope.workspace_id()
    }

    /// Return the bound positive fencing epoch when present.
    #[must_use]
    pub const fn driver_epoch(&self) -> Option<DriverEpoch> {
        self.scope.driver_epoch()
    }

    /// Return the canonical write-fence run key (`dag_run_id` when present, else `run_id`).
    #[must_use]
    pub fn run_key(&self) -> &str {
        self.scope.dag_run_id().unwrap_or(&self.run_id)
    }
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
    /// Seed a signer with fresh CSPRNG key material.
    fn default() -> Self {
        let mut secret = [0_u8; 32];
        secret[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        secret[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        Self { secret }
    }
}

impl McpCapabilitySigner {
    /// Issue a signed `v1.<b64url(json)>.<b64url(hmac)>` capability token.
    ///
    /// # Errors
    /// Returns [`serde_json::Error`] if claim serialization fails.
    pub fn issue(&self, claims: &McpCapabilityClaims) -> Result<String, serde_json::Error> {
        let payload = base64url_encode_nopad(&serde_json::to_vec(claims)?);
        let signing_input = format!("v1.{payload}");
        let signature = hmac_sha256(&self.secret, signing_input.as_bytes());
        Ok(format!(
            "{signing_input}.{}",
            base64url_encode_nopad(&signature)
        ))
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

/// Current UNIX wall-clock timestamp in whole seconds.
#[must_use]
pub fn current_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs())
}

pub(crate) fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| i64::try_from(dur.as_millis()).unwrap_or(i64::MAX))
}
