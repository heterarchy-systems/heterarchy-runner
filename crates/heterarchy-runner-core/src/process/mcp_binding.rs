//! MCP launch binding and the per-turn bridge authorization handshake.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use tokio::sync::{mpsc, oneshot};

use super::LaunchError;
use crate::types::{CapabilityScope, MountedMcpReceiptItem, MountedMcpServer};

/// Correlated MCP launch mount and bridge-authorization binding.
#[derive(Clone, Default)]
pub enum McpLaunchBinding {
    #[default]
    Unmounted,
    DirectHttpsOnly {
        servers: Vec<MountedMcpServer>,
        receipt_items: Vec<MountedMcpReceiptItem>,
    },
    Bridged {
        servers: Vec<MountedMcpServer>,
        receipt_items: Vec<MountedMcpReceiptItem>,
        bridge_token: String,
        session_handle_id: String,
        turn_authorization: Box<McpTurnAuthorizationContext>,
        /// Unbounded so the guard can close a turn from `Drop`; each run sends at most two events
        /// per spawned or reused child, and admission bounds the runs.
        turn_authorization_tx: mpsc::UnboundedSender<McpTurnAuthorizationEvent>,
    },
}

impl McpLaunchBinding {
    /// Return all mounted MCP servers for CLI argv/config synthesis.
    #[must_use]
    pub fn mounted_servers(&self) -> &[MountedMcpServer] {
        match self {
            Self::Unmounted => &[],
            Self::DirectHttpsOnly { servers, .. } | Self::Bridged { servers, .. } => servers,
        }
    }

    /// Return the mounted MCP receipt snapshot emitted on `CliRunStartedEvent`.
    #[must_use]
    pub fn receipt_items(&self) -> &[MountedMcpReceiptItem] {
        match self {
            Self::Unmounted => &[],
            Self::DirectHttpsOnly { receipt_items, .. } | Self::Bridged { receipt_items, .. } => {
                receipt_items
            }
        }
    }

    /// Return the bearer capability token when bridge auth is active.
    #[must_use]
    pub fn bridge_token(&self) -> Option<&str> {
        match self {
            Self::Bridged { bridge_token, .. } => Some(bridge_token.as_str()),
            Self::Unmounted | Self::DirectHttpsOnly { .. } => None,
        }
    }

    /// Return the per-turn authorization context when bridge auth is active.
    #[must_use]
    pub fn turn_authorization(&self) -> Option<&McpTurnAuthorizationContext> {
        match self {
            Self::Bridged {
                turn_authorization, ..
            } => Some(turn_authorization.as_ref()),
            Self::Unmounted | Self::DirectHttpsOnly { .. } => None,
        }
    }
}

impl std::fmt::Debug for McpLaunchBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unmounted => formatter.write_str("McpLaunchBinding::Unmounted"),
            Self::DirectHttpsOnly {
                servers,
                receipt_items,
            } => formatter
                .debug_struct("DirectHttpsOnly")
                .field("servers", servers)
                .field("receipt_items", receipt_items)
                .finish(),
            Self::Bridged {
                servers,
                receipt_items,
                ..
            } => formatter
                .debug_struct("Bridged")
                .field("servers", servers)
                .field("receipt_items", receipt_items)
                .field("bridge_token", &"[REDACTED]")
                .field("session_handle_id", &"[REDACTED]")
                .finish(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct McpTurnAuthorizationContext {
    pub run_id: String,
    pub scope: CapabilityScope,
    pub role: String,
    pub read_only_tools: bool,
    pub server_ids: Vec<String>,
    pub tool_acl_digest: String,
    pub server_config_fingerprints: Vec<(String, String)>,
    pub expires_at_epoch_sec: u64,
    pub nonce: String,
}

pub enum McpTurnAuthorizationEvent {
    Begin {
        session_handle_id: String,
        context: Box<McpTurnAuthorizationContext>,
        activation: Arc<McpTurnActivationState>,
        ack: oneshot::Sender<bool>,
    },
    End {
        session_handle_id: String,
        generation: u64,
    },
}

static NEXT_MCP_TURN_GENERATION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub struct McpTurnActivationState {
    generation: u64,
    state: AtomicU8,
}

const MCP_TURN_PENDING: u8 = 0;
const MCP_TURN_ACTIVE: u8 = 1;
const MCP_TURN_CLOSED: u8 = 2;

impl McpTurnActivationState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            generation: NEXT_MCP_TURN_GENERATION.fetch_add(1, Ordering::Relaxed),
            state: AtomicU8::new(MCP_TURN_PENDING),
        }
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.state.load(Ordering::Acquire) == MCP_TURN_ACTIVE
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.load(Ordering::Acquire) == MCP_TURN_CLOSED
    }

    pub fn activate(&self) -> bool {
        self.state
            .compare_exchange(
                MCP_TURN_PENDING,
                MCP_TURN_ACTIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub fn close(&self) {
        self.state.store(MCP_TURN_CLOSED, Ordering::Release);
    }
}

impl Default for McpTurnActivationState {
    fn default() -> Self {
        Self::new()
    }
}

/// Closes the turn's bridge authorization on every exit path, including an aborted `Begin` wait.
pub(crate) struct McpTurnActivationGuard {
    activation: Arc<McpTurnActivationState>,
    session_handle_id: String,
    sender: mpsc::UnboundedSender<McpTurnAuthorizationEvent>,
}

impl Drop for McpTurnActivationGuard {
    fn drop(&mut self) {
        self.activation.close();
        let _ = self.sender.send(McpTurnAuthorizationEvent::End {
            session_handle_id: std::mem::take(&mut self.session_handle_id),
            generation: self.activation.generation(),
        });
    }
}

pub(crate) async fn begin_mcp_turn_authorization(
    binding: &McpLaunchBinding,
    session_handle_override: Option<&str>,
) -> Result<Option<McpTurnActivationGuard>, LaunchError> {
    let McpLaunchBinding::Bridged {
        session_handle_id,
        turn_authorization,
        turn_authorization_tx,
        ..
    } = binding
    else {
        return Ok(None);
    };
    let session_handle_id = session_handle_override.unwrap_or(session_handle_id);
    if session_handle_id.is_empty() {
        return Err(LaunchError::failed("MCP session handle is empty"));
    }
    let guard = McpTurnActivationGuard {
        activation: Arc::new(McpTurnActivationState::new()),
        session_handle_id: session_handle_id.to_owned(),
        sender: turn_authorization_tx.clone(),
    };
    let (ack_tx, ack_rx) = oneshot::channel();
    guard
        .sender
        .send(McpTurnAuthorizationEvent::Begin {
            session_handle_id: session_handle_id.to_owned(),
            context: turn_authorization.clone(),
            activation: Arc::clone(&guard.activation),
            ack: ack_tx,
        })
        .map_err(|_| LaunchError::failed("MCP turn authorization receiver is unavailable"))?;
    if !ack_rx.await.unwrap_or(false) || !guard.activation.activate() {
        return Err(LaunchError::failed("MCP turn authorization was rejected"));
    }
    Ok(Some(guard))
}
