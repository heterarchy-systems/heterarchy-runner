//! Local pre-warmed stdio MCP server supervision and loopback Streamable HTTP
//! JSON-RPC multiplexing hub (`R2`).
//!
//! Each enabled `stdio` [`McpServerRegistration`] is spawned at most once in an
//! isolated OS process group (`pgid == pid`), initialized once via the MCP
//! `initialize` -> `notifications/initialized` handshake, tracked in
//! `active_processes.json`, and multiplexed across concurrent `codex`, `claude`,
//! and `agy` runs behind a per-instance 256-bit capability bearer token.

mod acl;
mod dispatch;
mod probe;
mod stdio_child;
mod stdio_slot;
mod streamable_http;
mod telemetry;
mod write_fence;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;

use heterarchy_runner_core::{
    CliConfig, McpServerRegistration, McpTransportConfig, McpTurnActivationState,
    McpTurnAuthorizationContext, ProcessLedgerSink, compute_mcp_tool_acl_digest,
};
use serde_json::Value;
use thiserror::Error;
use tokio::task::JoinSet;

pub(crate) use self::acl::called_tool_name;
pub use self::dispatch::ActiveMcpCall;
pub(crate) use self::probe::unhealthy_probe;
use self::stdio_slot::{PrewarmedStdioSlot, SlotCall, StdioSlotState, TurnGuard};
use self::telemetry::RunMcpTelemetryState;
pub use self::write_fence::{DriverEpochRegistrationError, FreezeWritesCommand};
use self::write_fence::{RunContextStore, RunFenceStore};
use crate::mcp_security::{
    McpCapError, McpCapabilityClaims, McpCapabilitySigner, current_epoch_sec,
};
use crate::sync::lock_or_recover;

const MAX_MCP_LINE_BYTES: usize = 2 * 1024 * 1024;
const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const ZERO_TOOLS_PROBE_DETAIL: &str =
    "MCP server initialized but exposed 0 tools (check whether the target app/service is running)";
const ZERO_TOOLS_RECEIPT_ERROR: &str =
    "MCP server returned 0 tools (target app/backend may not be running)";

fn format_current_epoch_suffix(current: Option<i64>) -> String {
    current.map_or_else(String::new, |epoch| format!(" (current {epoch})"))
}

/// Result returned by [`RunnerMcpHub::forward_active_json_rpc`].
#[derive(Debug, Clone)]
pub enum McpBridgeReply {
    /// JSON-RPC response object returned as HTTP `200 application/json`.
    Json(Value),
    /// JSON-RPC notification acknowledged as HTTP `202 Accepted`.
    Accepted,
}

/// Errors produced by [`RunnerMcpHub`] while supervising or multiplexing MCP traffic.
#[derive(Debug, Error)]
pub enum McpHubError {
    #[error("MCP hub is shutting down")]
    ShuttingDown,
    #[error("invalid MCP JSON-RPC payload: {0}")]
    InvalidPayload(String),
    #[error("MCP server {server_id:?} is disabled")]
    ServerDisabled { server_id: String },
    #[error("MCP server {server_id:?} targets forbidden gateway control plane")]
    ForbiddenUpstream { server_id: String },
    #[error(
        "MCP server {server_id:?} uses HTTPS, which is not yet supported by RunnerMcpHub HTTP/1.1 transport"
    )]
    TlsNotSupported { server_id: String },
    #[error("streamable_http MCP server {server_id:?} request failed: {detail}")]
    UpstreamError { server_id: String, detail: String },
    #[error("failed to spawn stdio MCP server {server_id:?}: {detail}")]
    SpawnFailed { server_id: String, detail: String },
    #[error("stdio MCP server {server_id:?} handshake failed: {detail}")]
    HandshakeFailed { server_id: String, detail: String },
    #[error("stdio MCP server {server_id:?} closed stdout unexpectedly{stderr}")]
    BrokenPipe { server_id: String, stderr: String },
    #[error("stdio MCP server {server_id:?} exceeded response timeout")]
    Timeout { server_id: String },
    #[error("stdio MCP server {server_id:?} emitted line exceeding {MAX_MCP_LINE_BYTES} bytes")]
    LineTooLarge { server_id: String },
    #[error("{0}")]
    ToolDenied(String),
    #[error("tool schema hash mismatch on MCP server {server_id:?} tool {tool_name:?}")]
    ToolSchemaMismatch {
        server_id: String,
        tool_name: String,
    },
    #[error("MCP writes are frozen for run {run_id:?}")]
    WriteFrozen { run_id: String },
    #[error("run {run_id:?} has indeterminate external write intents requiring reconciliation")]
    RunIndeterminate { run_id: String },
    #[error("stale driver_epoch {requested} rejected{}", format_current_epoch_suffix(*.current))]
    StaleDriverEpoch {
        requested: i64,
        current: Option<i64>,
    },
    #[error("MCP capability is outside its active CLI turn")]
    InactiveTurn,
    #[error("duplicate MCP write idempotency_key {idempotency_key:?}")]
    DuplicateWriteIntent { idempotency_key: String },
    #[error("write-intent ledger unavailable: {0}")]
    WriteLedgerUnavailable(String),
}

/// Runtime context passed into hub operations for environment scrubbing and ledger tracking.
#[derive(Debug, Clone)]
pub struct McpHubRuntimeContext {
    pub excluded_build_root: Option<PathBuf>,
    pub home_override: Option<PathBuf>,
    pub termination_grace: Duration,
    pub live_config: Arc<RwLock<CliConfig>>,
}

impl McpHubRuntimeContext {
    /// Refuse a registration the live config has dropped or changed since the caller read it.
    /// Call it under the slot gate: any later config update then finds the slot and drains it.
    fn ensure_registered(&self, registration: &McpServerRegistration) -> Result<(), McpHubError> {
        let registered = self.live_config.read().is_ok_and(|config| {
            find_mcp_registration(&config.mcp_servers, &registration.server_id)
                .is_some_and(|live| live.config_fingerprint() == registration.config_fingerprint())
        });
        if registered {
            return Ok(());
        }
        Err(McpHubError::ServerDisabled {
            server_id: registration.server_id.clone(),
        })
    }
}

/// Process-wide supervisor and Streamable HTTP multiplexer for pre-warmed stdio MCP servers.
#[derive(Default)]
pub struct RunnerMcpHub {
    signer: McpCapabilitySigner,
    slots: StdMutex<HashMap<String, Arc<PrewarmedStdioSlot>>>,
    run_fences: StdMutex<RunFenceStore>,
    run_contexts: StdMutex<RunContextStore>,
    active_turns: StdMutex<HashMap<String, ActiveMcpTurnBinding>>,
    run_telemetry: StdMutex<HashMap<String, Arc<StdMutex<RunMcpTelemetryState>>>>,
    shutting_down: AtomicBool,
}

struct ActiveMcpTurnBinding {
    claims: Arc<McpCapabilityClaims>,
    server_config_fingerprints: Vec<(String, String)>,
    activation: Arc<McpTurnActivationState>,
}

impl fmt::Debug for RunnerMcpHub {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let slot_count = self.slots.lock().map_or(0, |map| map.len());
        formatter
            .debug_struct("RunnerMcpHub")
            .field("signer", &self.signer)
            .field("slot_count", &slot_count)
            .field("shutting_down", &self.shutting_down.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl RunnerMcpHub {
    /// Register the authorization a warm session may use while `activation` stays open.
    #[doc(hidden)]
    pub fn bind_active_turn(
        &self,
        session_handle_id: String,
        context: McpTurnAuthorizationContext,
        activation: Arc<McpTurnActivationState>,
    ) -> bool {
        if session_handle_id.is_empty() || activation.is_active() || activation.is_closed() {
            return false;
        }
        let Ok(mut turns) = self.active_turns.lock() else {
            return false;
        };
        turns.retain(|_, binding| !binding.activation.is_closed());
        if turns.contains_key(&session_handle_id) {
            return false;
        }
        let claims = McpCapabilityClaims {
            run_id: context.run_id,
            scope: context.scope,
            role: context.role,
            read_only_tools: context.read_only_tools,
            server_ids: context.server_ids,
            tool_acl_digest: context.tool_acl_digest,
            exp: context.expires_at_epoch_sec,
            nonce: context.nonce,
        };
        turns.insert(
            session_handle_id,
            ActiveMcpTurnBinding {
                claims: Arc::new(claims),
                server_config_fingerprints: context.server_config_fingerprints,
                activation,
            },
        );
        true
    }

    pub(crate) fn active_turn(
        &self,
        session_handle_id: &str,
    ) -> Option<(Arc<McpCapabilityClaims>, Arc<McpTurnActivationState>)> {
        let mut turns = self.active_turns.lock().ok()?;
        turns.retain(|_, binding| !binding.activation.is_closed());
        let binding = turns.get(session_handle_id)?;
        binding
            .activation
            .is_active()
            .then(|| (Arc::clone(&binding.claims), Arc::clone(&binding.activation)))
    }

    pub(crate) fn unbind_active_turn(&self, session_handle_id: &str, generation: u64) {
        let mut turns = lock_or_recover(&self.active_turns);
        if turns
            .get(session_handle_id)
            .is_some_and(|binding| binding.activation.generation() == generation)
        {
            turns.remove(session_handle_id);
        }
    }

    /// Issue a signed per-run capability bearer token bound to exact claims.
    ///
    /// # Errors
    /// Returns [`McpHubError::InvalidPayload`] if claim serialization fails.
    pub fn issue_capability_token(
        &self,
        claims: &McpCapabilityClaims,
    ) -> Result<String, McpHubError> {
        self.signer
            .issue(claims)
            .map_err(|err| McpHubError::InvalidPayload(err.to_string()))
    }

    /// Verify a presented capability bearer token's signature and expiry.
    ///
    /// # Errors
    /// Returns [`McpCapError`] on syntax, signature, or expiration failures.
    pub fn verify_capability_token(
        &self,
        presented: &str,
        now_epoch_sec: u64,
    ) -> Result<McpCapabilityClaims, McpCapError> {
        self.signer.verify(presented, now_epoch_sec)
    }

    /// Pre-warm a registered stdio MCP child before a CLI run begins its startup watchdog.
    ///
    /// # Errors
    /// Returns [`McpHubError`] if spawning or initializing the child fails.
    pub async fn ensure_server_warm(
        &self,
        registration: &McpServerRegistration,
        runtime: &McpHubRuntimeContext,
        ledger_sink: &ProcessLedgerSink,
    ) -> Result<(), McpHubError> {
        self.ensure_accepting(registration)?;
        if !matches!(registration.transport, McpTransportConfig::Stdio { .. }) {
            return Ok(());
        }
        let slot = self.get_or_create_slot(&registration.server_id);
        let mut guard = slot.gate.lock().await;
        self.ensure_slot_open(&guard, registration)?;
        runtime.ensure_registered(registration)?;
        SlotCall {
            slot: &slot,
            registration,
            runtime,
            ledger_sink,
            turn: TurnGuard::UnboundProbe,
        }
        .ensure_live_child(&mut guard)
        .await
    }

    fn ensure_accepting(&self, registration: &McpServerRegistration) -> Result<(), McpHubError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(McpHubError::ShuttingDown);
        }
        if !registration.enabled {
            return Err(McpHubError::ServerDisabled {
                server_id: registration.server_id.clone(),
            });
        }
        Ok(())
    }

    /// Recheck after waiting for the slot gate: shutdown or a config update may have retired it.
    fn ensure_slot_open(
        &self,
        state: &StdioSlotState,
        registration: &McpServerRegistration,
    ) -> Result<(), McpHubError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(McpHubError::ShuttingDown);
        }
        if state.removed {
            return Err(McpHubError::ServerDisabled {
                server_id: registration.server_id.clone(),
            });
        }
        Ok(())
    }

    /// Reconcile pre-warmed stdio children against a newly updated `mcp_servers`
    /// catalog, draining any removed, disabled, non-stdio, or fingerprint-changed
    /// children and returning their drained `active_processes.json` ledger keys.
    pub async fn reconcile_config(
        &self,
        registrations: &[McpServerRegistration],
        grace: Duration,
    ) -> Vec<String> {
        self.revoke_incompatible_active_turns(registrations);
        // Enabled server -> fingerprint its stdio child must have, `None` for other transports.
        let mut desired: HashMap<&str, Option<String>> = registrations
            .iter()
            .filter(|reg| reg.enabled)
            .map(|reg| {
                let is_stdio = matches!(reg.transport, McpTransportConfig::Stdio { .. });
                let fingerprint = is_stdio.then(|| reg.config_fingerprint());
                (reg.server_id.as_str(), fingerprint)
            })
            .collect();
        let slots = lock_or_recover(&self.slots).clone();
        // One task per slot, as in `shutdown`: a busy server must not hold up the others.
        let mut drains: JoinSet<_> = slots
            .into_iter()
            .map(|(server_id, slot)| {
                let expected = desired.remove(server_id.as_str());
                async move {
                    let mut state = slot.gate.lock().await;
                    let is_current = state.live.as_ref().is_some_and(|child| {
                        expected
                            .as_ref()
                            .and_then(Option::as_deref)
                            .is_some_and(|fingerprint| child.matches_config(fingerprint))
                    });
                    let drained_key = if is_current {
                        None
                    } else {
                        slot.drain(&mut state, grace).await
                    };
                    let retired = expected.is_none();
                    if retired {
                        state.removed = true;
                    }
                    drop(state);
                    (drained_key, retired.then_some((server_id, slot)))
                }
            })
            .collect();
        let mut drained_keys = Vec::new();
        while let Some(drained) = drains.join_next().await {
            match drained {
                Ok((key, retired)) => {
                    drained_keys.extend(key);
                    if let Some((server_id, slot)) = retired {
                        let mut slots = lock_or_recover(&self.slots);
                        if slots
                            .get(&server_id)
                            .is_some_and(|current| Arc::ptr_eq(current, &slot))
                        {
                            slots.remove(&server_id);
                        }
                    }
                }
                Err(error) => tracing::error!(%error, "MCP server drain task failed"),
            }
        }
        drained_keys
    }

    fn revoke_incompatible_active_turns(&self, registrations: &[McpServerRegistration]) {
        let mut turns = lock_or_recover(&self.active_turns);
        turns.retain(|_, binding| {
            let registered =
                binding
                    .server_config_fingerprints
                    .iter()
                    .all(|(server_id, fingerprint)| {
                        registrations
                            .iter()
                            .find(|registration| registration.server_id == *server_id)
                            .is_some_and(|registration| {
                                registration.enabled
                                    && registration.config_fingerprint() == *fingerprint
                                    && registration.matches_workspace(binding.claims.workspace_id())
                            })
                    });
            let live_acl = compute_mcp_tool_acl_digest(
                registrations,
                &binding.claims.server_ids,
                binding.claims.read_only_tools,
            );
            let authorized = registered
                && live_acl == binding.claims.tool_acl_digest
                && binding.claims.exp >= current_epoch_sec()
                && !binding.activation.is_closed();
            if !authorized {
                binding.activation.close();
            }
            authorized
        });
    }

    /// Gracefully shut down the hub, terminating and reaping all pre-warmed stdio
    /// `-pgid` process groups and returning their drained ledger keys.
    pub async fn shutdown(&self, grace: Duration) -> Vec<String> {
        self.shutting_down.store(true, Ordering::Release);
        for (_, binding) in lock_or_recover(&self.active_turns).drain() {
            binding.activation.close();
        }
        let slots = std::mem::take(&mut *lock_or_recover(&self.slots));
        // One task per slot: a request still holding one gate must not hold up the other children.
        let mut drains: JoinSet<_> = slots
            .into_values()
            .map(|slot| async move {
                let mut state = slot.gate.lock().await;
                state.removed = true;
                slot.drain(&mut state, grace).await
            })
            .collect();
        let mut drained_keys = Vec::new();
        while let Some(drained) = drains.join_next().await {
            match drained {
                Ok(key) => drained_keys.extend(key),
                Err(error) => tracing::error!(%error, "MCP server drain task failed"),
            }
        }
        drained_keys
    }

    fn get_or_create_slot(&self, server_id: &str) -> Arc<PrewarmedStdioSlot> {
        Arc::clone(
            lock_or_recover(&self.slots)
                .entry(server_id.to_owned())
                .or_default(),
        )
    }
}

/// Format the local Streamable HTTP bridge URL for an MCP server ID.
#[must_use]
pub fn format_bridge_url(bound_addr: SocketAddr, server_id: &str) -> String {
    let ip = match bound_addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    let host = SocketAddr::new(ip, bound_addr.port());
    format!("http://{host}/v1/mcp/bridge/{server_id}")
}

/// Resolve an MCP server ID against a slice of registrations.
#[must_use]
pub fn find_mcp_registration<'a>(
    registrations: &'a [McpServerRegistration],
    server_id: &str,
) -> Option<&'a McpServerRegistration> {
    registrations.iter().find(|reg| reg.server_id == server_id)
}
