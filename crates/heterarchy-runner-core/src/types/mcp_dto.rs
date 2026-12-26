//! MCP registration, mount policy, probe/status DTOs, and ACL digest helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use super::REDACTED_SECRET_PLACEHOLDER;

/// Return whether `url` starts with an ASCII case-insensitive `https://` scheme.
#[must_use]
pub(crate) fn is_https_url(url: &str) -> bool {
    url.trim()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
}

/// Access capability tier of a pre-registered MCP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAccessClass {
    ReadOnly,
    WriteCapable,
}

/// Access classification pinned onto an individual MCP tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum McpToolAccess {
    Read,
    Write,
}

impl McpToolAccess {
    /// Canonical uppercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "READ",
            Self::Write => "WRITE",
        }
    }
}

/// Pinned tool schema and access entry registered on an [`McpServerRegistration`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedMcpTool {
    pub tool_name: String,
    pub input_schema_hash: String,
    pub access: McpToolAccess,
}

/// Tool schema snapshot discovered during `POST /v1/mcp/servers/{server_id}/probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpProbedToolSchema {
    pub tool_name: String,
    pub input_schema_hash: String,
    pub suggested_access: McpToolAccess,
}

/// Visibility scope of a pre-registered MCP server across workspaces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpScope {
    #[default]
    Global,
    Workspace,
}

/// Borrowed visibility view pairing [`McpScope`] with its bound workspace allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpVisibilityScope<'a> {
    Global,
    Workspace(&'a [String]),
}

impl McpScope {
    /// Canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Workspace => "workspace",
        }
    }
}

/// Transport configuration for a pre-registered MCP server.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case", deny_unknown_fields)]
pub enum McpTransportConfig {
    Stdio {
        command: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
    },
    StreamableHttp {
        url: String,
    },
}

impl fmt::Debug for McpTransportConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stdio { command, args, env } => {
                let redacted_env: BTreeMap<&str, &str> = env
                    .keys()
                    .map(|k| (k.as_str(), REDACTED_SECRET_PLACEHOLDER))
                    .collect();
                formatter
                    .debug_struct("Stdio")
                    .field("command", command)
                    .field("args", args)
                    .field("env", &redacted_env)
                    .finish()
            }
            Self::StreamableHttp { url } => formatter
                .debug_struct("StreamableHttp")
                .field("url", url)
                .finish(),
        }
    }
}

const fn default_true() -> bool {
    true
}

/// One pre-registered MCP server managed by Runner's unified MCP hub.
/// Unknown fields are rejected via `#[serde(flatten)]` delegating remaining
/// keys to [`McpTransportConfig`], which enforces `deny_unknown_fields`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerRegistration {
    pub server_id: String,
    #[serde(flatten)]
    pub transport: McpTransportConfig,
    pub access_class: McpAccessClass,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub scope: McpScope,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspace_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_tools: Vec<PinnedMcpTool>,
}

impl fmt::Debug for McpServerRegistration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpServerRegistration")
            .field("server_id", &self.server_id)
            .field("transport", &self.transport)
            .field("access_class", &self.access_class)
            .field("enabled", &self.enabled)
            .field("scope", &self.scope)
            .field("workspace_ids", &self.workspace_ids)
            .field("pinned_tools", &self.pinned_tools)
            .finish()
    }
}

pub(crate) struct Fnv1a128(u128);

impl Fnv1a128 {
    const OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

    pub(crate) const fn new() -> Self {
        Self(Self::OFFSET_BASIS)
    }

    fn update_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 ^= u128::from(byte);
            self.0 = self.0.wrapping_mul(Self::PRIME);
        }
    }

    pub(crate) fn update_field(&mut self, tag: &str, value: &str) {
        self.update_bytes(tag.as_bytes());
        self.update_bytes(&[0x1f]);
        let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
        self.update_bytes(&len.to_le_bytes());
        self.update_bytes(value.as_bytes());
        self.update_bytes(&[0x1e]);
    }

    pub(crate) fn finish_hex(self) -> String {
        format!("{:032x}", self.0)
    }
}

impl McpServerRegistration {
    /// Return a copy with all `stdio` env secret values masked as `"[REDACTED]"`.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let transport = match &self.transport {
            McpTransportConfig::Stdio { command, args, env } => McpTransportConfig::Stdio {
                command: command.clone(),
                args: args.clone(),
                env: env
                    .keys()
                    .map(|k| (k.clone(), REDACTED_SECRET_PLACEHOLDER.to_owned()))
                    .collect(),
            },
            McpTransportConfig::StreamableHttp { url } => {
                McpTransportConfig::StreamableHttp { url: url.clone() }
            }
        };
        Self {
            server_id: self.server_id.clone(),
            transport,
            access_class: self.access_class,
            enabled: self.enabled,
            scope: self.scope,
            workspace_ids: self.workspace_ids.clone(),
            pinned_tools: self.pinned_tools.clone(),
        }
    }

    /// Return whether this registration uses a direct remote `https://` endpoint
    /// (which cannot be proxied or filtered through the loopback `RunnerMcpHub`).
    #[must_use]
    pub fn is_https_transport(&self) -> bool {
        matches!(
            &self.transport,
            McpTransportConfig::StreamableHttp { url } if is_https_url(url)
        )
    }

    /// Return whether this registration is routed through `RunnerMcpHub`'s loopback bridge.
    #[must_use]
    pub fn is_bridged_transport(&self) -> bool {
        !self.is_https_transport()
    }

    /// Return whether at least one tool on this registration is pinned with `READ` access.
    #[must_use]
    pub fn has_read_pin(&self) -> bool {
        self.pinned_tools
            .iter()
            .any(|pin| pin.access == McpToolAccess::Read)
    }

    /// Return the typed visibility scope view pairing `scope` and `workspace_ids`.
    #[must_use]
    pub fn visibility_scope(&self) -> McpVisibilityScope<'_> {
        match self.scope {
            McpScope::Global => McpVisibilityScope::Global,
            McpScope::Workspace => McpVisibilityScope::Workspace(&self.workspace_ids),
        }
    }

    /// Return whether this registration is eligible to mount for `workspace_id`.
    #[must_use]
    pub fn matches_workspace(&self, workspace_id: Option<&str>) -> bool {
        match self.visibility_scope() {
            McpVisibilityScope::Global => true,
            McpVisibilityScope::Workspace(workspace_ids) => {
                let Some(trimmed) = workspace_id.map(str::trim).filter(|raw| !raw.is_empty())
                else {
                    return false;
                };
                workspace_ids
                    .iter()
                    .any(|id| id.trim().eq_ignore_ascii_case(trimmed))
            }
        }
    }

    /// Return the sorted list of configured environment variable keys (never values).
    #[must_use]
    pub fn env_keys(&self) -> Vec<String> {
        match &self.transport {
            McpTransportConfig::Stdio { env, .. } => env.keys().cloned().collect(),
            McpTransportConfig::StreamableHttp { .. } => Vec::new(),
        }
    }

    /// Compute a deterministic 128-bit FNV-1a fingerprint covering every behavioral
    /// field of this registration so config updates invalidate warm sessions and
    /// pre-warmed stdio MCP processes cleanly.
    #[must_use]
    pub fn config_fingerprint(&self) -> String {
        let mut hasher = Fnv1a128::new();
        hasher.update_field("id", &self.server_id);
        hasher.update_field(
            "access",
            match self.access_class {
                McpAccessClass::ReadOnly => "read_only",
                McpAccessClass::WriteCapable => "write_capable",
            },
        );
        hasher.update_field("enabled", if self.enabled { "1" } else { "0" });
        hasher.update_field("scope", self.scope.as_str());
        let canonical_workspace_ids: BTreeSet<String> = self
            .workspace_ids
            .iter()
            .map(|id| id.trim().to_ascii_lowercase())
            .filter(|id| !id.is_empty())
            .collect();
        for workspace_id in canonical_workspace_ids {
            hasher.update_field("ws_id", &workspace_id);
        }
        match &self.transport {
            McpTransportConfig::Stdio { command, args, env } => {
                hasher.update_field("transport", "stdio");
                hasher.update_field("command", command);
                for arg in args {
                    hasher.update_field("arg", arg);
                }
                for (k, v) in env {
                    hasher.update_field("env_k", k);
                    hasher.update_field("env_v", v);
                }
            }
            McpTransportConfig::StreamableHttp { url } => {
                hasher.update_field("transport", "streamable_http");
                hasher.update_field("url", url);
            }
        }
        let mut sorted_pins: Vec<&PinnedMcpTool> = self.pinned_tools.iter().collect();
        sorted_pins.sort_by(|left, right| left.tool_name.cmp(&right.tool_name));
        for pin in sorted_pins {
            hasher.update_field("pin_name", &pin.tool_name);
            hasher.update_field("pin_hash", &pin.input_schema_hash);
            hasher.update_field("pin_access", pin.access.as_str());
        }
        hasher.finish_hex()
    }
}

/// Per-run MCP mount policy selecting pre-registered servers and enforcing
/// read-only access confinement.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpMountPolicy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_ids: Vec<String>,
    /// When `true`, Runner mounts every enabled, mountable `Global` server (plus
    /// matching `Workspace` servers when `env_context.workspace_id` is present).
    /// Mutually exclusive with a non-empty `server_ids`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scope_auto: bool,
    /// When `None`, defaults to `true` for `ApprovalMode::ReadOnly` and `false` otherwise.
    /// `ApprovalMode::ReadOnly` fails closed except for bounded DAG `worker`/`helper` turns
    /// that explicitly request `Some(false)` to keep local FS read-only while using domain write MCPs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_read_only_mcp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_acl_digest: Option<String>,
}

/// Validated server selection mode lowered from [`McpMountPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpServerSelection {
    AutoScoped,
    Explicit(Vec<String>),
}

/// Validated access confinement policy lowered from [`McpMountPolicy`] and request context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpAccessPolicy {
    ReadOnly,
    AllowWrite { role: String },
}

impl McpAccessPolicy {
    /// Return whether tools must remain strictly read-only.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        matches!(self, Self::ReadOnly)
    }

    /// Return the canonical role label for capability claims and ACL checks.
    #[must_use]
    pub fn role_str(&self) -> &str {
        match self {
            Self::ReadOnly => "read_only",
            Self::AllowWrite { role } => role.as_str(),
        }
    }
}

/// Lowered, validated MCP mount policy eliminating mutually exclusive wire fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedMcpMountPolicy {
    pub selection: McpServerSelection,
    pub access_policy: McpAccessPolicy,
    pub expected_tool_acl_digest: Option<String>,
}

/// Authoritative Runner-verified MCP isolation tuple carried into warm session keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EffectiveMcpIsolation {
    pub role: String,
    pub tool_acl_digest: String,
    pub read_only_tools: bool,
}

/// Per-server mount receipt emitted on [`crate::CliRunStartedEvent`].
#[allow(clippy::struct_excessive_bools)] // Closed JSON wire DTO matching frozen receipt schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountedMcpReceiptItem {
    pub server_id: String,
    pub transport: String,
    pub access_class: McpAccessClass,
    pub read_only_tools: bool,
    pub bridged: bool,
    pub warm_running: bool,
    pub initialized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub available_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Per-server verified mount and tool-call execution summary returned on [`crate::CliRunResponse`].
#[allow(clippy::struct_excessive_bools)] // Closed JSON wire DTO matching frozen receipt schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountedMcpExecutionSummary {
    pub server_id: String,
    pub transport: String,
    pub access_class: McpAccessClass,
    pub read_only_tools: bool,
    pub bridged: bool,
    pub warm_running: bool,
    pub initialized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub available_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub tool_calls_ok: u64,
    #[serde(default)]
    pub tool_calls_failed: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools_called: Vec<String>,
}

/// Per-run verified MCP connection and tool-call receipt attached to [`crate::CliRunResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunMcpExecutionReceipt {
    pub servers: Vec<MountedMcpExecutionSummary>,
}

/// One exact registered READ tool and input-schema pin eligible for narrow
/// Codex per-tool approval in a CLI mount. Runner still checks the pin on every
/// forwarded tool call.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MountedMcpReadToolPin {
    pub tool_name: String,
    pub input_schema_hash: String,
}

/// Resolved, access-checked MCP endpoint ready to mount into a CLI child process.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MountedMcpServer {
    pub server_id: String,
    pub url: String,
    pub access_class: McpAccessClass,
    pub uses_bridge_auth: bool,
    pub config_fingerprint: String,
    pub read_tool_pins: Vec<MountedMcpReadToolPin>,
}

/// Redacted status entry returned by `GET /v1/mcp/servers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerStatusItem {
    pub server_id: String,
    pub transport: String,
    pub access_class: McpAccessClass,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_url: Option<String>,
    pub warm_running: bool,
    pub initialized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Response payload for `GET /v1/mcp/servers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServersListResponse {
    pub servers: Vec<McpServerStatusItem>,
}

/// Response payload for `POST /v1/mcp/servers/{server_id}/probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerProbeResponse {
    pub server_id: String,
    pub transport: String,
    pub access_class: McpAccessClass,
    pub healthy: bool,
    pub initialized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_schemas: Vec<McpProbedToolSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Compute the deterministic SHA-256 hex digest binding a run's mounted MCP servers,
/// pinned tool allowlists/schemas, and read-only confinement flag.
#[must_use]
pub fn compute_mcp_tool_acl_digest(
    registrations: &[McpServerRegistration],
    server_ids: &[String],
    read_only_tools: bool,
) -> String {
    let mut sorted_ids: Vec<&str> = server_ids.iter().map(String::as_str).collect();
    sorted_ids.sort_unstable();
    sorted_ids.dedup();

    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(if read_only_tools {
        b"ro=1\n"
    } else {
        b"ro=0\n"
    });
    for server_id in sorted_ids {
        buf.extend_from_slice(b"srv=");
        buf.extend_from_slice(server_id.as_bytes());
        buf.push(b'\n');
        if let Some(reg) = registrations.iter().find(|r| r.server_id == server_id) {
            let access_str = match reg.access_class {
                McpAccessClass::ReadOnly => "read_only",
                McpAccessClass::WriteCapable => "write_capable",
            };
            buf.extend_from_slice(b"cls=");
            buf.extend_from_slice(access_str.as_bytes());
            buf.push(b'\n');
            let mut pins: Vec<&PinnedMcpTool> = reg.pinned_tools.iter().collect();
            pins.sort_by(|a, b| a.tool_name.cmp(&b.tool_name));
            for pin in pins {
                buf.extend_from_slice(b"pin=");
                buf.extend_from_slice(pin.tool_name.as_bytes());
                buf.push(b':');
                buf.extend_from_slice(pin.input_schema_hash.as_bytes());
                buf.push(b':');
                buf.extend_from_slice(pin.access.as_str().as_bytes());
                buf.push(b'\n');
            }
        }
    }
    crate::mcp_acl::sha256_hex(&buf)
}
