//! Core wire contracts, validated execution types, and bounded runner limits.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Environment variable configuring an excluded external build root forbidden
/// for child agent worktrees, executable targets, bearer files, and child `TMPDIR`.
pub const EXCLUDED_BUILD_ROOT_ENV: &str = "HETERARCHY_EXCLUDED_BUILD_ROOT";

/// Secondary environment variable naming the Rust external build root to exclude
/// from child agent worktrees, executable targets, bearer files, and child `TMPDIR`.
pub const RUST_BUILD_ROOT_ENV: &str = "HETERARCHY_RUST_BUILD_ROOT";

/// Child environment variable carrying the per-instance Runner loopback MCP bridge
/// capability token (used by Codex `bearer_token_env_var` so tokens never appear in argv).
pub const MCP_BRIDGE_TOKEN_ENV: &str = "HETERARCHY_MCP_BRIDGE_TOKEN";

/// Maximum UTF-8 byte length permitted for one CLI prompt (`768 KiB`).
pub const MAX_CLI_PROMPT_BYTES: usize = 768 * 1024;

/// Prompt UTF-8 byte threshold above which Runner pipes the prompt over `stdin`
/// instead of `argv` (`64 KiB`, safely below Linux `MAX_ARG_STRLEN = 128 KiB`).
pub const STDIN_PROMPT_THRESHOLD_BYTES: usize = 64 * 1024;

/// Maximum retained child stdout bytes per run (`2 MiB`).
pub const MAX_CLI_STDOUT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum retained child stderr bytes per run (`256 KiB`).
pub const MAX_CLI_STDERR_BYTES: usize = 256 * 1024;

/// Maximum number of metadata events retained in [`CliRunResponse::events`].
pub const MAX_CLI_EVENTS: usize = 512;

/// Usage percentage threshold (`>= 95%`) at which a quota window is flagged
/// as nearing exhaustion.
pub const QUOTA_NEARING_EXHAUSTION_USED_PERCENT: u8 = 95;

/// Remaining-fraction threshold (`<= 0.05`) at which a fraction-based quota
/// window is flagged as nearing exhaustion.
pub const QUOTA_NEARING_EXHAUSTION_REMAINING_FRACTION: f64 = 0.05;

/// Bounded capacity for live SSE projection events per run.
pub const LIVE_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Bounded per-run event replay ring buffer capacity for SSE cursor resume.
pub const MAX_REPLAY_EVENTS_PER_RUN: usize = 512;

/// Maximum assistant reply character length before `CLI_OUTPUT_LIMIT`.
pub const MAX_CLI_REPLY_CHARS: usize = 256_000;

/// Maximum retained reasoning summary characters.
pub const MAX_CLI_SUMMARY_CHARS: usize = 16_000;

/// Maximum live assistant text preview characters per SSE frame.
pub const MAX_STREAM_TEXT_PREVIEW_CHARS: usize = 16_000;

/// Maximum single-line action detail characters per SSE frame.
pub const MAX_STREAM_DETAIL_CHARS: usize = 240;

/// Maximum retained diagnostic characters in responses.
pub const MAX_DIAGNOSTIC_CHARS: usize = 16_384;

/// Maximum local image attachments permitted per CLI run.
pub const MAX_ATTACHED_IMAGES: usize = 4;

/// Maximum raw byte size permitted for a single attached image (`10 MiB`).
pub const MAX_ATTACHED_IMAGE_BYTES: u64 = 10 * 1024 * 1024;

/// Maximum combined raw byte size permitted across attached images per run (`20 MiB`).
pub const MAX_TOTAL_ATTACHED_IMAGE_BYTES: u64 = 20 * 1024 * 1024;

/// Maximum bounded queue wait allowed via `acquire_timeout_ms` (`60s`).
pub const MAX_ACQUIRE_TIMEOUT_MS: u64 = 60_000;

/// Orchestration's disabled execution-timeout sentinel. Runner treats it as no
/// execution deadline while keeping MCP capability-token expiry enforced.
pub const UNBOUNDED_EXECUTION_TIMEOUT_MS: u64 = 86_400_000;

/// Maximum serialized UTF-8 byte length permitted for `output_json_schema` (`64 KiB`).
pub const MAX_OUTPUT_JSON_SCHEMA_BYTES: usize = 64 * 1024;

/// Default idle TTL for persistent warm CLI sessions (`15m`).
pub const DEFAULT_WARM_SESSION_IDLE_TTL_MS: u64 = 900_000;

/// Maximum explicit `keep_alive_ttl_ms` allowed on a request (`24h`).
pub const MAX_WARM_SESSION_TTL_MS: u64 = 24 * 60 * 60 * 1_000;

/// Minimum dynamic first-event watchdog budget (`45s`).
pub const MIN_FIRST_EVENT_TIMEOUT_MS: u64 = 45_000;

/// Maximum dynamic first-event watchdog budget (`180s`).
pub const MAX_FIRST_EVENT_TIMEOUT_MS: u64 = 180_000;

const MAX_RUN_ID_BYTES: usize = 160;
const MAX_SESSION_KEY_BYTES: usize = 256;
const MAX_RESUME_SESSION_ID_BYTES: usize = 160;
const MAX_MCP_PROFILE_HASH_BYTES: usize = 128;
const MAX_MCP_MOUNT_ROLE_BYTES: usize = 32;
const MAX_MCP_ACL_DIGEST_BYTES: usize = 128;
const MAX_MCP_PINNED_TOOLS: usize = 256;
const MAX_MCP_TOOL_NAME_BYTES: usize = 128;
const MAX_RUNNER_INSTANCE_ID_BYTES: usize = 36;
const MAX_MODEL_ID_BYTES: usize = 128;
const MAX_EFFECT_BYTES: usize = 64;
const MAX_CONTEXT_ID_BYTES: usize = 128;
const MAX_CATALOG_POLICY_MODELS: usize = 512;
const MAX_CATALOG_POLICY_RETIRED: usize = 512;
const MAX_CATALOG_POLICY_EFFECTS_PER_MODEL: usize = 32;
const MAX_CATALOG_VERSION_BYTES: usize = 64;
const MAX_JSON_SCHEMA_DEPTH: usize = 32;
const MAX_MCP_SERVERS: usize = 32;
const MAX_MCP_SERVER_ID_BYTES: usize = 64;
const MAX_MCP_ARGS: usize = 64;
const MAX_MCP_ARG_BYTES: usize = 1_024;
const MAX_MCP_ENV_ENTRIES: usize = 64;
const MAX_MCP_ENV_KEY_BYTES: usize = 128;
const MAX_MCP_ENV_VALUE_BYTES: usize = 4_096;
const MAX_MCP_URL_BYTES: usize = 2_048;
const MAX_MCP_WORKSPACE_IDS: usize = 32;
const MAX_MCP_WORKSPACE_ID_CHARS: usize = 128;
const REDACTED_SECRET_PLACEHOLDER: &str = "[REDACTED]";

const FORBIDDEN_MCP_ENV_KEYS: [&str; 11] = [
    "DYLD_FORCE_FLAT_NAMESPACE",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "HETERARCHY_MCP_BRIDGE_TOKEN",
    "HOME",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "PATH",
    "TMPDIR",
];

/// Supported local standard CLI providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CliProvider {
    Codex,
    Agy,
    Claude,
}

impl CliProvider {
    /// Canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Claude => "claude",
        }
    }

    /// Human-readable display name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Codex => "Codex CLI",
            Self::Agy => "Antigravity CLI (agy)",
            Self::Claude => "Claude Code CLI (claude)",
        }
    }

    /// Candidate binary names in discovery priority order.
    #[must_use]
    pub const fn binary_names(self) -> &'static [&'static str] {
        match self {
            Self::Codex => &["codex"],
            Self::Agy => &["agy", "antigravity"],
            Self::Claude => &["claude"],
        }
    }

    /// Description of the provider's structured JSON stream mode.
    #[must_use]
    pub const fn json_stream_mode(self) -> &'static str {
        match self {
            Self::Codex => "codex exec --json (JSONL event stream)",
            Self::Agy => {
                "agy --output-format stream-json --print=<prompt> (init / step_update / result)"
            }
            Self::Claude => {
                "claude -p --output-format stream-json --verbose (system / assistant / rate_limit_event / result)"
            }
        }
    }
}

impl fmt::Display for CliProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Execution sandbox and permission level for a CLI run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalMode {
    #[default]
    ReadOnly,
    WorkspaceWrite,
    FullAccess,
}

/// Scheduling priority lane for CLI execution admission.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPriorityLane {
    /// User-facing interactive chat, interview gates, and single-shot decisions.
    #[default]
    Interactive,
    /// Background DAG workers and scheduled batch executions.
    BackgroundDag,
}

/// Authoritative per-model effect policy entry pushed from Orchestration's `models.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogModelPolicyEntry {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<CliProvider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effects: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_effect: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_effect: Option<String>,
}

/// Single-source-of-truth model catalog policy snapshot synced from Orchestration's
/// `models.toml` via `PUT /v1/cli/config`.
///
/// When present on [`CliConfig`], this snapshot governs model retirement and per-model
/// reasoning effect clamping instead of Runner's built-in fallback tables.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCatalogPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_model_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<CatalogModelPolicyEntry>,
}

impl ModelCatalogPolicy {
    /// Check whether `model_id` is retired according to this authoritative snapshot.
    #[must_use]
    pub fn is_model_retired(&self, model_id: &str) -> bool {
        let base = normalized_model_base(model_id);
        self.retired_model_ids.iter().any(|entry| {
            let retired = normalized_model_base(entry);
            !retired.is_empty()
                && (base == retired
                    || base
                        .strip_prefix(&retired)
                        .is_some_and(|suffix| suffix.starts_with('.') || suffix.starts_with('-')))
        })
    }

    /// Look up the authoritative model entry for `(provider, model_id)`.
    #[must_use]
    pub fn find_model(
        &self,
        provider: CliProvider,
        model_id: &str,
    ) -> Option<&CatalogModelPolicyEntry> {
        let stripped = strip_provider_namespace(model_id.trim()).to_ascii_lowercase();
        let base_no_tag = stripped.split(':').next().unwrap_or(&stripped);
        let matches_provider =
            |entry: &CatalogModelPolicyEntry| entry.provider.is_none_or(|p| p == provider);

        if let Some(exact) = self.models.iter().find(|entry| {
            matches_provider(entry)
                && strip_provider_namespace(entry.id.trim()).eq_ignore_ascii_case(base_no_tag)
        }) {
            return Some(exact);
        }

        if provider == CliProvider::Agy {
            for suffix in ["-low", "-medium", "-high", "-xhigh"] {
                if let Some(prefix) = base_no_tag.strip_suffix(suffix)
                    && let Some(found) = self.models.iter().find(|entry| {
                        matches_provider(entry)
                            && strip_provider_namespace(entry.id.trim())
                                .eq_ignore_ascii_case(prefix)
                    })
                {
                    return Some(found);
                }
            }
        }
        None
    }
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

    /// Return whether this registration is eligible to mount for `workspace_id`.
    #[must_use]
    pub fn matches_workspace(&self, workspace_id: Option<&str>) -> bool {
        match self.scope {
            McpScope::Global => true,
            McpScope::Workspace => {
                let Some(trimmed) = workspace_id.map(str::trim).filter(|raw| !raw.is_empty())
                else {
                    return false;
                };
                self.workspace_ids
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
    /// When `None`, defaults to `true` for `ApprovalMode::ReadOnly` and `false` otherwise.
    /// `ApprovalMode::ReadOnly` always fails closed and cannot be weakened to `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_read_only_mcp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_acl_digest: Option<String>,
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

/// Configured executable, excluded build-root, catalog policy, and MCP server
/// registrations managed via `/v1/cli/config`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliConfig {
    #[serde(default)]
    pub codex_path: Option<String>,
    #[serde(default)]
    pub agy_path: Option<String>,
    #[serde(default)]
    pub claude_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded_build_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_policy: Option<ModelCatalogPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_servers: Vec<McpServerRegistration>,
}

impl CliConfig {
    /// Return a copy safe for HTTP responses with all MCP env secret values masked.
    #[must_use]
    pub fn redacted_for_http(&self) -> Self {
        Self {
            codex_path: self.codex_path.clone(),
            agy_path: self.agy_path.clone(),
            claude_path: self.claude_path.clone(),
            excluded_build_root: self.excluded_build_root.clone(),
            catalog_policy: self.catalog_policy.clone(),
            mcp_servers: self
                .mcp_servers
                .iter()
                .map(McpServerRegistration::redacted)
                .collect(),
        }
    }
}

/// Terminal execution status of a CLI run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecutionStatus {
    Completed,
    Unavailable,
    Failed,
}

/// Stable error classification codes for CLI runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CliErrorCode {
    CliBusy,
    CliNotFound,
    CliAuthRequired,
    CliRouteUnavailable,
    CliRateLimited,
    CliQuotaExhausted,
    CliTimeout,
    CliOutputLimit,
    CliOutputMissing,
    CliCancelled,
    CliInvalidWorkspace,
    CliFailed,
}

/// Structured rate-limit or quota exhaustion detail parsed from CLI events or diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliRateLimitDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at_sec: Option<i64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "quota_window_kind"
    )]
    pub window_kind: Option<String>,
}

impl CliRateLimitDetail {
    /// Return whether no structured rate-limit fields are populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.retry_after_sec.is_none() && self.resets_at_sec.is_none() && self.window_kind.is_none()
    }
}

/// Observed model identity, token/cache counts, tool call count, and cost
/// extracted from provider JSONL streams.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CliExecutionUsageReceipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    #[serde(default)]
    pub tool_call_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_quota_update: Option<CodexQuotaUpdate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_usage: Option<CodexContextUsage>,
}

impl CliExecutionUsageReceipt {
    /// Return whether no execution telemetry fields were observed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.observed_model_id.is_none()
            && self.input_tokens.is_none()
            && self.cached_input_tokens.is_none()
            && self.output_tokens.is_none()
            && self.reasoning_tokens.is_none()
            && self.tool_call_count == 0
            && self.total_cost_usd.is_none()
            && self.codex_quota_update.is_none()
            && self.context_usage.is_none()
    }
}

/// Normalized live activity kind projected from CLI events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CliActionKind {
    Search,
    Files,
    Thinking,
    Writing,
    Tool,
    Lifecycle,
}

/// Source used to resolve a CLI tool path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliResolutionSource {
    Configured,
    Path,
    LoginShell,
    KnownDir,
    ConfiguredInvalid,
    NotFound,
}

/// Probed login status of a CLI tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliLoginState {
    LoggedIn,
    LoggedOut,
    Unknown,
}

/// Availability of provider quota metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliQuotaState {
    /// At least one provider quota window was reported with concrete values.
    Available,
    /// No passive provider quota observation is retained.
    Unavailable,
    /// The provider CLI is not configured.
    NotConfigured,
    /// A CLI run was observed, but it did not report account quota windows.
    Unreported,
    /// The provider explicitly rejected work due to a rate limit or exhausted quota;
    /// numeric window values remain absent unless the provider reported them.
    Limited,
    /// A provider run failed without reporting a quota limit.
    Error,
}

/// Antigravity subscription model family group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntigravityQuotaGroup {
    Gemini,
    ClaudeGptOss,
}

/// One Codex rate-limit quota window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexQuotaWindow {
    pub used_percent: u8,
    pub duration_minutes: Option<u32>,
    pub resets_at_sec: Option<i64>,
    #[serde(default)]
    pub nearing_exhaustion: bool,
}

/// Sparse account quota update observed from a Codex app-server session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexQuotaUpdate {
    #[serde(default)]
    pub clear_previous: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary: Option<CodexQuotaWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary: Option<CodexQuotaWindow>,
    #[serde(default)]
    pub observed_at_ms: u64,
}

/// Scoped Codex context usage; emitted only when `last` and model window were both observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexContextUsage {
    pub thread_id: String,
    pub turn_id: String,
    pub last_total_tokens: u64,
    pub model_context_window: u64,
    pub observed_at_ms: u64,
}

/// One Antigravity model-group quota window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AntigravityQuotaWindow {
    pub group: AntigravityQuotaGroup,
    pub duration_minutes: u32,
    pub remaining_fraction: Option<f64>,
    pub resets_at_sec: Option<i64>,
    #[serde(default)]
    pub nearing_exhaustion: bool,
}

/// Antigravity quota probe summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AntigravityQuotas {
    pub state: CliQuotaState,
    pub windows: Vec<AntigravityQuotaWindow>,
    #[serde(default)]
    pub observed_at_ms: Option<u64>,
    #[serde(default)]
    pub rate_limit: Option<CliRateLimitDetail>,
    #[serde(default)]
    pub error_code: Option<CliErrorCode>,
}

/// Claude Code subscription quota bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaudeQuotaBucket {
    AllModels,
    Fable,
    Sonnet,
    Opus,
}

/// One Claude Code rate-limit quota window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeQuotaWindow {
    pub bucket: ClaudeQuotaBucket,
    pub duration_minutes: u32,
    pub used_percent: u8,
    pub resets_at_sec: Option<i64>,
    #[serde(default)]
    pub nearing_exhaustion: bool,
}

/// Claude Code quota probe summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeQuotas {
    pub state: CliQuotaState,
    pub windows: Vec<ClaudeQuotaWindow>,
    #[serde(default)]
    pub observed_at_ms: Option<u64>,
    #[serde(default)]
    pub rate_limit: Option<CliRateLimitDetail>,
    #[serde(default)]
    pub error_code: Option<CliErrorCode>,
}

impl Default for ClaudeQuotas {
    fn default() -> Self {
        Self {
            state: CliQuotaState::NotConfigured,
            windows: Vec::new(),
            observed_at_ms: None,
            rate_limit: None,
            error_code: None,
        }
    }
}

/// Combined Codex, Antigravity, and Claude Code quota response (`/v1/cli/quotas`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CliQuotasResponse {
    pub codex_state: CliQuotaState,
    pub primary: Option<CodexQuotaWindow>,
    pub secondary: Option<CodexQuotaWindow>,
    #[serde(default)]
    pub codex_observed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_account_observed_at_ms: Option<u64>,
    #[serde(default)]
    pub codex_rate_limit: Option<CliRateLimitDetail>,
    #[serde(default)]
    pub codex_error_code: Option<CliErrorCode>,
    pub antigravity: AntigravityQuotas,
    #[serde(default)]
    pub claude: ClaudeQuotas,
    #[serde(default)]
    pub observed_at_ms: Option<u64>,
}

/// Detection status of a single CLI tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliToolStatus {
    pub tool: CliProvider,
    pub display_name: String,
    pub configured_path: Option<String>,
    pub effective_path: Option<String>,
    pub source: CliResolutionSource,
    pub detected_candidates: Vec<String>,
    pub executable_valid: bool,
    pub version: Option<String>,
    pub login_state: CliLoginState,
    pub login_detail: String,
    pub json_stream_mode: String,
    pub notes: Vec<String>,
}

/// Response for `GET /v1/cli/settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliSettingsResponse {
    pub tools: Vec<CliToolStatus>,
    pub detected_at_ms: u64,
}

/// Optional non-secret Heterarchy context forwarded to child CLI environments.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunEnvContext {
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub dag_run_id: Option<String>,
    #[serde(default)]
    pub dag_member_id: Option<String>,
    #[serde(default)]
    pub orchestration_backend_addr: Option<String>,
    #[serde(default)]
    pub bearer_file: Option<String>,
}

impl fmt::Debug for RunEnvContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RunEnvContext")
            .field("workspace_id", &self.workspace_id)
            .field("dag_run_id", &self.dag_run_id)
            .field("dag_member_id", &self.dag_member_id)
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

/// Request payload for `POST /v1/runs` and `POST /v1/runs/stream`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CliRunRequest {
    pub run_id: String,
    /// Binds discussion-owned runs to one Runner process instance. Omitted
    /// only by legacy, unprotected callers.
    #[serde(default)]
    pub target_runner_instance_id: Option<String>,
    pub provider: CliProvider,
    #[serde(default)]
    pub binary_override: Option<String>,
    pub model_id: String,
    pub effect: String,
    #[serde(default)]
    pub workspace_path: Option<String>,
    #[serde(default)]
    pub approval_mode: ApprovalMode,
    #[serde(default)]
    pub enable_web_search: bool,
    pub prompt: String,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub env_context: Option<RunEnvContext>,
    #[serde(default)]
    pub image_paths: Vec<String>,
    /// Controls whether dropping an SSE stream cancels the child process group.
    /// Defaults to `false` for protected/DAG runs and `true` for legacy unprotected runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_on_disconnect: Option<bool>,
    /// Scheduling priority lane (`interactive` vs `background_dag`).
    /// Defaults to `background_dag` when `env_context.dag_run_id` is present and
    /// `interactive` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_lane: Option<ExecutionPriorityLane>,
    /// Optional bounded queue wait budget in milliseconds when execution slots are saturated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquire_timeout_ms: Option<u64>,
    /// Optional JSON Schema object enforcing structured final output via native CLI flags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_json_schema: Option<serde_json::Value>,
    /// Optional logical session key enabling persistent multi-turn warm process reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_key: Option<String>,
    /// Optional idle TTL override in milliseconds for warm session retention.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_alive_ttl_ms: Option<u64>,
    /// Optional provider-native session/thread ID for cold fallback (`--resume` / `thread/resume`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_provider_session_id: Option<String>,
    /// Optional opaque MCP profile hash/version isolating warm sessions across mount profiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_profile_hash: Option<String>,
    /// Optional per-run pre-registered MCP mount selection and access-class constraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_mount_policy: Option<McpMountPolicy>,
    /// Optional driver fencing epoch enforced against warm sessions and MCP write intents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_epoch: Option<i64>,
    /// Optional first-event startup watchdog override in milliseconds (`1..=180_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_event_timeout_ms: Option<u64>,
}

impl CliRunRequest {
    /// Resolve the optional Runner deadline while honoring Orchestration's
    /// unbounded-execution sentinel.
    #[must_use]
    pub const fn effective_timeout_ms(&self) -> Option<u64> {
        match self.timeout_ms {
            Some(UNBOUNDED_EXECUTION_TIMEOUT_MS) => None,
            timeout_ms => timeout_ms,
        }
    }

    /// Resolve whether disconnecting the initial SSE stream should cancel the run.
    #[must_use]
    pub fn effective_cancel_on_disconnect(&self) -> bool {
        if let Some(explicit) = self.cancel_on_disconnect {
            return explicit;
        }
        let is_protected = self.target_runner_instance_id.is_some();
        let is_dag = self
            .env_context
            .as_ref()
            .is_some_and(|ctx| ctx.dag_run_id.is_some());
        !(is_protected || is_dag)
    }

    /// Resolve the effective scheduling priority lane for this request.
    #[must_use]
    pub fn effective_priority_lane(&self) -> ExecutionPriorityLane {
        if let Some(explicit) = self.priority_lane {
            return explicit;
        }
        let is_dag = self
            .env_context
            .as_ref()
            .is_some_and(|ctx| ctx.dag_run_id.is_some());
        if is_dag {
            ExecutionPriorityLane::BackgroundDag
        } else {
            ExecutionPriorityLane::Interactive
        }
    }

    /// Resolve whether mounted MCP servers must satisfy [`McpAccessClass::ReadOnly`].
    /// Fails closed: `ApprovalMode::ReadOnly` can never be weakened by `require_read_only_mcp: false`.
    #[must_use]
    pub fn effective_require_read_only_mcp(&self) -> bool {
        if self.approval_mode == ApprovalMode::ReadOnly {
            return true;
        }
        self.mcp_mount_policy
            .as_ref()
            .and_then(|policy| policy.require_read_only_mcp)
            .unwrap_or(false)
    }
}

/// Bounded event metadata returned inside [`CliRunResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliEventMetadata {
    pub sequence: u64,
    pub event_type: String,
    pub item_type: Option<String>,
    pub status: Option<String>,
}

/// Initial SSE `started` payload for `POST /v1/runs/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliRunStartedEvent {
    pub run_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_instance_id: Option<String>,
    pub provider: CliProvider,
    pub model_id: String,
    pub effect: String,
    pub workspace_bound: bool,
    pub web_search_enabled: bool,
}

/// Live SSE `cli_event` payload for `POST /v1/runs/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliLiveEvent {
    pub sequence: u64,
    pub event_type: String,
    pub item_type: Option<String>,
    pub status: Option<String>,
    pub action_kind: CliActionKind,
    pub action_label: String,
    pub detail: Option<String>,
    pub reasoning_summary: Option<String>,
    pub text_preview: Option<String>,
}

/// Terminal response payload for `POST /v1/runs` and SSE `final` event.
#[allow(clippy::struct_excessive_bools)] // Closed JSON wire DTO exposing distinct boolean contract fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CliRunResponse {
    pub run_id: String,
    pub provider: CliProvider,
    pub model_id: String,
    pub effect: String,
    pub workspace_bound: bool,
    pub execution_status: ExecutionStatus,
    /// Process-tree cleanup evidence. Missing values from older Runner
    /// versions fail closed as `unconfirmed`.
    #[serde(default)]
    pub process_reclamation: ProcessReclamationOutcome,
    pub error_code: Option<CliErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<CliRateLimitDetail>,
    pub diagnostic: Option<String>,
    pub exit_code: Option<i32>,
    pub reply: Option<String>,
    pub reasoning_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_receipt: Option<CliExecutionUsageReceipt>,
    pub events: Vec<CliEventMetadata>,
    pub pid: Option<u32>,
    pub pgid: Option<u32>,
    pub boot_id: Option<String>,
    pub process_start_time: Option<String>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub latency_ms: u64,
    /// Provider-native thread/conversation/session ID captured for cold `--resume` fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_session_id: Option<String>,
    /// Whether this turn reused an existing live warm CLI process from `WarmSessionPool`.
    #[serde(default)]
    pub warm_hit: bool,
    /// Provider conversation continuity observed by the warm-session owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_trace: Option<ProviderSessionTrace>,
}

/// Session continuity evidence for a warm CLI turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSessionTrace {
    /// Provider session ID available before this turn, if one existed.
    #[serde(default)]
    pub previous_provider_session_id: Option<String>,
    /// Whether Runner passed the previous ID to a newly started CLI process.
    pub resume_attempted: bool,
    pub outcome: ProviderSessionTraceOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_reason: Option<ProviderSessionReplacementReason>,
}

/// Outcome visible from the Runner's process and provider session IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSessionTraceOutcome {
    /// The existing live provider process was reused; the IDs remain separately observable.
    WarmProcessReused,
    /// A newly started process returned the same provider session ID that Runner requested.
    Resumed,
    /// No prior provider session ID was available and a new one was returned.
    StartedNew,
    /// Runner requested the prior ID but the provider returned a different one.
    Replaced,
}

/// Known reason a prior provider conversation was replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSessionReplacementReason {
    /// Codex's prior session lived in a temporary isolated home that was removed on eviction.
    EvictedIsolatedCodexHome,
    /// The provider returned a different session ID than the one Runner requested.
    ProviderReturnedDifferentSession,
}

/// Health response for `GET /healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub boot_id: String,
    /// Unique for this Runner daemon process, unlike the OS boot identifier.
    #[serde(default)]
    pub runner_instance_id: String,
    pub active_runs: usize,
    pub max_concurrent_runs: usize,
}

/// Cancel response for `POST /v1/runs/{run_id}/cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelRunResponse {
    pub run_id: String,
    pub cancelled: bool,
}

/// Process cleanup evidence attached to a run response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessReclamationOutcome {
    /// The process was not spawned; retrying with a new run ID is safe.
    NotStarted,
    /// The owned process group was drained and its pinned leader was reaped.
    Reaped,
    /// The turn settled cleanly and the persistent process remains retained in `WarmSessionPool`.
    WarmRetained,
    /// Dispatch or complete process-tree reclamation could not be confirmed.
    #[default]
    Unconfirmed,
}

/// Outcome of a protected run registration, cancellation, or receipt lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedRunOutcome {
    /// A permanent tombstone prevents this run ID from ever being dispatched
    /// by this Runner instance.
    NoDispatch,
    /// The process group was drained and its leader was reaped.
    Reaped,
    /// A registered attempt has no final reclamation proof yet.
    Pending,
    /// No retained evidence exists, or the bounded registry could not issue it.
    Unknown,
}

/// Protected Runner evidence bound to one daemon instance and run ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedRunReceipt {
    pub runner_instance_id: String,
    pub run_id: String,
    pub outcome: ProtectedRunOutcome,
    #[serde(default)]
    pub process_identity: Option<ProtectedProcessIdentity>,
}

/// OS ownership identity reported only after Runner verified it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedProcessIdentity {
    pub pid: u32,
    pub pgid: u32,
    pub boot_id: String,
    pub process_start_time: String,
}

/// Instance binding required by protected cancellation and receipt endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedRunBinding {
    pub target_runner_instance_id: String,
}

/// HTTP error payload for `INVALID_CLI_PATH` and validation failures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub code: String,
    pub message: String,
}

/// Typed validation error when checking CLI binary paths.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct InvalidCliPathError {
    message: String,
}

impl InvalidCliPathError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Typed validation error for malformed [`CliRunRequest`] payloads.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct InvalidRunRequestError {
    message: String,
}

impl InvalidRunRequestError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Validated non-secret environment context ready for child process assembly.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ValidatedEnvContext {
    pub workspace_id: Option<String>,
    pub dag_run_id: Option<String>,
    pub dag_member_id: Option<String>,
    pub orchestration_backend_addr: Option<SocketAddr>,
    pub bearer_file: Option<PathBuf>,
}

impl fmt::Debug for ValidatedEnvContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedEnvContext")
            .field("workspace_id", &self.workspace_id)
            .field("dag_run_id", &self.dag_run_id)
            .field("dag_member_id", &self.dag_member_id)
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

/// Validate syntactic invariants of a [`CliRunRequest`].
///
/// Workspace path validity and binary resolution are handled after concurrency
/// admission so they produce structured [`CliRunResponse`] failures when invalid.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if `run_id`, `model_id`, `effect`,
/// `prompt`, `timeout_ms`, or `env_context` violate safety bounds.
pub fn validate_run_request(
    request: &CliRunRequest,
) -> Result<ValidatedEnvContext, InvalidRunRequestError> {
    validate_run_request_with_excluded(request, None)
}

/// Validate syntactic invariants of a [`CliRunRequest`] while enforcing an
/// optional runtime-configured `excluded_build_root` alongside environment overrides.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if `run_id`, `model_id`, `effect`,
/// `prompt`, `timeout_ms`, `image_paths`, `output_json_schema`, warm-session fields,
/// or `env_context` violate safety bounds.
pub fn validate_run_request_with_excluded(
    request: &CliRunRequest,
    configured_excluded_root: Option<&Path>,
) -> Result<ValidatedEnvContext, InvalidRunRequestError> {
    validate_run_request_with_policy(request, configured_excluded_root, None)
}

/// Compute the dynamic post-prompt first-event watchdog budget clamped to
/// `[MIN_FIRST_EVENT_TIMEOUT_MS, MAX_FIRST_EVENT_TIMEOUT_MS]` (`45s..=180s`).
#[must_use]
pub fn compute_dynamic_first_event_timeout_ms(prompt_bytes: usize, active_runs: usize) -> u64 {
    let prompt_chunks = u64::try_from(prompt_bytes / 16_384).unwrap_or(u64::MAX);
    let active_extra = u64::try_from(active_runs.saturating_sub(1)).unwrap_or(u64::MAX);
    MIN_FIRST_EVENT_TIMEOUT_MS
        .saturating_add(prompt_chunks.saturating_mul(5_000))
        .saturating_add(active_extra.saturating_mul(15_000))
        .clamp(MIN_FIRST_EVENT_TIMEOUT_MS, MAX_FIRST_EVENT_TIMEOUT_MS)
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

/// Validate syntactic invariants of a [`CliRunRequest`] while enforcing an optional
/// runtime `excluded_build_root` and optional authoritative [`ModelCatalogPolicy`].
///
/// When `catalog_policy` is `Some`, model retirement is governed exclusively by that
/// policy snapshot rather than Runner's built-in fallback list.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if any field violates syntax, policy, or size bounds.
pub fn validate_run_request_with_policy(
    request: &CliRunRequest,
    configured_excluded_root: Option<&Path>,
    catalog_policy: Option<&ModelCatalogPolicy>,
) -> Result<ValidatedEnvContext, InvalidRunRequestError> {
    validate_run_id(&request.run_id)?;
    if let Some(instance_id) = request.target_runner_instance_id.as_deref() {
        validate_runner_instance_id(instance_id)?;
    }
    validate_model_token_syntax(&request.model_id)?;
    let is_retired = match catalog_policy {
        Some(policy) => policy.is_model_retired(&request.model_id),
        None => is_retired_model_id(&request.model_id),
    };
    if is_retired {
        return Err(InvalidRunRequestError::new(format!(
            "model_id {:?} is retired and cannot be executed",
            request.model_id
        )));
    }
    validate_effect_token(&request.effect)?;
    validate_prompt(&request.prompt)?;
    if request.timeout_ms == Some(0) {
        return Err(InvalidRunRequestError::new(
            "timeout_ms must be greater than zero when provided",
        ));
    }
    if let Some(wait_ms) = request.acquire_timeout_ms
        && wait_ms > MAX_ACQUIRE_TIMEOUT_MS
    {
        return Err(InvalidRunRequestError::new(format!(
            "acquire_timeout_ms exceeds MAX_ACQUIRE_TIMEOUT_MS ({MAX_ACQUIRE_TIMEOUT_MS}ms)"
        )));
    }
    if let Some(schema) = request.output_json_schema.as_ref() {
        validate_output_json_schema(schema)?;
    }
    if let Some(session_key) = request.session_key.as_deref() {
        validate_session_key(session_key)?;
        if session_key.starts_with("dag:") && request.driver_epoch.is_none() {
            return Err(InvalidRunRequestError::new(
                "driver_epoch is required for dag: warm session_key",
            ));
        }
    }
    if let Some(ttl_ms) = request.keep_alive_ttl_ms
        && (ttl_ms == 0 || ttl_ms > MAX_WARM_SESSION_TTL_MS)
    {
        return Err(InvalidRunRequestError::new(format!(
            "keep_alive_ttl_ms must be within 1..={MAX_WARM_SESSION_TTL_MS}"
        )));
    }
    if let Some(resume_id) = request.resume_provider_session_id.as_deref() {
        validate_resume_session_id(resume_id)?;
    }
    if let Some(profile_hash) = request.mcp_profile_hash.as_deref() {
        validate_mcp_profile_hash(profile_hash)?;
    }
    if let Some(mount_policy) = request.mcp_mount_policy.as_ref() {
        validate_mcp_mount_policy(mount_policy)?;
    }
    if let Some(epoch) = request.driver_epoch
        && epoch < 0
    {
        return Err(InvalidRunRequestError::new(
            "driver_epoch must be non-negative when provided",
        ));
    }
    if let Some(first_ms) = request.first_event_timeout_ms
        && (first_ms == 0 || first_ms > MAX_FIRST_EVENT_TIMEOUT_MS)
    {
        return Err(InvalidRunRequestError::new(format!(
            "first_event_timeout_ms must be within 1..={MAX_FIRST_EVENT_TIMEOUT_MS}"
        )));
    }
    if !request.image_paths.is_empty() {
        crate::path_guard::validate_image_paths_with_excluded(
            &request.image_paths,
            configured_excluded_root,
        )
        .map_err(InvalidRunRequestError::new)?;
    }
    match &request.env_context {
        Some(ctx) => validate_env_context(ctx, configured_excluded_root),
        None => Ok(ValidatedEnvContext::default()),
    }
}

/// Validate the per-process Runner instance identifier.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] for malformed or nil UUID values.
pub fn validate_runner_instance_id(instance_id: &str) -> Result<(), InvalidRunRequestError> {
    if instance_id.len() > MAX_RUNNER_INSTANCE_ID_BYTES {
        return Err(InvalidRunRequestError::new(
            "target_runner_instance_id must be a non-nil UUID",
        ));
    }
    match Uuid::parse_str(instance_id) {
        Ok(parsed) if !parsed.is_nil() => Ok(()),
        _ => Err(InvalidRunRequestError::new(
            "target_runner_instance_id must be a non-nil UUID",
        )),
    }
}

fn is_safe_bounded_ident(value: &str, max_bytes: usize, forbid_leading_dash: bool) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.trim() == value
        && (!forbid_leading_dash || !value.starts_with('-'))
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

/// Validate a `run_id` identifier.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if empty, oversized, or containing unsafe characters.
pub fn validate_run_id(run_id: &str) -> Result<(), InvalidRunRequestError> {
    if !is_safe_bounded_ident(run_id, MAX_RUN_ID_BYTES, false) {
        return Err(InvalidRunRequestError::new(
            "run_id must be a bounded identifier of [A-Za-z0-9._:-]",
        ));
    }
    Ok(())
}

fn normalized_model_base(model_id: &str) -> String {
    let trimmed = model_id.trim();
    let after_slash = trimmed.rsplit('/').next().unwrap_or(trimmed);
    after_slash
        .split(':')
        .next()
        .unwrap_or(after_slash)
        .to_ascii_lowercase()
}

/// Return whether `model_id` belongs to Runner's built-in fallback retired model
/// list (`gpt-5*`, `gpt-6-sol` [excluding `gpt-6.1-sol` and `gpt-6.2-sol`], or
/// `gemini-3.8-flash*` / `gemini-3-8-flash*`). Used only when no authoritative
/// [`ModelCatalogPolicy`] snapshot has been configured.
#[must_use]
pub fn is_retired_model_id(model_id: &str) -> bool {
    let base = normalized_model_base(model_id);
    base == "gpt-5"
        || base.starts_with("gpt-5.")
        || base.starts_with("gpt-5-")
        || base == "gpt-6-sol"
        || base.starts_with("gpt-6-sol-")
        || base == "gemini-3.8-flash"
        || base.starts_with("gemini-3.8-flash-")
        || base == "gemini-3-8-flash"
        || base.starts_with("gemini-3-8-flash-")
}

fn strip_provider_namespace(model_id: &str) -> &str {
    for prefix in ["agy/", "claude/"] {
        if let Some(head) = model_id.get(..prefix.len())
            && head.eq_ignore_ascii_case(prefix)
        {
            return &model_id[prefix.len()..];
        }
    }
    model_id
}

/// Validate syntactic safety of a CLI model token against flag injection and bounds.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if the token is empty, oversized, starts with `-`
/// (before or after provider namespace stripping), or contains disallowed bytes.
pub fn validate_model_token_syntax(model_id: &str) -> Result<(), InvalidRunRequestError> {
    if model_id.is_empty()
        || model_id.len() > MAX_MODEL_ID_BYTES
        || model_id.starts_with('-')
        || !model_id.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':' | b'+')
        })
    {
        return Err(InvalidRunRequestError::new(
            "model_id must be a bounded safe CLI model token",
        ));
    }
    let stripped = strip_provider_namespace(model_id);
    if stripped.is_empty() || stripped.starts_with('-') {
        return Err(InvalidRunRequestError::new(
            "model_id must remain non-empty and not start with '-' after provider prefix stripping",
        ));
    }
    Ok(())
}

/// Validate syntactic safety of a reasoning effect token against flag injection and bounds.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if the token is empty, oversized, starts with `-`,
/// or contains disallowed bytes.
pub fn validate_effect_token(effect: &str) -> Result<(), InvalidRunRequestError> {
    if effect.is_empty()
        || effect.len() > MAX_EFFECT_BYTES
        || effect.starts_with('-')
        || !effect
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(InvalidRunRequestError::new(
            "effect must be a bounded safe reasoning tier token",
        ));
    }
    Ok(())
}

/// Validate a [`ModelCatalogPolicy`] snapshot pushed via `PUT /v1/cli/config`.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if bounds or CLI token safety rules are violated.
pub fn validate_model_catalog_policy(
    policy: &ModelCatalogPolicy,
) -> Result<(), InvalidRunRequestError> {
    if let Some(version) = policy.catalog_version.as_deref()
        && (version.is_empty()
            || version.len() > MAX_CATALOG_VERSION_BYTES
            || version.trim() != version
            || !version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+')))
    {
        return Err(InvalidRunRequestError::new(
            "catalog_policy.catalog_version must be a bounded safe version token",
        ));
    }
    if policy.retired_model_ids.len() > MAX_CATALOG_POLICY_RETIRED {
        return Err(InvalidRunRequestError::new(format!(
            "catalog_policy.retired_model_ids exceeds bound ({MAX_CATALOG_POLICY_RETIRED})"
        )));
    }
    for retired in &policy.retired_model_ids {
        validate_model_token_syntax(retired)?;
    }
    if policy.models.len() > MAX_CATALOG_POLICY_MODELS {
        return Err(InvalidRunRequestError::new(format!(
            "catalog_policy.models exceeds bound ({MAX_CATALOG_POLICY_MODELS})"
        )));
    }
    for entry in &policy.models {
        validate_model_token_syntax(&entry.id)?;
        if entry.effects.len() > MAX_CATALOG_POLICY_EFFECTS_PER_MODEL {
            return Err(InvalidRunRequestError::new(format!(
                "catalog_policy model {:?} effects exceed bound ({MAX_CATALOG_POLICY_EFFECTS_PER_MODEL})",
                entry.id
            )));
        }
        for eff in &entry.effects {
            validate_effect_token(eff)?;
        }
        if let Some(max_eff) = entry.max_effect.as_deref() {
            validate_effect_token(max_eff)?;
        }
        if let Some(def_eff) = entry.default_effect.as_deref() {
            validate_effect_token(def_eff)?;
        }
    }
    Ok(())
}

/// Validate an optional `output_json_schema` object before passing it to CLI flags.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if the value is not a JSON object, contains invalid
/// top-level JSON Schema structural fields, nests deeper than `MAX_JSON_SCHEMA_DEPTH`, or
/// exceeds `MAX_OUTPUT_JSON_SCHEMA_BYTES`.
pub fn validate_output_json_schema(
    schema: &serde_json::Value,
) -> Result<(), InvalidRunRequestError> {
    let Some(obj) = schema.as_object() else {
        return Err(InvalidRunRequestError::new(
            "output_json_schema must be a JSON object",
        ));
    };
    if !json_depth_within(schema, MAX_JSON_SCHEMA_DEPTH) {
        return Err(InvalidRunRequestError::new(format!(
            "output_json_schema exceeds maximum nesting depth ({MAX_JSON_SCHEMA_DEPTH})"
        )));
    }
    if let Some(type_val) = obj.get("type") {
        let is_valid_primitive = |s: &str| {
            matches!(
                s,
                "object" | "array" | "string" | "number" | "integer" | "boolean" | "null"
            )
        };
        let valid_type = match type_val {
            serde_json::Value::String(s) => is_valid_primitive(s),
            serde_json::Value::Array(items) if !items.is_empty() => items
                .iter()
                .all(|item| item.as_str().is_some_and(is_valid_primitive)),
            _ => false,
        };
        if !valid_type {
            return Err(InvalidRunRequestError::new(
                "output_json_schema.type must be a valid JSON Schema primitive type or non-empty array thereof",
            ));
        }
    }
    if let Some(required_val) = obj.get("required") {
        let valid_required = required_val
            .as_array()
            .is_some_and(|arr| arr.iter().all(serde_json::Value::is_string));
        if !valid_required {
            return Err(InvalidRunRequestError::new(
                "output_json_schema.required must be an array of strings",
            ));
        }
    }
    if let Some(props_val) = obj.get("properties") {
        let valid_props = props_val
            .as_object()
            .is_some_and(|map| map.values().all(|v| v.is_object() || v.is_boolean()));
        if !valid_props {
            return Err(InvalidRunRequestError::new(
                "output_json_schema.properties must map property names to JSON Schema objects",
            ));
        }
    }
    let serialized = serde_json::to_string(schema).map_err(|err| {
        InvalidRunRequestError::new(format!("output_json_schema serialization failed: {err}"))
    })?;
    if serialized.len() > MAX_OUTPUT_JSON_SCHEMA_BYTES {
        return Err(InvalidRunRequestError::new(format!(
            "output_json_schema exceeds MAX_OUTPUT_JSON_SCHEMA_BYTES ({MAX_OUTPUT_JSON_SCHEMA_BYTES} bytes)"
        )));
    }
    if serialized.as_bytes().contains(&0) {
        return Err(InvalidRunRequestError::new(
            "output_json_schema cannot contain NUL bytes",
        ));
    }
    Ok(())
}

fn json_depth_within(value: &serde_json::Value, remaining: usize) -> bool {
    if remaining == 0 {
        return false;
    }
    match value {
        serde_json::Value::Array(items) => items
            .iter()
            .all(|item| json_depth_within(item, remaining - 1)),
        serde_json::Value::Object(map) => map
            .values()
            .all(|val| json_depth_within(val, remaining - 1)),
        _ => true,
    }
}

/// Validate a warm `session_key` identifier.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if empty, oversized, starting with `-`, or unsafe.
pub fn validate_session_key(key: &str) -> Result<(), InvalidRunRequestError> {
    if !is_safe_bounded_ident(key, MAX_SESSION_KEY_BYTES, true) {
        return Err(InvalidRunRequestError::new(
            "session_key must be a bounded identifier of [A-Za-z0-9._:-] not starting with '-'",
        ));
    }
    Ok(())
}

/// Validate a provider-native `resume_provider_session_id` token against flag injection.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if empty, oversized, starting with `-`, or unsafe.
pub fn validate_resume_session_id(id: &str) -> Result<(), InvalidRunRequestError> {
    if !is_safe_bounded_ident(id, MAX_RESUME_SESSION_ID_BYTES, true) {
        return Err(InvalidRunRequestError::new(
            "resume_provider_session_id must be a bounded safe token not starting with '-'",
        ));
    }
    Ok(())
}

/// Validate an opaque `mcp_profile_hash` token.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if empty, oversized, or containing unsafe characters.
pub fn validate_mcp_profile_hash(hash: &str) -> Result<(), InvalidRunRequestError> {
    if !is_safe_bounded_ident(hash, MAX_MCP_PROFILE_HASH_BYTES, false) {
        return Err(InvalidRunRequestError::new(
            "mcp_profile_hash must be a bounded identifier of [A-Za-z0-9._:-]",
        ));
    }
    Ok(())
}

/// Validate a pre-registered MCP `server_id` (safe across TOML dotted keys,
/// Claude `mcp__<id>__*` tool patterns, AGY `mcp(<id>/*)`, and URL path segments).
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if empty, oversized, or outside `[A-Za-z0-9][A-Za-z0-9_-]*`.
pub fn validate_mcp_server_id(server_id: &str) -> Result<(), InvalidRunRequestError> {
    let bytes = server_id.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_MCP_SERVER_ID_BYTES
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(InvalidRunRequestError::new(
            "server_id must be a bounded identifier matching [A-Za-z0-9][A-Za-z0-9_-]*",
        ));
    }
    Ok(())
}

/// Validate a per-run [`McpMountPolicy`].
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if server count exceeds bounds or any ID is malformed.
pub fn validate_mcp_mount_policy(policy: &McpMountPolicy) -> Result<(), InvalidRunRequestError> {
    if policy.server_ids.len() > MAX_MCP_SERVERS {
        return Err(InvalidRunRequestError::new(format!(
            "mcp_mount_policy.server_ids exceeds bound ({MAX_MCP_SERVERS})"
        )));
    }
    for server_id in &policy.server_ids {
        validate_mcp_server_id(server_id)?;
    }
    if let Some(role) = policy.role.as_deref()
        && (role.is_empty()
            || role.len() > MAX_MCP_MOUNT_ROLE_BYTES
            || !role
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
    {
        return Err(InvalidRunRequestError::new(format!(
            "mcp_mount_policy.role must be 1..={MAX_MCP_MOUNT_ROLE_BYTES} characters of [A-Za-z0-9_-]"
        )));
    }
    if let Some(digest) = policy.tool_acl_digest.as_deref()
        && (digest.is_empty()
            || digest.len() > MAX_MCP_ACL_DIGEST_BYTES
            || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(InvalidRunRequestError::new(format!(
            "mcp_mount_policy.tool_acl_digest must be 1..={MAX_MCP_ACL_DIGEST_BYTES} ASCII hex chars"
        )));
    }
    Ok(())
}

/// Validate and canonicalize pre-registered [`McpServerRegistration`] entries.
///
/// # Errors
/// Returns [`InvalidRunRequestError`] if bounds, executable paths, URLs, or env keys
/// violate fail-closed safety rules.
pub fn validate_mcp_server_registrations(
    servers: &[McpServerRegistration],
    configured_excluded_root: Option<&Path>,
) -> Result<Vec<McpServerRegistration>, InvalidRunRequestError> {
    if servers.len() > MAX_MCP_SERVERS {
        return Err(InvalidRunRequestError::new(format!(
            "mcp_servers exceeds maximum count ({MAX_MCP_SERVERS})"
        )));
    }
    let mut seen_ids = HashSet::with_capacity(servers.len());
    let mut normalized = Vec::with_capacity(servers.len());
    for entry in servers {
        validate_mcp_server_id(&entry.server_id)?;
        let lowered = entry.server_id.to_ascii_lowercase();
        if !seen_ids.insert(lowered) {
            return Err(InvalidRunRequestError::new(format!(
                "duplicate mcp server_id {:?}",
                entry.server_id
            )));
        }
        let transport = match &entry.transport {
            McpTransportConfig::Stdio { command, args, env } => {
                let valid_cmd = crate::path_guard::validate_cli_executable_path_with_excluded(
                    command,
                    configured_excluded_root,
                )
                .map_err(|err| {
                    InvalidRunRequestError::new(format!(
                        "mcp server {:?} command invalid: {err}",
                        entry.server_id
                    ))
                })?;
                validate_mcp_stdio_args(&entry.server_id, args)?;
                validate_mcp_stdio_env(&entry.server_id, env)?;
                McpTransportConfig::Stdio {
                    command: valid_cmd.to_string_lossy().into_owned(),
                    args: args.clone(),
                    env: env.clone(),
                }
            }
            McpTransportConfig::StreamableHttp { url } => {
                let clean_url = validate_mcp_http_url(&entry.server_id, url)?;
                McpTransportConfig::StreamableHttp { url: clean_url }
            }
        };
        let workspace_ids =
            validate_mcp_scope_workspaces(&entry.server_id, entry.scope, &entry.workspace_ids)?;
        let pinned_tools = validate_pinned_mcp_tools(&entry.server_id, &entry.pinned_tools)?;
        normalized.push(McpServerRegistration {
            server_id: entry.server_id.clone(),
            transport,
            access_class: entry.access_class,
            enabled: entry.enabled,
            scope: entry.scope,
            workspace_ids,
            pinned_tools,
        });
    }
    Ok(normalized)
}

fn validate_pinned_mcp_tools(
    server_id: &str,
    pins: &[PinnedMcpTool],
) -> Result<Vec<PinnedMcpTool>, InvalidRunRequestError> {
    if pins.len() > MAX_MCP_PINNED_TOOLS {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} pinned_tools exceeds bound ({MAX_MCP_PINNED_TOOLS})"
        )));
    }
    let mut seen_names = HashSet::with_capacity(pins.len());
    let mut normalized = Vec::with_capacity(pins.len());
    for pin in pins {
        let trimmed_name = pin.tool_name.trim();
        if trimmed_name.is_empty()
            || trimmed_name != pin.tool_name
            || pin.tool_name.len() > MAX_MCP_TOOL_NAME_BYTES
            || pin.tool_name.chars().any(char::is_control)
            || pin.tool_name.as_bytes().contains(&0)
        {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} pinned_tools entry has invalid tool_name"
            )));
        }
        if !seen_names.insert(pin.tool_name.clone()) {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} duplicate pinned tool {:?}",
                pin.tool_name
            )));
        }
        if pin.input_schema_hash.len() != 64
            || !pin.input_schema_hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} pinned tool {:?} requires 64-char hex input_schema_hash",
                pin.tool_name
            )));
        }
        normalized.push(PinnedMcpTool {
            tool_name: pin.tool_name.clone(),
            input_schema_hash: pin.input_schema_hash.to_ascii_lowercase(),
            access: pin.access,
        });
    }
    Ok(normalized)
}

fn validate_mcp_scope_workspaces(
    server_id: &str,
    scope: McpScope,
    workspace_ids: &[String],
) -> Result<Vec<String>, InvalidRunRequestError> {
    match scope {
        McpScope::Global => {
            if !workspace_ids.is_empty() {
                return Err(InvalidRunRequestError::new(format!(
                    "mcp server {server_id:?}: global MCP server must not declare workspace_ids"
                )));
            }
            Ok(Vec::new())
        }
        McpScope::Workspace => {
            if workspace_ids.is_empty() || workspace_ids.len() > MAX_MCP_WORKSPACE_IDS {
                return Err(InvalidRunRequestError::new(format!(
                    "mcp server {server_id:?} workspace scope requires 1..={MAX_MCP_WORKSPACE_IDS} workspace_ids"
                )));
            }
            let mut seen = HashSet::with_capacity(workspace_ids.len());
            let mut normalized = Vec::with_capacity(workspace_ids.len());
            for raw in workspace_ids {
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || trimmed.chars().count() > MAX_MCP_WORKSPACE_ID_CHARS
                    || trimmed.chars().any(char::is_control)
                {
                    return Err(InvalidRunRequestError::new(format!(
                        "mcp server {server_id:?} contains an empty, oversized, or control-character workspace_id"
                    )));
                }
                if seen.insert(trimmed.to_ascii_lowercase()) {
                    normalized.push(trimmed.to_owned());
                }
            }
            Ok(normalized)
        }
    }
}

fn validate_mcp_stdio_args(server_id: &str, args: &[String]) -> Result<(), InvalidRunRequestError> {
    if args.len() > MAX_MCP_ARGS {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} args exceed bound ({MAX_MCP_ARGS})"
        )));
    }
    for arg in args {
        if arg.len() > MAX_MCP_ARG_BYTES || arg.as_bytes().contains(&0) {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} contains an oversized or NUL argument"
            )));
        }
    }
    Ok(())
}

fn validate_mcp_stdio_env(
    server_id: &str,
    env: &BTreeMap<String, String>,
) -> Result<(), InvalidRunRequestError> {
    if env.len() > MAX_MCP_ENV_ENTRIES {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} env exceeds bound ({MAX_MCP_ENV_ENTRIES})"
        )));
    }
    for (key, value) in env {
        let bytes = key.as_bytes();
        let valid_key = !bytes.is_empty()
            && bytes.len() <= MAX_MCP_ENV_KEY_BYTES
            && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
            && bytes
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_');
        if !valid_key {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} has invalid env key {key:?}"
            )));
        }
        if FORBIDDEN_MCP_ENV_KEYS.contains(&key.as_str()) {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} cannot override protected env key {key:?}"
            )));
        }
        if value.len() > MAX_MCP_ENV_VALUE_BYTES || value.as_bytes().contains(&0) {
            return Err(InvalidRunRequestError::new(format!(
                "mcp server {server_id:?} env value for {key:?} is oversized or contains NUL"
            )));
        }
    }
    Ok(())
}

fn validate_mcp_http_url(server_id: &str, raw_url: &str) -> Result<String, InvalidRunRequestError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_MCP_URL_BYTES
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'"' | b'\''))
    {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} url is empty, oversized, or contains unsafe characters"
        )));
    }
    let (is_http, after_scheme) = if let Some(rest) = trimmed.strip_prefix("http://") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        (false, rest)
    } else {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} url must use http:// (loopback) or https://"
        )));
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let Some(host) = parse_url_authority(authority) else {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} url must have a valid authority/port without embedded credentials"
        )));
    };
    if is_http && !is_loopback_host(host) {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} plaintext http:// url is restricted to loopback hosts"
        )));
    }
    if crate::mcp_acl::is_forbidden_gateway_admin_mcp_url(trimmed) {
        return Err(InvalidRunRequestError::new(format!(
            "mcp server {server_id:?} url targets internal gateway control MCP and is forbidden"
        )));
    }
    Ok(trimmed.to_owned())
}

fn parse_url_authority(authority: &str) -> Option<&str> {
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if !tail.is_empty() {
            let port_str = tail.strip_prefix(':')?;
            if !is_valid_nonzero_port(port_str) {
                return None;
            }
        }
        return Some(host);
    }
    if authority.contains('[') || authority.contains(']') {
        return None;
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') || !is_valid_nonzero_port(port_str) {
            return None;
        }
        Some(host)
    } else {
        Some(authority)
    }
}

fn is_valid_nonzero_port(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|port| port > 0)
}

fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost")
}

fn validate_prompt(prompt: &str) -> Result<(), InvalidRunRequestError> {
    if prompt.trim().is_empty() {
        return Err(InvalidRunRequestError::new("prompt cannot be empty"));
    }
    if prompt.len() > MAX_CLI_PROMPT_BYTES {
        return Err(InvalidRunRequestError::new(format!(
            "prompt exceeds MAX_CLI_PROMPT_BYTES ({MAX_CLI_PROMPT_BYTES} bytes)"
        )));
    }
    if prompt.as_bytes().contains(&0) {
        return Err(InvalidRunRequestError::new(
            "prompt cannot contain NUL bytes",
        ));
    }
    Ok(())
}

fn validate_context_id(
    value: Option<&str>,
    field: &'static str,
) -> Result<Option<String>, InvalidRunRequestError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_CONTEXT_ID_BYTES
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(InvalidRunRequestError::new(format!(
            "env_context.{field} contains invalid characters"
        )));
    }
    if let Ok(parsed) = Uuid::parse_str(trimmed)
        && parsed.is_nil()
    {
        return Err(InvalidRunRequestError::new(format!(
            "env_context.{field} cannot be nil UUID"
        )));
    }
    Ok(Some(trimmed.to_owned()))
}

fn validate_env_context(
    context: &RunEnvContext,
    configured_excluded_root: Option<&Path>,
) -> Result<ValidatedEnvContext, InvalidRunRequestError> {
    let workspace_id = validate_context_id(context.workspace_id.as_deref(), "workspace_id")?;
    let dag_run_id = validate_context_id(context.dag_run_id.as_deref(), "dag_run_id")?;
    let dag_member_id = validate_context_id(context.dag_member_id.as_deref(), "dag_member_id")?;
    let orchestration_backend_addr = match context.orchestration_backend_addr.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let addr: SocketAddr = raw.trim().parse().map_err(|_| {
                InvalidRunRequestError::new(
                    "env_context.orchestration_backend_addr must be a valid socket address",
                )
            })?;
            if !addr.ip().is_loopback() || addr.port() == 0 {
                return Err(InvalidRunRequestError::new(
                    "env_context.orchestration_backend_addr must be a non-zero loopback address",
                ));
            }
            Some(addr)
        }
        _ => None,
    };
    let bearer_file = match context.bearer_file.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let path = PathBuf::from(raw.trim());
            crate::path_guard::validate_bearer_file_with_excluded(&path, configured_excluded_root)
                .map_err(InvalidRunRequestError::new)?;
            Some(path)
        }
        _ => None,
    };
    Ok(ValidatedEnvContext {
        workspace_id,
        dag_run_id,
        dag_member_id,
        orchestration_backend_addr,
        bearer_file,
    })
}

/// Truncate a string to at most `max_chars` leading Unicode scalar values.
#[must_use]
pub fn truncate_prefix_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    text.chars().take(max_chars).collect()
}

/// Truncate a string to at most `max_chars` trailing Unicode scalar values.
#[must_use]
pub fn truncate_suffix_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    text.chars().skip(count - max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn unbounded_execution_timeout_sentinel_has_no_runner_deadline() -> TestResult {
        let mut request: CliRunRequest = serde_json::from_str(
            r#"{"run_id":"run-unbounded","provider":"codex","model_id":"gpt-6.2-astra","effect":"high","prompt":"hi","timeout_ms":86400000}"#,
        )?;
        assert_eq!(request.effective_timeout_ms(), None);
        request.timeout_ms = Some(120_000);
        assert_eq!(request.effective_timeout_ms(), Some(120_000));
        Ok(())
    }

    #[test]
    fn run_request_rejects_oversized_prompt_and_nul_bytes() {
        let base = CliRunRequest {
            run_id: "run-1".to_owned(),
            target_runner_instance_id: None,
            provider: CliProvider::Agy,
            binary_override: None,
            model_id: "gemini-4-hydrogen".to_owned(),
            effect: "high".to_owned(),
            workspace_path: None,
            approval_mode: ApprovalMode::ReadOnly,
            enable_web_search: false,
            prompt: "a".repeat(MAX_CLI_PROMPT_BYTES + 1),
            timeout_ms: None,
            env_context: None,
            image_paths: Vec::new(),
            cancel_on_disconnect: None,
            priority_lane: None,
            acquire_timeout_ms: None,
            output_json_schema: None,
            session_key: None,
            keep_alive_ttl_ms: None,
            resume_provider_session_id: None,
            mcp_profile_hash: None,
            mcp_mount_policy: None,
            driver_epoch: None,
            first_event_timeout_ms: None,
        };
        assert!(validate_run_request(&base).is_err());

        let mut nul_req = base;
        nul_req.prompt = "hello\0world".to_owned();
        assert!(validate_run_request(&nul_req).is_err());
    }

    #[test]
    fn protected_runner_instance_id_must_be_non_nil_uuid() -> TestResult {
        let valid = Uuid::new_v4().to_string();
        validate_runner_instance_id(&valid)?;
        assert!(validate_runner_instance_id("00000000-0000-0000-0000-000000000000").is_err());
        assert!(validate_runner_instance_id("runner-one").is_err());
        Ok(())
    }

    #[test]
    fn run_request_rejects_retired_models_and_allows_active_catalog() -> TestResult {
        let make_req = |provider: CliProvider, model_id: &str| CliRunRequest {
            run_id: "run-model-check".to_owned(),
            target_runner_instance_id: None,
            provider,
            binary_override: None,
            model_id: model_id.to_owned(),
            effect: "high".to_owned(),
            workspace_path: None,
            approval_mode: ApprovalMode::ReadOnly,
            enable_web_search: false,
            prompt: "check model".to_owned(),
            timeout_ms: None,
            env_context: None,
            image_paths: Vec::new(),
            cancel_on_disconnect: None,
            priority_lane: None,
            acquire_timeout_ms: None,
            output_json_schema: None,
            session_key: None,
            keep_alive_ttl_ms: None,
            resume_provider_session_id: None,
            mcp_profile_hash: None,
            mcp_mount_policy: None,
            driver_epoch: None,
            first_event_timeout_ms: None,
        };

        for (provider, retired) in [
            (CliProvider::Codex, "gpt-5"),
            (CliProvider::Codex, "gpt-5.4"),
            (CliProvider::Codex, "gpt-5.6-sol"),
            (CliProvider::Codex, "gpt-5.6-terra"),
            (CliProvider::Codex, "GPT-5.6-SOL"),
            (CliProvider::Codex, "gpt-6-sol"),
            (CliProvider::Codex, "gpt-6-sol-high"),
            (CliProvider::Codex, "gpt-6-sol:xhigh"),
            (CliProvider::Agy, "gemini-3.8-flash"),
            (CliProvider::Agy, "gemini-3.8-flash-low"),
            (CliProvider::Agy, "gemini-3-8-flash"),
            (CliProvider::Agy, "gemini-3-8-flash-high"),
        ] {
            let err = validate_run_request(&make_req(provider, retired))
                .err()
                .ok_or_else(|| format!("expected retired model {retired} to be rejected"))?;
            assert!(
                err.to_string().contains("retired"),
                "unexpected error for {retired}: {err}"
            );
        }

        for (provider, active) in [
            (CliProvider::Codex, "gpt-6.2-sol"),
            (CliProvider::Codex, "gpt-6.2-astra"),
            (CliProvider::Codex, "gpt-6.1-terra"),
            (CliProvider::Codex, "gpt-6.1-sol"),
            (CliProvider::Codex, "gpt-6-astra"),
            (CliProvider::Codex, "gpt-6-luna"),
            (CliProvider::Agy, "agy/claude-opus-5-5"),
            (CliProvider::Agy, "agy/claude-sonnet-5-5"),
            (CliProvider::Agy, "claude-opus-5-5"),
            (CliProvider::Agy, "claude-sonnet-5-5"),
            (CliProvider::Agy, "gemini-4-hydrogen"),
            (CliProvider::Agy, "gemini-4-neon"),
            (CliProvider::Agy, "gemini-4-carbon"),
            (CliProvider::Agy, "gemini-4-argon"),
            (CliProvider::Claude, "claude-fable-5-2"),
            (CliProvider::Claude, "claude-opus-5-5"),
            (CliProvider::Claude, "claude-sonnet-5-5"),
            (CliProvider::Claude, "claude-haiku-5-5"),
        ] {
            validate_run_request(&make_req(provider, active))?;
        }
        Ok(())
    }

    #[test]
    fn validate_run_request_rejects_flag_injection_after_provider_prefix_stripping() {
        let make_req = |provider: CliProvider, model_id: &str| CliRunRequest {
            run_id: "run-model-prefix-flag".to_owned(),
            target_runner_instance_id: None,
            provider,
            binary_override: None,
            model_id: model_id.to_owned(),
            effect: "high".to_owned(),
            workspace_path: None,
            approval_mode: ApprovalMode::ReadOnly,
            enable_web_search: false,
            prompt: "hello".to_owned(),
            timeout_ms: None,
            env_context: None,
            image_paths: Vec::new(),
            cancel_on_disconnect: None,
            priority_lane: None,
            acquire_timeout_ms: None,
            output_json_schema: None,
            session_key: None,
            keep_alive_ttl_ms: None,
            resume_provider_session_id: None,
            mcp_profile_hash: None,
            mcp_mount_policy: None,
            driver_epoch: None,
            first_event_timeout_ms: None,
        };

        for (provider, bad_model) in [
            (CliProvider::Agy, "agy/--dangerously-skip-permissions"),
            (CliProvider::Agy, "AGY/-m"),
            (CliProvider::Agy, "agy/"),
            (CliProvider::Claude, "claude/--permission-mode"),
            (CliProvider::Claude, "CLAUDE/-p"),
            (CliProvider::Claude, "claude/"),
        ] {
            assert!(
                validate_run_request(&make_req(provider, bad_model)).is_err(),
                "expected flag-injecting model_id {bad_model:?} to be rejected"
            );
        }
    }

    #[test]
    fn env_context_validates_dag_run_and_member_ids() -> TestResult {
        let valid_json = r#"{
            "run_id": "run-dag-ctx",
            "provider": "codex",
            "model_id": "gpt-6.2-astra",
            "effect": "high",
            "prompt": "hello",
            "env_context": {
                "workspace_id": "ws-1",
                "dag_run_id": "dag-run-42",
                "dag_member_id": "node:worker_1"
            }
        }"#;
        let parsed: CliRunRequest = serde_json::from_str(valid_json)?;
        let validated = validate_run_request(&parsed)?;
        assert_eq!(validated.dag_run_id.as_deref(), Some("dag-run-42"));
        assert_eq!(validated.dag_member_id.as_deref(), Some("node:worker_1"));

        let mut nil_dag_run = parsed.clone();
        nil_dag_run.env_context = Some(RunEnvContext {
            dag_run_id: Some("00000000-0000-0000-0000-000000000000".to_owned()),
            ..RunEnvContext::default()
        });
        let err = validate_run_request(&nil_dag_run)
            .err()
            .ok_or("expected nil UUID dag_run_id to fail")?;
        assert_eq!(err.to_string(), "env_context.dag_run_id cannot be nil UUID");

        let mut bad_member = parsed;
        bad_member.env_context = Some(RunEnvContext {
            dag_member_id: Some("bad/member$id".to_owned()),
            ..RunEnvContext::default()
        });
        let err = validate_run_request(&bad_member)
            .err()
            .ok_or("expected invalid dag_member_id characters to fail")?;
        assert_eq!(
            err.to_string(),
            "env_context.dag_member_id contains invalid characters"
        );
        Ok(())
    }

    #[test]
    fn cancel_on_disconnect_policy_defaults_safely_by_caller_class_and_honors_override()
    -> TestResult {
        let legacy: CliRunRequest = serde_json::from_str(
            r#"{"run_id":"r-1","provider":"codex","model_id":"gpt-6.2-astra","effect":"high","prompt":"hi"}"#,
        )?;
        assert!(legacy.effective_cancel_on_disconnect());

        let mut legacy_decoupled = legacy.clone();
        legacy_decoupled.cancel_on_disconnect = Some(false);
        assert!(!legacy_decoupled.effective_cancel_on_disconnect());

        let mut protected = legacy.clone();
        protected.target_runner_instance_id = Some(Uuid::new_v4().to_string());
        assert!(!protected.effective_cancel_on_disconnect());
        protected.cancel_on_disconnect = Some(true);
        assert!(protected.effective_cancel_on_disconnect());

        let mut dag_run = legacy;
        dag_run.env_context = Some(RunEnvContext {
            dag_run_id: Some("dag-run-99".to_owned()),
            ..RunEnvContext::default()
        });
        assert!(!dag_run.effective_cancel_on_disconnect());
        assert_eq!(
            dag_run.effective_priority_lane(),
            ExecutionPriorityLane::BackgroundDag
        );
        dag_run.priority_lane = Some(ExecutionPriorityLane::Interactive);
        assert_eq!(
            dag_run.effective_priority_lane(),
            ExecutionPriorityLane::Interactive
        );
        Ok(())
    }

    #[test]
    fn r5_catalog_policy_ssot_schema_and_r1_session_token_boundaries() -> TestResult {
        let policy = ModelCatalogPolicy {
            catalog_version: Some("2026.12.4".to_owned()),
            retired_model_ids: vec!["legacy-custom-1".to_owned()],
            models: vec![CatalogModelPolicyEntry {
                id: "gpt-5.4".to_owned(),
                provider: Some(CliProvider::Codex),
                effects: vec!["low".to_owned(), "high".to_owned()],
                max_effect: Some("high".to_owned()),
                default_effect: Some("high".to_owned()),
            }],
        };
        validate_model_catalog_policy(&policy)?;

        let mut req: CliRunRequest = serde_json::from_str(
            r#"{"run_id":"r-ssot","provider":"codex","model_id":"gpt-5.4","effect":"high","prompt":"hi"}"#,
        )?;
        // Without policy snapshot, built-in fallback retires gpt-5.4; with SSOT policy, policy governs!
        assert!(validate_run_request(&req).is_err());
        validate_run_request_with_policy(&req, None, Some(&policy))?;

        // Policy-retired model (and suffixed variant) is rejected, while syntax guard still blocks flags.
        req.model_id = "legacy-custom-1-high".to_owned();
        assert!(validate_run_request_with_policy(&req, None, Some(&policy)).is_err());
        req.model_id = "agy/--inject".to_owned();
        assert!(validate_run_request_with_policy(&req, None, Some(&policy)).is_err());

        // output_json_schema rejects non-objects, bad type, bad required, and oversized payloads.
        req.model_id = "gpt-6.2-astra".to_owned();
        for bad_schema in [
            serde_json::json!("not-an-object"),
            serde_json::json!([1, 2, 3]),
            serde_json::json!({"type": "unknown_type"}),
            serde_json::json!({"type": "object", "required": [123]}),
            serde_json::json!({"type": "object", "properties": {"a": "not-a-schema"}}),
        ] {
            req.output_json_schema = Some(bad_schema);
            assert!(validate_run_request(&req).is_err());
        }
        req.output_json_schema = Some(serde_json::json!({
            "type": "object",
            "properties": {"verdict": {"type": "string"}},
            "required": ["verdict"]
        }));
        validate_run_request(&req)?;

        // Warm session & queue wait boundaries fail closed.
        req.acquire_timeout_ms = Some(MAX_ACQUIRE_TIMEOUT_MS + 1);
        assert!(validate_run_request(&req).is_err());
        req.acquire_timeout_ms = Some(1_000);

        req.session_key = Some("-flag-inject".to_owned());
        assert!(validate_run_request(&req).is_err());
        req.session_key = Some("dag:run-1:member-a".to_owned());
        req.driver_epoch = None;
        assert!(validate_run_request(&req).is_err());
        req.driver_epoch = Some(1);
        validate_run_request(&req)?;
        req.session_key = Some("room:42_a".to_owned());
        req.driver_epoch = None;
        req.keep_alive_ttl_ms = Some(0);
        assert!(validate_run_request(&req).is_err());
        req.keep_alive_ttl_ms = Some(30_000);
        req.resume_provider_session_id = Some("--resume-evil".to_owned());
        assert!(validate_run_request(&req).is_err());
        req.resume_provider_session_id = Some("thread_abc-123".to_owned());
        validate_run_request(&req)?;
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn r2_mcp_registration_validation_redaction_and_read_only_mount_policy_invariants()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut valid_env = BTreeMap::new();
        valid_env.insert("ALEXANDRIA_TOKEN".to_owned(), "secret-token-xyz".to_owned());
        let valid_stdio = McpServerRegistration {
            server_id: "alexandria_ro".to_owned(),
            transport: McpTransportConfig::Stdio {
                command: "/bin/sh".to_owned(),
                args: vec!["-c".to_owned(), "echo ok".to_owned()],
                env: valid_env,
            },
            access_class: McpAccessClass::ReadOnly,
            enabled: true,
            scope: McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: Vec::new(),
        };
        let valid_http = McpServerRegistration {
            server_id: "remote-write".to_owned(),
            transport: McpTransportConfig::StreamableHttp {
                url: "https://mcp.example.com/rpc".to_owned(),
            },
            access_class: McpAccessClass::WriteCapable,
            enabled: true,
            scope: McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: Vec::new(),
        };
        let valid_loopback_http = McpServerRegistration {
            server_id: "local-http".to_owned(),
            transport: McpTransportConfig::StreamableHttp {
                url: "http://127.0.0.1:9001/mcp".to_owned(),
            },
            access_class: McpAccessClass::ReadOnly,
            enabled: true,
            scope: McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: Vec::new(),
        };
        validate_mcp_server_registrations(
            &[valid_stdio.clone(), valid_http.clone(), valid_loopback_http],
            None,
        )?;

        // Debug & HTTP redaction never leak secret env values.
        let dbg_str = format!("{valid_stdio:?}");
        assert!(!dbg_str.contains("secret-token-xyz"));
        assert!(dbg_str.contains("ALEXANDRIA_TOKEN"));
        let cfg = CliConfig {
            mcp_servers: vec![valid_stdio.clone()],
            ..CliConfig::default()
        };
        let redacted_json = serde_json::to_string(&cfg.redacted_for_http())?;
        assert!(!redacted_json.contains("secret-token-xyz"));
        assert!(redacted_json.contains("[REDACTED]"));
        // Flattened wire JSON round-trips cleanly and rejects unknown keys.
        let round_tripped: CliConfig = serde_json::from_str(&redacted_json)?;
        assert_eq!(round_tripped.mcp_servers.len(), 1);
        assert!(
            serde_json::from_str::<McpServerRegistration>(
                r#"{"server_id":"s1","transport":"streamable_http","url":"https://mcp.example.com/rpc","access_class":"read_only","unexpected":true}"#
            )
            .is_err()
        );

        // Duplicate server_id rejected.
        assert!(
            validate_mcp_server_registrations(&[valid_stdio.clone(), valid_stdio.clone()], None)
                .is_err()
        );

        // Disallowed server_id syntax (flag injection, dots, spaces) rejected.
        for bad_id in ["-inject", "bad.dot", "has space", ""] {
            assert!(validate_mcp_server_id(bad_id).is_err());
        }

        // Dangerous loader / PATH / TMPDIR env overrides rejected.
        for bad_key in [
            "DYLD_INSERT_LIBRARIES",
            "LD_PRELOAD",
            "PATH",
            "TMPDIR",
            "HOME",
        ] {
            let mut bad_env = BTreeMap::new();
            bad_env.insert(bad_key.to_owned(), "/tmp/evil".to_owned());
            let bad_reg = McpServerRegistration {
                server_id: "bad-env".to_owned(),
                transport: McpTransportConfig::Stdio {
                    command: "/bin/sh".to_owned(),
                    args: Vec::new(),
                    env: bad_env,
                },
                access_class: McpAccessClass::ReadOnly,
                enabled: true,
                scope: McpScope::Global,
                workspace_ids: Vec::new(),
                pinned_tools: Vec::new(),
            };
            assert!(validate_mcp_server_registrations(&[bad_reg], None).is_err());
        }

        assert_mcp_http_url_authority_boundaries()?;

        // ApprovalMode::ReadOnly fails closed even when require_read_only_mcp is explicitly false.
        let mut req: CliRunRequest = serde_json::from_str(
            r#"{"run_id":"r-ro-mcp","provider":"codex","model_id":"gpt-6.2-astra","effect":"high","approval_mode":"read-only","prompt":"hi","mcp_mount_policy":{"server_ids":["alexandria_ro"],"require_read_only_mcp":false}}"#,
        )?;
        assert!(req.effective_require_read_only_mcp());
        req.approval_mode = ApprovalMode::WorkspaceWrite;
        assert!(!req.effective_require_read_only_mcp());
        req.mcp_mount_policy = Some(McpMountPolicy {
            server_ids: vec!["alexandria_ro".to_owned()],
            require_read_only_mcp: Some(true),
            role: None,
            tool_acl_digest: None,
        });
        assert!(req.effective_require_read_only_mcp());
        Ok(())
    }

    fn assert_mcp_http_url_authority_boundaries() -> Result<(), Box<dyn std::error::Error>> {
        for good_ipv6 in ["http://[::1]/mcp", "http://[::1]:9001/mcp"] {
            let good_reg = McpServerRegistration {
                server_id: "ipv6-local".to_owned(),
                transport: McpTransportConfig::StreamableHttp {
                    url: good_ipv6.to_owned(),
                },
                access_class: McpAccessClass::ReadOnly,
                enabled: true,
                scope: McpScope::Global,
                workspace_ids: Vec::new(),
                pinned_tools: Vec::new(),
            };
            validate_mcp_server_registrations(&[good_reg], None)?;
        }
        for bad_url in [
            "http://mcp.example.com/rpc",
            "http://[::1].evil.com/mcp",
            "http://[::1]evil/mcp",
            "http://[::1]:0/mcp",
            "http://127.0.0.1:notaport/mcp",
            "http://127.0.0.1:0/mcp",
            "http://127.0.0.1\\evil.com/mcp",
            "http://evil.com?127.0.0.1",
            "http://evil.com#127.0.0.1",
            "https://user:pass@mcp.example.com/rpc",
        ] {
            let bad_http = McpServerRegistration {
                server_id: "insecure-http".to_owned(),
                transport: McpTransportConfig::StreamableHttp {
                    url: bad_url.to_owned(),
                },
                access_class: McpAccessClass::ReadOnly,
                enabled: true,
                scope: McpScope::Global,
                workspace_ids: Vec::new(),
                pinned_tools: Vec::new(),
            };
            assert!(
                validate_mcp_server_registrations(&[bad_http], None).is_err(),
                "expected URL {bad_url:?} to be rejected"
            );
        }
        Ok(())
    }

    #[test]
    fn mcp_scope_serde_validation_workspace_matching_and_fingerprint_boundaries() -> TestResult {
        // Backward-compatible omission defaults to Global + empty workspace_ids, while unknown keys still fail.
        let omitted_json = r#"{"server_id":"legacy_srv","transport":"streamable_http","url":"https://mcp.example.com/rpc","access_class":"read_only"}"#;
        let legacy: McpServerRegistration = serde_json::from_str(omitted_json)?;
        assert_eq!(legacy.scope, McpScope::Global);
        assert!(legacy.workspace_ids.is_empty());
        assert!(legacy.matches_workspace(None));
        assert!(legacy.matches_workspace(Some("ws-any")));

        // Gateway wire format: explicit scope="global" with workspace_ids=[] round-trips and validates.
        let explicit_global: McpServerRegistration = serde_json::from_str(
            r#"{"server_id":"global_srv","transport":"streamable_http","url":"https://mcp.example.com/rpc","access_class":"read_only","scope":"global","workspace_ids":[]}"#,
        )?;
        assert_eq!(explicit_global.scope, McpScope::Global);
        validate_mcp_server_registrations(&[explicit_global], None)?;

        // Explicit workspace scope round-trips through #[serde(flatten)] and matches case-insensitively.
        let ws_raw: McpServerRegistration = serde_json::from_str(
            r#"{"server_id":"sky-backcraft","transport":"streamable_http","url":"https://skybackcraft.store/mcp","access_class":"read_only","scope":"workspace","workspace_ids":["  2d89ddca-c911-4263-bd0a-b3322ee6d9ef  "]}"#,
        )?;
        let normalized = validate_mcp_server_registrations(&[ws_raw], None)?;
        let ws_reg = &normalized[0];
        assert_eq!(ws_reg.scope, McpScope::Workspace);
        assert_eq!(
            ws_reg.workspace_ids,
            vec!["2d89ddca-c911-4263-bd0a-b3322ee6d9ef"]
        );
        let ws_roundtrip: McpServerRegistration =
            serde_json::from_str(&serde_json::to_string(&ws_reg.redacted())?)?;
        assert_eq!(ws_roundtrip, *ws_reg);
        assert!(format!("{ws_reg:?}").contains("2d89ddca-c911-4263-bd0a-b3322ee6d9ef"));
        assert!(!ws_reg.matches_workspace(None));
        assert!(!ws_reg.matches_workspace(Some("   ")));
        assert!(!ws_reg.matches_workspace(Some("fa4d3418-6e8c-4ffe-8a6a-b645a7c20a34")));
        assert!(ws_reg.matches_workspace(Some(" 2D89DDCA-C911-4263-BD0A-B3322EE6D9EF ")));

        // Fingerprint changes across scope/workspace bindings and canonicalizes case/order.
        let mut ws_alt_order = ws_reg.clone();
        ws_alt_order.workspace_ids = vec![
            "ws-b".to_owned(),
            " 2D89DDCA-C911-4263-BD0A-B3322EE6D9EF".to_owned(),
        ];
        let mut ws_same_set = ws_reg.clone();
        ws_same_set.workspace_ids = vec![
            "2d89ddca-c911-4263-bd0a-b3322ee6d9ef".to_owned(),
            "WS-B".to_owned(),
        ];
        assert_eq!(
            ws_alt_order.config_fingerprint(),
            ws_same_set.config_fingerprint()
        );
        assert_ne!(
            ws_reg.config_fingerprint(),
            ws_same_set.config_fingerprint()
        );
        let mut as_global = ws_reg.clone();
        as_global.scope = McpScope::Global;
        as_global.workspace_ids.clear();
        assert_ne!(ws_reg.config_fingerprint(), as_global.config_fingerprint());

        // Validation rejections: global with workspace_ids; workspace with 0, >32, empty, oversized, or control chars.
        let mut bad_global = as_global;
        bad_global.workspace_ids = vec!["ws-1".to_owned()];
        let err = validate_mcp_server_registrations(&[bad_global], None)
            .err()
            .ok_or("expected global with workspace_ids to fail")?;
        assert!(
            err.to_string()
                .contains("global MCP server must not declare workspace_ids")
        );

        for bad_ids in [
            Vec::new(),
            vec!["   ".to_owned()],
            vec!["a".repeat(MAX_MCP_WORKSPACE_ID_CHARS + 1)],
            vec!["ws\n1".to_owned()],
            vec!["ws\x00a".to_owned()],
            (0..=MAX_MCP_WORKSPACE_IDS)
                .map(|i| format!("ws-{i}"))
                .collect(),
        ] {
            let mut bad_ws = ws_reg.clone();
            bad_ws.workspace_ids = bad_ids;
            assert!(validate_mcp_server_registrations(&[bad_ws], None).is_err());
        }
        Ok(())
    }
}
