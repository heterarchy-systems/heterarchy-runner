//! Provider identity, CLI configuration, catalog policy, discovery settings, and quota DTOs.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::{CliErrorCode, CliRateLimitDetail};
use crate::types::mcp_dto::McpServerRegistration;
use crate::types::validation::{normalized_model_base, strip_provider_namespace};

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
    /// The provider explicitly rejected work due to a rate limit or exhausted quota.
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
