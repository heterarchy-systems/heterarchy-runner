//! Deterministic `codex`, `agy`, and `claude` CLI `argv` synthesis, reasoning
//! tier normalization, permission/sandbox flag construction, and host environment scrubbing.

mod agy;
mod claude;
mod codex;
mod env;
mod policy;

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::types::{CliProvider, ModelCatalogPolicy, MountedMcpServer};

pub(crate) use agy::{
    build_agy_mcp_config_json, build_agy_settings_json, format_agy_stream_json_turn,
};
pub(crate) use claude::{build_claude_mcp_config_json, format_claude_stream_json_turn};
pub(crate) use codex::codex_sandbox_mode_str;
pub use env::build_scrubbed_env_base_from_with_excluded;
pub(crate) use env::build_scrubbed_env_from_with_excluded;
pub(crate) use policy::{
    canonical_model_id, normalize_agy_model_id_with_policy, normalize_reasoning_effect_with_policy,
};

/// Codex-specific launch modifiers forwarded into CLI command synthesis.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CodexLaunchOptions<'a> {
    pub output_schema_file: Option<&'a Path>,
    pub resume_provider_session_id: Option<&'a str>,
}

/// Antigravity (`agy`)-specific launch modifiers forwarded into CLI command synthesis.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AgyLaunchOptions<'a> {
    pub output_json_schema: Option<&'a serde_json::Value>,
    pub resume_provider_session_id: Option<&'a str>,
    pub settings_file: Option<&'a Path>,
    pub gemini_dir: Option<&'a Path>,
}

/// Claude Code-specific launch modifiers forwarded into CLI command synthesis.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ClaudeLaunchOptions<'a> {
    pub output_json_schema: Option<&'a serde_json::Value>,
    pub resume_provider_session_id: Option<&'a str>,
    pub mcp_config_file: Option<&'a Path>,
}

/// Provider-discriminated execution modifiers so provider-specific paths and
/// schemas cannot be mismatched across `codex`, `agy`, and `claude`.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ProviderLaunchOptions<'a> {
    Codex(CodexLaunchOptions<'a>),
    Agy(AgyLaunchOptions<'a>),
    Claude(ClaudeLaunchOptions<'a>),
}

/// Borrowed invocation parameters shared across cold and warm CLI command builders.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CliCommandSpec<'a> {
    pub provider_options: ProviderLaunchOptions<'a>,
    pub model_id: &'a str,
    pub effect: &'a str,
    pub approval_mode: crate::types::ApprovalMode,
    pub enable_web_search: bool,
    pub has_workspace_cwd: bool,
    pub timeout_ms: Option<u64>,
    pub image_paths: &'a [PathBuf],
    pub configured_excluded_root: Option<&'a Path>,
    pub catalog_policy: Option<&'a ModelCatalogPolicy>,
    pub mounted_mcp_servers: &'a [MountedMcpServer],
}

/// How a cold CLI launch delivers its prompt bytes to the child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PromptDelivery {
    ArgvInline,
    StdinBytes(Vec<u8>),
}

/// Prepared CLI launch invocation pairing closed `argv` arguments with an explicit
/// [`PromptDelivery`] strategy when the formatted prompt exceeds
/// [`crate::types::STDIN_PROMPT_THRESHOLD_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedCliCommand {
    pub argv: Vec<OsString>,
    pub prompt_delivery: PromptDelivery,
}

/// Catalog-resolved launch inputs every provider builder needs.
struct ResolvedLaunch {
    model_id: String,
    effect: String,
    excluded_roots: Vec<PathBuf>,
}

impl CliCommandSpec<'_> {
    fn resolve(&self) -> ResolvedLaunch {
        let provider = match self.provider_options {
            ProviderLaunchOptions::Codex(_) => CliProvider::Codex,
            ProviderLaunchOptions::Agy(_) => CliProvider::Agy,
            ProviderLaunchOptions::Claude(_) => CliProvider::Claude,
        };
        ResolvedLaunch {
            model_id: canonical_model_id(provider, self.model_id, self.catalog_policy),
            effect: normalize_reasoning_effect_with_policy(
                provider,
                self.model_id,
                self.effect,
                self.catalog_policy,
            ),
            excluded_roots: policy::existing_excluded_build_roots(self.configured_excluded_root),
        }
    }
}

/// Build the closed CLI execution plan honoring catalog policy clamping, optional
/// native JSON Schema structured output flags, and optional cold-fallback `--resume`.
#[must_use]
pub(crate) fn build_cli_launch_command(
    spec: &CliCommandSpec<'_>,
    prompt: &str,
) -> PreparedCliCommand {
    let resolved = spec.resolve();
    match &spec.provider_options {
        ProviderLaunchOptions::Codex(opts) => {
            codex::build_codex_launch_command(spec, opts, &resolved, prompt)
        }
        ProviderLaunchOptions::Agy(opts) => {
            agy::build_agy_launch_command(spec, opts, &resolved, prompt)
        }
        ProviderLaunchOptions::Claude(opts) => {
            claude::build_claude_launch_command(spec, opts, &resolved, prompt)
        }
    }
}

/// Build the persistent multi-turn warm process `argv` for `codex app-server --listen stdio://`,
/// `agy --input-format stream-json --output-format stream-json`, or
/// `claude -p --input-format stream-json --output-format stream-json --verbose`.
#[must_use]
pub(crate) fn build_warm_cli_argv(spec: &CliCommandSpec<'_>) -> Vec<OsString> {
    let resolved = spec.resolve();
    let mut argv = match &spec.provider_options {
        ProviderLaunchOptions::Codex(_) => return codex::build_codex_warm_argv(spec, &resolved),
        // A warm child outlives the turn, so it gets no `--print-timeout`.
        ProviderLaunchOptions::Agy(opts) => agy::build_agy_base_args(spec, opts, &resolved, None),
        ProviderLaunchOptions::Claude(opts) => {
            claude::build_claude_base_args(spec, opts, &resolved, true)
        }
    };
    push_args(&mut argv, ["--input-format", "stream-json"]);
    argv
}

fn push_args<const N: usize>(argv: &mut Vec<OsString>, literals: [&str; N]) {
    argv.extend(literals.map(OsString::from));
}
