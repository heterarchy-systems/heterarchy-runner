//! Temporary launch directories, config/schema files, and `PreparedLaunchPlan` assembly.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::{
    CliRunSupervisionOptions, McpLaunchBinding, resolve_binary_for_run, resolve_effective_cwd,
};
use crate::command::{
    AgyLaunchOptions, ClaudeLaunchOptions, CliCommandSpec, CodexLaunchOptions, PromptDelivery,
    ProviderLaunchOptions, build_agy_mcp_config_json, build_agy_settings_json,
    build_claude_mcp_config_json, build_cli_launch_command, build_scrubbed_env_from_with_excluded,
};
use crate::parser::ProjectorProviderConfig;
use crate::path_guard::{
    TempAgyGeminiDir, TempCodexHomeDir, TempIsolatedCwd, TempMcpConfigFile, TempOutputSchemaFile,
    validate_image_paths_with_excluded,
};
use crate::types::{
    CliErrorCode, CliProvider, CliRunRequest, ExecutionStatus, MCP_BRIDGE_TOKEN_ENV,
    ValidatedEnvContext,
};

pub(crate) enum ProviderLaunchResources {
    Codex {
        output_schema: Option<TempOutputSchemaFile>,
        codex_home: TempCodexHomeDir,
    },
    Agy {
        home_dir: Option<PathBuf>,
        settings_file: Option<TempMcpConfigFile>,
        gemini_dir: TempAgyGeminiDir,
    },
    Claude {
        mcp_config: Option<TempMcpConfigFile>,
    },
}

impl ProviderLaunchResources {
    pub(crate) fn codex_home_path(&self) -> Option<&Path> {
        match self {
            Self::Codex { codex_home, .. } => Some(codex_home.path()),
            Self::Agy { .. } | Self::Claude { .. } => None,
        }
    }

    pub(crate) fn launch_options<'a>(
        &'a self,
        output_json_schema: Option<&'a serde_json::Value>,
        resume_provider_session_id: Option<&'a str>,
    ) -> ProviderLaunchOptions<'a> {
        match self {
            Self::Codex { output_schema, .. } => ProviderLaunchOptions::Codex(CodexLaunchOptions {
                output_schema_file: output_schema.as_ref().map(TempOutputSchemaFile::path),
                resume_provider_session_id,
            }),
            Self::Agy {
                settings_file,
                gemini_dir,
                ..
            } => ProviderLaunchOptions::Agy(AgyLaunchOptions {
                output_json_schema,
                resume_provider_session_id,
                settings_file: settings_file.as_ref().map(TempMcpConfigFile::path),
                gemini_dir: Some(gemini_dir.path()),
            }),
            Self::Claude { mcp_config } => ProviderLaunchOptions::Claude(ClaudeLaunchOptions {
                output_json_schema,
                resume_provider_session_id,
                mcp_config_file: mcp_config.as_ref().map(TempMcpConfigFile::path),
            }),
        }
    }
}

pub(super) struct PreparedLaunchPlan {
    pub(super) effective_cwd: PathBuf,
    _temp_cwd_guard: Option<TempIsolatedCwd>,
    provider_resources: ProviderLaunchResources,
    pub(super) binary_path: PathBuf,
    pub(super) child_env: BTreeMap<String, OsString>,
    pub(super) argv: Vec<OsString>,
    pub(super) prompt_delivery: PromptDelivery,
}

impl PreparedLaunchPlan {
    pub(super) fn projector_config(&self) -> ProjectorProviderConfig {
        match &self.provider_resources {
            ProviderLaunchResources::Codex { .. } => ProjectorProviderConfig::Codex,
            ProviderLaunchResources::Agy {
                home_dir,
                gemini_dir,
                ..
            } => ProjectorProviderConfig::Agy {
                home_dir: home_dir.clone(),
                gemini_dir: Some(gemini_dir.path().to_path_buf()),
            },
            ProviderLaunchResources::Claude { .. } => ProjectorProviderConfig::Claude,
        }
    }

    pub(super) fn agy_dirs(&self) -> (Option<&Path>, Option<&Path>) {
        match &self.provider_resources {
            ProviderLaunchResources::Agy {
                home_dir,
                gemini_dir,
                ..
            } => (home_dir.as_deref(), Some(gemini_dir.path())),
            ProviderLaunchResources::Codex { .. } | ProviderLaunchResources::Claude { .. } => {
                (None, None)
            }
        }
    }
}

pub(crate) async fn materialize_temp_mcp_config(
    request: &CliRunRequest,
    binding: &McpLaunchBinding,
    workspace_bound: bool,
    validated_image_paths: &[PathBuf],
) -> Result<Option<TempMcpConfigFile>, (ExecutionStatus, CliErrorCode, String)> {
    let mounted = binding.mounted_servers();
    if mounted.is_empty() {
        return Ok(None);
    }
    let (file_name, payload) = match request.provider {
        CliProvider::Codex => return Ok(None),
        CliProvider::Claude => (
            "mcp-config.json",
            build_claude_mcp_config_json(mounted, binding.bridge_token()),
        ),
        CliProvider::Agy => (
            "agy-settings.json",
            build_agy_settings_json(
                request.approval_mode,
                request.enable_web_search,
                workspace_bound,
                validated_image_paths,
                mounted,
            ),
        ),
    };
    tokio::task::spawn_blocking(move || TempMcpConfigFile::write_json(file_name, &payload))
        .await
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("temporary MCP config join failure: {err}"),
            )
        })?
        .map(Some)
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("failed to create temporary MCP config file: {err}"),
            )
        })
}

pub(crate) async fn materialize_temp_agy_gemini_dir(
    agy_home_dir: Option<PathBuf>,
    binding: &McpLaunchBinding,
) -> Result<TempAgyGeminiDir, (ExecutionStatus, CliErrorCode, String)> {
    let payload = build_agy_mcp_config_json(binding.mounted_servers(), binding.bridge_token());
    tokio::task::spawn_blocking(move || TempAgyGeminiDir::create(agy_home_dir.as_deref(), &payload))
        .await
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("temporary AGY gemini dir join failure: {err}"),
            )
        })?
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("failed to create temporary AGY gemini dir: {err}"),
            )
        })
}

pub(crate) fn resolve_host_codex_dir(child_env: &BTreeMap<String, OsString>) -> Option<PathBuf> {
    child_env
        .get("HOME")
        .filter(|home| !home.is_empty())
        .map(|home| Path::new(home).join(".codex"))
}

pub(crate) async fn materialize_temp_codex_home_dir(
    host_codex_dir: Option<PathBuf>,
) -> Result<TempCodexHomeDir, (ExecutionStatus, CliErrorCode, String)> {
    tokio::task::spawn_blocking(move || TempCodexHomeDir::create(host_codex_dir.as_deref()))
        .await
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("temporary Codex home dir join failure: {err}"),
            )
        })?
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("failed to create temporary Codex home dir: {err}"),
            )
        })
}

pub(crate) fn inject_mcp_bridge_env_if_needed(
    child_env: &mut BTreeMap<String, OsString>,
    provider: CliProvider,
    binding: &McpLaunchBinding,
) {
    if provider == CliProvider::Codex
        && binding
            .mounted_servers()
            .iter()
            .any(|srv| srv.uses_bridge_auth)
        && let Some(token) = binding.bridge_token()
    {
        child_env.insert(MCP_BRIDGE_TOKEN_ENV.to_owned(), OsString::from(token));
    }
}

async fn materialize_temp_output_schema(
    request: &CliRunRequest,
) -> Result<Option<TempOutputSchemaFile>, (ExecutionStatus, CliErrorCode, String)> {
    let Some(schema) = request.output_json_schema.clone() else {
        return Ok(None);
    };
    tokio::task::spawn_blocking(move || TempOutputSchemaFile::write_schema(&schema))
        .await
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("temporary output schema join failure: {err}"),
            )
        })?
        .map(Some)
        .map_err(|err| {
            (
                ExecutionStatus::Failed,
                CliErrorCode::CliFailed,
                format!("failed to create temporary output schema file: {err}"),
            )
        })
}

async fn materialize_provider_resources(
    request: &CliRunRequest,
    binding: &McpLaunchBinding,
    workspace_bound: bool,
    validated_image_paths: &[PathBuf],
    agy_home_dir: Option<PathBuf>,
    host_codex_dir: Option<PathBuf>,
) -> Result<ProviderLaunchResources, (ExecutionStatus, CliErrorCode, String)> {
    match request.provider {
        CliProvider::Codex => {
            let output_schema = materialize_temp_output_schema(request).await?;
            let codex_home = materialize_temp_codex_home_dir(host_codex_dir).await?;
            Ok(ProviderLaunchResources::Codex {
                output_schema,
                codex_home,
            })
        }
        CliProvider::Agy => {
            let settings_file = materialize_temp_mcp_config(
                request,
                binding,
                workspace_bound,
                validated_image_paths,
            )
            .await?;
            let gemini_dir = materialize_temp_agy_gemini_dir(agy_home_dir.clone(), binding).await?;
            Ok(ProviderLaunchResources::Agy {
                home_dir: agy_home_dir,
                settings_file,
                gemini_dir,
            })
        }
        CliProvider::Claude => {
            let mcp_config = materialize_temp_mcp_config(
                request,
                binding,
                workspace_bound,
                validated_image_paths,
            )
            .await?;
            Ok(ProviderLaunchResources::Claude { mcp_config })
        }
    }
}

pub(super) async fn prepare_launch_plan(
    request: &CliRunRequest,
    validated_env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    workspace_bound: bool,
) -> Result<PreparedLaunchPlan, (ExecutionStatus, CliErrorCode, String)> {
    let excluded_root = options.configured_excluded_build_root.as_deref();
    let validated_image_paths =
        validate_image_paths_with_excluded(&request.image_paths, excluded_root)
            .map_err(|diag| (ExecutionStatus::Failed, CliErrorCode::CliFailed, diag))?;
    let (effective_cwd, temp_cwd_guard) =
        resolve_effective_cwd(request.workspace_path.as_deref(), excluded_root)
            .map_err(|(code, diag)| (ExecutionStatus::Failed, code, diag))?;

    let configured_path = match request.provider {
        CliProvider::Codex => options.configured_codex.as_deref(),
        CliProvider::Agy => options.configured_agy.as_deref(),
        CliProvider::Claude => options.configured_claude.as_deref(),
    };
    let binary_path = resolve_binary_for_run(
        request.provider,
        request.binary_override.as_deref(),
        configured_path,
        excluded_root,
        options.home_override.as_deref(),
    )
    .await?;

    let bound_workspace =
        workspace_bound.then_some((effective_cwd.as_path(), effective_cwd.as_path()));
    let mut child_env = build_scrubbed_env_from_with_excluded(
        std::env::vars_os(),
        validated_env_ctx,
        bound_workspace,
        options.home_override.as_deref(),
        excluded_root,
    );
    inject_mcp_bridge_env_if_needed(&mut child_env, request.provider, &options.mcp_binding);
    let agy_home_dir = child_env.get("HOME").map(PathBuf::from);
    let host_codex_dir = resolve_host_codex_dir(&child_env);

    let provider_resources = materialize_provider_resources(
        request,
        &options.mcp_binding,
        workspace_bound,
        &validated_image_paths,
        agy_home_dir.clone(),
        host_codex_dir,
    )
    .await?;
    if let Some(codex_dir) = provider_resources.codex_home_path() {
        child_env.insert(
            "CODEX_HOME".to_owned(),
            codex_dir.as_os_str().to_os_string(),
        );
    }

    let provider_options = provider_resources.launch_options(
        request.output_json_schema.as_ref(),
        request.resume_provider_session_id.as_deref(),
    );
    let spec = CliCommandSpec {
        provider_options,
        model_id: &request.model_id,
        effect: &request.effect,
        approval_mode: request.approval_mode,
        enable_web_search: request.enable_web_search,
        has_workspace_cwd: workspace_bound,
        timeout_ms: request.effective_timeout_ms(),
        image_paths: &validated_image_paths,
        configured_excluded_root: excluded_root,
        catalog_policy: options.catalog_policy.as_ref(),
        mounted_mcp_servers: options.mcp_binding.mounted_servers(),
    };
    let launch_cmd = build_cli_launch_command(&spec, &request.prompt);

    Ok(PreparedLaunchPlan {
        effective_cwd,
        _temp_cwd_guard: temp_cwd_guard,
        provider_resources,
        binary_path,
        child_env,
        argv: launch_cmd.argv,
        prompt_delivery: launch_cmd.prompt_delivery,
    })
}
