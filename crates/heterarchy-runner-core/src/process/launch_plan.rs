//! Launch input validation, private launch files, and cold launch plan assembly.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::{CliRunSupervisionOptions, LaunchError};
use crate::command::{
    AgyLaunchOptions, ClaudeLaunchOptions, CliCommandSpec, CodexLaunchOptions, PreparedCliCommand,
    PromptDelivery, ProviderLaunchOptions, build_agy_mcp_config_json, build_agy_settings_json,
    build_claude_mcp_config_json, build_cli_launch_command, build_scrubbed_env_from_with_excluded,
};
use crate::discovery::resolve_effective_cli_binary_with_excluded;
use crate::parser::{AgyDirs, ProjectorProviderConfig};
use crate::path_guard::{
    TempAgyGeminiDir, TempCodexHomeDir, TempIsolatedCwd, TempJsonFile, is_excluded_build_path,
    validate_image_paths_with_excluded, validate_provider_executable_path,
    validate_workspace_dir_with_excluded,
};
use crate::types::{
    CliErrorCode, CliProvider, CliRunRequest, ExecutionStatus, MCP_BRIDGE_TOKEN_ENV,
    ValidatedEnvContext,
};

/// Request paths that passed confinement checks, shared by cold and warm launches.
pub(crate) struct ValidatedLaunchInputs {
    pub(crate) binary_path: PathBuf,
    pub(crate) workspace: Option<PathBuf>,
    pub(crate) image_paths: Vec<PathBuf>,
}

/// Run filesystem work off the async runtime.
async fn blocking<T: Send + 'static>(
    stage: &'static str,
    work: impl FnOnce() -> Result<T, LaunchError> + Send + 'static,
) -> Result<T, LaunchError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|err| Err(LaunchError::failed(format!("{stage} join failure: {err}"))))
}

pub(crate) async fn validate_launch_inputs(
    request: &CliRunRequest,
    options: &CliRunSupervisionOptions,
) -> Result<ValidatedLaunchInputs, LaunchError> {
    let provider = request.provider;
    let image_paths = request.image_paths.clone();
    let workspace = request.workspace_path.clone();
    let binary_override = request.binary_override.clone();
    let configured_binary = match provider {
        CliProvider::Codex => options.configured_codex.clone(),
        CliProvider::Agy => options.configured_agy.clone(),
        CliProvider::Claude => options.configured_claude.clone(),
    };
    let excluded_root = options.configured_excluded_build_root.clone();
    let home_override = options.home_override.clone();

    blocking("CLI launch validation", move || {
        let excluded_root = excluded_root.as_deref();
        let image_paths = validate_image_paths_with_excluded(&image_paths, excluded_root)
            .map_err(LaunchError::failed)?;
        let workspace = workspace
            .map(|raw| validate_workspace_dir_with_excluded(&raw, excluded_root))
            .transpose()
            .map_err(|diagnostic| {
                LaunchError::new(
                    ExecutionStatus::Failed,
                    CliErrorCode::CliInvalidWorkspace,
                    diagnostic,
                )
            })?;
        let binary_path = match binary_override {
            Some(raw) => validate_binary_override(provider, raw.trim(), excluded_root)?,
            None => resolve_effective_cli_binary_with_excluded(
                provider,
                configured_binary.as_deref(),
                excluded_root,
                home_override.as_deref(),
            )
            .ok_or_else(|| {
                LaunchError::cli_not_found(format!(
                    "{provider} CLI executable was not found or is not runnable"
                ))
            })?,
        };
        Ok(ValidatedLaunchInputs {
            binary_path,
            workspace,
            image_paths,
        })
    })
    .await
}

fn validate_binary_override(
    provider: CliProvider,
    raw: &str,
    excluded_root: Option<&Path>,
) -> Result<PathBuf, LaunchError> {
    if is_excluded_build_path(Path::new(raw), excluded_root) {
        return Err(LaunchError::failed(format!(
            "binary_override cannot reside under excluded build root: {raw}"
        )));
    }
    validate_provider_executable_path(provider, raw, excluded_root)
        .map_err(|err| LaunchError::cli_not_found(format!("invalid binary_override: {err}")))
}

enum ProviderFiles {
    Codex {
        output_schema: Option<TempJsonFile>,
        _codex_home: TempCodexHomeDir,
    },
    Agy {
        home_dir: Option<PathBuf>,
        settings_file: Option<TempJsonFile>,
        gemini_dir: TempAgyGeminiDir,
    },
    Claude {
        mcp_config: Option<TempJsonFile>,
    },
}

/// Private launch files that must outlive the child. Provider files drop before the temporary cwd.
pub(crate) struct LaunchResources {
    provider: ProviderFiles,
    _temp_cwd: Option<TempIsolatedCwd>,
}

impl LaunchResources {
    pub(crate) fn projector_config(&self) -> ProjectorProviderConfig {
        match &self.provider {
            ProviderFiles::Codex { .. } => ProjectorProviderConfig::Codex,
            ProviderFiles::Agy { .. } => ProjectorProviderConfig::Agy(self.agy_dirs()),
            ProviderFiles::Claude { .. } => ProjectorProviderConfig::Claude,
        }
    }

    pub(crate) fn agy_dirs(&self) -> AgyDirs {
        match &self.provider {
            ProviderFiles::Agy {
                home_dir,
                gemini_dir,
                ..
            } => AgyDirs {
                home: home_dir.clone(),
                gemini: Some(gemini_dir.path().to_path_buf()),
            },
            ProviderFiles::Codex { .. } | ProviderFiles::Claude { .. } => AgyDirs::default(),
        }
    }

    pub(crate) fn command_spec<'a>(
        &'a self,
        request: &'a CliRunRequest,
        options: &'a CliRunSupervisionOptions,
        inputs: &'a ValidatedLaunchInputs,
        resume_provider_session_id: Option<&'a str>,
    ) -> CliCommandSpec<'a> {
        let output_json_schema = request.output_json_schema.as_ref();
        let provider_options = match &self.provider {
            ProviderFiles::Codex { output_schema, .. } => {
                ProviderLaunchOptions::Codex(CodexLaunchOptions {
                    output_schema_file: output_schema.as_ref().map(TempJsonFile::path),
                    resume_provider_session_id,
                })
            }
            ProviderFiles::Agy {
                settings_file,
                gemini_dir,
                ..
            } => ProviderLaunchOptions::Agy(AgyLaunchOptions {
                output_json_schema,
                resume_provider_session_id,
                settings_file: settings_file.as_ref().map(TempJsonFile::path),
                gemini_dir: Some(gemini_dir.path()),
            }),
            ProviderFiles::Claude { mcp_config } => {
                ProviderLaunchOptions::Claude(ClaudeLaunchOptions {
                    output_json_schema,
                    resume_provider_session_id,
                    mcp_config_file: mcp_config.as_ref().map(TempJsonFile::path),
                })
            }
        };
        CliCommandSpec {
            provider_options,
            model_id: &request.model_id,
            effect: &request.effect,
            approval_mode: request.approval_mode,
            enable_web_search: request.enable_web_search,
            has_workspace_cwd: inputs.workspace.is_some(),
            timeout_ms: request.effective_timeout_ms(),
            image_paths: &inputs.image_paths,
            configured_excluded_root: options.configured_excluded_build_root.as_deref(),
            catalog_policy: options.catalog_policy.as_ref(),
            mounted_mcp_servers: options.mcp_binding.mounted_servers(),
        }
    }
}

/// Working directory, environment, and private files of a child about to spawn.
pub(crate) struct LaunchFiles {
    pub(crate) cwd: PathBuf,
    pub(crate) env: BTreeMap<String, OsString>,
    pub(crate) resources: LaunchResources,
}

/// Write the provider's private files and build the scrubbed child environment.
///
/// `codex_output_schema` is set only for cold `codex exec`; `app-server` takes it per turn.
pub(crate) async fn materialize_launch_files(
    request: &CliRunRequest,
    env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    inputs: &ValidatedLaunchInputs,
    codex_output_schema: Option<serde_json::Value>,
) -> Result<LaunchFiles, LaunchError> {
    let provider = request.provider;
    let mounted = options.mcp_binding.mounted_servers();
    let bridge_token = options.mcp_binding.bridge_token();
    let workspace = inputs.workspace.clone();
    let env_ctx = env_ctx.clone();
    let home_override = options.home_override.clone();
    let excluded_root = options.configured_excluded_build_root.clone();
    let codex_bridge_token = bridge_token
        .filter(|_| {
            provider == CliProvider::Codex && mounted.iter().any(|server| server.uses_bridge_auth)
        })
        .map(OsString::from);
    let agy_settings = (provider == CliProvider::Agy && !mounted.is_empty()).then(|| {
        build_agy_settings_json(
            request.approval_mode,
            request.enable_web_search,
            workspace.is_some(),
            &inputs.image_paths,
            mounted,
        )
    });
    let agy_mcp_config = build_agy_mcp_config_json(mounted, bridge_token);
    let claude_mcp_config =
        (!mounted.is_empty()).then(|| build_claude_mcp_config_json(mounted, bridge_token));

    blocking("CLI launch file", move || {
        let mut env = build_scrubbed_env_from_with_excluded(
            std::env::vars_os(),
            &env_ctx,
            workspace.as_deref().map(|dir| (dir, dir)),
            home_override.as_deref(),
            excluded_root.as_deref(),
        );
        if let Some(token) = codex_bridge_token {
            env.insert(MCP_BRIDGE_TOKEN_ENV.to_owned(), token);
        }
        let (cwd, temp_cwd) = if let Some(dir) = workspace {
            (dir, None)
        } else {
            let guard = TempIsolatedCwd::new("heterarchy-runner-cwd-").map_err(create_error)?;
            (guard.path().to_path_buf(), Some(guard))
        };
        let home_dir = env.get("HOME").map(PathBuf::from);
        let write = |name: &str, payload: Option<serde_json::Value>| {
            payload
                .map(|json| TempJsonFile::write(name, &json))
                .transpose()
                .map_err(create_error)
        };
        let provider = match provider {
            CliProvider::Codex => {
                let output_schema = write("output-schema.json", codex_output_schema)?;
                let host_codex_dir = home_dir.map(|home| home.join(".codex"));
                let codex_home =
                    TempCodexHomeDir::create(host_codex_dir.as_deref()).map_err(create_error)?;
                env.insert(
                    "CODEX_HOME".to_owned(),
                    codex_home.path().as_os_str().to_os_string(),
                );
                ProviderFiles::Codex {
                    output_schema,
                    _codex_home: codex_home,
                }
            }
            CliProvider::Agy => ProviderFiles::Agy {
                settings_file: write("agy-settings.json", agy_settings)?,
                gemini_dir: TempAgyGeminiDir::create(home_dir.as_deref(), &agy_mcp_config)
                    .map_err(create_error)?,
                home_dir,
            },
            CliProvider::Claude => ProviderFiles::Claude {
                mcp_config: write("mcp-config.json", claude_mcp_config)?,
            },
        };
        Ok(LaunchFiles {
            cwd,
            env,
            resources: LaunchResources {
                provider,
                _temp_cwd: temp_cwd,
            },
        })
    })
    .await
}

#[allow(clippy::needless_pass_by_value)] // Used as a `map_err` function.
fn create_error(err: std::io::Error) -> LaunchError {
    LaunchError::failed(format!("failed to create temporary launch files: {err}"))
}

pub(super) struct PreparedLaunchPlan {
    pub(super) effective_cwd: PathBuf,
    pub(super) resources: LaunchResources,
    pub(super) binary_path: PathBuf,
    pub(super) child_env: BTreeMap<String, OsString>,
    pub(super) argv: Vec<OsString>,
    pub(super) prompt_delivery: PromptDelivery,
}

pub(super) async fn prepare_launch_plan(
    request: &CliRunRequest,
    env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
) -> Result<PreparedLaunchPlan, LaunchError> {
    let inputs = validate_launch_inputs(request, options).await?;
    let LaunchFiles {
        cwd,
        env,
        resources,
    } = materialize_launch_files(
        request,
        env_ctx,
        options,
        &inputs,
        request.output_json_schema.clone(),
    )
    .await?;
    let spec = resources.command_spec(
        request,
        options,
        &inputs,
        request.resume_provider_session_id.as_deref(),
    );
    let PreparedCliCommand {
        argv,
        prompt_delivery,
    } = build_cli_launch_command(&spec, &request.prompt);
    Ok(PreparedLaunchPlan {
        effective_cwd: cwd,
        resources,
        binary_path: inputs.binary_path,
        child_env: env,
        argv,
        prompt_delivery,
    })
}
