//! Warm session admission spec: validated launch inputs and the reuse isolation key.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use super::WarmSessionIsolationKey;
use crate::command::{canonical_model_id, normalize_reasoning_effect_with_policy};
use crate::process::{
    CliRunSupervisionOptions, LaunchError, ValidatedLaunchInputs, validate_launch_inputs,
};
use crate::types::{
    CliProvider, CliRunRequest, DriverEpoch, EffectiveMcpIsolation, Fnv1a128, ValidatedEnvContext,
};

pub(super) struct PreparedWarmSpec {
    pub(super) session_key: String,
    pub(super) isolation: WarmSessionIsolationKey,
    pub(super) inputs: ValidatedLaunchInputs,
    pub(super) idle_ttl: Duration,
}

pub(super) async fn prepare_warm_spec(
    request: &CliRunRequest,
    session_key: String,
    env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    default_idle_ttl: Duration,
) -> Result<PreparedWarmSpec, LaunchError> {
    let inputs = validate_launch_inputs(request, options).await?;
    let policy = options.catalog_policy.as_ref();
    let driver_epoch = request
        .driver_epoch
        .map(|raw| {
            DriverEpoch::new(raw)
                .ok_or_else(|| LaunchError::failed(format!("driver_epoch {raw} must be >= 1")))
        })
        .transpose()?;
    let mcp_isolation = options.verified_mcp_acl.clone().or_else(|| {
        options
            .mcp_binding
            .turn_authorization()
            .map(|ctx| EffectiveMcpIsolation {
                role: ctx.role.clone(),
                tool_acl_digest: ctx.tool_acl_digest.clone(),
                read_only_tools: ctx.read_only_tools,
            })
    });
    let isolation = WarmSessionIsolationKey {
        provider: request.provider,
        model_id: canonical_model_id(request.provider, &request.model_id, policy),
        effect: normalize_reasoning_effect_with_policy(
            request.provider,
            &request.model_id,
            &request.effect,
            policy,
        ),
        approval_mode: request.approval_mode,
        workspace_path: inputs.workspace.clone(),
        mcp_profile_hash: launch_profile_hash(request, env_ctx, options, &inputs),
        driver_epoch,
        mcp_isolation,
    };
    Ok(PreparedWarmSpec {
        session_key,
        isolation,
        inputs,
        idle_ttl: request
            .keep_alive_ttl_ms
            .map_or(default_idle_ttl, Duration::from_millis),
    })
}

/// Hash every launch input a live child cannot change, beyond the plain isolation fields.
fn launch_profile_hash(
    request: &CliRunRequest,
    env_ctx: &ValidatedEnvContext,
    options: &CliRunSupervisionOptions,
    inputs: &ValidatedLaunchInputs,
) -> String {
    let flag = |on: bool| if on { "1" } else { "0" };
    let mut hasher = Fnv1a128::new();
    hasher.update_field(
        "caller_mcp_hash",
        request.mcp_profile_hash.as_deref().unwrap_or(""),
    );
    hasher.update_field("mcp_ro", flag(request.effective_require_read_only_mcp()));
    for server in options.mcp_binding.mounted_servers() {
        hasher.update_field("mcp_id", &server.server_id);
        hasher.update_field("mcp_url", &server.url);
        hasher.update_field("mcp_fp", &server.config_fingerprint);
        hasher.update_field("mcp_auth", flag(server.uses_bridge_auth));
        for pin in &server.read_tool_pins {
            hasher.update_field("mcp_read_tool", &pin.tool_name);
            hasher.update_field("mcp_read_schema", &pin.input_schema_hash);
        }
    }
    hasher.update_field("binary", &inputs.binary_path.to_string_lossy());
    hasher.update_field("web_search", flag(request.enable_web_search));
    let excluded_root = options.configured_excluded_build_root.as_deref();
    hasher.update_field(
        "excluded_root",
        &excluded_root.unwrap_or(Path::new("")).to_string_lossy(),
    );
    hasher.update_field("ws_id", env_ctx.workspace_id.as_deref().unwrap_or(""));
    hasher.update_field("dag_run_id", env_ctx.dag_run_id.as_deref().unwrap_or(""));
    hasher.update_field(
        "dag_member_id",
        env_ctx.dag_member_id.as_deref().unwrap_or(""),
    );
    hasher.update_field(
        "orch_addr",
        &env_ctx
            .orchestration_backend_addr
            .map(|addr| addr.to_string())
            .unwrap_or_default(),
    );
    // AGY and Claude bind `--json-schema` and image `--add-dir` at process startup.
    if request.provider != CliProvider::Codex {
        let schema_str = request
            .output_json_schema
            .as_ref()
            .map(serde_json::Value::to_string)
            .unwrap_or_default();
        hasher.update_field("startup_schema", &schema_str);
        let image_dirs: BTreeSet<&Path> = inputs
            .image_paths
            .iter()
            .filter_map(|path| path.parent())
            .collect();
        for dir in image_dirs {
            hasher.update_field("image_dir", &dir.to_string_lossy());
        }
    }
    hasher.finish_hex()
}
