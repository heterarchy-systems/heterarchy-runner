//! Pre-dispatch run validation, MCP/epoch admission, lane permit acquisition, and error responses.

use axum::Json;
use axum::http::StatusCode;
use heterarchy_runner_core::{
    CliConfig, CliErrorCode, CliRunRequest, CliRunResponse, DriverEpoch, ErrorEnvelope,
    ExecutionStatus, McpAccessClass, MountedMcpServer, ProcessReclamationOutcome,
    ValidatedEnvContext, validate_run_request_with_policy, validate_runner_instance_id,
};
use tokio_util::sync::CancellationToken;

use crate::mcp_hub::DriverEpochRegistrationError;
use crate::mcp_security::DagWriteIntentContext;
use crate::routes::mcp::{
    BridgeTokenGrant, VerifiedMcpAcl, build_mcp_bridge_token, compute_and_verify_tool_acl_digest,
    lower_mcp_mount_policy, mcp_hub_error_response, resolve_mounted_mcp_servers,
};
use crate::routes::{RouteError, error_envelope, state_unavailable_error};
use crate::scheduler::{LaneAcquireError, LanePermit};
use crate::state::{
    ActiveRunGuard, ActiveRunRegistrationError, ProtectedRunRegistrationError, RunnerState,
};

pub(super) struct AdmittedRunSpec {
    pub(super) validated_ctx: ValidatedEnvContext,
    pub(super) config: CliConfig,
    pub(super) mounted_mcp_servers: Vec<MountedMcpServer>,
    pub(super) verified_acl: VerifiedMcpAcl,
    pub(super) bridge_grant: Option<BridgeTokenGrant>,
}

pub(super) struct AdmittedRun {
    pub(super) spec: AdmittedRunSpec,
    pub(super) protected: bool,
    pub(super) permit: LanePermit,
    pub(super) cancel_token: CancellationToken,
    pub(super) active_guard: ActiveRunGuard,
}

pub(super) enum RunAdmission {
    Busy(Box<CliRunResponse>),
    Admitted(Box<AdmittedRun>),
}

struct ProtectedPreDispatchGuard {
    state: RunnerState,
    run_id: String,
    disarmed: bool,
}

impl Drop for ProtectedPreDispatchGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.state.mark_protected_run_not_started(&self.run_id);
        }
    }
}

fn validate_dag_write_intent_context(
    request: &CliRunRequest,
    validated_ctx: &ValidatedEnvContext,
    driver_epoch: Option<DriverEpoch>,
    verified_acl: &VerifiedMcpAcl,
    mounted_mcp_servers: &[MountedMcpServer],
) -> Result<Option<(DriverEpoch, DagWriteIntentContext)>, RouteError> {
    let has_writable_mcp = !verified_acl.read_only_tools
        && mounted_mcp_servers
            .iter()
            .any(|srv| srv.uses_bridge_auth || srv.access_class == McpAccessClass::WriteCapable);
    let requires_write_intent_ledger = validated_ctx.dag_run_id.is_some() && has_writable_mcp;
    if request.write_intent_ledger.is_none() && !requires_write_intent_ledger {
        return Ok(None);
    }

    let Some(dag_run_id) = validated_ctx.dag_run_id.as_deref() else {
        return Err(error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_WRITE_INTENT_CONTEXT",
            "write_intent_ledger requires env_context.dag_run_id",
        ));
    };
    let Some(workspace_id) = validated_ctx.workspace_id.as_deref() else {
        return Err(error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_WRITE_INTENT_CONTEXT",
            "writable DAG runs require env_context.workspace_id",
        ));
    };
    let Some(epoch) = driver_epoch else {
        return Err(error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_WRITE_INTENT_CONTEXT",
            "writable DAG runs require driver_epoch >= 1",
        ));
    };
    let Some(wire) = request.write_intent_ledger.as_ref() else {
        return Err(error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_WRITE_INTENT_CONTEXT",
            "writable DAG runs with MCP servers require write_intent_ledger auth context",
        ));
    };
    let ctx = DagWriteIntentContext::from_wire(
        wire,
        dag_run_id,
        workspace_id,
        validated_ctx.orchestration_backend_addr,
    )
    .map_err(|msg| error_envelope(StatusCode::BAD_REQUEST, "INVALID_WRITE_INTENT_CONTEXT", msg))?;
    Ok(Some((epoch, ctx)))
}

#[allow(clippy::too_many_lines)]
pub(super) async fn admit_run_request(
    state: &RunnerState,
    request: &CliRunRequest,
) -> Result<RunAdmission, (StatusCode, Json<ErrorEnvelope>)> {
    let config = state
        .cli_config()
        .map_err(|err| state_unavailable_error(&err))?;
    let configured_excluded_root = config
        .excluded_build_root
        .as_deref()
        .map(std::path::PathBuf::from);
    let validated_ctx = validate_run_request_with_policy(
        request,
        configured_excluded_root.as_deref(),
        config.catalog_policy.as_ref(),
    )
    .map_err(|err| {
        error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_RUN_REQUEST",
            err.to_string(),
        )
    })?;
    let driver_epoch = request
        .driver_epoch
        .map(|raw| {
            DriverEpoch::new(raw).ok_or_else(|| {
                error_envelope(
                    StatusCode::BAD_REQUEST,
                    "INVALID_RUN_REQUEST",
                    "driver_epoch must be >= 1",
                )
            })
        })
        .transpose()?;

    validate_request_runner_instance(state, request)?;
    let validated_policy = lower_mcp_mount_policy(request)?;
    let mounted_mcp_servers = resolve_mounted_mcp_servers(
        state,
        validated_policy.as_ref(),
        validated_ctx.workspace_id.as_deref(),
        &config.mcp_servers,
    )?;
    // Always verify tool_acl_digest before acquiring slots/registering runs, even on empty sets.
    let verified_acl = compute_and_verify_tool_acl_digest(
        request,
        validated_policy.as_ref(),
        &config,
        &mounted_mcp_servers,
    )?;
    let dag_write_ctx = validate_dag_write_intent_context(
        request,
        &validated_ctx,
        driver_epoch,
        &verified_acl,
        &mounted_mcp_servers,
    )?;
    if validated_ctx.dag_run_id.is_some() {
        if validated_ctx.workspace_id.is_none() {
            return Err(error_envelope(
                StatusCode::BAD_REQUEST,
                "INVALID_RUN_REQUEST",
                "DAG runs require env_context.workspace_id",
            ));
        }
        if driver_epoch.is_none() {
            return Err(error_envelope(
                StatusCode::BAD_REQUEST,
                "INVALID_RUN_REQUEST",
                "DAG runs require driver_epoch >= 1",
            ));
        }
    }
    let bridge_grant = if mounted_mcp_servers.iter().any(|srv| srv.uses_bridge_auth) {
        Some(build_mcp_bridge_token(
            state,
            request,
            &validated_ctx,
            driver_epoch,
            &verified_acl,
            &mounted_mcp_servers,
        )?)
    } else {
        None
    };

    check_driver_epoch_for_admission(state, request, &validated_ctx, driver_epoch)?;

    let protected = request.target_runner_instance_id.is_some();
    let lane = request.effective_priority_lane();
    let wait_budget = state
        .scheduler()
        .effective_wait_budget(lane, request.acquire_timeout_ms);

    let immediate_permit = if !protected && wait_budget.is_zero() {
        match state.scheduler().try_acquire(lane, request.provider) {
            Ok(permit) => Some(permit),
            Err(reason) => {
                return Ok(RunAdmission::Busy(Box::new(busy_run_response(
                    request,
                    Some(reason),
                ))));
            }
        }
    } else {
        None
    };

    let (cancel_token, active_guard) = register_run_for_admission(
        state,
        &request.run_id,
        protected,
        validated_ctx.dag_run_id.as_deref(),
        driver_epoch,
    )
    .await?;

    let mut protected_guard = protected.then(|| ProtectedPreDispatchGuard {
        state: state.clone(),
        run_id: request.run_id.clone(),
        disarmed: false,
    });

    let permit = if let Some(permit) = immediate_permit {
        permit
    } else {
        match state
            .scheduler()
            .acquire(lane, request.provider, wait_budget, &cancel_token)
            .await
        {
            Ok(permit) => permit,
            Err(err) => {
                let response = match err {
                    LaneAcquireError::Busy(reason) => busy_run_response(request, Some(&reason)),
                    LaneAcquireError::Cancelled => cancelled_pre_dispatch_response(request),
                };
                if protected {
                    state.complete_protected_run(&response);
                    if let Some(guard) = protected_guard.as_mut() {
                        guard.disarmed = true;
                    }
                }
                drop(active_guard);
                return Ok(RunAdmission::Busy(Box::new(response)));
            }
        }
    };

    if let Some((epoch, write_ctx)) = dag_write_ctx {
        state
            .mcp_hub()
            .register_run_context(request.run_id.clone(), epoch, write_ctx)
            .map_err(|err| mcp_hub_error_response(&err))?;
    }

    if let Some(guard) = protected_guard.as_mut() {
        guard.disarmed = true;
    }

    Ok(RunAdmission::Admitted(Box::new(AdmittedRun {
        spec: AdmittedRunSpec {
            validated_ctx,
            config,
            mounted_mcp_servers,
            verified_acl,
            bridge_grant,
        },
        protected,
        permit,
        cancel_token,
        active_guard,
    })))
}

fn check_driver_epoch_for_admission(
    state: &RunnerState,
    request: &CliRunRequest,
    validated_ctx: &ValidatedEnvContext,
    driver_epoch: Option<DriverEpoch>,
) -> Result<(), (StatusCode, Json<ErrorEnvelope>)> {
    if let Some(epoch) = driver_epoch {
        let run_key = validated_ctx
            .dag_run_id
            .as_deref()
            .unwrap_or(&request.run_id);
        match state
            .mcp_hub()
            .check_or_advance_driver_epoch(run_key, epoch)
        {
            Ok(()) => {}
            Err(DriverEpochRegistrationError::Stale { current }) => {
                return Err(stale_driver_epoch_error(epoch.get(), current));
            }
            Err(DriverEpochRegistrationError::LockPoisoned) => {
                return Err(error_envelope(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "STATE_UNAVAILABLE",
                    "MCP driver epoch fence lock is unavailable",
                ));
            }
        }
    }
    Ok(())
}

async fn register_run_for_admission(
    state: &RunnerState,
    run_id: &str,
    protected: bool,
    dag_run_id: Option<&str>,
    driver_epoch: Option<DriverEpoch>,
) -> Result<(CancellationToken, ActiveRunGuard), (StatusCode, Json<ErrorEnvelope>)> {
    if protected {
        state
            .register_protected_run_async(run_id, dag_run_id, driver_epoch)
            .await
            .map_err(protected_registration_error)
    } else {
        state
            .register_active_run_with_epoch(run_id, dag_run_id, driver_epoch)
            .map_err(|error| match error {
                ActiveRunRegistrationError::Duplicate => error_envelope(
                    StatusCode::CONFLICT,
                    "DUPLICATE_RUN_ID",
                    format!("run_id {run_id:?} is already active"),
                ),
                ActiveRunRegistrationError::RegistryUnavailable => error_envelope(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "STATE_UNAVAILABLE",
                    error.to_string(),
                ),
                ActiveRunRegistrationError::StaleDriverEpoch { requested, current } => {
                    stale_driver_epoch_error(requested, current)
                }
            })
    }
}

fn stale_driver_epoch_error(requested: i64, current: i64) -> (StatusCode, Json<ErrorEnvelope>) {
    error_envelope(
        StatusCode::CONFLICT,
        "STALE_DRIVER_EPOCH",
        format!("stale driver_epoch {requested} rejected (current {current})"),
    )
}

fn validate_request_runner_instance(
    state: &RunnerState,
    request: &CliRunRequest,
) -> Result<(), (StatusCode, Json<ErrorEnvelope>)> {
    let Some(target) = request.target_runner_instance_id.as_deref() else {
        return Ok(());
    };
    validate_target_runner_instance_id(state, target)
}

pub(super) fn validate_target_runner_instance_id(
    state: &RunnerState,
    target: &str,
) -> Result<(), (StatusCode, Json<ErrorEnvelope>)> {
    validate_runner_instance_id(target).map_err(|error| {
        error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_RUNNER_INSTANCE_ID",
            error.to_string(),
        )
    })?;
    if target != state.runner_instance_id() {
        return Err(error_envelope(
            StatusCode::CONFLICT,
            "RUNNER_INSTANCE_MISMATCH",
            "target_runner_instance_id does not match this Runner process",
        ));
    }
    Ok(())
}

fn protected_registration_error(
    error: ProtectedRunRegistrationError,
) -> (StatusCode, Json<ErrorEnvelope>) {
    let (status, code) = match error {
        ProtectedRunRegistrationError::StaleDriverEpoch { requested, current } => {
            return stale_driver_epoch_error(requested, current);
        }
        ProtectedRunRegistrationError::InvalidRunId => (StatusCode::BAD_REQUEST, "INVALID_RUN_ID"),
        ProtectedRunRegistrationError::Duplicate => (StatusCode::CONFLICT, "DUPLICATE_RUN_ID"),
        ProtectedRunRegistrationError::PreCancelled => {
            (StatusCode::CONFLICT, "PROTECTED_RUN_PRE_CANCELLED")
        }
        ProtectedRunRegistrationError::Capacity => (
            StatusCode::SERVICE_UNAVAILABLE,
            "PROTECTED_RECEIPT_CAPACITY",
        ),
        ProtectedRunRegistrationError::RegistryUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "PROTECTED_REGISTRY_UNAVAILABLE",
        ),
    };
    error_envelope(status, code, error.to_string())
}

fn pre_dispatch_run_response(
    request: &CliRunRequest,
    execution_status: ExecutionStatus,
    error_code: CliErrorCode,
    diagnostic: String,
) -> CliRunResponse {
    CliRunResponse {
        run_id: request.run_id.clone(),
        provider: request.provider,
        model_id: request.model_id.clone(),
        effect: request.effect.clone(),
        workspace_bound: request.workspace_path.is_some(),
        execution_status,
        process_reclamation: ProcessReclamationOutcome::NotStarted,
        error_code: Some(error_code),
        rate_limit: None,
        diagnostic: Some(diagnostic),
        exit_code: None,
        reply: None,
        reasoning_summary: None,
        usage_receipt: None,
        events: Vec::new(),
        pid: None,
        pgid: None,
        boot_id: None,
        process_start_time: None,
        stdout_truncated: false,
        stderr_truncated: false,
        latency_ms: 0,
        provider_session_id: None,
        warm_hit: false,
        session_trace: None,
        mcp_receipt: None,
    }
}

fn busy_run_response(request: &CliRunRequest, detail: Option<&str>) -> CliRunResponse {
    pre_dispatch_run_response(
        request,
        ExecutionStatus::Unavailable,
        CliErrorCode::CliBusy,
        detail
            .unwrap_or("All CLI execution slots are busy")
            .to_owned(),
    )
}

fn cancelled_pre_dispatch_response(request: &CliRunRequest) -> CliRunResponse {
    pre_dispatch_run_response(
        request,
        ExecutionStatus::Failed,
        CliErrorCode::CliCancelled,
        "CLI run was cancelled while awaiting execution slot".to_owned(),
    )
}
