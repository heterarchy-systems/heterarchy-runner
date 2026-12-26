//! Pre-dispatch run validation, MCP/epoch admission, lane permit acquisition, and error responses.

use std::path::Path;

use axum::http::StatusCode;
use heterarchy_runner_core::{
    CapabilityScope, CliConfig, CliErrorCode, CliRunRequest, CliRunResponse, DriverEpoch,
    ExecutionStatus, ValidatedEnvContext, failure_response, validate_run_request_with_policy,
    validate_runner_instance_id,
};
use tokio_util::sync::CancellationToken;

use super::mcp_mount::{BridgeGrant, McpMount};
use crate::mcp_hub::DriverEpochRegistrationError;
use crate::mcp_security::DagWriteIntentContext;
use crate::routes::mcp::mcp_hub_error_response;
use crate::routes::{
    RouteError, error_envelope, invalid_run_request, load_cli_config, run_blocking,
};
use crate::scheduler::{LaneAcquireError, LanePermit};
use crate::state::{
    ActiveRunGuard, ActiveRunRegistrationError, ProtectedRunRegistrationError, RunnerState,
};

pub(super) struct AdmittedRunSpec {
    pub(super) validated_ctx: ValidatedEnvContext,
    pub(super) config: CliConfig,
    pub(super) mount: McpMount,
    pub(super) bridge_grant: Option<BridgeGrant>,
}

pub(super) struct AdmittedRun {
    pub(super) request: CliRunRequest,
    pub(super) spec: AdmittedRunSpec,
    pub(super) protected: bool,
    pub(super) permit: LanePermit,
    pub(super) cancel_token: CancellationToken,
    pub(super) active_guard: ActiveRunGuard,
}

pub(super) enum RunAdmission {
    Refused(Box<CliRunResponse>),
    Admitted(Box<AdmittedRun>),
}

/// Marks a reserved protected run as never dispatched unless admission hands it over.
struct ProtectedPreDispatchGuard<'a> {
    state: &'a RunnerState,
    run_id: &'a str,
    armed: bool,
}

impl Drop for ProtectedPreDispatchGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.state.mark_protected_run_not_started(self.run_id);
        }
    }
}

fn validate_dag_write_intent_context(
    request: &CliRunRequest,
    validated_ctx: &ValidatedEnvContext,
    driver_epoch: Option<DriverEpoch>,
    mount: &McpMount,
) -> Result<Option<(DriverEpoch, DagWriteIntentContext)>, RouteError> {
    let dag_run_id = validated_ctx.dag_run_id.as_deref();
    if request.write_intent_ledger.is_none() && !(dag_run_id.is_some() && mount.can_write()) {
        return Ok(None);
    }
    let invalid = |message: &str| {
        error_envelope(
            StatusCode::BAD_REQUEST,
            "INVALID_WRITE_INTENT_CONTEXT",
            message,
        )
    };
    let dag_run_id =
        dag_run_id.ok_or_else(|| invalid("write_intent_ledger requires env_context.dag_run_id"))?;
    let workspace_id = validated_ctx
        .workspace_id
        .as_deref()
        .ok_or_else(|| invalid("writable DAG runs require env_context.workspace_id"))?;
    let epoch =
        driver_epoch.ok_or_else(|| invalid("writable DAG runs require driver_epoch >= 1"))?;
    let wire = request.write_intent_ledger.as_ref().ok_or_else(|| {
        invalid("writable DAG runs with MCP servers require write_intent_ledger auth context")
    })?;
    let ctx = DagWriteIntentContext::from_wire(
        wire,
        dag_run_id,
        workspace_id,
        validated_ctx.orchestration_backend_addr,
    )
    .map_err(|message| invalid(&message))?;
    Ok(Some((epoch, ctx)))
}

fn capability_scope(
    validated_ctx: &ValidatedEnvContext,
    driver_epoch: Option<DriverEpoch>,
) -> Result<CapabilityScope, RouteError> {
    let workspace_id = validated_ctx.workspace_id.clone();
    let Some(dag_run_id) = validated_ctx.dag_run_id.clone() else {
        return Ok(CapabilityScope::Interactive {
            workspace_id,
            driver_epoch,
        });
    };
    Ok(CapabilityScope::Dag {
        workspace_id: workspace_id
            .ok_or_else(|| invalid_run_request("DAG runs require env_context.workspace_id"))?,
        dag_run_id,
        member_id: validated_ctx.dag_member_id.clone(),
        driver_epoch: driver_epoch
            .ok_or_else(|| invalid_run_request("DAG runs require driver_epoch >= 1"))?,
    })
}

struct ValidatedRun {
    spec: AdmittedRunSpec,
    driver_epoch: Option<DriverEpoch>,
    dag_write_ctx: Option<(DriverEpoch, DagWriteIntentContext)>,
}

/// Check everything that can refuse the run before it takes a slot or a run ID.
fn validate_run(state: &RunnerState, request: &CliRunRequest) -> Result<ValidatedRun, RouteError> {
    let config = load_cli_config(state)?;
    let validated_ctx = validate_run_request_with_policy(
        request,
        config.excluded_build_root.as_deref().map(Path::new),
        config.catalog_policy.as_ref(),
    )
    .map_err(|err| invalid_run_request(err.to_string()))?;
    let driver_epoch = request
        .driver_epoch
        .map(|raw| {
            DriverEpoch::new(raw).ok_or_else(|| invalid_run_request("driver_epoch must be >= 1"))
        })
        .transpose()?;
    if let Some(target) = request.target_runner_instance_id.as_deref() {
        validate_target_runner_instance_id(state, target)?;
    }
    let mount = McpMount::resolve(
        state,
        request,
        validated_ctx.workspace_id.as_deref(),
        &config,
    )?;
    let dag_write_ctx =
        validate_dag_write_intent_context(request, &validated_ctx, driver_epoch, &mount)?;
    let scope = capability_scope(&validated_ctx, driver_epoch)?;
    let bridge_grant = mount
        .uses_bridge()
        .then(|| BridgeGrant::issue(state, request, scope, &mount))
        .transpose()?;

    if let Some(epoch) = driver_epoch {
        let run_key = validated_ctx
            .dag_run_id
            .as_deref()
            .unwrap_or(&request.run_id);
        // Registration checks again; this refuses a stale driver before it can wait for a slot.
        state
            .mcp_hub()
            .check_or_advance_driver_epoch(run_key, epoch)
            .map_err(|error| match error {
                DriverEpochRegistrationError::Stale { requested, current } => {
                    stale_driver_epoch_error(requested, current)
                }
                DriverEpochRegistrationError::LockPoisoned => error_envelope(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "STATE_UNAVAILABLE",
                    "MCP driver epoch fence lock is unavailable",
                ),
            })?;
    }
    Ok(ValidatedRun {
        spec: AdmittedRunSpec {
            validated_ctx,
            config,
            mount,
            bridge_grant,
        },
        driver_epoch,
        dag_write_ctx,
    })
}

pub(super) async fn admit_run_request(
    state: &RunnerState,
    request: CliRunRequest,
) -> Result<RunAdmission, RouteError> {
    let validation_state = state.clone();
    let (request, validated) = run_blocking(move || {
        let validated = validate_run(&validation_state, &request);
        (request, validated)
    })
    .await?;
    let ValidatedRun {
        spec,
        driver_epoch,
        dag_write_ctx,
    } = validated?;
    let protected = request.target_runner_instance_id.is_some();
    let lane = request.effective_priority_lane();
    let wait_budget = state
        .scheduler()
        .effective_wait_budget(lane, request.acquire_timeout_ms);
    let immediate_permit = if !protected && wait_budget.is_zero() {
        match state.scheduler().try_acquire(lane, request.provider) {
            Ok(permit) => Some(permit),
            Err(reason) => return Ok(busy(&request, reason.to_owned())),
        }
    } else {
        None
    };

    let (cancel_token, active_guard) = register_run_for_admission(
        state,
        &request.run_id,
        protected,
        spec.validated_ctx.dag_run_id.as_deref(),
        driver_epoch,
    )
    .await?;
    let mut protected_guard = ProtectedPreDispatchGuard {
        state,
        run_id: &request.run_id,
        armed: protected,
    };

    let permit = match immediate_permit {
        Some(permit) => Ok(permit),
        None => {
            state
                .scheduler()
                .acquire(lane, request.provider, wait_budget, &cancel_token)
                .await
        }
    };
    let permit = match permit {
        Ok(permit) => permit,
        Err(LaneAcquireError::Busy(reason)) => return Ok(busy(&request, reason)),
        Err(LaneAcquireError::Cancelled) => {
            return Ok(refused(
                &request,
                ExecutionStatus::Failed,
                CliErrorCode::CliCancelled,
                "CLI run was cancelled while awaiting execution slot".to_owned(),
            ));
        }
    };

    if let Some((epoch, write_ctx)) = dag_write_ctx {
        state
            .mcp_hub()
            .register_run_context(request.run_id.clone(), epoch, write_ctx)
            .map_err(|err| mcp_hub_error_response(&err))?;
    }
    protected_guard.armed = false;
    drop(protected_guard);

    Ok(RunAdmission::Admitted(Box::new(AdmittedRun {
        request,
        spec,
        protected,
        permit,
        cancel_token,
        active_guard,
    })))
}

async fn register_run_for_admission(
    state: &RunnerState,
    run_id: &str,
    protected: bool,
    dag_run_id: Option<&str>,
    driver_epoch: Option<DriverEpoch>,
) -> Result<(CancellationToken, ActiveRunGuard), RouteError> {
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

fn stale_driver_epoch_error(requested: i64, current: i64) -> RouteError {
    error_envelope(
        StatusCode::CONFLICT,
        "STALE_DRIVER_EPOCH",
        format!("stale driver_epoch {requested} rejected (current {current})"),
    )
}

pub(super) fn validate_target_runner_instance_id(
    state: &RunnerState,
    target: &str,
) -> Result<(), RouteError> {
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

fn protected_registration_error(error: ProtectedRunRegistrationError) -> RouteError {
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

fn busy(request: &CliRunRequest, reason: String) -> RunAdmission {
    refused(
        request,
        ExecutionStatus::Unavailable,
        CliErrorCode::CliBusy,
        reason,
    )
}

/// Answer a run that never reached a CLI with a normal response body instead of an HTTP error.
fn refused(
    request: &CliRunRequest,
    execution_status: ExecutionStatus,
    error_code: CliErrorCode,
    diagnostic: String,
) -> RunAdmission {
    RunAdmission::Refused(Box::new(CliRunResponse {
        execution_status,
        error_code: Some(error_code),
        diagnostic: Some(diagnostic),
        ..failure_response(request)
    }))
}
