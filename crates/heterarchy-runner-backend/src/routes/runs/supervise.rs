//! Execute one admitted run: mount its MCP servers, supervise the CLI turn, attach the receipt.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use heterarchy_runner_core::{
    CliConfig, CliRunRequest, CliRunResponse, CliRunSupervisionOptions, McpLaunchBinding,
    McpTurnAuthorizationEvent, MountedMcpReceiptItem, MountedMcpServer, StreamOutboundEvent,
    compute_dynamic_first_event_timeout_ms,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::admission::AdmittedRunSpec;
use super::mcp_mount::{BridgeGrant, McpMount};
use crate::mcp_hub::find_mcp_registration;
use crate::routes::mcp::with_warm_ledger;
use crate::state::RunnerState;
use crate::stream_hub::RunStreamJournal;

/// Destinations for live events of a streaming run.
pub(super) struct LiveSink {
    pub(super) events: mpsc::Sender<StreamOutboundEvent>,
    pub(super) journal: Arc<RunStreamJournal>,
}

pub(super) async fn supervise_run(
    state: &RunnerState,
    request: CliRunRequest,
    spec: AdmittedRunSpec,
    cancel_token: CancellationToken,
    live: Option<LiveSink>,
) -> CliRunResponse {
    let quota_epoch = state.quota_prober().begin_run_epoch();
    let mode = if live.is_some() { "sse" } else { "blocking" };
    tracing::info!(
        run_id = %request.run_id,
        provider = %request.provider,
        model_id = %request.model_id,
        effect = %request.effect,
        approval_mode = ?request.approval_mode,
        workspace_bound = request.workspace_path.is_some(),
        web_search = request.enable_web_search,
        mode,
        "starting CLI run"
    );
    let AdmittedRunSpec {
        validated_ctx,
        config,
        mount,
        bridge_grant,
    } = spec;
    prewarm_bridged_servers(state, &request.run_id, &mount, &config).await;

    let (live_events, journal) = live.map(|live| (live.events, live.journal)).unzip();
    let McpMount { servers, isolation } = mount;
    let receipt_items = state.mcp_hub().snapshot_mounted_receipt_items(
        &servers,
        &config.mcp_servers,
        isolation.read_only_tools,
    );
    let telemetry_key = match &bridge_grant {
        Some(grant) => Some(grant.turn_authorization.nonce.clone()),
        None if receipt_items.is_empty() => None,
        None => Some(format!("unbridged:{}", request.run_id)),
    };
    if let Some(key) = &telemetry_key {
        state.mcp_hub().attach_run_telemetry(
            key.clone(),
            receipt_items.clone(),
            &config.mcp_servers,
            journal,
        );
    }
    let (mcp_binding, turn_events) = launch_binding(servers, receipt_items, bridge_grant);

    let mut timing = state.timing();
    timing.first_event_timeout = Some(Duration::from_millis(
        request.first_event_timeout_ms.unwrap_or_else(|| {
            compute_dynamic_first_event_timeout_ms(request.prompt.len(), state.active_runs_count())
        }),
    ));
    let mut options = CliRunSupervisionOptions::new(state.runner_instance_id().to_owned(), timing);
    options.configured_codex = config.codex_path;
    options.configured_agy = config.agy_path;
    options.configured_claude = config.claude_path;
    options.configured_excluded_build_root = config.excluded_build_root.map(PathBuf::from);
    options.catalog_policy = config.catalog_policy;
    options.home_override = state.home_override().cloned();
    options.mcp_binding = mcp_binding;
    options.verified_mcp_acl = Some(isolation);

    if request.session_key.is_some() {
        state.ensure_warm_sweeper_started();
    }
    let turn = with_warm_ledger(state, |ledger_sink| {
        options.ledger_sink = ledger_sink;
        Box::pin(state.warm_sessions().execute_turn(
            request,
            validated_ctx,
            options,
            cancel_token,
            live_events,
        ))
    });
    let (mut response, ()) = tokio::join!(turn, apply_turn_events(state, turn_events));

    if let Some(key) = &telemetry_key {
        response.mcp_receipt = state.mcp_hub().finalize_run_telemetry(key);
    }
    state
        .quota_prober()
        .observe_run_response_for_epoch(&response, quota_epoch);
    tracing::info!(
        run_id = %response.run_id,
        provider = %response.provider,
        execution_status = ?response.execution_status,
        error_code = ?response.error_code,
        exit_code = response.exit_code,
        pid = response.pid,
        pgid = response.pgid,
        latency_ms = response.latency_ms,
        mode,
        "completed CLI run"
    );
    response
}

async fn prewarm_bridged_servers(
    state: &RunnerState,
    run_id: &str,
    mount: &McpMount,
    config: &CliConfig,
) {
    if !mount.uses_bridge() {
        return;
    }
    let runtime =
        state.mcp_hub_runtime_context(config.excluded_build_root.as_deref().map(PathBuf::from));
    let runtime = &runtime;
    with_warm_ledger(state, |ledger_sink| async move {
        for server in mount.servers.iter().filter(|srv| srv.uses_bridge_auth) {
            let Some(registration) = find_mcp_registration(&config.mcp_servers, &server.server_id)
            else {
                continue;
            };
            if let Err(err) = state
                .mcp_hub()
                .ensure_server_warm(registration, runtime, &ledger_sink)
                .await
            {
                tracing::warn!(
                    %run_id,
                    server_id = %server.server_id,
                    %err,
                    "MCP server pre-warm failed; continuing with degraded telemetry"
                );
            }
        }
    })
    .await;
}

type TurnEvents = mpsc::UnboundedReceiver<McpTurnAuthorizationEvent>;

fn launch_binding(
    servers: Vec<MountedMcpServer>,
    receipt_items: Vec<MountedMcpReceiptItem>,
    bridge_grant: Option<BridgeGrant>,
) -> (McpLaunchBinding, Option<TurnEvents>) {
    let Some(grant) = bridge_grant else {
        let binding = if servers.is_empty() {
            McpLaunchBinding::Unmounted
        } else {
            McpLaunchBinding::DirectHttpsOnly {
                servers,
                receipt_items,
            }
        };
        return (binding, None);
    };
    // Bounded in practice: one Begin/End pair per launch attempt, and `End` is sent from a Drop.
    let (turn_authorization_tx, turn_events) = mpsc::unbounded_channel();
    let binding = McpLaunchBinding::Bridged {
        servers,
        receipt_items,
        bridge_token: grant.token,
        session_handle_id: grant.turn_authorization.nonce.clone(),
        turn_authorization: Box::new(grant.turn_authorization),
        turn_authorization_tx,
    };
    (binding, Some(turn_events))
}

/// Activate and deactivate the run's bridge token as its CLI turn starts and ends.
async fn apply_turn_events(state: &RunnerState, events: Option<TurnEvents>) {
    let Some(mut events) = events else {
        return;
    };
    while let Some(event) = events.recv().await {
        match event {
            McpTurnAuthorizationEvent::Begin {
                session_handle_id,
                context,
                activation,
                ack,
            } => {
                let registered =
                    state
                        .mcp_hub()
                        .bind_active_turn(session_handle_id, *context, activation);
                let _ = ack.send(registered);
            }
            McpTurnAuthorizationEvent::End {
                session_handle_id,
                generation,
            } => state
                .mcp_hub()
                .unbind_active_turn(&session_handle_id, generation),
        }
    }
}
