//! Loopback Axum HTTP and native SSE server for `heterarchy-runner`.

pub mod mcp_hub;
pub mod mcp_security;
mod persistence;
pub mod routes;
pub mod scheduler;
pub mod state;
mod stream_hub;

use tokio::net::TcpListener;

pub use mcp_hub::{
    DriverEpochRegistrationError, FreezeWritesCommand, McpBridgeReply, McpHubError,
    McpHubRuntimeContext, RunnerMcpHub,
};
pub use mcp_security::{
    DagWriteIntentContext, HubWriteIntent, HubWriteIntentStatus, McpCapError, McpCapabilityClaims,
    RunWriteFenceSummary,
};
pub use persistence::ActiveProcessLedgerEntry;
pub use routes::build_router;
pub use scheduler::{
    DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS, DEFAULT_INTERACTIVE_RESERVED_SLOTS, LaneAcquireError,
    LanePermit, LaneScheduler, LaneSchedulerConfig, MAX_QUEUED_WAITERS,
};
pub use state::{
    ActiveRunGuard, BACKGROUND_ACQUIRE_TIMEOUT_MS_ENV, BackendError, DEFAULT_MAX_CONCURRENCY,
    DEFAULT_MAX_WARM_SESSIONS, DEFAULT_RUNNER_BIND_ADDR, INTERACTIVE_RESERVED_SLOTS_ENV,
    MAX_WARM_SESSIONS_ENV, PER_PROVIDER_CAP_ENV, RUNNER_EPHEMERAL_STATE_ENV, RUNNER_STATE_DIR_ENV,
    RunnerConfig, RunnerState, RuntimeStateMode, WARM_IDLE_TTL_MS_ENV,
};

/// Bind the configured loopback TCP listener and serve HTTP + SSE requests
/// until `SIGINT` or `SIGTERM` triggers graceful shutdown of active child
/// process groups.
///
/// # Errors
/// Returns [`BackendError`] if binding the listener or serving HTTP fails.
pub async fn serve(config: RunnerConfig) -> Result<(), BackendError> {
    let bind_addr = config.bind_addr;
    let init_config = config.clone();
    let state = tokio::task::spawn_blocking(move || RunnerState::new(&init_config))
        .await
        .map_err(|err| {
            BackendError::Io(std::io::Error::other(format!("init join error: {err}")))
        })??;
    let listener = TcpListener::bind(bind_addr).await?;
    let bound_addr = listener.local_addr()?;
    tracing::info!(
        bind = %bound_addr,
        max_concurrent_runs = state.max_concurrent_runs(),
        boot_id = state.boot_id(),
        "heterarchy-runner listening"
    );
    serve_with_listener(listener, state).await
}

/// Serve requests on an already-bound [`TcpListener`] with graceful shutdown.
///
/// # Errors
/// Returns [`BackendError`] if the Axum server encounters a fatal I/O error.
pub async fn serve_with_listener(
    listener: TcpListener,
    state: RunnerState,
) -> Result<(), BackendError> {
    if let Ok(local_addr) = listener.local_addr() {
        state.set_bound_addr(local_addr);
    }
    let app = build_router(state.clone());
    let shutdown_state = state.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            tracing::info!("heterarchy-runner shutting down active runs");
            shutdown_state.shutdown().await;
        })
        .await
        .map_err(BackendError::Io)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                let _ = sigterm.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
