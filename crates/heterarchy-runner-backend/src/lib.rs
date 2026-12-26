//! Loopback Axum HTTP and native SSE server for `heterarchy-runner`.

mod loopback_http;
mod mcp_hub;
mod mcp_security;
mod persistence;
mod routes;
mod scheduler;
mod state;
mod stream_hub;
mod sync;

use tokio::net::TcpListener;

pub use mcp_security::{McpCapabilityClaims, RunWriteFenceSummary};
pub use persistence::ActiveProcessLedgerEntry;
pub use routes::build_router;
pub use state::{BackendError, RunnerConfig, RunnerState, RuntimeStateMode};

/// Bind the configured loopback TCP listener and serve HTTP + SSE requests
/// until `SIGINT` or `SIGTERM` triggers graceful shutdown of active child
/// process groups.
///
/// # Errors
/// Returns [`BackendError`] if binding the listener or serving HTTP fails.
pub async fn serve(config: RunnerConfig) -> Result<(), BackendError> {
    let bind_addr = config.bind_addr;
    let state = tokio::task::spawn_blocking(move || RunnerState::new(&config))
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
async fn serve_with_listener(
    listener: TcpListener,
    state: RunnerState,
) -> Result<(), BackendError> {
    if let Ok(local_addr) = listener.local_addr() {
        state.set_bound_addr(local_addr);
    }
    let app = build_router(state.clone());
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            tracing::info!("heterarchy-runner shutting down active runs");
            state.shutdown().await;
        })
        .await
        .map_err(BackendError::Io)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(%err, "cannot listen for SIGINT");
            std::future::pending::<()>().await;
        }
    };

    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                let _ = sigterm.recv().await;
            }
            Err(err) => {
                tracing::error!(%err, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
