//! Loopback Axum HTTP and native SSE server for `heterarchy-runner`.

pub mod routes;
pub mod state;

use tokio::net::TcpListener;

pub use routes::build_router;
pub use state::{
    ActiveRunGuard, BackendError, DEFAULT_MAX_CONCURRENCY, DEFAULT_RUNNER_BIND_ADDR, RunnerConfig,
    RunnerState,
};

/// Bind the configured loopback TCP listener and serve HTTP + SSE requests
/// until `SIGINT` or `SIGTERM` triggers graceful shutdown of active child
/// process groups.
///
/// # Errors
/// Returns [`BackendError`] if binding the listener or serving HTTP fails.
pub async fn serve(config: RunnerConfig) -> Result<(), BackendError> {
    let state = RunnerState::new(&config)?;
    let listener = TcpListener::bind(config.bind_addr).await?;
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
