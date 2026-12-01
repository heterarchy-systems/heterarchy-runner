//! `heterarchy-runner` daemon entrypoint.

use heterarchy_runner_backend::{RunnerConfig, serve};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .try_init();

    let config = RunnerConfig::from_env()?;
    serve(config).await?;
    Ok(())
}
