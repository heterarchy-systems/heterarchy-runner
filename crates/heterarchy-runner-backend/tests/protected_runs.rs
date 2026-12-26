//! Protected runs: instance binding, pre-cancel fencing and receipts that wait for reaping.

mod support;

use std::fs;
use std::net::SocketAddr;
use std::path::Path;

use axum::http::{Method, StatusCode};
use heterarchy_runner_core::{
    CliErrorCode, CliRunResponse, ProcessReclamationOutcome, ProtectedRunOutcome,
    ProtectedRunReceipt, TempIsolatedCwd,
};
use serde_json::{Value, json};
use uuid::Uuid;

use support::scripts::{self, write_executable};
use support::sse::stream_run;
use support::{
    HangingCli, TestResult, TestServer, assert_refused, cancel_run, get_ok, is_pid_alive, ok_json,
    post_run_json, run_body,
};

fn protected_run(run_id: &str, instance_id: &str, bin: &Path) -> Value {
    let mut body = run_body(run_id, "codex", bin, "protected turn");
    body["target_runner_instance_id"] = json!(instance_id);
    body
}

async fn receipt(
    addr: SocketAddr,
    run_id: &str,
    instance_id: &str,
) -> TestResult<ProtectedRunReceipt> {
    get_ok(
        addr,
        &format!("/v1/protected-runs/{run_id}/receipt?target_runner_instance_id={instance_id}"),
    )
    .await
}

async fn cancel(
    addr: SocketAddr,
    run_id: &str,
    instance_id: &str,
) -> TestResult<ProtectedRunReceipt> {
    let path = format!("/v1/protected-runs/{run_id}/cancel");
    let body = json!({"target_runner_instance_id": instance_id});
    ok_json(addr, Method::POST, &path, Some(&body)).await
}

#[tokio::test]
async fn protected_run_binds_instance_keeps_pre_cancel_fence_and_dispatches_once() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-protected-run-")?;
    let dispatch_log = dir.path().join("dispatches.log");
    let codex = write_executable(
        dir.path(),
        "mock-codex",
        &scripts::with_prelude(
            scripts::CODEX_OK,
            &format!("echo dispatch >> '{}'", dispatch_log.display()),
        ),
    )?;
    let server = TestServer::start(2).await?;
    let addr = server.addr;
    let instance_id = server.state.runner_instance_id().to_owned();

    let fenced = cancel(addr, "pre-cancelled", &instance_id).await?;
    assert_eq!(fenced.outcome, ProtectedRunOutcome::NoDispatch);
    let other_instance = Uuid::new_v4().to_string();
    for (run_id, target, code) in [
        (
            "wrong-instance",
            &other_instance,
            "RUNNER_INSTANCE_MISMATCH",
        ),
        ("pre-cancelled", &instance_id, "PROTECTED_RUN_PRE_CANCELLED"),
    ] {
        assert_refused(
            addr,
            Method::POST,
            "/v1/runs",
            Some(&protected_run(run_id, target, &codex)),
            StatusCode::CONFLICT,
            code,
        )
        .await?;
    }
    assert_eq!(
        receipt(addr, "pre-cancelled", &instance_id).await?.outcome,
        ProtectedRunOutcome::NoDispatch
    );
    assert!(!dispatch_log.exists());

    let body = protected_run("completed", &instance_id, &codex);
    let completed = post_run_json(addr, body.clone()).await?;
    assert_eq!(
        completed.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    let completed_receipt = receipt(addr, "completed", &instance_id).await?;
    assert_eq!(completed_receipt.outcome, ProtectedRunOutcome::Reaped);
    assert_eq!(completed_receipt.runner_instance_id, instance_id);
    assert_refused(
        addr,
        Method::POST,
        "/v1/runs",
        Some(&body),
        StatusCode::CONFLICT,
        "DUPLICATE_RUN_ID",
    )
    .await?;
    assert_eq!(fs::read_to_string(&dispatch_log)?.lines().count(), 1);

    let streamed = stream_run(addr, &protected_run("streamed", &instance_id, &codex)).await?;
    assert_eq!(
        streamed.started()?.runner_instance_id.as_ref(),
        Some(&instance_id)
    );
    assert_eq!(
        receipt(addr, "streamed", &instance_id).await?.outcome,
        ProtectedRunOutcome::Reaped
    );
    server.stop().await;
    Ok(())
}

fn assert_cancelled_and_reaped(response: &CliRunResponse, pids: [u32; 2]) {
    assert_eq!(response.error_code, Some(CliErrorCode::CliCancelled));
    assert_eq!(
        response.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    assert!(!pids.into_iter().any(is_pid_alive));
}

#[tokio::test]
async fn shutdown_drains_the_process_group_before_the_receipt_completes() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-protected-shutdown-")?;
    let cli = HangingCli::write(dir.path(), "mock-codex")?;
    let server = TestServer::start(1).await?;
    let (addr, state) = (server.addr, server.state.clone());
    let body = protected_run("shutdown-run", state.runner_instance_id(), &cli.bin);
    let request = tokio::spawn(async move { post_run_json(addr, body).await });
    let pids = cli.running_pids().await?;

    // Neither another instance's cancel nor the unprotected endpoint may touch the run.
    assert_refused(
        addr,
        Method::POST,
        "/v1/protected-runs/shutdown-run/cancel",
        Some(&json!({"target_runner_instance_id": Uuid::new_v4()})),
        StatusCode::CONFLICT,
        "RUNNER_INSTANCE_MISMATCH",
    )
    .await?;
    assert!(!cancel_run(addr, "shutdown-run").await?);
    assert!(pids.into_iter().all(is_pid_alive));

    server.stop().await;
    assert_cancelled_and_reaped(&request.await??, pids);
    assert_eq!(
        state
            .protected_run_receipt_async("shutdown-run")
            .await
            .outcome,
        ProtectedRunOutcome::Reaped
    );
    Ok(())
}

#[tokio::test]
async fn cancel_receipt_stays_pending_until_the_process_group_is_reaped() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-protected-cancel-")?;
    let cli = HangingCli::write(dir.path(), "mock-codex")?;
    let server = TestServer::start(1).await?;
    let addr = server.addr;
    let instance_id = server.state.runner_instance_id().to_owned();
    let body = protected_run("cancel-run", &instance_id, &cli.bin);
    let request = tokio::spawn(async move { post_run_json(addr, body).await });
    let pids = cli.running_pids().await?;

    assert_eq!(
        cancel(addr, "cancel-run", &instance_id).await?.outcome,
        ProtectedRunOutcome::Pending
    );
    assert_cancelled_and_reaped(&request.await??, pids);
    assert_eq!(
        receipt(addr, "cancel-run", &instance_id).await?.outcome,
        ProtectedRunOutcome::Reaped
    );
    server.stop().await;
    Ok(())
}
