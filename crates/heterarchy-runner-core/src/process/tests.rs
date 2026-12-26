use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::pgid::{
    ProcessError, TerminationDisposition, check_leader_exited_blocking, exit_code_from_status,
    spawn_group_isolated_with_stdio, terminate_owned_group,
};
use super::{ChildTimingConfig, CliRunSupervisionOptions, StreamOutboundEvent, supervise_cli_run};
use crate::path_guard::TempIsolatedCwd;
use crate::types::{
    CliErrorCode, CliRunRequest, ExecutionStatus, ProcessReclamationOutcome, ValidatedEnvContext,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Whether `pid` exists and is not a zombie.
fn is_pid_alive(pid: u32) -> bool {
    std::process::Command::new("/bin/ps")
        .args(["-o", "state=", "-p", &pid.to_string()])
        .output()
        .is_ok_and(|output| {
            let state = String::from_utf8_lossy(&output.stdout);
            !state.trim().is_empty() && !state.trim().starts_with('Z')
        })
}

fn write_script(path: &Path, body: &str) -> std::io::Result<()> {
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

fn mock_codex_request(
    run_id: &str,
    binary_path: &Path,
    timeout_ms: u64,
) -> Result<CliRunRequest, serde_json::Error> {
    serde_json::from_value(serde_json::json!({
        "run_id": run_id,
        "provider": "codex",
        "binary_override": binary_path,
        "model_id": "gpt-6.2-astra",
        "effect": "high",
        "prompt": "hello",
        "timeout_ms": timeout_ms,
    }))
}

fn test_supervision_options() -> CliRunSupervisionOptions {
    CliRunSupervisionOptions::new(
        "00000000-0000-4000-8000-000000000001".to_owned(),
        ChildTimingConfig::default(),
    )
}

#[tokio::test]
async fn supervise_cli_run_kills_child_and_grandchild_on_cancel_and_timeout() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-proc-test-")?;
    let pid_file = dir.path().join("grandchild.pid");
    let script = dir.path().join("mock-codex");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\nsleep 60 &\nGC_PID=$!\necho \"$GC_PID\" > \"{}\"\necho '{{\"type\":\"thread.started\",\"thread_id\":\"t-1\"}}'\nwait\n",
            pid_file.display()
        ),
    )?;

    let pre_cancelled = CancellationToken::new();
    pre_cancelled.cancel();
    let pre_cancelled_response = supervise_cli_run(
        mock_codex_request("run-pre-cancelled-test", &script, 10_000)?,
        ValidatedEnvContext::empty(),
        test_supervision_options(),
        pre_cancelled,
        None,
    )
    .await;
    assert_eq!(
        pre_cancelled_response.process_reclamation,
        ProcessReclamationOutcome::NotStarted
    );
    assert!(!pid_file.exists());

    let req = mock_codex_request("run-cancel-test", &script, 10_000)?;
    let cancel = CancellationToken::new();
    let (tx, mut rx) = mpsc::channel(16);
    let cancel_clone = cancel.clone();
    let task = tokio::spawn(supervise_cli_run(
        req,
        ValidatedEnvContext::empty(),
        test_supervision_options(),
        cancel_clone,
        Some(tx),
    ));

    let mut saw_live = false;
    while let Some(ev) = rx.recv().await {
        if matches!(ev, StreamOutboundEvent::Live(_)) {
            saw_live = true;
            break;
        }
    }
    assert!(saw_live);
    let gc_pid: u32 = fs::read_to_string(&pid_file)?.trim().parse()?;
    assert!(is_pid_alive(gc_pid));

    cancel.cancel();
    let response = task.await?;
    assert_eq!(response.execution_status, ExecutionStatus::Failed);
    assert_eq!(response.error_code, Some(CliErrorCode::CliCancelled));
    assert_eq!(
        response.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    assert!(response.pid.is_some());
    assert_eq!(response.pgid, response.pid);
    assert!(!is_pid_alive(gc_pid));
    if let Some(leader) = response.pid {
        assert!(!is_pid_alive(leader));
    }

    let _ = fs::remove_file(&pid_file);
    let resp_to = supervise_cli_run(
        mock_codex_request("run-timeout-test", &script, 250)?,
        ValidatedEnvContext::empty(),
        test_supervision_options(),
        CancellationToken::new(),
        None,
    )
    .await;
    assert_eq!(resp_to.execution_status, ExecutionStatus::Failed);
    assert_eq!(resp_to.error_code, Some(CliErrorCode::CliTimeout));
    assert_eq!(
        resp_to.process_reclamation,
        ProcessReclamationOutcome::Reaped
    );
    if let Ok(gc_text) = fs::read_to_string(&pid_file)
        && let Ok(gc2) = gc_text.trim().parse::<u32>()
    {
        assert!(!is_pid_alive(gc2));
    }
    Ok(())
}

#[tokio::test]
async fn short_lived_leader_remains_pinned_until_its_group_is_drained() -> TestResult {
    let dir = TempIsolatedCwd::new("heterarchy-short-leader-")?;
    let child_pid_file = dir.path().join("grandchild.pid");
    let script = dir.path().join("short-leader");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\nsleep 60 &\necho $! > '{}'\nexit 0\n",
            child_pid_file.display()
        ),
    )?;

    let script_for_spawn = script.clone();
    let cwd = dir.path().to_path_buf();
    let mut env = BTreeMap::new();
    env.insert("PATH".to_owned(), OsString::from("/bin:/usr/bin"));
    let mut handle = tokio::task::spawn_blocking(move || {
        spawn_group_isolated_with_stdio(
            &script_for_spawn,
            &[],
            &cwd,
            &env,
            [Stdio::null(), Stdio::null(), Stdio::null()],
        )
    })
    .await??;

    tokio::time::timeout(Duration::from_secs(3), async {
        while !child_pid_file.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let child_pid: u32 = fs::read_to_string(&child_pid_file)?.trim().parse()?;
    assert!(is_pid_alive(child_pid));

    tokio::time::timeout(Duration::from_secs(3), async {
        while !check_leader_exited_blocking(&handle).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert!(is_pid_alive(child_pid));
    let premature_reap = handle.reap();
    assert!(matches!(
        premature_reap,
        Err(ProcessError::GroupNotDrained { .. })
    ));

    let leader_pid = handle.ownership().pid;
    let (disposition, status, after_reap) = tokio::task::spawn_blocking(move || {
        let disposition = terminate_owned_group(&mut handle, Duration::from_millis(50))?;
        let status = handle
            .reap()?
            .ok_or(ProcessError::ChildReapUnconfirmed { pid: leader_pid })?;
        let after_reap = terminate_owned_group(&mut handle, Duration::from_millis(50));
        Ok::<_, ProcessError>((disposition, status, after_reap))
    })
    .await??;
    assert!(matches!(
        disposition,
        TerminationDisposition::TerminatedAfterTerm | TerminationDisposition::TerminatedAfterKill
    ));
    assert!(!is_pid_alive(child_pid));
    assert!(!is_pid_alive(leader_pid));
    assert_eq!(exit_code_from_status(status), 0);
    // Without the pinned leader its pid may be reused, so nothing may be signalled any more.
    assert!(matches!(
        after_reap,
        Err(ProcessError::ChildPinMissing { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn supervise_cli_run_codex_isolates_codex_home_with_empty_config_and_cleans_up() -> TestResult
{
    let dir = TempIsolatedCwd::new("heterarchy-codex-home-proc-")?;
    let fake_home = dir.path().join("home");
    let host_codex = fake_home.join(".codex");
    fs::create_dir_all(&host_codex)?;
    fs::write(
        host_codex.join("config.toml"),
        "[mcp_servers.codegraph]\ncommand = \"codegraph\"\n",
    )?;
    fs::write(host_codex.join("auth.json"), r#"{"token":"host-ok"}"#)?;

    let script = dir.path().join("mock-codex");
    write_script(
        &script,
        "#!/bin/sh\n\
         [ -n \"$CODEX_HOME\" ] || exit 11\n\
         [ ! -s \"$CODEX_HOME/config.toml\" ] || exit 12\n\
         [ -f \"$CODEX_HOME/auth.json\" ] || exit 13\n\
         printf '{\"type\":\"item.completed\",\"item\":{\"id\":\"m1\",\"type\":\"agent_message\",\"text\":\"%s\"}}\\n' \"$CODEX_HOME\"\n",
    )?;

    let req = mock_codex_request("run-codex-home-isolation", &script, 5_000)?;
    let mut options = test_supervision_options();
    options.home_override = Some(fake_home.clone());
    let response = supervise_cli_run(
        req,
        ValidatedEnvContext::empty(),
        options,
        CancellationToken::new(),
        None,
    )
    .await;
    assert_eq!(response.execution_status, ExecutionStatus::Completed);
    let isolated_codex_home = response.reply.ok_or("missing reply")?;
    assert_ne!(Path::new(&isolated_codex_home), host_codex.as_path());
    assert!(!Path::new(&isolated_codex_home).exists());
    Ok(())
}
