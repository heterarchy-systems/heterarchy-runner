//! Cold-child response finalization, AGY transcript recovery, and bounded diagnostics.

use std::path::Path;

use crate::parser::{
    is_timeout_diagnostic, parse_agy_output_with_gemini_dir,
    parse_agy_recovery_output_with_gemini_dir, parse_claude_output, parse_codex_output,
    resolve_cli_failure,
};
use crate::process::TerminationReason;
use crate::process::agy_watchdog::format_agy_idle_stall_diagnostic;
use crate::process::pgid::IMMEDIATE_EXIT_START_TIME;
use crate::types::{
    CliErrorCode, CliEventMetadata, CliExecutionUsageReceipt, CliProvider, CliRateLimitDetail,
    CliRunRequest, CliRunResponse, ExecutionStatus, MAX_DIAGNOSTIC_CHARS,
    ProcessReclamationOutcome, truncate_prefix_chars,
};

pub(super) struct CollectedChildOutput {
    pub(super) proc_meta: ChildProcessMeta,
    pub(super) stdout_buf: Vec<u8>,
    pub(super) stderr_buf: Vec<u8>,
    pub(super) termination_reason: Option<TerminationReason>,
    pub(super) projector_reasoning: Option<String>,
}

#[derive(Clone)]
pub(crate) struct ChildProcessMeta {
    pub(crate) workspace_bound: bool,
    pub(crate) exit_code: Option<i32>,
    pub(crate) pid: u32,
    pub(crate) pgid: u32,
    pub(crate) boot_id: String,
    pub(crate) start_time: String,
    pub(crate) reclamation: ProcessReclamationOutcome,
    pub(crate) stdout_truncated: bool,
    pub(crate) stderr_truncated: bool,
    pub(crate) latency_ms: u64,
}

fn finalize_terminated_response(
    request: &CliRunRequest,
    collected: CollectedChildOutput,
    reason: TerminationReason,
    bounded_stderr: Option<String>,
    agy_home_dir: Option<&Path>,
    agy_gemini_dir: Option<&Path>,
) -> CliRunResponse {
    let CollectedChildOutput {
        proc_meta,
        stdout_buf,
        projector_reasoning,
        ..
    } = collected;
    if let Some(diag_note) = match reason {
        TerminationReason::AgyBackgroundIdleStall { idle_ms } => Some(format!(
            "agy root turn completed; terminated stalled background task(s) after {idle_ms}ms idle grace"
        )),
        TerminationReason::TimedOut { .. } if request.provider == CliProvider::Agy => {
            Some("agy root turn completed prior to runner timeout".to_owned())
        }
        TerminationReason::Cancelled
        | TerminationReason::TimedOut { .. }
        | TerminationReason::FirstEventTimedOut { .. }
        | TerminationReason::OutputLimit => None,
    } && let Some(recovered) = try_recover_agy_completed_response(
        request,
        &stdout_buf,
        agy_home_dir,
        agy_gemini_dir,
        projector_reasoning.clone(),
        diag_note,
        &proc_meta,
    ) {
        return recovered;
    }

    let (code, diagnostic) = match reason {
        TerminationReason::Cancelled => (
            CliErrorCode::CliCancelled,
            bounded_stderr.or_else(|| Some("CLI run was cancelled".to_owned())),
        ),
        TerminationReason::TimedOut { timeout_ms } => (
            CliErrorCode::CliTimeout,
            bounded_stderr
                .or_else(|| Some(format!("CLI execution timed out after {timeout_ms}ms"))),
        ),
        TerminationReason::FirstEventTimedOut { timeout_ms } => (
            CliErrorCode::CliTimeout,
            Some(format!(
                "CLI startup stalled: no first event received within {timeout_ms}ms after prompt delivery"
            )),
        ),
        TerminationReason::AgyBackgroundIdleStall { idle_ms } => (
            CliErrorCode::CliTimeout,
            Some(format_agy_idle_stall_diagnostic(
                idle_ms,
                bounded_stderr.as_deref(),
            )),
        ),
        TerminationReason::OutputLimit => (
            CliErrorCode::CliOutputLimit,
            bounded_stderr.or_else(|| Some("CLI output exceeded bounded capture limit".to_owned())),
        ),
    };
    build_child_response(
        request,
        &proc_meta,
        ExecutionStatus::Failed,
        Some(code),
        None,
        diagnostic,
        None,
        projector_reasoning,
        None,
        Vec::new(),
        None,
        false,
    )
}

#[allow(clippy::too_many_lines)]
pub(super) fn finalize_child_response(
    request: &CliRunRequest,
    mut collected: CollectedChildOutput,
    agy_home_dir: Option<&Path>,
    agy_gemini_dir: Option<&Path>,
) -> CliRunResponse {
    let bounded_stderr = build_bounded_stderr_diagnostic(&collected.stderr_buf);
    if let Some(reason) = collected.termination_reason.take() {
        return finalize_terminated_response(
            request,
            collected,
            reason,
            bounded_stderr,
            agy_home_dir,
            agy_gemini_dir,
        );
    }
    let CollectedChildOutput {
        proc_meta,
        stdout_buf,
        projector_reasoning,
        ..
    } = collected;

    let parsed = match request.provider {
        CliProvider::Codex => parse_codex_output(&stdout_buf),
        CliProvider::Agy => {
            parse_agy_output_with_gemini_dir(&stdout_buf, agy_home_dir, agy_gemini_dir)
        }
        CliProvider::Claude => parse_claude_output(&stdout_buf),
    };
    let Ok(parsed) = parsed else {
        let mut overflow_meta = proc_meta;
        overflow_meta.stdout_truncated = true;
        return build_child_response(
            request,
            &overflow_meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputLimit),
            None,
            Some("CLI assistant reply exceeded character limit".to_owned()),
            None,
            projector_reasoning,
            None,
            Vec::new(),
            None,
            false,
        );
    };

    let reasoning_summary = parsed.reasoning_summary.or(projector_reasoning);
    let raw_diagnostic = bounded_stderr.or_else(|| parsed.diagnostic.clone());

    if proc_meta.exit_code != Some(0) || parsed.has_error_event {
        if request.provider == CliProvider::Agy
            && is_timeout_diagnostic(raw_diagnostic.as_deref())
            && let Some(recovered) = try_recover_agy_completed_response(
                request,
                &stdout_buf,
                agy_home_dir,
                agy_gemini_dir,
                reasoning_summary.clone(),
                "agy root turn completed prior to --print-timeout".to_owned(),
                &proc_meta,
            )
        {
            return recovered;
        }
        let (execution_status, error_code, rate_limit) = resolve_cli_failure(
            raw_diagnostic.as_deref(),
            parsed.rate_limit_kind,
            parsed.rate_limit,
        );
        return build_child_response(
            request,
            &proc_meta,
            execution_status,
            Some(error_code),
            rate_limit,
            raw_diagnostic.or_else(|| {
                proc_meta
                    .exit_code
                    .map(|code| format!("CLI exited with non-zero code {code}"))
            }),
            None,
            reasoning_summary,
            parsed.usage_receipt,
            parsed.events,
            parsed.provider_session_id,
            false,
        );
    }

    if !parsed.terminal_success || parsed.reply.is_none() {
        return build_child_response(
            request,
            &proc_meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputMissing),
            None,
            raw_diagnostic.or_else(|| Some("CLI exited without an assistant reply".to_owned())),
            None,
            reasoning_summary,
            parsed.usage_receipt,
            parsed.events,
            parsed.provider_session_id,
            false,
        );
    }

    build_child_response(
        request,
        &proc_meta,
        ExecutionStatus::Completed,
        None,
        None,
        parsed.diagnostic,
        parsed.reply,
        reasoning_summary,
        parsed.usage_receipt,
        parsed.events,
        parsed.provider_session_id,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_child_response(
    request: &CliRunRequest,
    meta: &ChildProcessMeta,
    execution_status: ExecutionStatus,
    error_code: Option<CliErrorCode>,
    rate_limit: Option<CliRateLimitDetail>,
    diagnostic: Option<String>,
    reply: Option<String>,
    reasoning_summary: Option<String>,
    usage_receipt: Option<CliExecutionUsageReceipt>,
    events: Vec<CliEventMetadata>,
    provider_session_id: Option<String>,
    warm_hit: bool,
) -> CliRunResponse {
    let has_real_identity = meta.start_time != IMMEDIATE_EXIT_START_TIME;
    CliRunResponse {
        run_id: request.run_id.clone(),
        provider: request.provider,
        model_id: request.model_id.clone(),
        effect: request.effect.clone(),
        workspace_bound: meta.workspace_bound,
        execution_status,
        process_reclamation: meta.reclamation,
        error_code,
        rate_limit,
        diagnostic: diagnostic.map(|d| truncate_prefix_chars(&d, MAX_DIAGNOSTIC_CHARS)),
        exit_code: meta.exit_code,
        reply,
        reasoning_summary,
        usage_receipt,
        events,
        pid: has_real_identity.then_some(meta.pid),
        pgid: has_real_identity.then_some(meta.pgid),
        boot_id: has_real_identity.then(|| meta.boot_id.clone()),
        process_start_time: has_real_identity.then(|| meta.start_time.clone()),
        stdout_truncated: meta.stdout_truncated,
        stderr_truncated: meta.stderr_truncated,
        latency_ms: meta.latency_ms,
        provider_session_id,
        warm_hit,
        session_trace: None,
        mcp_receipt: None,
    }
}

pub(crate) fn try_recover_agy_completed_response(
    request: &CliRunRequest,
    stdout_buf: &[u8],
    agy_home_dir: Option<&Path>,
    agy_gemini_dir: Option<&Path>,
    projector_reasoning: Option<String>,
    diagnostic_note: String,
    meta: &ChildProcessMeta,
) -> Option<CliRunResponse> {
    if request.provider != CliProvider::Agy {
        return None;
    }
    let Ok(parsed) =
        parse_agy_recovery_output_with_gemini_dir(stdout_buf, agy_home_dir, agy_gemini_dir)
    else {
        let mut overflow_meta = meta.clone();
        overflow_meta.stdout_truncated = true;
        return Some(build_child_response(
            request,
            &overflow_meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputLimit),
            None,
            Some("CLI assistant reply exceeded character limit".to_owned()),
            None,
            projector_reasoning,
            None,
            Vec::new(),
            None,
            false,
        ));
    };
    let only_timeout_err =
        parsed.has_error_event && is_timeout_diagnostic(parsed.diagnostic.as_deref());
    if parsed.has_error_event && !only_timeout_err {
        return None;
    }
    let reply = parsed.reply?;
    Some(build_child_response(
        request,
        meta,
        ExecutionStatus::Completed,
        None,
        None,
        Some(diagnostic_note),
        Some(reply),
        parsed.reasoning_summary.or(projector_reasoning),
        parsed.usage_receipt,
        parsed.events,
        parsed.provider_session_id,
        false,
    ))
}

pub(crate) fn build_bounded_stderr_diagnostic(stderr_buf: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr_buf).trim().to_owned();
    (!text.is_empty()).then(|| truncate_prefix_chars(&text, MAX_DIAGNOSTIC_CHARS))
}
