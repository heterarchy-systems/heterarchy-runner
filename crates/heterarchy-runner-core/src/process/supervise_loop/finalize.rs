//! Terminal response settlement for cold and warm turns, including AGY transcript recovery.

use std::process::ExitStatus;
use std::time::Instant;

use crate::parser::{
    AgyDirs, CliParsedOutput, ReplyLimitExceeded, parse_agy_output, parse_agy_recovery_output,
    parse_claude_output, parse_codex_output, resolve_cli_failure,
};
use crate::process::pgid::{IMMEDIATE_EXIT_START_TIME, exit_code_from_status};
use crate::process::{ProcessOwnershipIdentity, TerminationReason, elapsed_ms, failure_response};
use crate::types::{
    CliErrorCode, CliProvider, CliRunRequest, CliRunResponse, ExecutionStatus,
    MAX_DIAGNOSTIC_CHARS, ProcessReclamationOutcome, truncate_prefix_chars,
};

/// Child identity, cleanup evidence and capture limits stamped onto a terminal response.
pub(crate) struct ChildProcessMeta {
    pub(crate) ownership: ProcessOwnershipIdentity,
    pub(crate) exit_code: Option<i32>,
    pub(crate) reclamation: ProcessReclamationOutcome,
    pub(crate) stdout_truncated: bool,
    pub(crate) stderr_truncated: bool,
    pub(crate) latency_ms: u64,
}

impl ChildProcessMeta {
    pub(crate) fn reclaimed(
        ownership: ProcessOwnershipIdentity,
        reaped: Option<ExitStatus>,
        started_at: Instant,
    ) -> Self {
        Self {
            ownership,
            exit_code: reaped.map(exit_code_from_status),
            reclamation: if reaped.is_some() {
                ProcessReclamationOutcome::Reaped
            } else {
                ProcessReclamationOutcome::Unconfirmed
            },
            stdout_truncated: false,
            stderr_truncated: false,
            latency_ms: elapsed_ms(started_at),
        }
    }

    /// The child closed a pipe or exited before its turn ended, so the turn cannot settle as clean.
    pub(crate) fn gone(self) -> Self {
        Self {
            reclamation: ProcessReclamationOutcome::Unconfirmed,
            ..self
        }
    }

    pub(crate) fn warm_retained(ownership: ProcessOwnershipIdentity, started_at: Instant) -> Self {
        Self {
            reclamation: ProcessReclamationOutcome::WarmRetained,
            ..Self::reclaimed(ownership, None, started_at)
        }
    }
}

/// Response skeleton carrying the child evidence; callers fill in the output fields.
fn child_response(
    request: &CliRunRequest,
    meta: &ChildProcessMeta,
    execution_status: ExecutionStatus,
    error_code: Option<CliErrorCode>,
    diagnostic: Option<String>,
) -> CliRunResponse {
    // A leader that vanished before `ps` could see it has no verified identity to report.
    let ownership = Some(&meta.ownership).filter(|own| own.start_time != IMMEDIATE_EXIT_START_TIME);
    CliRunResponse {
        execution_status,
        error_code,
        diagnostic: diagnostic.map(|text| truncate_prefix_chars(&text, MAX_DIAGNOSTIC_CHARS)),
        process_reclamation: meta.reclamation,
        exit_code: meta.exit_code,
        pid: ownership.map(|own| own.pid),
        pgid: ownership.map(|own| own.pgid),
        boot_id: ownership.map(|own| own.boot_id.clone()),
        process_start_time: ownership.map(|own| own.start_time.clone()),
        stdout_truncated: meta.stdout_truncated,
        stderr_truncated: meta.stderr_truncated,
        latency_ms: meta.latency_ms,
        ..failure_response(request)
    }
}

pub(crate) fn reply_limit_response(
    request: &CliRunRequest,
    meta: &ChildProcessMeta,
    reasoning_summary: Option<String>,
) -> CliRunResponse {
    CliRunResponse {
        reasoning_summary,
        stdout_truncated: true,
        ..child_response(
            request,
            meta,
            ExecutionStatus::Failed,
            Some(CliErrorCode::CliOutputLimit),
            Some("CLI assistant reply exceeded character limit".to_owned()),
        )
    }
}

/// Captured streams of one finished turn plus the reasoning projected while it ran.
pub(crate) struct TurnOutput<'a> {
    pub(crate) stdout: &'a [u8],
    pub(crate) stderr: &'a [u8],
    pub(crate) agy_dirs: AgyDirs,
    pub(crate) live_reasoning: Option<String>,
}

impl TurnOutput<'_> {
    /// Parse stdout with the provider's parser and settle the turn, preferring an AGY reply that
    /// was already final when the CLI's own limit cut the turn short.
    pub(crate) async fn settle(
        mut self,
        request: &CliRunRequest,
        meta: &ChildProcessMeta,
    ) -> CliRunResponse {
        let parsed = match request.provider {
            CliProvider::Codex => parse_codex_output(self.stdout),
            CliProvider::Agy => parse_agy_output(self.stdout, &self.agy_dirs).await,
            CliProvider::Claude => parse_claude_output(self.stdout),
        };
        let print_timeout = parsed.as_ref().is_ok_and(|output| output.print_timeout);
        let live_reasoning = self.live_reasoning.take();
        let settled = settle_parsed_turn(request, meta, parsed, self.stderr, live_reasoning);
        // A limit outranks the cut: failover depends on it.
        if print_timeout
            && !matches!(
                settled.error_code,
                Some(CliErrorCode::CliRateLimited | CliErrorCode::CliQuotaExhausted)
            )
        {
            self.live_reasoning.clone_from(&settled.reasoning_summary);
            let note = "agy root turn completed prior to --print-timeout".to_owned();
            if let Some(recovered) = self.recover_agy(request, meta, note).await {
                return recovered;
            }
        }
        settled
    }

    /// Recover an AGY reply that was already complete when the turn was cut short.
    pub(crate) async fn recover_agy(
        &self,
        request: &CliRunRequest,
        meta: &ChildProcessMeta,
        note: String,
    ) -> Option<CliRunResponse> {
        if request.provider != CliProvider::Agy {
            return None;
        }
        let Ok(parsed) = parse_agy_recovery_output(self.stdout, &self.agy_dirs).await else {
            return Some(reply_limit_response(
                request,
                meta,
                self.live_reasoning.clone(),
            ));
        };
        if parsed.has_error_event {
            return None;
        }
        Some(CliRunResponse {
            reply: Some(parsed.reply?),
            reasoning_summary: parsed
                .reasoning_summary
                .or_else(|| self.live_reasoning.clone()),
            usage_receipt: parsed.usage_receipt,
            events: parsed.events,
            provider_session_id: parsed.provider_session_id,
            ..child_response(request, meta, ExecutionStatus::Completed, None, Some(note))
        })
    }
}

/// Whether `code` names a cause that outlasts the turn: a used-up limit or a missing sign-in.
fn is_limit_or_auth(code: CliErrorCode) -> bool {
    matches!(
        code,
        CliErrorCode::CliRateLimited
            | CliErrorCode::CliQuotaExhausted
            | CliErrorCode::CliAuthRequired
    )
}

/// The text that says why a turn failed: a limit or auth cause first, then an unavailable route,
/// then a timeout. The CLI's own error ranks before stderr at each step.
fn failure_text(own: Option<String>, stderr: Option<String>) -> Option<String> {
    let [own_rank, stderr_rank] =
        [&own, &stderr].map(
            |text| match resolve_cli_failure(text.as_deref(), None, None).1 {
                code if is_limit_or_auth(code) => 3,
                CliErrorCode::CliRouteUnavailable => 2,
                CliErrorCode::CliTimeout => 1,
                _ => 0,
            },
        );
    if own.is_some() && own_rank >= stderr_rank {
        own
    } else {
        stderr
    }
}

/// Settle a finished turn: reply overflow, provider failure, missing reply, or success.
pub(crate) fn settle_parsed_turn(
    request: &CliRunRequest,
    meta: &ChildProcessMeta,
    parsed: Result<CliParsedOutput, ReplyLimitExceeded>,
    stderr: &[u8],
    live_reasoning: Option<String>,
) -> CliRunResponse {
    let Ok(parsed) = parsed else {
        return reply_limit_response(request, meta, live_reasoning);
    };
    let retained = meta.reclamation == ProcessReclamationOutcome::WarmRetained;
    let ended_cleanly = !parsed.has_error_event && (retained || meta.exit_code == Some(0));

    let settled = if ended_cleanly && parsed.terminal_success && parsed.reply.is_some() {
        CliRunResponse {
            reply: parsed.reply,
            ..child_response(
                request,
                meta,
                ExecutionStatus::Completed,
                None,
                parsed.diagnostic,
            )
        }
    } else {
        let text = failure_text(parsed.diagnostic, bounded_stderr_diagnostic(stderr));
        let (mut status, mut code, rate_limit) =
            resolve_cli_failure(text.as_deref(), parsed.rate_limit_kind, parsed.rate_limit);
        let named =
            is_limit_or_auth(code) || (ended_cleanly && code == CliErrorCode::CliRouteUnavailable);
        if !named && (ended_cleanly || parsed.print_timeout) {
            status = ExecutionStatus::Failed;
            code = if ended_cleanly {
                CliErrorCode::CliOutputMissing
            } else {
                CliErrorCode::CliTimeout
            };
        }
        let text = text.or_else(|| {
            if ended_cleanly {
                return Some("CLI turn completed without an assistant reply".to_owned());
            }
            let exit_code = meta.exit_code?;
            Some(format!("CLI exited with non-zero code {exit_code}"))
        });
        CliRunResponse {
            rate_limit,
            ..child_response(request, meta, status, Some(code), text)
        }
    };
    CliRunResponse {
        reasoning_summary: parsed.reasoning_summary.or(live_reasoning),
        usage_receipt: parsed.usage_receipt,
        events: parsed.events,
        provider_session_id: parsed.provider_session_id,
        ..settled
    }
}

/// Settle a cold run Runner itself terminated, preferring an AGY reply that was already done.
pub(crate) async fn settle_terminated_turn(
    request: &CliRunRequest,
    meta: &ChildProcessMeta,
    reason: TerminationReason,
    output: TurnOutput<'_>,
) -> CliRunResponse {
    if let Some(note) = reason.agy_recovery_note()
        && let Some(recovered) = output.recover_agy(request, meta, note).await
    {
        return recovered;
    }
    let stop = reason.failure(bounded_stderr_diagnostic(output.stderr));
    CliRunResponse {
        reasoning_summary: output.live_reasoning,
        ..stopped_response(request, meta, stop, output.stderr)
    }
}

/// Answer a turn that Runner stopped with `stop`. A deadline that ran out while stderr named a
/// limit or sign-in cause ran out for that cause.
pub(crate) fn stopped_response(
    request: &CliRunRequest,
    meta: &ChildProcessMeta,
    stop: (CliErrorCode, String),
    stderr: &[u8],
) -> CliRunResponse {
    let stderr = bounded_stderr_diagnostic(stderr);
    let named_cause = resolve_cli_failure(stderr.as_deref(), None, None);
    let ((status, code, rate_limit), diagnostic) =
        if stop.0 == CliErrorCode::CliTimeout && is_limit_or_auth(named_cause.1) {
            (named_cause, stderr)
        } else {
            ((ExecutionStatus::Failed, stop.0, None), Some(stop.1))
        };
    CliRunResponse {
        rate_limit,
        ..child_response(request, meta, status, Some(code), diagnostic)
    }
}

pub(crate) fn bounded_stderr_diagnostic(stderr: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr);
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| truncate_prefix_chars(trimmed, MAX_DIAGNOSTIC_CHARS))
}
