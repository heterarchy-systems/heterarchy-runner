# AGENTS.md — heterarchy-runner

This file is the repository entrypoint for coding agents working in `heterarchy-runner`. It routes to the materialized Alexandria Rust Engineering Harness under `.agents/rust_dev_harness/`.

## Read order before changing code

1. `AGENTS.md`
2. `.agents/rust_dev_harness/PROJECT_PROFILE.md` — semantic project authority
3. `.agents/rust_dev_harness/BACKEND_PROFILE.md` — HTTP/SSE and CLI supervision boundary
4. `.agents/rust_dev_harness/HARNESS.toml` — machine-verifiable projection
5. `.agents/rust_dev_harness/HARNESS_MANIFEST.toml` — Alexandria Harness provenance
6. `.agents/rust_dev_harness/rules/README.md` (`normal_dev_rules`, `type_dev_rules`, `async_dev_rules`)
7. `.agents/rust_dev_harness/profiles/axum-backend/README.md` and `.agents/rust_dev_harness/profiles/realtime-backend/README.md`
8. `.agents/rust_dev_harness/skills/rust-engineering/SKILL.md` and `.agents/rust_dev_harness/skills/minimal-engineering/SKILL.md`

## Canonical product boundary (Strict CLI Execution Only)

**`heterarchy-runner` owns ONLY local `codex`, `agy`, and `claude` CLI execution supervision (`127.0.0.1:8800`).**
Its scope is strictly:
- CLI executable discovery, configured path validation, and CLI quota probing (`/v1/cli/config`, `/v1/cli/settings`, `/v1/cli/quotas`);
- an optional owner-only runtime state directory (`HETERARCHY_RUNNER_STATE_DIR`) for operational CLI configuration, active-process identity/orphan cleanup, and bounded protected receipt evidence; this is not durable business run history;
- workspace `cwd` confinement, configured excluded build root (`HETERARCHY_EXCLUDED_BUILD_ROOT`) exclusion, and scrubbed child environment construction;
- closed `argv` construction (`codex exec --json`, `agy --output-format stream-json`, `claude -p --output-format stream-json --verbose --safe-mode`, sandbox/permission policies, reasoning tier normalization);
- isolated process-group spawning (`CommandExt::process_group(0)`), zombie-pinned `Child` retention, deterministic `-pgid` group cleanup on completion/timeout/cancel/SSE disconnect, and global concurrency semaphore gating;
- live `stdout` JSONL + `agy` `transcript.jsonl` event projection over HTTP (`POST /v1/runs`) and native Axum SSE (`POST /v1/runs/stream`, `POST /v1/runs/{run_id}/cancel`).

**`heterarchy-runner` MUST NOT contain business/domain logic:**
- No Discussion or DAG run orchestration state machines.
- No hardcoded discussion harness wording, participant role instructions, or prompt templates in Rust code.
- No chat thread or project catalog database persistence.

## External SSD build & test rule (Mandatory)

Never run raw `cargo` or `make` onto internal Mac storage. Always execute through the workspace SSD launcher:

```bash
$WORKSPACE_ROOT/.codex/rust-ssd runner make rules
$WORKSPACE_ROOT/.codex/rust-ssd runner make fmt
$WORKSPACE_ROOT/.codex/rust-ssd runner make check
$WORKSPACE_ROOT/.codex/rust-ssd runner make test
$WORKSPACE_ROOT/.codex/rust-ssd runner make ci
```

## Engineering discipline

- Rust 1.98.0, Edition 2024, `resolver = "3"`.
- `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"` in production code.
- Follow Solution Minimality: challenge every proposed crate, trait, `Arc`/`Mutex`, dependency, or config knob.
- Never claim unexecuted verification gates as PASS.
- **No trivial tests**: Do not write tests for trivial getters/setters, simple struct field mappings, compiler-guaranteed behavior, framework defaults, or repetitive duplicate cases. Test only boundary contracts, rejection/error semantics, process/cancellation safety, and regression-prone behavior.
