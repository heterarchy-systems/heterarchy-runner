use std::net::SocketAddr;

use axum::http::StatusCode;
use heterarchy_runner_core::{
    ChildTimingConfig, CliRunRequest, DEFAULT_WARM_SESSION_IDLE_TTL_MS, MAX_WARM_SESSION_TTL_MS,
    McpAccessClass, McpScope, McpServerRegistration, McpTransportConfig,
    UNBOUNDED_EXECUTION_TIMEOUT_MS,
};

use super::mcp::{
    lower_mcp_mount_policy, mcp_capability_token_ttl_sec, resolve_mounted_mcp_servers,
};
use crate::scheduler::{DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS, DEFAULT_INTERACTIVE_RESERVED_SLOTS};
use crate::state::{DEFAULT_MAX_WARM_SESSIONS, RunnerConfig, RunnerState, RuntimeStateMode};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn bounded_mcp_turn_tokens_get_headroom_and_unbounded_sentinel_remains_capped() -> TestResult {
    let bounded: CliRunRequest = serde_json::from_value(serde_json::json!({
        "run_id": "bounded-token-budget",
        "provider": "codex",
        "model_id": "gpt-6.2-astra",
        "effect": "high",
        "prompt": "bounded",
        "session_key": "warm",
        "timeout_ms": 3_600_000
    }))?;
    assert_eq!(mcp_capability_token_ttl_sec(&bounded).ok(), Some(3_720));

    let unbounded: CliRunRequest = serde_json::from_value(serde_json::json!({
        "run_id": "unbounded-token-budget",
        "provider": "codex",
        "model_id": "gpt-6.2-astra",
        "effect": "high",
        "prompt": "unbounded",
        "session_key": "warm",
        "timeout_ms": UNBOUNDED_EXECUTION_TIMEOUT_MS
    }))?;
    assert_eq!(mcp_capability_token_ttl_sec(&unbounded).ok(), Some(86_400));

    let too_long: CliRunRequest = serde_json::from_value(serde_json::json!({
        "run_id": "bounded-token-overflow",
        "provider": "codex",
        "model_id": "gpt-6.2-astra",
        "effect": "high",
        "prompt": "too long",
        "session_key": "warm",
        "timeout_ms": MAX_WARM_SESSION_TTL_MS - 1
    }))?;
    assert!(mcp_capability_token_ttl_sec(&too_long).is_err());
    Ok(())
}

#[test]
fn mount_policy_rejects_injected_gateway_admin_7979_mcp() -> TestResult {
    let cfg = RunnerConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 8800)),
        max_concurrent_runs: 1,
        interactive_reserved_slots: DEFAULT_INTERACTIVE_RESERVED_SLOTS,
        per_provider_cap: None,
        default_background_acquire_timeout_ms: DEFAULT_BACKGROUND_ACQUIRE_TIMEOUT_MS,
        max_warm_sessions: DEFAULT_MAX_WARM_SESSIONS,
        warm_session_idle_ttl_ms: DEFAULT_WARM_SESSION_IDLE_TTL_MS,
        allow_non_loopback: false,
        home_override: None,
        state_mode: RuntimeStateMode::EphemeralInMemory,
        timing: ChildTimingConfig::default(),
    };
    let state = RunnerState::new(&cfg)?;
    let catalog = [McpServerRegistration {
        server_id: "gateway_admin".to_owned(),
        transport: McpTransportConfig::StreamableHttp {
            url: "http://[::ffff:127.0.0.1]:7979/mcp".to_owned(),
        },
        access_class: McpAccessClass::WriteCapable,
        enabled: true,
        scope: McpScope::Global,
        workspace_ids: Vec::new(),
        pinned_tools: Vec::new(),
    }];
    let request: CliRunRequest = serde_json::from_value(serde_json::json!({
        "run_id": "f5-block-7979",
        "provider": "codex",
        "model_id": "gpt-6.2-astra",
        "effect": "high",
        "approval_mode": "workspace-write",
        "prompt": "hi",
        "mcp_mount_policy": {"server_ids": ["gateway_admin"], "require_read_only_mcp": false}
    }))?;
    let validated_policy = lower_mcp_mount_policy(&request).map_err(|(_, body)| body.0.message)?;
    let (status, body) =
        resolve_mounted_mcp_servers(&state, validated_policy.as_ref(), None, &catalog)
            .err()
            .ok_or("expected 403 FORBIDDEN_MCP_SERVER")?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body.0.code, "FORBIDDEN_MCP_SERVER");
    Ok(())
}
