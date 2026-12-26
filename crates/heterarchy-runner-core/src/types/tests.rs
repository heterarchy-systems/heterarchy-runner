use std::collections::BTreeMap;

use uuid::Uuid;

use super::cli_dto::{InvalidRunRequestError, RunEnvContext};
use super::mcp_dto::McpMountPolicy;
use super::validation::{
    MAX_MCP_WORKSPACE_ID_CHARS, MAX_MCP_WORKSPACE_IDS, validate_mcp_mount_policy,
};
use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_req(provider: CliProvider, model_id: &str) -> CliRunRequest {
    CliRunRequest {
        run_id: "run-test".to_owned(),
        target_runner_instance_id: None,
        provider,
        binary_override: None,
        model_id: model_id.to_owned(),
        effect: "high".to_owned(),
        workspace_path: None,
        approval_mode: ApprovalMode::ReadOnly,
        enable_web_search: false,
        prompt: "hello".to_owned(),
        timeout_ms: None,
        env_context: None,
        image_paths: Vec::new(),
        cancel_on_disconnect: None,
        priority_lane: None,
        acquire_timeout_ms: None,
        output_json_schema: None,
        session_key: None,
        keep_alive_ttl_ms: None,
        resume_provider_session_id: None,
        mcp_profile_hash: None,
        mcp_mount_policy: None,
        driver_epoch: None,
        write_intent_ledger: None,
        first_event_timeout_ms: None,
    }
}

fn validate_default(
    request: &CliRunRequest,
) -> Result<ValidatedEnvContext, InvalidRunRequestError> {
    validate_run_request_with_policy(request, None, None)
}

#[test]
fn run_request_rejects_oversized_prompt_nul_and_retired_or_flag_models() -> TestResult {
    let mut oversized = make_req(CliProvider::Agy, "gemini-4-hydrogen");
    oversized.prompt = "a".repeat(MAX_CLI_PROMPT_BYTES + 1);
    assert!(validate_default(&oversized).is_err());

    let mut nul_req = oversized;
    nul_req.prompt = "hello\0world".to_owned();
    assert!(validate_default(&nul_req).is_err());

    for (provider, retired) in [
        (CliProvider::Codex, "gpt-5.4"),
        (CliProvider::Codex, "GPT-5.6-SOL"),
        (CliProvider::Codex, "gpt-6-sol-high"),
        (CliProvider::Agy, "gemini-3.8-flash-low"),
        (CliProvider::Agy, "gemini-3-8-flash-high"),
    ] {
        let err = validate_default(&make_req(provider, retired))
            .err()
            .ok_or_else(|| format!("expected retired model {retired} to be rejected"))?;
        assert!(err.to_string().contains("retired"));
    }

    // Representative active models across all providers, including gpt-6.1-sol (not gpt-6-sol).
    for (provider, active) in [
        (CliProvider::Codex, "gpt-6.1-sol"),
        (CliProvider::Agy, "agy/claude-opus-5-5"),
        (CliProvider::Claude, "claude-sonnet-5-5"),
    ] {
        validate_default(&make_req(provider, active))?;
    }

    for (provider, bad_model) in [
        (CliProvider::Agy, "agy/--dangerously-skip-permissions"),
        (CliProvider::Agy, "AGY/-m"),
        (CliProvider::Agy, "agy/"),
        (CliProvider::Claude, "claude/--permission-mode"),
        (CliProvider::Claude, "CLAUDE/-p"),
        (CliProvider::Claude, "claude/"),
    ] {
        assert!(validate_default(&make_req(provider, bad_model)).is_err());
    }
    Ok(())
}

#[test]
fn env_context_and_instance_id_reject_nil_and_invalid_tokens() -> TestResult {
    validate_runner_instance_id(&Uuid::new_v4().to_string())?;
    assert!(validate_runner_instance_id("00000000-0000-0000-0000-000000000000").is_err());
    assert!(validate_runner_instance_id("runner-one").is_err());

    let mut req = make_req(CliProvider::Codex, "gpt-6.2-astra");
    req.env_context = Some(RunEnvContext {
        workspace_id: Some("ws-1".to_owned()),
        dag_run_id: Some("dag-run-42".to_owned()),
        dag_member_id: Some("node:worker_1".to_owned()),
        ..RunEnvContext::default()
    });
    let validated = validate_default(&req)?;
    assert_eq!(validated.dag_run_id.as_deref(), Some("dag-run-42"));
    assert_eq!(validated.dag_member_id.as_deref(), Some("node:worker_1"));

    let mut nil_dag = req.clone();
    nil_dag.env_context = Some(RunEnvContext {
        dag_run_id: Some("00000000-0000-0000-0000-000000000000".to_owned()),
        ..RunEnvContext::default()
    });
    assert_eq!(
        validate_default(&nil_dag)
            .err()
            .ok_or("expected nil UUID dag_run_id to fail")?
            .to_string(),
        "env_context.dag_run_id cannot be nil UUID"
    );

    let mut bad_member = req;
    bad_member.env_context = Some(RunEnvContext {
        dag_member_id: Some("bad/member$id".to_owned()),
        ..RunEnvContext::default()
    });
    assert_eq!(
        validate_default(&bad_member)
            .err()
            .ok_or("expected invalid dag_member_id characters to fail")?
            .to_string(),
        "env_context.dag_member_id contains invalid characters"
    );

    let mut orphan_member = make_req(CliProvider::Codex, "gpt-6.2-astra");
    orphan_member.env_context = Some(RunEnvContext {
        dag_member_id: Some("worker-1".to_owned()),
        ..RunEnvContext::default()
    });
    assert!(validate_default(&orphan_member).is_err());

    let mut zero_epoch = make_req(CliProvider::Codex, "gpt-6.2-astra");
    zero_epoch.driver_epoch = Some(0);
    assert!(validate_default(&zero_epoch).is_err());
    assert!(DriverEpoch::new(0).is_none());
    assert!(DriverEpoch::new(-1).is_none());
    assert_eq!(DriverEpoch::new(1).map(DriverEpoch::get), Some(1));

    let ledger = WriteIntentLedgerWire {
        orchestration_backend_addr: "127.0.0.1:8788".to_owned(),
        internal_token: "super-secret-boot-token-123".to_owned(),
        dag_run_id: "dag-1".to_owned(),
        workspace_id: "ws-1".to_owned(),
    };
    let debug_str = format!("{ledger:?}");
    assert!(!debug_str.contains("super-secret-boot-token-123"));
    assert!(debug_str.contains("[REDACTED]"));
    assert!(
        serde_json::from_str::<WriteIntentLedgerWire>(
            r#"{"orchestration_backend_addr":"127.0.0.1:8788","internal_token":"tok","dag_run_id":"d","workspace_id":"w","extra":1}"#
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn request_policy_defaults_fail_safely_by_caller_class() -> TestResult {
    let legacy: CliRunRequest = serde_json::from_str(
        r#"{"run_id":"r-1","provider":"codex","model_id":"gpt-6.2-astra","effect":"high","prompt":"hi"}"#,
    )?;
    assert!(legacy.effective_cancel_on_disconnect());

    let mut protected = legacy.clone();
    protected.target_runner_instance_id = Some(Uuid::new_v4().to_string());
    assert!(!protected.effective_cancel_on_disconnect());
    protected.cancel_on_disconnect = Some(true);
    assert!(protected.effective_cancel_on_disconnect());

    let mut dag_run = legacy;
    dag_run.env_context = Some(RunEnvContext {
        dag_run_id: Some("dag-run-99".to_owned()),
        ..RunEnvContext::default()
    });
    assert!(!dag_run.effective_cancel_on_disconnect());
    assert_eq!(
        dag_run.effective_priority_lane(),
        ExecutionPriorityLane::BackgroundDag
    );
    dag_run.priority_lane = Some(ExecutionPriorityLane::Interactive);
    assert_eq!(
        dag_run.effective_priority_lane(),
        ExecutionPriorityLane::Interactive
    );
    Ok(())
}

#[test]
fn catalog_policy_ssot_schema_and_warm_session_boundaries() -> TestResult {
    let policy = ModelCatalogPolicy {
        catalog_version: Some("2026.12.4".to_owned()),
        retired_model_ids: vec!["legacy-custom-1".to_owned()],
        models: vec![CatalogModelPolicyEntry {
            id: "gpt-5.4".to_owned(),
            provider: Some(CliProvider::Codex),
            effects: vec!["low".to_owned(), "high".to_owned()],
            max_effect: Some("high".to_owned()),
            default_effect: Some("high".to_owned()),
        }],
    };
    validate_model_catalog_policy(&policy)?;

    let mut req = make_req(CliProvider::Codex, "gpt-5.4");
    assert!(validate_default(&req).is_err());
    validate_run_request_with_policy(&req, None, Some(&policy))?;

    req.model_id = "legacy-custom-1-high".to_owned();
    assert!(validate_run_request_with_policy(&req, None, Some(&policy)).is_err());
    req.model_id = "agy/--inject".to_owned();
    assert!(validate_run_request_with_policy(&req, None, Some(&policy)).is_err());

    req.model_id = "gpt-6.2-astra".to_owned();
    for bad_schema in [
        serde_json::json!("not-an-object"),
        serde_json::json!([1, 2, 3]),
        serde_json::json!({"type": "unknown_type"}),
        serde_json::json!({"type": "object", "required": [123]}),
        serde_json::json!({"type": "object", "properties": {"a": "not-a-schema"}}),
    ] {
        req.output_json_schema = Some(bad_schema);
        assert!(validate_default(&req).is_err());
    }
    req.output_json_schema = Some(serde_json::json!({
        "type": "object",
        "properties": {"verdict": {"type": "string"}},
        "required": ["verdict"]
    }));
    req.acquire_timeout_ms = Some(MAX_ACQUIRE_TIMEOUT_MS + 1);
    assert!(validate_default(&req).is_err());
    req.acquire_timeout_ms = Some(1_000);

    req.session_key = Some("-flag-inject".to_owned());
    assert!(validate_default(&req).is_err());
    req.session_key = Some("dag:run-1:member-a".to_owned());
    req.driver_epoch = None;
    assert!(validate_default(&req).is_err());
    req.driver_epoch = Some(1);
    req.keep_alive_ttl_ms = Some(0);
    assert!(validate_default(&req).is_err());
    req.keep_alive_ttl_ms = Some(30_000);
    req.resume_provider_session_id = Some("--resume-evil".to_owned());
    assert!(validate_default(&req).is_err());
    req.resume_provider_session_id = Some("thread_abc-123".to_owned());
    validate_default(&req)?;
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn mcp_registration_validation_redaction_and_read_only_mount_policy_invariants() -> TestResult {
    let mut valid_env = BTreeMap::new();
    valid_env.insert("ALEXANDRIA_TOKEN".to_owned(), "secret-token-xyz".to_owned());
    let valid_stdio = McpServerRegistration {
        server_id: "alexandria_ro".to_owned(),
        transport: McpTransportConfig::Stdio {
            command: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "echo ok".to_owned()],
            env: valid_env,
        },
        access_class: McpAccessClass::ReadOnly,
        enabled: true,
        scope: McpScope::Global,
        workspace_ids: Vec::new(),
        pinned_tools: Vec::new(),
    };
    let valid_http = McpServerRegistration {
        server_id: "remote-write".to_owned(),
        transport: McpTransportConfig::StreamableHttp {
            url: "https://mcp.example.com/rpc".to_owned(),
        },
        access_class: McpAccessClass::WriteCapable,
        enabled: true,
        scope: McpScope::Global,
        workspace_ids: Vec::new(),
        pinned_tools: Vec::new(),
    };
    let valid_loopback_http = McpServerRegistration {
        server_id: "local-http".to_owned(),
        transport: McpTransportConfig::StreamableHttp {
            url: "http://127.0.0.1:9001/mcp".to_owned(),
        },
        access_class: McpAccessClass::ReadOnly,
        enabled: true,
        scope: McpScope::Global,
        workspace_ids: Vec::new(),
        pinned_tools: Vec::new(),
    };
    validate_mcp_server_registrations(
        &[valid_stdio.clone(), valid_http, valid_loopback_http],
        None,
    )?;

    // Debug & HTTP redaction never leak secret env values.
    let dbg_str = format!("{valid_stdio:?}");
    assert!(!dbg_str.contains("secret-token-xyz"));
    assert!(dbg_str.contains("ALEXANDRIA_TOKEN"));
    let cfg = CliConfig {
        mcp_servers: vec![valid_stdio.clone()],
        ..CliConfig::default()
    };
    let redacted_json = serde_json::to_string(&cfg.redacted_for_http())?;
    assert!(!redacted_json.contains("secret-token-xyz"));
    assert!(redacted_json.contains("[REDACTED]"));
    let round_tripped: CliConfig = serde_json::from_str(&redacted_json)?;
    assert_eq!(round_tripped.mcp_servers.len(), 1);
    assert!(
        serde_json::from_str::<McpServerRegistration>(
            r#"{"server_id":"s1","transport":"streamable_http","url":"https://mcp.example.com/rpc","access_class":"read_only","unexpected":true}"#
        )
        .is_err()
    );
    assert!(validate_mcp_server_registrations(&[valid_stdio.clone(), valid_stdio], None).is_err());

    for bad_id in ["-inject", "bad.dot", "has space", ""] {
        assert!(validate_mcp_server_id(bad_id).is_err());
    }
    for bad_key in [
        "DYLD_INSERT_LIBRARIES",
        "LD_PRELOAD",
        "PATH",
        "TMPDIR",
        "HOME",
    ] {
        let mut bad_env = BTreeMap::new();
        bad_env.insert(bad_key.to_owned(), "/tmp/evil".to_owned());
        let bad_reg = McpServerRegistration {
            server_id: "bad-env".to_owned(),
            transport: McpTransportConfig::Stdio {
                command: "/bin/sh".to_owned(),
                args: Vec::new(),
                env: bad_env,
            },
            access_class: McpAccessClass::ReadOnly,
            enabled: true,
            scope: McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: Vec::new(),
        };
        assert!(validate_mcp_server_registrations(&[bad_reg], None).is_err());
    }

    assert_mcp_http_url_authority_boundaries()?;

    // ApprovalMode::ReadOnly fails closed except for bounded DAG worker/helper turns.
    let mut req: CliRunRequest = serde_json::from_str(
        r#"{"run_id":"r-ro-mcp","provider":"codex","model_id":"gpt-6.2-astra","effect":"high","approval_mode":"read-only","prompt":"hi","mcp_mount_policy":{"server_ids":["alexandria_ro"],"require_read_only_mcp":false}}"#,
    )?;
    assert!(req.effective_require_read_only_mcp());
    req.mcp_mount_policy = Some(McpMountPolicy {
        server_ids: vec!["alexandria_ro".to_owned()],
        scope_auto: false,
        require_read_only_mcp: Some(false),
        role: Some("researcher".to_owned()),
        tool_acl_digest: None,
    });
    req.env_context = Some(RunEnvContext {
        dag_run_id: Some("dag-123".to_owned()),
        ..RunEnvContext::default()
    });
    assert!(req.effective_require_read_only_mcp());
    req.mcp_mount_policy = Some(McpMountPolicy {
        server_ids: vec!["sky-backcraft-local".to_owned()],
        scope_auto: false,
        require_read_only_mcp: Some(false),
        role: Some("worker".to_owned()),
        tool_acl_digest: None,
    });
    assert!(!req.effective_require_read_only_mcp());
    req.env_context = None;
    assert!(req.effective_require_read_only_mcp());
    req.approval_mode = ApprovalMode::WorkspaceWrite;
    assert!(!req.effective_require_read_only_mcp());
    req.mcp_mount_policy = Some(McpMountPolicy {
        server_ids: vec!["alexandria_ro".to_owned()],
        scope_auto: false,
        require_read_only_mcp: Some(true),
        role: None,
        tool_acl_digest: None,
    });
    assert!(req.effective_require_read_only_mcp());

    // scope_auto=true cannot be combined with explicit server_ids.
    assert!(
        validate_mcp_mount_policy(&McpMountPolicy {
            server_ids: vec!["alexandria_ro".to_owned()],
            scope_auto: true,
            require_read_only_mcp: Some(true),
            role: None,
            tool_acl_digest: None,
        })
        .is_err()
    );
    // HTTPS registrations reject pinned_tools; read_only registrations reject WRITE pins.
    let https_pinned = McpServerRegistration {
        server_id: "https-pinned".to_owned(),
        transport: McpTransportConfig::StreamableHttp {
            url: "https://mcp.example.com/mcp".to_owned(),
        },
        access_class: McpAccessClass::WriteCapable,
        enabled: true,
        scope: McpScope::Global,
        workspace_ids: Vec::new(),
        pinned_tools: vec![PinnedMcpTool {
            tool_name: "query".to_owned(),
            input_schema_hash: "a".repeat(64),
            access: McpToolAccess::Read,
        }],
    };
    assert!(validate_mcp_server_registrations(&[https_pinned], None).is_err());
    let ro_write_pin = McpServerRegistration {
        server_id: "ro-write-pin".to_owned(),
        transport: McpTransportConfig::Stdio {
            command: "/bin/sh".to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
        },
        access_class: McpAccessClass::ReadOnly,
        enabled: true,
        scope: McpScope::Global,
        workspace_ids: Vec::new(),
        pinned_tools: vec![PinnedMcpTool {
            tool_name: "write_item".to_owned(),
            input_schema_hash: "b".repeat(64),
            access: McpToolAccess::Write,
        }],
    };
    assert!(validate_mcp_server_registrations(&[ro_write_pin], None).is_err());
    Ok(())
}

fn assert_mcp_http_url_authority_boundaries() -> TestResult {
    for good_ipv6 in ["http://[::1]/mcp", "http://[::1]:9001/mcp"] {
        let good_reg = McpServerRegistration {
            server_id: "ipv6-local".to_owned(),
            transport: McpTransportConfig::StreamableHttp {
                url: good_ipv6.to_owned(),
            },
            access_class: McpAccessClass::ReadOnly,
            enabled: true,
            scope: McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: Vec::new(),
        };
        validate_mcp_server_registrations(&[good_reg], None)?;
    }
    for bad_url in [
        "http://mcp.example.com/rpc",
        "http://[::1].evil.com/mcp",
        "http://[::1]evil/mcp",
        "http://[::1]:0/mcp",
        "http://127.0.0.1:notaport/mcp",
        "http://127.0.0.1:0/mcp",
        "http://127.0.0.1:+80/mcp",
        "http://127.0.0.1\\evil.com/mcp",
        "http://evil.com?127.0.0.1",
        "http://evil.com#127.0.0.1",
        "https://user:pass@mcp.example.com/rpc",
    ] {
        let bad_http = McpServerRegistration {
            server_id: "insecure-http".to_owned(),
            transport: McpTransportConfig::StreamableHttp {
                url: bad_url.to_owned(),
            },
            access_class: McpAccessClass::ReadOnly,
            enabled: true,
            scope: McpScope::Global,
            workspace_ids: Vec::new(),
            pinned_tools: Vec::new(),
        };
        assert!(
            validate_mcp_server_registrations(&[bad_http], None).is_err(),
            "expected URL {bad_url:?} to be rejected"
        );
    }
    Ok(())
}

#[test]
fn mcp_scope_serde_validation_workspace_matching_and_fingerprint_boundaries() -> TestResult {
    let omitted_json = r#"{"server_id":"legacy_srv","transport":"streamable_http","url":"https://mcp.example.com/rpc","access_class":"read_only"}"#;
    let legacy: McpServerRegistration = serde_json::from_str(omitted_json)?;
    assert_eq!(legacy.scope, McpScope::Global);
    assert!(legacy.workspace_ids.is_empty());
    assert!(legacy.matches_workspace(None));
    assert!(legacy.matches_workspace(Some("ws-any")));

    let explicit_global: McpServerRegistration = serde_json::from_str(
        r#"{"server_id":"global_srv","transport":"streamable_http","url":"https://mcp.example.com/rpc","access_class":"read_only","scope":"global","workspace_ids":[]}"#,
    )?;
    assert_eq!(explicit_global.scope, McpScope::Global);
    validate_mcp_server_registrations(&[explicit_global], None)?;

    let ws_raw: McpServerRegistration = serde_json::from_str(
        r#"{"server_id":"sky-backcraft","transport":"streamable_http","url":"https://skybackcraft.store/mcp","access_class":"read_only","scope":"workspace","workspace_ids":["  2d89ddca-c911-4263-bd0a-b3322ee6d9ef  "]}"#,
    )?;
    let normalized = validate_mcp_server_registrations(&[ws_raw], None)?;
    let ws_reg = &normalized[0];
    assert_eq!(ws_reg.scope, McpScope::Workspace);
    assert_eq!(
        ws_reg.workspace_ids,
        vec!["2d89ddca-c911-4263-bd0a-b3322ee6d9ef"]
    );
    let ws_roundtrip: McpServerRegistration =
        serde_json::from_str(&serde_json::to_string(&ws_reg.redacted())?)?;
    assert_eq!(ws_roundtrip, *ws_reg);
    assert!(!ws_reg.matches_workspace(None));
    assert!(!ws_reg.matches_workspace(Some("   ")));
    assert!(!ws_reg.matches_workspace(Some("fa4d3418-6e8c-4ffe-8a6a-b645a7c20a34")));
    assert!(ws_reg.matches_workspace(Some(" 2D89DDCA-C911-4263-BD0A-B3322EE6D9EF ")));

    let mut ws_alt_order = ws_reg.clone();
    ws_alt_order.workspace_ids = vec![
        "ws-b".to_owned(),
        " 2D89DDCA-C911-4263-BD0A-B3322EE6D9EF".to_owned(),
    ];
    let mut ws_same_set = ws_reg.clone();
    ws_same_set.workspace_ids = vec![
        "2d89ddca-c911-4263-bd0a-b3322ee6d9ef".to_owned(),
        "WS-B".to_owned(),
    ];
    assert_eq!(
        ws_alt_order.config_fingerprint(),
        ws_same_set.config_fingerprint()
    );
    assert_ne!(
        ws_reg.config_fingerprint(),
        ws_same_set.config_fingerprint()
    );
    let mut as_global = ws_reg.clone();
    as_global.scope = McpScope::Global;
    as_global.workspace_ids.clear();
    assert_ne!(ws_reg.config_fingerprint(), as_global.config_fingerprint());

    let mut bad_global = as_global;
    bad_global.workspace_ids = vec!["ws-1".to_owned()];
    let err = validate_mcp_server_registrations(&[bad_global], None)
        .err()
        .ok_or("expected global with workspace_ids to fail")?;
    assert!(
        err.to_string()
            .contains("global MCP server must not declare workspace_ids")
    );

    for bad_ids in [
        Vec::new(),
        vec!["   ".to_owned()],
        vec!["a".repeat(MAX_MCP_WORKSPACE_ID_CHARS + 1)],
        vec!["ws\n1".to_owned()],
        vec!["ws\x00a".to_owned()],
        (0..=MAX_MCP_WORKSPACE_IDS)
            .map(|i| format!("ws-{i}"))
            .collect(),
    ] {
        let mut bad_ws = ws_reg.clone();
        bad_ws.workspace_ids = bad_ids;
        assert!(validate_mcp_server_registrations(&[bad_ws], None).is_err());
    }
    Ok(())
}

#[test]
fn dynamic_first_event_timeout_scales_and_clamps() {
    assert_eq!(compute_dynamic_first_event_timeout_ms(0, 0), 45_000);
    assert_eq!(compute_dynamic_first_event_timeout_ms(32_768, 2), 70_000);
    assert_eq!(
        compute_dynamic_first_event_timeout_ms(10_000_000, 100),
        180_000
    );
}
