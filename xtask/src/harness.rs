//! The materialized `.agents/rust_dev_harness` bundle and the policy it declares.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use toml::value::Table;

use crate::toml_file::{read_toml, required_array, required_bool, required_str, required_table};
use crate::workspace::cargo_msrv;

const NORMAL_RULES: &[&str] = &[
    "README.md",
    "00-overview.md",
    "01-boundary.md",
    "02-workspace-crate-rules.md",
    "03-deterministic-state-machine-rules.md",
    "04-ffi-interop-boundary-rules.md",
    "05-error-panic-rules.md",
    "06-testing-verification-rules.md",
    "07-performance-memory-rules.md",
    "08-observability-operations-rules.md",
    "09-module-layout-rules.md",
];

const TYPE_RULES: &[&str] = &[
    "README.md",
    "01-domain-newtype-invariant-rules.md",
    "02-enum-state-sum-type-rules.md",
    "03-option-result-outcome-rules.md",
    "04-trait-generic-bound-rules.md",
    "05-ownership-borrow-lifetime-rules.md",
    "06-smart-pointer-interior-mutability-rules.md",
    "07-send-sync-thread-safety-type-rules.md",
    "08-conversion-parsing-cast-rules.md",
    "09-public-api-type-evolution-rules.md",
    "10-unsafe-type-invariant-rules.md",
];

const ASYNC_RULES: &[&str] = &[
    "README.md",
    "01-execution-model-runtime-rules.md",
    "02-task-ownership-structured-concurrency-rules.md",
    "03-cancellation-timeout-select-rules.md",
    "04-bounded-concurrency-backpressure-rules.md",
    "05-shared-state-lock-channel-rules.md",
    "06-blocking-cpu-parallelism-rules.md",
    "07-send-sync-local-task-rules.md",
    "08-async-error-shutdown-rules.md",
    "09-async-testing-verification-rules.md",
    "10-async-observability-performance-rules.md",
];

const REQUIRED_SHARED: &[&str] = &[
    "shared/authority.md",
    "shared/testing.md",
    "shared/agent-execution.md",
    "shared/solution-minimality.md",
];

const REQUIRED_SKILLS: &[&str] = &[
    "skills/rust-engineering/SKILL.md",
    "skills/minimal-engineering/SKILL.md",
];

pub(crate) struct HarnessPolicy {
    pub(crate) workspace_msrv: String,
    pub(crate) supply_chain: bool,
}

impl HarnessPolicy {
    pub(crate) fn load(root: &Path) -> Result<Self, String> {
        let harness = harness_root(root);
        if !harness.is_dir() {
            return Ok(Self {
                workspace_msrv: cargo_msrv(root)?,
                supply_chain: false,
            });
        }
        let path = harness.join("HARNESS.toml");
        let config = read_toml(&path)?;
        let toolchain = required_table(&config, "toolchain")?;
        if required_str(toolchain, "policy")? != "msrv" {
            return Err("toolchain.policy must be \"msrv\"".to_owned());
        }
        let workspace_msrv = required_str(toolchain, "msrv")?.to_owned();
        let supply_chain = required_bool(required_table(&config, "verification")?, "supply_chain")?;
        let unsafe_policy = required_table(&config, "unsafe")?;
        if required_str(unsafe_policy, "mode")? != "forbid" {
            return Err("unsafe.mode must be \"forbid\" for this repository".to_owned());
        }
        let approved = required_array(unsafe_policy, "approved_crates")?;
        if !approved.is_empty() {
            return Err("unsafe.approved_crates must be empty when unsafe.mode=forbid".to_owned());
        }
        Ok(Self {
            workspace_msrv,
            supply_chain,
        })
    }
}

pub(crate) fn harness_root(root: &Path) -> PathBuf {
    root.join(".agents").join("rust_dev_harness")
}

pub(crate) fn require_file(path: &Path) -> Result<(), String> {
    if path.is_file() {
        Ok(())
    } else {
        Err(format!("missing required file: {}", path.display()))
    }
}

/// Check that every rule, contract and skill file of the materialized bundle is present and pinned.
pub(crate) fn verify_bundle(harness: &Path) -> Result<(), String> {
    for required in [
        "PROJECT_PROFILE.md",
        "BACKEND_PROFILE.md",
        "HARNESS.toml",
        "HARNESS_MANIFEST.toml",
    ]
    .iter()
    .chain(REQUIRED_SHARED)
    .chain(REQUIRED_SKILLS)
    {
        require_file(&harness.join(required))?;
    }
    for (group, files) in [
        ("normal_dev_rules", NORMAL_RULES),
        ("type_dev_rules", TYPE_RULES),
        ("async_dev_rules", ASYNC_RULES),
    ] {
        for file in files {
            require_file(&harness.join("rules").join(group).join(file))?;
        }
    }
    verify_manifest(harness)?;
    verify_sources_inventory(harness)
}

fn verify_manifest(harness: &Path) -> Result<(), String> {
    let manifest = read_toml(&harness.join("HARNESS_MANIFEST.toml"))?;
    if manifest
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        != Some(1)
    {
        return Err("HARNESS_MANIFEST.toml schema_version must be 1".to_owned());
    }
    for (key, expected) in [
        ("family", "engineering"),
        ("package", "Rust_package"),
        ("language", "rust"),
    ] {
        if manifest.get(key).and_then(toml::Value::as_str) != Some(expected) {
            return Err(format!("HARNESS_MANIFEST.toml {key} must be {expected:?}"));
        }
    }
    let identity = required_table(&manifest, "identity")?;
    if required_str(identity, "source")? != "Alexandria" {
        return Err("HARNESS_MANIFEST.toml identity.source must be Alexandria".to_owned());
    }
    let source_path = required_str(identity, "source_path")?;
    if !matches!(
        source_path,
        "Harnesses/Engineering Harness/02 Rust/" | "Jobs/Harness/Engineering Harness/02 Rust/"
    ) {
        return Err(
            "HARNESS_MANIFEST.toml identity.source_path is not the canonical Rust Harness path"
                .to_owned(),
        );
    }

    let contracts = required_table(&manifest, "contracts")?;
    verify_ref(harness, contracts, "project_profile", "PROJECT_PROFILE.md")?;
    verify_ref(harness, contracts, "machine_config", "HARNESS.toml")?;
    verify_ref(harness, contracts, "rules_router", "rules/README.md")?;

    let harness_refs = required_table(&manifest, "harness")?;
    verify_ref(harness, harness_refs, "xtask", "harness/xtask/Cargo.toml")?;
    verify_ref(harness, harness_refs, "sources", "SOURCES.json")?;

    for (table, key, expected) in [
        (
            "shared",
            "contracts",
            &[
                "authority",
                "testing",
                "agent-execution",
                "solution-minimality",
            ][..],
        ),
        ("shared", "skills", &["minimal-engineering"]),
        ("activation", "baseline", &["normal", "type"]),
        ("activation", "optional", &["async"]),
        ("skills", "entries", REQUIRED_SKILLS),
        (
            "verification",
            "entrypoints",
            &["make rules", "make ci", "make doctor", "make extended"],
        ),
    ] {
        verify_string_array(required_table(&manifest, table)?, key, expected)?;
    }
    if required_str(
        required_table(&manifest, "provenance")?,
        "manifest_hash_algorithm",
    )? != "sha256"
    {
        return Err("provenance.manifest_hash_algorithm must be sha256".to_owned());
    }
    Ok(())
}

fn verify_ref(harness: &Path, table: &Table, key: &str, expected: &str) -> Result<(), String> {
    if required_str(table, key)? != expected {
        return Err(format!("manifest {key} reference must be {expected:?}"));
    }
    require_file(&harness.join(expected))
}

fn verify_string_array(table: &Table, key: &str, expected: &[&str]) -> Result<(), String> {
    let actual = required_array(table, key)?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| format!("{key} entries must be strings"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if actual == expected {
        Ok(())
    } else {
        Err(format!(
            "manifest {key} must be {expected:?}, found {actual:?}"
        ))
    }
}

fn verify_sources_inventory(harness: &Path) -> Result<(), String> {
    let path = harness.join("SOURCES.json");
    let bytes =
        fs::read(&path).map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    let inventory: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid JSON {}: {error}", path.display()))?;
    if inventory
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        != Some(1)
    {
        return Err("SOURCES.json schema_version must be 1".to_owned());
    }
    let sources = inventory
        .get("sources")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "SOURCES.json sources must be an array".to_owned())?;
    if sources.is_empty() {
        return Err("SOURCES.json sources must not be empty".to_owned());
    }
    let mut seen = BTreeSet::new();
    let canonical_harness = harness
        .canonicalize()
        .map_err(|error| format!("failed to canonicalize {}: {error}", harness.display()))?;
    for source in sources {
        let relative = source
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "SOURCES.json source.path must be a string".to_owned())?;
        let relative_path = Path::new(relative);
        if relative_path.is_absolute()
            || relative_path.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(format!(
                "SOURCES.json source.path is not confined: {relative:?}"
            ));
        }
        if !seen.insert(relative.to_owned()) {
            return Err(format!(
                "SOURCES.json contains duplicate path: {relative:?}"
            ));
        }
        let candidate = harness.join(relative_path);
        require_file(&candidate)?;
        let canonical_candidate = candidate
            .canonicalize()
            .map_err(|error| format!("failed to canonicalize {}: {error}", candidate.display()))?;
        if !canonical_candidate.starts_with(&canonical_harness) {
            return Err(format!(
                "SOURCES.json source.path escapes through a symlink: {relative:?}"
            ));
        }
        for key in ["source_content_hash", "materialized_sha256"] {
            let hash = source
                .get(key)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| format!("SOURCES.json {relative:?} field {key} must be a string"))?;
            if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(format!(
                    "SOURCES.json {relative:?} field {key} must be a SHA-256 hex string"
                ));
            }
        }
    }
    Ok(())
}
