//! Cargo workspace facts: root, declared toolchain, manifest baseline and members.

use std::path::{Path, PathBuf};
use std::process::Command;

use toml::value::Table;

use crate::toml_file::{read_toml, required_bool, required_str, required_table};

pub(crate) struct ToolchainPolicy {
    pub(crate) channel: String,
}

impl ToolchainPolicy {
    pub(crate) fn load(root: &Path) -> Result<Self, String> {
        let path = root.join("rust-toolchain.toml");
        let manifest = read_toml(&path)?;
        let channel = required_str(required_table(&manifest, "toolchain")?, "channel")?;
        Ok(Self {
            channel: channel.to_owned(),
        })
    }

    pub(crate) fn command(&self, program: &str) -> Command {
        let mut command = Command::new("rustup");
        command.args(["run", &self.channel, program]);
        command
    }

    pub(crate) fn cargo_family_command(&self, program: &str) -> Result<Command, String> {
        let rustc = self.tool_path("rustc")?;
        let rustdoc = self.tool_path("rustdoc")?;
        let mut command = self.command(program);
        command.env("RUSTC", rustc).env("RUSTDOC", rustdoc);
        Ok(command)
    }

    fn tool_path(&self, program: &str) -> Result<PathBuf, String> {
        let mut command = Command::new("rustup");
        command.args(["which", "--toolchain", &self.channel, program]);
        let path = output_line(
            &mut command,
            &format!("rustup which --toolchain {} {program}", self.channel),
        )?;
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return Err(format!(
                "declared toolchain returned a non-absolute {program} path"
            ));
        }
        Ok(path)
    }
}

/// Find the workspace from the manifest Cargo runs this binary for, or from the current directory.
pub(crate) fn workspace_root() -> Result<PathBuf, String> {
    let start = match std::env::var_os("CARGO_MANIFEST_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => std::env::current_dir()
            .map_err(|error| format!("failed to read current working directory: {error}"))?,
    };
    for ancestor in start.ancestors() {
        let path = ancestor.join("Cargo.toml");
        if path.is_file() && read_toml(&path)?.get("workspace").is_some() {
            return ancestor.canonicalize().map_err(|error| {
                format!(
                    "failed to canonicalize Cargo workspace root {}: {error}",
                    ancestor.display()
                )
            });
        }
    }
    Err(format!(
        "could not locate Cargo workspace root from {}",
        start.display()
    ))
}

pub(crate) fn cargo_msrv(root: &Path) -> Result<String, String> {
    let manifest = read_toml(&root.join("Cargo.toml"))?;
    let package = required_table(&manifest, "workspace.package")?;
    required_str(package, "rust-version").map(str::to_owned)
}

fn lint_level<'a>(table: &'a Table, name: &str) -> Option<&'a str> {
    match table.get(name)? {
        toml::Value::String(value) => Some(value),
        toml::Value::Table(value) => value.get("level").and_then(toml::Value::as_str),
        _ => None,
    }
}

pub(crate) fn verify_cargo_baseline(root: &Path, expected_msrv: &str) -> Result<(), String> {
    let manifest = read_toml(&root.join("Cargo.toml"))?;
    if required_str(required_table(&manifest, "workspace")?, "resolver")? != "3" {
        return Err("workspace.resolver must be \"3\"".to_owned());
    }
    let package = required_table(&manifest, "workspace.package")?;
    if required_str(package, "edition")? != "2024" {
        return Err("workspace.package.edition must be \"2024\"".to_owned());
    }
    let actual_msrv = required_str(package, "rust-version")?;
    if actual_msrv != expected_msrv {
        return Err(format!(
            "workspace MSRV mismatch: HARNESS.toml={expected_msrv:?}, Cargo.toml={actual_msrv:?}"
        ));
    }
    for (table, lint, expected) in [
        ("workspace.lints.rust", "warnings", "deny"),
        ("workspace.lints.rust", "unsafe_code", "forbid"),
        ("workspace.lints.clippy", "all", "deny"),
        ("workspace.lints.clippy", "pedantic", "warn"),
        ("workspace.lints.clippy", "unwrap_used", "deny"),
        ("workspace.lints.clippy", "expect_used", "deny"),
        ("workspace.lints.clippy", "panic", "deny"),
    ] {
        if lint_level(required_table(&manifest, table)?, lint) != Some(expected) {
            return Err(format!("[{table}] {lint} must be {expected}"));
        }
    }
    Ok(())
}

pub(crate) fn cargo_metadata(
    root: &Path,
    policy: &ToolchainPolicy,
) -> Result<serde_json::Value, String> {
    let mut command = policy.command("cargo");
    command
        .args(["metadata", "--locked", "--format-version", "1", "--no-deps"])
        .current_dir(root);
    let output = command
        .output()
        .map_err(|error| format!("failed to run cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed with status {}",
            output.status
        ));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("cargo metadata returned invalid JSON: {error}"))
}

pub(crate) fn verify_workspace_members(
    root: &Path,
    toolchain: &ToolchainPolicy,
) -> Result<(), String> {
    let metadata = cargo_metadata(root, toolchain)?;
    let packages = metadata
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "cargo metadata has no packages array".to_owned())?;
    let mut xtask_count = 0_u8;
    for package in packages {
        let name = package
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "cargo metadata package missing name".to_owned())?;
        let manifest_path = package
            .get("manifest_path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "cargo metadata package missing manifest_path".to_owned())?;
        let manifest = read_toml(Path::new(manifest_path))?;
        if required_bool(required_table(&manifest, "lints")?, "workspace") != Ok(true) {
            return Err(format!(
                "safe workspace member must use [lints] workspace = true: {manifest_path}"
            ));
        }
        if name == "xtask" {
            xtask_count = xtask_count.saturating_add(1);
            let expected = root.join("xtask/Cargo.toml");
            if Path::new(manifest_path) != expected {
                return Err(format!(
                    "xtask must be owned by {}, found {manifest_path}",
                    expected.display()
                ));
            }
        }
    }
    if xtask_count != 1 {
        return Err(format!(
            "workspace must contain exactly one xtask package, found {xtask_count}"
        ));
    }
    Ok(())
}

pub(crate) fn has_benchmark_target(metadata: &serde_json::Value) -> bool {
    metadata
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|package| package.get("targets").and_then(serde_json::Value::as_array))
        .flatten()
        .filter_map(|target| target.get("kind").and_then(serde_json::Value::as_array))
        .flatten()
        .any(|kind| kind.as_str() == Some("bench"))
}

/// Return the `--version` line of the declared-toolchain or ambient `program`.
pub(crate) fn tool_version(
    root: &Path,
    policy: Option<&ToolchainPolicy>,
    program: &str,
) -> Result<String, String> {
    let (origin, mut command) = match policy {
        Some(policy) => ("declared", policy.command(program)),
        None => ("ambient", Command::new(program)),
    };
    command.arg("--version").current_dir(root);
    output_line(&mut command, &format!("{origin} {program} --version"))
}

fn output_line(command: &mut Command, label: &str) -> Result<String, String> {
    let output = command
        .output()
        .map_err(|error| format!("failed to execute {label}: {error}"))?;
    if !output.status.success() {
        return Err(format!("{label} failed with status {}", output.status));
    }
    String::from_utf8(output.stdout)
        .map(|value| value.trim().to_owned())
        .map_err(|error| format!("{label} returned non-UTF8 output: {error}"))
}
