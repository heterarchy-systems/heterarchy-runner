//! Repository gates behind `make <target>`.

mod harness;
mod toml_file;
mod workspace;

use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use harness::{HarnessPolicy, harness_root, require_file, verify_bundle};
use workspace::{
    ToolchainPolicy, cargo_metadata, has_benchmark_target, tool_version, verify_cargo_baseline,
    verify_workspace_members, workspace_root,
};

const CHECK_ARGS: &[&str] = &["check", "--locked", "--workspace", "--all-targets"];
// Test targets turn on dev-dependency features such as `test-support`; only this run compiles what ships.
const PRODUCTION_CHECK_ARGS: &[&str] = &["check", "--locked", "--workspace"];
const CLIPPY_ARGS: &[&str] = &["clippy", "--locked", "--workspace", "--all-targets"];
const TEST_ARGS: &[&str] = &["test", "--locked", "--workspace", "--all-targets"];
const DOC_TEST_ARGS: &[&str] = &["test", "--locked", "--workspace", "--doc"];

type Gate = fn() -> Result<(), String>;

fn parse_command<I, S>(args: I) -> Result<Gate, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut args = args.into_iter();
    let command = args.next().map_or_else(
        || "help".to_owned(),
        |value| value.as_ref().to_string_lossy().into_owned(),
    );
    if let Some(extra) = args.next() {
        return Err(format!(
            "unexpected argument after {command:?}: {}",
            extra.as_ref().to_string_lossy()
        ));
    }
    Ok(match command.as_str() {
        "rules" => rules,
        "fmt" => fmt,
        "check" => check,
        "clippy" => clippy,
        "test" => test,
        "ci" => ci,
        "deps" => deps,
        "doctor" => doctor,
        "extended" => extended,
        "perf" => perf,
        "help" | "-h" | "--help" => || {
            println!("cargo xtask <rules|fmt|check|clippy|test|ci|deps|doctor|extended|perf>");
            Ok(())
        },
        other => return Err(format!("unknown xtask command: {other}")),
    })
}

fn main() {
    if let Err(error) = parse_command(std::env::args_os().skip(1)).and_then(|gate| gate()) {
        eprintln!("xtask: {error}");
        std::process::exit(1);
    }
}

fn rules() -> Result<(), String> {
    let root = workspace_root()?;
    let harness = harness_root(&root);
    let toolchain = ToolchainPolicy::load(&root)?;
    let policy = HarnessPolicy::load(&root)?;

    require_file(&root.join("AGENTS.md"))?;
    if harness.is_dir() {
        verify_bundle(&harness)?;
    } else {
        println!(
            "harness bundle not materialized; verifying tracked gates only (workspace MSRV {})",
            policy.workspace_msrv
        );
    }
    for program in ["rustc", "cargo"] {
        tool_version(&root, Some(&toolchain), program)?;
    }
    verify_cargo_baseline(&root, &policy.workspace_msrv)?;
    verify_workspace_members(&root, &toolchain)?;
    println!("xtask rules: PASS");
    Ok(())
}

fn cargo_command(root: &Path) -> Result<Command, String> {
    ToolchainPolicy::load(root)?.cargo_family_command("cargo")
}

fn status(command: &mut Command, label: &str) -> Result<(), String> {
    let exit = command
        .status()
        .map_err(|error| format!("failed to execute {label}: {error}"))?;
    if exit.success() {
        Ok(())
    } else {
        Err(format!("{label} failed with status {exit}"))
    }
}

fn fmt() -> Result<(), String> {
    let root = workspace_root()?;
    let mut command = ToolchainPolicy::load(&root)?.cargo_family_command("cargo-fmt")?;
    command
        .args(["fmt", "--all", "--", "--check"])
        .current_dir(&root);
    status(&mut command, "cargo fmt")
}

fn check() -> Result<(), String> {
    let root = workspace_root()?;
    let mut command = cargo_command(&root)?;
    command.args(CHECK_ARGS).current_dir(&root);
    status(&mut command, "cargo check")?;

    let mut command = cargo_command(&root)?;
    command.args(PRODUCTION_CHECK_ARGS).current_dir(&root);
    status(&mut command, "cargo check (production features)")?;
    clippy()
}

fn clippy() -> Result<(), String> {
    let root = workspace_root()?;
    let mut command = ToolchainPolicy::load(&root)?.cargo_family_command("cargo-clippy")?;
    command.args(CLIPPY_ARGS).current_dir(&root);
    status(&mut command, "cargo clippy")
}

fn test() -> Result<(), String> {
    let root = workspace_root()?;
    let mut command = cargo_command(&root)?;
    command.args(TEST_ARGS).current_dir(&root);
    status(&mut command, "cargo test --all-targets")?;

    let mut command = cargo_command(&root)?;
    command.args(DOC_TEST_ARGS).current_dir(&root);
    status(&mut command, "cargo test --doc")
}

fn ci() -> Result<(), String> {
    rules()?;
    fmt()?;
    check()?;
    test()
}

fn deps() -> Result<(), String> {
    let root = workspace_root()?;
    require_file(&root.join("deny.toml"))?;
    let mut command = cargo_command(&root)?;
    command.args(["deny", "check"]).current_dir(&root);
    status(&mut command, "cargo deny check")
}

fn doctor() -> Result<(), String> {
    let root = workspace_root()?;
    let policy = ToolchainPolicy::load(&root)?;
    println!("workspace: {}", root.display());
    println!("declared toolchain: {}", policy.channel);
    for program in ["rustc", "cargo"] {
        let ambient = tool_version(&root, None, program)?;
        let declared = tool_version(&root, Some(&policy), program)?;
        println!("ambient {program}: {ambient}");
        println!("declared {program}: {declared}");
        if declared != ambient {
            println!(
                "WARNING: ambient {program} differs; xtask child commands use the declared toolchain"
            );
        }
    }
    rules()
}

fn extended() -> Result<(), String> {
    ci()?;
    let root = workspace_root()?;
    if HarnessPolicy::load(&root)?.supply_chain {
        deps()?;
    }
    let mut command = cargo_command(&root)?;
    command
        .args([
            "--config",
            "build.rustdocflags=[\"-D\",\"warnings\"]",
            "doc",
            "--locked",
            "--workspace",
            "--no-deps",
        ])
        .current_dir(&root);
    status(&mut command, "cargo doc")
}

fn perf() -> Result<(), String> {
    let root = workspace_root()?;
    let policy = ToolchainPolicy::load(&root)?;
    let metadata = cargo_metadata(&root, &policy)?;
    if !has_benchmark_target(&metadata) {
        return Err(
            "perf is not configured: Cargo metadata declares no benchmark target".to_owned(),
        );
    }
    let mut command = policy.command("cargo");
    command
        .args(["bench", "--locked", "--workspace"])
        .current_dir(&root);
    status(&mut command, "cargo bench")
}

#[cfg(test)]
mod tests {
    use super::parse_command;

    #[test]
    fn strict_command_parser_rejects_unknown_and_extra_arguments() {
        assert!(parse_command(std::iter::empty::<&str>()).is_ok());
        assert!(parse_command(["check"]).is_ok());
        assert!(parse_command(["chekc"]).is_err());
        assert!(parse_command(["check", "extra"]).is_err());
    }
}
