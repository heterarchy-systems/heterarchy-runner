//! Shell mocks standing in for the `codex`, `agy` and `claude` CLIs.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::TestResult;

pub const CODEX_OK: &str = r#"#!/bin/sh
printf '{"type":"thread.started","thread_id":"t-ok"}\n'
printf '{"type":"item.completed","item":{"type":"agent_message","text":"codex-ok"}}\n'
printf '{"type":"turn.completed"}\n'
"#;

pub const AGY_OK: &str = r#"#!/bin/sh
printf '{"event":"init","conversation_id":"conv-ok","init":{"model":"gemini-4-hydrogen"}}\n'
printf '{"event":"result","conversation_id":"conv-ok","result":{"status":"SUCCESS","response":"agy-ok"}}\n'
"#;

/// Echoes its argv and bridge token into the reply so tests can inspect the mount.
pub const CODEX_ECHO_ARGV: &str = r#"#!/bin/sh
argv_safe=$(printf '%s' "$*" | tr '"' "'")
printf '{"type":"item.completed","item":{"type":"agent_message","text":"tok=%s argv=%s"}}\n' "${HETERARCHY_MCP_BRIDGE_TOKEN:-missing}" "$argv_safe"
printf '{"type":"turn.completed"}\n'
"#;

/// Serves one warm turn per stdin line and reports pid, turn number and `--resume` id.
pub const AGY_WARM: &str = r#"#!/bin/sh
RESUME=""
while [ $# -gt 0 ]; do
  case "$1" in
    --resume) shift; RESUME="$1" ;;
  esac
  shift
done
TURN=0
while IFS= read -r line; do
  TURN=$((TURN + 1))
  case "$line" in
    *HANG_TURN*)
      printf '{"event":"step_update","conversation_id":"conv-warm-1","step_update":{"step_type":"thinking","thought":"waiting"}}\n'
      sleep 60
      ;;
  esac
  printf '{"event":"init","conversation_id":"conv-warm-1","init":{"model":"gemini-4-hydrogen"}}\n'
  printf '{"event":"result","conversation_id":"conv-warm-1","result":{"status":"SUCCESS","response":"agy-pid=%s-turn=%s-resume=%s"}}\n' "$$" "$TURN" "$RESUME"
done
"#;

/// Run `command` right after the shebang of `script`.
pub fn with_prelude(script: &str, command: &str) -> String {
    script.replacen('\n', &format!("\n{command}\n"), 1)
}

pub fn write_executable(dir: &Path, name: &str, body: &str) -> TestResult<PathBuf> {
    let path = dir.join(name);
    fs::write(&path, body)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    Ok(path)
}

/// CLI mocks that only answer the version and login probes.
pub struct ProbeMocks {
    pub codex: PathBuf,
    pub agy: PathBuf,
    pub claude: PathBuf,
}

impl ProbeMocks {
    pub fn write(dir: &Path) -> TestResult<Self> {
        Ok(Self {
            codex: write_executable(
                dir,
                "mock-codex",
                r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 1.2.3"; exit 0; fi
if [ "$1" = "login" ] && [ "$2" = "status" ]; then echo "Logged in (Pro)"; exit 0; fi
exit 1
"#,
            )?,
            agy: write_executable(dir, "mock-agy", "#!/bin/sh\nexit 0\n")?,
            claude: write_executable(
                dir,
                "mock-claude",
                r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.1.333 (Claude Code)"; exit 0; fi
if [ "$1" = "auth" ] && [ "$2" = "status" ] && [ "$3" = "--json" ]; then
  echo '{"loggedIn":true,"authMethod":"claude.ai","subscriptionType":"max","planTier":"max_20x"}'
  exit 0
fi
exit 1
"#,
            )?,
        })
    }
}
