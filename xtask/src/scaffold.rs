//! `cargo xtask new <adr|proposal|crate>` and `cargo xtask install-hooks`.
//!
//! The text editing (table rows, workspace members, templates) lives in
//! `xtask/scaffold.py`, which uses only the Python standard library, like the other
//! helpers next to it; this module runs it from the source checkout of this xtask and
//! passes its exit status through.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Shown by `cargo xtask help new` and `help install-hooks`; printing it runs nothing.
pub const HELP: &str = r#"new / install-hooks:
  new adr SLUG [--title T] [--status Proposed|Accepted|Deprecated] [--date YYYY-MM-DD]
  new proposal SLUG [--title T] [--decompiler] [--date YYYY-MM-DD]
  new crate fission-NAME --description TEXT [--no-catalog]
  install-hooks [--uninstall] [--force]

`new adr` takes the next ADR number and adds its row to docs/adr/README.md; `new
proposal` writes docs/proposals/<date>-<slug>.md; `new crate` writes a crate that
already follows ADR 0029 and adds it to the root Cargo.toml, docs/PROJECT_MAP.md,
Cargo.lock (offline) and docs/WORKSPACE_CATALOG.md, then runs the layout and drift
checks on it. Nothing is overwritten and a bad request writes nothing.

`install-hooks` writes a pre-push hook (scripts/check/doc_drift.py, then
`preflight --fast`). It never replaces a hook it did not write without --force;
`git push --no-verify` or FISSION_SKIP_HOOKS=1 skips it. See xtask/scaffold.py."#;

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scaffold.py")
}

pub fn run(command: &str, args: &[String]) -> ExitCode {
    match Command::new("python3")
        .arg(script())
        .arg(command)
        .args(args)
        .status()
    {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(1),
        ),
        Err(error) => {
            eprintln!("scaffold: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaffold_helper_self_tests() {
        let output = Command::new("python3")
            .arg(script())
            .arg("self-test")
            .output()
            .expect("Python 3 is required by the scaffold helper");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
