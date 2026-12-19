//! Workspace inventory and architecture-policy tooling.

use std::path::Path;
use std::process::{Command, ExitCode};

fn script() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("workspace.py")
}

pub fn run(command: &str, args: &[String]) -> ExitCode {
    // Use the source checkout of this xtask, not the caller's current directory.
    // The stdlib-only Python helper uses Cargo's authoritative metadata and
    // existing Python audit scripts; xtask keeps its dependency-free build.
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
            eprintln!("workspace inspection: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_helper_self_tests() {
        let output = Command::new("python3")
            .arg(script())
            .arg("self-test")
            .output()
            .expect("Python 3 is required by the workspace helper");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
