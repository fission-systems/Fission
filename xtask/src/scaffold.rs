//! `cargo xtask new <adr|proposal|crate>` and `cargo xtask install-hooks`.
//!
//! The text editing (table rows, workspace members, templates) lives in
//! `xtask/scaffold.py`, which uses only the Python standard library, like the other
//! helpers next to it; this module runs it from the source checkout of this xtask and
//! passes its exit status through.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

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
