//! Documentation, distribution, resource and coverage commands.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("delivery.py")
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
            eprintln!("delivery tooling: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_helper_self_tests() {
        let result = Command::new("python3")
            .arg(script())
            .arg("self-test")
            .output()
            .expect("Python 3 is required by the delivery helper");
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
