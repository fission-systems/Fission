//! Developer lifecycle orchestration and bounded CI checks.

use std::path::Path;
use std::process::{Command, ExitCode};

fn command() -> Command {
    let mut command = Command::new("python3");
    command.arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("lifecycle.py"));
    command
}

pub fn run(task: &str, args: &[String]) -> ExitCode {
    match command().arg(task).args(args).status() {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(1),
        ),
        Err(error) => {
            eprintln!("lifecycle tooling: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_ci_checks() {
        let result = command()
            .args(["ci", "check"])
            .output()
            .expect("Python 3 is required by the lifecycle helper");
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
