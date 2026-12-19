//! Offline qualification and evidence commands.

use std::path::Path;
use std::process::{Command, ExitCode};

fn command() -> Command {
    let mut command = Command::new("python3");
    command.arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("qualification.py"));
    command
}

pub fn run(name: &str, args: &[String]) -> ExitCode {
    match command().arg(name).args(args).status() {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(3),
        ),
        Err(error) => {
            eprintln!("qualification: {error}");
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualification_helper_self_tests() {
        let result = command()
            .arg("self-test")
            .output()
            .expect("Python 3 is required by the qualification helper");
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
