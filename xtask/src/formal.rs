//! Optional verification tooling. The Python adapter owns the versioned output.

use crate::json::Json;
use std::path::Path;
use std::process::{Command, ExitCode};

// Recover the positional operation only when the adapter cannot report it.
// Skip option values even if a path or Git ref happens to name an operation.
fn fallback_command(args: &[String]) -> Json {
    let mut words = args.iter().map(String::as_str);
    while let Some(word) = words.next() {
        match word {
            "--base" | "--base-report" | "--evidence" | "--output" | "--seed" | "--timeout" => {
                words.next();
            }
            "--json" | "--replay" | "--" => continue,
            option if option.starts_with("--") && option.contains('=') => continue,
            "check" | "prove" | "conformance" | "audit" | "coverage" | "impact" | "report" => {
                return Json::from(word);
            }
            _ => return Json::Null,
        }
    }
    Json::Null
}

pub fn run(args: &[String]) -> ExitCode {
    let result = Command::new("python3")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("formal.py"))
        .args(args)
        .status();
    let reason = match result {
        Ok(status) => match status.code() {
            Some(code @ 0..=4) => return ExitCode::from(code as u8),
            _ => format!("formal helper terminated with {status}"),
        },
        Err(error) => format!("cannot start python3: {error}"),
    };
    if args.iter().any(|s| s == "--json") {
        let record = Json::object()
            .field("schema_version", 1)
            .field("command", fallback_command(args))
            .field("status", "tool_error")
            .field("reason", reason);
        print!("{}", record.render());
    } else {
        eprintln!("{reason}");
    }
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    #[test]
    fn formal_interface_contract() {
        let output = Command::new("python3")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["-m", "unittest", "test_formal"])
            .output()
            .expect("Python 3 is required by the formal helper");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
