//! Optional verification tooling. The Python adapter owns the versioned output.

use crate::json::Json;
use std::path::Path;
use std::process::{Command, ExitCode, ExitStatus, Stdio};

// Recover the positional operation only when the adapter cannot report it.
// Skip option values even if a path or Git ref happens to name an operation.
fn fallback_command(args: &[String]) -> Json {
    let mut words = args.iter().map(String::as_str);
    while let Some(word) = words.next() {
        match word {
            "--base" | "--base-report" | "--evidence" | "--output" | "--seed" | "--suite"
            | "--timeout" => {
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

fn exit_code(status: ExitStatus) -> Result<ExitCode, String> {
    match status.code() {
        Some(code @ 0..=4) => Ok(ExitCode::from(code as u8)),
        _ => Err(format!("formal helper terminated with {status}")),
    }
}

fn invoke(command: &mut Command, json: bool) -> Result<ExitCode, String> {
    let startup = |error| format!("cannot start python3: {error}");
    if !json {
        return exit_code(command.status().map_err(startup)?);
    }
    // Don't forward a silent interpreter failure as a proof rejection.
    let output = command.stderr(Stdio::inherit()).output().map_err(startup)?;
    let code = exit_code(output.status)?;
    let text =
        std::str::from_utf8(&output.stdout).map_err(|_| "invalid UTF-8 from formal helper")?;
    let record = crate::json::parse(text)
        .map_err(|_| format!("formal helper returned no valid JSON ({})", output.status))?;
    if record.get("status").and_then(Json::as_str).is_none() {
        return Err("formal helper returned no status".into());
    }
    print!("{text}");
    Ok(code)
}

pub fn run(args: &[String]) -> ExitCode {
    let mut command = Command::new("python3");
    command
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("formal.py"))
        .args(args);
    let json = args.iter().any(|s| s == "--json");
    let json_response = json && !args.iter().any(|s| matches!(s.as_str(), "--help" | "-h"));
    let reason = match invoke(&mut command, json_response) {
        Ok(code) => return code,
        Err(error) => error,
    };
    if json {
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
