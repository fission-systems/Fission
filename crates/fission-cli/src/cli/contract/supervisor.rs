//! Contract-mode supervisor: re-executes the CLI, captures its output, and
//! writes the `--contract v1` envelope and exit code.

use super::errors::{self, MEMBER_SELECTION_FAILED};
use super::{CHILD_ENV, CONTRACT_ID, ERROR_RECORD_PREFIX, RECORD_NONCE_ENV, WARNING_RECORD_PREFIX};
use crate::cli::build_identity::build_identity;
use fission_core::resource_manifest::BuildIdentity;
use serde_json::{Map, Value, json};
use std::ffi::OsString;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const EXCERPT_CHARS: usize = 600;

/// True inside the re-executed child of a contract-mode run.
pub fn is_child() -> bool {
    std::env::var_os(CHILD_ENV).is_some()
}

/// A fresh per-child secret for the stderr record prefix.
///
/// std's `RandomState` keys SipHash from the operating system's random source
/// (once per thread, then varied per instance), and SipHash is a keyed PRF: its
/// outputs cannot be predicted without the 128-bit key. The text a child prints
/// comes from an input fixed before the key exists, so it cannot contain the
/// nonce except by chance. This avoids a direct dependency on a CSPRNG crate
/// (AGENTS.md: zero new production dependencies) and cannot fail.
pub(crate) fn new_record_nonce() -> String {
    use std::fmt::Write as _;
    use std::hash::BuildHasher as _;

    let keyed = std::collections::hash_map::RandomState::new();
    let mut nonce = String::with_capacity(64);
    for word in 0u8..4 {
        let _ = write!(nonce, "{:016x}", keyed.hash_one(word));
    }
    nonce
}

fn record_prefix(prefix: &str) -> Option<String> {
    let nonce = std::env::var(RECORD_NONCE_ENV).ok()?;
    Some(format!("{prefix}{nonce} "))
}

/// In the child, report a fatal error as one machine-readable stderr line the
/// supervisor turns into the envelope's `error` object.
pub fn emit_child_error(error: &anyhow::Error) {
    let record = json!({
        "code": errors::classify_error(error),
        "message": format!("{error:#}"),
    });
    if let Some(prefix) = record_prefix(ERROR_RECORD_PREFIX) {
        eprintln!("{prefix}{record}");
    } else {
        eprintln!("{error:#}");
    }
}

/// In the child, report a warning as one machine-readable stderr line the
/// supervisor moves into the envelope's `warnings`. Outside contract mode it
/// writes nothing: the caller prints its own `warning:` line for people.
///
/// This is how a command whose `data` is an array (`decomp` rows) reaches
/// `warnings` without a new field in `data`.
pub(crate) fn emit_child_warning(code: &str, message: &str) {
    if !is_child() {
        return;
    }
    let Some(prefix) = record_prefix(WARNING_RECORD_PREFIX) else {
        return;
    };
    let record = json!({ "code": code, "message": message });
    eprintln!("{prefix}{record}");
}

struct Request {
    /// Arguments for the child, without the program name and without the
    /// supervisor-only flags.
    child_args: Vec<OsString>,
    fail_on_partial: bool,
}

enum Parsed {
    NotRequested,
    Request(Request),
    Invalid(String),
}

/// Strip `--contract <v>`, `--contract=<v>` and `--fail-on-partial`; honour
/// `FISSION_CONTRACT` when the flag is absent.
fn parse_request(args: &[OsString], env_contract: Option<String>) -> Parsed {
    let mut child_args = Vec::new();
    let mut contract = env_contract;
    let mut fail_on_partial = false;
    let mut flag_seen = false;
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--contract") => {
                flag_seen = true;
                match iter.next().and_then(|value| value.to_str()) {
                    Some(value) => contract = Some(value.to_string()),
                    None => return Parsed::Invalid("--contract needs a value".to_string()),
                }
            }
            Some(text) if text.starts_with("--contract=") => {
                flag_seen = true;
                contract = Some(text["--contract=".len()..].to_string());
            }
            Some("--fail-on-partial") => fail_on_partial = true,
            _ => child_args.push(arg.clone()),
        }
    }
    let _ = flag_seen;
    match contract.as_deref() {
        None => Parsed::NotRequested,
        Some("v1") => Parsed::Request(Request {
            child_args,
            fail_on_partial,
        }),
        Some(other) => Parsed::Invalid(format!(
            "unsupported contract version {other:?}; only \"v1\" exists"
        )),
    }
}

pub(crate) fn command_name_from_strs<'a>(args: impl IntoIterator<Item = &'a str>) -> String {
    args.into_iter()
        .find(|arg| crate::cli::args::CANONICAL_SUBCOMMANDS.contains(arg))
        .unwrap_or("unknown")
        .to_string()
}

fn command_name(child_args: &[OsString]) -> String {
    command_name_from_strs(child_args.iter().filter_map(|arg| arg.to_str()))
}

/// Help anywhere, or the program version. `--version` names the program's
/// version only before the subcommand: after it, it belongs to that command
/// and must run under the supervisor.
fn wants_help(child_args: &[OsString]) -> bool {
    let mut before_command = true;
    child_args.iter().filter_map(|arg| arg.to_str()).any(|arg| {
        if crate::cli::args::CANONICAL_SUBCOMMANDS.contains(&arg) {
            before_command = false;
        }
        matches!(arg, "--help" | "-h" | "help")
            || (before_command && matches!(arg, "--version" | "-V"))
    })
}

fn has_json_flag(child_args: &[OsString]) -> bool {
    child_args
        .iter()
        .filter_map(|arg| arg.to_str())
        .any(|arg| arg == "--json" || arg == "-j")
}

fn always_emits_json(command: &str) -> bool {
    command == "schema"
}

/// Run the supervisor when contract mode is requested. `None` means "not
/// requested": the caller continues with the normal CLI.
pub fn maybe_supervise() -> Option<i32> {
    if is_child() {
        return None;
    }
    let args: Vec<OsString> = std::env::args_os().collect();
    let env_contract = std::env::var("FISSION_CONTRACT")
        .ok()
        .filter(|value| !value.is_empty());
    let start = Instant::now();
    match parse_request(&args, env_contract) {
        Parsed::NotRequested => None,
        Parsed::Invalid(message) => Some(fail(
            "unknown",
            "usage_error",
            &message,
            Value::Null,
            None,
            start,
        )),
        // `mcp` speaks JSON-RPC on stdout for as long as the client stays
        // connected; wrapping it in one envelope would end the session. It
        // sets the contract on each call it makes instead.
        Parsed::Request(request) if command_name(&request.child_args) == "mcp" => None,
        // `--help` / `--version` pass straight through; let the main CLI handle
        // them in-process instead of re-executing the binary.
        Parsed::Request(request) if wants_help(&request.child_args) => None,
        Parsed::Request(request) => Some(supervise(request, start)),
    }
}

fn supervise(request: Request, start: Instant) -> i32 {
    let command = command_name(&request.child_args);

    if !always_emits_json(&command) && !has_json_flag(&request.child_args) {
        return fail(
            &command,
            "json_required",
            "--contract v1 needs the command's own --json flag",
            Value::Null,
            None,
            start,
        );
    }

    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            return fail(
                &command,
                "internal_panic",
                &format!("cannot locate the fission_cli executable: {error}"),
                Value::Null,
                None,
                start,
            );
        }
    };
    let record_nonce = new_record_nonce();
    let output = match Command::new(exe)
        .args(&request.child_args)
        .env(CHILD_ENV, "1")
        .env(RECORD_NONCE_ENV, &record_nonce)
        .stdin(Stdio::inherit())
        .output()
    {
        Ok(output) => output,
        Err(error) => {
            return fail(
                &command,
                "internal_panic",
                &format!("cannot start the fission_cli child process: {error}"),
                Value::Null,
                None,
                start,
            );
        }
    };

    let stderr_text = String::from_utf8_lossy(&output.stderr);
    let stdout_text = if output.status.success() {
        String::from_utf8_lossy(&output.stdout)
    } else {
        std::borrow::Cow::Borrowed("")
    };
    let (map, code) = build_child_envelope(
        &command,
        output.status.code(),
        &output.status.to_string(),
        &stdout_text,
        &stderr_text,
        &record_nonce,
        request.fail_on_partial,
        start.elapsed(),
    );
    print_envelope(map);
    code
}

/// Build the `--contract v1` envelope and exit code from a completed child
/// process's streams, forwarding any non-record stderr text. Shared by the
/// CLI supervisor and `fission_cli mcp` (which supervises its child directly
/// to avoid spawning a second wrapper process per tool call).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_child_envelope(
    command: &str,
    child_exit: Option<i32>,
    status_text: &str,
    stdout_text: &str,
    stderr_text: &str,
    record_nonce: &str,
    fail_on_partial: bool,
    elapsed: Duration,
) -> (Map<String, Value>, i32) {
    let (record, child_warnings, human_stderr) = split_stderr(stderr_text, record_nonce);
    if !human_stderr.is_empty() {
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(human_stderr.as_bytes());
    }
    if child_exit == Some(0) {
        return match parse_stdout(stdout_text) {
            Ok(data) => {
                build_success_envelope(command, data, child_warnings, fail_on_partial, elapsed)
            }
            Err(message) => {
                let map = base_with_elapsed(command, false, elapsed);
                build_error_envelope(
                    map,
                    "output_not_json",
                    &message,
                    json!({ "stdout_excerpt": excerpt_head(stdout_text) }),
                    child_exit,
                )
            }
        };
    }
    let (code, message) = child_failure(child_exit, status_text, record, human_stderr.trim());
    let mut map = base_with_elapsed(command, false, elapsed);
    map.insert("warnings".into(), Value::Array(child_warnings));
    build_error_envelope(map, code, &message, Value::Null, child_exit)
}

/// Separate the child's machine-readable error line and warning lines from
/// ordinary stderr. A warning line that does not parse as `{code, message}`
/// stays in the human text rather than vanishing.
fn split_stderr(text: &str, nonce: &str) -> (Option<(&'static str, String)>, Vec<Value>, String) {
    let error_prefix = format!("{ERROR_RECORD_PREFIX}{nonce} ");
    let warning_prefix = format!("{WARNING_RECORD_PREFIX}{nonce} ");
    let mut record = None;
    let mut warnings = Vec::new();
    let mut human = String::new();
    for line in text.lines() {
        if let Some(json_text) = line.strip_prefix(&warning_prefix) {
            let parsed = serde_json::from_str::<Value>(json_text)
                .ok()
                .and_then(|value| {
                    let code = value.get("code").and_then(Value::as_str)?;
                    let message = value.get("message").and_then(Value::as_str)?;
                    Some(json!({ "code": code, "message": message }))
                });
            if let Some(warning) = parsed {
                warnings.push(warning);
                continue;
            }
        }
        if let Some(json_text) = line.strip_prefix(&error_prefix) {
            if let Ok(value) = serde_json::from_str::<Value>(json_text) {
                let code = value
                    .get("code")
                    .and_then(Value::as_str)
                    .and_then(errors::lookup)
                    .map_or("unclassified", |info| info.code);
                let message = value
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                record = Some((code, message));
                continue;
            }
        }
        human.push_str(line);
        human.push('\n');
    }
    (record, warnings, human)
}

fn child_failure(
    child_exit: Option<i32>,
    status: &str,
    record: Option<(&'static str, String)>,
    human_stderr: &str,
) -> (&'static str, String) {
    match record {
        Some((code, message)) => (code, message),
        None if child_exit == Some(2) => ("usage_error", excerpt_tail(human_stderr)),
        None if child_exit.is_none() || child_exit == Some(101) => (
            "internal_panic",
            format!(
                "terminated abnormally ({status}): {}",
                excerpt_tail(human_stderr)
            ),
        ),
        None => ("unclassified", excerpt_tail(human_stderr)),
    }
}

/// Whole-document JSON first; otherwise accept newline-delimited JSON.
fn parse_stdout(text: &str) -> Result<Value, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("the command wrote nothing to stdout".to_string());
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        return Ok(value);
    }
    let rows: Result<Vec<Value>, _> = trimmed
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(serde_json::from_str::<Value>)
        .collect();
    match rows {
        Ok(rows) => Ok(Value::Array(rows)),
        Err(error) => Err(format!("stdout is not JSON: {error}")),
    }
}

/// `(total, failed)` when `data` is a list of rows that report per-item `error`.
fn batch_counts(data: &Value) -> Option<(usize, usize)> {
    let rows = data.as_array()?;
    let reports_errors = rows
        .iter()
        .any(|row| row.as_object().is_some_and(|map| map.contains_key("error")));
    if !reports_errors {
        return None;
    }
    let failed = rows
        .iter()
        .filter(|row| match row.get("error") {
            None | Some(Value::Null) => false,
            Some(Value::String(text)) => !text.is_empty(),
            Some(_) => true,
        })
        .count();
    Some((rows.len(), failed))
}

/// `decomp-dir` rows fail by status: a `partial` row may carry an `error` and
/// still have output.
fn file_counts(rows: &Value) -> Option<(usize, usize)> {
    let rows = rows.as_array()?;
    let failed = rows
        .iter()
        .filter(|row| matches!(row["status"].as_str(), Some("failed" | "crashed")))
        .count();
    Some((rows.len(), failed))
}

/// Warnings a command put in its own output (`data.warnings`, each
/// `{code, message}`), for the envelope's `warnings`. A reader that checks
/// only the envelope still learns that a verdict may be wrong.
fn data_warnings(data: &Value) -> Vec<Value> {
    let Some(items) = data.get("warnings").and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let code = item.get("code").and_then(Value::as_str)?;
            let message = item.get("message").and_then(Value::as_str)?;
            Some(json!({ "code": code, "message": message }))
        })
        .collect()
}

/// One `lift_incomplete` warning for each function whose lift left
/// instructions out (`incomplete_lift`), wherever the command puts its function
/// rows: a list, a list under `functions`, or the data object itself. A reader
/// that checks only the envelope still learns that a body is partial.
fn incomplete_lift_warnings(data: &Value) -> Vec<Value> {
    let rows = match data {
        Value::Array(rows) => rows.as_slice(),
        _ => match data.get("functions").and_then(Value::as_array) {
            Some(rows) => rows.as_slice(),
            None => std::slice::from_ref(data),
        },
    };
    rows.iter()
        .filter_map(|row| {
            let incomplete = row.get("incomplete_lift")?;
            let detail = incomplete
                .as_str()
                .or_else(|| incomplete.get("message").and_then(Value::as_str))?;
            let message = match row.get("address").and_then(Value::as_str) {
                Some(address) => format!("{address}: incomplete function: {detail}"),
                None => format!("incomplete function: {detail}"),
            };
            Some(json!({ "code": "lift_incomplete", "message": message }))
        })
        .collect()
}

fn build_success_envelope(
    command: &str,
    data: Value,
    child_warnings: Vec<Value>,
    fail_on_partial: bool,
    elapsed: Duration,
) -> (Map<String, Value>, i32) {
    // Skill installation is a side-effecting batch nested in an object.
    // A failed write must not become a successful partial install by default.
    let counts = match command {
        "skill" => batch_counts(&data["targets"]),
        "decomp-dir" => file_counts(&data["results"]),
        _ => batch_counts(&data),
    };
    let partial_files = command == "decomp-dir"
        && data["results"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["status"] == "partial"));
    let mut map = base_with_elapsed(command, true, elapsed);
    let mut warnings = child_warnings;
    warnings.extend(data_warnings(&data));
    let partial_lifts = incomplete_lift_warnings(&data);
    let partly_lifted = !partial_lifts.is_empty();
    warnings.extend(partial_lifts);
    map.insert("warnings".into(), Value::Array(warnings));
    map.insert("schema_version".into(), json!(1));
    let mut outcome = None;
    if let Some((total, failed)) = counts {
        map.insert(
            "summary".into(),
            json!({ "total": total, "succeeded": total - failed, "failed": failed }),
        );
        if total > 0 && failed == total {
            outcome = Some(("all_items_failed", "every requested item failed"));
        } else if failed > 0 && (fail_on_partial || command == "skill") {
            outcome = Some(("partial_failure", "some requested items failed"));
        }
    }
    if outcome.is_none() && partial_files && fail_on_partial {
        outcome = Some((
            "partial_failure",
            "some binaries were only partly decompiled",
        ));
    }
    if outcome.is_none() && partly_lifted && fail_on_partial {
        outcome = Some(("partial_failure", "some functions were only partly lifted"));
    }
    // `model`, and `info` on a model file, say how much of it was analyzed.
    let partly_analyzed =
        matches!(command, "model" | "info") && data["coverage"]["state"] == "incomplete";
    if outcome.is_none() && partly_analyzed && fail_on_partial {
        outcome = Some(("partial_failure", "the model file was only partly analyzed"));
    }
    if let Some((code, message)) = outcome {
        map.insert("ok".into(), json!(false));
        map.insert("data".into(), data);
        return build_error_envelope(map, code, message, Value::Null, None);
    }
    map.insert("data".into(), data);
    (map, 0)
}

fn fail(
    command: &str,
    code: &str,
    message: &str,
    context: Value,
    child_exit: Option<i32>,
    start: Instant,
) -> i32 {
    let map = base_with_elapsed(command, false, start.elapsed());
    let (map, exit) = build_error_envelope(map, code, message, context, child_exit);
    print_envelope(map);
    exit
}

fn build_error_envelope(
    mut map: Map<String, Value>,
    code: &str,
    message: &str,
    mut context: Value,
    child_exit: Option<i32>,
) -> (Map<String, Value>, i32) {
    let info = errors::lookup(code).unwrap_or_else(|| {
        errors::lookup("unclassified").expect("registry contains `unclassified`")
    });
    if let Some(exit) = child_exit {
        if !context.is_object() {
            context = json!({});
        }
        context["child_exit"] = json!(exit);
    }
    let mut error = json!({
        "code": info.code,
        "kind": info.kind.as_str(),
        "message": message,
        "retryable": info.retryable,
    });
    if let Some(hint) = hint_for(info.code, message) {
        error["hint"] = json!(hint);
    }
    if !context.is_null() {
        error["context"] = context;
    }
    map.insert("error".into(), error);
    (map, info.kind.exit_code())
}

fn hint_for(code: &str, message: &str) -> Option<&'static str> {
    match code {
        "usage_error" => Some("Run the command with --help for its arguments."),
        "json_required" => Some("Add --json to the command."),
        "input_not_found" => {
            Some("Check the path; relative paths resolve against the current directory.")
        }
        "resource_root_missing" => Some("Set --resource-root or FISSION_RESOURCE_ROOT."),
        "function_timeout" => Some("Retry with a larger --timeout-ms."),
        "input_unsupported_format" => Some(
            "The file is not a loadable executable; use --language for raw images, or unpack/extract it first.",
        ),
        "input_is_model" if message.starts_with(MEMBER_SELECTION_FAILED) => Some(
            "Extract the member, then run `model` on the extracted file; a model file inside an archive or a compressed file is not read where it is.",
        ),
        "input_is_model" => Some(
            "Inspect it with `model <file>`, or summarize it with `info <file>`; a model file has no code to decompile.",
        ),
        "input_not_a_model" => Some(
            "`model` takes a GGUF, safetensors, pickle, PyTorch or ONNX file, or an archive one comes in; for a program use `info`.",
        ),
        "function_not_found" => Some("List the names and addresses with `list <binary> --json`."),
        "function_ambiguous" => Some("Pick one address and pass it with --addr."),
        "quality_budget_exceeded" => Some(
            "The guest used libc or syscalls the emulator does not model; rerun without the budget flags to see the output.",
        ),
        _ => None,
    }
}

fn base_with_elapsed(command: &str, ok: bool, elapsed: Duration) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("contract".into(), json!(CONTRACT_ID));
    map.insert("command".into(), json!(command));
    map.insert("ok".into(), json!(ok));
    map.insert("warnings".into(), json!([]));
    map.insert("tool".into(), tool_json(&build_identity()));
    map.insert(
        "elapsed_ms".into(),
        json!(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)),
    );
    map
}

/// The envelope's `tool` object. `commit` is the commit the release workflow
/// built from (the same value `--version` prints), or `null` for any other
/// build.
fn tool_json(identity: &BuildIdentity) -> Value {
    json!({
        "name": "fission_cli",
        "version": identity.version,
        "commit": identity.sha,
    })
}

/// Write the envelope; a reader that closed the pipe is not an error, and the
/// exit code the caller returns is unaffected.
fn print_envelope(map: Map<String, Value>) {
    let text = Value::Object(map).to_string();
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "{text}");
    let _ = stdout.flush();
}

fn excerpt_head(text: &str) -> String {
    text.chars().take(EXCERPT_CHARS).collect()
}

fn excerpt_tail(text: &str) -> String {
    let count = text.chars().count();
    if count <= EXCERPT_CHARS {
        text.to_string()
    } else {
        text.chars().skip(count - EXCERPT_CHARS).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each child gets its own 256-bit hex nonce; two in one process differ.
    #[test]
    fn record_nonces_are_long_hex_and_fresh() {
        let a = new_record_nonce();
        let b = new_record_nonce();
        for nonce in [&a, &b] {
            assert_eq!(nonce.len(), 64, "{nonce}");
            assert!(nonce.bytes().all(|c| c.is_ascii_hexdigit()), "{nonce}");
        }
        assert_ne!(a, b);
    }

    /// A release build's commit reaches `tool.commit`, so a caller can tell
    /// which build answered from the JSON alone (#1208).
    #[test]
    fn tool_commit_is_the_build_identity_sha() {
        let release = BuildIdentity::new("1.2.3", Some("v1.2.3"), Some("0123abcd"));
        assert_eq!(
            tool_json(&release),
            json!({"name": "fission_cli", "version": "1.2.3", "commit": "0123abcd"})
        );
        let local = BuildIdentity::new("1.2.3", None, None);
        assert_eq!(tool_json(&local)["commit"], Value::Null);
    }

    /// The envelope reports this binary's own identity, the one `--version`
    /// prints.
    #[test]
    fn envelope_tool_matches_this_binary() {
        let envelope = base_with_elapsed("info", true, Duration::ZERO);
        let identity = build_identity();
        assert_eq!(envelope["tool"]["version"], json!(identity.version));
        assert_eq!(envelope["tool"]["commit"], json!(identity.sha));
    }

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn contract_flag_is_stripped_before_the_child_sees_it() {
        let parsed = parse_request(
            &os(&["fission_cli", "--contract", "v1", "list", "a.exe", "--json"]),
            None,
        );
        let Parsed::Request(request) = parsed else {
            panic!("expected a request")
        };
        assert_eq!(request.child_args, os(&["list", "a.exe", "--json"]));
        assert!(!request.fail_on_partial);
    }

    #[test]
    fn equals_form_and_fail_on_partial_are_handled() {
        let parsed = parse_request(
            &os(&[
                "fission_cli",
                "decomp",
                "--contract=v1",
                "--fail-on-partial",
                "a",
            ]),
            None,
        );
        let Parsed::Request(request) = parsed else {
            panic!("expected a request")
        };
        assert_eq!(request.child_args, os(&["decomp", "a"]));
        assert!(request.fail_on_partial);
    }

    #[test]
    fn environment_alone_requests_the_contract() {
        let parsed = parse_request(&os(&["fission_cli", "list", "a"]), Some("v1".into()));
        assert!(matches!(parsed, Parsed::Request(_)));
        let parsed = parse_request(&os(&["fission_cli", "list", "a"]), None);
        assert!(matches!(parsed, Parsed::NotRequested));
    }

    #[test]
    fn unknown_contract_version_is_invalid() {
        let parsed = parse_request(&os(&["fission_cli", "--contract", "v9"]), None);
        assert!(matches!(parsed, Parsed::Invalid(_)));
    }

    #[test]
    fn stderr_error_record_is_separated_from_human_text() {
        let nonce = "test-nonce";
        let text = format!(
            "[fission] note\n{ERROR_RECORD_PREFIX}{nonce} {{\"code\":\"input_not_found\",\"message\":\"gone\"}}\n"
        );
        let (record, warnings, human) = split_stderr(&text, nonce);
        assert_eq!(record, Some(("input_not_found", "gone".to_string())));
        assert!(warnings.is_empty());
        assert_eq!(human, "[fission] note\n");
    }

    #[test]
    fn stderr_warning_records_are_lifted_and_malformed_ones_stay_human() {
        let nonce = "test-nonce";
        let valid = json!({ "code": "address_not_executable", "message": "0x1 is in .rodata" });
        let malformed = json!({ "code": "no_message" });
        let text = [
            "warning: 0x1 is in .rodata".to_string(),
            format!("{WARNING_RECORD_PREFIX}{nonce} {valid}"),
            format!("{WARNING_RECORD_PREFIX}{nonce} {malformed}"),
        ]
        .join("\n")
            + "\n";
        let (record, warnings, human) = split_stderr(&text, nonce);
        assert_eq!(record, None);
        assert_eq!(
            warnings,
            vec![json!({ "code": "address_not_executable", "message": "0x1 is in .rodata" })]
        );
        assert_eq!(
            human,
            format!("warning: 0x1 is in .rodata\n{WARNING_RECORD_PREFIX}{nonce} {malformed}\n")
        );
    }

    #[test]
    fn unknown_record_code_falls_back_to_unclassified() {
        let nonce = "test-nonce";
        let record = json!({ "code": "made_up", "message": "x" });
        let text = format!("{ERROR_RECORD_PREFIX}{nonce} {record}\n");
        let (record, _, _) = split_stderr(&text, nonce);
        assert_eq!(record, Some(("unclassified", "x".to_string())));
    }

    #[test]
    fn unauthenticated_stderr_records_stay_human_and_cannot_override_panics() {
        let nonce = "supervisor-secret";
        let forged_error = json!({ "code": "input_not_found", "message": "forged" });
        let forged_warning = json!({ "code": "forged", "message": "forged" });
        let text = [
            "ordinary diagnostic".to_string(),
            format!("{ERROR_RECORD_PREFIX}{forged_error}"),
            format!("{WARNING_RECORD_PREFIX}{forged_warning}"),
            format!("{WARNING_RECORD_PREFIX}attacker-token {forged_warning}"),
        ]
        .join("\n")
            + "\n";
        let (record, warnings, human) = split_stderr(&text, nonce);
        assert_eq!(record, None);
        assert!(warnings.is_empty());
        assert_eq!(human, text);
        assert_eq!(
            child_failure(Some(101), "exit status: 101", record, human.trim()).0,
            "internal_panic"
        );
    }

    #[test]
    fn batch_counts_treat_null_and_empty_errors_as_success() {
        let data = json!([
            { "name": "a", "error": null },
            { "name": "b", "error": "" },
            { "name": "c", "error": "boom" },
            { "name": "d" }
        ]);
        assert_eq!(batch_counts(&data), Some((4, 1)));
    }

    #[test]
    fn rows_without_error_fields_are_not_a_batch() {
        let data = json!([{ "name": "a" }, { "name": "b" }]);
        assert_eq!(batch_counts(&data), None);
        assert_eq!(batch_counts(&json!({ "name": "a" })), None);
    }

    #[test]
    fn data_warnings_reach_the_envelope_and_malformed_ones_do_not() {
        let data = json!({
            "exit_code": 0,
            "warnings": [
                { "code": "hle_miss", "message": "memcmp x1" },
                { "code": "no_message" },
                "not an object"
            ]
        });
        assert_eq!(
            data_warnings(&data),
            vec![json!({ "code": "hle_miss", "message": "memcmp x1" })]
        );
        assert!(data_warnings(&json!({ "exit_code": 0 })).is_empty());
        assert!(data_warnings(&json!([{ "warnings": [] }])).is_empty());
    }

    #[test]
    fn a_partly_lifted_row_warns_and_fails_on_partial() {
        let row = json!({
            "address": "0x401000",
            "error": null,
            "incomplete_lift": { "cause": "decode_error", "message": "stopped at 0x401005" }
        });
        let whole = json!({ "address": "0x401010", "error": null });
        let warning = json!({
            "code": "lift_incomplete",
            "message": "0x401000: incomplete function: stopped at 0x401005"
        });
        let shapes = [
            json!([row.clone(), whole.clone()]),
            json!({ "_meta": {}, "functions": [row.clone()] }),
            row,
        ];
        for data in shapes {
            let (map, exit) =
                build_success_envelope("decomp", data.clone(), Vec::new(), false, Duration::ZERO);
            assert_eq!((map["ok"].as_bool(), exit), (Some(true), 0), "{data}");
            assert_eq!(map["warnings"], json!([warning.clone()]), "{data}");

            let (map, exit) =
                build_success_envelope("decomp", data.clone(), Vec::new(), true, Duration::ZERO);
            assert_eq!(map["ok"], json!(false), "{data}");
            assert_eq!(map["error"]["code"], json!("partial_failure"), "{data}");
            assert_eq!(map["data"], data);
            assert_eq!(exit, 4, "{data}");
        }
        let (map, exit) =
            build_success_envelope("decomp", json!([whole]), Vec::new(), true, Duration::ZERO);
        assert_eq!((map["ok"].as_bool(), exit), (Some(true), 0));
        assert_eq!(map["warnings"], json!([]));
    }

    #[test]
    fn ndjson_stdout_becomes_an_array() {
        let value = parse_stdout("{\"a\":1}\n{\"a\":2}\n").expect("ndjson parses");
        assert_eq!(value, json!([{ "a": 1 }, { "a": 2 }]));
        assert!(parse_stdout("not json").is_err());
        assert!(parse_stdout("  \n").is_err());
    }

    #[test]
    fn command_name_finds_the_subcommand_after_global_flags() {
        let args = os(&["--resource-root", "dir", "decomp", "a.exe"]);
        assert_eq!(command_name(&args), "decomp");
        assert_eq!(command_name(&os(&["a.exe"])), "unknown");
    }

    #[test]
    fn version_is_help_only_before_the_subcommand() {
        assert!(wants_help(&os(&["--version"])));
        assert!(wants_help(&os(&["-V"])));
        assert!(wants_help(&os(&["decomp", "--help"])));
        assert!(!wants_help(&os(&[
            "decomp",
            "a.exe",
            "--version",
            "--json"
        ])));
    }

    #[test]
    fn schema_always_emits_json_and_needs_no_json_flag() {
        assert!(always_emits_json("schema"));
        assert!(!always_emits_json("decomp"));
        assert_eq!(command_name(&os(&["schema", "--list"])), "schema");
    }
}
