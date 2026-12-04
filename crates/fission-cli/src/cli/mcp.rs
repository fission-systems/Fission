//! `fission_cli mcp`: a Model Context Protocol server on stdio.
//!
//! Agents find tools through MCP servers. This one exposes five of the CLI's
//! commands as MCP tools, and nothing else: each tool call runs this same
//! binary as `fission_cli --contract v1 <command> ... --json` and returns that
//! envelope as the result. So a tool answers what the command answers, a crash
//! or a stuck function ends one child process instead of the server, and there
//! is no second rendering path to keep in step with the CLI. Design:
//! `docs/proposals/2026-12-04-agent-plugin-and-mcp.md`.
//!
//! The transport is newline-delimited JSON-RPC 2.0 on stdin/stdout. Only the
//! subset a tools-only server needs is implemented (`initialize`, `ping`,
//! `tools/list`, `tools/call`; notifications are accepted and ignored), with
//! `serde_json`, which the crate already depends on: no MCP SDK, no async
//! runtime.

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};
use std::ffi::OsString;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

/// Protocol revisions this server speaks, newest first. A client asking for
/// one of them gets it; any other request is answered with the newest, as the
/// specification says, and the client decides whether to go on.
const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Shown to the agent at connection time. The full guide is `fission_cli skill`.
const INSTRUCTIONS: &str = "Fission decompiles ELF, PE and Mach-O binaries (x86 and x86-64 are the primary targets). \
Each tool runs one `fission_cli --contract v1 <command> --json` call and returns its JSON envelope: branch on `ok` and `error.code`, \
and read `error.hint` when a call fails. Addresses are hex virtual addresses such as 0x401230. \
Start with list_functions, then decompile by address or name, and follow callers and data with xrefs. \
The C is an estimate: confirm an answer-critical branch, width or loop bound with verify or the disassembly before relying on it. \
Every other command (disasm, strings, callgraph, sandbox, call, patch, db) is on the command line; `fission_cli skill` prints the full guide.";

/// Per-item fields left out of `decompile` results: optional, untyped
/// structuring telemetry (`docs/schemas/cli-decomp-data.v1.schema.json`).
/// For the README's 28-byte `sum_to` they take the envelope from 24,095 bytes
/// to 1,194; an agent pays for every byte in its context and has no use for
/// them.
const DECOMP_TELEMETRY_FIELDS: &[&str] = &["preview_build_stats", "preview_hint_stats"];

const ADDRESS_DESCRIPTION: &str = "Hex virtual address, e.g. 0x401230";

/// The tools, as `tools/list` returns them. The properties of each
/// `inputSchema` are also the only argument keys `tool_argv` accepts.
fn tool_definitions() -> Vec<Value> {
    let binary = json!({
        "type": "string",
        "description": "Path to the binary (ELF, PE or Mach-O), absolute or relative to the server's working directory"
    });
    let read_only = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });
    vec![
        json!({
            "name": "info",
            "title": "Binary info",
            "description": "Format, architecture, language ID, compiler and entry point of a binary. Call it first to check that Fission can load the file.",
            "inputSchema": {
                "type": "object",
                "properties": { "binary": binary },
                "required": ["binary"],
                "additionalProperties": false
            },
            "annotations": read_only,
        }),
        json!({
            "name": "list_functions",
            "title": "List functions",
            "description": "The functions Fission discovered, each with `address` (hex), `name`, `size`, `kind` and `origin`. On a stripped binary names are empty or `sub_<address>`; select by address and size instead.",
            "inputSchema": {
                "type": "object",
                "properties": { "binary": binary },
                "required": ["binary"],
                "additionalProperties": false
            },
            "annotations": read_only,
        }),
        json!({
            "name": "decompile",
            "title": "Decompile a function",
            "description": "Decompile one function to C. Give exactly one of `address` (the function's entry) or `name` (exact, as list_functions prints it). The result item has `code`, `variables`, `line_mappings` (printed line to instruction addresses), `globals`, `frame` and `declared_callees`; a failed item has `error` and `fell_back: true`. The C is an estimate: confirm answer-critical details with verify.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "binary": binary,
                    "address": { "type": "string", "description": ADDRESS_DESCRIPTION },
                    "name": { "type": "string", "description": "Exact function name, as list_functions prints it" },
                    "timeout_ms": { "type": "integer", "minimum": 1, "description": "Time limit for this function; a function that hits it fails with function_timeout" }
                },
                "required": ["binary"],
                "additionalProperties": false
            },
            "annotations": read_only,
        }),
        json!({
            "name": "xrefs",
            "title": "Cross-references",
            "description": "Cross-references. `to`: every reference that points at this address (who calls a function, which code reads a string or global). `function`: the references made from the function with this entry. Give at least one.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "binary": binary,
                    "to": { "type": "string", "description": ADDRESS_DESCRIPTION },
                    "function": { "type": "string", "description": "Function entry, as a hex virtual address" }
                },
                "required": ["binary"],
                "additionalProperties": false
            },
            "annotations": read_only,
        }),
        json!({
            "name": "verify",
            "title": "Verify decompiled code",
            "description": "Check that a function's decompiled code computes what its machine code computes. Tiers: concrete (fixed inputs, earlier against later tree), ground-truth (runs the machine code in Fission's emulator on seeded inputs and compares return values), symbolic (solver proof, loop-free functions only), all (the default). Nothing runs natively. Report the number of runs checked next to any verdict; a divergence carries the inputs and the seed that reproduce it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "binary": binary,
                    "address": { "type": "string", "description": "Function entry, as a hex virtual address" },
                    "tier": { "type": "string", "enum": ["concrete", "ground-truth", "symbolic", "all"] },
                    "runs": { "type": "integer", "minimum": 1, "description": "Ground-truth runs" },
                    "seed": { "type": "integer", "minimum": 0, "description": "Seed for the ground-truth inputs" }
                },
                "required": ["binary", "address"],
                "additionalProperties": false
            },
            "annotations": read_only,
        }),
    ]
}

/// Why a tool call could not be turned into a command line.
#[derive(Debug, PartialEq, Eq)]
enum ArgvError {
    /// No such tool: a protocol error (JSON-RPC `-32602`).
    UnknownTool(String),
    /// The tool exists but the arguments are wrong: reported to the agent as a
    /// tool error, so it can correct the call.
    InvalidArguments(String),
}

struct ToolArguments<'a> {
    map: &'a Map<String, Value>,
}

impl ToolArguments<'_> {
    fn string(&self, key: &str) -> Result<Option<&str>, ArgvError> {
        match self.map.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) if !text.is_empty() => Ok(Some(text)),
            Some(Value::String(_)) => Err(ArgvError::InvalidArguments(format!(
                "`{key}` must not be empty"
            ))),
            Some(other) => Err(ArgvError::InvalidArguments(format!(
                "`{key}` must be a string, got {other}"
            ))),
        }
    }

    fn integer(&self, key: &str) -> Result<Option<u64>, ArgvError> {
        match self.map.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => value.as_u64().map(Some).ok_or_else(|| {
                ArgvError::InvalidArguments(format!(
                    "`{key}` must be a non-negative integer, got {value}"
                ))
            }),
        }
    }

    /// The binary path as one argv word that cannot be read as a flag.
    fn binary(&self) -> Result<String, ArgvError> {
        let path = self
            .string("binary")?
            .ok_or_else(|| ArgvError::InvalidArguments("`binary` is required".to_string()))?;
        Ok(if path.starts_with('-') {
            format!("./{path}")
        } else {
            path.to_string()
        })
    }
}

/// `--flag=value` keeps a value that starts with `-` from being read as a flag.
fn flag(name: &str, value: impl std::fmt::Display) -> String {
    format!("--{name}={value}")
}

/// The command line (after `--contract v1`) for one tool call.
fn tool_argv(tool: &str, arguments: &Map<String, Value>) -> Result<Vec<String>, ArgvError> {
    let definitions = tool_definitions();
    let definition = definitions
        .iter()
        .find(|definition| definition["name"] == tool)
        .ok_or_else(|| ArgvError::UnknownTool(tool.to_string()))?;
    let known = definition["inputSchema"]["properties"]
        .as_object()
        .expect("every tool has properties");
    let mut unknown: Vec<&str> = arguments
        .keys()
        .map(String::as_str)
        .filter(|key| !known.contains_key(*key))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        let mut accepted: Vec<&str> = known.keys().map(String::as_str).collect();
        accepted.sort_unstable();
        return Err(ArgvError::InvalidArguments(format!(
            "unknown argument(s) {} for `{tool}`; it takes {}",
            unknown.join(", "),
            accepted.join(", ")
        )));
    }

    let args = ToolArguments { map: arguments };
    let binary = args.binary()?;
    let mut argv = match tool {
        "info" => vec!["info".to_string(), binary],
        "list_functions" => vec!["list".to_string(), binary],
        "decompile" => {
            let mut argv = vec!["decomp".to_string(), binary];
            match (args.string("address")?, args.string("name")?) {
                (Some(address), None) => argv.push(flag("addr", address)),
                (None, Some(name)) => argv.push(flag("name", name)),
                _ => {
                    return Err(ArgvError::InvalidArguments(
                        "give exactly one of `address` or `name`".to_string(),
                    ));
                }
            }
            if let Some(timeout) = args.integer("timeout_ms")? {
                argv.push(flag("timeout-ms", timeout));
            }
            argv
        }
        "xrefs" => {
            let mut argv = vec!["xrefs".to_string(), binary];
            let to = args.string("to")?;
            let function = args.string("function")?;
            if to.is_none() && function.is_none() {
                return Err(ArgvError::InvalidArguments(
                    "give `to`, `function` or both; the whole index of a binary is too large for one result".to_string(),
                ));
            }
            if let Some(to) = to {
                argv.push(flag("to", to));
            }
            if let Some(function) = function {
                argv.push(flag("function", function));
            }
            argv
        }
        "verify" => {
            let address = args
                .string("address")?
                .ok_or_else(|| ArgvError::InvalidArguments("`address` is required".to_string()))?;
            let mut argv = vec!["verify".to_string(), binary, flag("addr", address)];
            if let Some(tier) = args.string("tier")? {
                argv.push(flag("tier", tier));
            }
            if let Some(runs) = args.integer("runs")? {
                argv.push(flag("runs", runs));
            }
            if let Some(seed) = args.integer("seed")? {
                argv.push(flag("seed", seed));
            }
            argv
        }
        other => unreachable!("tool `{other}` is defined but has no command line"),
    };
    argv.push("--json".to_string());
    Ok(argv)
}

/// Global flags the server was started with, to pass on to every call:
/// everything on its own command line except the `mcp` word and the contract
/// flags, which the server sets itself.
fn forwarded_global_args(args: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    let mut forwarded = Vec::new();
    let mut dropped_subcommand = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("mcp") if !dropped_subcommand => dropped_subcommand = true,
            Some("--contract") => {
                args.next();
            }
            Some(text) if text.starts_with("--contract=") => {}
            Some("--fail-on-partial") => {}
            _ => forwarded.push(arg),
        }
    }
    forwarded
}

/// What to do with one incoming message.
#[derive(Debug, PartialEq)]
enum Action {
    Reply(Value),
    /// A notification or a response: nothing is sent back.
    Silent,
    /// A valid `tools/call`, run off the reading thread.
    Call {
        id: Value,
        tool: String,
        arguments: Map<String, Value>,
    },
}

fn success(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn failure(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message.into() } })
}

fn tool_error(text: impl Into<String>) -> Value {
    json!({ "content": [{ "type": "text", "text": text.into() }], "isError": true })
}

fn negotiate(requested: Option<&str>) -> &'static str {
    requested
        .and_then(|asked| PROTOCOL_VERSIONS.iter().copied().find(|v| *v == asked))
        .unwrap_or(PROTOCOL_VERSIONS[0])
}

fn dispatch(line: &str) -> Action {
    let message: Value = match serde_json::from_str(line) {
        Ok(message) => message,
        Err(error) => {
            return Action::Reply(failure(
                Value::Null,
                -32700,
                format!("parse error: {error}"),
            ));
        }
    };
    let Some(object) = message.as_object() else {
        return Action::Reply(failure(
            Value::Null,
            -32600,
            "expected one JSON-RPC request object (batches are not supported)",
        ));
    };
    let id = object.get("id").cloned();
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        // A response to a request this server never sends, or not JSON-RPC.
        let is_response = object.contains_key("result") || object.contains_key("error");
        return match id {
            Some(_) if is_response => Action::Silent,
            id => Action::Reply(failure(
                id.unwrap_or(Value::Null),
                -32600,
                "invalid request: no method",
            )),
        };
    };
    // Notifications (`notifications/initialized`, `notifications/cancelled`,
    // ...) carry no id and get no reply.
    let Some(id) = id else {
        return Action::Silent;
    };
    let params = object.get("params").cloned().unwrap_or(Value::Null);
    match method {
        "initialize" => {
            let version = negotiate(params["protocolVersion"].as_str());
            Action::Reply(success(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": {
                        "name": "fission",
                        "title": "Fission decompiler",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": INSTRUCTIONS,
                }),
            ))
        }
        "ping" => Action::Reply(success(id, json!({}))),
        "tools/list" => Action::Reply(success(id, json!({ "tools": tool_definitions() }))),
        "tools/call" => {
            let Some(tool) = params["name"].as_str() else {
                return Action::Reply(failure(id, -32602, "tools/call needs a tool `name`"));
            };
            let arguments = match params.get("arguments") {
                None | Some(Value::Null) => Map::new(),
                Some(Value::Object(arguments)) => arguments.clone(),
                Some(_) => {
                    return Action::Reply(failure(id, -32602, "`arguments` must be an object"));
                }
            };
            if !tool_definitions().iter().any(|t| t["name"] == tool) {
                return Action::Reply(failure(id, -32602, format!("unknown tool: {tool}")));
            }
            Action::Call {
                id,
                tool: tool.to_string(),
                arguments,
            }
        }
        other => Action::Reply(failure(id, -32601, format!("method not found: {other}"))),
    }
}

/// The text an agent gets back for one envelope. Only `decompile` is touched,
/// and only to drop the telemetry fields; everything else is the CLI's stdout.
fn tool_result(tool: &str, stdout: &str, stderr: &str) -> Value {
    let text = stdout.trim();
    let Ok(mut envelope) = serde_json::from_str::<Value>(text) else {
        let stderr = stderr.trim();
        let tail: String = stderr
            .chars()
            .rev()
            .take(2000)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        return tool_error(format!(
            "fission_cli did not print a JSON envelope.\nstdout: {text}\nstderr (end): {tail}"
        ));
    };
    let ok = envelope["ok"] == Value::Bool(true);
    let text = if tool == "decompile" {
        if let Some(items) = envelope.get_mut("data").and_then(Value::as_array_mut) {
            for item in items.iter_mut().filter_map(Value::as_object_mut) {
                for field in DECOMP_TELEMETRY_FIELDS {
                    item.remove(*field);
                }
            }
        }
        serde_json::to_string(&envelope).expect("a parsed value serializes")
    } else {
        text.to_string()
    };
    json!({ "content": [{ "type": "text", "text": text }], "isError": !ok })
}

struct Server {
    exe: PathBuf,
    forwarded: Vec<OsString>,
}

impl Server {
    fn call(&self, id: Value, tool: &str, arguments: &Map<String, Value>) -> Value {
        let argv = match tool_argv(tool, arguments) {
            Ok(argv) => argv,
            Err(ArgvError::UnknownTool(tool)) => {
                return failure(id, -32602, format!("unknown tool: {tool}"));
            }
            Err(ArgvError::InvalidArguments(message)) => return success(id, tool_error(message)),
        };
        let output = Command::new(&self.exe)
            .args(&self.forwarded)
            .args(["--contract", "v1"])
            .args(&argv)
            .stdin(Stdio::null())
            .output();
        let result = match output {
            Ok(output) => tool_result(
                tool,
                &String::from_utf8_lossy(&output.stdout),
                &String::from_utf8_lossy(&output.stderr),
            ),
            Err(error) => tool_error(format!("cannot start {}: {error}", self.exe.display())),
        };
        success(id, result)
    }
}

fn write_message(out: &Mutex<std::io::Stdout>, message: &Value) -> Result<()> {
    let mut line = serde_json::to_string(message)?;
    line.push('\n');
    let stdout = out.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut stdout = stdout.lock();
    stdout.write_all(line.as_bytes())?;
    stdout.flush()?;
    Ok(())
}

pub fn run_mcp() -> Result<()> {
    let server = Arc::new(Server {
        exe: std::env::current_exe().context("cannot locate the fission_cli executable")?,
        forwarded: forwarded_global_args(std::env::args_os().skip(1)),
    });
    let out = Arc::new(Mutex::new(std::io::stdout()));
    let mut running = Vec::new();
    for line in std::io::stdin().lock().lines() {
        let line = line.context("reading an MCP message from stdin")?;
        if line.trim().is_empty() {
            continue;
        }
        match dispatch(&line) {
            Action::Reply(reply) => write_message(&out, &reply)?,
            Action::Silent => {}
            Action::Call {
                id,
                tool,
                arguments,
            } => {
                // One thread per call, so a client's parallel calls run in
                // parallel and a slow one does not hold up `ping`.
                let server = Arc::clone(&server);
                let out = Arc::clone(&out);
                running.push(std::thread::spawn(move || {
                    let reply = server.call(id, &tool, &arguments);
                    if let Err(error) = write_message(&out, &reply) {
                        eprintln!("fission mcp: cannot write a reply: {error:#}");
                    }
                }));
                running.retain(|call: &std::thread::JoinHandle<()>| !call.is_finished());
            }
        }
    }
    // stdin closed: answer what is still running, then exit.
    for call in running {
        let _ = call.join();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arguments(value: Value) -> Map<String, Value> {
        value.as_object().expect("object").clone()
    }

    fn reply(line: &str) -> Value {
        match dispatch(line) {
            Action::Reply(reply) => reply,
            other => panic!("expected a reply to {line}, got {other:?}"),
        }
    }

    #[test]
    fn initialize_echoes_a_supported_version_and_offers_the_newest_otherwise() {
        for version in PROTOCOL_VERSIONS {
            let line = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{version}","capabilities":{{}},"clientInfo":{{"name":"t","version":"0"}}}}}}"#
            );
            assert_eq!(reply(&line)["result"]["protocolVersion"], *version);
        }
        let reply = reply(
            r#"{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
        );
        assert_eq!(reply["id"], "a");
        assert_eq!(reply["result"]["protocolVersion"], PROTOCOL_VERSIONS[0]);
        assert_eq!(reply["result"]["serverInfo"]["name"], "fission");
        assert!(reply["result"]["capabilities"]["tools"].is_object());
        assert!(
            reply["result"]["instructions"]
                .as_str()
                .unwrap()
                .contains("fission_cli skill")
        );
    }

    #[test]
    fn notifications_and_responses_get_no_reply() {
        assert_eq!(
            dispatch(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
            Action::Silent
        );
        assert_eq!(
            dispatch(
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}"#
            ),
            Action::Silent
        );
        assert_eq!(
            dispatch(r#"{"jsonrpc":"2.0","id":9,"result":{}}"#),
            Action::Silent
        );
    }

    #[test]
    fn protocol_errors_use_the_json_rpc_codes() {
        assert_eq!(reply("{not json")["error"]["code"], -32700);
        assert_eq!(reply("[]")["error"]["code"], -32600);
        assert_eq!(
            reply(r#"{"jsonrpc":"2.0","id":1}"#)["error"]["code"],
            -32600
        );
        let unknown = reply(r#"{"jsonrpc":"2.0","id":2,"method":"resources/list"}"#);
        assert_eq!(unknown["id"], 2);
        assert_eq!(unknown["error"]["code"], -32601);
        let tool = reply(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rm","arguments":{}}}"#,
        );
        assert_eq!(tool["error"]["code"], -32602);
        assert_eq!(
            reply(r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#)["result"],
            json!({})
        );
    }

    #[test]
    fn a_valid_tool_call_is_run_off_the_reading_thread() {
        let action = dispatch(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"decompile","arguments":{"binary":"a.out","name":"main"}}}"#,
        );
        assert_eq!(
            action,
            Action::Call {
                id: json!(7),
                tool: "decompile".to_string(),
                arguments: arguments(json!({"binary": "a.out", "name": "main"})),
            }
        );
    }

    #[test]
    fn tools_list_names_the_five_tools_with_object_schemas() {
        let tools = reply(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)["result"]["tools"]
            .as_array()
            .expect("tools")
            .clone();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            ["info", "list_functions", "decompile", "xrefs", "verify"]
        );
        for tool in &tools {
            assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
            assert!(!tool["description"].as_str().unwrap().is_empty(), "{tool}");
            for required in tool["inputSchema"]["required"].as_array().unwrap() {
                assert!(
                    tool["inputSchema"]["properties"]
                        .get(required.as_str().unwrap())
                        .is_some(),
                    "{tool}: required {required} is not a property"
                );
            }
        }
    }

    /// One call per tool that sets every argument it accepts.
    fn full_calls() -> Vec<(&'static str, Map<String, Value>)> {
        vec![
            ("info", arguments(json!({"binary": "a.out"}))),
            ("list_functions", arguments(json!({"binary": "a.out"}))),
            (
                "decompile",
                arguments(json!({"binary": "a.out", "address": "0x401000", "timeout_ms": 500})),
            ),
            (
                "decompile",
                arguments(json!({"binary": "a.out", "name": "main"})),
            ),
            (
                "xrefs",
                arguments(json!({"binary": "a.out", "to": "0x401000", "function": "0x401000"})),
            ),
            (
                "verify",
                arguments(json!({
                    "binary": "a.out", "address": "0x401000",
                    "tier": "ground-truth", "runs": 8, "seed": 7
                })),
            ),
        ]
    }

    /// A renamed or removed flag breaks a tool here, not in an agent's session.
    #[test]
    fn every_tool_command_line_parses_in_the_real_command_tree() {
        for (tool, args) in full_calls() {
            let argv = tool_argv(tool, &args).unwrap_or_else(|e| panic!("{tool}: {e:?}"));
            let mut full = vec!["fission_cli".to_string(), "--contract".into(), "v1".into()];
            full.extend(argv.iter().cloned());
            if let Err(error) =
                super::super::args::canonical_clap_command().try_get_matches_from(&full)
            {
                panic!("{tool}: {full:?} does not parse:\n{error}");
            }
            assert_eq!(argv.last().map(String::as_str), Some("--json"), "{tool}");
        }
        // Every tool is exercised above, with every property it declares.
        for definition in tool_definitions() {
            let name = definition["name"].as_str().unwrap();
            let mut covered: Vec<String> = full_calls()
                .into_iter()
                .filter(|(tool, _)| *tool == name)
                .flat_map(|(_, args)| args.keys().cloned().collect::<Vec<_>>())
                .collect();
            covered.sort();
            covered.dedup();
            let mut declared: Vec<String> = definition["inputSchema"]["properties"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect();
            declared.sort();
            assert_eq!(covered, declared, "{name}");
        }
    }

    #[test]
    fn the_command_lines_are_the_documented_ones() {
        let argv = |tool: &str, value: Value| tool_argv(tool, &arguments(value)).unwrap();
        assert_eq!(
            argv("decompile", json!({"binary": "hello", "name": "sum_to"})),
            ["decomp", "hello", "--name=sum_to", "--json"]
        );
        assert_eq!(
            argv("xrefs", json!({"binary": "hello", "to": "0x10"})),
            ["xrefs", "hello", "--to=0x10", "--json"]
        );
        assert_eq!(
            argv("verify", json!({"binary": "hello", "address": "0x10"})),
            ["verify", "hello", "--addr=0x10", "--json"]
        );
        // A path or value that looks like a flag stays a value.
        assert_eq!(
            argv("list_functions", json!({"binary": "--help"})),
            ["list", "./--help", "--json"]
        );
        assert_eq!(
            argv(
                "decompile",
                json!({"binary": "a", "name": "--output=/tmp/x"})
            ),
            ["decomp", "a", "--name=--output=/tmp/x", "--json"]
        );
    }

    #[test]
    fn wrong_arguments_are_tool_errors_the_agent_can_fix() {
        let invalid = |tool: &str, value: Value| match tool_argv(tool, &arguments(value)) {
            Err(ArgvError::InvalidArguments(message)) => message,
            other => panic!("{tool}: expected invalid arguments, got {other:?}"),
        };
        assert!(invalid("info", json!({})).contains("binary"));
        assert!(invalid("info", json!({"binary": ""})).contains("empty"));
        assert!(invalid("info", json!({"binary": 3})).contains("string"));
        assert!(invalid("decompile", json!({"binary": "a"})).contains("exactly one"));
        assert!(
            invalid(
                "decompile",
                json!({"binary": "a", "address": "0x1", "name": "f"})
            )
            .contains("exactly one")
        );
        assert!(
            invalid(
                "decompile",
                json!({"binary": "a", "name": "f", "timeout_ms": -1})
            )
            .contains("integer")
        );
        assert!(invalid("xrefs", json!({"binary": "a"})).contains("`to`"));
        assert!(invalid("verify", json!({"binary": "a"})).contains("address"));
        let unknown = invalid("info", json!({"binary": "a", "addr": "0x1"}));
        assert!(
            unknown.contains("addr") && unknown.contains("binary"),
            "{unknown}"
        );
        assert_eq!(
            tool_argv("shell", &Map::new()),
            Err(ArgvError::UnknownTool("shell".to_string()))
        );
    }

    #[test]
    fn global_flags_are_forwarded_and_the_contract_flags_are_not() {
        let os = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            forwarded_global_args(os(&[
                "--resource-root",
                "/r",
                "--contract",
                "v1",
                "mcp",
                "--no-db",
                "--fail-on-partial",
                "--contract=v1",
            ])),
            os(&["--resource-root", "/r", "--no-db"])
        );
        assert!(forwarded_global_args(os(&["mcp"])).is_empty());
    }

    #[test]
    fn decompile_results_drop_only_the_telemetry_fields() {
        let stdout = r#"{"command":"decomp","contract":"fission-cli/1","data":[{"address":"0x1","code":"int f(void)\n","preview_build_stats":{"a":1},"preview_hint_stats":{"b":2}}],"ok":true}"#;
        let result = tool_result("decompile", stdout, "");
        assert_eq!(result["isError"], false);
        let text: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            text,
            json!({"command":"decomp","contract":"fission-cli/1","data":[{"address":"0x1","code":"int f(void)\n"}],"ok":true})
        );
        // Other tools pass the envelope through byte for byte.
        let list = r#"{"ok":true,"data":[{"preview_build_stats":1}]}"#;
        assert_eq!(
            tool_result("list_functions", &format!("{list}\n"), "")["content"][0]["text"],
            list
        );
    }

    #[test]
    fn a_failed_envelope_or_no_envelope_is_a_tool_error() {
        let failed = r#"{"ok":false,"error":{"code":"input_not_found"}}"#;
        let result = tool_result("info", failed, "");
        assert_eq!(result["isError"], true);
        assert_eq!(result["content"][0]["text"], failed);
        let none = tool_result("info", "", "thread 'main' panicked");
        assert_eq!(none["isError"], true);
        assert!(
            none["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("panicked")
        );
    }
}
