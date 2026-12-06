//! A Model Context Protocol server core for tools that are command lines.
//!
//! `fission_cli mcp` is built on this crate. The crate speaks the protocol and
//! supervises child processes; it knows nothing about Fission's commands. The
//! caller supplies a [`ToolRunner`]: the tool table `tools/list` returns, and
//! the command line each `tools/call` becomes. Every call then runs that
//! command line as a child process (`fission_cli` runs its own executable) and
//! returns the JSON envelope the child prints, so a tool answers what the
//! command answers and a crash or a stuck call ends one child, not the server.
//! Design: `docs/proposals/2026-12-04-agent-plugin-and-mcp.md`.
//!
//! The transport is newline-delimited JSON-RPC 2.0 on stdin/stdout. Only the
//! subset a tools-only server needs is implemented (`initialize`, `ping`,
//! `tools/list`, `tools/call`; notifications are accepted and ignored), with
//! `serde_json`: no MCP SDK, no async runtime.
//!
//! This is a library linked into the one `fission_cli` binary, not a server
//! binary of its own: the server and the CLI it runs always come from the same
//! build.

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};
use std::ffi::OsString;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// Upper bound on tool workers even on machines with many cores.
pub const MAX_CONCURRENT_CALLS: usize = 4;

/// Wall-clock limit for a tool child unless the caller sets another.
pub const DEFAULT_CALL_TIMEOUT_SECS: u64 = 120;
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Protocol revisions this server speaks, newest first. A client asking for
/// one of them gets it; any other request is answered with the newest, as the
/// specification says, and the client decides whether to go on.
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// How many calls run at once on a machine with `available` cores.
pub fn call_concurrency(available: usize) -> usize {
    available.clamp(1, MAX_CONCURRENT_CALLS)
}

/// What `initialize` reports about the server.
#[derive(Debug, Clone)]
pub struct ServerInfo {
    pub name: &'static str,
    pub title: &'static str,
    pub version: &'static str,
    /// Shown to the agent at connection time.
    pub instructions: &'static str,
}

/// Why a tool call could not be turned into a command line.
#[derive(Debug, PartialEq, Eq)]
pub enum ArgvError {
    /// No such tool: a protocol error (JSON-RPC `-32602`).
    UnknownTool(String),
    /// The tool exists but the arguments are wrong: reported to the agent as a
    /// tool error, so it can correct the call.
    InvalidArguments(String),
}

/// The tools a server offers and the command line each call becomes.
pub trait ToolRunner: Sync {
    /// The tools, as `tools/list` returns them. Each has a string `name`.
    fn tools(&self) -> Vec<Value>;

    /// The command line for one call, after [`ChildCommand::leading_args`].
    fn argv(&self, tool: &str, arguments: &Map<String, Value>) -> Result<Vec<String>, ArgvError>;

    /// Fields removed from every object in the envelope's `data` array before
    /// the result reaches the agent. A tool that drops none (the default) gets
    /// the child's stdout byte for byte.
    fn dropped_item_fields(&self, _tool: &str) -> &'static [&'static str] {
        &[]
    }
}

/// What to do with one incoming message.
#[derive(Debug, PartialEq)]
pub enum Action {
    Reply(Value),
    /// A notification or a response: nothing is sent back.
    Silent,
    /// A valid `tools/call`, run off the reading thread.
    Call(ToolCall),
}

#[derive(Debug, PartialEq)]
pub struct ToolCall {
    pub id: Value,
    pub tool: String,
    pub arguments: Map<String, Value>,
}

pub fn success(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

pub fn failure(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message.into() } })
}

fn parse_error(error: impl std::fmt::Display) -> Action {
    Action::Reply(failure(
        Value::Null,
        -32700,
        format!("parse error: {error}"),
    ))
}

/// A tool result the agent reads as a failed call.
pub fn tool_error(text: impl Into<String>) -> Value {
    json!({ "content": [{ "type": "text", "text": text.into() }], "isError": true })
}

pub fn negotiate(requested: Option<&str>) -> &'static str {
    requested
        .and_then(|asked| PROTOCOL_VERSIONS.iter().copied().find(|v| *v == asked))
        .unwrap_or(PROTOCOL_VERSIONS[0])
}

/// The JSON-RPC side of a server: what it says about itself and its tools.
pub struct Protocol {
    pub info: ServerInfo,
    pub tools: Vec<Value>,
}

impl Protocol {
    pub fn dispatch(&self, line: &str) -> Action {
        let message: Value = match serde_json::from_str(line) {
            Ok(message) => message,
            Err(error) => return parse_error(error),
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
                            "name": self.info.name,
                            "title": self.info.title,
                            "version": self.info.version,
                        },
                        "instructions": self.info.instructions,
                    }),
                ))
            }
            "ping" => Action::Reply(success(id, json!({}))),
            "tools/list" => Action::Reply(success(id, json!({ "tools": self.tools }))),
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
                if !self.tools.iter().any(|t| t["name"] == tool) {
                    return Action::Reply(failure(id, -32602, format!("unknown tool: {tool}")));
                }
                Action::Call(ToolCall {
                    id,
                    tool: tool.to_string(),
                    arguments,
                })
            }
            other => Action::Reply(failure(id, -32601, format!("method not found: {other}"))),
        }
    }

    /// Read one line and decide what to do with it; `None` at end of input.
    pub fn read_message(
        &self,
        input: &mut impl BufRead,
        line: &mut Vec<u8>,
    ) -> io::Result<Option<Action>> {
        line.clear();
        if input.read_until(b'\n', line)? == 0 {
            return Ok(None);
        }
        let action = match std::str::from_utf8(line) {
            Ok(line) if line.trim().is_empty() => Action::Silent,
            Ok(line) => self.dispatch(line),
            Err(error) => parse_error(error),
        };
        Ok(Some(action))
    }
}

/// The text an agent gets back for one envelope: the child's stdout, unless
/// `dropped` names per-item fields to remove from `data`. `program` names the
/// child in the error when there is no envelope.
pub fn tool_result(program: &str, dropped: &[&str], stdout: &str, stderr: &str) -> Value {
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
            "{program} did not print a JSON envelope.\nstdout: {text}\nstderr (end): {tail}"
        ));
    };
    let ok = envelope["ok"] == Value::Bool(true);
    let text = if dropped.is_empty() {
        text.to_string()
    } else {
        if let Some(items) = envelope.get_mut("data").and_then(Value::as_array_mut) {
            for item in items.iter_mut().filter_map(Value::as_object_mut) {
                for field in dropped {
                    item.remove(*field);
                }
            }
        }
        serde_json::to_string(&envelope).expect("a parsed value serializes")
    };
    json!({ "content": [{ "type": "text", "text": text }], "isError": !ok })
}

/// The process every tool call runs.
#[derive(Debug, Clone)]
pub struct ChildCommand {
    pub program: PathBuf,
    /// How messages to the agent name the program.
    pub display_name: String,
    /// Arguments before each call's own command line.
    pub leading_args: Vec<OsString>,
    pub timeout: Duration,
}

/// A tools-only MCP server whose calls run as child processes.
pub struct Server<R> {
    pub info: ServerInfo,
    pub runner: R,
    pub child: ChildCommand,
}

impl<R: ToolRunner> Server<R> {
    /// Answer one `tools/call`.
    pub fn call(&self, call: ToolCall) -> Value {
        let ToolCall {
            id,
            tool,
            arguments,
        } = call;
        let argv = match self.runner.argv(&tool, &arguments) {
            Ok(argv) => argv,
            Err(ArgvError::UnknownTool(tool)) => {
                return failure(id, -32602, format!("unknown tool: {tool}"));
            }
            Err(ArgvError::InvalidArguments(message)) => return success(id, tool_error(message)),
        };
        let child = &self.child;
        let mut command = Command::new(&child.program);
        command.args(&child.leading_args).args(&argv);
        let result = match output_with_timeout(&mut command, child.timeout) {
            Ok(Some(output)) => tool_result(
                &child.display_name,
                self.runner.dropped_item_fields(&tool),
                &String::from_utf8_lossy(&output.stdout),
                &String::from_utf8_lossy(&output.stderr),
            ),
            Ok(None) => tool_error(format!(
                "{} timed out after {} seconds",
                child.display_name,
                child.timeout.as_secs()
            )),
            Err(error) => tool_error(format!("cannot run {}: {error}", child.program.display())),
        };
        success(id, result)
    }

    /// Serve requests from `input` until it ends, writing every reply to
    /// `output`, and return once every queued call has been answered.
    pub fn serve(&self, mut input: impl BufRead, output: impl Write + Send) -> Result<()> {
        let protocol = Protocol {
            info: self.info.clone(),
            tools: self.runner.tools(),
        };
        let out = Mutex::new(output);
        let workers =
            call_concurrency(thread::available_parallelism().map_or(1, |count| count.get()));
        thread::scope(|scope| {
            // Only workers start children. Pending calls queue so input can still
            // serve ping and other immediate replies even when every worker is busy.
            let (send, receive) = mpsc::channel();
            let receive = Arc::new(Mutex::new(receive));
            for _ in 0..workers {
                let receive = Arc::clone(&receive);
                let out = &out;
                thread::Builder::new().spawn_scoped(scope, move || {
                    loop {
                        let call = receive.lock().expect("call queue poisoned").recv();
                        let Ok(call) = call else { break };
                        let reply = self.call(call);
                        if let Err(error) = write_message(out, &reply) {
                            eprintln!("fission mcp: cannot write a reply: {error:#}");
                        }
                    }
                })?;
            }
            drop(receive);
            let mut line = Vec::new();
            while let Some(action) = protocol
                .read_message(&mut input, &mut line)
                .context("reading an MCP message from stdin")?
            {
                match action {
                    Action::Reply(reply) => write_message(&out, &reply)?,
                    Action::Silent => {}
                    Action::Call(call) => send
                        .send(call)
                        .map_err(|_| anyhow::anyhow!("MCP call workers exited"))?,
                }
            }
            // Dropping send closes the queue. The scope waits for all queued calls.
            Ok(())
        })
    }
}

fn write_message(out: &Mutex<impl Write>, message: &Value) -> Result<()> {
    let mut line = serde_json::to_string(message)?;
    line.push('\n');
    let mut out = out.lock().expect("output lock poisoned");
    out.write_all(line.as_bytes())?;
    out.flush()?;
    Ok(())
}

fn read_output(mut pipe: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    pipe.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Run `command` with its output captured; `None` when it outlives `timeout`,
/// in which case it and (on Unix) every process it started are killed.
pub fn output_with_timeout(command: &mut Command, timeout: Duration) -> io::Result<Option<Output>> {
    let started = Instant::now();
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Its own process group, so a timeout can stop whatever the child started
    // too: a grandchild left running keeps the output pipes open.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(command, 0);
    let mut child = command.spawn()?;
    // Both pipes are drained while the child runs: either could fill up and
    // block it. The readers are not joined on a timeout, so a pipe some
    // process still holds cannot hold the call.
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let stdout = thread::spawn(move || read_output(stdout));
    let stderr = thread::spawn(move || read_output(stderr));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(Some(status)),
            Ok(None) => {}
            Err(error) => break Err(error),
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break Ok(None);
        }
        thread::sleep(remaining.min(CHILD_POLL_INTERVAL));
    };
    if !matches!(status, Ok(Some(_))) {
        kill_tree(&mut child);
        // Reap the direct child; it may also have exited on its own between
        // try_wait and the kill.
        child.wait()?;
    }
    let Some(status) = status? else {
        return Ok(None);
    };
    Ok(Some(Output {
        status,
        stdout: stdout.join().expect("stdout reader panicked")?,
        stderr: stderr.join().expect("stderr reader panicked")?,
    }))
}

/// Stop the child and, on Unix, every process in its group.
pub fn kill_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(group) = libc::pid_t::try_from(child.id()) {
        // SAFETY: killpg only sends a signal; the group is the one the child
        // was spawned into (process_group(0) in output_with_timeout), so it
        // holds no unrelated process.
        unsafe {
            libc::killpg(group, libc::SIGKILL);
        }
    }
    let _ = child.kill();
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: ServerInfo = ServerInfo {
        name: "test",
        title: "Test server",
        version: "0.0.1",
        instructions: "Call echo.",
    };

    /// One tool, `echo`, whose call is the `text` argument as a shell script.
    struct Echo;

    impl ToolRunner for Echo {
        fn tools(&self) -> Vec<Value> {
            vec![json!({
                "name": "echo",
                "inputSchema": {
                    "type": "object",
                    "properties": { "text": { "type": "string" } },
                    "required": ["text"]
                }
            })]
        }

        fn argv(
            &self,
            tool: &str,
            arguments: &Map<String, Value>,
        ) -> Result<Vec<String>, ArgvError> {
            if tool != "echo" {
                return Err(ArgvError::UnknownTool(tool.to_string()));
            }
            match arguments.get("text").and_then(Value::as_str) {
                Some(text) => Ok(vec![text.to_string()]),
                None => Err(ArgvError::InvalidArguments("`text` is required".into())),
            }
        }

        fn dropped_item_fields(&self, _tool: &str) -> &'static [&'static str] {
            &["noise"]
        }
    }

    fn protocol() -> Protocol {
        Protocol {
            info: INFO,
            tools: Echo.tools(),
        }
    }

    fn arguments(value: Value) -> Map<String, Value> {
        value.as_object().expect("object").clone()
    }

    fn reply(line: &str) -> Value {
        match protocol().dispatch(line) {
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
        assert_eq!(
            reply["result"]["serverInfo"],
            json!({"name": "test", "title": "Test server", "version": "0.0.1"})
        );
        assert!(reply["result"]["capabilities"]["tools"].is_object());
        assert_eq!(reply["result"]["instructions"], "Call echo.");
    }

    #[test]
    fn notifications_and_responses_get_no_reply() {
        let protocol = protocol();
        assert_eq!(
            protocol.dispatch(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
            Action::Silent
        );
        assert_eq!(
            protocol.dispatch(
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}"#
            ),
            Action::Silent
        );
        assert_eq!(
            protocol.dispatch(r#"{"jsonrpc":"2.0","id":9,"result":{}}"#),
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
        let arguments = reply(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"echo","arguments":[]}}"#,
        );
        assert_eq!(arguments["error"]["code"], -32602);
        assert_eq!(
            reply(r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#)["result"],
            json!({})
        );
    }

    #[test]
    fn tools_list_returns_the_runner_table() {
        assert_eq!(
            reply(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)["result"]["tools"],
            json!(Echo.tools())
        );
    }

    #[test]
    fn an_invalid_utf8_line_gets_a_parse_error_and_the_next_line_is_read() {
        let protocol = protocol();
        let invalid = b"{\"id\":91,\"method\":\"ping\",\"unused\":\"\xff\"}\n";
        let ping = br#"{"jsonrpc":"2.0","id":92,"method":"ping"}"#;
        let mut input = invalid.as_slice().chain(ping.as_slice());
        let mut line = Vec::new();
        let Some(Action::Reply(error)) = protocol.read_message(&mut input, &mut line).unwrap()
        else {
            panic!("expected a parse error reply");
        };
        assert_eq!(error["jsonrpc"], "2.0");
        assert_eq!(error.get("id"), Some(&Value::Null));
        assert_eq!(error["error"]["code"], -32700);
        assert_eq!(
            protocol.read_message(&mut input, &mut line).unwrap(),
            Some(Action::Reply(success(json!(92), json!({}))))
        );
        assert_eq!(protocol.read_message(&mut input, &mut line).unwrap(), None);
    }

    #[test]
    fn a_valid_tool_call_is_run_off_the_reading_thread() {
        let action = protocol().dispatch(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}"#,
        );
        assert_eq!(
            action,
            Action::Call(ToolCall {
                id: json!(7),
                tool: "echo".to_string(),
                arguments: arguments(json!({"text": "hi"})),
            })
        );
    }

    #[test]
    fn call_concurrency_has_a_floor_and_a_small_cap() {
        assert_eq!(call_concurrency(0), 1);
        assert_eq!(call_concurrency(1), 1);
        assert_eq!(call_concurrency(2), 2);
        assert_eq!(call_concurrency(128), 4);
    }

    #[cfg(unix)]
    #[test]
    fn a_sleeping_child_times_out() {
        let mut command = Command::new("sleep");
        command.arg("5");
        let started = Instant::now();
        let output = output_with_timeout(&mut command, Duration::from_millis(100)).unwrap();
        assert!(output.is_none(), "expected a timeout, got {output:?}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the timeout did not stop the child promptly"
        );
    }

    /// A grandchild that keeps the output pipes open must not hold the call
    /// past its timeout: killing the direct child does not close them.
    #[cfg(unix)]
    #[test]
    fn a_grandchild_holding_the_pipes_does_not_outlive_the_timeout() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 5 & sleep 5"]);
        let started = Instant::now();
        let output = output_with_timeout(&mut command, Duration::from_millis(100)).unwrap();
        assert!(output.is_none(), "expected a timeout, got {output:?}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the call waited {:?} for a grandchild's pipes",
            started.elapsed()
        );
    }

    #[test]
    fn dropped_fields_leave_the_items_and_no_drop_passes_stdout_through() {
        let stdout =
            r#"{"command":"c","data":[{"address":"0x1","noise":{"a":1},"other":2}],"ok":true}"#;
        let result = tool_result("prog", &["noise"], stdout, "");
        assert_eq!(result["isError"], false);
        let text: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            text,
            json!({"command":"c","data":[{"address":"0x1","other":2}],"ok":true})
        );
        // With nothing to drop, the envelope passes through byte for byte.
        let list = r#"{"ok":true,"data":[{"noise":1}]}"#;
        assert_eq!(
            tool_result("prog", &[], &format!("{list}\n"), "")["content"][0]["text"],
            list
        );
    }

    #[test]
    fn a_failed_envelope_or_no_envelope_is_a_tool_error() {
        let failed = r#"{"ok":false,"error":{"code":"input_not_found"}}"#;
        let result = tool_result("prog", &[], failed, "");
        assert_eq!(result["isError"], true);
        assert_eq!(result["content"][0]["text"], failed);
        let none = tool_result("prog", &[], "", "thread 'main' panicked");
        assert_eq!(none["isError"], true);
        let text = none["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("panicked"), "{text}");
        assert!(text.starts_with("prog did not print"), "{text}");
    }

    /// The whole loop: replies to immediate requests, a call run as a child
    /// with the leading arguments first, a call with bad arguments, and every
    /// queued call answered before `serve` returns.
    #[cfg(unix)]
    #[test]
    fn serve_runs_calls_as_children_and_answers_everything() {
        let server = Server {
            info: INFO,
            runner: Echo,
            child: ChildCommand {
                program: PathBuf::from("sh"),
                display_name: "sh".to_string(),
                leading_args: vec![OsString::from("-c")],
                timeout: Duration::from_secs(30),
            },
        };
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"echo '{\"ok\":true,\"data\":[{\"a\":1,\"noise\":2}]}'"}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"text":"echo '{\"ok\":false}'; echo oops >&2"}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"ping"}"#,
        ]
        .join("\n");
        let mut output = Vec::new();
        server.serve(input.as_bytes(), &mut output).unwrap();
        let replies: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let by_id = |id: i64| {
            let matching: Vec<&Value> = replies.iter().filter(|r| r["id"] == id).collect();
            assert_eq!(matching.len(), 1, "replies for id {id}: {replies:?}");
            matching[0].clone()
        };
        assert_eq!(replies.len(), 5, "{replies:?}");
        assert_eq!(by_id(1)["result"]["protocolVersion"], "2025-06-18");
        let call = &by_id(2)["result"];
        assert_eq!(call["isError"], false);
        let text: Value =
            serde_json::from_str(call["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(text, json!({"ok": true, "data": [{"a": 1}]}));
        let invalid = &by_id(3)["result"];
        assert_eq!(invalid["isError"], true);
        assert_eq!(invalid["content"][0]["text"], "`text` is required");
        assert_eq!(by_id(4)["result"]["isError"], true);
        assert_eq!(by_id(5)["result"], json!({}));
    }

    #[cfg(unix)]
    #[test]
    fn a_call_past_its_timeout_names_the_program() {
        let server = Server {
            info: INFO,
            runner: Echo,
            child: ChildCommand {
                program: PathBuf::from("sh"),
                display_name: "the tool".to_string(),
                leading_args: vec![OsString::from("-c")],
                timeout: Duration::from_millis(100),
            },
        };
        let reply = server.call(ToolCall {
            id: json!(1),
            tool: "echo".to_string(),
            arguments: arguments(json!({"text": "sleep 5"})),
        });
        assert_eq!(reply["result"]["isError"], true);
        assert_eq!(
            reply["result"]["content"][0]["text"],
            "the tool timed out after 0 seconds"
        );
    }
}
