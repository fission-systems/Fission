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
//! `tools/list`, `tools/call`, and `notifications/cancelled`; other
//! notifications are accepted and ignored), with `serde_json`: no MCP SDK, no
//! async runtime.
//!
//! Every resource a client can drive is bounded: a message is at most
//! `MAX_MESSAGE_BYTES`, at most `MAX_ADMITTED_CALLS` calls are queued or
//! running, a queued call waits at most `QUEUE_WAIT` for a worker, a child
//! runs at most its timeout (counted until its output pipes close) and prints
//! at most `MAX_CHILD_OUTPUT_BYTES` on each stream. A cancelled call's child
//! is stopped and the call gets no reply.
//!
//! This is a library linked into the one `fission_cli` binary, not a server
//! binary of its own: the server and the CLI it runs always come from the same
//! build.

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Upper bound on tool workers even on machines with many cores.
pub const MAX_CONCURRENT_CALLS: usize = 4;

/// Wall-clock limit for a tool child unless the caller sets another.
pub const DEFAULT_CALL_TIMEOUT_SECS: u64 = 120;
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Largest incoming message. A longer line is answered `-32600` and skipped.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// How much of an oversized line is kept to find its request id.
const OVERSIZED_PREFIX_BYTES: usize = 8 * 1024;
/// Calls queued or running at once; past this a call is answered "busy".
const MAX_ADMITTED_CALLS: usize = 3 * MAX_CONCURRENT_CALLS;
/// How long an admitted call may wait for a free worker.
const QUEUE_WAIT: Duration = Duration::from_secs(10);
/// Largest stdout or stderr a child may print; more stops the call.
const MAX_CHILD_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
/// How much of a child's stdout and stderr an error quotes, in characters.
const DIAGNOSTIC_TAIL_CHARS: usize = 2000;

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

    /// Environment variables the server process may hold that no tool child
    /// may inherit (each is removed from the child's environment). None by
    /// default.
    fn removed_env_vars(&self) -> &'static [&'static str] {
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
    /// `notifications/cancelled` for the request with this id.
    Cancel(Value),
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
        let has_method = object.get("method").is_some_and(Value::is_string);
        let is_response = !has_method
            && object.contains_key("id")
            && (object.contains_key("result") || object.contains_key("error"));
        if is_response {
            // This server never sends requests, so there is no response to
            // correlate or answer.
            return Action::Silent;
        }

        if object.get("jsonrpc") != Some(&Value::String("2.0".into())) {
            return Action::Reply(failure(
                Value::Null,
                -32600,
                "invalid request: jsonrpc must be \"2.0\"",
            ));
        }

        let id = object.get("id").cloned();
        if id
            .as_ref()
            .is_some_and(|id| !id.is_string() && !id.is_i64() && !id.is_u64())
        {
            return Action::Reply(failure(
                Value::Null,
                -32600,
                "invalid request: id must be a string or integer",
            ));
        }

        let Some(method) = object.get("method").and_then(Value::as_str) else {
            return Action::Reply(failure(
                id.unwrap_or(Value::Null),
                -32600,
                "invalid request: no method",
            ));
        };
        let params = object.get("params").cloned().unwrap_or(Value::Null);
        // Notifications carry no id and get no reply. A cancellation names
        // the request it cancels.
        let Some(id) = id else {
            return match (method, params.get("requestId")) {
                ("notifications/cancelled", Some(request)) => Action::Cancel(request.clone()),
                _ => Action::Silent,
            };
        };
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
        match read_line_bounded(input, line, MAX_MESSAGE_BYTES)? {
            Frame::Line => {}
            Frame::Eof => return Ok(None),
            Frame::Oversized(prefix) => {
                return Ok(Some(Action::Reply(failure(
                    request_id_in_prefix(&prefix),
                    -32600,
                    format!("message exceeds {MAX_MESSAGE_BYTES} bytes"),
                ))));
            }
        }
        let action = match std::str::from_utf8(line) {
            Ok(line) if line.trim().is_empty() => Action::Silent,
            Ok(line) => self.dispatch(line),
            Err(error) => parse_error(error),
        };
        Ok(Some(action))
    }
}

enum Frame {
    Line,
    /// The kept prefix of a line longer than the cap.
    Oversized(Vec<u8>),
    Eof,
}

/// Read up to the next newline into `line` without ever holding more than
/// `cap` bytes. A longer line is consumed to its newline and only its first
/// `OVERSIZED_PREFIX_BYTES` are kept. A last line without a newline counts.
fn read_line_bounded(
    input: &mut impl BufRead,
    line: &mut Vec<u8>,
    cap: usize,
) -> io::Result<Frame> {
    let mut oversized: Option<Vec<u8>> = None;
    loop {
        let available = match input.fill_buf() {
            Ok(available) => available,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if available.is_empty() {
            return Ok(match oversized {
                Some(prefix) => Frame::Oversized(prefix),
                None if line.is_empty() => Frame::Eof,
                None => Frame::Line,
            });
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let take = newline.map_or(available.len(), |at| at + 1);
        if let Some(prefix) = &mut oversized {
            let room = OVERSIZED_PREFIX_BYTES.saturating_sub(prefix.len());
            prefix.extend_from_slice(&available[..take.min(room)]);
        } else if line.len() + take > cap {
            let mut prefix = std::mem::take(line);
            prefix.truncate(OVERSIZED_PREFIX_BYTES);
            let room = OVERSIZED_PREFIX_BYTES - prefix.len();
            prefix.extend_from_slice(&available[..take.min(room)]);
            oversized = Some(prefix);
        } else {
            line.extend_from_slice(&available[..take]);
        }
        input.consume(take);
        if newline.is_some() {
            return Ok(match oversized {
                Some(prefix) => Frame::Oversized(prefix),
                None => Frame::Line,
            });
        }
    }
}

/// The id of a request whose line was cut at `OVERSIZED_PREFIX_BYTES`, or
/// null. The top-level fields are read in order until the cut. An id counts
/// only once a delimiter follows it (a number cut at the end could be longer)
/// and only next to a string `method`; a response field, a repeated field or
/// a syntax error gives null.
fn request_id_in_prefix(prefix: &[u8]) -> Value {
    let Some(mut rest) = prefix.trim_ascii_start().strip_prefix(b"{") else {
        return Value::Null;
    };
    let (mut id, mut pending_id, mut method) = (None, None, false);
    loop {
        let key = match next_value(rest) {
            Ok(Some((Value::String(key), after))) => {
                rest = after.trim_ascii_start();
                key
            }
            Ok(None) => break,
            _ => return Value::Null,
        };
        match rest.split_first() {
            None => break,
            Some((b':', after)) => rest = after,
            Some(_) => return Value::Null,
        }
        let value = match next_value(rest) {
            Ok(Some((value, after))) => {
                rest = after.trim_ascii_start();
                value
            }
            Ok(None) => break,
            Err(()) => return Value::Null,
        };
        match key.as_str() {
            "result" | "error" => return Value::Null,
            "id" if id.is_some() || pending_id.is_some() => return Value::Null,
            "id" => pending_id = Some(value),
            "method" if method || !value.is_string() => return Value::Null,
            "method" => method = true,
            _ => {}
        }
        match rest.split_first() {
            None => break,
            Some((b',' | b'}', after)) => {
                id = id.or(pending_id.take());
                if rest[0] == b'}' {
                    break;
                }
                rest = after;
            }
            Some(_) => return Value::Null,
        }
    }
    match id {
        Some(id) if method && (id.is_string() || id.is_i64() || id.is_u64()) => id,
        _ => Value::Null,
    }
}

/// One JSON value at the start of `bytes` and what follows it; `None` when
/// the bytes end inside it.
fn next_value(bytes: &[u8]) -> Result<Option<(Value, &[u8])>, ()> {
    let bytes = bytes.trim_ascii_start();
    let mut values = serde_json::Deserializer::from_slice(bytes).into_iter::<Value>();
    match values.next() {
        Some(Ok(value)) => Ok(Some((value, &bytes[values.byte_offset()..]))),
        None => Ok(None),
        Some(Err(error)) if error.is_eof() => Ok(None),
        Some(Err(_)) => Err(()),
    }
}

/// The last `chars` characters of `text`.
fn tail(text: &str, chars: usize) -> &str {
    match chars.checked_sub(1) {
        None => "",
        Some(skip) => text
            .char_indices()
            .rev()
            .nth(skip)
            .map_or(text, |(at, _)| &text[at..]),
    }
}

/// The text an agent gets back for one envelope: the child's stdout, unless
/// `dropped` names per-item fields to remove from `data`. When there is no
/// envelope, the error names the child (`program`) and quotes the end of its
/// stdout and stderr.
pub fn tool_result(program: &str, dropped: &[&str], stdout: &str, stderr: &str) -> Value {
    let text = stdout.trim();
    let Ok(mut envelope) = serde_json::from_str::<Value>(text) else {
        return tool_error(format!(
            "{program} did not print a JSON envelope.\nstdout (end): {}\nstderr (end): {}",
            tail(text, DIAGNOSTIC_TAIL_CHARS),
            tail(stderr.trim(), DIAGNOSTIC_TAIL_CHARS)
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

/// How much a server admits and how long a call may queue.
#[derive(Debug, Clone, Copy)]
struct Limits {
    workers: usize,
    admitted: usize,
    queue_wait: Duration,
}

impl Limits {
    fn for_this_host() -> Self {
        Self {
            workers: call_concurrency(thread::available_parallelism().map_or(1, |n| n.get())),
            admitted: MAX_ADMITTED_CALLS,
            queue_wait: QUEUE_WAIT,
        }
    }
}

/// An admitted call waiting for a worker.
struct Job {
    call: ToolCall,
    key: String,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    /// Input ended: workers finish what is queued, then stop.
    closed: bool,
}

/// What the reading thread, the workers and the queue timer share.
struct Session<W> {
    out: Mutex<W>,
    queue: Mutex<Queue>,
    /// Wakes workers and the timer when the queue changes.
    changed: Condvar,
    /// Cancellation flag of every admitted call, queued or running, by id.
    admitted: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

impl<W: Write> Session<W> {
    fn reply(&self, message: &Value) {
        if let Err(error) = write_message(&self.out, message) {
            eprintln!("fission mcp: cannot write a reply: {error:#}");
        }
    }

    fn finish(&self, key: &str) {
        self.admitted.lock().expect("admission lock").remove(key);
    }
}

impl<R: ToolRunner> Server<R> {
    /// The child process for one call: its arguments, and an environment
    /// without the variables the runner removes.
    fn child_command(&self, argv: &[String]) -> Command {
        let child = &self.child;
        let mut command = Command::new(&child.program);
        command.args(&child.leading_args).args(argv);
        for name in self.runner.removed_env_vars() {
            command.env_remove(name);
        }
        command
    }

    /// Answer one `tools/call`.
    pub fn call(&self, call: ToolCall) -> Value {
        self.call_until(call, &|| false)
    }

    /// Answer one `tools/call`, stopping its child once `cancelled` holds.
    fn call_until(&self, call: ToolCall, cancelled: &impl Fn() -> bool) -> Value {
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
        let mut command = self.child_command(&argv);
        let result = match output_until(&mut command, child.timeout, cancelled) {
            Ok(Some(output)) => tool_result(
                &child.display_name,
                self.runner.dropped_item_fields(&tool),
                &String::from_utf8_lossy(&output.stdout),
                &String::from_utf8_lossy(&output.stderr),
            ),
            Ok(None) if cancelled() => tool_error("tool call cancelled"),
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
    pub fn serve(&self, input: impl BufRead, output: impl Write + Send) -> Result<()> {
        self.serve_with(Limits::for_this_host(), input, output)
    }

    fn serve_with(
        &self,
        limits: Limits,
        mut input: impl BufRead,
        output: impl Write + Send,
    ) -> Result<()> {
        let protocol = Protocol {
            info: self.info.clone(),
            tools: self.runner.tools(),
        };
        let session = Session {
            out: Mutex::new(output),
            queue: Mutex::new(Queue::default()),
            changed: Condvar::new(),
            admitted: Mutex::new(HashMap::new()),
        };
        let session = &session;
        thread::scope(|scope| {
            // Only workers start children. Calls queue so input can still
            // serve ping, cancellations and other immediate replies while
            // every worker is busy.
            for _ in 0..limits.workers {
                thread::Builder::new().spawn_scoped(scope, move || self.work(session))?;
            }
            thread::Builder::new()
                .spawn_scoped(scope, move || expire_queued(session, limits.queue_wait))?;
            let read = self.read_requests(&protocol, limits, &mut input, session);
            // Close the queue even if reading failed, so the scope can end:
            // workers answer what is queued, then stop.
            session.queue.lock().expect("queue lock").closed = true;
            session.changed.notify_all();
            read
        })
    }

    fn read_requests<W: Write>(
        &self,
        protocol: &Protocol,
        limits: Limits,
        input: &mut impl BufRead,
        session: &Session<W>,
    ) -> Result<()> {
        let mut line = Vec::new();
        while let Some(action) = protocol
            .read_message(input, &mut line)
            .context("reading an MCP message from stdin")?
        {
            match action {
                Action::Reply(reply) => write_message(&session.out, &reply)?,
                Action::Silent => {}
                Action::Cancel(request) => cancel(session, &request.to_string()),
                Action::Call(call) => {
                    let key = call.id.to_string();
                    let cancelled = Arc::new(AtomicBool::new(false));
                    {
                        let mut admitted = session.admitted.lock().expect("admission lock");
                        if admitted.contains_key(&key) {
                            drop(admitted);
                            session.reply(&failure(
                                call.id,
                                -32600,
                                "request id is already in use",
                            ));
                            continue;
                        }
                        if admitted.len() >= limits.admitted {
                            drop(admitted);
                            session.reply(&success(call.id, tool_error("MCP server is busy")));
                            continue;
                        }
                        admitted.insert(key.clone(), Arc::clone(&cancelled));
                    }
                    let deadline = Instant::now() + limits.queue_wait;
                    session
                        .queue
                        .lock()
                        .expect("queue lock")
                        .jobs
                        .push_back(Job {
                            call,
                            key,
                            cancelled,
                            deadline,
                        });
                    session.changed.notify_all();
                }
            }
        }
        Ok(())
    }

    /// One worker: run queued calls until the queue is closed and empty. A
    /// cancelled call gets no reply.
    fn work<W: Write>(&self, session: &Session<W>) {
        loop {
            let job = {
                let mut queue = session.queue.lock().expect("queue lock");
                loop {
                    if let Some(job) = queue.jobs.pop_front() {
                        break Some(job);
                    }
                    if queue.closed {
                        break None;
                    }
                    queue = session.changed.wait(queue).expect("queue lock");
                }
            };
            let Some(job) = job else { return };
            // Wake the timer: the front of the queue changed.
            session.changed.notify_all();
            let is_cancelled = || job.cancelled.load(Ordering::Acquire);
            if !is_cancelled() {
                let reply = self.call_until(job.call, &is_cancelled);
                if !is_cancelled() {
                    session.reply(&reply);
                }
            }
            session.finish(&job.key);
        }
    }
}

/// Mark an admitted call cancelled: a queued one leaves the queue, a running
/// one's child is stopped by its worker. Neither gets a reply.
fn cancel<W: Write>(session: &Session<W>, key: &str) {
    let Some(flag) = session
        .admitted
        .lock()
        .expect("admission lock")
        .get(key)
        .cloned()
    else {
        return;
    };
    flag.store(true, Ordering::Release);
    let mut queue = session.queue.lock().expect("queue lock");
    let before = queue.jobs.len();
    queue.jobs.retain(|job| job.key != key);
    let removed = queue.jobs.len() != before;
    drop(queue);
    if removed {
        session.finish(key);
        session.changed.notify_all();
    }
}

/// The queue timer: answer each call that waited `queue_wait` for a worker.
/// Every call waits the same time, so the front of the queue expires first.
fn expire_queued<W: Write>(session: &Session<W>, queue_wait: Duration) {
    loop {
        let mut expired = Vec::new();
        {
            let mut queue = session.queue.lock().expect("queue lock");
            loop {
                let now = Instant::now();
                while queue.jobs.front().is_some_and(|job| job.deadline <= now) {
                    expired.extend(queue.jobs.pop_front());
                }
                if !expired.is_empty() {
                    break;
                }
                if queue.closed && queue.jobs.is_empty() {
                    return;
                }
                queue = match queue.jobs.front() {
                    Some(job) => {
                        let wait = job.deadline.saturating_duration_since(now);
                        session
                            .changed
                            .wait_timeout(queue, wait)
                            .expect("queue lock")
                            .0
                    }
                    None => session.changed.wait(queue).expect("queue lock"),
                };
            }
        }
        for job in expired {
            if !job.cancelled.load(Ordering::Acquire) {
                session.reply(&success(
                    job.call.id,
                    tool_error(format!(
                        "MCP tool queue wait exceeded {} ms",
                        queue_wait.as_millis()
                    )),
                ));
            }
            session.finish(&job.key);
        }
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

fn read_output(pipe: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    pipe.take((MAX_CHILD_OUTPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_CHILD_OUTPUT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tool output exceeds the size limit",
        ));
    }
    Ok(bytes)
}

/// Take a reader's result once it has finished; leave it running otherwise.
fn collect_ready(
    reader: &mut Option<JoinHandle<io::Result<Vec<u8>>>>,
    bytes: &mut Vec<u8>,
) -> io::Result<()> {
    if reader.as_ref().is_some_and(JoinHandle::is_finished) {
        *bytes = reader
            .take()
            .expect("finished reader exists")
            .join()
            .map_err(|_| io::Error::other("tool output reader failed"))??;
    }
    Ok(())
}

/// Run `command` with its output captured; `None` when it outlives `timeout`,
/// in which case it and (on Unix) every process it started are killed.
pub fn output_with_timeout(command: &mut Command, timeout: Duration) -> io::Result<Option<Output>> {
    output_until(command, timeout, &|| false)
}

/// [`output_with_timeout`] that also stops the child once `cancelled` holds.
/// Each stream is capped at `MAX_CHILD_OUTPUT_BYTES`; more is an error.
fn output_until(
    command: &mut Command,
    timeout: Duration,
    cancelled: &impl Fn() -> bool,
) -> io::Result<Option<Output>> {
    let started = Instant::now();
    if cancelled() {
        return Ok(None);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Its own process group, so a timeout can stop whatever the child started
    // too: a grandchild left running keeps the output pipes open.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(command, 0);
    let mut child = command.spawn()?;
    // Windows: put the child in a kill-on-close Job Object so grandchildren
    // die with it. Failure falls back to killing only the direct child.
    #[cfg(windows)]
    let job = job::Job::contain(&child).ok();
    // Both pipes are drained while the child runs: either could fill up and
    // block it.
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let mut stdout_reader = Some(thread::spawn(move || read_output(stdout)));
    let mut stderr_reader = Some(thread::spawn(move || read_output(stderr)));
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let status = loop {
        if let Err(error) = collect_ready(&mut stdout_reader, &mut stdout)
            .and_then(|()| collect_ready(&mut stderr_reader, &mut stderr))
        {
            break Err(error);
        }
        // A descendant can still own the pipes after the direct child exits.
        // Reap only once both readers finish, so the deadline still applies
        // and the process-group id cannot be reused before the kill.
        if stdout_reader.is_none() && stderr_reader.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(Some(status)),
                Ok(None) => {}
                Err(error) => break Err(error),
            }
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if cancelled() || remaining.is_zero() {
            break Ok(None);
        }
        thread::sleep(remaining.min(CHILD_POLL_INTERVAL));
    };
    if !matches!(status, Ok(Some(_))) {
        #[cfg(windows)]
        kill_tree(&mut child, job.as_ref());
        #[cfg(not(windows))]
        kill_tree(&mut child);
        // Reap the direct child; it may also have exited on its own between
        // try_wait and the kill. Readers still running are not joined: a pipe
        // some process still holds cannot hold the call.
        child.wait()?;
    }
    let Some(status) = status? else {
        return Ok(None);
    };
    Ok(Some(Output {
        status,
        stdout,
        stderr,
    }))
}

/// Stop the child and every process in its group / Job Object.
///
/// Private on purpose: on Unix it signals the child's process-group id, which
/// is only the child's own group while the child is not yet reaped. After
/// `wait` or a successful `try_wait` the pid may belong to an unrelated
/// process, so the only caller, [`output_until`], calls it before it reaps.
#[cfg(unix)]
fn kill_tree(child: &mut std::process::Child) {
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

#[cfg(windows)]
fn kill_tree(child: &mut std::process::Child, job: Option<&job::Job>) {
    if let Some(job) = job {
        job.terminate();
    }
    let _ = child.kill();
}

/// Windows Job Object: every process the tool child creates joins the job
/// (no breakaway is granted), so TerminateJobObject — or closing the last
/// handle via KILL_ON_JOB_CLOSE — ends the whole tree.
#[cfg(windows)]
mod job {
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };

    pub(super) struct Job(HANDLE);

    impl Job {
        pub(super) fn contain(child: &Child) -> io::Result<Self> {
            // SAFETY: null attributes/name create an anonymous job.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = Self(handle);
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = unsafe {
                SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let ok = unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(job)
        }

        pub(super) fn terminate(&self) {
            unsafe {
                TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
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
    fn requests_require_jsonrpc_20() {
        for line in [
            r#"{"id":1,"method":"ping"}"#,
            r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
            r#"{"jsonrpc":null,"id":1,"method":"ping"}"#,
            r#"{"method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"1.0","method":"notifications/initialized"}"#,
        ] {
            let response = reply(line);
            assert_eq!(response["error"]["code"], -32600, "request: {line}");
            assert_eq!(response["id"], Value::Null, "request: {line}");
        }
    }

    #[test]
    fn request_ids_must_be_strings_or_integers() {
        for id in [
            json!({"a": 1}),
            json!([1, 2]),
            json!(true),
            Value::Null,
            json!(1.5),
            json!(1e2),
        ] {
            let request = json!({"jsonrpc": "2.0", "id": id, "method": "ping"});
            let response = reply(&request.to_string());
            assert_eq!(response["error"]["code"], -32600, "request: {request}");
            assert_eq!(response["id"], Value::Null, "request: {request}");
        }
        assert_eq!(
            reply(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)["id"],
            1
        );
        assert_eq!(
            reply(r#"{"jsonrpc":"2.0","id":"request-1","method":"ping"}"#)["id"],
            "request-1"
        );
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
            // No reply either: `serve` only stops request 3.
            Action::Cancel(json!(3))
        );
        assert_eq!(
            protocol.dispatch(r#"{"jsonrpc":"2.0","id":9,"result":{}}"#),
            Action::Silent
        );
        // Preserve the previous behavior for responses to requests this
        // server never sends: the id marks them as responses even if their
        // envelope omits jsonrpc. An object without an id is still invalid.
        assert_eq!(protocol.dispatch(r#"{"id":9,"result":{}}"#), Action::Silent);
        assert!(matches!(
            protocol.dispatch(r#"{"result":{}}"#),
            Action::Reply(reply) if reply["error"]["code"] == -32600
        ));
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

    /// After a timeout, `child.wait()` must have reaped the direct child.
    /// Deleting that wait leaves a zombie and this test fails (issue #1950).
    #[cfg(unix)]
    #[test]
    fn a_timed_out_child_is_reaped() {
        let pid_path = std::env::temp_dir().join(format!(
            "fission-mcp-reap-{}-{}.pid",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&pid_path);
        let script = format!(
            "echo $$ > '{}'; exec sleep 30",
            pid_path.to_string_lossy().replace('\'', "'\\''")
        );
        let mut command = Command::new("sh");
        command.arg("-c").arg(&script);
        let output = output_with_timeout(&mut command, Duration::from_millis(200)).unwrap();
        assert!(output.is_none(), "expected a timeout, got {output:?}");
        let pid_text = std::fs::read_to_string(&pid_path)
            .unwrap_or_else(|error| panic!("pid file {}: {error}", pid_path.display()));
        let _ = std::fs::remove_file(&pid_path);
        let pid: libc::pid_t = pid_text
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("pid file contents were not a pid: {pid_text:?}"));
        // SAFETY: waitpid on a known child pid with WNOHANG; ECHILD means we
        // already reaped it in output_until.
        let waited = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        assert_eq!(
            waited, -1,
            "child {pid} was not reaped after timeout (waitpid={waited})"
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD),
            "expected ECHILD after reap, got {}",
            io::Error::last_os_error()
        );
    }

    /// Windows Job Object must kill grandchildren so a timed-out call returns
    /// promptly (issue #1950). `ping` is used as a long-running grandchild.
    #[cfg(windows)]
    #[test]
    fn a_grandchild_holding_the_pipes_does_not_outlive_the_timeout() {
        let mut command = Command::new("cmd");
        // `start /B` starts a grandchild in the same console; without a Job
        // Object, killing only cmd leaves ping running.
        command.args([
            "/C",
            "start /B ping -n 20 127.0.0.1 >NUL & ping -n 20 127.0.0.1 >NUL",
        ]);
        let started = Instant::now();
        let output = output_with_timeout(&mut command, Duration::from_millis(100)).unwrap();
        assert!(output.is_none(), "expected a timeout, got {output:?}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the call waited {:?} for a grandchild; Job Object did not stop the tree",
            started.elapsed()
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_sleeping_child_times_out() {
        let mut command = Command::new("ping");
        command.args(["-n", "20", "127.0.0.1"]);
        let started = Instant::now();
        let output = output_with_timeout(&mut command, Duration::from_millis(100)).unwrap();
        assert!(output.is_none(), "expected a timeout, got {output:?}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the timeout did not stop the child promptly"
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

    /// `Echo` that also removes a variable every cargo-run test process has.
    struct EchoNoManifestDir;

    impl ToolRunner for EchoNoManifestDir {
        fn tools(&self) -> Vec<Value> {
            Echo.tools()
        }

        fn argv(
            &self,
            tool: &str,
            arguments: &Map<String, Value>,
        ) -> Result<Vec<String>, ArgvError> {
            Echo.argv(tool, arguments)
        }

        fn removed_env_vars(&self) -> &'static [&'static str] {
            &["CARGO_MANIFEST_DIR"]
        }
    }

    fn child_sees_manifest_dir<R: ToolRunner>(runner: R) -> bool {
        let server = Server {
            info: INFO,
            runner,
            child: ChildCommand {
                program: PathBuf::from("sh"),
                display_name: "sh".to_string(),
                leading_args: vec![OsString::from("-c")],
                timeout: Duration::from_secs(30),
            },
        };
        let reply = server.call(ToolCall {
            id: json!(1),
            tool: "echo".to_string(),
            arguments: arguments(json!({
                "text": r#"if [ -n "${CARGO_MANIFEST_DIR+x}" ]; then echo '{"seen":true}'; else echo '{"seen":false}'; fi"#
            })),
        });
        let text: Value =
            serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        text["seen"].as_bool().unwrap()
    }

    /// A variable the runner removes never reaches the child, while without
    /// the hook the same child does inherit it (so the check is not vacuous).
    #[cfg(unix)]
    #[test]
    fn removed_env_vars_do_not_reach_the_child() {
        assert!(
            std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
            "the control needs the variable in the test process"
        );
        assert!(child_sees_manifest_dir(Echo), "control: inherited");
        assert!(
            !child_sees_manifest_dir(EchoNoManifestDir),
            "the removed variable reached the child"
        );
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

    // --- supervision guards: each test fails when its guard is removed ----

    #[test]
    fn an_oversized_line_is_answered_with_its_id_and_the_next_line_is_read() {
        let protocol = protocol();
        let oversized = format!(
            "{}\n",
            json!({"jsonrpc":"2.0","id":2,"method":"ping","params":{"pad":"x".repeat(MAX_MESSAGE_BYTES)}})
        );
        let ping = r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#;
        let mut input = oversized.as_bytes().chain(ping.as_bytes());
        let mut line = Vec::new();
        let Some(Action::Reply(error)) = protocol.read_message(&mut input, &mut line).unwrap()
        else {
            panic!("expected an error reply");
        };
        assert_eq!(error["id"], 2);
        assert_eq!(error["error"]["code"], -32600);
        assert!(line.len() <= MAX_MESSAGE_BYTES);
        assert_eq!(
            protocol.read_message(&mut input, &mut line).unwrap(),
            Some(Action::Reply(success(json!(3), json!({}))))
        );
    }

    #[test]
    fn an_oversized_prefix_yields_only_a_complete_request_id() {
        let id = |prefix: &str| request_id_in_prefix(prefix.as_bytes());
        assert_eq!(
            id(r#"{"jsonrpc":"2.0","id":7,"method":"ping","params":{"x":"aa"#),
            7
        );
        assert_eq!(id(r#"{"method":"ping","id":"s","params":"#), "s");
        // The number might go on past the cut.
        assert_eq!(id(r#"{"method":"ping","id":12"#), Value::Null);
        assert_eq!(id(r#"{"id":7,"params":{"x":"aa"#), Value::Null);
        assert_eq!(id(r#"{"id":7,"result":{"x":"aa"#), Value::Null);
        assert_eq!(id(r#"{"id":7,,"method":"ping""#), Value::Null);
    }

    /// Replies as the client sees them: one JSON value per written line.
    struct Replies(std::sync::mpsc::Sender<Value>, Vec<u8>);

    impl Write for Replies {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.1.extend_from_slice(bytes);
            while let Some(end) = self.1.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.1.drain(..=end).collect();
                let _ = self.0.send(serde_json::from_slice(&line).unwrap());
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct Client {
        input: Option<io::PipeWriter>,
        replies: std::sync::mpsc::Receiver<Value>,
        server: Option<thread::JoinHandle<Result<()>>>,
    }

    impl Client {
        fn start(limits: Limits) -> Self {
            let (reader, writer) = io::pipe().unwrap();
            let (send, replies) = std::sync::mpsc::channel();
            let server = thread::spawn(move || {
                sh_server(Duration::from_secs(30)).serve_with(
                    limits,
                    io::BufReader::new(reader),
                    Replies(send, Vec::new()),
                )
            });
            Self {
                input: Some(writer),
                replies,
                server: Some(server),
            }
        }

        fn send(&mut self, message: Value) {
            writeln!(self.input.as_mut().unwrap(), "{message}").unwrap();
        }

        fn call(&mut self, id: u64, script: &str) {
            self.send(json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
                "params":{"name":"echo","arguments":{"text":script}}}));
        }

        fn cancel(&mut self, id: u64) {
            self.send(json!({"jsonrpc":"2.0","method":"notifications/cancelled",
                "params":{"requestId":id}}));
        }

        /// The next reply, within `wait`.
        fn reply(&self, wait: Duration) -> Value {
            self.replies.recv_timeout(wait).expect("a reply in time")
        }

        /// Close input, wait for the server, and return the replies left.
        fn finish(mut self) -> Vec<Value> {
            drop(self.input.take());
            let server = self.server.take().unwrap();
            let started = Instant::now();
            while !server.is_finished() {
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "serve did not end"
                );
                thread::sleep(Duration::from_millis(10));
            }
            server.join().unwrap().unwrap();
            self.replies.try_iter().collect()
        }
    }

    fn sh_server(timeout: Duration) -> Server<Echo> {
        Server {
            info: INFO,
            runner: Echo,
            child: ChildCommand {
                program: PathBuf::from("sh"),
                display_name: "sh".to_string(),
                leading_args: vec![OsString::from("-c")],
                timeout,
            },
        }
    }

    fn limits(workers: usize, admitted: usize, queue_wait: Duration) -> Limits {
        Limits {
            workers,
            admitted,
            queue_wait,
        }
    }

    fn scratch_file(name: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "fission-mcp-{name}-{}-{unique}",
            std::process::id()
        ))
    }

    #[cfg(unix)]
    fn wait_for_pid(file: &std::path::Path) -> libc::pid_t {
        let started = Instant::now();
        loop {
            if let Ok(text) = std::fs::read_to_string(file)
                && let Ok(pid) = text.trim().parse()
            {
                let _ = std::fs::remove_file(file);
                return pid;
            }
            assert!(started.elapsed() < Duration::from_secs(5), "no pid file");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Whether `pid` still runs `within` from now.
    #[cfg(unix)]
    fn still_alive_after(pid: libc::pid_t, within: Duration) -> bool {
        let started = Instant::now();
        // SAFETY: signal 0 only checks that the process exists.
        while unsafe { libc::kill(pid, 0) } == 0 {
            if started.elapsed() > within {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    }

    #[cfg(unix)]
    #[test]
    fn a_call_past_the_admission_cap_is_answered_busy() {
        let mut client = Client::start(limits(1, 2, Duration::from_secs(30)));
        client.call(1, "sleep 20");
        client.call(2, "sleep 20");
        client.call(3, r#"echo '{"ok":true}'"#);
        let busy = client.reply(Duration::from_secs(3));
        assert_eq!(busy["id"], 3, "{busy}");
        assert_eq!(busy["result"]["content"][0]["text"], "MCP server is busy");
        client.cancel(2);
        client.cancel(1);
        assert!(client.finish().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_queued_call_gives_up_after_the_queue_wait() {
        let mut client = Client::start(limits(1, 4, Duration::from_millis(100)));
        client.call(1, "sleep 20");
        client.call(2, r#"echo '{"ok":true}'"#);
        let late = client.reply(Duration::from_secs(3));
        assert_eq!(late["id"], 2, "{late}");
        assert_eq!(
            late["result"]["content"][0]["text"],
            "MCP tool queue wait exceeded 100 ms"
        );
        client.cancel(1);
        assert!(client.finish().is_empty());
    }

    /// A second call with an id still in flight is refused, so a
    /// cancellation always names one call.
    #[cfg(unix)]
    #[test]
    fn a_request_id_already_in_flight_is_refused() {
        let mut client = Client::start(limits(1, 4, Duration::from_secs(30)));
        client.call(1, "sleep 20");
        client.call(1, r#"echo '{"ok":true}'"#);
        let refused = client.reply(Duration::from_secs(3));
        assert_eq!(refused["id"], 1, "{refused}");
        assert_eq!(refused["error"]["code"], -32600, "{refused}");
        client.cancel(1);
        assert!(client.finish().is_empty());
    }

    /// `notifications/cancelled` reaches the worker: its child is stopped
    /// and the call gets no reply.
    #[cfg(unix)]
    #[test]
    fn cancelling_a_running_call_kills_its_child_and_sends_no_reply() {
        let file = scratch_file("cancel-running");
        let mut client = Client::start(limits(1, 4, Duration::from_secs(30)));
        client.call(1, &format!("echo $$ > '{}'; exec sleep 20", file.display()));
        let pid = wait_for_pid(&file);
        client.cancel(1);
        assert!(
            !still_alive_after(pid, Duration::from_secs(3)),
            "the cancelled call's child is still running"
        );
        client.send(json!({"jsonrpc":"2.0","id":2,"method":"ping"}));
        let replies = client.finish();
        assert_eq!(replies, [success(json!(2), json!({}))]);
    }

    /// A call cancelled while queued never starts and frees its admission.
    #[cfg(unix)]
    #[test]
    fn cancelling_a_queued_call_means_it_never_runs() {
        let file = scratch_file("cancel-queued");
        let mut client = Client::start(limits(1, 2, Duration::from_secs(30)));
        client.call(1, "sleep 20");
        client.call(2, &format!("echo $$ > '{}'", file.display()));
        client.cancel(2);
        // Admission is free again: this is queued, not "busy".
        client.call(3, r#"echo '{"ok":true}'"#);
        client.cancel(1);
        let done = client.reply(Duration::from_secs(5));
        assert_eq!(done["id"], 3, "{done}");
        assert_eq!(done["result"]["isError"], false, "{done}");
        assert!(client.finish().is_empty());
        assert!(!file.exists(), "the cancelled queued call ran");
    }

    /// A timeout stops the whole process group, not only the direct child:
    /// a background grandchild that left the pipes must die too.
    #[cfg(unix)]
    #[test]
    fn a_timeout_kills_the_grandchildren() {
        let file = scratch_file("group");
        let script = format!(
            "sleep 30 </dev/null >/dev/null 2>&1 & echo $! > '{}'; wait",
            file.display()
        );
        let mut command = Command::new("sh");
        command.args(["-c", &script]);
        let output = output_with_timeout(&mut command, Duration::from_millis(300)).unwrap();
        assert!(output.is_none(), "expected a timeout, got {output:?}");
        let pid = wait_for_pid(&file);
        assert!(
            !still_alive_after(pid, Duration::from_secs(3)),
            "grandchild {pid} outlived the timeout"
        );
    }

    /// The deadline still applies after the direct child exits if a
    /// descendant inherited its output pipes.
    #[cfg(unix)]
    #[test]
    fn the_deadline_holds_until_the_output_pipes_close() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 5 &"]);
        let started = Instant::now();
        let output = output_with_timeout(&mut command, Duration::from_millis(100)).unwrap();
        assert!(output.is_none(), "expected a timeout, got {output:?}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the call waited {:?} for a grandchild's pipes",
            started.elapsed()
        );
    }

    /// stderr is drained while the child runs: a child that writes more than
    /// a pipe buffer to it must not block until the deadline.
    #[cfg(unix)]
    #[test]
    fn a_child_writing_a_lot_to_stderr_does_not_deadlock() {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            r#"head -c 1048576 /dev/zero >&2; printf '{"ok":true}'"#,
        ]);
        let started = Instant::now();
        let output = output_with_timeout(&mut command, Duration::from_secs(5))
            .unwrap()
            .expect("the child finished before the deadline");
        assert_eq!(output.stdout, br#"{"ok":true}"#);
        assert_eq!(output.stderr.len(), 1 << 20);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[cfg(unix)]
    #[test]
    fn an_output_limit_stops_the_call_without_waiting_for_the_deadline() {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            &format!("head -c {} /dev/zero; sleep 10", MAX_CHILD_OUTPUT_BYTES + 1),
        ]);
        let started = Instant::now();
        let error = output_with_timeout(&mut command, Duration::from_secs(5)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn oversized_child_output_is_rejected() {
        let error =
            read_output(io::repeat(0).take(MAX_CHILD_OUTPUT_BYTES as u64 + 10)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    /// The quoted output is the end of each stream, bounded in characters.
    #[test]
    fn a_missing_envelope_quotes_a_bounded_tail_of_both_streams() {
        let stdout = format!("{}STDOUT-END", "o".repeat(10_000));
        let stderr = format!("{}é-STDERR-END", "e".repeat(10_000));
        let result = tool_result("prog", &[], &stdout, &stderr);
        let text = result["content"][0]["text"].as_str().unwrap();
        assert!(
            text.starts_with("prog did not print a JSON envelope."),
            "{text}"
        );
        assert!(text.contains("STDOUT-END") && text.contains("é-STDERR-END"));
        assert!(
            text.chars().count() < 2 * DIAGNOSTIC_TAIL_CHARS + 100,
            "{}",
            text.len()
        );
        assert_eq!(tail("abcé", 2), "cé");
        assert_eq!(tail("ab", 5), "ab");
        assert_eq!(tail("ab", 0), "");
    }
}
