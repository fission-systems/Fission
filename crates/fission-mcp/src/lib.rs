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
//! The CLI uses rmcp's local stdio transport. Analysis runs in a separate
//! process with a time limit and bounded stdout/stderr. This process boundary
//! is for fault containment; the child retains the local user's OS permissions.
//!
//! This is a library linked into the one `fission_cli` binary, not a server
//! binary of its own: the server and the CLI it runs always come from the same
//! build.

// A wasm build (fission-wasm links fission-cli) has no stdio server, so the
// supervisor behind it goes unused there.
#![cfg_attr(target_family = "wasm", allow(dead_code))]

#[cfg(all(feature = "http", target_os = "linux"))]
mod http;
#[cfg(not(target_family = "wasm"))]
mod sdk;
#[cfg(all(feature = "http", target_os = "linux"))]
pub use http::HttpConfig;

use anyhow::Result;
use serde_json::{Map, Value, json};
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Upper bound on tool workers even on machines with many cores.
pub const MAX_CONCURRENT_CALLS: usize = 4;

/// Wall-clock limit for a tool child unless the caller sets another.
pub const DEFAULT_CALL_TIMEOUT_SECS: u64 = 120;
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_CHILD_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// How much of a child's stdout and stderr an error quotes, in characters.
const DIAGNOSTIC_TAIL_CHARS: usize = 2000;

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

/// A tool result the agent reads as a failed call.
pub fn tool_error(text: impl Into<String>) -> Value {
    json!({ "content": [{ "type": "text", "text": text.into() }], "isError": true })
}

/// The text an agent gets back for one envelope: the child's stdout, unless
/// `dropped` names per-item fields to remove from `data`. When there is no
/// envelope, the error names the child (`program`) and quotes the end of its
/// stdout and stderr.
pub fn tool_result(program: &str, dropped: &[&str], stdout: &str, stderr: &str) -> Value {
    let text = stdout.trim();
    let envelope = serde_json::from_str::<Value>(text).ok();
    let Some((mut envelope, ok)) =
        envelope.and_then(|e| e.get("ok").and_then(Value::as_bool).map(|ok| (e, ok)))
    else {
        return tool_error(format!(
            "{program} did not print a JSON envelope.\nstdout (end): {}\nstderr (end): {}",
            tail(text, DIAGNOSTIC_TAIL_CHARS),
            tail(stderr.trim(), DIAGNOSTIC_TAIL_CHARS)
        ));
    };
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

/// The process every tool call runs.
#[derive(Debug, Clone)]
pub struct ChildCommand {
    pub program: PathBuf,
    /// How messages to the agent name the program.
    pub display_name: String,
    /// Arguments before each call's own command line.
    pub leading_args: Vec<OsString>,
    pub timeout: Duration,
    pub clear_environment: bool,
}

/// A tools-only MCP server whose calls run as child processes.
pub struct Server<R> {
    pub info: ServerInfo,
    pub runner: R,
    pub child: ChildCommand,
}

impl<R: ToolRunner> Server<R> {
    fn run_tool(&self, tool: &str, argv: Vec<String>, cancelled: impl Fn() -> bool) -> Value {
        let child = &self.child;
        let mut command = Command::new(&child.program);
        if child.clear_environment {
            command.env_clear();
        }
        command.args(&child.leading_args).args(&argv);
        match output_until(&mut command, child.timeout, &cancelled) {
            Ok(Some(output)) => tool_result(
                &child.display_name,
                self.runner.dropped_item_fields(tool),
                &String::from_utf8_lossy(&output.stdout),
                &String::from_utf8_lossy(&output.stderr),
            ),
            Ok(None) if cancelled() => tool_error("tool call cancelled"),
            Ok(None) => tool_error(format!(
                "{} timed out after {} seconds",
                child.display_name,
                child.timeout.as_secs()
            )),
            Err(error) => tool_error(format!("cannot run {}: {error}", child.display_name)),
        }
    }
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

/// Run a child with bounded output and a deadline. On Unix the process group
/// is stopped when the deadline expires.
#[cfg(test)]
fn output_with_timeout(command: &mut Command, timeout: Duration) -> io::Result<Option<Output>> {
    output_until(command, timeout, &|| false)
}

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
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(command, 0);
    let mut child = command.spawn()?;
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
        // Delay reaping until both readers finish, so the deadline still
        // applies and the process-group ID cannot be reused before cleanup.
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
        kill_tree(&mut child);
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

/// Stop the child and, on Unix, every process in its group.
fn kill_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(group) = libc::pid_t::try_from(child.id()) {
        // SAFETY: killpg only sends a signal; the group is the one the child
        // was spawned into (process_group(0) in output_until), so it
        // holds no unrelated process.
        unsafe {
            libc::killpg(group, libc::SIGKILL);
        }
    }
    let _ = child.kill();
}

/// A wasm build has no stdio server: tokio and rmcp are native only.
#[cfg(target_family = "wasm")]
impl<R: ToolRunner + Send + 'static> Server<R> {
    pub fn serve_stdio(self) -> Result<()> {
        anyhow::bail!("the MCP server is not available in a WebAssembly build")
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

    struct NoTools;

    impl ToolRunner for NoTools {
        fn tools(&self) -> Vec<Value> {
            Vec::new()
        }

        fn argv(&self, tool: &str, _: &Map<String, Value>) -> Result<Vec<String>, ArgvError> {
            Err(ArgvError::UnknownTool(tool.to_owned()))
        }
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

    /// The deadline still applies after the direct child exits if a
    /// descendant inherited its output pipes.
    #[cfg(unix)]
    #[test]
    fn a_grandchild_holding_the_pipes_does_not_outlive_the_timeout() {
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

    #[cfg(unix)]
    #[test]
    fn a_running_child_is_stopped_on_cancellation() {
        let mut command = Command::new("sleep");
        command.arg("5");
        let started = Instant::now();
        let result = output_until(&mut command, Duration::from_secs(10), &|| {
            started.elapsed() >= Duration::from_millis(100)
        })
        .unwrap();
        assert!(result.is_none());
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[cfg(unix)]
    #[test]
    fn an_output_limit_stops_the_worker_without_waiting_for_the_deadline() {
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
    fn oversized_child_output_is_rejected_without_draining_it_into_memory() {
        let error = read_output(io::repeat(0)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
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
        for stdout in ["partial stdout", r#"{"unexpected":"partial stdout"}"#] {
            let none = tool_result("prog", &[], stdout, "thread 'main' panicked");
            assert_eq!(none["isError"], true);
            let text = none["content"][0]["text"].as_str().unwrap();
            assert!(
                text.starts_with("prog did not print a JSON envelope."),
                "{text}"
            );
            assert!(text.contains("partial stdout"), "{text}");
            assert!(text.contains("panicked"), "{text}");
        }
    }

    /// The quoted output is the end of each stream, bounded in characters.
    #[test]
    fn a_missing_envelope_quotes_a_bounded_tail() {
        let stdout = format!("{}STDOUT-END", "o".repeat(10_000));
        let stderr = format!("{}é-STDERR-END", "e".repeat(10_000));
        let result = tool_result("prog", &[], &stdout, &stderr);
        let text = result["content"][0]["text"].as_str().unwrap();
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

    /// A timeout stops the whole process group, not only the direct child:
    /// a background grandchild that left the pipes must die too.
    #[cfg(unix)]
    #[test]
    fn a_timeout_kills_the_grandchildren() {
        let file = std::env::temp_dir().join(format!(
            "fission-mcp-group-{}-{:?}",
            std::process::id(),
            Instant::now()
        ));
        let script = format!(
            "sleep 30 </dev/null >/dev/null 2>&1 & echo $! > '{}'; wait",
            file.display()
        );
        let mut command = Command::new("sh");
        command.args(["-c", &script]);
        let output = output_with_timeout(&mut command, Duration::from_millis(300)).unwrap();
        assert!(output.is_none(), "expected a timeout, got {output:?}");
        let pid: libc::pid_t = std::fs::read_to_string(&file)
            .expect("the grandchild's pid")
            .trim()
            .parse()
            .unwrap();
        let _ = std::fs::remove_file(&file);
        let started = Instant::now();
        // SAFETY: signal 0 only checks that the process exists.
        while unsafe { libc::kill(pid, 0) } == 0 {
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "grandchild {pid} outlived the timeout"
            );
            thread::sleep(Duration::from_millis(10));
        }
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
    fn a_call_past_its_timeout_names_the_program() {
        let server = Server {
            info: INFO,
            runner: NoTools,
            child: ChildCommand {
                program: PathBuf::from("sh"),
                display_name: "the tool".to_string(),
                leading_args: vec![OsString::from("-c")],
                timeout: Duration::from_millis(100),
                clear_environment: false,
            },
        };
        let reply = server.run_tool("test", vec!["sleep 5".into()], || false);
        assert_eq!(reply["isError"], true);
        assert_eq!(
            reply["content"][0]["text"],
            "the tool timed out after 0 seconds"
        );
    }
}
