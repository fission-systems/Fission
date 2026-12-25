use super::*;
use crate::process::read_output;
use crate::protocol::{request_id_in_prefix, tail};
use serde_json::json;
#[cfg(unix)]
use std::io::Write;
use std::io::{self, Read};
use std::process::Command;
use std::time::Instant;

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

    fn argv(&self, tool: &str, arguments: &Map<String, Value>) -> Result<Vec<String>, ArgvError> {
        if tool != "echo" {
            return Err(ArgvError::UnknownTool(tool.to_string()));
        }
        match arguments.get("text").and_then(Value::as_str) {
            Some(text) => Ok(vec![text.to_string()]),
            None => Err(ArgvError::InvalidArguments("`text` is required".into())),
        }
    }

    fn dropped_item_fields(
        &self,
        _tool: &str,
        _arguments: &Map<String, Value>,
    ) -> &'static [&'static str] {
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
        // No reply either: `serve` only stops request 3.
        Action::Cancel(json!(3))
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
    // Missing or wrong jsonrpc version is rejected.
    let no_version = reply(r#"{"id":10,"method":"ping"}"#);
    assert_eq!(no_version["id"], 10);
    assert_eq!(no_version["error"]["code"], -32600);
    let wrong_version = reply(r#"{"jsonrpc":"1.0","id":11,"method":"ping"}"#);
    assert_eq!(wrong_version["id"], 11);
    assert_eq!(wrong_version["error"]["code"], -32600);
    // Non-string / non-integer request IDs (including null, bool, float) are rejected.
    for bad_id in [
        r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#,
    ] {
        let err = reply(bad_id);
        assert_eq!(err["id"], Value::Null, "{bad_id}");
        assert_eq!(err["error"]["code"], -32600, "{bad_id}");
    }
    // Non-object params are rejected with -32602.
    let bad_params = reply(r#"{"jsonrpc":"2.0","id":12,"method":"ping","params":[]}"#);
    assert_eq!(bad_params["id"], 12);
    assert_eq!(bad_params["error"]["code"], -32602);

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
    let Some(Action::Reply(error)) = protocol.read_message(&mut input, &mut line).unwrap() else {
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
            progress_token: None,
            task_ttl: None,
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
    let expected = json!({"command":"c","data":[{"address":"0x1","other":2}],"ok":true});
    let text: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, expected);
    assert_eq!(result["structuredContent"], expected);

    // With nothing to drop, the envelope passes through byte for byte.
    let list = r#"{"ok":true,"data":[{"noise":1}]}"#;
    let passthrough = tool_result("prog", &[], &format!("{list}\n"), "");
    assert_eq!(passthrough["content"][0]["text"], list);
    assert_eq!(
        passthrough["structuredContent"],
        json!({"ok":true,"data":[{"noise":1}]})
    );
}

#[test]
fn a_failed_envelope_or_no_envelope_is_a_tool_error() {
    let failed = r#"{"ok":false,"error":{"code":"input_not_found"}}"#;
    let result = tool_result("prog", &[], failed, "");
    assert_eq!(result["isError"], true);
    assert_eq!(result["content"][0]["text"], failed);
    assert_eq!(
        result["structuredContent"],
        json!({"ok":false,"error":{"code":"input_not_found"}})
    );
    let none = tool_result("prog", &[], "", "thread 'main' panicked");
    assert_eq!(none["isError"], true);
    assert!(none.get("structuredContent").is_none());
    let text = none["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("panicked"), "{text}");
    assert!(text.starts_with("prog did not print"), "{text}");

    // Bare non-object JSON (like `42` or `[1]`) is not a CLI envelope.
    let scalar = tool_result("prog", &[], "42", "oops");
    assert_eq!(scalar["isError"], true);
    assert!(scalar.get("structuredContent").is_none());
    assert!(
        scalar["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("prog did not print a JSON envelope")
    );
}

#[cfg(unix)]
#[test]
fn missing_envelope_reports_child_exit_status() {
    let server = sh_server(Duration::from_secs(5));
    let reply = server.call(ToolCall {
        id: json!(1),
        tool: "echo".to_string(),
        arguments: arguments(json!({"text": "echo boom >&2; exit 42"})),
        progress_token: None,
        task_ttl: None,
    });
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(reply["result"]["isError"], true);
    assert!(text.contains("exit code 42"), "{text}");
    assert!(text.contains("boom"), "{text}");
}

/// `Echo` that also removes a variable every cargo-run test process has.
#[cfg(unix)]
struct EchoNoManifestDir;

#[cfg(unix)]
impl ToolRunner for EchoNoManifestDir {
    fn tools(&self) -> Vec<Value> {
        Echo.tools()
    }

    fn argv(&self, tool: &str, arguments: &Map<String, Value>) -> Result<Vec<String>, ArgvError> {
        Echo.argv(tool, arguments)
    }

    fn removed_env_vars(&self) -> &'static [&'static str] {
        &["CARGO_MANIFEST_DIR"]
    }
}

#[cfg(unix)]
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
        progress_token: None,
        task_ttl: None,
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
    let text: Value = serde_json::from_str(call["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, json!({"ok": true, "data": [{"a": 1}]}));
    assert_eq!(
        call["structuredContent"],
        json!({"ok": true, "data": [{"a": 1}]})
    );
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
        progress_token: None,
        task_ttl: None,
    });
    assert_eq!(reply["result"]["isError"], true);
    assert_eq!(
        reply["result"]["content"][0]["text"],
        "the tool timed out after 0 seconds"
    );
}

/// A `ToolRunner` can override the per-call timeout beyond `ChildCommand::timeout`.
#[cfg(unix)]
#[test]
fn per_call_timeout_overrides_child_default() {
    struct ShortTimeoutEcho;
    impl ToolRunner for ShortTimeoutEcho {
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

        fn call_timeout(&self, _tool: &str, _arguments: &Map<String, Value>) -> Option<Duration> {
            Some(Duration::from_millis(120))
        }
    }

    let server = Server {
        info: INFO,
        runner: ShortTimeoutEcho,
        child: ChildCommand {
            program: PathBuf::from("sh"),
            display_name: "the tool".to_string(),
            leading_args: vec![OsString::from("-c")],
            timeout: Duration::from_secs(30),
        },
    };
    let started = Instant::now();
    let reply = server.call(ToolCall {
        id: json!(1),
        tool: "echo".to_string(),
        arguments: arguments(json!({"text": "sleep 5"})),
        progress_token: None,
        task_ttl: None,
    });
    assert_eq!(reply["result"]["isError"], true);
    assert!(
        reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("timed out"),
        "{reply}"
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

/// If a worker unwinds mid-call, `AdmittedGuard` still releases the admission slot.
#[test]
fn worker_panic_releases_admission_slot() {
    crate::server::verify_admitted_guard_cleans_up_on_panic();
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
    let Some(Action::Reply(error)) = protocol.read_message(&mut input, &mut line).unwrap() else {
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
#[cfg(unix)]
struct Replies(std::sync::mpsc::Sender<Value>, Vec<u8>);

#[cfg(unix)]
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

#[cfg(unix)]
struct Client {
    input: Option<io::PipeWriter>,
    replies: std::sync::mpsc::Receiver<Value>,
    server: Option<thread::JoinHandle<anyhow::Result<()>>>,
}

#[cfg(unix)]
impl Client {
    fn start(limits: ServerLimits) -> Self {
        let (reader, writer) = io::pipe().unwrap();
        let (send, replies) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            sh_server(Duration::from_secs(30)).serve_with_limits(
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

#[cfg(unix)]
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

#[cfg(unix)]
fn limits(workers: usize, max_admitted: usize, queue_wait: Duration) -> ServerLimits {
    ServerLimits {
        workers,
        max_admitted,
        queue_wait,
        ..ServerLimits::default()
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

/// After a timeout, `child.wait()` must have reaped the direct child.
/// Deleting that wait leaves a zombie and this test fails (issue #1950).
#[cfg(unix)]
#[test]
fn a_timed_out_child_is_reaped() {
    let pid_path = scratch_file("reap");
    let _ = std::fs::remove_file(&pid_path);
    let script = format!(
        "echo $$ > '{}'; exec sleep 30",
        pid_path.to_string_lossy().replace('\'', "'\\''")
    );
    let mut command = Command::new("sh");
    command.arg("-c").arg(&script);
    let output = output_with_timeout(&mut command, Duration::from_millis(200)).unwrap();
    assert!(output.is_none(), "expected a timeout, got {output:?}");
    let pid_text = std::fs::read_to_string(&pid_path).expect("child wrote its pid");
    let _ = std::fs::remove_file(&pid_path);
    let pid: libc::pid_t = pid_text.trim().parse().expect("pid");
    // SAFETY: WNOHANG status query for a pid this test recorded itself.
    let waited = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
    assert_eq!(
        waited, -1,
        "child {pid} was still waitable (not reaped); got {waited}"
    );
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD),
        "expected ECHILD after reap, got {}",
        io::Error::last_os_error()
    );
}

/// A timeout must kill Windows grandchildren via the Job Object, not only
/// return promptly. Elapsed-time alone is not enough: after a timeout the
/// reader threads are not joined, so `child.wait()` returns when `cmd` dies
/// even if a grandchild is still running. The call times out after 2s and the
/// grandchild writes `started` immediately and `done` after ~5s; we wait for
/// `started` so the launch is not raced, then wait past the `done` delay and
/// assert `done` is absent. Positive control: skipping `Job::contain` makes
/// `done` appear.
#[cfg(windows)]
#[test]
fn a_timeout_kills_the_grandchildren() {
    let started = scratch_file("win-gc-started");
    let done = scratch_file("win-gc-done");
    let helper = scratch_file("win-gc-helper").with_extension("cmd");
    let _ = std::fs::remove_file(&started);
    let _ = std::fs::remove_file(&done);
    // A .cmd helper avoids nested `cmd /C` quoting. `start /B` launches the
    // grandchild; the parent then sleeps via ping so the call times out.
    // `scratch_file` paths have no spaces, so bare redirection is safe.
    let helper_body = format!(
        "@echo off\r\n\
         start /B cmd /C \"(echo started)>{0} & ping -n 6 127.0.0.1 >NUL & (echo done)>{1}\"\r\n\
         ping -n 30 127.0.0.1 >NUL\r\n",
        started.display(),
        done.display()
    );
    std::fs::write(&helper, helper_body).expect("write helper");
    let mut command = Command::new("cmd");
    command.args(["/C", helper.to_str().expect("utf-8 helper path")]);
    let output = output_with_timeout(&mut command, Duration::from_secs(2)).unwrap();
    assert!(output.is_none(), "expected a timeout, got {output:?}");
    let wait_started = Instant::now();
    while !started.exists() {
        assert!(
            wait_started.elapsed() < Duration::from_secs(3),
            "grandchild never created {}",
            started.display()
        );
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_secs(6));
    assert!(
        !done.exists(),
        "grandchild outlived the timeout and wrote {}",
        done.display()
    );
    let _ = std::fs::remove_file(&started);
    let _ = std::fs::remove_file(&done);
    let _ = std::fs::remove_file(&helper);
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

    // Through `Server::call`, the error identifies which stream overflowed and its limit.
    let reply = sh_server(Duration::from_secs(5)).call(ToolCall {
        id: json!(1),
        tool: "echo".to_string(),
        arguments: arguments(json!({
            "text": format!("head -c {} /dev/zero; sleep 10", MAX_CHILD_OUTPUT_BYTES + 1)
        })),
        progress_token: None,
        task_ttl: None,
    });
    assert_eq!(reply["result"]["isError"], true);
    let msg = reply["result"]["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("stdout exceeded"), "{msg}");
    assert!(msg.contains(&MAX_CHILD_OUTPUT_BYTES.to_string()), "{msg}");
}

#[test]
fn oversized_child_output_is_rejected() {
    assert!(
        read_output(
            io::repeat(0).take(MAX_CHILD_OUTPUT_BYTES as u64 + 10),
            MAX_CHILD_OUTPUT_BYTES
        )
        .is_err()
    );
}

/// When the client's output stream breaks, queued calls are aborted and not spawned.
#[cfg(unix)]
#[test]
fn broken_output_aborts_queued_calls_without_spawning() {
    struct FailWrite;
    impl io::Write for FailWrite {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let file = scratch_file("broken-pipe");
    let server = sh_server(Duration::from_secs(5));
    let input = [
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.to_string(),
        format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"echo","arguments":{{"text":"touch '{}'"}}}}}}"#,
            file.display()
        ),
    ]
    .join("\n");
    server
        .serve_with_limits(
            limits(1, 2, Duration::from_secs(5)),
            input.as_bytes(),
            FailWrite,
        )
        .unwrap();
    assert!(!file.exists(), "queued call spawned after output broke");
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

#[cfg(unix)]
struct RichRunner;

#[cfg(unix)]
impl ToolRunner for RichRunner {
    fn tools(&self) -> Vec<Value> {
        vec![
            json!({ "name": "t1", "inputSchema": { "type": "object", "properties": {} } }),
            json!({ "name": "t2", "inputSchema": { "type": "object", "properties": {} } }),
            json!({ "name": "t3", "inputSchema": { "type": "object", "properties": {} } }),
        ]
    }

    fn argv(&self, tool: &str, _arguments: &Map<String, Value>) -> Result<Vec<String>, ArgvError> {
        match tool {
            "t1" | "t2" | "t3" => Ok(vec![r#"printf '{"ok":true}'"#.to_string()]),
            other => Err(ArgvError::UnknownTool(other.to_string())),
        }
    }

    fn resources(&self) -> Vec<Resource> {
        vec![
            Resource {
                uri: "mem://a".to_string(),
                name: "a".to_string(),
                title: Some("Alpha".to_string()),
                description: Some("First resource".to_string()),
                mime_type: Some("text/plain".to_string()),
            },
            Resource {
                uri: "mem://b".to_string(),
                name: "b".to_string(),
                title: None,
                description: None,
                mime_type: None,
            },
        ]
    }

    fn read_resource(&self, uri: &str) -> Result<Vec<ResourceContents>, ResourceError> {
        match uri {
            "mem://a" => Ok(vec![ResourceContents::text(
                uri,
                Some("text/plain"),
                "alpha-body",
            )]),
            "mem://b" => Ok(vec![ResourceContents::text(uri, None, "beta-body")]),
            other if other.starts_with("mem://item/") => Ok(vec![ResourceContents::text(
                uri,
                Some("text/plain"),
                format!("item:{}", &other["mem://item/".len()..]),
            )]),
            other => Err(ResourceError::NotFound(other.to_string())),
        }
    }

    fn resource_templates(&self) -> Vec<ResourceTemplate> {
        vec![ResourceTemplate {
            uri_template: "mem://item/{id}".to_string(),
            name: "item".to_string(),
            title: Some("Item by id".to_string()),
            description: Some("Reads a dynamic item".to_string()),
            mime_type: Some("text/plain".to_string()),
        }]
    }

    fn prompts(&self) -> Vec<Prompt> {
        vec![Prompt {
            name: "greet".to_string(),
            title: Some("Greet".to_string()),
            description: Some("Say hello".to_string()),
            arguments: vec![PromptArgument {
                name: "who".to_string(),
                description: Some("Target name".to_string()),
                required: true,
            }],
        }]
    }

    fn get_prompt(
        &self,
        name: &str,
        arguments: &Map<String, Value>,
    ) -> Result<PromptResult, PromptError> {
        if name != "greet" {
            return Err(PromptError::UnknownPrompt(name.to_string()));
        }
        let Some(who) = arguments.get("who").and_then(Value::as_str) else {
            return Err(PromptError::InvalidArguments("`who` is required".into()));
        };
        Ok(PromptResult {
            description: Some("Greeting".to_string()),
            messages: vec![PromptMessage::user(format!("Hello, {who}"))],
        })
    }

    fn complete(
        &self,
        reference: &CompletionRef,
        argument: &CompletionArgument,
        _context: &Map<String, Value>,
    ) -> CompletionResult {
        let candidates: &[&str] = match (reference, argument.name.as_str()) {
            (CompletionRef::Prompt { name }, "who") if name == "greet" => &["world", "rust", "mcp"],
            (CompletionRef::Resource { uri }, "id") if uri == "mem://item/{id}" => {
                &["alpha", "beta", "gamma"]
            }
            _ => &[],
        };
        let values = candidates
            .iter()
            .filter(|c| c.starts_with(&argument.value))
            .map(|c| (*c).to_string())
            .collect();
        CompletionResult::from_values(values)
    }
}

#[cfg(unix)]
#[test]
fn resources_prompts_logging_progress_and_pagination_work_end_to_end() {
    let server = Server {
        info: INFO,
        runner: RichRunner,
        child: ChildCommand {
            program: PathBuf::from("sh"),
            display_name: "sh".to_string(),
            leading_args: vec![OsString::from("-c")],
            timeout: Duration::from_secs(5),
        },
    };
    let limits = ServerLimits {
        workers: 1,
        page_size: Some(2),
        ..ServerLimits::default()
    };
    let input = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"cursor":"2"}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{"cursor":"bad"}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"resources/list"}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"mem://a"}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"mem://missing"}}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"resources/templates/list"}"#,
        r#"{"jsonrpc":"2.0","id":9,"method":"prompts/list"}"#,
        r#"{"jsonrpc":"2.0","id":10,"method":"prompts/get","params":{"name":"greet","arguments":{"who":"world"}}}"#,
        r#"{"jsonrpc":"2.0","id":11,"method":"prompts/get","params":{"name":"greet","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":12,"method":"logging/setLevel","params":{"level":"info"}}"#,
        r#"{"jsonrpc":"2.0","id":13,"method":"logging/setLevel","params":{"level":"bogus"}}"#,
        r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"t1","arguments":{},"_meta":{"progressToken":"tok-1"}}}"#,
        r#"{"jsonrpc":"2.0","id":15,"method":"resources/read","params":{"uri":"mem://item/42"}}"#,
        r#"{"jsonrpc":"2.0","id":16,"method":"completion/complete","params":{"ref":{"type":"ref/prompt","name":"greet"},"argument":{"name":"who","value":"r"}}}"#,
        r#"{"jsonrpc":"2.0","id":17,"method":"completion/complete","params":{"ref":{"type":"ref/resource","uri":"mem://item/{id}"},"argument":{"name":"id","value":"al"}}}"#,
    ]
    .join("\n");
    let mut output = Vec::new();
    server
        .serve_with_limits(limits, input.as_bytes(), &mut output)
        .unwrap();
    let messages: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let by_id = |id: i64| {
        messages
            .iter()
            .find(|m| m.get("id") == Some(&json!(id)))
            .unwrap_or_else(|| panic!("missing reply {id}: {messages:?}"))
            .clone()
    };

    let init = &by_id(1)["result"];
    assert_eq!(init["capabilities"]["resources"]["listChanged"], false);
    assert_eq!(init["capabilities"]["prompts"]["listChanged"], false);
    assert!(init["capabilities"]["completions"].is_object());
    assert!(init["capabilities"]["logging"].is_object());
    assert!(init["capabilities"]["tasks"].is_object());

    assert_eq!(by_id(2)["result"]["tools"].as_array().unwrap().len(), 2);
    assert_eq!(by_id(2)["result"]["nextCursor"], "2");
    assert_eq!(by_id(3)["result"]["tools"].as_array().unwrap().len(), 1);
    assert!(by_id(3)["result"].get("nextCursor").is_none());
    assert_eq!(by_id(4)["error"]["code"], -32602);

    assert_eq!(by_id(5)["result"]["resources"].as_array().unwrap().len(), 2);
    assert_eq!(by_id(6)["result"]["contents"][0]["text"], "alpha-body");
    assert_eq!(by_id(7)["error"]["code"], -32002);
    assert_eq!(
        by_id(8)["result"]["resourceTemplates"][0]["uriTemplate"],
        "mem://item/{id}"
    );
    assert_eq!(by_id(15)["result"]["contents"][0]["text"], "item:42");
    assert_eq!(by_id(16)["result"]["completion"]["values"], json!(["rust"]));
    assert_eq!(
        by_id(17)["result"]["completion"]["values"],
        json!(["alpha"])
    );

    assert_eq!(by_id(9)["result"]["prompts"][0]["name"], "greet");
    assert_eq!(
        by_id(10)["result"]["messages"][0]["content"]["text"],
        "Hello, world"
    );
    assert_eq!(by_id(11)["error"]["code"], -32602);

    assert_eq!(by_id(12)["result"], json!({}));
    assert_eq!(by_id(13)["error"]["code"], -32602);
    assert_eq!(by_id(14)["result"]["isError"], false);

    let progress: Vec<&Value> = messages
        .iter()
        .filter(|m| m.get("method") == Some(&json!("notifications/progress")))
        .collect();
    assert_eq!(progress.len(), 2, "{messages:?}");
    assert_eq!(progress[0]["params"]["progressToken"], "tok-1");
    assert_eq!(progress[0]["params"]["progress"], 0);
    assert_eq!(progress[1]["params"]["progress"], 2);

    let logs: Vec<&Value> = messages
        .iter()
        .filter(|m| m.get("method") == Some(&json!("notifications/message")))
        .collect();
    assert!(
        logs.iter()
            .any(|l| l["params"]["level"] == "info" && l["params"]["data"]["tool"] == "t1"),
        "{logs:?}"
    );
}

#[cfg(unix)]
#[test]
fn task_augmented_calls_support_create_list_get_result_and_cancel() {
    fn reply_for(client: &Client, id: i64) -> Value {
        for _ in 0..8 {
            let msg = client.reply(Duration::from_secs(3));
            if msg.get("id") == Some(&json!(id)) {
                return msg;
            }
        }
        panic!("did not receive reply for id {id}");
    }

    let mut client = Client::start(limits(1, 4, Duration::from_secs(30)));
    // 1. Start a fast task, wait for completion via `tasks/result`, and inspect `tasks/list`.
    client.send(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "echo",
            "arguments": { "text": r#"printf '{"ok":true,"data":[{"v":7}]}'"# },
            "task": { "ttl": 60000 }
        }
    }));
    let created = reply_for(&client, 1);
    let task_id = created["result"]["task"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_string();
    assert_eq!(created["result"]["task"]["status"], "working");
    assert_eq!(created["result"]["task"]["ttl"], 60000);

    client.send(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tasks/result",
        "params": { "taskId": task_id }
    }));
    let result_reply = reply_for(&client, 2);
    assert_eq!(result_reply["result"]["isError"], false, "{result_reply}");
    assert_eq!(
        result_reply["result"]["structuredContent"]["data"][0]["v"],
        7
    );
    assert_eq!(
        result_reply["result"]["_meta"]["io.modelcontextprotocol/related-task"]["taskId"],
        task_id
    );

    client.send(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tasks/get",
        "params": { "taskId": task_id }
    }));
    let got = reply_for(&client, 3);
    assert_eq!(got["result"]["status"], "completed");

    // 2. Start a sleeping task and cancel it via `tasks/cancel`.
    client.send(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "echo",
            "arguments": { "text": "sleep 20" },
            "task": {}
        }
    }));
    let slow_created = reply_for(&client, 4);
    let slow_id = slow_created["result"]["task"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    client.send(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tasks/cancel",
        "params": { "taskId": slow_id }
    }));
    let cancelled_reply = reply_for(&client, 5);
    assert_eq!(cancelled_reply["result"]["status"], "cancelled");

    client.send(json!({"jsonrpc":"2.0","id":6,"method":"tasks/list"}));
    let list_reply = reply_for(&client, 6);
    assert_eq!(list_reply["result"]["tasks"].as_array().unwrap().len(), 2);
    let _ = client.finish();
}
