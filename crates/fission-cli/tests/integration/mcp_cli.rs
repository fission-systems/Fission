//! `fission_cli mcp`: an MCP client's session, end to end, against the
//! checked-in fixture. Every tool must return what the command it stands for
//! returns (`docs/proposals/2026-12-04-agent-plugin-and-mcp.md`).

use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-dir/fixtures/ground_truth_fixture.elf"
);
/// `pick(b, x)` in `ground_truth_fixture.c`.
const PICK: &str = "0x2014e0";
/// The planted-bug ELF of `fission-fuzz`: `parse` writes through a pointer
/// derived from its input after the four bytes `FZ!\x7f`.
const PLANTED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-fuzz/fixtures/planted_x64.elf"
);

/// Send `messages` to one server, close stdin, and return its replies by id.
fn session(messages: &[Value]) -> HashMap<String, Value> {
    session_with(&["--no-db", "mcp"], messages)
}

/// [`session`] with the server's own command line.
fn session_with(args: &[&str], messages: &[Value]) -> HashMap<String, Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start fission_cli mcp");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        for message in messages {
            writeln!(stdin, "{message}").expect("write a message");
        }
    }
    let output = child.wait_with_output().expect("wait for the server");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout)
        .expect("utf-8")
        .lines()
        .map(|line| {
            let reply: Value = serde_json::from_str(line).unwrap_or_else(|error| {
                panic!("not one JSON-RPC message per line ({error}): {line}")
            });
            assert_eq!(reply["jsonrpc"], "2.0", "{reply}");
            (reply["id"].to_string(), reply)
        })
        .collect()
}

fn call(id: u64, tool: &str, arguments: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": tool, "arguments": arguments}})
}

/// The envelope a tool returned, and whether the result was flagged an error.
fn envelope(replies: &HashMap<String, Value>, id: u64) -> (Value, bool) {
    let result = &replies[&id.to_string()]["result"];
    let text = result["content"][0]["text"].as_str().expect("text content");
    let is_error = result["isError"].as_bool().expect("isError");
    (
        serde_json::from_str(text).unwrap_or_else(|e| panic!("{e}: {text}")),
        is_error,
    )
}

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli")
}

#[test]
fn an_mcp_session_answers_what_the_cli_answers() {
    let replies = session(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        call(3, "decompile", json!({"binary": FIXTURE, "address": PICK})),
        call(4, "list_functions", json!({"binary": FIXTURE})),
        call(5, "xrefs", json!({"binary": FIXTURE, "to": PICK})),
        call(
            6,
            "verify",
            json!({"binary": FIXTURE, "address": PICK, "tier": "concrete"}),
        ),
        call(7, "info", json!({"binary": FIXTURE})),
        call(8, "info", json!({"binary": "no-such-file.elf"})),
        call(9, "decompile", json!({"binary": FIXTURE})),
        call(
            10,
            "decompile",
            json!({"binary": FIXTURE, "address": PICK, "details": true}),
        ),
    ]);
    // Every request is answered once, and the notification is not.
    let mut ids: Vec<&String> = replies.keys().collect();
    ids.sort();
    assert_eq!(ids, ["1", "10", "2", "3", "4", "5", "6", "7", "8", "9"]);

    assert_eq!(replies["1"]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(
        replies["1"]["result"]["capabilities"]["tools"]["listChanged"],
        false
    );
    assert_eq!(replies["1"]["result"]["serverInfo"]["name"], "fission");
    assert_eq!(
        replies["1"]["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert!(
        replies["1"]["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("fission_cli skill")
    );
    let tools: Vec<&str> = replies["2"]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    // The first five keep their names and order; the rest follow.
    assert_eq!(
        tools[..5],
        ["info", "list_functions", "decompile", "xrefs", "verify"]
    );
    assert_eq!(tools.len(), 28, "{tools:?}");
    for tool in ["fuzz", "call", "sandbox", "patch", "disassemble", "strings"] {
        assert!(tools.contains(&tool), "{tool} is not offered: {tools:?}");
    }
    for tool in ["debug", "script", "mcp", "schema", "skill"] {
        assert!(!tools.contains(&tool), "{tool} must not be a tool");
    }

    // decompile: the contract call's data, without the two telemetry fields
    // and, unless `details` is asked, without the variable and line metadata;
    // and the same C the plain command prints.
    let (decompiled, is_error) = envelope(&replies, 3);
    assert!(!is_error, "{decompiled}");
    assert_eq!(decompiled["command"], "decomp");
    let direct = cli(&[
        "--no-db",
        "--contract",
        "v1",
        "decomp",
        FIXTURE,
        "--addr",
        PICK,
        "--json",
    ]);
    let mut direct: Value = serde_json::from_slice(&direct.stdout).expect("contract json");
    for item in direct["data"].as_array_mut().unwrap() {
        let item = item.as_object_mut().unwrap();
        assert!(item.remove("preview_build_stats").is_some());
        item.remove("preview_hint_stats");
    }
    let (detailed, is_error) = envelope(&replies, 10);
    assert!(!is_error, "{detailed}");
    assert_eq!(detailed["data"], direct["data"]);
    for item in direct["data"].as_array_mut().unwrap() {
        let item = item.as_object_mut().unwrap();
        assert!(item.remove("variables").is_some());
        item.remove("line_mappings");
    }
    assert_eq!(decompiled["data"], direct["data"]);
    let plain = cli(&["--no-db", "decomp", FIXTURE, "--addr", PICK, "--no-header"]);
    let code = decompiled["data"][0]["code"].as_str().expect("code");
    assert!(code.contains("pick"), "{code}");
    assert_eq!(
        code.trim_end(),
        String::from_utf8_lossy(&plain.stdout).trim_end()
    );

    let (listed, is_error) = envelope(&replies, 4);
    assert!(!is_error);
    assert!(
        listed["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["address"] == PICK && f["name"] == "pick"),
        "{listed}"
    );

    for (id, command) in [(5, "xrefs"), (6, "verify"), (7, "info")] {
        let (body, is_error) = envelope(&replies, id);
        assert!(!is_error, "{body}");
        assert_eq!(body["command"], command);
        assert_eq!(body["ok"], true);
    }
    let (verified, _) = envelope(&replies, 6);
    assert!(
        verified["data"]["tiers"]["concrete"].is_object(),
        "{verified}"
    );

    // A failed command is a tool error that carries the contract's error code.
    let (missing, is_error) = envelope(&replies, 8);
    assert!(is_error);
    assert_eq!(missing["error"]["code"], "input_not_found");

    // Bad arguments are a tool error in words, not a protocol error.
    let bad = &replies["9"]["result"];
    assert_eq!(bad["isError"], true);
    assert!(
        bad["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("exactly one")
    );
}

/// The contract flag (or variable) must not wrap the server in one envelope.
#[test]
fn contract_mode_does_not_capture_the_server() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["--contract", "v1", "mcp"])
        .env("FISSION_CONTRACT", "v1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start fission_cli mcp");
    writeln!(
        child.stdin.take().unwrap(),
        r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let reply: Value = serde_json::from_slice(&output.stdout).expect("one reply");
    assert_eq!(reply, json!({"jsonrpc": "2.0", "id": 1, "result": {}}));
}

#[test]
fn an_oversized_mcp_message_does_not_block_the_next_request() {
    let replies = session(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "ping",
            "params": {"padding": "x".repeat(1024 * 1024)}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
        call(4, "not_a_fission_tool", json!({})),
    ]);

    assert_eq!(replies["1"]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(
        replies["1"]["result"]["capabilities"]["resources"]["listChanged"],
        false
    );
    assert_eq!(
        replies["1"]["result"]["capabilities"]["prompts"]["listChanged"],
        false
    );
    assert!(replies["1"]["result"]["capabilities"]["logging"].is_object());
    assert!(replies["1"]["result"]["capabilities"]["completions"].is_object());
    assert!(replies["1"]["result"]["capabilities"]["tasks"].is_object());
    assert_eq!(replies["2"]["error"]["code"], -32600);
    assert_eq!(replies["3"]["result"], json!({}));
    assert_eq!(replies["4"]["error"]["code"], -32602);
}

#[test]
fn resources_prompts_logging_and_progress_work_over_the_wire() {
    let replies = session(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "resources/list"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "fission://skill"}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "prompts/list"}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "prompts/get", "params": {
            "name": "triage_binary", "arguments": {"binary": FIXTURE}}}),
        json!({"jsonrpc": "2.0", "id": 6, "method": "logging/setLevel", "params": {"level": "warning"}}),
        json!({"jsonrpc": "2.0", "id": 7, "method": "resources/templates/list"}),
        json!({"jsonrpc": "2.0", "id": 8, "method": "resources/read", "params": {"uri": "fission://tool/info"}}),
        json!({"jsonrpc": "2.0", "id": 9, "method": "completion/complete", "params": {
            "ref": {"type": "ref/resource", "uri": "fission://tool/{name}"},
            "argument": {"name": "name", "value": "ver"}}}),
        json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {
            "name": "info", "arguments": {"binary": FIXTURE}, "task": {"ttl": 30000}}}),
        call(
            11,
            "info",
            json!({"binary": FIXTURE, "detections": true, "identity": true}),
        ),
        call(12, "search", json!({"binary": FIXTURE, "crypto": true})),
        call(
            13,
            "decompile",
            json!({"binary": FIXTURE, "address": PICK, "lang": "rust"}),
        ),
    ]);

    assert!(
        replies["2"]["result"]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["uri"] == "fission://skill")
    );
    assert!(
        replies["3"]["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("fission_cli")
    );
    assert_eq!(
        replies["4"]["result"]["prompts"].as_array().unwrap().len(),
        3
    );
    assert!(
        replies["5"]["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains(FIXTURE)
    );
    assert_eq!(replies["6"]["result"], json!({}));
    assert_eq!(
        replies["7"]["result"]["resourceTemplates"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(
        replies["8"]["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"outputSchema\"")
    );
    assert_eq!(
        replies["9"]["result"]["completion"]["values"],
        json!(["verify"])
    );
    assert_eq!(replies["10"]["result"]["task"]["status"], "working");

    for id in [11, 12, 13] {
        let (body, is_error) = envelope(&replies, id);
        assert!(!is_error, "{id}: {body}");
    }
    let (info_rich, _) = envelope(&replies, 11);
    assert!(info_rich["data"]["identity"].is_object(), "{info_rich}");
    let (rust_decomp, _) = envelope(&replies, 13);
    assert!(
        rust_decomp["data"][0]["code"]
            .as_str()
            .unwrap()
            .contains("fn "),
        "{rust_decomp}"
    );
}

/// The tools added after the first five answer what their commands answer,
/// the emulated ones stay inside the emulator and their budgets, and the
/// arguments that would write on the host are refused.
#[test]
fn the_emulator_and_read_only_tools_answer_over_the_wire() {
    let before = fixture_state();
    let replies = session(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        call(
            2,
            "disassemble",
            json!({"binary": FIXTURE, "address": PICK, "count": 3}),
        ),
        call(3, "api", json!({"name": "memcpy"})),
        call(
            4,
            "call",
            json!({"binary": FIXTURE, "address": PICK, "args": ["1", "5", "7"], "max_inst": 100000}),
        ),
        call(
            5,
            "fuzz",
            json!({"binary": PLANTED, "name": "parse", "seed": 1, "execs": 2000,
                   "max_inst": 10000, "max_len": 64, "stop_on_crash": true}),
        ),
        call(
            6,
            "fuzz",
            json!({"binary": PLANTED, "name": "parse", "out": "mcp-fuzz-must-not-exist"}),
        ),
        call(
            7,
            "fuzz",
            json!({"binary": PLANTED, "name": "parse", "execs": 1_000_001}),
        ),
        call(
            8,
            "sandbox",
            json!({"binary": FIXTURE, "max_inst": 50000, "timeout_ms": 20000}),
        ),
        call(
            9,
            "sandbox",
            json!({"binary": FIXTURE, "snapshot_out": "mcp-snapshot-must-not-exist"}),
        ),
        call(
            10,
            "read_bytes",
            json!({"binary": FIXTURE, "address": PICK, "count": 4}),
        ),
        call(11, "resources_status", json!({})),
        call(
            12,
            "patch",
            json!({"binary": FIXTURE, "address": PICK, "nop": 2}),
        ),
    ]);

    let (disassembled, is_error) = envelope(&replies, 2);
    assert!(!is_error, "{disassembled}");
    assert_eq!(disassembled["command"], "disasm");
    assert_eq!(disassembled["data"].as_array().unwrap().len(), 3);
    assert_eq!(disassembled["data"][0]["address"], PICK);

    let (api, is_error) = envelope(&replies, 3);
    assert!(!is_error, "{api}");
    assert_eq!(api["command"], "api");

    let (called, is_error) = envelope(&replies, 4);
    assert!(!is_error, "{called}");
    assert_eq!(called["data"]["outcome"], "returned");

    // The fuzz result carries the crash and the corpus summary with no
    // output directory.
    let (fuzzed, is_error) = envelope(&replies, 5);
    if cfg!(feature = "fuzz") {
        assert!(!is_error, "{fuzzed}");
        assert_eq!(fuzzed["command"], "fuzz");
        let crash = &fuzzed["data"]["crashes"][0];
        assert_eq!(crash["kind"], "memory_fault", "{fuzzed:#}");
        assert_eq!(crash["pc"], "0x401041");
        assert_eq!(crash["reproduced"], true);
        assert!(fuzzed["data"]["corpus"]["entries"].as_u64().unwrap() > 0);
        assert!(fuzzed["data"]["coverage"]["edges"].as_u64().unwrap() > 0);
    } else {
        // A build without the feature says so instead of fuzzing.
        assert!(is_error, "{fuzzed}");
    }

    for (id, needle) in [
        (6, "unknown argument"),
        (7, "at most"),
        (9, "unknown argument"),
    ] {
        let bad = &replies[&id.to_string()]["result"];
        assert_eq!(bad["isError"], true, "{bad}");
        assert!(
            bad["content"][0]["text"].as_str().unwrap().contains(needle),
            "{bad}"
        );
    }
    assert!(!std::path::Path::new("mcp-fuzz-must-not-exist").exists());
    assert!(!std::path::Path::new("mcp-snapshot-must-not-exist").exists());

    // `sandbox` always runs under a budget, and says why it stopped.
    let (sandboxed, is_error) = envelope(&replies, 8);
    assert!(!is_error, "{sandboxed}");
    assert_eq!(sandboxed["data"]["metrics"]["exit_reason"], "max_inst");
    assert_eq!(sandboxed["data"]["metrics"]["instructions"], 50000);

    let (bytes, is_error) = envelope(&replies, 10);
    assert!(!is_error, "{bytes}");
    assert_eq!(bytes["command"], "hex");
    let (status, is_error) = envelope(&replies, 11);
    assert!(!is_error, "{status}");

    // `patch` without `output` only reports: the input is untouched and
    // nothing is created.
    let (patched, is_error) = envelope(&replies, 12);
    assert!(!is_error, "{patched}");
    assert_eq!(patched["command"], "patch");
    assert_eq!(
        before,
        fixture_state(),
        "a `patch` without `output` changed or created a file"
    );
}

/// The fixture file (bytes and modification time) and every sibling named
/// after it, so a patched copy written next to it shows up.
fn fixture_state() -> Vec<(String, Vec<u8>, std::time::SystemTime)> {
    let path = std::path::Path::new(FIXTURE);
    let dir = path.parent().expect("fixture directory");
    let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
    let mut state: Vec<_> = std::fs::read_dir(dir)
        .expect("read the fixture directory")
        .map(|entry| entry.expect("directory entry").path())
        .filter(|entry| entry.file_name().unwrap().to_string_lossy().contains(&stem))
        .map(|entry| {
            (
                entry.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&entry).expect("read"),
                std::fs::metadata(&entry)
                    .and_then(|meta| meta.modified())
                    .expect("mtime"),
            )
        })
        .collect();
    state.sort();
    state
}

/// `mcp --tools static`, end to end: it lists only the static tools, answers
/// them as the CLI does, and refuses a tool that runs guest code or writes a
/// file as unknown, so nothing is started for it.
#[test]
fn a_static_server_offers_only_inspection_and_decompilation() {
    let replies = session_with(
        &["--no-db", "mcp", "--tools", "static"],
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"}}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            call(3, "decompile", json!({"binary": FIXTURE, "address": PICK})),
            call(
                4,
                "verify",
                json!({"binary": FIXTURE, "address": PICK, "tier": "concrete"}),
            ),
            call(5, "call", json!({"binary": FIXTURE, "address": PICK})),
            call(6, "sandbox", json!({"binary": FIXTURE})),
            call(7, "fuzz", json!({"binary": PLANTED})),
            call(
                8,
                "patch",
                json!({"binary": FIXTURE, "address": PICK, "nop": 1}),
            ),
        ],
    );
    let tools: Vec<&str> = replies["2"]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(tools.len(), 23, "{tools:?}");
    for tool in ["verify", "call", "sandbox", "fuzz", "patch"] {
        assert!(!tools.contains(&tool), "{tool} is offered: {tools:?}");
    }
    for tool in [
        "info",
        "list_functions",
        "decompile",
        "xrefs",
        "disassemble",
        "model",
    ] {
        assert!(tools.contains(&tool), "{tool} is not offered: {tools:?}");
    }
    assert!(
        !replies["1"]["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("verify")
    );
    for tool in replies["2"]["result"]["tools"].as_array().unwrap() {
        let description = tool["description"].as_str().unwrap();
        assert!(!description.contains("verify"), "{description}");
    }

    let (decompiled, is_error) = envelope(&replies, 3);
    assert!(!is_error, "{decompiled}");
    let direct = cli(&[
        "--no-db",
        "--contract",
        "v1",
        "decomp",
        FIXTURE,
        "--addr",
        PICK,
        "--json",
    ]);
    let direct: Value = serde_json::from_slice(&direct.stdout).expect("contract json");
    assert_eq!(decompiled["data"][0]["code"], direct["data"][0]["code"]);

    for (id, tool) in [
        (4, "verify"),
        (5, "call"),
        (6, "sandbox"),
        (7, "fuzz"),
        (8, "patch"),
    ] {
        let reply = &replies[&id.to_string()];
        assert_eq!(reply["error"]["code"], -32602, "{tool}: {reply}");
        assert_eq!(
            reply["error"]["message"],
            format!("unknown tool: {tool}"),
            "{tool}"
        );
    }
}

/// A model file over MCP: `model` answers what the command answers, one page of
/// rows at a time, `info` gives the summary of the same report, and a tool that
/// loads a program refuses the file with the contract's code.
#[test]
fn a_model_file_is_reported_and_never_loaded_over_the_wire() {
    let inputs = super::model_file_cli::Inputs::new();
    let path = inputs.file(
        "x.gguf",
        &super::model_file_cli::gguf(&["first", "second", "third"]),
    );
    let replies = session(&[
        call(1, "model", json!({"binary": path})),
        call(2, "model", json!({"binary": path, "offset": 1, "limit": 1})),
        call(3, "info", json!({"binary": path})),
        call(4, "decompile", json!({"binary": path, "address": "0x0"})),
        call(5, "model", json!({"binary": FIXTURE})),
        call(6, "model", json!({"binary": path, "limit": 201})),
    ]);

    let (reported, is_error) = envelope(&replies, 1);
    assert!(!is_error, "{reported}");
    assert_eq!(reported["command"], "model");
    assert_eq!(reported["data"]["format"], "gguf");
    assert_eq!(reported["data"]["verdict"], "unknown");
    let direct = cli(&["--contract", "v1", "model", &path, "--json"]);
    let direct: Value = serde_json::from_slice(&direct.stdout).expect("contract json");
    assert_eq!(reported["data"], direct["data"]);

    let (page, _) = envelope(&replies, 2);
    assert_eq!(page["data"]["tensors"]["total"], 3, "{page}");
    assert_eq!(page["data"]["tensors"]["items"][0]["name"], "second");
    assert_eq!(
        page["data"]["tensors"]["items"].as_array().unwrap().len(),
        1
    );

    let (summary, is_error) = envelope(&replies, 3);
    assert!(!is_error, "{summary}");
    assert_eq!(summary["data"]["format"], "gguf");
    assert!(summary["data"].get("tensors").is_none(), "{summary}");

    for (id, code) in [(4, "input_is_model"), (5, "input_not_a_model")] {
        let (refused, is_error) = envelope(&replies, id);
        assert!(is_error, "{refused}");
        assert_eq!(refused["error"]["code"], code, "{refused}");
    }

    let past = &replies["6"]["result"];
    assert_eq!(past["isError"], true, "{past}");
    assert!(
        past["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("at most 200"),
        "{past}"
    );
}

/// A safetensors file of `rows` tensors and `rows` metadata entries whose
/// strings are as long as a report prints them, all backslashes, which grow
/// most on the way to JSON. Each tensor also draws several findings.
fn longest_rows(rows: u64) -> Vec<u8> {
    // Printed as 4 KiB, and as 8 KiB in JSON.
    let long = |index: u64| format!("{index:04}{}", r"\\".repeat(2046));
    let metadata: Vec<String> = (0..rows)
        .map(|index| format!(r#""{}":"{}""#, long(index), long(index)))
        .collect();
    let tensors: Vec<String> = (0..rows)
        .map(|index| {
            // Unknown dtypes, holes between the ranges, ranges past the end of
            // the file and a field the format does not have.
            let (name, begin) = (long(index), 2 * index + 1);
            format!(
                r#""t{name}":{{"dtype":"{name}","shape":[1],"data_offsets":[{begin},{end}],"{name}":0}}"#,
                end = begin + 1
            )
        })
        .collect();
    let header = format!(
        r#"{{"__metadata__":{{{}}},{}}}"#,
        metadata.join(","),
        tensors.join(",")
    );
    let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
    bytes.extend_from_slice(header.as_bytes());
    bytes
}

/// The server drops a result past its output cap, whole. The largest page the
/// tool offers has to fit whatever the file says.
#[test]
fn the_largest_model_page_fits_the_output_cap() {
    let listed = session(&[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})]);
    let model = listed["1"]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "model")
        .expect("the model tool");
    let most = model["inputSchema"]["properties"]["limit"]["maximum"]
        .as_u64()
        .expect("a maximum");

    let inputs = super::model_file_cli::Inputs::new();
    let path = inputs.file("long.safetensors", &longest_rows(most));
    let replies = session(&[call(1, "model", json!({"binary": path, "limit": most}))]);
    let result = &replies["1"]["result"];
    let text = result["content"][0]["text"].as_str().expect("text content");
    let start: String = text.chars().take(300).collect();
    assert_eq!(result["isError"], false, "{start}");

    let report: Value = serde_json::from_str(text).expect("an envelope");
    for listing in ["tensors", "metadata"] {
        let rows = report["data"][listing]["items"].as_array().expect("rows");
        assert_eq!(rows.len() as u64, most, "{listing}");
    }
}
