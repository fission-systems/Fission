//! `fission_cli mcp`: an MCP client's session, end to end, against the
//! checked-in fixture. Every tool must return what the command it stands for
//! returns (`docs/proposals/2026-12-04-agent-plugin-and-mcp.md`).

use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-dir/testdata/ground_truth_fixture.elf"
);
/// `pick(b, x)` in `ground_truth_fixture.c`.
const PICK: &str = "0x2014e0";

/// Send `messages` to one server, close stdin, and return its replies by id.
fn session(messages: &[Value]) -> HashMap<String, Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["--no-db", "mcp"])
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
    ]);
    // Every request is answered once, and the notification is not.
    let mut ids: Vec<&String> = replies.keys().collect();
    ids.sort();
    assert_eq!(ids, ["1", "2", "3", "4", "5", "6", "7", "8", "9"]);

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
    assert_eq!(
        tools,
        ["info", "list_functions", "decompile", "xrefs", "verify"]
    );

    // decompile: the contract call's data, without the two telemetry fields,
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
    assert_eq!(replies["2"]["error"]["code"], -32600);
    assert_eq!(replies["3"]["result"], json!({}));
    assert_eq!(replies["4"]["error"]["code"], -32602);
}
