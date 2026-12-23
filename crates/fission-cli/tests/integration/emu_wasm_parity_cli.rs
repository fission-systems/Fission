//! The wasm module's `emu.*` ops answer what `fission_cli debug --emulator
//! session --json` prints for the same steps: both build the object with the
//! same `session_json` function, and this keeps them from drifting.
//!
//! The scenario is the compress crash (a 1,500-byte argument overflows a
//! `strcpy`): continue to SIGSEGV, then the debugger commands the Studio
//! calls. Only the CLI's own frame fields (`command`, `status`, `error`) are
//! removed from a command's result before comparing; the payload and the
//! `events` it raised are compared whole.
use serde_json::{Value, json};
use std::process::Command;

const COMPRESS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-emulator/fixtures/compress_o2_stripped.elf"
);

fn session(commands: &[String]) -> Vec<Value> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fission_cli"));
    command.args([
        "debug",
        "--emulator",
        "session",
        COMPRESS,
        "--json",
        "--record",
    ]);
    command.args(["--arg", &"A".repeat(1500)]);
    for c in commands {
        command.args(["-c", c]);
    }
    let output = command.output().expect("run the CLI");
    let text = String::from_utf8_lossy(&output.stdout);
    let start = text.rfind("{\n  \"backend\"").expect("report in output");
    let report: Value = serde_json::from_str(&text[start..]).expect("report JSON");
    report["results"].as_array().expect("results").clone()
}

/// The CLI's result without its frame fields.
fn payload(mut result: Value) -> Value {
    let object = result.as_object_mut().expect("result object");
    for key in ["command", "status", "error"] {
        object.remove(key);
    }
    result
}

/// The module's answer, `events` folded in beside the payload as the CLI
/// prints them (a module answer with no events has none; the CLI has `[]`).
fn module(request: Value) -> Value {
    let response = fission_wasm::handle(&request.to_string(), &[]);
    assert_eq!(response["status"], "ok", "{request} -> {response}");
    let mut result = response["result"].clone();
    result["events"] = response.get("events").cloned().unwrap_or(json!([]));
    result
}

fn slot_of(regs: &Value) -> u64 {
    let rsp = regs["registers"]["rsp"].as_str().expect("rsp");
    u64::from_str_radix(rsp.trim_start_matches("0x"), 16).expect("hex") - 8
}

#[test]
fn debugger_ops_answer_what_the_session_command_prints() {
    let probe = session(&["continue".to_string(), "regs".to_string()]);
    let slot = slot_of(&probe[1]);

    let steps: Vec<(String, Value)> = vec![
        (
            "continue".into(),
            json!({"op": "emu.continue", "budget": 5_000_000}),
        ),
        ("regs".into(), json!({"op": "emu.read_regs"})),
        ("backtrace".into(), json!({"op": "emu.backtrace"})),
        ("output".into(), json!({"op": "emu.output"})),
        ("maps".into(), json!({"op": "emu.maps"})),
        (
            "read 0x0 -s 4 --partial".into(),
            json!({"op": "emu.read_mem", "address": 0, "size": 4, "partial": true}),
        ),
        (
            format!("read 0x{slot:x} -s 8"),
            json!({"op": "emu.read_mem", "address": slot, "size": 8}),
        ),
        (
            format!("mem-bp 0x{slot:x} -s 8 -k write"),
            json!({"op": "emu.set_watchpoint", "address": slot, "size": 8}),
        ),
        (
            "reverse-continue".into(),
            json!({"op": "emu.reverse_continue"}),
        ),
        ("backtrace".into(), json!({"op": "emu.backtrace"})),
        ("step-out".into(), json!({"op": "emu.step_out"})),
        (
            format!("rm-mem-bp 0x{slot:x}"),
            json!({"op": "emu.remove_watchpoint", "address": slot}),
        ),
    ];

    let commands: Vec<String> = steps.iter().map(|(c, _)| c.clone()).collect();
    let printed = session(&commands);
    assert_eq!(printed.len(), steps.len());

    let bytes = std::fs::read(COMPRESS).expect("read fixture");
    // Named as the CLI names it: the program's own name is its argv[0], and
    // a different one changes how long the guest runs.
    let loaded = fission_wasm::handle(&json!({"op": "load", "name": COMPRESS}).to_string(), &bytes);
    assert_eq!(loaded["status"], "ok", "{loaded}");
    let created = fission_wasm::handle(
        &json!({"op": "emu.create", "args": ["A".repeat(1500)]}).to_string(),
        &[],
    );
    assert_eq!(created["status"], "ok", "{created}");

    for ((command, request), printed) in steps.iter().zip(printed) {
        let mut printed = payload(printed);
        let mut module = module(request.clone());
        // The one legitimate difference: the CLI's first command reports the
        // launch's `process_created`, which the module reported in the
        // answer to `emu.create` before this loop.
        let mut printed_events = printed.take_events();
        if let Some(list) = printed_events.as_array_mut() {
            list.retain(|e| e["event"] != "process_created");
        }
        assert_eq!(
            module.take_events(),
            printed_events,
            "events of `{command}`"
        );
        assert_eq!(module, printed, "`{command}`");
    }
    // Not a pile of equal errors: the scenario reached its point.
    let last_reverse = module(json!({"op": "emu.state"}));
    assert!(last_reverse["pc"].is_string(), "{last_reverse}");
}

trait TakeEvents {
    fn take_events(&mut self) -> Value;
}

impl TakeEvents for Value {
    fn take_events(&mut self) -> Value {
        self.as_object_mut()
            .and_then(|o| o.remove("events"))
            .unwrap_or(json!([]))
    }
}
