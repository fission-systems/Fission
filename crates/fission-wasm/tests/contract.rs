//! The module's contract, driven natively through `handle` on the checked-in
//! fixture: the analysis ops answer with the CLI's payloads and the emulator
//! session runs `sum_bytes(buf, 5)` with a breakpoint, a step, a step back
//! and memory/register reads. `verify` answers with the object
//! `fission_cli verify --addr --json` prints. The same sequence runs under
//! node against the wasm build (`tests/node/smoke.mjs`).

use fission_wasm::handle;
use serde_json::{Value, json};

const SUM_BYTES: &str = "0x201470";
const AFTER_ZERO_TEST: &str = "0x201475";
const START: &str = "0x201690";
const BUFFER: &str = "0x7fffffffec00";

fn fixture() -> Option<Vec<u8>> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-dir/testdata/ground_truth_fixture.elf");
    std::fs::read(path).ok()
}

fn ok(request: Value, data: &[u8]) -> Value {
    let response = handle(&request.to_string(), data);
    assert_eq!(response["status"], "ok", "{request} -> {response}");
    response
}

#[test]
fn analysis_and_an_emulator_session_over_the_fixture() {
    let Some(bytes) = fixture() else {
        return;
    };
    let info = ok(json!({"op": "load", "name": "fixture.elf"}), &bytes);
    assert_eq!(info["result"]["arch"], "x86_64");
    assert_eq!(info["result"]["path"], "fixture.elf");

    let list = ok(json!({"op": "list"}), &[]);
    assert!(
        list["result"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["name"] == "sum_bytes" && f["address"] == SUM_BYTES)
    );

    let disasm = ok(
        json!({"op": "disasm", "address": SUM_BYTES, "count": 3}),
        &[],
    );
    let rows = disasm["result"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2]["address"], AFTER_ZERO_TEST);

    let decomp = ok(json!({"op": "decomp", "address": SUM_BYTES}), &[]);
    assert_eq!(decomp["result"][0]["name"], "sum_bytes");
    assert!(
        decomp["result"][0]["code"]
            .as_str()
            .unwrap()
            .contains("sum_bytes")
    );

    let created = ok(json!({"op": "emu.create"}), &[]);
    assert_eq!(created["result"]["status"], "suspended");
    assert_eq!(created["events"][0]["event"], "process_created");

    // sum_bytes(BUFFER, 5), returning to `_start`.
    let regs = ok(json!({"op": "emu.read_regs"}), &[]);
    let rsp = regs["result"]["registers"]["rsp"].as_str().unwrap();
    let rsp = u64::from_str_radix(rsp.trim_start_matches("0x"), 16).unwrap() - 8;
    ok(
        json!({"op": "emu.write_mem", "address": BUFFER, "bytes": "01 02 03 04 05"}),
        &[],
    );
    ok(
        json!({"op": "emu.write_mem", "address": rsp, "bytes": "9016200000000000"}),
        &[],
    );
    for (name, value) in [
        ("RSP", json!(rsp)),
        ("RDI", json!(BUFFER)),
        ("RSI", json!(5)),
        ("RIP", json!(SUM_BYTES)),
    ] {
        ok(
            json!({"op": "emu.set_reg", "name": name, "value": value}),
            &[],
        );
    }

    ok(
        json!({"op": "emu.set_breakpoint", "address": AFTER_ZERO_TEST}),
        &[],
    );
    let hit = ok(json!({"op": "emu.continue"}), &[]);
    assert_eq!(hit["result"]["pc"], AFTER_ZERO_TEST);
    assert_eq!(hit["events"][0]["event"], "breakpoint_hit");
    let at_breakpoint = hit["result"]["step"].as_u64().unwrap();

    let stepped = ok(json!({"op": "emu.step"}), &[]);
    assert_eq!(stepped["result"]["pc"], "0x201477");
    assert_eq!(stepped["result"]["step"], at_breakpoint + 1);

    let back = ok(json!({"op": "emu.reverse_step"}), &[]);
    assert_eq!(back["result"]["pc"], AFTER_ZERO_TEST);
    assert_eq!(back["result"]["step"], at_breakpoint);

    let memory = ok(
        json!({"op": "emu.read_mem", "address": BUFFER, "size": 5}),
        &[],
    );
    assert_eq!(memory["result"]["bytes"], "0102030405");

    let returned = ok(json!({"op": "emu.run_until", "address": START}), &[]);
    assert_eq!(returned["result"]["pc"], START);
    let regs = ok(json!({"op": "emu.read_regs"}), &[]);
    assert_eq!(regs["result"]["registers"]["rax"], "0xf");
}

/// `verify` answers with `verify --addr <a> --json` for the request's fields
/// (here `--tier ground-truth --runs 16 --seed 7`), built by the function
/// the command prints (checked against the command itself in
/// `fission-cli/tests/integration/verify_embed_parity_cli.rs`).
#[test]
fn verify_answers_with_the_command_payload() {
    let Some(bytes) = fixture() else {
        return;
    };
    ok(json!({"op": "load", "name": "fixture.elf"}), &bytes);
    let answer = ok(
        json!({"op": "verify", "address": SUM_BYTES, "tier": "ground-truth", "runs": 16, "seed": 7}),
        &[],
    );
    let program = fission_cli::cli::oneshot::embed::Program::load(bytes, "fixture.elf").unwrap();
    let flags: Vec<String> = ["--tier", "ground-truth", "--runs", "16", "--seed", "7"]
        .iter()
        .map(|f| f.to_string())
        .collect();
    let expected = program.verify(0x201470, &flags).unwrap();
    assert_eq!(answer["result"], expected);

    let report = &answer["result"];
    assert_eq!(report["seed"], 7);
    let ground_truth = &report["tiers"]["ground_truth"];
    assert_eq!(ground_truth["denominators"]["planned_runs"], 16);
    assert!(ground_truth["checked"].as_u64().is_some(), "{report}");
    // "Equivalent" means agreement on at least one run, never on none.
    assert_eq!(ground_truth["category"], "equivalent", "{report}");
    let checked_runs = ground_truth["denominators"]["checked_runs"].as_u64();
    assert!(checked_runs.is_some_and(|n| n > 0), "{report}");
    assert_eq!(ground_truth["checked"].as_u64(), checked_runs, "{report}");
    // A second call reuses what the first built and answers the same.
    let again = ok(
        json!({"op": "verify", "address": SUM_BYTES, "tier": "ground-truth", "runs": 16, "seed": 7}),
        &[],
    );
    assert_eq!(again["result"], answer["result"]);
    // Only the tier asked for ran.
    assert!(report["tiers"].get("symbolic").is_none(), "{report}");

    // The command line's checks apply: an unknown tier is refused.
    let refused = handle(
        &json!({"op": "verify", "address": SUM_BYTES, "tier": "proof"}).to_string(),
        &[],
    );
    assert_eq!(refused["status"], "error");
    assert!(
        refused["error"].as_str().unwrap().contains("proof"),
        "{refused}"
    );
}

#[test]
fn verify_before_load_is_an_error() {
    // A fresh thread has a fresh module state (it is thread-local).
    std::thread::spawn(|| {
        let answer = handle(r#"{"op": "verify", "address": "0x201470"}"#, &[]);
        assert_eq!(answer["status"], "error");
        assert!(
            answer["error"]
                .as_str()
                .unwrap()
                .contains("no binary loaded")
        );
    })
    .join()
    .unwrap();
}

/// A load that fails leaves nothing loaded: the binary and emulator session
/// from before it are gone, so `list` and `emu.*` say so instead of
/// answering for the previous binary.
#[test]
fn a_failed_load_leaves_nothing_loaded() {
    let Some(bytes) = fixture() else {
        return;
    };
    std::thread::spawn(move || {
        ok(json!({"op": "load", "name": "fixture.elf"}), &bytes);
        ok(json!({"op": "emu.create"}), &[]);
        let failed = handle(
            &json!({"op": "load", "name": "not-a-binary"}).to_string(),
            b"not a binary",
        );
        assert_eq!(failed["status"], "error", "{failed}");
        for op in ["list", "emu.read_regs"] {
            let answer = handle(&json!({ "op": op }).to_string(), &[]);
            assert_eq!(answer["status"], "error", "{op} -> {answer}");
        }
        let list = handle(r#"{"op": "list"}"#, &[]);
        assert!(
            list["error"].as_str().unwrap().contains("no binary loaded"),
            "{list}"
        );
    })
    .join()
    .unwrap();
}

/// `budget` bounds one run: the machine stops after that many instructions
/// with the stop reason `instruction-budget`, and the limit lapses after the
/// run. (The fixture's `_start` never exits, so an unbounded `continue` from
/// it would not return: that is what the budget is for.)
#[test]
fn a_run_budget_stops_the_machine_and_then_lapses() {
    let Some(bytes) = fixture() else {
        return;
    };
    ok(json!({"op": "load", "name": "fixture.elf"}), &bytes);
    let created = ok(json!({"op": "emu.create"}), &[]);
    assert_eq!(created["result"]["pc"], START);

    let bounded = ok(json!({"op": "emu.continue", "budget": 3}), &[]);
    assert_eq!(bounded["result"]["stop"], "instruction-budget");
    assert_eq!(bounded["result"]["step"], 3);

    // The limit lapsed: a step goes on from 3, and the next budget counts
    // from where the machine is.
    let stepped = ok(json!({"op": "emu.step"}), &[]);
    assert_eq!(stepped["result"]["stop"], "stepped", "{stepped}");
    assert_eq!(stepped["result"]["step"], 4);
    let again = ok(json!({"op": "emu.continue", "budget": 5}), &[]);
    assert_eq!(again["result"]["stop"], "instruction-budget");
    assert_eq!(again["result"]["step"], 9);

    let refused = handle(r#"{"op": "emu.continue", "budget": "ten"}"#, &[]);
    assert_eq!(refused["status"], "error");
}

/// A guest killed by a signal is not a guest that exited: `sum_bytes(NULL, 3)`
/// reads address 0, the unhandled SIGSEGV ends the program, and the stop
/// reason says `signal:11`, not `exited`.
#[test]
fn a_fault_that_kills_the_guest_is_reported_as_a_signal() {
    let Some(bytes) = fixture() else {
        return;
    };
    ok(json!({"op": "load", "name": "fixture.elf"}), &bytes);
    ok(json!({"op": "emu.create"}), &[]);
    let regs = ok(json!({"op": "emu.read_regs"}), &[]);
    let rsp = regs["result"]["registers"]["rsp"].as_str().unwrap();
    let rsp = u64::from_str_radix(rsp.trim_start_matches("0x"), 16).unwrap() - 8;
    ok(
        json!({"op": "emu.write_mem", "address": rsp, "bytes": "9016200000000000"}),
        &[],
    );
    for (name, value) in [
        ("RSP", json!(rsp)),
        ("RDI", json!(0)),
        ("RSI", json!(3)),
        ("RIP", json!(SUM_BYTES)),
    ] {
        ok(
            json!({"op": "emu.set_reg", "name": name, "value": value}),
            &[],
        );
    }
    let ran = ok(
        json!({"op": "emu.run_until", "address": START, "budget": 10_000}),
        &[],
    );
    assert_eq!(ran["result"]["stop"], "signal:11", "{ran}");
}

#[test]
fn a_bad_request_is_an_error_answer_not_a_panic() {
    assert_eq!(handle("not json", &[])["status"], "error");
    assert_eq!(handle(r#"{"op": "nope"}"#, &[])["status"], "error");
}
