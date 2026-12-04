//! The module's contract, driven natively through `handle` on the checked-in
//! fixture: the analysis ops answer with the CLI's payloads and the emulator
//! session runs `sum_bytes(buf, 5)` with a breakpoint, a step, a step back
//! and memory/register reads. The same sequence runs under node against the
//! wasm build (`tests/node/smoke.mjs`).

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

#[test]
fn a_bad_request_is_an_error_answer_not_a_panic() {
    assert_eq!(handle("not json", &[])["status"], "error");
    assert_eq!(handle(r#"{"op": "nope"}"#, &[])["status"], "error");
}

/// `verify` is `verify --addr --tier ground-truth --json`: the verdict comes
/// with the runs behind it, never alone.
#[test]
fn verify_reports_a_verdict_with_its_runs() {
    let Some(bytes) = fixture() else {
        return;
    };
    ok(json!({"op": "load", "name": "fixture.elf"}), &bytes);
    let verified = ok(
        json!({"op": "verify", "address": SUM_BYTES, "name": "sum_bytes", "runs": 16, "max_inst": 200_000}),
        &[],
    );
    let tier = &verified["result"]["tiers"]["ground_truth"];
    let category = tier["category"].as_str().expect("category");
    assert!(
        [
            "equivalent",
            "diverged",
            "suspect",
            "unsupported",
            "inconclusive"
        ]
        .contains(&category),
        "{tier}"
    );
    let runs = &tier["denominators"];
    assert_eq!(runs["planned_runs"], 16, "{tier}");
    let checked = runs["checked_runs"].as_u64().expect("checked_runs");
    assert!(checked <= 16, "{tier}");
    if category == "equivalent" {
        assert_eq!(tier["checked"], checked, "{tier}");
        assert!(checked > 0, "an equivalent verdict over no runs: {tier}");
    }
    assert_eq!(
        verified["result"]["seed"].as_u64(),
        Some(0x6b75_6e61_6669_7373)
    );

    for bad in [
        json!({"op": "verify"}),
        json!({"op": "verify", "address": SUM_BYTES, "runs": "many"}),
    ] {
        let response = handle(&bad.to_string(), &[]);
        assert_eq!(response["status"], "error", "{bad} -> {response}");
    }
}
