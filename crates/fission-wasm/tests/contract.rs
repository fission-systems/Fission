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
    assert_eq!(ground_truth["category"], "inconclusive", "{report}");
    let checked_runs = ground_truth["denominators"]["checked_runs"].as_u64();
    assert!(
        checked_runs.is_some_and(|n| (1..16).contains(&n)),
        "{report}"
    );
    assert_eq!(ground_truth["checked"].as_u64(), checked_runs, "{report}");
    assert_eq!(
        ground_truth["denominators"]["agreed_runs"].as_u64(),
        checked_runs,
        "{report}"
    );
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

/// Standard padded base64, as a browser's `atob` reads it.
fn base64_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for quad in text.as_bytes().chunks(4) {
        let values: Vec<u32> = quad
            .iter()
            .filter(|&&c| c != b'=')
            .map(|c| ALPHABET.iter().position(|a| a == c).expect("base64") as u32)
            .collect();
        let n = values
            .iter()
            .enumerate()
            .fold(0, |n, (i, v)| n | v << (18 - 6 * i));
        out.extend(n.to_be_bytes()[1..values.len()].iter());
    }
    out
}

fn error(request: Value) -> String {
    let response = handle(&request.to_string(), &[]);
    assert_eq!(response["status"], "error", "{request} -> {response}");
    response["error"].as_str().unwrap().to_string()
}

/// Call `sum_bytes(BUFFER, 5)` in a fresh emulator session and return RAX
/// when it is back at `_start`.
fn run_sum_bytes() -> String {
    ok(json!({"op": "emu.create"}), &[]);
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
    let ran = ok(
        json!({"op": "emu.run_until", "address": START, "budget": 10_000}),
        &[],
    );
    assert_eq!(ran["result"]["pc"], START, "{ran}");
    let regs = ok(json!({"op": "emu.read_regs"}), &[]);
    regs["result"]["registers"]["rax"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A patch changes what every op reads: `decomp` shows it, the emulator
/// runs it (and the session started before it is closed), `export` returns
/// the patched file, and `reset` takes it back. Refusals are
/// `fission_cli patch`'s.
#[test]
fn a_patch_reaches_decomp_the_emulator_and_export() {
    let Some(bytes) = fixture() else {
        return;
    };
    ok(json!({"op": "load", "name": "fixture.elf"}), &bytes);
    assert_eq!(run_sum_bytes(), "0xf");

    // mov eax, 42; ret
    let patched = ok(
        json!({"op": "patch", "address": SUM_BYTES, "bytes": "b8 2a 00 00 00 c3"}),
        &[],
    );
    assert_eq!(patched["result"]["file_offset"], "0x470");
    assert_eq!(patched["result"]["emulator_session_closed"], true);
    assert!(error(json!({"op": "emu.read_regs"})).contains("no emulator session"));
    let decomp = ok(json!({"op": "decomp", "address": SUM_BYTES}), &[]);
    let code = decomp["result"][0]["code"].as_str().unwrap();
    assert!(code.contains("0x2a") || code.contains("42"), "{code}");
    assert_eq!(run_sum_bytes(), "0x2a");

    let exported = ok(json!({"op": "export"}), &[]);
    assert_eq!(exported["result"]["size"], bytes.len());
    assert_eq!(exported["result"]["patches"], 1);
    assert_ne!(
        exported["result"]["sha256"],
        exported["result"]["original_sha256"]
    );
    let mut expected = bytes.clone();
    expected[0x470..0x476].copy_from_slice(&[0xb8, 0x2a, 0, 0, 0, 0xc3]);
    let text = exported["result"]["base64"].as_str().unwrap();
    assert_eq!(base64_decode(text), expected);

    let listed = ok(json!({"op": "patches"}), &[]);
    assert_eq!(listed["result"]["patches"].as_array().unwrap().len(), 1);

    assert!(
        error(json!({"op": "patch", "address": SUM_BYTES, "bytes": "90", "nop": 1}))
            .contains("not both")
    );
    assert!(
        error(json!({"op": "patch", "address": "0x10", "bytes": "90"}))
            .contains("is not inside any section")
    );
    assert!(error(json!({"op": "patch", "address": SUM_BYTES, "bytes": "zz"})).contains("not hex"));
    assert!(error(json!({"op": "unpatch", "index": 5})).contains("there is no patch 5"));

    let reset = ok(json!({"op": "reset"}), &[]);
    assert_eq!(reset["result"]["removed"], 1);
    assert_eq!(
        reset["result"]["sha256"],
        exported["result"]["original_sha256"]
    );
    assert_eq!(run_sum_bytes(), "0xf");
    assert!(error(json!({"op": "unpatch"})).contains("no patches"));
}

/// The `db.*` ops are `fission_cli db`'s edits: a name reaches `list`, the
/// journal undoes it, and the project exports as the file the command
/// writes and imports back.
#[test]
fn project_ops_edit_the_analysis_project() {
    let Some(bytes) = fixture() else {
        return;
    };
    ok(json!({"op": "load", "name": "fixture.elf"}), &bytes);
    let named = ok(
        json!({"op": "db.name", "address": SUM_BYTES, "name": "add_up"}),
        &[],
    );
    assert_eq!(named["result"]["revision"], 1);
    let listed = |name: &str| {
        ok(json!({"op": "list"}), &[])["result"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["address"] == SUM_BYTES && f["name"] == name)
    };
    assert!(listed("add_up"));
    ok(
        json!({"op": "db.sig", "address": SUM_BYTES, "signature": "int (unsigned char *buf, int len)"}),
        &[],
    );
    ok(
        json!({"op": "db.note", "address": SUM_BYTES, "text": "adds"}),
        &[],
    );
    ok(json!({"op": "db.bp", "address": AFTER_ZERO_TEST}), &[]);
    ok(
        json!({"op": "db.watch", "address": BUFFER, "size": 4, "read": true}),
        &[],
    );
    let shown = ok(json!({"op": "db.show"}), &[]);
    assert_eq!(shown["result"]["names"]["0x201470"], "add_up");
    assert_eq!(shown["result"]["breakpoints"][0], AFTER_ZERO_TEST);
    assert_eq!(shown["result"]["watchpoints"][0]["on_read"], true);

    let exported = ok(json!({"op": "db.export"}), &[]);
    let text = exported["result"]["text"].as_str().unwrap().to_string();
    assert_eq!(exported["result"]["file_name"], "fixture.elf.fission.json");

    ok(json!({"op": "db.rm-name", "address": SUM_BYTES}), &[]);
    assert!(listed("sum_bytes"));
    ok(json!({"op": "db.undo"}), &[]);
    assert!(listed("add_up"));
    ok(json!({"op": "db.redo"}), &[]);
    let history = ok(json!({"op": "db.history"}), &[]);
    assert_eq!(history["result"]["revisions"].as_array().unwrap().len(), 6);

    ok(json!({"op": "db.import", "text": text}), &[]);
    assert!(listed("add_up"));
    assert_eq!(
        ok(json!({"op": "db.export"}), &[])["result"]["text"],
        json!(text)
    );

    assert!(
        error(json!({"op": "db.name", "address": "0x1", "name": "x"}))
            .contains("no function starts at 0x1")
    );
    assert!(error(json!({"op": "db.rm-bp", "address": "0x1"})).contains("no breakpoint recorded"));
    assert!(error(json!({"op": "db.import", "text": "{}"})).contains("is not a Fission project"));
    assert!(error(json!({"op": "db.show-all"})).contains("unknown op"));
}
