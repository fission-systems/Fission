//! `call` runs one function in the emulator with chosen arguments, and a
//! recording emulator session can step back and seek. Both run only
//! checked-in fixtures.
use serde_json::Value;
use std::process::{Command, Output};

const GROUND_TRUTH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-dir/fixtures/ground_truth_fixture.elf"
);
// The session tests drive `debug`, which only a `debugger` build has.
#[cfg(feature = "debugger")]
const CONCOLIC: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-emulator/fixtures/x64_concolic_branch_sys.elf"
);

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli")
}

fn json(args: &[&str]) -> Value {
    let out = run(args);
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice(&out.stdout).expect("json")
}

/// `widen(c)` is `c * 3`, `pick(b, x)` is `b ? x : -x` (see
/// `ground_truth_fixture.c`); each answer depends on the argument given.
#[test]
fn call_returns_what_the_function_computes_from_its_arguments() {
    let call = |name: &str, args: &[&str]| {
        let mut argv = vec!["call", GROUND_TRUTH, "--name", name, "--json"];
        for a in args {
            argv.extend(["--arg", a]);
        }
        json(&argv)
    };
    let five = call("widen", &["5"]);
    assert_eq!(five["outcome"], "returned");
    assert_eq!(five["return_value"], "0xf");
    assert_eq!(call("widen", &["-2"])["return_value"], "0xfffffffa");
    assert_eq!(call("pick", &["1", "7"])["return_value"], "0x7");
    assert_eq!(call("pick", &["0", "7"])["return_value"], "0xfffffff9");
}

#[test]
fn call_can_pass_string_and_binary_buffers_in_argument_order() {
    let text = json(&[
        "call",
        GROUND_TRUTH,
        "--name",
        "sum_bytes",
        "--arg-str",
        "A",
        "--arg",
        "1",
        "--json",
    ]);
    assert_eq!(text["outcome"], "returned", "{text}");
    assert_eq!(text["return_value"], "0x41", "{text}");

    let binary = json(&[
        "call",
        GROUND_TRUTH,
        "--name",
        "sum_bytes",
        "--arg-bytes",
        "410042",
        "--arg",
        "3",
        "--json",
    ]);
    assert_eq!(binary["outcome"], "returned", "{binary}");
    assert_eq!(binary["return_value"], "0x83", "{binary}");

    // The string is NUL-terminated: buffers are laid out back to back in
    // argument order, so summing two bytes of "A" reads its terminator, not
    // the 0x05 of the next buffer (the third argument `sum_bytes` ignores).
    let terminated = json(&[
        "call",
        GROUND_TRUTH,
        "--name",
        "sum_bytes",
        "--arg-str",
        "A",
        "--arg",
        "2",
        "--arg-bytes",
        "05",
        "--json",
    ]);
    assert_eq!(terminated["outcome"], "returned", "{terminated}");
    assert_eq!(terminated["return_value"], "0x41", "{terminated}");
}

/// `reload_after_call` passes `g_value` (5) to `note` and returns
/// `5 * 3 + g_value`: the stubbed call is recorded with its argument.
#[test]
fn stubbed_calls_are_recorded_instead_of_run() {
    let body = json(&[
        "call",
        GROUND_TRUTH,
        "--name",
        "reload_after_call",
        "--stub-calls",
        "0",
        "--json",
    ]);
    assert_eq!(body["outcome"], "returned", "{body}");
    assert_eq!(body["return_value"], "0x14", "{body}");
    let calls = body["calls"].as_array().expect("calls");
    assert_eq!(calls.len(), 1, "{body}");
    assert_eq!(calls[0]["args"][0], "0x5", "{body}");

    let plain = json(&[
        "call",
        GROUND_TRUTH,
        "--name",
        "reload_after_call",
        "--json",
    ]);
    assert!(plain.get("calls").is_none(), "{plain}");
}

/// `call` places a position-independent image where a process would, so a
/// null pointer faults instead of reading the ELF header at address 0 (#2952).
/// `verify` maps the same image at its link-time addresses (#3172).
#[test]
fn call_faults_on_a_null_pointer_in_a_position_independent_image() {
    // `count_char(const char *s, char c)` reads `*s` until a zero byte.
    const PIE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-sleigh/fixtures/a64_csel_select.so"
    );
    let body = json(&[
        "call",
        PIE,
        "--name",
        "count_char",
        "--arg",
        "0",
        "--arg",
        "69",
        "--json",
    ]);
    assert_ne!(body["outcome"], "returned", "{body}");
}

#[test]
fn an_unknown_function_name_is_an_error() {
    let out = run(&["call", GROUND_TRUTH, "--name", "no_such_function"]);
    assert!(!out.status.success());
}

#[cfg(feature = "debugger")]
fn session(extra: &[&str]) -> Value {
    let mut argv = vec![
        "debug",
        "--emulator",
        "session",
        CONCOLIC,
        "--json",
        "--keep-going",
    ];
    argv.extend_from_slice(extra);
    let out = run(&argv);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"))
}

/// The fixture's fourth instruction is `mov rsi, rsp`. Stepping back undoes
/// it, and seeking forward redoes it.
#[cfg(feature = "debugger")]
#[test]
fn a_recording_session_steps_back_and_seeks() {
    let body = session(&[
        "--record",
        "--record-interval",
        "1",
        "-c",
        "step",
        "-c",
        "step",
        "-c",
        "step",
        "-c",
        "step",
        "-c",
        "regs",
        "-c",
        "back-step",
        "-c",
        "regs",
        "-c",
        "seek 4",
        "-c",
        "regs",
    ]);
    let results = body["results"].as_array().expect("results");
    let regs = |i: usize| &results[i]["registers"];
    assert_eq!(results[3]["step"], 4, "{body}");
    assert_eq!(regs(4)["rsi"], regs(4)["rsp"], "{body}");
    assert_eq!(results[5]["action"], "back_step", "{body}");
    assert_eq!(results[5]["step"], 3, "{body}");
    assert_ne!(regs(6)["rsi"], regs(6)["rsp"], "{body}");
    assert_eq!(regs(6)["pc"], results[2]["pc"], "{body}");
    assert_eq!(results[7]["step"], 4, "{body}");
    assert_eq!(regs(8)["rsi"], regs(8)["rsp"], "{body}");
}

/// Without `--record` there is no history, and the session says so.
#[cfg(feature = "debugger")]
#[test]
fn back_step_needs_a_recording() {
    let body = session(&["-c", "step", "-c", "back-step"]);
    let error = body["results"][1]["error"].as_str().unwrap_or_default();
    assert!(error.contains("--record"), "{body}");

    let one_shot = run(&["debug", "--emulator", "back-step"]);
    assert!(!one_shot.status.success());
}

/// A hand-made change after going back makes the recorded future stale.
/// `continue` records the whole run; going back to step 3 and changing RSP
/// there, a seek forward to step 8 has to execute the changed machine --
/// `mov rsi, rsp` at step 4 copies the new RSP -- where replaying the
/// recording lands on the old RSP and RSI.
#[cfg(feature = "debugger")]
#[test]
fn seeking_forward_after_set_reg_executes_the_changed_machine() {
    let body = session(&[
        "--record",
        "--record-interval",
        "1",
        "-c",
        "continue",
        "-c",
        "seek 3",
        "-c",
        "set-reg rsp 0x7ffffffe0000",
        "-c",
        "seek 8",
        "-c",
        "regs",
    ]);
    let results = body["results"].as_array().expect("results");
    assert_eq!(results[3]["step"], 8, "{body}");
    let regs = &results[4]["registers"];
    assert_eq!(regs["rsp"], "0x7ffffffe0000", "{body}");
    assert_eq!(regs["rsi"], "0x7ffffffe0000", "{body}");
}

#[cfg(feature = "debugger")]
#[test]
fn a_zero_record_interval_is_refused() {
    let out = run(&[
        "debug",
        "--emulator",
        "session",
        CONCOLIC,
        "--record",
        "--record-interval",
        "0",
        "-c",
        "step",
    ]);
    assert!(!out.status.success());
}

/// A session restores the breakpoints saved in the database `--db` names, and
/// none under `--no-db`. It used to read only the file beside the binary and
/// drop both flags without a word.
#[cfg(feature = "debugger")]
#[test]
fn a_session_restores_from_the_database_db_names() {
    let dir = std::env::temp_dir().join(format!("fission-session-db-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("saved.fission.json");
    let db = db.to_str().unwrap();
    let saved = run(&["--db", db, "db", CONCOLIC, "bp", "0x4000b2", "--json"]);
    assert!(saved.status.success(), "{saved:?}");

    let restored = |extra: &[&str]| {
        let mut argv = extra.to_vec();
        argv.extend([
            "debug",
            "--emulator",
            "session",
            CONCOLIC,
            "-c",
            "regs",
            "--json",
        ]);
        let out = run(&argv);
        let body: Value =
            serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
        body["restored"].clone()
    };
    let with_db = restored(&["--db", db]);
    let without = restored(&["--db", db, "--no-db"]);
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(with_db, serde_json::json!([{ "breakpoint": "0x4000b2" }]));
    assert_eq!(without, serde_json::json!([]));
}

/// A guest that writes to stdout must not put those bytes before `call`'s
/// JSON report: the whole of stdout is one parseable document. The fixture's
/// entry point (`_start`) writes a greeting with `write(1, ...)`.
#[test]
fn call_json_stdout_is_one_document_when_the_guest_prints() {
    let hello = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/linux_x64_hello_sys.elf"
    );
    let out = run(&["call", hello, "--addr", "0x400078", "--json"]);
    let text = String::from_utf8_lossy(&out.stdout);
    let report: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("stdout is not one JSON document ({e}): {text:?}\n{out:?}"));
    assert!(report.get("outcome").is_some(), "{report}");
}
