//! A function that only partly lifts keeps its partial output, and says so on
//! every surface: stderr, the code, the JSON row, the `--contract v1` envelope
//! and `verify`, which may not call it equivalent. The inputs are raw images,
//! read only by Fission's own lifter and emulator.
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

const BASE: &str = "0x400000";
const LANGUAGE: &str = "x86:LE:64:default";
/// `mov eax, 1`, then a byte that is no instruction in 64-bit mode, then `ret`.
const PARTIAL: &str = "0x400000";
/// `mov eax, 0x11; ret`.
const WHOLE: &str = "0x400010";

fn raw_blob(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fission-incomplete-lift-{}-{test}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create the image directory");
    let path = dir.join("blob.bin");
    let mut bytes = vec![0x90u8; 0x20];
    bytes[0x00..0x07].copy_from_slice(&[0xb8, 0x01, 0, 0, 0, 0x06, 0xc3]);
    bytes[0x10..0x16].copy_from_slice(&[0xb8, 0x11, 0, 0, 0, 0xc3]);
    std::fs::write(&path, bytes).expect("write the image");
    path
}

/// `command blob --addr address`, loading the raw image, with `extra` after it
/// and `global` before it.
fn run(global: &[&str], command: &str, blob: &str, address: &str, extra: &[&str]) -> Output {
    run_as(LANGUAGE, global, command, blob, address, extra)
}

fn run_as(
    language: &str,
    global: &[&str],
    command: &str,
    blob: &str,
    address: &str,
    extra: &[&str],
) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(global)
        .args(["--language", language, "--base", BASE])
        .args([command, blob, "--addr", address])
        .args(extra)
        .output()
        .expect("run fission_cli")
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "not JSON ({err}): {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn decomp_says_a_function_is_partial() {
    let blob = raw_blob("decomp_says_a_function_is_partial");
    let blob = blob.to_str().expect("utf-8 path");

    let partial = run(&[], "decomp", blob, PARTIAL, &["--json"]);
    assert!(partial.status.success());
    let row = json(&partial)[0].clone();
    assert_eq!(row["incomplete_lift"]["cause"], "decode_error", "{row}");
    assert_eq!(row["incomplete_lift"]["address"], "0x400005", "{row}");
    let code = row["code"].as_str().expect("the partial code is kept");
    assert!(
        code.starts_with("// WARNING: incomplete function: "),
        "{code}"
    );
    let stderr = String::from_utf8_lossy(&partial.stderr);
    assert!(
        stderr.contains("warning: 0x400000: incomplete function: "),
        "{stderr}"
    );

    let text = run(&[], "decomp", blob, PARTIAL, &[]);
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(
        stdout.contains("// WARNING: incomplete function: "),
        "{stdout}"
    );

    let whole = run(&[], "decomp", blob, WHOLE, &["--json"]);
    let row = json(&whole)[0].clone();
    assert!(row.get("incomplete_lift").is_none(), "{row}");
    assert!(
        !row["code"].as_str().unwrap_or_default().contains("WARNING"),
        "{row}"
    );
    assert!(!String::from_utf8_lossy(&whole.stderr).contains("incomplete function"));
}

#[test]
fn contract_warns_and_fail_on_partial_fails() {
    let blob = raw_blob("contract_warns_and_fail_on_partial_fails");
    let blob = blob.to_str().expect("utf-8 path");
    let contract = ["--contract", "v1"];
    let strict = ["--contract", "v1", "--fail-on-partial"];

    let lenient = run(&contract, "decomp", blob, PARTIAL, &["--json"]);
    let body = json(&lenient);
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(body["warnings"][0]["code"], "lift_incomplete", "{body}");

    let failed = run(&strict, "decomp", blob, PARTIAL, &["--json"]);
    let body = json(&failed);
    assert_eq!(failed.status.code(), Some(4), "{body}");
    assert_eq!(body["ok"], false, "{body}");
    assert_eq!(body["error"]["code"], "partial_failure", "{body}");
    assert_eq!(body["warnings"][0]["code"], "lift_incomplete", "{body}");
    assert!(body["data"][0]["code"].is_string(), "{body}");

    let whole = run(&strict, "decomp", blob, WHOLE, &["--json"]);
    let body = json(&whole);
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(body["warnings"], serde_json::json!([]), "{body}");
}

#[test]
fn verify_does_not_call_a_partial_function_equivalent() {
    let blob = raw_blob("verify_does_not_call_a_partial_function_equivalent");
    let blob = blob.to_str().expect("utf-8 path");

    let partial = json(&run(&[], "verify", blob, PARTIAL, &["--json"]));
    assert!(
        partial["incomplete_lift"]["message"].is_string(),
        "{partial}"
    );
    let tiers = partial["tiers"].as_object().expect("tiers");
    assert!(!tiers.is_empty(), "{partial}");
    for (name, tier) in tiers {
        assert_ne!(tier["category"], "equivalent", "{name}: {partial}");
    }
    assert_eq!(tiers["concrete"]["category"], "inconclusive", "{partial}");
    assert_eq!(
        tiers["concrete"]["sample_status"], "incomplete_lift",
        "{partial}"
    );

    let whole = json(&run(&[], "verify", blob, WHOLE, &["--json"]));
    assert!(whole.get("incomplete_lift").is_none(), "{whole}");
    assert_eq!(
        whole["tiers"]["concrete"]["category"], "equivalent",
        "{whole}"
    );
}

/// AArch64 `mov x0, #7`, then the word the SLEIGH spec declares `unimpl`
/// (`NotYetImplemented_UNK1`), then `ret`. An empty lift of that word would
/// let the emulator return 7 and the decompiler print the whole function.
#[test]
fn an_unimplemented_instruction_is_refused_not_skipped() {
    const AARCH64: &str = "AARCH64:LE:64:v8A";
    let dir = std::env::temp_dir().join(format!("fission-unimpl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create the image directory");
    let path = dir.join("blob.bin");
    let words: [u32; 3] = [0xd280_00e0, 0xe7ff_deff, 0xd65f_03c0];
    std::fs::write(&path, words.map(u32::to_le_bytes).concat()).expect("write the image");
    let blob = path.to_str().expect("utf-8 path");

    let called = run_as(AARCH64, &[], "call", blob, BASE, &["--json"]);
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&called.stdout),
        String::from_utf8_lossy(&called.stderr)
    );
    assert!(!report.contains("\"returned\""), "{report}");
    assert!(report.contains("UnimplementedPcode"), "{report}");

    let decompiled = run_as(AARCH64, &[], "decomp", blob, BASE, &["--json"]);
    let row = json(&decompiled)[0].clone();
    assert_eq!(
        row["incomplete_lift"]["cause"], "unimplemented_instruction",
        "{row}"
    );
    assert_eq!(row["incomplete_lift"]["address"], "0x400004", "{row}");
}
