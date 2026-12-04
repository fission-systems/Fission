//! `disasm --count N` returns the N instructions it was asked for, past the
//! old fixed 1 KiB byte window, and says on stderr when it cannot (the code
//! ends first). The JSON array itself is unchanged.
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

const BASE: u64 = 0x400000;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli")
}

/// `len` one-byte `nop`s, so each instruction is one byte and the old 1 KiB
/// window would have stopped after 1024 of them. One file per test, so tests
/// running in one process never write the file another is reading.
fn nop_blob(test: &str, len: usize) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fission-disasm-window-{}-{test}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("nops.bin");
    std::fs::write(&path, vec![0x90; len]).unwrap();
    path
}

fn disasm_json(blob: &PathBuf, count: Option<&str>) -> Output {
    let mut args = vec![
        "--language",
        "x86:LE:64:default",
        "--base",
        "0x400000",
        "disasm",
        blob.to_str().unwrap(),
        "--addr",
        "0x400000",
    ];
    if let Some(count) = count {
        args.extend(["-n", count]);
    }
    args.extend(["--json", "--no-db"]);
    run(&args)
}

#[test]
fn a_count_past_the_old_one_kib_window_returns_every_instruction() {
    let blob = nop_blob("a_count_past_the_old_one_kib_window", 4096);
    let out = disasm_json(&blob, Some("3000"));
    assert!(out.status.success(), "{out:?}");
    let rows: Value = serde_json::from_slice(&out.stdout).expect("json");
    let rows = rows.as_array().expect("the payload stays a bare array");
    assert_eq!(rows.len(), 3000, "requested 3000 instructions");
    assert_eq!(rows[2999]["address"], format!("0x{:x}", BASE + 2999));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("warning: disasm"), "{stderr}");
}

#[test]
fn a_count_past_the_end_of_the_code_says_where_it_stopped() {
    let blob = nop_blob("a_count_past_the_end_of_the_code", 4096);
    let out = disasm_json(&blob, Some("10000"));
    assert!(out.status.success(), "{out:?}");
    let rows: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(rows.as_array().expect("array").len(), 4096);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "warning: disasm returned 4096 of 10000 instructions; stopped at 0x{:x} (end of section)",
            BASE + 4096
        )),
        "{stderr}"
    );
}

#[test]
fn the_text_form_says_where_it_stopped_too() {
    let blob = nop_blob("the_text_form_says_where_it_stopped", 4096);
    let out = run(&[
        "--language",
        "x86:LE:64:default",
        "--base",
        "0x400000",
        "disasm",
        blob.to_str().unwrap(),
        "--addr",
        "0x400000",
        "-n",
        "10000",
        "--no-db",
    ]);
    assert!(out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("(end of section)"), "{stderr}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("Disassembly at 0x400000:"), "{stdout}");
}

#[test]
fn the_default_count_is_unchanged_and_silent() {
    let blob = nop_blob("the_default_count_is_unchanged_and_silent", 4096);
    let out = disasm_json(&blob, None);
    assert!(out.status.success(), "{out:?}");
    let rows: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(rows.as_array().expect("array").len(), 20);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("warning: disasm"), "{stderr}");
}
