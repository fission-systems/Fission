//! `sandbox`, `call` and `verify` take the raw-image load options `decomp`
//! takes (`--language`, `--base`, `--entry`) and load the file through the same
//! path, so a headerless image that `decomp` handles can be run and verified
//! (#1933). Raw images run only in Fission's emulator, never on the host.
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

const BASE: &str = "0x400000";
const LANGUAGE: &str = "x86:LE:64:default";

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .output()
        .expect("run fission_cli")
}

/// Offset 0x00: `mov eax, 0x11 ; ret`. Offset 0x10: `lea rax, [rdi+rsi] ;
/// ret`. Offset 0x18: `mov eax, 0x2a ; jmp $`. Everything else is `nop`, so a
/// loader that put the file at the wrong address, or the wrong bytes at the
/// right one, returns a different value from every entry below.
fn raw_blob(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fission-raw-dyn-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("blob.bin");
    let mut bytes = vec![0x90u8; 0x20];
    bytes[0x00..0x06].copy_from_slice(&[0xb8, 0x11, 0, 0, 0, 0xc3]);
    bytes[0x10..0x15].copy_from_slice(&[0x48, 0x8d, 0x04, 0x37, 0xc3]);
    bytes[0x18..0x1f].copy_from_slice(&[0xb8, 0x2a, 0, 0, 0, 0xeb, 0xfe]);
    std::fs::write(&path, bytes).unwrap();
    path
}

fn json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "not JSON ({err}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

#[test]
fn call_runs_the_raw_image_bytes_at_the_given_base() {
    let blob = raw_blob("call_runs_the_raw_image_bytes_at_the_given_base");
    let blob = blob.to_str().unwrap();
    // The function at base+0x10 adds its two arguments.
    let added = json(&run(&[
        "--language",
        LANGUAGE,
        "--base",
        BASE,
        "call",
        blob,
        "--addr",
        "0x400010",
        "--arg",
        "2",
        "--arg",
        "3",
        "--json",
    ]));
    assert_eq!(added["outcome"], "returned", "{added}");
    assert_eq!(added["return_value"], "0x5", "{added}");
    // The bytes at the base itself are a different function.
    let at_base = json(&run(&[
        "--language",
        LANGUAGE,
        "--base",
        BASE,
        "call",
        blob,
        "--addr",
        BASE,
        "--json",
    ]));
    assert_eq!(at_base["return_value"], "0x11", "{at_base}");
    // The same file at another base puts the same function at another address:
    // the base, not the file offset, decides where the bytes are.
    let moved = json(&run(&[
        "--language",
        LANGUAGE,
        "--base",
        "0x10000",
        "call",
        blob,
        "--addr",
        "0x10010",
        "--arg",
        "30",
        "--arg",
        "4",
        "--json",
    ]));
    // 30 + 4: not 0x11, 0x5 or the 0x2a the spin at offset 0x18 loads, so only
    // the add at the moved address produces it.
    assert_eq!(moved["outcome"], "returned", "{moved}");
    assert_eq!(moved["return_value"], "0x22", "{moved}");
}

#[test]
fn call_on_a_raw_image_without_its_options_is_refused_not_guessed() {
    let blob = raw_blob("call_on_a_raw_image_without_its_options_is_refused_not_guessed");
    let out = run(&["call", blob.to_str().unwrap(), "--addr", "0x400010"]);
    assert!(!out.status.success(), "{out:?}");
}

#[test]
fn verify_checks_the_raw_image_decomp_shows() {
    let blob = raw_blob("verify_checks_the_raw_image_decomp_shows");
    let blob = blob.to_str().unwrap();
    let verdict = json(&run(&[
        "--language",
        LANGUAGE,
        "--base",
        BASE,
        "--no-db",
        "verify",
        blob,
        "--addr",
        "0x400010",
        "--tier",
        "ground-truth",
        "--json",
    ]));
    let ground_truth = &verdict["tiers"]["ground_truth"];
    assert_eq!(ground_truth["category"], "equivalent", "{verdict}");
    assert!(
        ground_truth["checked"].as_u64().unwrap_or(0) > 0,
        "an equivalent that checked no run proves nothing: {verdict}"
    );
}

#[test]
fn sandbox_starts_a_raw_image_at_its_entry() {
    let blob = raw_blob("sandbox_starts_a_raw_image_at_its_entry");
    let report = json(&run(&[
        "--language",
        LANGUAGE,
        "--base",
        BASE,
        "--entry",
        "0x400018",
        "sandbox",
        blob.to_str().unwrap(),
        "--max-inst",
        "10",
        "--json",
    ]));
    assert_eq!(report["format"], "Raw Binary", "{report}");
    // `mov eax, 0x2a` then `jmp $` at base+0x1d: the budget ends on the spin.
    assert_eq!(report["pc"], 0x40001d, "{report}");
    assert_eq!(report["metrics"]["exit_reason"], "max_inst", "{report}");
}
