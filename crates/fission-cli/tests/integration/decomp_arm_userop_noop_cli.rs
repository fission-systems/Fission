//! Decoder-only callotherfixup userops never print as calls.
//!
//! ARM's SLEIGH specs attach `setISAMode` to interworking branches. The
//! `.cspec` declares it with an identity-copy NOP body (`r0 = r0;`), so the
//! decompiler must drop it like any other no-effect CALLOTHER; the emulator
//! still executes the real mode switch. When left in, every affected function
//! declares and calls a nonexistent `setISAMode` extern.
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-loader/fixtures/arm_mixed_mode.elf")
        .to_string_lossy()
        .into_owned()
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .env("FISSION_BENCHMARK_NO_CACHE", "1")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli")
}

#[test]
fn arm_thumb_functions_do_not_emit_decoder_only_set_isamode_calls() {
    let fixture = fixture();
    for address in ["0x201f4", "0x20248"] {
        let output = run(&[
            "--no-db",
            "decomp",
            &fixture,
            "--addr",
            address,
            "--json",
            "--no-warnings",
        ]);
        assert!(
            output.status.success(),
            "{address}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let rows: Vec<Value> = serde_json::from_slice(&output.stdout).expect("decomp JSON");
        let row = rows.first().expect("one decomp row");
        assert!(row.get("error").is_none(), "{address}: {row}");
        let code = row["code"].as_str().expect("code string");
        assert!(
            !code.contains("setISAMode"),
            "{address} printed the decoder-only userop as a call:\n{code}"
        );
    }
}
