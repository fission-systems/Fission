//! ARMv7 AAPCS hard-float scalar entry parameters become function formals.
//!
//! The fixture's O0 functions spill `d0`/`s0` to the frame before doing VFP
//! arithmetic. Independent-bank float carriers are separate from the integer
//! slot list, so the entry reads must be promoted to typed formals instead of
//! remaining uninitialized register-named locals.
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-loader/fixtures/arm_hard_float_param.elf")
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

fn decomp(address: &str) -> String {
    let fixture = fixture();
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
    row["code"].as_str().expect("code string").to_string()
}

#[test]
fn arm_hard_float_scalar_entry_parameters_are_recovered() {
    let round = decomp("0x2011c");
    assert!(
        round.contains("round_to_int(double param_1)"),
        "double entry parameter was not recovered:\n{round}"
    );
    assert!(
        !round.contains("round_to_int(void)") && !round.contains("double d0;"),
        "double entry register stayed an uninitialized local:\n{round}"
    );

    let add_one = decomp("0x20140");
    assert!(
        add_one.contains("add_one(float param_1)"),
        "float entry parameter was not recovered:\n{add_one}"
    );
    assert!(
        !add_one.contains("add_one(void)") && !add_one.contains("float s0;"),
        "float entry register stayed an uninitialized local:\n{add_one}"
    );

    let mixed = decomp("0x2015c");
    assert!(
        mixed.contains("mixed(int param_1, double param_2)"),
        "independent float formal did not follow the integer formal:\n{mixed}"
    );
    assert!(
        !mixed.contains("double d0;"),
        "mixed function kept the raw float register local:\n{mixed}"
    );
}
