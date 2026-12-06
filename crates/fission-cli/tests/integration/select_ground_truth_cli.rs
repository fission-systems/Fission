//! Rare-ABI select shapes checked against the machine code.
//!
//! i686 `cmovcc` after a same-block default write: `eax = default; cmp;
//! cmovcc eax, src; ret` lifts to `eax = default; if (!cc) goto next;
//! eax = src;`. The builder dropped the default write when SSA covers of the
//! two `eax` definitions overlapped, so the false path returned an unset local.
//! The oracle is `fission_cli verify`'s ground truth (the machine code run in
//! the emulator against the decompiled function), not the pseudocode's spelling.

use serde_json::Value;
use std::process::Command;

const I686_CMOV: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-sleigh/testdata/i686_cmov_default.elf"
);

/// LoongArch32 functions that rewrite their first argument register in the
/// entry block; decompiling them panicked with "validated entry input".
const LOONGARCH32_SELECT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-sleigh/testdata/loongarch32_select.elf"
);

fn cli(args: &[&str]) -> Vec<u8> {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env("FISSION_BENCHMARK_NO_CACHE", "1")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli");
    assert!(output.status.success(), "{output:?}");
    output.stdout
}

fn address_of(fixture: &str, name: &str) -> String {
    let functions: Value =
        serde_json::from_slice(&cli(&["list", fixture, "--json", "--no-db"])).expect("list json");
    functions
        .as_array()
        .expect("function list")
        .iter()
        .find(|f| f["name"] == name)
        .and_then(|f| f["address"].as_str())
        .unwrap_or_else(|| panic!("{name} missing from the fixture"))
        .to_string()
}

/// Every named function's decompilation agrees with its machine code under
/// `verify --tier ground-truth`.
fn assert_ground_truth_equivalent(fixture: &str, names: &[&str]) {
    for name in names {
        let address = address_of(fixture, name);
        let verdict = String::from_utf8(cli(&[
            "verify",
            fixture,
            "--addr",
            &address,
            "--name",
            name,
            "--tier",
            "ground-truth",
        ]))
        .expect("utf8");
        let ground_truth = verdict
            .lines()
            .find(|line| line.starts_with("ground_truth:"))
            .unwrap_or_else(|| panic!("{name}: no ground_truth line:\n{verdict}"));
        assert!(
            ground_truth.contains("Equivalent"),
            "{name}: the decompiled function must compute what the machine code does:\n{verdict}"
        );
    }
}

#[test]
fn i686_cmov_keeps_the_default_write_and_agrees_with_the_machine_code() {
    assert_ground_truth_equivalent(I686_CMOV, &["sel_eq", "sel_ge", "branch_fn", "clamp"]);
}

#[test]
fn loongarch32_entry_register_rewrite_decompiles_and_agrees_with_the_machine_code() {
    assert_ground_truth_equivalent(LOONGARCH32_SELECT, &["sel_eq", "sel_ge"]);
}
