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
    "/../fission-sleigh/fixtures/i686_cmov_default.elf"
);

/// LoongArch32 functions that rewrite their first argument register in the
/// entry block; decompiling them panicked with "validated entry input".
const LOONGARCH32_SELECT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-sleigh/fixtures/loongarch32_select.elf"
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
/// `verify --tier ground-truth` on every planned run, not on a sample of them.
fn assert_ground_truth_equivalent(fixture: &str, names: &[&str]) {
    for name in names {
        let address = address_of(fixture, name);
        let verdict: Value = serde_json::from_slice(&cli(&[
            "verify",
            fixture,
            "--addr",
            &address,
            "--name",
            name,
            "--tier",
            "ground-truth",
            "--json",
        ]))
        .expect("verify json");
        let ground_truth = &verdict["tiers"]["ground_truth"];
        assert_eq!(
            ground_truth["category"], "equivalent",
            "{name}: the decompiled function must compute what the machine code does: {ground_truth}"
        );
        let runs = &ground_truth["denominators"];
        assert_eq!(runs["planned_runs"], 256, "{name}: {ground_truth}");
        assert_eq!(runs["checked_runs"], 256, "{name}: {ground_truth}");
        assert_eq!(runs["agreed_runs"], 256, "{name}: {ground_truth}");
        assert_eq!(runs["diverged_runs"], 0, "{name}: {ground_truth}");
    }
}

/// A function that returns with the companion register of the ABI's
/// wide-return pair changed (as scratch) leaves ground truth undecided: that
/// value and the dropped half of a 64-bit return are indistinguishable from
/// one function. What
/// it must not find is a divergence, and the only reason it stops is that one.
fn assert_undecided_only_by_scratch_high_half(fixture: &str, name: &str, high: &str) {
    let address = address_of(fixture, name);
    let verdict: Value = serde_json::from_slice(&cli(&[
        "verify",
        fixture,
        "--addr",
        &address,
        "--name",
        name,
        "--tier",
        "ground-truth",
        "--json",
    ]))
    .expect("verify json");
    let ground_truth = &verdict["tiers"]["ground_truth"];
    assert_eq!(
        ground_truth["category"], "inconclusive",
        "{name}: {ground_truth}"
    );
    assert_eq!(
        ground_truth["denominators"]["diverged_runs"], 0,
        "{name}: {ground_truth}"
    );
    let reason = format!("`{high}`, the companion word of the return location");
    assert!(
        ground_truth["detail"]
            .as_str()
            .is_some_and(|d| d.contains(&reason)),
        "{name} should stop only on the unresolved return width: {ground_truth}"
    );
}

#[test]
fn i686_cmov_keeps_the_default_write_and_agrees_with_the_machine_code() {
    assert_ground_truth_equivalent(I686_CMOV, &["sel_eq", "branch_fn", "clamp"]);
    // `lea edx, [ecx+3]; ...; cmovl eax, edx` returns with `edx` changed.
    assert_undecided_only_by_scratch_high_half(I686_CMOV, "sel_ge", "edx");
}

#[test]
fn loongarch32_entry_register_rewrite_decompiles_and_agrees_with_the_machine_code() {
    assert_ground_truth_equivalent(LOONGARCH32_SELECT, &["sel_ge"]);
    // `addi.w a1, a0, 1; move a0, a1` returns with `a1` changed.
    assert_undecided_only_by_scratch_high_half(LOONGARCH32_SELECT, "sel_eq", "a1");
}
