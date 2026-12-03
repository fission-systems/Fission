//! The oracle checked against a second interpreter (#1684): the emulator and
//! the independent tiny p-code model run the same lifted function from the
//! same state and must leave the same registers and memory behind.

use fission_dir::metamorphic::negative_perturb_arith_result;
use fission_dir::oracle_cross::{cross_check_oracles, cross_check_oracles_with_pcode};
use fission_dir::{EmulatorHarness, RunPlan};
use fission_loader::loader::LoadedBinary;
use std::path::PathBuf;

/// A MinGW x64 PE built from `fission-emulator/testdata/src/mingw_control_flow.c`.
fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-emulator/testdata/x64_mingw_control_flow.exe")
}

fn entry_of(binary: &LoadedBinary, name: &str) -> u64 {
    binary
        .functions
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("{name} in the fixture's symbol table"))
        .address
}

fn plan() -> RunPlan {
    RunPlan {
        runs: 32,
        ..RunPlan::default()
    }
}

/// Loops (`count_bits`), comparisons and early returns (`clamp`,
/// `classify_range`): every run both interpreters finish must agree, and
/// they must finish some, or nothing was compared.
#[test]
fn emulator_and_tiny_model_agree_on_call_free_functions() {
    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load binary");
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("build emulator");
    for name in ["count_bits", "clamp", "classify_range"] {
        let report = cross_check_oracles(&mut harness, &binary, entry_of(&binary, name), &plan())
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(
            report.disagreed, 0,
            "{name}: the two interpreters disagree: {:?}",
            report.disagreements
        );
        assert!(
            report.agreed > 0,
            "{name}: no run was compared; tiny model refused {:?}, emulator refused {:?}",
            report.tiny_refused,
            report.emulator_refused
        );
        assert!(
            report.compared_registers.len() > 8,
            "{name}: the general-purpose registers are compared, not just the return value"
        );
    }
}

/// Negative control: give the tiny model a lift with one ALU result's low bit
/// flipped. If the comparison cannot see that, an agreement means nothing.
#[test]
fn a_perturbed_lift_disagrees_with_the_emulator() {
    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load binary");
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("build emulator");
    let address = entry_of(&binary, "count_bits");
    let lifted = fission_decompiler::lift_function_pcode(&binary, address).expect("lift");
    let perturbed = negative_perturb_arith_result(&lifted.pcode).expect("an ALU op to perturb");
    let report =
        cross_check_oracles_with_pcode(&mut harness, &binary, address, &perturbed, &plan())
            .expect("cross-check");
    assert!(
        report.disagreed > 0,
        "a flipped ALU result went unnoticed: {report:?}"
    );
}
