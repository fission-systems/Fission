//! A run that reaches a userop nothing answers says nothing about the function.
//!
//! The environment runs such a userop as a no-op returning 0 and counts it in
//! `metrics.unhandled_userops`. The ground-truth tier used to ignore the count,
//! so a tree that happened to return 0 agreed with a machine whose value came
//! from an input port nothing models, and the verdict was `Equivalent`.
//!
//! The image is flat (no operating system under it), which is where firmware
//! lives; the check itself is the same for ELF and PE, whose environments also
//! record and continue.

use fission_core::architecture::{ArchitectureDescriptor, BinaryLoadSpec};
use fission_dir::report::VerifyOutcome;
use fission_dir::{
    EmulatorHarness, Grounding, RunPlan, call_sites, check_ground_truth_report, decompile_one,
};
use fission_loader::loader::formats::raw::{BinaryLoader, RawLoadHint};
use fission_loader::loader::{DataBuffer, FunctionInfo, LoadedBinary};
use fission_static::analysis::decomp::facts::FactStore;

const BASE: u64 = 0x40_0000;
/// `mov dx, 0x60 ; in al, dx ; movzx eax, al ; ret`: reads a port.
const READS_A_PORT: u64 = BASE;
/// `xor eax, eax ; ret`.
const RETURNS_ZERO: u64 = BASE + 0x10;

fn image() -> LoadedBinary {
    let mut bytes = vec![0x90u8; 0x20];
    bytes[0..9].copy_from_slice(&[0x66, 0xba, 0x60, 0x00, 0xec, 0x0f, 0xb6, 0xc0, 0xc3]);
    bytes[0x10..0x13].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    let hint = RawLoadHint {
        image_base: BASE,
        entry_point: BASE,
        architecture: ArchitectureDescriptor {
            processor: "x86".into(),
            endian: "little".into(),
            bitness: 64,
            variant: "default".into(),
            abi: None,
            raw_machine: "test".into(),
        },
        load_spec: BinaryLoadSpec::new("Raw Binary", BASE, "x86:LE:64:default", "default", "test"),
    };
    BinaryLoader::parse_with_hint(DataBuffer::Heap(bytes), "flat.bin".into(), hint)
        .expect("load flat image")
}

fn harness(binary: &LoadedBinary) -> EmulatorHarness {
    EmulatorHarness::from_binary(binary.clone(), Some(10_000)).expect("harness")
}

fn verdict(
    binary: &LoadedBinary,
    tree_of: u64,
    machine_at: u64,
    harness: &mut EmulatorHarness,
) -> VerifyOutcome {
    let facts = FactStore::from_binary(binary);
    let func = FunctionInfo {
        name: "f".into(),
        address: tree_of,
        ..Default::default()
    };
    let pair = decompile_one(binary, &facts, &func).expect("decompile");
    let grounding = Grounding::for_function(binary, machine_at, &pair);
    check_ground_truth_report(
        harness,
        machine_at,
        &pair.prehir,
        &pair.hir,
        &RunPlan {
            runs: 16,
            ..RunPlan::default()
        },
        &grounding,
    )
    .outcome
}

/// The run reports the userops it reached, and only its own: a clean run
/// after a dirty one reports none.
#[test]
fn a_run_reports_the_unanswered_userops_it_reached() {
    let binary = image();
    let mut harness = harness(&binary);
    let dirty = call_sites(&binary, READS_A_PORT).expect("flow");
    let run = harness
        .call_stubbed(READS_A_PORT, &[], &dirty, &|_| 0)
        .expect("run");
    assert_eq!(
        run.unhandled_userops.get("in"),
        Some(&1),
        "{:?}",
        run.unhandled_userops
    );

    let clean = call_sites(&binary, RETURNS_ZERO).expect("flow");
    let run = harness
        .call_stubbed(RETURNS_ZERO, &[], &clean, &|_| 0)
        .expect("run");
    assert!(
        run.unhandled_userops.is_empty(),
        "a count carried over from the earlier run: {:?}",
        run.unhandled_userops
    );
}

/// Positive control: a tree that returns 0 agrees with a machine that returns
/// 0 by itself.
#[test]
fn a_tree_agrees_with_a_machine_that_reaches_no_userop() {
    let binary = image();
    let mut harness = harness(&binary);
    match verdict(&binary, RETURNS_ZERO, RETURNS_ZERO, &mut harness) {
        VerifyOutcome::Equivalent { checked } => assert!(checked > 0),
        other => panic!("expected agreement, got {other:?}"),
    }
}

/// Negative control: the same tree against a machine whose 0 is the no-op
/// answer of an input port. Both return 0 on every run, so before the count
/// was read this was `Equivalent`; it is not evidence, so it is not a verdict.
#[test]
fn a_tree_that_agrees_with_an_unanswered_userop_is_not_equivalent() {
    let binary = image();
    let mut harness = harness(&binary);
    match verdict(&binary, RETURNS_ZERO, READS_A_PORT, &mut harness) {
        VerifyOutcome::Inconclusive { reason } => {
            assert!(
                reason.contains("userop") && reason.contains("in x"),
                "the reason should name the userop: {reason}"
            );
        }
        other => panic!("a run on an unanswered userop was called {other:?}"),
    }
}
