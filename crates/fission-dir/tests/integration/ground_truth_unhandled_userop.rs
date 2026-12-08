//! A run that reaches a userop nothing answers says nothing about the function.
//!
//! The environment runs such a userop as a no-op returning 0 and counts it in
//! `metrics.unhandled_userops`. The ground-truth tier used to ignore the count,
//! so a tree that happened to return 0 agreed with a machine whose value came
//! from an input port nothing models, and the verdict was `Equivalent`.
//!
//! The image is flat (no operating system under it), which is where firmware
//! lives; one test runs the same pair as an ELF, whose environment also
//! records the userop and carries on.
//!
//! What the machine did *before* the first such value is its own, so a call it
//! made ahead of it that the tree does not make is still a divergence; what it
//! did after is not a verdict either way.

use fission_core::architecture::{ArchitectureDescriptor, BinaryLoadSpec};
use fission_dir::report::VerifyOutcome;
use fission_dir::{
    EmulatorHarness, GroundTruthReport, Grounding, RunPlan, call_sites, check_ground_truth_report,
    decompile_one,
};
use fission_loader::loader::formats::raw::{BinaryLoader, RawLoadHint};
use fission_loader::loader::{DataBuffer, FunctionInfo, LoadedBinary};
use fission_static::analysis::decomp::facts::FactStore;

const BASE: u64 = 0x40_0000;
/// `mov dx, 0x60 ; in al, dx ; movzx eax, al ; ret`: reads a port.
const READS_A_PORT: u64 = BASE;
/// `xor eax, eax ; ret`.
const RETURNS_ZERO: u64 = BASE + 0x10;
/// `mov eax, edi ; and eax, 1 ; ret`: the tree's side of the partial pair.
const RETURNS_PARITY: u64 = BASE + 0x30;
/// `mov eax, edi ; and eax, 1 ; jz done ; mov dx, 0x60 ; in al, dx ; mov eax, 1 ; done: ret`.
/// It returns the parity too, but reads the port on odd arguments only.
const PARITY_AFTER_A_PORT_ON_ODD: u64 = BASE + 0x40;
/// `call callee ; mov dx, 0x60 ; in al, dx ; movzx eax, al ; ret`: calls
/// first, reads the port after.
const CALLS_THEN_READS_A_PORT: u64 = BASE + 0x60;
// A `ret` at BASE + 0x80 is the callee of the two functions around it.
/// `mov dx, 0x60 ; in al, dx ; movzx eax, al ; call callee ; ret`: reads the
/// port first, calls after.
const READS_A_PORT_THEN_CALLS: u64 = BASE + 0xa0;

/// `mov dx, 0x60 ; in al, dx ; ud2`: reads the port, then traps.
const READS_A_PORT_THEN_TRAPS: u64 = BASE + 0xc0;
/// `ud2`.
const TRAPS: u64 = BASE + 0xe0;
/// `syscall ; ret`: a supervisor call on an image with no kernel under it.
const SUPERVISOR_CALL: u64 = BASE + 0xf0;
/// `call callee ; mov dx, 0x60 ; in al, dx ; ud2`: calls, reads the port, traps.
const CALLS_READS_A_PORT_THEN_TRAPS: u64 = BASE + 0xf3;
/// `mov dx, 0x60 ; L: in al, dx ; jmp L`: reads the port again and again, never finishing.
const READS_A_PORT_THEN_SPINS: u64 = BASE + 0x100;
/// `mov dx, 0x60 ; in al, dx ; call callee ; ud2`: reads the port, calls, traps.
const READS_A_PORT_CALLS_THEN_TRAPS: u64 = BASE + 0x110;

fn image() -> LoadedBinary {
    let mut bytes = vec![0x90u8; 0x120];
    bytes[0..9].copy_from_slice(&[0x66, 0xba, 0x60, 0x00, 0xec, 0x0f, 0xb6, 0xc0, 0xc3]);
    bytes[0x10..0x13].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    bytes[0x30..0x36].copy_from_slice(&[0x89, 0xf8, 0x83, 0xe0, 0x01, 0xc3]);
    bytes[0x40..0x54].copy_from_slice(&[
        0x89, 0xf8, 0x83, 0xe0, 0x01, // mov eax, edi ; and eax, 1
        0x74, 0x0a, // jz done
        0x66, 0xba, 0x60, 0x00, // mov dx, 0x60
        0xec, // in al, dx
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0xc3, // done: ret
        0x90, 0x90,
    ]);
    // call +0x1b (to CALLEE at +0x80) from +0x60.
    bytes[0x60..0x6e].copy_from_slice(&[
        0xe8, 0x1b, 0x00, 0x00, 0x00, // call callee
        0x66, 0xba, 0x60, 0x00, 0xec, // mov dx, 0x60 ; in al, dx
        0x0f, 0xb6, 0xc0, 0xc3, // movzx eax, al ; ret
    ]);
    bytes[0x80] = 0xc3;
    bytes[0xc0..0xc7].copy_from_slice(&[0x66, 0xba, 0x60, 0x00, 0xec, 0x0f, 0x0b]);
    bytes[0xe0..0xe2].copy_from_slice(&[0x0f, 0x0b]);
    bytes[0xf0..0xf3].copy_from_slice(&[0x0f, 0x05, 0xc3]);
    // call -0x78 (to the callee at +0x80) from +0xf3.
    bytes[0xf3..0xff].copy_from_slice(&[
        0xe8, 0x88, 0xff, 0xff, 0xff, // call callee
        0x66, 0xba, 0x60, 0x00, 0xec, // mov dx, 0x60 ; in al, dx
        0x0f, 0x0b, // ud2
    ]);
    bytes[0x100..0x107].copy_from_slice(&[0x66, 0xba, 0x60, 0x00, 0xec, 0xeb, 0xfd]);
    // call -0x9a (to CALLEE) from +0x115.
    bytes[0x110..0x11c].copy_from_slice(&[
        0x66, 0xba, 0x60, 0x00, 0xec, // mov dx, 0x60 ; in al, dx
        0xe8, 0x66, 0xff, 0xff, 0xff, // call callee
        0x0f, 0x0b, // ud2
    ]);
    // call -0x2d (to CALLEE) from +0xa8.
    bytes[0xa0..0xae].copy_from_slice(&[
        0x66, 0xba, 0x60, 0x00, 0xec, // mov dx, 0x60 ; in al, dx
        0x0f, 0xb6, 0xc0, // movzx eax, al
        0xe8, 0xd3, 0xff, 0xff, 0xff, // call callee
        0xc3, // ret
    ]);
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
    report(binary, tree_of, machine_at, harness).outcome
}

fn report(
    binary: &LoadedBinary,
    tree_of: u64,
    machine_at: u64,
    harness: &mut EmulatorHarness,
) -> GroundTruthReport {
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
    assert_eq!(run.unanswered.get("in"), Some(&1), "{:?}", run.unanswered);

    let clean = call_sites(&binary, RETURNS_ZERO).expect("flow");
    let run = harness
        .call_stubbed(RETURNS_ZERO, &[], &clean, &|_| 0)
        .expect("run");
    assert!(
        run.unanswered.is_empty(),
        "a count carried over from the earlier run: {:?}",
        run.unanswered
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
                reason.contains("nothing in the environment answers") && reason.contains("in x"),
                "the reason should name the userop: {reason}"
            );
        }
        other => panic!("a run on an unanswered userop was called {other:?}"),
    }
}

/// A call the machine made before the first unanswered value is not that
/// value's doing: the tree does not make it, so the run diverged, and the
/// userop after it does not hide that.
#[test]
fn a_difference_before_the_unanswered_userop_is_still_a_divergence() {
    let binary = image();
    let mut harness = harness(&binary);
    match verdict(&binary, RETURNS_ZERO, CALLS_THEN_READS_A_PORT, &mut harness) {
        VerifyOutcome::Diverged(found) => {
            let detail = found[0].detail.as_deref().unwrap_or_default();
            assert!(
                detail.contains("missing from the tree"),
                "the difference should be the call: {detail}"
            );
        }
        other => panic!("a call made before the userop was called {other:?}"),
    }
}

/// Negative control for the one above, on the same pair of functions shifted
/// by the order: the same call comes *after* the userop, where the machine's
/// state already rests on a made-up value, so it is not a verdict.
#[test]
fn a_difference_after_the_unanswered_userop_is_not_a_verdict() {
    let binary = image();
    let mut harness = harness(&binary);
    match verdict(&binary, RETURNS_ZERO, READS_A_PORT_THEN_CALLS, &mut harness) {
        VerifyOutcome::Inconclusive { reason } => {
            assert!(
                reason.contains("nothing in the environment answers"),
                "{reason}"
            );
        }
        other => panic!("a call made after the userop was called {other:?}"),
    }
}

/// Only some runs reach the port. Those are Unknown, the others are checked
/// and agree, and the whole is not `Equivalent`.
#[test]
fn a_run_that_reaches_the_userop_does_not_pass_for_its_siblings() {
    let binary = image();
    let mut harness = harness(&binary);
    let report = report(
        &binary,
        RETURNS_PARITY,
        PARITY_AFTER_A_PORT_ON_ODD,
        &mut harness,
    );
    let d = &report.denominators;
    assert!(d.unknown_runs > 0, "no run reached the port: {d:?}");
    assert!(d.agreed_runs > 0, "no run avoided the port: {d:?}");
    assert!(d.checked_runs < d.planned_runs, "{d:?}");
    assert!(
        !report.outcome.is_equivalent(),
        "the runs that reached the port were counted: {:?}",
        report.outcome
    );
}

/// The same check on an ELF, whose environment also records the userop and
/// goes on: two functions of a fixture rewritten so the tree's side returns 0
/// and the machine's side reads the port.
#[test]
fn an_elf_run_on_an_unanswered_userop_is_not_equivalent() {
    let source = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/ground_truth_fixture.elf");
    let mut bytes = std::fs::read(&source).expect("fixture");
    // The text segment maps file offset 0x470 at 0x201470; `sum_bytes` is 34
    // bytes and `list_len` 38.
    const SUM_BYTES: u64 = 0x20_1470;
    const LIST_LEN: u64 = 0x20_14b0;
    let at = |address: u64| (address - 0x20_1000) as usize;
    bytes[at(SUM_BYTES)..at(SUM_BYTES) + 3].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    bytes[at(LIST_LEN)..at(LIST_LEN) + 9]
        .copy_from_slice(&[0x66, 0xba, 0x60, 0x00, 0xec, 0x0f, 0xb6, 0xc0, 0xc3]);
    let dir = std::env::temp_dir().join(format!("fission-userop-elf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("patched.elf");
    std::fs::write(&path, &bytes).expect("write patched fixture");

    let binary = LoadedBinary::from_file(&path).expect("load patched fixture");
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("harness");
    let tree_agrees = verdict(&binary, SUM_BYTES, SUM_BYTES, &mut harness);
    let reads_a_port = verdict(&binary, SUM_BYTES, LIST_LEN, &mut harness);
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        matches!(tree_agrees, VerifyOutcome::Equivalent { .. }),
        "positive control: {tree_agrees:?}"
    );
    match reads_a_port {
        VerifyOutcome::Inconclusive { reason } => {
            assert!(
                reason.contains("nothing in the environment answers"),
                "{reason}"
            );
        }
        other => panic!("an ELF run on an unanswered userop was called {other:?}"),
    }
}

/// The machine traps where the tree returns: a difference in how the run
/// ended. Alone, that is a divergence; after a value the environment made up
/// it may be that value's doing (a trap the real port would not have led to),
/// so it is not.
#[test]
fn a_trap_after_the_unanswered_userop_is_not_an_asymmetric_fault() {
    let binary = image();
    let mut harness = harness(&binary);
    match verdict(&binary, RETURNS_ZERO, TRAPS, &mut harness) {
        VerifyOutcome::Diverged(found) => {
            let detail = found[0].detail.as_deref().unwrap_or_default();
            assert!(detail.contains("asymmetric"), "positive control: {detail}");
        }
        other => panic!("positive control: a machine that traps alone was called {other:?}"),
    }
    match verdict(&binary, RETURNS_ZERO, READS_A_PORT_THEN_TRAPS, &mut harness) {
        VerifyOutcome::Inconclusive { reason } => {
            assert!(
                reason.contains("nothing in the environment answers"),
                "{reason}"
            );
        }
        other => panic!("a trap after the userop was called {other:?}"),
    }
}

/// A supervisor call on a flat image goes to the bare-metal environment, which
/// answers it with zero and no kernel: the same kind of made-up value as an
/// unhandled userop, reached by another route.
#[test]
fn a_supervisor_call_on_a_flat_image_is_not_evidence() {
    let binary = image();
    let mut harness = harness(&binary);
    match verdict(&binary, RETURNS_ZERO, SUPERVISOR_CALL, &mut harness) {
        VerifyOutcome::Inconclusive { reason } => {
            assert!(reason.contains("syscall"), "{reason}");
        }
        other => panic!("a run on a supervisor call nothing answers was called {other:?}"),
    }
}

/// A machine that fails after a made-up value keeps the calls it made before
/// it: the call the tree does not make is a divergence, not an Unknown for the
/// trap that followed. (The fault itself, past the value, is still not one.)
#[test]
fn a_call_before_the_unanswered_userop_survives_a_trap_after_it() {
    let binary = image();
    let mut harness = harness(&binary);
    match verdict(
        &binary,
        RETURNS_ZERO,
        CALLS_READS_A_PORT_THEN_TRAPS,
        &mut harness,
    ) {
        VerifyOutcome::Diverged(found) => {
            let detail = found[0].detail.as_deref().unwrap_or_default();
            assert!(detail.contains("missing from the tree"), "{detail}");
        }
        other => panic!("a call made before the userop, then a trap, was called {other:?}"),
    }
}

/// Negative control for the one above: the call comes *after* the value, then
/// the machine traps. The failed run's calls are trusted only up to the value,
/// so the call is not a divergence and the trap is not a verdict.
#[test]
fn a_call_after_the_unanswered_userop_does_not_survive_a_trap() {
    let binary = image();
    let mut harness = harness(&binary);
    match verdict(
        &binary,
        RETURNS_ZERO,
        READS_A_PORT_CALLS_THEN_TRAPS,
        &mut harness,
    ) {
        VerifyOutcome::Inconclusive { reason } => {
            assert!(
                reason.contains("nothing in the environment answers"),
                "{reason}"
            );
        }
        other => panic!("a call made after the userop, then a trap, was called {other:?}"),
    }
}

/// A suite of 256 runs on `machine_at`, against the tree of `RETURNS_ZERO`.
fn budget_report(machine_at: u64) -> GroundTruthReport {
    let binary = image();
    let mut harness = harness(&binary);
    let facts = FactStore::from_binary(&binary);
    let func = FunctionInfo {
        name: "f".into(),
        address: RETURNS_ZERO,
        ..Default::default()
    };
    let pair = decompile_one(&binary, &facts, &func).expect("decompile");
    let grounding = Grounding::for_function(&binary, machine_at, &pair);
    check_ground_truth_report(
        &mut harness,
        machine_at,
        &pair.prehir,
        &pair.hir,
        &RunPlan {
            runs: 256,
            ..RunPlan::default()
        },
        &grounding,
    )
}

/// The instruction budget runs out (the run ends, it does not fail) after the
/// made-up value. A guard on the order of the checks: the budget Unknown must
/// stay ahead of the one for the made-up value, or the early stop never fires.
#[test]
fn an_instruction_budget_after_the_unanswered_userop_stops_the_suite_early() {
    let report = budget_report(READS_A_PORT_THEN_SPINS);
    let d = &report.denominators;
    assert!(d.unknown_runs > 0 && d.checked_runs == 0, "{d:?}");
    assert!(
        d.budget_stopped_runs > 0,
        "the suite spent every run: {d:?}"
    );
}
