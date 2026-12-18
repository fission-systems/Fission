// SPDX-License-Identifier: Apache-2.0
//! Ground truth must not read a function's return width off the tree under
//! test (issue #2073). Both sides of the comparison used to be masked to the
//! tree's declared return width, so a tree that wrongly narrowed
//! `u64 f(u64, u32)` to `int f(int, int)` agreed on every run: the argument
//! registers were drawn full width, but the machine's high half was cut away
//! before anyone looked at it.
//!
//! The fixture is `fixtures/return_width_fixture.c` (x86-64 and AArch64,
//! clang 18.1.3). `wide_pass` returns its 64-bit argument on one path; the
//! wrong trees here are the correct decompilation with the signature narrowed
//! the way a lost-width decompiler prints it. `narrow_sum` is a genuine
//! 32-bit function, the negative control.

use fission_dir::report::VerifyOutcome;
use fission_dir::{
    EmulatorHarness, GroundTruthReport, Grounding, PreHirHirPair, RunPlan,
    check_ground_truth_report, decompile_one,
};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_midend_core::ir::NirType;
use fission_static::analysis::decomp::facts::FactStore;
use std::path::PathBuf;

pub(crate) const RUNS: usize = 256;
const FIXTURES: [&str; 2] = ["return_width_x64_o2.elf", "return_width_a64_o2.elf"];

const INT: NirType = NirType::Int {
    bits: 32,
    signed: true,
};

pub(crate) fn check(
    fixture: &str,
    name: &str,
    edit: impl FnOnce(&mut PreHirHirPair),
) -> GroundTruthReport {
    check_runs(fixture, name, RUNS, edit)
}

pub(crate) fn check_runs(
    fixture: &str,
    name: &str,
    runs: usize,
    edit: impl FnOnce(&mut PreHirHirPair),
) -> GroundTruthReport {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture);
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let inner = binary.inner();
    let address = inner.functions[*inner.function_name_index.get(name).expect("symbol")].address;
    let facts = FactStore::from_binary(&binary);
    let func = FunctionInfo {
        name: name.to_string(),
        address,
        ..Default::default()
    };
    let mut pair = decompile_one(&binary, &facts, &func).expect("decompile");
    edit(&mut pair);
    let grounding = Grounding::for_function(&binary, address, &pair);
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("harness");
    check_ground_truth_report(
        &mut harness,
        address,
        &pair.prehir,
        &pair.hir,
        &RunPlan {
            runs,
            ..RunPlan::default()
        },
        &grounding,
    )
}

/// `int f(int, int)`: what a decompiler that lost the 64-bit width prints.
fn narrow_signature(pair: &mut PreHirHirPair) {
    pair.hir.return_type = INT;
    pair.prehir.return_type = INT;
    for p in &mut pair.hir.params {
        p.ty = INT;
    }
    for p in &mut pair.prehir.params {
        p.ty = INT;
    }
}

/// The tree returns 32 bits where the machine hands back the whole of a
/// 64-bit argument: the width is the one thing the tree cannot vouch for, so
/// the result is not an agreement, and the reason names the return width.
#[test]
fn a_wrongly_narrowed_pass_through_is_not_equivalent() {
    for fixture in FIXTURES {
        let report = check(fixture, "wide_pass", narrow_signature);
        match &report.outcome {
            VerifyOutcome::Equivalent { checked } => {
                panic!("{fixture}: a 32-bit tree over a 64-bit return agreed on {checked} runs")
            }
            VerifyOutcome::Diverged(_) => {}
            VerifyOutcome::Inconclusive { reason } => {
                assert!(report.denominators.unknown_runs > 0, "{fixture}: {reason}");
                assert!(
                    reason.contains("return width is unresolved"),
                    "{fixture}: {reason}"
                );
            }
            other => panic!("{fixture}: unexpected {other:?}"),
        }
    }
}

/// The same function decompiled correctly: 64 bits in, 64 bits out. The
/// x86-64 decompilation used to narrow the return to `uint`: the join
/// register's first write was 32 bits and its `cmov` write passes the 64-bit
/// argument through (#2076). The machine returns all of it, so the tree as
/// recovered, untouched, must agree on every run.
#[test]
fn the_correct_wide_pass_through_is_equivalent() {
    for fixture in FIXTURES {
        match check(fixture, "wide_pass", |_| {}).outcome {
            VerifyOutcome::Equivalent { checked } => assert_eq!(checked, RUNS, "{fixture}"),
            other => panic!("{fixture}: expected agreement, got {other:?}"),
        }
    }
}

/// `either` returns `_Bool` from two paths: `mov al, 1` on one and
/// `setl al; and al, cl` on the other, so the machine defines the low byte
/// alone. The tree used to print `int`, which claims the other three bytes
/// (#2073); every value it returns is a truth value, so it is a `bool`.
#[test]
fn a_bool_returned_on_two_paths_is_not_printed_as_int() {
    let fixture = "return_width_x64_o2.elf";
    let report = check(fixture, "either", |_| {});
    match &report.outcome {
        VerifyOutcome::Equivalent { checked } => assert_eq!(*checked, RUNS),
        other => panic!("{fixture}: expected agreement, got {other:?}"),
    }
}

/// A genuine 32-bit function: every path writes the 32-bit register, so the
/// machine's high half is clean however the arguments' high halves were set,
/// and the narrow tree agrees on every run.
#[test]
fn a_correct_narrow_function_stays_equivalent() {
    for fixture in FIXTURES {
        match check(fixture, "narrow_sum", |_| {}).outcome {
            VerifyOutcome::Equivalent { checked } => assert_eq!(checked, RUNS, "{fixture}"),
            other => panic!("{fixture}: a correct 32-bit function must agree, got {other:?}"),
        }
    }
}

/// A result narrower than 32 bits may be written alone: `setl %al` and
/// `movb $1, %al` on x86-64 leave bits 8..63 of the register as the caller had
/// them. A correct bool return must not be called undecided because of those
/// bits. `lt` is decompiled as `bool` and is the plain case. The recovered
/// tree of `either` returns `int` (#2081), which the machine's high bits
/// contradict whatever this check does, so its return is declared `bool`, as
/// the source says, before checking.
#[test]
fn a_correct_sub_word_return_written_to_the_low_byte_stays_equivalent() {
    let bool_return = |pair: &mut PreHirHirPair| {
        pair.hir.return_type = NirType::Bool;
        pair.prehir.return_type = NirType::Bool;
    };
    for fixture in FIXTURES {
        match check(fixture, "lt", |_| {}).outcome {
            VerifyOutcome::Equivalent { checked } => assert_eq!(checked, RUNS, "{fixture} lt"),
            other => panic!("{fixture} lt: expected agreement, got {other:?}"),
        }
        match check(fixture, "either", bool_return).outcome {
            VerifyOutcome::Equivalent { checked } => {
                assert_eq!(checked, RUNS, "{fixture} either")
            }
            other => panic!("{fixture} either: expected agreement, got {other:?}"),
        }
    }
}

const U8: NirType = NirType::Int {
    bits: 8,
    signed: false,
};
const I16: NirType = NirType::Int {
    bits: 16,
    signed: true,
};
const U64: NirType = NirType::Int {
    bits: 64,
    signed: false,
};
const U32: NirType = NirType::Int {
    bits: 32,
    signed: false,
};

fn set_param(pair: &mut PreHirHirPair, index: usize, ty: &NirType) {
    pair.hir.params[index].ty = ty.clone();
    pair.prehir.params[index].ty = ty.clone();
}

/// What the argument side must say about a tree that narrows a parameter the
/// machine reads whole: never Equivalent, never a run count that hides it.
fn assert_width_not_agreed(fixture: &str, what: &str, report: &GroundTruthReport) {
    match &report.outcome {
        VerifyOutcome::Equivalent { checked } => {
            panic!("{fixture} {what}: a wrongly narrowed parameter agreed on {checked} runs")
        }
        VerifyOutcome::Diverged(_) => {}
        VerifyOutcome::Inconclusive { reason } => assert!(
            reason.contains("argument width is unresolved"),
            "{fixture} {what}: {reason}"
        ),
        other => panic!("{fixture} {what}: unexpected {other:?}"),
    }
}

/// The machine's argument registers are drawn without the tree's parameter
/// types. `wide_pass` hands its 64-bit `x` back whole; a tree that calls `x` a
/// `bool`, `u8` or `short` used to be handed a `bool`, `u8` or `short` in the
/// machine's register too, so the two agreed. Now the machine's high half
/// is the draw's, and the difference is a divergence.
#[test]
fn a_64_bit_parameter_narrowed_to_a_byte_or_bool_is_diverged() {
    for fixture in FIXTURES {
        for (what, ty) in [("u8", U8), ("i16", I16), ("bool", NirType::Bool)] {
            // The source returns `u64`; the x86-64 tree prints `uint` (#2081),
            // which is the return side's own gap, so the type is the source's.
            let report = check(fixture, "wide_pass", |pair| {
                set_param(pair, 0, &ty);
                pair.hir.return_type = U64;
                pair.prehir.return_type = U64;
            });
            assert!(
                matches!(report.outcome, VerifyOutcome::Diverged(_)),
                "{fixture} wide_pass x as {what}: {:?}",
                report.outcome
            );
        }
    }
}

/// `narrow_sum`'s `n` is a whole 32-bit word. The review probe narrowed it to
/// `bool`/`u8`/`i16` and read Equivalent 256/256 on both targets. The bits
/// that tell are 1..31 (8..31 for `u8`), which an ABI that extends a narrow
/// argument defines as zero, so a difference there may be a callee that
/// relies on the extension: the width is unresolved, not Equivalent.
#[test]
fn a_32_bit_parameter_narrowed_below_a_word_is_not_equivalent() {
    for fixture in FIXTURES {
        for (what, ty) in [("u8", U8), ("i16", I16), ("bool", NirType::Bool)] {
            let report = check(fixture, "narrow_sum", |pair| set_param(pair, 1, &ty));
            assert_width_not_agreed(fixture, &format!("narrow_sum n as {what}"), &report);
        }
    }
}

/// The negative controls: correct narrow signatures (`bool`, `unsigned char`,
/// `short`) on a callee that does not read the bits the type does not have.
/// AArch64 clang extends inside the callee; gcc does on x86-64. The AArch64
/// trees come out wide (`uint`) and are given the source's parameter types.
#[test]
fn correct_narrow_parameters_stay_equivalent() {
    let cases: [(&str, &[NirType]); 3] = [
        ("sel", &[NirType::Bool, U32]),
        ("lt_u8", &[U8, U8]),
        ("lt_i16", &[I16, I16]),
    ];
    for (name, tys) in cases {
        for (fixture, retype) in [
            ("return_width_a64_o2.elf", true),
            ("return_width_gcc_x64_o2.elf", name == "sel"),
        ] {
            // The AArch64 tree of `lt_i16` zero-extends one operand
            // (`(ushort)param_1`) where the source sign-extends: a body
            // defect of its own, not what is checked here.
            // AArch64 `sel` tests bit 0 (`tst w0, #1`): a byte of 2 is false
            // to it and true to a bool, which is left undecided, not agreed.
            if name == "sel" && fixture == "return_width_a64_o2.elf" {
                let report = check(fixture, name, |pair| {
                    for (i, ty) in tys.iter().enumerate() {
                        set_param(pair, i, ty);
                    }
                });
                match &report.outcome {
                    VerifyOutcome::Inconclusive { reason } => {
                        assert!(reason.contains("argument width is unresolved"), "{reason}");
                        assert!(report.denominators.unknown_runs > 0);
                    }
                    other => panic!("{fixture} {name}: {other:?}"),
                }
                continue;
            }
            if name == "lt_i16" && retype {
                continue;
            }
            let report = check(fixture, name, |pair| {
                if retype {
                    for (i, ty) in tys.iter().enumerate() {
                        set_param(pair, i, ty);
                    }
                }
            });
            match report.outcome {
                VerifyOutcome::Equivalent { checked } => {
                    assert_eq!(checked, RUNS, "{fixture} {name}")
                }
                other => panic!("{fixture} {name}: correct narrow signature, got {other:?}"),
            }
        }
    }
}

/// clang on x86-64 reads a narrow argument's bits 8..31 (`testl %edi,%edi`
/// for a bool), trusting the caller's extension. A run that leaves those
/// bits as the caller had them may differ from the correct `u8` tree, and
/// that must not be a divergence.
#[test]
fn a_callee_relying_on_the_callers_extension_is_not_diverged() {
    let report = check("return_width_x64_o2.elf", "sel", |pair| {
        set_param(pair, 0, &NirType::Bool);
        set_param(pair, 1, &U32);
    });
    match &report.outcome {
        VerifyOutcome::Inconclusive { reason } => {
            assert!(reason.contains("argument width is unresolved"), "{reason}");
            assert!(report.denominators.unknown_runs > 0);
        }
        other => panic!("expected an unresolved width, got {other:?}"),
    }
}

/// A byte parameter wrongly typed `bool` (the machine compares whole bytes;
/// the tree sees 0 or 1): never Equivalent, on every fixture.
#[test]
fn a_byte_parameter_typed_bool_is_not_equivalent() {
    for fixture in [
        "return_width_x64_o2.elf",
        "return_width_a64_o2.elf",
        "return_width_gcc_x64_o2.elf",
    ] {
        let report = check(fixture, "lt_u8", |pair| {
            set_param(pair, 0, &NirType::Bool);
            set_param(pair, 1, &U8);
        });
        assert_width_not_agreed(fixture, "lt_u8 a as bool", &report);
    }
}

/// With a plan too short to reach the scheduled unextended runs, a tree with
/// a narrow parameter must not be Equivalent either.
#[test]
fn a_short_plan_does_not_agree_on_a_narrowed_parameter() {
    for runs in [1, 3, 4, 19] {
        let report = check_runs("return_width_x64_o2.elf", "narrow_sum", runs, |pair| {
            set_param(pair, 1, &U8)
        });
        assert!(
            !matches!(report.outcome, VerifyOutcome::Equivalent { .. }),
            "{runs} runs: {:?}",
            report.outcome
        );
    }
}

/// Stronger control: clang x86-64 `lt_u8` / `lt_i16` are already narrow in the
/// decompiled tree and the callee reads exactly 8 / 16 bits.
#[test]
fn clang_x64_narrow_comparisons_stay_equivalent() {
    for name in ["lt_u8", "lt_i16"] {
        match check("return_width_x64_o2.elf", name, |_| {}).outcome {
            VerifyOutcome::Equivalent { checked } => assert_eq!(checked, RUNS, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    }
}

/// A correct narrow tree over a plan short enough that only run 4 can be the
/// unextended run (`--runs 5`) is Equivalent: run 4 is scheduled, so the
/// guard that refuses a plan with no unextended run does not fire.
#[test]
fn a_short_plan_with_the_scheduled_run_agrees_on_a_correct_narrow_tree() {
    let report = check_runs("return_width_x64_o2.elf", "lt_u8", 5, |_| {});
    match report.outcome {
        VerifyOutcome::Equivalent { checked } => assert_eq!(checked, 5),
        other => panic!("{other:?}"),
    }
}
