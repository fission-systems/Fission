// SPDX-License-Identifier: Apache-2.0
//! Ground truth must not read a function's return width off the tree under
//! test (issue #2073). Both sides of the comparison used to be masked to the
//! tree's declared return width, so a tree that wrongly narrowed
//! `u64 f(u64, u32)` to `int f(int, int)` agreed on every run: the argument
//! registers were drawn full width, but the machine's high half was cut away
//! before anyone looked at it.
//!
//! The fixture is `testdata/return_width_fixture.c` (x86-64 and AArch64,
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

const RUNS: usize = 256;
const FIXTURES: [&str; 2] = ["return_width_x64_o2.elf", "return_width_a64_o2.elf"];

const INT: NirType = NirType::Int {
    bits: 32,
    signed: true,
};

fn check(fixture: &str, name: &str, edit: impl FnOnce(&mut PreHirHirPair)) -> GroundTruthReport {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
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
            runs: RUNS,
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
