//! Emulator-grounded ground truth: compares PreHIR's and HIR's concrete
//! evaluation ([`crate::eval`]) against what the real machine code, run
//! through the real [`fission_emulator::Emulator`] via
//! [`crate::emu_driver::EmulatorHarness`], actually returns for the same
//! concrete arguments.
//!
//! This is the tier [`crate::diff`] can never provide on its own: PreHIR and
//! HIR are both decompiler-derived, so a bug shared by both structuring
//! stages (the exact same wrong logic surviving the PreHIR->HIR conversion)
//! would make them agree with each other while both disagreeing with the
//! real machine. A three-way result -- `{emulator, dir_eval, hir_eval}` --
//! catches that class of bug.

mod classify;
mod compare;
mod suite;
mod types;

use fission_midend_core::ir::HirFunction;
use fission_midend_prehir::PreHirFunction;

use self::classify::RunSuiteKind;
use self::suite::run_ground_truth_suite;
use crate::emu_driver::EmulatorHarness;
use crate::initial_state::{InitialStatePolicy, RunPlan};
use crate::report::VerifyOutcome;

#[cfg(test)]
use self::classify::{
    build_report_assumptions, return_register_extends_cleanly, unknown_termination_reason,
};
#[cfg(test)]
use self::compare::{
    KnownObject, bound_escaped_frame_objects, compare_calls, compare_escaped_objects,
    compare_writes, declared_objects, frame_wide_difference, param_slots,
    unobserved_call_arguments,
};
#[cfg(test)]
use crate::emu_driver::{
    EscapedFramePointer, FrameExclusionAudit, FrameExclusionJustification, FrameExclusionSpec,
    ObservedCall,
};
#[cfg(test)]
use crate::eval::CallEvent;
#[cfg(test)]
use crate::product::{FoundationIdentity, UnresolvedEffect, UnresolvedEffectKind};
#[cfg(test)]
use crate::report::Divergence;
#[cfg(test)]
use fission_midend_core::ir::NirBindingOrigin;
#[cfg(test)]
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub use crate::product::{CallComparisonKind, MemoryComparisonKind};
pub use types::{
    AdmissibleCase, BUDGET_STOP_RUNS, ConcreteObservationScope, ConcreteWitness,
    GroundTruthDenominators, GroundTruthRelationReport, GroundTruthRelationVerdict,
    GroundTruthReport, Grounding, SamplingEvidenceClass, SamplingEvidenceSummary, StubSummary,
    TerminationKind, WitnessKind,
};

/// Run `prehir`, `hir` and the real machine code from the same initial
/// states (`plan`) and compare what each returns. Calls are refused; see
/// [`check_ground_truth_with`] for the tier that stubs them.
pub fn check_ground_truth(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &PreHirFunction,
    hir: &HirFunction,
    plan: &RunPlan,
) -> VerifyOutcome {
    check_ground_truth_with(harness, address, prehir, hir, plan, &Grounding::default())
}

/// Run [`check_ground_truth_report`] and return only its [`VerifyOutcome`].
pub fn check_ground_truth_with(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &PreHirFunction,
    hir: &HirFunction,
    plan: &RunPlan,
    grounding: &Grounding,
) -> VerifyOutcome {
    check_ground_truth_report(harness, address, prehir, hir, plan, grounding).outcome
}

/// Audited version of [`check_ground_truth_with`]: preserves initial-state
/// policy, exact observation scope, full run denominators, and native-vs-
/// synthetic witness separation.
pub fn check_ground_truth_report(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &PreHirFunction,
    hir: &HirFunction,
    plan: &RunPlan,
    grounding: &Grounding,
) -> GroundTruthReport {
    run_ground_truth_suite(
        harness,
        address,
        prehir,
        hir,
        grounding,
        InitialStatePolicy::synthetic_default(),
        RunSuiteKind::SyntheticPlan(plan),
    )
}

/// Check one explicit [`AdmissibleCase`] under strict native memory and
/// permission enforcement (`lazy_memory = None`, no synthetic call stubs).
pub fn check_admissible_case(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &PreHirFunction,
    hir: &HirFunction,
    case: &AdmissibleCase<'_>,
    grounding: &Grounding,
) -> GroundTruthReport {
    run_ground_truth_suite(
        harness,
        address,
        prehir,
        hir,
        grounding,
        InitialStatePolicy::native_admissible(),
        RunSuiteKind::NativeCase(case),
    )
}

#[cfg(test)]
mod tests;
