//! Fission's internal verification tool (ADR 0021): it checks the decompiler
//! against the p-code foundation and produces no output of its own.
//!
//! [`PcodeFoundation`] identifies the validated p-code a check ran against, and
//! [`product`] holds the shared verification contract (`ValidationVerdict`,
//! `AssuranceReport`, `ObservationScope`, etc.).
//!
//! The verification tiers, increasingly expensive and strong:
//!
//! - **concrete** ([`eval`]/[`diff`]): a shared tree-walking evaluator over
//!   `PreHirStmt`/`HirStmt`, diffed on a fixed cross-product of boundary-value
//!   samples. Zero solver/emulator dependency -- infrastructure the other
//!   two tiers build on, not itself a strong check (blind to a bug shared by
//!   both PreHIR and HIR).
//! - **ground-truth** ([`emu_driver`]/[`ground_truth`]): drives the real
//!   `fission-emulator` to actually call the compiled function with concrete
//!   arguments and read back its real return value, then compares that
//!   ground truth against both concrete PreHIR and HIR evaluations. Catches
//!   bugs the concrete tier can't (both decompiler paths agreeing with each
//!   other but not with the real machine).
//! - **symbolic** ([`lower_sym`]): lowers `PreHirExpr`/`HirExpr` to
//!   `fission_solver::ast::SymExpr` and asks the real SAT/SMT-style solver
//!   to either prove PreHIR and HIR equivalent (`Unsat`) or produce a genuine
//!   counterexample (`Sat`), for loop-free functions.
//!
//! Beside the tiers, [`undefined_reads`] lists the locals the printed text
//! reads before anything defines them. It is a defect report, not a verdict.
//!
//! This is a heavy, opt-in "deep verify" tier -- `scripts/quality/
//! prehir_hir_check.py` stays the fast, cheap, no-solver/no-emulator structural
//! heuristic that runs routinely across the full corpus. See
//! `crates/fission-dir`'s design note in `PROJECT.md` for the full
//! rationale and phasing.

#![forbid(unsafe_code)]

pub mod call_sites;
pub mod decompile;
pub mod diff;
pub mod emu_driver;
pub mod eval;
pub mod formal;
pub mod ground_truth;
pub mod initial_state;
pub mod lower_sym;
pub mod metamorphic;
pub mod mutate;
pub mod oracle_cross;
pub mod product;
pub mod report;
pub(crate) mod scalar_semantics;
pub mod symbolic;
pub mod typed_scalar;
pub mod undefined_reads;
pub mod vector_tree;
pub mod vector_value;

#[cfg(test)]
mod scalar_contract_tests;

pub use call_sites::{MachineFlow, call_sites};
pub use decompile::{DecompileError, PreHirHirPair, decompile_one};
pub use diff::{
    ConcreteDiffReport, ConcreteDiffStatus, ConcreteSampleCounts, SampleErrorKind, default_samples,
    diff_prehir_hir, diff_prehir_hir_declared, diff_prehir_hir_detailed,
    diff_prehir_hir_with_return_policy,
};
pub use emu_driver::{
    CallOutcome, CallStub, EmulatorHarness, EscapedFramePointer, FrameExclusionAudit,
    FrameExclusionJustification, FrameExclusionSpec, MemoryAccessAudit, ObservedCall, ReturnPair,
    StubbedEnd, StubbedRun, TypedByteCallOutcome, TypedCallOutcome,
};
pub use eval::{
    hir_free_names, interpret_hir, interpret_hir_with_memory, interpret_hir_with_state,
    interpret_prehir, interpret_prehir_with_memory, interpret_prehir_with_state, prehir_free_names,
};
pub use ground_truth::{
    AdmissibleCase, BUDGET_STOP_RUNS, ConcreteObservationScope, ConcreteWitness,
    GroundTruthDenominators, GroundTruthRelationReport, GroundTruthRelationVerdict,
    GroundTruthReport, Grounding, SamplingEvidenceClass, SamplingEvidenceSummary, StubSummary,
    TerminationKind, WitnessKind, check_admissible_case, check_ground_truth,
    check_ground_truth_report, check_ground_truth_with,
};
pub use initial_state::{
    ConstraintKind, DEFAULT_RUNS, DEFAULT_SEED, InitialState, InitialStateDomain,
    InitialStateIdentity, InitialStatePolicy, InitialStatePolicyItem, RunPlan, StateAdmissibility,
};
pub use product::*;
pub use report::{Divergence, UnsupportedReason, VerifyOutcome};
pub use symbolic::check_symbolic_equivalence;
pub use undefined_reads::{UndefinedReach, UndefinedRead, undefined_reads};
