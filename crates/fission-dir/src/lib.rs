//! P-code-rooted DIR product contracts and verification backends.
//!
//! [`product`] owns the public, independent DIR artifact: a readable candidate
//! plus an explicit assurance report tied to an immutable validated P-code
//! foundation.  HIR and PreHIR are candidate sources, never the oracle.
//!
//! [`native`] implements the first real product slice: a typed reconstruction
//! of pure single-block integer P-code, concrete observations through
//! `fission-emulator`, and universal proof or counterexample search through
//! `fission-solver`.
//!
//! The legacy PreHIR/HIR comparison modules below remain transitional backend
//! infrastructure.  Their three tiers are increasingly expensive and strong:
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
//! This is a heavy, opt-in "deep verify" tier -- `scripts/quality/
//! prehir_hir_check.py` stays the fast, cheap, no-solver/no-emulator structural
//! heuristic that runs routinely across the full corpus. See
//! `crates/fission-dir`'s design note in `PROJECT.md` for the full
//! rationale and phasing.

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
pub mod native;
pub mod product;
pub mod report;
pub(crate) mod scalar_semantics;
pub mod symbolic;

#[cfg(test)]
mod scalar_contract_tests;

pub use call_sites::{MachineFlow, call_sites};
pub use decompile::{DecompileError, PreHirHirPair, decompile_one};
pub use diff::{
    ConcreteDiffReport, ConcreteDiffStatus, ConcreteSampleCounts, SampleErrorKind, default_samples,
    diff_prehir_hir, diff_prehir_hir_detailed,
};
pub use emu_driver::{
    CallOutcome, CallStub, EmulatorHarness, EscapedFramePointer, FrameExclusionAudit,
    FrameExclusionJustification, FrameExclusionSpec, MemoryAccessAudit, ObservedCall, StubbedEnd,
    StubbedRun,
};
pub use eval::{
    hir_free_names, interpret_hir, interpret_hir_with_memory, interpret_hir_with_state,
    interpret_prehir, interpret_prehir_with_memory, interpret_prehir_with_state, prehir_free_names,
};
pub use ground_truth::{
    AdmissibleCase, CallComparisonKind, ConcreteObservationScope, ConcreteWitness,
    GroundTruthDenominators, GroundTruthReport, Grounding, MemoryComparisonKind, StubSummary,
    TerminationKind, WitnessKind, check_admissible_case, check_ground_truth,
    check_ground_truth_report, check_ground_truth_with,
};
pub use initial_state::{
    ConstraintKind, DEFAULT_RUNS, DEFAULT_SEED, InitialState, InitialStateDomain,
    InitialStateIdentity, InitialStatePolicy, InitialStatePolicyItem, RunPlan, StateAdmissibility,
};
pub use native::{PcodeNativeReconstructError, PcodeNativeReconstructor, PcodeObservationVerifier};
pub use product::*;
pub use report::{Divergence, UnsupportedReason, VerifyOutcome};
pub use symbolic::check_symbolic_equivalence;
