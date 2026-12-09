//! Solver-backed PreHIR/HIR symbolic equivalence (the symbolic tier).
//!
//! Orchestrates [`crate::lower_sym`] (AST -> `SymExpr`) and
//! `fission_solver::Solver` (the real SAT/SMT-style solver): lower PreHIR's and
//! HIR's return value to one closed-form `SymExpr` each over a *shared* set
//! of parameter `Var`s, assert they're unequal, and ask the solver to
//! decide. `Unsat` is a genuine proof of equivalence (for the modeled
//! subset -- see [`crate::lower_sym`]'s scope notes), not "no counterexample
//! found among a few samples" the way [`crate::diff`]'s boundary-value
//! sweep is. `Sat` gives a real counterexample -- the exact input the
//! solver found the two sides diverge on, immediately replayable through
//! [`crate::ground_truth`] to see what the real machine actually computes
//! there.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use fission_midend_core::ir::{HirFunction, NirBindingOrigin, NirType};
use fission_midend_prehir::PreHirFunction;
use fission_solver::Solver;
use fission_solver::ast::{Sort, SymExpr, SymNodeId};
use fission_solver::solver::SatResult;

use crate::eval::{interpret_hir, interpret_prehir};
use crate::lower_sym::{
    self, CallValues, LowerSymError, LoweredFunctionPaths, MemoryRead, PATH_EXPLORE_BUDGET,
    SharedMemory, SymbolicCall, SymbolicExitKind, checked_scalar_type,
};
use crate::product::{
    AssumptionKind, AssuranceBand, AssuranceClassification, AssuranceContractError,
    AssuranceReport, CallObservation, DirCounterexample, EvidenceStrength, FoundationIdentity,
    ObservationScope, UnresolvedEffect, UnresolvedEffectKind, ValidationAssumption,
    ValidationBudget, ValidationEvidence, ValidationVerdict,
};
use crate::report::UnsupportedReason;

mod bv;
mod entry;
mod obligations;
mod paths;
#[cfg(test)]
mod tests;
mod types;
mod validation;
mod witness;

pub(crate) use self::bv::*;
pub use self::entry::*;
pub use self::obligations::*;
use self::paths::*;
pub use self::types::*;
pub(crate) use self::validation::*;
use self::witness::*;
