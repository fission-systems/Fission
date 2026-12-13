//! First executable P-code-native DIR slice.
//!
//! The reconstructor deliberately admits only contiguous, side-effect-free
//! integer regions.  Unsupported memory, call, and control-flow operations are
//! rejected instead of being approximated.  The verifier executes the original
//! P-code with `fission-emulator` and then asks `fission-solver` whether any
//! input can distinguish it from the reconstructed expression.

use std::collections::HashMap;

use fission_emulator::{
    MachineState,
    pcode::eval::{Evaluator, StepResult},
};
use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_solver::{Solver, SymExpr};

use crate::product::{
    AssumptionKind, CallObservation, CandidateSemantics, CandidateSource, DirCandidate,
    DirCounterexample, DirReconstructor, DirVerifier, EvidenceStrength, ObservationScope,
    ObservedLocation, PcodeFoundation, PcodeNativeBinaryOp, PcodeNativeConvertOp, PcodeNativeExpr,
    PcodeNativeInput, PcodeNativeInputOrigin, PcodeNativeRegion, PcodeNativeUnaryOp,
    PcodeRegionSelection, UnresolvedEffect, UnresolvedEffectKind, ValidationAssumption,
    ValidationBudget, ValidationEvidence, ValidationVerdict,
};
use crate::scalar_semantics::{ShiftKind, shift, shift_sym};
use crate::symbolic::{SolverVerdict, classify_solver_result};

mod exec;
mod reconstruct;
mod render;
mod symbolic_lower;
mod verifier;

pub use self::reconstruct::{PcodeNativeReconstructError, PcodeNativeReconstructor};
pub use self::verifier::PcodeObservationVerifier;

use self::{exec::*, reconstruct::*, render::*, symbolic_lower::*};

#[cfg(test)]
mod tests;
