//! Verification adapters (V0–V3) for compiled modules.

pub mod solver;

pub use solver::{
    EquivalenceVerdict, SolverCheckReport, SymbolicOutcome, prove_equivalent_functions,
};
