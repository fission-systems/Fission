//! Verification adapters (V0–V3) for compiled modules.

pub mod solver;

pub use solver::{EquivalenceVerdict, SolverCheckReport, prove_equivalent_functions};
