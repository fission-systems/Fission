//! Concolic path exploration over Fission's P-Code emulator.
//!
//! This crate owns the exploration layer: [`SimulationManager`] (also exported
//! as `SymbolicExecutor`), [`SimState`], `DFS`/`DirectedSearch` techniques, and
//! path-feasibility checks. The emulator owns the execution semantics and the
//! full guest-state checkpoint primitive ([`ConcolicPathState`]).

#![forbid(unsafe_code)]

pub mod exploration;
pub mod manager;
pub mod state;

pub use fission_emulator::concolic::{
    CONCOLIC_PATH_STATE_VERSION, ConcolicPathState, GuestRuntimeState,
};
pub use manager::{PathFeasibility, SimulationManager, SolvedInput};
pub use state::{SimState, SimStateHistory};

/// Alias for CLI compatibility — `SymbolicExecutor` is the public-facing name
/// for the concolic exploration engine (internally `SimulationManager`).
pub use manager::SimulationManager as SymbolicExecutor;
