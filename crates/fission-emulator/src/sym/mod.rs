pub mod exploration;
pub mod manager;
pub mod state;

pub use manager::{PathFeasibility, SimulationManager, SolvedInput};
pub use state::{
    CONCOLIC_PATH_STATE_VERSION, ConcolicPathState, GuestRuntimeState, SimState, SimStateHistory,
};

/// Alias for CLI compatibility — `SymbolicExecutor` is the public-facing name
/// for the TTD-backed concolic exploration engine (internally `SimulationManager`).
pub use manager::SimulationManager as SymbolicExecutor;
