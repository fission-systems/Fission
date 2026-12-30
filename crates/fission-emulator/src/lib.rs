// Guest bytes are untrusted, and the emulator handles them in safe Rust only.
// With the `jit` feature it also runs compiled code; the executable memory
// and the `unsafe` that needs are in `fission-jit`, behind a safe interface.
#![cfg_attr(not(test), forbid(unsafe_code))]

pub mod arch;
pub mod block;
pub mod block_cache;
pub mod call_stack;
pub mod concolic;
pub mod concrete_capabilities;
mod control_flow;
pub mod core;
pub mod float_ops;
mod fp_environment;
mod fp_machine_state;
pub use fp_machine_state::{FpRegisterDifference, X86FpMachineState};
mod fx_state;
pub use fx_state::LegacyFpState;
pub mod interp;
pub mod launch;
pub mod loader;
mod masked_store;
pub mod metrics;
pub mod observe;
pub mod os;
pub mod pcode;
pub mod reverse;
mod shadow_ops;
pub mod snapshot;
pub mod softfloat;
pub mod srd;
pub mod system;
pub mod taint;
pub mod trace;
mod typed_call;
pub mod unpack;
pub use typed_call::PreservedFpState;

/// Convert a byte-oriented emulator size to the solver's bit-width unit.
pub(crate) const fn bit_width_from_byte_size(byte_size: u32) -> u32 {
    byte_size.saturating_mul(8)
}

pub use arch::{ArchInfo, Endianness};
pub use call_stack::{CallFrame, FrameOrigin};
pub use concolic::{CONCOLIC_PATH_STATE_VERSION, ConcolicPathState, GuestRuntimeState};
pub use core::{
    Emulator, GuestTrap, RunOutcome, SymbolicAddressPolicy, TtdSeekIncomplete, TtdSeekRefused,
    UnansweredUserop, UnansweredUseropCause, UnansweredUseropPolicy,
};
pub use metrics::{
    BudgetReport, CoverageReport, EmulatorMetrics, ExploredStateReport, MachineStateReport,
    MemoryReadReport, ReportWarning, SandboxMetricsReport, SolvedInputReport,
    SymbolicExploreReport,
};
pub use observe::{
    BehaviorArgPolicy, BehaviorEvent, BehaviorLog, CallOutcome, CallStatus, CodeRevisionId,
    Coverage, CoverageMode, DEFAULT_COVERAGE_RECORD_LIMIT, EffectScope, HleAttempt,
    InsnRevisionKey, ObserveMask, Observer, ShadowMode, SyscallAttempt, TranslatedBlockRecord,
};
pub use os::{BareMetalEnv, HleResult, LinuxEnv, OsEnvironment, WindowsEnv};
pub use pcode::eval::Evaluator;
pub use pcode::state::MachineState;
pub use snapshot::EmulatorSnapshot;
pub use srd::{
    CaptureOpts, FieldDelta, MallocngProbe, OwnerLayer, SemanticReplayDelta, SemanticReplaySnapshot,
};
pub use taint::{TaintDependencyKind, TaintHit, TaintSource, TaintState};
pub use unpack::{EmulatedUnpackError, UnpackBudgetKind, UnpackLimits, emulate_unpack};

#[cfg(test)]
mod tests {
    use super::bit_width_from_byte_size;
    use fission_solver::solver::Solver;

    #[test]
    fn byte_sizes_cross_into_solver_as_bit_widths() {
        for (bytes, expected_bits) in [(1, 8), (4, 32), (8, 64)] {
            assert_eq!(bit_width_from_byte_size(bytes), expected_bits);
            let mut solver = Solver::new();
            let id = solver.register_var("boundary".to_string(), bit_width_from_byte_size(bytes));
            assert_eq!(solver.nodes()[&id].get_bit_width(), expected_bits);
        }
    }
}
