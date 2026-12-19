use anyhow::Result;
use fission_emulator::concolic::ConcolicPathState;
use fission_emulator::core::Emulator;
use fission_emulator::os::vfs::SimVFS;
use fission_emulator::pcode::state::MachineState;
use fission_solver::SymExpr;

/// A concolic execution state.
///
/// Tracks the path constraints alongside the versioned [`ConcolicPathState`]
/// snapshot of both `MachineState` and guest-visible OS/process state.
#[derive(Clone)]
pub struct SimState {
    /// The TTD step index this state is currently at.
    pub step_index: u64,
    /// The current Program Counter (PC) of this state.
    pub pc: u64,
    /// Constraints accumulated along this specific execution path.
    pub history: SimStateHistory,
    /// Copy-on-Write memory context.
    pub machine_state: MachineState,
    /// Virtual File System snapshot.
    pub vfs: Option<SimVFS>,
    /// Mock standard input buffer snapshot.
    pub stdin_buffer: Option<Vec<u8>>,
    /// Full versioned guest/OS path-state snapshot when captured from an `Emulator`.
    pub path_state: Option<ConcolicPathState>,
    /// Whether this state was produced by a verified replay (or is the
    /// initial concrete baseline). A forced-PC fallback after failed replay
    /// sets this to `false` and is parked in the `unverified` stash.
    pub replay_verified: bool,
}

impl std::fmt::Debug for SimState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimState")
            .field("step_index", &self.step_index)
            .field("pc", &self.pc)
            .field("history", &self.history)
            .field("has_path_state", &self.path_state.is_some())
            .field("replay_verified", &self.replay_verified)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct SimStateHistory {
    /// The list of branch constraints that were taken to reach this state.
    pub constraints: Vec<SymExpr>,
    /// Branch PCs visited on this path, in order, for loop-detection techniques.
    pub branch_pcs: Vec<u64>,
    /// False once histories from different paths have been merged; the
    /// per-path branch sequence is no longer a single path's visit order.
    pub branch_history_valid: bool,
}

impl Default for SimStateHistory {
    fn default() -> Self {
        Self {
            constraints: Vec::new(),
            branch_pcs: Vec::new(),
            branch_history_valid: true,
        }
    }
}

impl SimState {
    pub fn new(step_index: u64, pc: u64, machine_state: MachineState) -> Self {
        Self {
            step_index,
            pc,
            history: SimStateHistory::default(),
            machine_state,
            vfs: None,
            stdin_buffer: None,
            path_state: None,
            replay_verified: true,
        }
    }

    /// Capture a full `SimState` snapshot from `emu`, including all guest-visible
    /// OS, allocator, clock, TLS, signal, and exit metadata.
    pub fn capture_from_emulator(emu: &Emulator) -> Result<Self> {
        let path_state = ConcolicPathState::capture(emu)?;
        Ok(Self {
            step_index: path_state.step_index,
            pc: path_state.pc,
            history: SimStateHistory::default(),
            machine_state: path_state.machine_state.clone(),
            vfs: Some(path_state.vfs.clone()),
            stdin_buffer: path_state.stdin_buffer.clone(),
            path_state: Some(path_state),
            replay_verified: true,
        })
    }

    /// Restore this state into `emu`, flushing the decoded block cache and resetting
    /// all path-local fields (including `stdin_buffer = None`).
    pub fn restore_into(&self, emu: &mut Emulator) -> Result<()> {
        if let Some(ref ps) = self.path_state {
            ps.restore(emu)?;
            // Keep explicit top-level overrides in sync if a caller updated
            // `SimState::{pc, step_index, vfs}` directly. stdin is already
            // restored by `ConcolicPathState::restore`; the SimState stdin
            // setters update `path_state` too, so no second restore is needed.
            emu.pc = self.pc;
            emu.inst_count = self.step_index;
            if let Some(ref vfs) = self.vfs {
                emu.vfs = vfs.clone();
            }
            return Ok(());
        }

        // Legacy/manual `SimState::new(...)` path without a captured
        // `ConcolicPathState`: let the emulator validate OS snapshot capability,
        // preserve host hooks, flush stale cached blocks, honor `stdin_buffer = None`,
        // and clear stale fault/termination metadata from any prior sibling run.
        emu.restore_machine_checkpoint(
            &self.machine_state,
            self.pc,
            self.step_index,
            self.vfs.as_ref(),
            self.stdin_buffer.as_deref(),
        )
    }

    /// Capture a forked sibling state from `emu` at `target_pc` with `constraint`.
    pub fn fork_from_emulator(
        &self,
        emu: &Emulator,
        constraint: SymExpr,
        target_pc: u64,
    ) -> Result<Self> {
        let mut path_state = ConcolicPathState::capture(emu)?;
        path_state.pc = target_pc;
        path_state.halt_requested = false;
        path_state.exit_code = None;
        path_state.exit_signal = None;

        let mut history = self.history.clone();
        history.constraints.push(constraint);

        Ok(Self {
            step_index: path_state.step_index,
            pc: target_pc,
            history,
            machine_state: path_state.machine_state.clone(),
            vfs: Some(path_state.vfs.clone()),
            stdin_buffer: path_state.stdin_buffer.clone(),
            path_state: Some(path_state),
            replay_verified: self.replay_verified,
        })
    }

    /// Merge two states that reconverged with the same complete guest state.
    ///
    /// The concrete checkpoint is kept from `self`; path constraints become
    /// the disjunction of both paths. Returns `None` unless both states are
    /// replay-verified and `ConcolicPathState::exact_eq` proves equality of
    /// every machine address-space page/shadow/register/unique byte, runtime
    /// field, VFS content, and a semantically equal OS snapshot (shared Arc or
    /// an explicit `OsEnvironment::concolic_states_equal` contract; opaque
    /// OS snapshots are excluded fail-closed). Merged states invalidate the
    /// linear branch-PC history because it no longer describes one path.
    pub fn merge_identical(&self, other: &SimState, emu: &Emulator) -> Option<SimState> {
        if self.pc != other.pc || self.step_index != other.step_index {
            return None;
        }
        let (Some(a), Some(b)) = (&self.path_state, &other.path_state) else {
            return None;
        };
        if !a.exact_eq(b, emu) {
            return None;
        }
        if !self.replay_verified || !other.replay_verified {
            return None;
        }
        let path_expr = |history: &SimStateHistory| -> SymExpr {
            let mut iter = history.constraints.iter().cloned();
            let Some(first) = iter.next() else {
                return SymExpr::new_const(1, 1);
            };
            iter.fold(first, |acc, constraint| {
                SymExpr::And(Box::new(acc), Box::new(constraint))
            })
        };
        let merged_constraint = SymExpr::Or(
            Box::new(path_expr(&self.history)),
            Box::new(path_expr(&other.history)),
        );
        let mut merged = self.clone();
        merged.history.constraints = vec![merged_constraint];
        // The merged state represents a disjunction of paths, so a single
        // linear branch-PC sequence cannot describe it accurately.
        merged.history.branch_pcs.clear();
        merged.history.branch_history_valid = false;
        Some(merged)
    }

    /// Fork from this state's already captured checkpoint instead of the
    /// emulator's current state. The checkpoint is cloned and its PC changed
    /// to `target_pc`; halt/exit metadata is cleared on the fork.
    pub fn fork_from_checkpoint(&self, constraint: SymExpr, target_pc: u64) -> Result<Self> {
        let Some(mut path_state) = self.path_state.clone() else {
            anyhow::bail!("cannot fork a SimState without a captured ConcolicPathState");
        };
        path_state.pc = target_pc;
        path_state.halt_requested = false;
        path_state.exit_code = None;
        path_state.exit_signal = None;

        let mut history = self.history.clone();
        history.constraints.push(constraint);

        Ok(Self {
            step_index: path_state.step_index,
            pc: target_pc,
            history,
            machine_state: path_state.machine_state.clone(),
            vfs: Some(path_state.vfs.clone()),
            stdin_buffer: path_state.stdin_buffer.clone(),
            path_state: Some(path_state),
            replay_verified: self.replay_verified,
        })
    }

    /// Keep the constraints that led here. A state that finished (exited, or
    /// stopped with no further symbolic branch) is rebuilt from the machine
    /// state, and without this its path would read as unconstrained.
    pub fn with_history(mut self, history: SimStateHistory) -> Self {
        self.history = history;
        self
    }

    pub fn with_environment(mut self, vfs: SimVFS, stdin_buffer: Option<Vec<u8>>) -> Self {
        self.vfs = Some(vfs.clone());
        self.stdin_buffer = stdin_buffer.clone();
        if let Some(ref mut ps) = self.path_state {
            ps.vfs = vfs;
            ps.stdin_buffer = stdin_buffer;
        }
        self
    }

    pub fn with_constraint(
        &self,
        constraint: SymExpr,
        next_step: u64,
        next_pc: u64,
        machine_state: MachineState,
    ) -> Self {
        let mut new_state = self.clone(); // Clones history, vfs, stdin_buffer, path_state
        new_state.history.constraints.push(constraint);
        new_state.step_index = next_step;
        new_state.pc = next_pc;
        new_state.machine_state = machine_state.clone();
        if let Some(ref mut ps) = new_state.path_state {
            ps.step_index = next_step;
            ps.pc = next_pc;
            ps.machine_state = machine_state;
        }
        new_state
    }

    pub fn with_constraint_and_env(
        &self,
        constraint: SymExpr,
        next_step: u64,
        next_pc: u64,
        machine_state: MachineState,
        vfs: SimVFS,
        stdin_buffer: Option<Vec<u8>>,
    ) -> Self {
        let mut new_state = self.with_constraint(constraint, next_step, next_pc, machine_state);
        new_state.vfs = Some(vfs.clone());
        new_state.stdin_buffer = stdin_buffer.clone();
        if let Some(ref mut ps) = new_state.path_state {
            ps.vfs = vfs;
            ps.stdin_buffer = stdin_buffer;
        }
        new_state
    }
}
