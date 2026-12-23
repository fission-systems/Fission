use std::sync::Arc;

use anyhow::Result;
use fission_emulator::concolic::ConcolicPathState;
use fission_emulator::core::{Emulator, SymBranch};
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
    /// Where the exploration of this path started, which is where a replay of
    /// it starts too. `None` for a state that is a start itself: the first
    /// one, or one put together by hand, which no replay of the branches in
    /// its history would lead to.
    pub(crate) origin: Option<Arc<SimState>>,
}

impl SimState {
    /// Where replays of this state's path start. A state that is a start
    /// itself forgets the branches before it.
    pub(crate) fn replay_origin(&mut self) -> Arc<SimState> {
        if let Some(origin) = &self.origin {
            return Arc::clone(origin);
        }
        self.history.decisions.clear();
        Arc::new(self.clone())
    }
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

/// One symbolic branch a path took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BranchDecision {
    /// Instructions started when it ran, its own included.
    step_index: u64,
    pc: u64,
    pub(crate) side: BranchSide,
    /// How many of the path's constraints held before it.
    pub(crate) known: usize,
}

impl BranchDecision {
    /// Whether a run that recorded `event` took this same decision.
    pub(crate) fn was_taken_by(&self, event: &SymBranch) -> bool {
        (self.step_index, self.pc, self.side)
            == (event.step_index, event.pc, BranchSide::taken_by(event))
    }
}

/// Which way a symbolic branch went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BranchSide {
    /// A conditional branch: whether its condition held.
    Condition(bool),
    /// An indirect branch: where it went.
    Target(Option<u64>),
}

impl BranchSide {
    pub(crate) fn taken_by(event: &SymBranch) -> Self {
        if event.indirect_targets.is_empty() {
            Self::Condition(event.condition_val_taken)
        } else {
            Self::Target(event.alt_addr)
        }
    }
}

#[derive(Debug, Clone)]
pub struct SimStateHistory {
    /// The list of branch constraints that were taken to reach this state.
    pub constraints: Vec<SymExpr>,
    /// Branch PCs visited on this path, in order, for loop-detection techniques.
    /// A visit is one entry however many times the instruction branches.
    pub branch_pcs: Vec<u64>,
    /// False once histories from different paths have been merged; the
    /// per-path branch sequence is no longer a single path's visit order.
    pub branch_history_valid: bool,
    /// The symbolic branches a replay of this path has to take, in order.
    pub(crate) decisions: Vec<BranchDecision>,
    /// Branches up to this step are not in `decisions`: histories merged
    /// there took them differently.
    pub(crate) merged_through: u64,
}

impl SimStateHistory {
    /// Add the `side` taken at `event`, and what that says about the input.
    pub(crate) fn decide(&mut self, event: &SymBranch, side: BranchSide, constraint: SymExpr) {
        let visited = self
            .decisions
            .last()
            .is_some_and(|last| (last.step_index, last.pc) == (event.step_index, event.pc));
        if !visited {
            self.branch_pcs.push(event.pc);
        }
        self.decisions.push(BranchDecision {
            step_index: event.step_index,
            pc: event.pc,
            side,
            known: self.constraints.len(),
        });
        self.constraints.push(constraint);
    }

    /// Whether a replay checks `event` against `decisions`.
    pub(crate) fn covers(&self, event: &SymBranch) -> bool {
        event.step_index > self.merged_through
    }
}

impl Default for SimStateHistory {
    fn default() -> Self {
        Self {
            constraints: Vec::new(),
            branch_pcs: Vec::new(),
            branch_history_valid: true,
            decisions: Vec::new(),
            merged_through: 0,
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
            origin: None,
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
            origin: None,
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
            origin: None,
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
    /// linear branch-PC history because it no longer describes one path. A
    /// replay of the merged state takes either path there and is checked from
    /// there on.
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
        merged.history.decisions.clear();
        merged.history.merged_through = self.step_index;
        let one_origin = match (&self.origin, &other.origin) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        };
        if !one_origin {
            merged.origin = None;
        }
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
            origin: None,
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
        new_state.origin = None;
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
