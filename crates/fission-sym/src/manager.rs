use crate::exploration::ExplorationTechnique;
use crate::state::{BranchSide, SimState, SimStateHistory};
use anyhow::{Context, Result};
use fission_emulator::core::{Emulator, RunOutcome, SymBranch};
use fission_solver::{SatResult, SymExpr, SymNodeId};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// What the solver established about one path's constraints.
///
/// Three answers, not two: a solver that could not decide (an operation
/// without a circuit, a width past 64 bits, a spent conflict budget, an
/// oracle that kept contradicting the model, a panic) has neither proved the
/// path reachable nor proved it impossible. Reading that as `false` filed a
/// reachable path under `unsat` and dropped it from exploration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathFeasibility {
    /// The solver found a model for the constraints.
    Feasible,
    /// The solver proved the constraints unsatisfiable.
    Infeasible,
    /// The solver gave no verdict; the string says why.
    Undecided(String),
}

/// An angr-style Simulation Manager that orchestrates states across different stashes.
pub struct SimulationManager {
    /// The underlying emulator, used to restore and step path states.
    pub emu: Emulator,
    /// Stashes categorize states based on their current status.
    pub stashes: HashMap<String, Vec<SimState>>,
    /// Active exploration techniques.
    pub techniques: Vec<Box<dyn ExplorationTechnique>>,
    /// Safety bound on `step` iterations during `explore` / `step_all`.
    pub max_steps: u64,
    /// How many `step()` calls have completed in this explore session.
    pub steps_taken: u64,
    /// Solver models whose replay took the path they were solved for.
    pub replay_successes: u64,
    /// Forks parked in `unverified` because no replay took their path: no
    /// model, no input to put it in, or a run that went another way.
    pub replay_fallbacks: u64,
    /// Outcome/failure reason counts for the report.
    pub reasons: std::collections::BTreeMap<String, usize>,
}

impl SimulationManager {
    /// Convenience constructor for CLI use: creates an initial state from the emulator's current PC.
    ///
    /// If the active OS environment cannot be snapshotted for concolic
    /// isolation, this falls back to a legacy capture without a
    /// `ConcolicPathState`; the first `step` then fails when the OS refuses the
    /// restore. Use [`Self::try_new`] to surface that error up front.
    pub fn new(emu: Emulator) -> Self {
        let initial_state = SimState::capture_from_emulator(&emu).unwrap_or_else(|_| {
            let machine_state = emu.state.clone();
            SimState::new(emu.inst_count, emu.pc, machine_state)
                .with_environment(emu.vfs.clone(), emu.stdin_buffer.clone())
        });
        Self::with_initial_state(emu, initial_state)
    }

    /// Checked constructor that captures the full versioned [`fission_emulator::concolic::ConcolicPathState`]
    /// up front and fails explicitly if the active OS environment is unsupported
    /// for concolic isolation.
    pub fn try_new(emu: Emulator) -> Result<Self> {
        let initial_state = SimState::capture_from_emulator(&emu)?;
        Ok(Self::with_initial_state(emu, initial_state))
    }

    pub fn with_initial_state(mut emu: Emulator, initial_state: SimState) -> Self {
        // Exploration needs the run to stop at tainted branches,
        // and it needs the shadow layer to be there to taint them with. Shadow
        // is off by default now, so asking for it is the explorer's job.
        emu.concolic_stop_on_branch = true;
        emu.set_shadow_mode(fission_emulator::observe::ShadowMode::Symbolic);
        let mut stashes = HashMap::new();
        stashes.insert("active".to_string(), vec![initial_state]);
        stashes.insert("deadended".to_string(), Vec::new());
        stashes.insert("unsat".to_string(), Vec::new());
        stashes.insert("undecided".to_string(), Vec::new());
        stashes.insert("unconstrained".to_string(), Vec::new());
        stashes.insert("errored".to_string(), Vec::new());
        stashes.insert("unverified".to_string(), Vec::new());
        stashes.insert("deferred".to_string(), Vec::new());
        stashes.insert("found".to_string(), Vec::new());
        stashes.insert("avoid".to_string(), Vec::new());

        Self {
            emu,
            stashes,
            techniques: Vec::new(),
            max_steps: 64,
            steps_taken: 0,
            replay_successes: 0,
            replay_fallbacks: 0,
            reasons: std::collections::BTreeMap::new(),
        }
    }

    fn note_reason(&mut self, reason: &str) {
        *self.reasons.entry(reason.to_string()).or_insert(0) += 1;
    }

    pub fn with_max_steps(mut self, n: u64) -> Self {
        self.max_steps = n;
        self
    }

    pub fn use_technique(&mut self, mut tech: Box<dyn ExplorationTechnique>) {
        tech.setup(&mut self.stashes);
        tech.setup_emulator(&mut self.emu);
        self.techniques.push(tech);
    }

    pub fn stash_len(&self, name: &str) -> usize {
        self.stashes.get(name).map(|v| v.len()).unwrap_or(0)
    }

    /// Whether `state`'s path constraints are satisfiable, as the solver
    /// established it. Only a proof of unsatisfiability is
    /// [`PathFeasibility::Infeasible`]; `Unknown`, a solver error and a solver
    /// panic are [`PathFeasibility::Undecided`].
    pub fn path_feasibility(&mut self, state: &SimState) -> PathFeasibility {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let verdict = self
                .emu
                .solver
                .check_sat_with_oracle(Some(&state.machine_state), &state.history.constraints);
            (verdict, self.emu.solver.last_unknown().cloned())
        }));
        match result {
            Ok((Ok(SatResult::Sat), _)) => PathFeasibility::Feasible,
            Ok((Ok(SatResult::Unsat), _)) => PathFeasibility::Infeasible,
            Ok((Ok(SatResult::Unknown), reason)) => PathFeasibility::Undecided(match reason {
                Some(reason) => format!("solver returned Unknown: {reason:?}"),
                None => "solver returned Unknown".to_string(),
            }),
            Ok((Err(error), _)) => PathFeasibility::Undecided(format!("solver error: {error:#}")),
            Err(_) => PathFeasibility::Undecided("solver panicked".to_string()),
        }
    }

    /// Step all states in the `active` stash.
    pub fn step(&mut self) -> Result<()> {
        self.steps_taken = self.steps_taken.saturating_add(1);
        let active_states = self
            .stashes
            .get_mut("active")
            .map(std::mem::take)
            .unwrap_or_default();
        let mut reached = Vec::new();
        for state in active_states {
            self.advance(state, &mut reached)?;
        }
        for stash in STEP_STASHES {
            self.stashes.entry(stash.to_string()).or_default();
        }
        for (stash, state) in reached {
            self.stashes
                .entry(stash.to_string())
                .or_default()
                .push(state);
        }

        let mut techniques = std::mem::take(&mut self.techniques);
        for tech in techniques.iter_mut() {
            tech.step_with_emulator(&mut self.emu, &mut self.stashes);
        }
        self.techniques = techniques;

        Ok(())
    }

    /// Run `state` to its next symbolic branch or its end, and put every path
    /// that leaves there into `reached`, each with the stash it belongs in.
    fn advance(
        &mut self,
        mut state: SimState,
        reached: &mut Vec<(&'static str, SimState)>,
    ) -> Result<()> {
        let origin = state.replay_origin();
        // Restore the full versioned path snapshot (RAM, registers, OS state,
        // heap cursor, clocks, signals, exit status, stdin, and flush stale
        // cached decoded blocks).
        state.restore_into(&mut self.emu)?;
        let run = self.run_stretch(&state.history.constraints)?;
        let mut followed = self.capture(&origin, state.history)?;
        if run.branches.is_empty() {
            reached.push((self.stash_for(run.ended), followed));
            return Ok(());
        }

        // Prune only what the solver proved impossible. A path it could not
        // decide is kept, but not explored: exploring it would let a technique
        // report a target reached on a path nobody showed to exist.
        let others = self.split(&mut followed, &run.branches)?;
        let mut untried = VecDeque::from([followed]);
        untried.extend(others);
        for _ in 0..MAX_FORKS_PER_STEP {
            let Some(mut path) = untried.pop_front() else {
                return Ok(());
            };
            match self.path_feasibility(&path) {
                PathFeasibility::Feasible => {}
                PathFeasibility::Infeasible => {
                    self.note_reason("path_infeasible");
                    reached.push(("unsat", path));
                    continue;
                }
                PathFeasibility::Undecided(reason) => {
                    self.note_undecided(&path, &reason);
                    reached.push(("undecided", path));
                    continue;
                }
            }
            if let Some(replay) = self.replay(&origin, &path)? {
                self.replay_successes = self.replay_successes.saturating_add(1);
                reached.push((self.stash_for(replay.ended), replay.state));
                untried.extend(replay.others);
            } else {
                self.replay_fallbacks = self.replay_fallbacks.saturating_add(1);
                self.note_reason("replay_fallback");
                path.replay_verified = false;
                reached.push(("unverified", path));
            }
        }
        for path in untried {
            self.note_reason("fork_limit");
            reached.push(("undecided", path));
        }
        Ok(())
    }

    fn note_undecided(&mut self, path: &SimState, reason: &str) {
        let category = if reason.contains("panicked") {
            "solver_panic"
        } else if reason.starts_with("solver error") {
            "solver_error"
        } else {
            "solver_unknown"
        };
        self.note_reason(category);
        tracing::warn!(pc = path.pc, %reason, "path feasibility undecided");
    }

    /// The stash of a state whose run ended as `ended` says, counting why.
    fn stash_for(&mut self, ended: Option<Ended>) -> &'static str {
        let Some(Ended { stash, reason }) = ended else {
            return "active";
        };
        self.note_reason(reason);
        stash
    }

    /// The emulator's state as the end of a path from `origin`.
    fn capture(&self, origin: &Arc<SimState>, history: SimStateHistory) -> Result<SimState> {
        let mut state = SimState::capture_from_emulator(&self.emu)?.with_history(history);
        state.origin = Some(Arc::clone(origin));
        Ok(state)
    }

    /// Run on from where the emulator is to the end of the next instruction
    /// with a symbolic branch, or to wherever the run ends before that.
    ///
    /// `known` is what the path has decided so far: the solver sees it while
    /// symbolic addresses and indirect targets are evaluated during the run.
    fn run_stretch(&mut self, known: &[SymExpr]) -> Result<Stretch> {
        self.emu.solver.clear_assertions();
        for constraint in known {
            self.emu
                .solver
                .try_assert(constraint.clone())
                .map_err(|error| anyhow::anyhow!("path constraint is invalid: {error}"))?;
        }
        let configured = self.emu.max_inst;
        let path_limit = self
            .techniques
            .iter()
            .filter_map(|technique| technique.max_path_instructions())
            .min();
        let limited_by_technique =
            path_limit.is_some_and(|limit| configured.is_none_or(|current| limit < current));
        if limited_by_technique {
            self.emu.max_inst = path_limit;
        }
        self.emu.sym_events.clear();
        self.emu.sym_stop_requested = false;
        self.emu.halt_requested = false;
        let run = self.emu.resume();
        let branches = std::mem::take(&mut self.emu.sym_events);
        let at_branch = self.emu.sym_stop_requested && !branches.is_empty();
        self.emu.max_inst = configured;
        self.emu.solver.clear_assertions();
        // Clear stop so subsequent forks can run again.
        self.emu.sym_stop_requested = false;

        let ended = match run {
            Err(error) => {
                tracing::warn!(%error, "symbolic state run failed");
                Some(("errored", "run_error"))
            }
            Ok(RunOutcome::SymGate | RunOutcome::HitBreakpoint(_)) if at_branch => None,
            Ok(RunOutcome::HitBudget) if limited_by_technique => {
                Some(("length_limited", "length_limit"))
            }
            Ok(RunOutcome::HitBudget) => Some(("budget_limited", "budget_hit")),
            Ok(other) => Some(("deadended", ending(&other))),
        };
        let ended = ended.map(|(stash, reason)| Ended { stash, reason });
        Ok(Stretch { branches, ended })
    }

    /// Record `branches` in the history of `followed`, the state of the run
    /// that took them, and return the paths that go another way at one of
    /// them. Those have the address they would go on from, but not the state
    /// they would have there: only a replay gives that.
    fn split(&self, followed: &mut SimState, branches: &[SymBranch]) -> Result<Vec<SimState>> {
        let mut others = Vec::new();
        for branch in branches {
            let (taken, ways) = self.ways(branch)?;
            for way in ways {
                let mut other = followed.fork_from_checkpoint(way.constraint.clone(), way.pc)?;
                other.origin = followed.origin.clone();
                other.history = followed.history.clone();
                other.history.decide(branch, way.side, way.constraint);
                others.push(other);
            }
            followed
                .history
                .decide(branch, BranchSide::taken_by(branch), taken);
        }
        Ok(others)
    }

    /// What going the way the run went at `branch` says about the input, and
    /// the other ways there are.
    fn ways(&self, branch: &SymBranch) -> Result<(SymExpr, Vec<Way>)> {
        let expression = |node: Option<fission_solver::SymNodeId>| {
            node.and_then(|node| self.emu.solver.nodes().get(&node).cloned())
                .with_context(|| format!("the branch at 0x{:x} has no expression", branch.pc))
        };
        if branch.indirect_targets.is_empty() {
            let holds = expression(branch.condition_node)?;
            let fails = SymExpr::new_eq(holds.clone(), SymExpr::new_const(0, 1));
            let (taken, constraint) = if branch.condition_val_taken {
                (holds, fails)
            } else {
                (fails, holds)
            };
            let other = Way {
                side: BranchSide::Condition(!branch.condition_val_taken),
                constraint,
                pc: branch.alt_addr.unwrap_or(branch.pc),
            };
            return Ok((taken, vec![other]));
        }
        let target = expression(branch.target_node.or(branch.condition_node))?;
        let went = branch
            .alt_addr
            .with_context(|| format!("the branch at 0x{:x} went nowhere", branch.pc))?;
        let is = |to| {
            let width = target.get_bit_width();
            SymExpr::new_eq(target.clone(), SymExpr::new_const(to, width))
        };
        let others = branch.indirect_targets.iter().filter(|&&to| to != went);
        let ways = others.map(|&to| Way {
            side: BranchSide::Target(Some(to)),
            constraint: is(to),
            pc: to,
        });
        Ok((is(went), ways.collect()))
    }

    /// Step until no states remain in the `active` stash, a technique completes,
    /// or `max_steps` is hit.
    pub fn step_all(&mut self) -> Result<()> {
        while self.steps_taken < self.max_steps {
            if self.stashes.get("active").is_none_or(Vec::is_empty) {
                break;
            }
            if self.techniques.iter().any(|t| t.is_complete(&self.stashes)) {
                break;
            }
            self.step()?;
        }
        Ok(())
    }

    /// Alias for `step_all()` — used by the CLI `--sym-explore` flag.
    pub fn explore(&mut self) -> Result<()> {
        self.step_all()
    }

    /// Concrete values for the symbolic inputs `state`'s path depends on:
    /// one assignment, from the solver's model, that drives execution down
    /// the path its constraints record. `None` when the path is not
    /// satisfiable (or the solver could not decide). Inputs are the
    /// variables the constraints mention: first the ones symbolic from the
    /// start (`argv1_<address>`, `sym_<address>`) by address, then the bytes
    /// read from standard input (`stdin_<address>`) in the order the program
    /// read them, so two reads into one buffer give two inputs of one name.
    pub fn solve_inputs(&mut self, state: &SimState) -> Option<Vec<SolvedInput>> {
        let model = self.solve_model(state)?;
        Some(model.into_iter().map(|(_, input)| input).collect())
    }

    /// [`Self::solve_inputs`] with each input's variable.
    fn solve_model(&mut self, state: &SimState) -> Option<Vec<(SymNodeId, SolvedInput)>> {
        let mut vars: std::collections::BTreeMap<SymNodeId, String> = Default::default();
        for constraint in &state.history.constraints {
            constraint.visit_preorder(&mut |expr| {
                if let SymExpr::Var { id, name, .. } = expr {
                    vars.insert(*id, name.clone());
                }
            });
        }
        // Only a model this query produced is an answer: after a panic or an
        // `Unknown` the solver may still hold the previous query's model --
        // another path's inputs, reported as this one's.
        let solved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.emu
                .solver
                .check_sat_with_oracle(Some(&state.machine_state), &state.history.constraints)
        }));
        if !matches!(solved, Ok(Ok(SatResult::Sat))) {
            return None;
        }
        let mut inputs: Vec<(SymNodeId, SolvedInput)> = vars
            .into_iter()
            .filter_map(|(id, name)| {
                let value = self.emu.solver.get_value(id)?;
                Some((id, SolvedInput { name, value }))
            })
            .collect();
        inputs.sort_by_cached_key(|(id, input)| {
            let position = self.emu.symbolic_stdin_position(*id);
            let address = input_address(&input.name).unwrap_or(u64::MAX);
            (position, address, input.name.clone())
        });
        Some(inputs)
    }

    /// Run `path` from the start of the exploration on an input that the
    /// solver says takes it. Accepted only when the run takes every decision
    /// of the path, in order; then it is the path, and its state is the one
    /// that input really leads to.
    ///
    /// From the start, not from the last branch: the state there was computed
    /// from an earlier input, in registers and memory the new one would have
    /// changed too.
    fn replay(&mut self, origin: &Arc<SimState>, path: &SimState) -> Result<Option<Replay>> {
        let Some(model) = self.solve_model(path) else {
            return Ok(None);
        };
        origin.restore_into(&mut self.emu)?;
        if !self.install_model(&model)? {
            return Ok(None);
        }
        let replay = self.follow(origin, &path.history);
        self.emu.clear_symbolic_stdin_overrides();
        replay
    }

    /// Run on until every decision in `path` has been taken; `None` as soon as
    /// the run goes another way or ends before that.
    fn follow(&mut self, origin: &Arc<SimState>, path: &SimStateHistory) -> Result<Option<Replay>> {
        let mut decisions = path.decisions.iter().peekable();
        while let Some(next) = decisions.peek() {
            let run = self.run_stretch(&path.constraints[..next.known])?;
            let mut branches = run.branches.iter().filter(|branch| path.covers(branch));
            let mut beyond = Vec::new();
            for branch in branches.by_ref() {
                match decisions.next() {
                    Some(decision) if decision.was_taken_by(branch) => {}
                    Some(_) => return Ok(None),
                    None => beyond.push(branch.clone()),
                }
            }
            if decisions.peek().is_none() {
                // The branching instruction went on past the last decision,
                // and there may be more ways to leave it.
                let mut state = self.capture(origin, path.clone())?;
                let others = self.split(&mut state, &beyond)?;
                return Ok(Some(Replay {
                    state,
                    ended: run.ended,
                    others,
                }));
            }
            if run.ended.is_some() {
                return Ok(None);
            }
        }
        Ok(None)
    }

    /// Give the guest the model's inputs: standard-input bytes when it reads
    /// them, and bytes that were symbolic before the exploration started where
    /// they are in memory, keeping their variables. Returns whether there was
    /// anywhere to put one.
    fn install_model(&mut self, model: &[(SymNodeId, SolvedInput)]) -> Result<bool> {
        let ram = self.emu.state.ram_space();
        let mut stdin = std::collections::BTreeMap::new();
        let mut installed = false;
        for (variable, input) in model {
            let value = input.value as u8;
            if let Some(position) = self.emu.symbolic_stdin_position(*variable) {
                stdin.insert(position, value);
                installed = true;
            }
            if let Some(at) = input_address(&input.name)
                && self.emu.state.get_shadow_memory(ram, at) == Some(*variable)
            {
                self.emu
                    .state
                    .write_space_preserving_shadow(ram, at, &[value])?;
                installed = true;
            }
        }
        self.emu.set_symbolic_stdin_overrides(stdin);
        Ok(installed)
    }
}

/// The run of one path up to and including one instruction with symbolic
/// branches.
struct Stretch {
    /// The branches it took in that instruction, in order.
    branches: Vec<SymBranch>,
    /// Why the run cannot go on; `None` when it only stopped at a branch.
    ended: Option<Ended>,
}

/// Why a path's run is over, and the stash that says so.
struct Ended {
    stash: &'static str,
    reason: &'static str,
}

/// A way to go at a symbolic branch.
struct Way {
    side: BranchSide,
    /// What going there says about the input.
    constraint: SymExpr,
    /// Where it leads, or the branch itself when that is inside the
    /// instruction.
    pc: u64,
}

/// A path replayed to its last decision.
struct Replay {
    state: SimState,
    ended: Option<Ended>,
    /// The other ways to go at branches the replay met after that decision,
    /// in the same instruction.
    others: Vec<SimState>,
}

/// Most paths tried for one state in one step. One instruction can hold a
/// loop with a symbolic branch in every turn; what is left at the limit is
/// parked in `undecided`.
const MAX_FORKS_PER_STEP: usize = 256;

/// The stashes a step sorts states into, there from the first step on.
const STEP_STASHES: [&str; 8] = [
    "active",
    "deadended",
    "unsat",
    "undecided",
    "errored",
    "unverified",
    "length_limited",
    "budget_limited",
];

/// How a run that is over ended, for the report.
fn ending(outcome: &RunOutcome) -> &'static str {
    match outcome {
        RunOutcome::Halted | RunOutcome::ProcessExited => "exited",
        RunOutcome::HitBreakpoint(_) => "breakpoint",
        RunOutcome::HitWatchpoint(_) => "watchpoint",
        RunOutcome::Interrupted => "interrupted",
        RunOutcome::LoopExit => "loop_exit",
        RunOutcome::Returned => "returned",
        RunOutcome::Stepped => "stepped",
        RunOutcome::Unimplemented { .. } => "unimplemented",
        RunOutcome::SymGate => "no_symbolic_branch",
        RunOutcome::HitBudget => "budget_hit",
    }
}

impl SimulationManager {
    /// What the exploration found, for a report: per-stash counts, and the
    /// `found` and `deadended` states with the inputs that reach each one.
    /// At most `cap` states are listed (found first); the rest are counted
    /// in `omitted`.
    pub fn report(&mut self, cap: usize) -> fission_emulator::metrics::SymbolicExploreReport {
        let stashes = self
            .stashes
            .iter()
            .map(|(name, states)| (name.clone(), states.len()))
            .collect();
        let mut listed = 0usize;
        let mut omitted = 0usize;
        let mut take = |manager: &mut Self, stash: &str| {
            let states = manager.stashes.get(stash).cloned().unwrap_or_default();
            let mut out = Vec::new();
            for state in &states {
                if listed >= cap {
                    omitted += 1;
                    continue;
                }
                listed += 1;
                let inputs = manager.solve_inputs(state).map(|inputs| {
                    inputs
                        .into_iter()
                        .map(|input| fission_emulator::metrics::SolvedInputReport {
                            name: input.name,
                            value: input.value,
                        })
                        .collect()
                });
                out.push(fission_emulator::metrics::ExploredStateReport {
                    pc: state.pc,
                    step: state.step_index,
                    constraints: state.history.constraints.len(),
                    inputs,
                });
            }
            out
        };
        let found = take(self, "found");
        let deadended = take(self, "deadended");
        let unverified = take(self, "unverified");
        fission_emulator::metrics::SymbolicExploreReport {
            steps: self.steps_taken,
            max_steps: self.max_steps,
            stashes,
            found,
            deadended,
            unverified,
            omitted,
            reasons: self.reasons.clone(),
            replay_successes: self.replay_successes,
            replay_fallbacks: self.replay_fallbacks,
        }
    }
}

/// One symbolic input and the value a solved path gives it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SolvedInput {
    pub name: String,
    pub value: u64,
}

/// The address in an input's name (`stdin_4198400` -> 4198400).
fn input_address(name: &str) -> Option<u64> {
    name.rsplit_once('_')?.1.parse().ok()
}
