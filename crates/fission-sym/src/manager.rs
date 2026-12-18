use crate::exploration::ExplorationTechnique;
use crate::state::SimState;
use anyhow::Result;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_solver::{SatResult, SymExpr};
use std::collections::HashMap;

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
    /// Distinct solver models that were replayed from the pre-step checkpoint.
    pub replay_successes: u64,
    /// Forks that fell back to a forced alternate PC because a model could
    /// not be replayed (no model, concrete-only path, or replay divergence).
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
        let mut next_active = Vec::new();
        let mut next_deadended = Vec::new();
        let mut next_unsat = Vec::new();
        let mut next_undecided = Vec::new();
        let mut next_errored = Vec::new();
        let mut next_unverified = Vec::new();
        let mut next_length_limited = Vec::new();
        let mut next_budget_limited = Vec::new();

        for state in active_states {
            // Restore the full versioned path snapshot (RAM, registers, OS state,
            // heap cursor, clocks, signals, exit status, stdin, and flush stale
            // cached decoded blocks).
            state.restore_into(&mut self.emu)?;

            // Run until the next symbolic branch or halt (Phase D gate).
            // The solver sees this path's conditions while symbolic
            // addresses/indirect targets are evaluated during the run.
            self.emu.solver.clear_assertions();
            for constraint in &state.history.constraints {
                self.emu
                    .solver
                    .try_assert(constraint.clone())
                    .map_err(|error| anyhow::anyhow!("path constraint is invalid: {error}"))?;
            }
            let path_limit = self
                .techniques
                .iter()
                .filter_map(|technique| technique.max_path_instructions())
                .min();
            let original_max_inst = self.emu.max_inst;
            let limited_by_path_limiter = path_limit
                .is_some_and(|limit| original_max_inst.is_none_or(|current| limit < current));
            if let Some(limit) = path_limit {
                self.emu.max_inst = Some(match original_max_inst {
                    Some(current) => current.min(limit),
                    None => limit,
                });
            }
            self.emu.sym_events.clear();
            self.emu.sym_stop_requested = false;
            self.emu.halt_requested = false;
            let run_result = self.emu.resume();
            let gate_stopped = self.emu.sym_stop_requested;
            self.emu.max_inst = original_max_inst;
            self.emu.solver.clear_assertions();
            // Clear stop so subsequent forks can run again.
            self.emu.sym_stop_requested = false;

            let outcome = match run_result {
                Ok(outcome) => outcome,
                Err(error) => {
                    self.note_reason("run_error");
                    tracing::warn!(%error, "symbolic state run failed");
                    next_errored.push(
                        SimState::capture_from_emulator(&self.emu)?
                            .with_history(state.history.clone()),
                    );
                    continue;
                }
            };
            match outcome {
                RunOutcome::SymGate => {}
                RunOutcome::HitBreakpoint(_) if gate_stopped && !self.emu.sym_events.is_empty() => {
                }
                RunOutcome::HitBudget => {
                    let stopped = SimState::capture_from_emulator(&self.emu)?
                        .with_history(state.history.clone());
                    if limited_by_path_limiter {
                        self.note_reason("length_limit");
                        next_length_limited.push(stopped);
                    } else {
                        self.note_reason("budget_hit");
                        next_budget_limited.push(stopped);
                    }
                    continue;
                }
                other => {
                    let reason = match other {
                        RunOutcome::Halted | RunOutcome::ProcessExited => "exited",
                        RunOutcome::HitBreakpoint(_) => "breakpoint",
                        RunOutcome::HitWatchpoint(_) => "watchpoint",
                        RunOutcome::Interrupted => "interrupted",
                        RunOutcome::LoopExit => "loop_exit",
                        RunOutcome::Returned => "returned",
                        RunOutcome::Stepped => "stepped",
                        RunOutcome::Unimplemented { .. } => "unimplemented",
                        RunOutcome::SymGate | RunOutcome::HitBudget => unreachable!(),
                    };
                    self.note_reason(reason);
                    next_deadended.push(
                        SimState::capture_from_emulator(&self.emu)?
                            .with_history(state.history.clone()),
                    );
                    continue;
                }
            }

            let branches = std::mem::take(&mut self.emu.sym_events);
            let Some(branch) = branches.into_iter().next() else {
                self.note_reason("no_symbolic_branch");
                next_deadended.push(
                    SimState::capture_from_emulator(&self.emu)?.with_history(state.history.clone()),
                );
                continue;
            };
            let forks: Vec<(SymExpr, u64, bool)> = if !branch.indirect_targets.is_empty() {
                let Some(node) = branch.target_node.or(branch.condition_node) else {
                    next_deadended.push(
                        SimState::capture_from_emulator(&self.emu)?
                            .with_history(state.history.clone()),
                    );
                    continue;
                };
                let Some(target_expr) = self.emu.solver.nodes().get(&node).cloned() else {
                    next_deadended.push(
                        SimState::capture_from_emulator(&self.emu)?
                            .with_history(state.history.clone()),
                    );
                    continue;
                };
                let width = target_expr.get_bit_width();
                branch
                    .indirect_targets
                    .iter()
                    .map(|&target| {
                        (
                            SymExpr::new_eq(target_expr.clone(), SymExpr::new_const(target, width)),
                            target,
                            true,
                        )
                    })
                    .collect()
            } else {
                let Some(cond_node) = branch.condition_node else {
                    next_deadended.push(
                        SimState::capture_from_emulator(&self.emu)?
                            .with_history(state.history.clone()),
                    );
                    continue;
                };
                let Some(cond_expr) = self.emu.solver.nodes().get(&cond_node).cloned() else {
                    next_deadended.push(
                        SimState::capture_from_emulator(&self.emu)?
                            .with_history(state.history.clone()),
                    );
                    continue;
                };

                let true_expr = cond_expr.clone();
                let false_expr = SymExpr::Eq(
                    Box::new(cond_expr),
                    Box::new(SymExpr::Const { val: 0, size: 1 }),
                );
                let concrete_pc = self.emu.pc;
                let alt_pc = branch.alt_addr.unwrap_or(concrete_pc);
                let (concrete_constraint, alt_constraint) = if branch.condition_val_taken {
                    (true_expr, false_expr)
                } else {
                    (false_expr, true_expr)
                };
                vec![
                    (concrete_constraint, concrete_pc, branch.condition_val_taken),
                    (alt_constraint, alt_pc, !branch.condition_val_taken),
                ]
            };

            let post_branch =
                SimState::capture_from_emulator(&self.emu)?.with_history(state.history.clone());
            let branch_pc = branch.pc;
            let mut path_constraints = state.history.constraints.clone();

            // Prune only what the solver proved impossible. A path it could
            // not decide is kept, but not explored: exploring it would let a
            // technique report a target reached on a path nobody showed to
            // exist.
            for (constraint, target_pc, expected_taken) in forks {
                let mut fallback =
                    post_branch.fork_from_checkpoint(constraint.clone(), target_pc)?;
                let feasibility = self.path_feasibility(&fallback);
                match feasibility {
                    PathFeasibility::Feasible => {
                        path_constraints.truncate(state.history.constraints.len());
                        path_constraints.push(constraint.clone());
                        let mut history = state.history.clone();
                        history.constraints.push(constraint);
                        history.branch_pcs.push(branch_pc);
                        let model = self.solve_constraints_for(&state, &path_constraints);
                        let replay = match model.as_deref() {
                            Some(inputs) if !inputs.is_empty() => self.replay_from_checkpoint(
                                &state,
                                &history,
                                inputs,
                                branch.pc,
                                expected_taken,
                                target_pc,
                            )?,
                            _ => None,
                        };
                        if let Some(replayed) = replay {
                            self.replay_successes = self.replay_successes.saturating_add(1);
                            next_active.push(replayed);
                        } else {
                            self.replay_fallbacks = self.replay_fallbacks.saturating_add(1);
                            self.note_reason("replay_fallback");
                            fallback.replay_verified = false;
                            fallback.history = history;
                            next_unverified.push(fallback);
                        }
                    }
                    PathFeasibility::Infeasible => {
                        self.note_reason("path_infeasible");
                        next_unsat.push(fallback);
                    }
                    PathFeasibility::Undecided(reason) => {
                        let category = if reason.contains("panicked") {
                            "solver_panic"
                        } else if reason.starts_with("solver error") {
                            "solver_error"
                        } else {
                            "solver_unknown"
                        };
                        self.note_reason(category);
                        tracing::warn!(pc = fallback.pc, %reason, "path feasibility undecided");
                        next_undecided.push(fallback);
                    }
                }
            }
        }

        self.stashes
            .entry("active".to_string())
            .or_default()
            .extend(next_active);
        self.stashes
            .entry("deadended".to_string())
            .or_default()
            .extend(next_deadended);
        self.stashes
            .entry("unsat".to_string())
            .or_default()
            .extend(next_unsat);
        self.stashes
            .entry("undecided".to_string())
            .or_default()
            .extend(next_undecided);
        self.stashes
            .entry("errored".to_string())
            .or_default()
            .extend(next_errored);
        self.stashes
            .entry("unverified".to_string())
            .or_default()
            .extend(next_unverified);
        self.stashes
            .entry("length_limited".to_string())
            .or_default()
            .extend(next_length_limited);
        self.stashes
            .entry("budget_limited".to_string())
            .or_default()
            .extend(next_budget_limited);

        let mut techniques = std::mem::take(&mut self.techniques);
        for tech in techniques.iter_mut() {
            tech.step_with_emulator(&mut self.emu, &mut self.stashes);
        }
        self.techniques = techniques;

        Ok(())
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
    /// variables the constraints mention -- `stdin_<address>` for a byte
    /// read from standard input -- in order of the address in the name, so
    /// stdin bytes come out in the order the program read them.
    pub fn solve_inputs(&mut self, state: &SimState) -> Option<Vec<SolvedInput>> {
        self.solve_constraints_for(state, &state.history.constraints)
    }

    fn solve_constraints_for(
        &mut self,
        state: &SimState,
        constraints: &[SymExpr],
    ) -> Option<Vec<SolvedInput>> {
        let mut vars: std::collections::BTreeMap<fission_solver::SymNodeId, String> =
            Default::default();
        for constraint in constraints {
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
                .check_sat_with_oracle(Some(&state.machine_state), constraints)
        }));
        if !matches!(solved, Ok(Ok(fission_solver::SatResult::Sat))) {
            return None;
        }
        let mut inputs: Vec<SolvedInput> = vars
            .into_iter()
            .filter_map(|(id, name)| {
                let value = self.emu.solver.get_value(id)?;
                Some(SolvedInput { name, value })
            })
            .collect();
        inputs.sort_by_key(|input| (input_order(&input.name), input.name.clone()));
        Some(inputs)
    }

    /// Restore the pre-step checkpoint, install the solver-model input
    /// values without clearing their symbolic shadows, and execute again.
    /// The replay is accepted only when it stops at the same branch, on the
    /// expected side, and at the expected target PC.
    fn replay_from_checkpoint(
        &mut self,
        state: &SimState,
        history: &crate::state::SimStateHistory,
        inputs: &[SolvedInput],
        expected_branch_pc: u64,
        expected_taken: bool,
        expected_target_pc: u64,
    ) -> Result<Option<SimState>> {
        state.restore_into(&mut self.emu)?;
        let injected = inject_model_inputs(&mut self.emu, inputs)?;
        if injected == 0 {
            return Ok(None);
        }
        self.emu.solver.clear_assertions();
        for constraint in &history.constraints {
            self.emu
                .solver
                .try_assert(constraint.clone())
                .map_err(|error| anyhow::anyhow!("replay constraint is invalid: {error}"))?;
        }
        let path_limit = self
            .techniques
            .iter()
            .filter_map(|technique| technique.max_path_instructions())
            .min();
        let original_max_inst = self.emu.max_inst;
        if let Some(limit) = path_limit {
            self.emu.max_inst = Some(match original_max_inst {
                Some(current) => current.min(limit),
                None => limit,
            });
        }
        self.emu.sym_events.clear();
        self.emu.sym_stop_requested = false;
        self.emu.halt_requested = false;
        let run = self.emu.resume();
        let stop_requested = self.emu.sym_stop_requested;
        self.emu.max_inst = original_max_inst;
        self.emu.clear_symbolic_input_overrides();
        self.emu.solver.clear_assertions();
        self.emu.sym_stop_requested = false;
        let gate_stopped = matches!(&run, Ok(RunOutcome::SymGate))
            || (matches!(&run, Ok(RunOutcome::HitBreakpoint(_)))
                && stop_requested
                && !self.emu.sym_events.is_empty());
        if !gate_stopped {
            return Ok(None);
        }
        let branches = std::mem::take(&mut self.emu.sym_events);
        let Some(replayed) = branches.into_iter().next() else {
            return Ok(None);
        };
        if replayed.pc != expected_branch_pc
            || replayed.condition_val_taken != expected_taken
            || self.emu.pc != expected_target_pc
        {
            return Ok(None);
        }
        let child = SimState::capture_from_emulator(&self.emu)?.with_history(history.clone());
        Ok(Some(child))
    }
}

/// Install solved input bytes into guest RAM while preserving the symbolic
/// variable shadow on each byte. Inputs are named `{prefix}_{address}`.
fn inject_model_inputs(emu: &mut Emulator, inputs: &[SolvedInput]) -> Result<usize> {
    let ram = emu.state.ram_space();
    let mut overrides = std::collections::BTreeMap::new();
    let mut injected = 0usize;
    for input in inputs {
        let Some(addr) = model_input_address(&input.name) else {
            continue;
        };
        emu.state
            .write_space_preserving_shadow(ram, addr, &[input.value as u8])?;
        overrides.insert(addr, input.value as u8);
        injected += 1;
    }
    emu.set_symbolic_input_overrides(overrides);
    Ok(injected)
}

fn model_input_address(name: &str) -> Option<u64> {
    let (prefix, suffix) = name.rsplit_once('_')?;
    let address_text = suffix.strip_prefix("0x").unwrap_or(suffix);
    let radix = if suffix.starts_with("0x") { 16 } else { 10 };
    let address = u64::from_str_radix(address_text, radix).ok()?;
    let known_source = prefix == "stdin"
        || prefix == "stdin_console"
        || prefix == "sym"
        || prefix.starts_with("argv")
        || prefix.starts_with("file");
    known_source.then_some(address)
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

/// The number at the end of an input's name (`stdin_4198400` -> 4198400),
/// so inputs sort by the address they were read into.
fn input_order(name: &str) -> u64 {
    name.rsplit('_')
        .next()
        .and_then(|tail| tail.parse().ok())
        .unwrap_or(u64::MAX)
}
