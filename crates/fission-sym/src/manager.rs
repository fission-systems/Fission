use crate::exploration::ExplorationTechnique;
use crate::state::SimState;
use anyhow::Result;
use fission_emulator::core::Emulator;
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
        stashes.insert("deferred".to_string(), Vec::new());
        stashes.insert("found".to_string(), Vec::new());
        stashes.insert("avoid".to_string(), Vec::new());

        Self {
            emu,
            stashes,
            techniques: Vec::new(),
            max_steps: 64,
            steps_taken: 0,
        }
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

        for state in active_states {
            // Restore the full versioned path snapshot (RAM, registers, OS state,
            // heap cursor, clocks, signals, exit status, stdin, and flush stale
            // cached decoded blocks).
            state.restore_into(&mut self.emu)?;

            // Run until the next symbolic branch or halt (Phase D gate).
            self.emu.sym_events.clear();
            self.emu.sym_stop_requested = false;
            self.emu.halt_requested = false;
            let run_result = self.emu.run();
            // Clear stop so subsequent forks can run again.
            self.emu.sym_stop_requested = false;

            if run_result.is_err() {
                next_deadended.push(
                    SimState::capture_from_emulator(&self.emu)?.with_history(state.history.clone()),
                );
                continue;
            }

            let branches = std::mem::take(&mut self.emu.sym_events);
            let Some(branch) = branches.into_iter().next() else {
                next_deadended.push(
                    SimState::capture_from_emulator(&self.emu)?.with_history(state.history.clone()),
                );
                continue;
            };
            let Some(cond_node) = branch.condition_node else {
                next_deadended.push(
                    SimState::capture_from_emulator(&self.emu)?.with_history(state.history.clone()),
                );
                continue;
            };
            let Some(cond_expr) = self.emu.solver.nodes().get(&cond_node).cloned() else {
                next_deadended.push(
                    SimState::capture_from_emulator(&self.emu)?.with_history(state.history.clone()),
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

            let concrete_state =
                state.fork_from_emulator(&self.emu, concrete_constraint, concrete_pc)?;
            let alt_state = state.fork_from_emulator(&self.emu, alt_constraint, alt_pc)?;

            // Prune only what the solver proved impossible. A path it could
            // not decide is kept, but not explored: exploring it would let a
            // technique report a target reached on a path nobody showed to
            // exist.
            for st in [concrete_state, alt_state] {
                match self.path_feasibility(&st) {
                    PathFeasibility::Feasible => next_active.push(st),
                    PathFeasibility::Infeasible => next_unsat.push(st),
                    PathFeasibility::Undecided(reason) => {
                        tracing::warn!(pc = st.pc, %reason, "path feasibility undecided");
                        next_undecided.push(st);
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

        let mut techniques = std::mem::take(&mut self.techniques);
        for tech in techniques.iter_mut() {
            tech.step(&mut self.stashes);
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
        let mut vars: std::collections::BTreeMap<fission_solver::SymNodeId, String> =
            Default::default();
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
        fission_emulator::metrics::SymbolicExploreReport {
            steps: self.steps_taken,
            max_steps: self.max_steps,
            stashes,
            found,
            deadended,
            omitted,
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
