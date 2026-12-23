//! Action groups and fixpoint repeat semantics.

use super::budget::hir_shape;
use super::concept::GhidraActionConcept;
use super::pass::{Pass, PassCtx, PassOutcome, halt_or_observe, run_pass_logged};
use crate::ir::{PreHirFunction, validate_prehir_function};
use fission_midend_core::ir::{FixpointTermination, StructuralValidationReport, ValidationMode};
use fission_midend_core::wave_stats;
use std::time::Instant;

#[derive(Debug, Clone, Copy)]
pub enum Repeat {
    Once,
    UntilStable { max_rounds: usize },
}

#[derive(Debug, Clone, Copy)]
pub enum Gate {
    Always,
    NotLargeFunction,
    Custom(fn(&PreHirFunction) -> bool),
}

impl Gate {
    pub fn allows(self, func: &PreHirFunction) -> bool {
        match self {
            Gate::Always => true,
            Gate::NotLargeFunction => !super::budget::is_large_hir_function(func),
            Gate::Custom(f) => f(func),
        }
    }
}

pub struct ActionGroup {
    pub name: &'static str,
    pub concept: GhidraActionConcept,
    pub gate: Gate,
    pub repeat: Repeat,
    pub passes: Vec<Box<dyn Pass>>,
}

impl ActionGroup {
    pub fn new(name: &'static str, concept: GhidraActionConcept) -> Self {
        Self {
            name,
            concept,
            gate: Gate::Always,
            repeat: Repeat::Once,
            passes: Vec::new(),
        }
    }

    pub fn with_gate(mut self, gate: Gate) -> Self {
        self.gate = gate;
        self
    }

    pub fn with_repeat(mut self, repeat: Repeat) -> Self {
        self.repeat = repeat;
        self
    }

    pub fn pass(mut self, pass: Box<dyn Pass>) -> Self {
        self.passes.push(pass);
        self
    }

    pub fn passes(mut self, passes: Vec<Box<dyn Pass>>) -> Self {
        self.passes.extend(passes);
        self
    }

    /// The group's key in `NirBuildStats::fixpoint_metrics`.
    pub fn metric_key(&self) -> String {
        format!("group:{}", self.name)
    }

    pub fn run(&self, ctx: &mut PassCtx<'_, '_>) -> bool {
        self.run_with_mode(ctx, ValidationMode::Off, &mut 0)
            .unwrap_or(false)
    }

    pub fn run_validated(
        &self,
        ctx: &mut PassCtx<'_, '_>,
        mode: ValidationMode,
        revision: &mut u64,
    ) -> Result<bool, StructuralValidationReport> {
        self.run_with_mode(ctx, mode, revision)
    }

    fn run_with_mode(
        &self,
        ctx: &mut PassCtx<'_, '_>,
        mode: ValidationMode,
        revision: &mut u64,
    ) -> Result<bool, StructuralValidationReport> {
        if !self.gate.allows(ctx.func) {
            wave_stats::add_fixpoint_gate_skip(&self.metric_key());
            return Ok(false);
        }

        let mut group_changed = false;
        let (rounds, termination) = match self.repeat {
            Repeat::Once => {
                group_changed = self.run_passes_once(ctx, mode, revision)?;
                let termination = if fission_core::work_budget::is_exhausted() {
                    FixpointTermination::BudgetStopped
                } else {
                    FixpointTermination::Once
                };
                (1, termination)
            }
            Repeat::UntilStable { max_rounds } => {
                let mut rounds = 0;
                // A loop that runs out of rounds without breaking ended on the cap.
                let mut termination = FixpointTermination::RoundCapHit;
                for round in 0..max_rounds {
                    let round_start = if ctx.perf { Some(Instant::now()) } else { None };
                    let (before_stmts, before_locals) = if ctx.perf {
                        hir_shape(ctx.func)
                    } else {
                        (0, 0)
                    };
                    let round_changed = self.run_passes_once(ctx, mode, revision)?;
                    group_changed |= round_changed;
                    rounds = round + 1;

                    if ctx.diag {
                        eprintln!(
                            "[DIAG] action-group: {} round={} changed={}",
                            self.name,
                            round + 1,
                            round_changed,
                        );
                    }

                    if let Some(start) = round_start {
                        let (after_stmts, after_locals) = hir_shape(ctx.func);
                        eprintln!(
                            "[PERF] action-group-round: group={} round={} changed={} elapsed_ms={:.3} stmts={}=>{} locals={}=>{}",
                            self.name,
                            round + 1,
                            round_changed,
                            start.elapsed().as_secs_f64() * 1000.0,
                            before_stmts,
                            after_stmts,
                            before_locals,
                            after_locals,
                        );
                    }

                    // An exhausted budget skips passes, so "no change" after it
                    // is not a fixed point: report the budget first.
                    if fission_core::work_budget::is_exhausted() {
                        termination = FixpointTermination::BudgetStopped;
                        break;
                    }
                    if !round_changed {
                        termination = FixpointTermination::Converged;
                        break;
                    }
                }
                (rounds, termination)
            }
        };
        wave_stats::add_fixpoint_run(&self.metric_key(), rounds, termination);

        ctx.record_stage(self.concept);
        Ok(group_changed)
    }

    fn run_passes_once(
        &self,
        ctx: &mut PassCtx<'_, '_>,
        mode: ValidationMode,
        revision: &mut u64,
    ) -> Result<bool, StructuralValidationReport> {
        let mut changed = false;
        for pass in &self.passes {
            if fission_core::work_budget::is_exhausted() {
                break;
            }
            let contract = pass.contract();
            if mode == ValidationMode::VerifyEach && !contract.required.is_empty() {
                let pre_label = format!("pre:{}", pass.name());
                halt_or_observe(validate_prehir_function(
                    ctx.func,
                    contract.required,
                    &pre_label,
                    *revision,
                ))?;
            }

            let pass_changed = run_pass_logged(ctx, pass.as_ref()).changed();
            changed |= pass_changed;
            *revision += 1;

            if mode == ValidationMode::VerifyEach && !contract.guaranteed.is_empty() {
                halt_or_observe(validate_prehir_function(
                    ctx.func,
                    contract.guaranteed,
                    pass.name(),
                    *revision,
                ))?;
            }
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action_pipeline::pass::fn_pass;
    use crate::ir::{PreHirExpr, PreHirLValue, PreHirStmt};
    use fission_core::work_budget::{StageWorkLimits, WorkMeter, with_work_scope};
    use fission_midend_core::ir::NirType;
    use fission_midend_core::wave_stats::{reset_normalize_wave_stats, take_normalize_wave_stats};

    fn push_stmt(func: &mut PreHirFunction) {
        func.body.push(PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("x".to_string()),
            rhs: PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            ),
        });
    }

    /// Changes the function until it holds three statements.
    fn grow_to_three(func: &mut PreHirFunction) -> bool {
        if func.body.len() < 3 {
            push_stmt(func);
            true
        } else {
            false
        }
    }

    fn always_grow(func: &mut PreHirFunction) -> bool {
        push_stmt(func);
        true
    }

    fn run_group(group: &ActionGroup) -> fission_midend_core::ir::FixpointAggregate {
        let mut func = PreHirFunction {
            name: "sample".to_string(),
            ..Default::default()
        };
        let mut ctx = PassCtx {
            func: &mut func,
            perf: false,
            diag: false,
            stats: None,
            decomp_facts: None,
        };
        reset_normalize_wave_stats();
        group.run(&mut ctx);
        take_normalize_wave_stats()
            .fixpoint_metrics
            .remove(&group.metric_key())
            .expect("the group records an outcome")
    }

    #[test]
    fn until_stable_group_records_convergence_and_its_round_count() {
        let group = ActionGroup::new("g", GhidraActionConcept::Normalize)
            .with_repeat(Repeat::UntilStable { max_rounds: 10 })
            .pass(fn_pass(
                "grow",
                GhidraActionConcept::Normalize,
                grow_to_three,
            ));
        let agg = run_group(&group);
        // Three changing rounds, then one that changes nothing.
        assert_eq!((agg.runs, agg.rounds_total, agg.rounds_max), (1, 4, 4));
        assert_eq!(
            (agg.converged, agg.round_cap_hit, agg.budget_stopped),
            (1, 0, 0)
        );
    }

    #[test]
    fn until_stable_group_still_changing_on_its_last_round_records_the_cap() {
        let group = ActionGroup::new("g", GhidraActionConcept::Normalize)
            .with_repeat(Repeat::UntilStable { max_rounds: 2 })
            .pass(fn_pass("grow", GhidraActionConcept::Normalize, always_grow));
        let agg = run_group(&group);
        assert_eq!(agg.rounds_total, 2);
        assert_eq!(
            (agg.converged, agg.round_cap_hit, agg.budget_stopped),
            (0, 1, 0)
        );
    }

    #[test]
    fn exhausted_work_budget_is_recorded_as_a_budget_stop_not_convergence() {
        let group = ActionGroup::new("g", GhidraActionConcept::Normalize)
            .with_repeat(Repeat::UntilStable { max_rounds: 10 })
            .pass(fn_pass("grow", GhidraActionConcept::Normalize, always_grow));
        let limits = StageWorkLimits {
            normalize: 0,
            ..StageWorkLimits::UNLIMITED
        };
        // Round 1 charges the empty body (0 units); round 2 charges one
        // statement, which exceeds the zero limit.
        let agg = with_work_scope(WorkMeter::new(limits), || run_group(&group));
        assert_eq!(agg.rounds_total, 2);
        assert_eq!(
            (agg.converged, agg.round_cap_hit, agg.budget_stopped),
            (0, 0, 1)
        );
    }

    #[test]
    fn gate_refusal_is_recorded_without_a_run() {
        let group = ActionGroup::new("g", GhidraActionConcept::Normalize)
            .with_gate(Gate::Custom(|_| false))
            .pass(fn_pass("grow", GhidraActionConcept::Normalize, always_grow));
        let agg = run_group(&group);
        assert_eq!((agg.runs, agg.gate_skipped, agg.rounds_total), (0, 1, 0));
    }

    #[test]
    fn once_group_records_one_round_and_no_fixed_point_verdict() {
        let group = ActionGroup::new("g", GhidraActionConcept::Normalize).pass(fn_pass(
            "grow",
            GhidraActionConcept::Normalize,
            always_grow,
        ));
        let agg = run_group(&group);
        assert_eq!((agg.runs, agg.rounds_total, agg.rounds_max), (1, 1, 1));
        assert_eq!(
            (agg.converged, agg.round_cap_hit, agg.budget_stopped),
            (0, 0, 0)
        );
    }
}
