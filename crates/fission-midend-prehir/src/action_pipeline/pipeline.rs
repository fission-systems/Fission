//! Top-level pipeline orchestrator.

use super::concept::GhidraActionConcept;
use super::group::ActionGroup;
use super::pass::{PassCtx, record_last_pipeline_validation_error, set_observe_only};
use crate::ir::validate_prehir_function;
use fission_midend_core::ir::{IrInvariantSet, StructuralValidationReport, ValidationMode};
use std::time::Instant;

pub struct Pipeline {
    pub name: &'static str,
    pub groups: Vec<ActionGroup>,
}

impl Pipeline {
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            groups: Vec::new(),
        }
    }

    pub fn group(mut self, group: ActionGroup) -> Self {
        self.groups.push(group);
        self
    }

    pub fn run(&self, ctx: &mut PassCtx<'_, '_>) {
        self.run_with_mode(ctx, ValidationMode::from_env());
    }

    /// Infallible entry with an explicit validation mode. Only
    /// `ValidationMode::VerifyEach` enables per-pass contract checks here; any
    /// other mode runs the passes without validation, matching [`Self::run`].
    /// A violation under `VerifyEach` is recorded (first one wins) and every
    /// pass still runs, so verification never changes the output.
    pub fn run_with_mode(&self, ctx: &mut PassCtx<'_, '_>, mode: ValidationMode) {
        if mode == ValidationMode::VerifyEach {
            // Observe, never halt: a violation is recorded for the caller, but
            // every pass still runs, so the output matches an unverified run.
            let previous = set_observe_only(true);
            let result = self.run_validated(ctx, ValidationMode::VerifyEach);
            set_observe_only(previous);
            if let Err(report) = result {
                record_last_pipeline_validation_error(report);
            }
            return;
        }
        let _ = self.run_validated(ctx, ValidationMode::Off);
    }

    /// Execute the pipeline under an explicit [`ValidationMode`], returning the
    /// final IR revision on success or the first [`StructuralValidationReport`]
    /// that halted execution.
    pub fn run_validated(
        &self,
        ctx: &mut PassCtx<'_, '_>,
        mode: ValidationMode,
    ) -> Result<u64, StructuralValidationReport> {
        let total_start = if ctx.perf { Some(Instant::now()) } else { None };
        let mut revision = 0u64;

        if mode == ValidationMode::StageBoundary {
            let entry_label = format!("stage:{}:entry", self.name);
            validate_prehir_function(
                ctx.func,
                IrInvariantSet::PREHIR_STAGE,
                &entry_label,
                revision,
            )?;
        }

        if ctx.diag {
            eprintln!("[DIAG] pipeline start: {} fn={}", self.name, ctx.func.name);
        }

        for group in &self.groups {
            // Stop between groups on cancellation or an exhausted work budget.
            // The pass loop inside a group already stops on budget; this keeps
            // the same boundary behavior for the real pipeline drivers.
            if fission_core::cancellation::is_current_cancelled()
                || fission_core::work_budget::is_exhausted()
            {
                break;
            }
            group.run_validated(ctx, mode, &mut revision)?;
        }

        if mode == ValidationMode::StageBoundary {
            let exit_label = format!("stage:{}:exit", self.name);
            validate_prehir_function(
                ctx.func,
                IrInvariantSet::PREHIR_STAGE,
                &exit_label,
                revision,
            )?;
        }

        if let Some(start) = total_start {
            eprintln!(
                "[PERF] pipeline total: name={} fn={} elapsed_ms={:.3}",
                self.name,
                ctx.func.name,
                start.elapsed().as_secs_f64() * 1000.0,
            );
        }

        if ctx.diag {
            eprintln!("[DIAG] pipeline done: {} fn={}", self.name, ctx.func.name);
        }

        Ok(revision)
    }

    pub fn group_names(&self) -> Vec<&'static str> {
        self.groups.iter().map(|group| group.name).collect()
    }
}

pub fn group(name: &'static str, concept: GhidraActionConcept) -> ActionGroup {
    ActionGroup::new(name, concept)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action_pipeline::pass::fn_pass_with_contract;
    use crate::action_pipeline::{Repeat, pass::fn_pass};
    use crate::ir::{PreHirBinding, PreHirExpr, PreHirFunction, PreHirLValue, PreHirStmt};
    use fission_midend_core::ir::{IrInvariant, NirType, PassContract};

    fn i32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: true,
        }
    }

    #[test]
    fn verify_each_localizes_first_failing_pass_and_stops_execution() {
        fn valid_step(func: &mut PreHirFunction) -> bool {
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
            true
        }

        fn corrupting_step(func: &mut PreHirFunction) -> bool {
            func.body.push(PreHirStmt::Break);
            true
        }

        fn third_step(func: &mut PreHirFunction) -> bool {
            func.body.push(PreHirStmt::Goto("never_runs".to_string()));
            true
        }

        let pipeline = Pipeline::new("test_verify_each").group(
            group("g", GhidraActionConcept::Normalize)
                .with_repeat(Repeat::Once)
                .pass(fn_pass_with_contract(
                    "pass_1_valid",
                    GhidraActionConcept::Normalize,
                    PassContract::default_prehir(),
                    valid_step,
                ))
                .pass(fn_pass(
                    "pass_2_corrupts",
                    GhidraActionConcept::Normalize,
                    corrupting_step,
                ))
                .pass(fn_pass(
                    "pass_3_should_not_run",
                    GhidraActionConcept::Normalize,
                    third_step,
                )),
        );

        let mut func = PreHirFunction {
            name: "sample".to_string(),
            locals: vec![PreHirBinding {
                name: "x".to_string(),
                ty: i32_ty(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            return_type: i32_ty(),
            ..Default::default()
        };
        let mut ctx = PassCtx {
            func: &mut func,
            perf: false,
            diag: false,
            stats: None,
            decomp_facts: None,
        };

        let report = pipeline
            .run_validated(&mut ctx, ValidationMode::VerifyEach)
            .unwrap_err();
        assert_eq!(report.pass, "pass_2_corrupts");
        assert_eq!(report.revision, 2);
        assert_eq!(
            report.violations[0].invariant,
            IrInvariant::StructuredControlExits
        );
        assert!(!report.proves_semantic_equivalence());
        assert!(
            !func
                .body
                .iter()
                .any(|s| matches!(s, PreHirStmt::Goto(lbl) if lbl == "never_runs")),
            "execution should stop immediately after pass_2_corrupts"
        );
    }

    #[test]
    fn observing_a_violation_keeps_running_so_output_matches_an_unverified_run() {
        use crate::action_pipeline::pass::take_last_pipeline_validation_error;

        fn corrupting_step(func: &mut PreHirFunction) -> bool {
            func.body.push(PreHirStmt::Break);
            true
        }
        fn third_step(func: &mut PreHirFunction) -> bool {
            func.body.push(PreHirStmt::Goto("runs".to_string()));
            true
        }
        let build = || {
            Pipeline::new("observe").group(
                group("g", GhidraActionConcept::Normalize)
                    .with_repeat(Repeat::Once)
                    .pass(fn_pass_with_contract(
                        "corrupts",
                        GhidraActionConcept::Normalize,
                        PassContract::default_prehir(),
                        corrupting_step,
                    ))
                    .pass(fn_pass("third", GhidraActionConcept::Normalize, third_step)),
            )
        };
        let run = |observe: bool| {
            let mut func = PreHirFunction {
                name: "sample".to_string(),
                return_type: i32_ty(),
                ..Default::default()
            };
            let mut ctx = PassCtx {
                func: &mut func,
                perf: false,
                diag: false,
                stats: None,
                decomp_facts: None,
            };
            let previous = set_observe_only(observe);
            let result = build().run_validated(&mut ctx, ValidationMode::VerifyEach);
            set_observe_only(previous);
            (func.body.len(), result.is_err())
        };

        let _ = take_last_pipeline_validation_error();
        let (observed_len, observed_err) = run(true);
        let recorded = take_last_pipeline_validation_error();
        let (halted_len, halted_err) = run(false);

        assert!(!observed_err && recorded.is_some());
        assert_eq!(observed_len, 2, "every pass ran");
        assert!(halted_err);
        assert_eq!(halted_len, 1, "halting stops after the violating pass");
    }
}
