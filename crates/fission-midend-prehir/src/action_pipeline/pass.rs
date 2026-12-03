//! Pass trait and execution context for the action pipeline.

use super::budget::hir_shape;
use super::concept::{GhidraActionConcept, record_ghidra_action_stage};
use crate::ir::{DecompFacts, NirBuildStats, PreHirFunction};
use fission_midend_core::ir::{PassContract, StructuralValidationReport};
use std::cell::{Cell, RefCell};
use std::time::Instant;
use tracing::{debug, debug_span};

thread_local! {
    static LAST_PIPELINE_VALIDATION_ERROR: RefCell<Option<StructuralValidationReport>> =
        const { RefCell::new(None) };
}

thread_local! {
    static OBSERVE_ONLY: Cell<bool> = const { Cell::new(false) };
}

/// While set, `VerifyEach` checks record the first violation and let the
/// pipeline keep running, so verifying never changes what the passes produce.
/// `Pipeline::run` (the infallible entrypoint) sets it; `run_validated`
/// callers that want to halt at the first violation leave it clear.
pub(super) fn set_observe_only(on: bool) -> bool {
    OBSERVE_ONLY.with(|cell| cell.replace(on))
}

/// Halt (`Err`) on a violation, or record it and continue when observing.
pub(super) fn halt_or_observe(
    result: Result<(), StructuralValidationReport>,
) -> Result<(), StructuralValidationReport> {
    match result {
        Err(report) if OBSERVE_ONLY.with(Cell::get) => {
            record_last_pipeline_validation_error(report);
            Ok(())
        }
        other => other,
    }
}

/// Clear any recorded thread-local PreHIR pipeline structural validation failure
/// before beginning a new decompilation stage.
pub fn clear_last_pipeline_validation_error() {
    LAST_PIPELINE_VALIDATION_ERROR.with(|slot| *slot.borrow_mut() = None);
}

/// Record a PreHIR pipeline structural validation failure when running via the
/// infallible `Pipeline::run` entrypoint under `VerifyEach` mode.
pub fn record_last_pipeline_validation_error(report: StructuralValidationReport) {
    LAST_PIPELINE_VALIDATION_ERROR.with(|slot| {
        let mut cell = slot.borrow_mut();
        if cell.is_none() {
            *cell = Some(report);
        }
    });
}

/// Take the first structural validation failure recorded by the most recent
/// `Pipeline::run` on this thread, if any.
#[must_use]
pub fn take_last_pipeline_validation_error() -> Option<StructuralValidationReport> {
    LAST_PIPELINE_VALIDATION_ERROR.with(|slot| slot.borrow_mut().take())
}

// TEMP DIAGNOSTIC: per-pass HIR body hash, gated by FISSION_NORM_TRACE.
// Bisects which normalize pass first diverges between a "good" and "bad"
// process run of the same ELF-format-specific nondeterminism repro (see
// PROJECT.md) -- FISSION_TEMP_TRACE already proved temp-name *allocation*
// is identical between runs, so the divergence must show up as a body hash
// change at some pass boundary here (this framework) or in the legacy
// free-function driver's own run_pass_logged (fission-midend-normalize::
// pipeline::run), which carries the same instrumentation.
pub fn norm_trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("FISSION_NORM_TRACE").is_some())
}

pub fn norm_trace_hash(func: &PreHirFunction) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    // Deliberately excludes callee_observed_max_arity/callee_summaries and
    // other bookkeeping fields -- hashing the *whole* PreHirFunction produced
    // a different hash on every run even when the final rendered output
    // was byte-identical, so something outside body/locals/params/
    // return_type has non-deterministic Debug output (a real bug on its
    // own, but a distraction from this one). Only hash what actually
    // determines the rendered text.
    format!(
        "{:?}",
        (&func.body, &func.locals, &func.params, &func.return_type)
    )
    .hash(&mut hasher);
    hasher.finish()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassOutcome {
    Changed,
    Unchanged,
}

impl PassOutcome {
    pub fn changed(self) -> bool {
        matches!(self, PassOutcome::Changed)
    }

    pub fn from_bool(changed: bool) -> Self {
        if changed {
            PassOutcome::Changed
        } else {
            PassOutcome::Unchanged
        }
    }
}

pub struct PassCtx<'func, 'facts> {
    pub func: &'func mut PreHirFunction,
    pub perf: bool,
    pub diag: bool,
    pub stats: Option<&'func mut NirBuildStats>,
    pub decomp_facts: Option<&'facts mut dyn DecompFacts>,
}

impl<'func, 'facts> PassCtx<'func, 'facts> {
    pub fn record_stage(&mut self, concept: GhidraActionConcept) {
        if let Some(stats) = self.stats.as_deref_mut() {
            record_ghidra_action_stage(stats, concept);
        }
    }
}

pub trait Pass {
    fn name(&self) -> &'static str;
    fn concept(&self) -> GhidraActionConcept;
    fn contract(&self) -> PassContract {
        PassContract::default_prehir()
    }
    fn run(&self, ctx: &mut PassCtx<'_, '_>) -> PassOutcome;
}

/// Wraps an existing `fn(&mut PreHirFunction) -> bool` pass.
pub struct FnPass {
    pub name: &'static str,
    pub concept: GhidraActionConcept,
    pub contract: PassContract,
    pub f: fn(&mut PreHirFunction) -> bool,
}

impl FnPass {
    #[must_use]
    pub fn with_contract(mut self, contract: PassContract) -> Self {
        self.contract = contract;
        self
    }
}

impl Pass for FnPass {
    fn name(&self) -> &'static str {
        self.name
    }

    fn concept(&self) -> GhidraActionConcept {
        self.concept
    }

    fn contract(&self) -> PassContract {
        self.contract
    }

    fn run(&self, ctx: &mut PassCtx<'_, '_>) -> PassOutcome {
        PassOutcome::from_bool((self.f)(ctx.func))
    }
}

pub fn fn_pass(
    name: &'static str,
    concept: GhidraActionConcept,
    f: fn(&mut PreHirFunction) -> bool,
) -> Box<dyn Pass> {
    Box::new(FnPass {
        name,
        concept,
        contract: PassContract::default_prehir(),
        f,
    })
}

pub fn fn_pass_with_contract(
    name: &'static str,
    concept: GhidraActionConcept,
    contract: PassContract,
    f: fn(&mut PreHirFunction) -> bool,
) -> Box<dyn Pass> {
    Box::new(FnPass {
        name,
        concept,
        contract,
        f,
    })
}

/// Runs a pass with telemetry, timing, and wave stats recording.
pub fn run_pass_logged<P: Pass + ?Sized>(ctx: &mut PassCtx<'_, '_>, pass: &P) -> PassOutcome {
    let pass_name = pass.name();
    let _span = debug_span!(
        "normalize_pass",
        fn_name = %ctx.func.name,
        pass = pass_name
    )
    .entered();

    let (before_stmts, before_locals) = hir_shape(ctx.func);
    // A pass visits at least every statement it is given; the statement
    // count is already in hand, so this is the normalize stage's work unit.
    fission_core::work_budget::charge(
        fission_core::work_budget::WorkStage::Normalize,
        before_stmts as u64,
    );
    let start = Instant::now();
    let outcome = pass.run(ctx);
    let (after_stmts, after_locals) = hir_shape(ctx.func);
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let changed = outcome.changed();

    if norm_trace_enabled() {
        eprintln!(
            "[NORM_TRACE] fn={} pass={} changed={} hash={:016x}",
            ctx.func.name,
            pass_name,
            changed,
            norm_trace_hash(ctx.func)
        );
    }

    fission_midend_core::wave_stats::add_pass_metric(
        pass_name,
        elapsed_ms,
        changed,
        before_stmts,
        after_stmts,
        before_locals,
        after_locals,
    );

    debug!(
        changed,
        elapsed_ms,
        stmts_reduced = (before_stmts as isize - after_stmts as isize),
        locals_reduced = (before_locals as isize - after_locals as isize),
        "pass completed"
    );

    if ctx.perf {
        eprintln!(
            "[PERF] normalize pass: fn={} pass={} changed={} elapsed_ms={:.3} stmts={}=>{} locals={}=>{}",
            ctx.func.name,
            pass_name,
            changed,
            elapsed_ms,
            before_stmts,
            after_stmts,
            before_locals,
            after_locals,
        );
    }

    outcome
}
