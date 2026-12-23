//! Pass trait and execution context for the action pipeline.

use super::budget::hir_shape;
use super::concept::{GhidraActionConcept, record_ghidra_action_stage};
use crate::ir::{
    DecompFacts, NirBuildStats, PreHirBinding, PreHirExpr, PreHirFunction, PreHirLValue,
    PreHirStmt, PreHirSwitchCase,
};
use fission_midend_core::ir::{
    NirBindingOrigin, NirType, PassContract, StructField, StructuralValidationReport,
};
use rustc_hash::FxHasher;
use std::cell::{Cell, RefCell};
use std::hash::{Hash, Hasher};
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
    // Deliberately hashes only what determines the rendered text (`body`,
    // `locals`, `params`, `return_type`) and excludes provenance (`origin`)
    // and bookkeeping fields, matching PreHirExpr's PartialEq/Debug contract
    // without allocating a formatted debug string.
    let mut h = FxHasher::default();
    hash_stmts(&func.body, &mut h);
    hash_bindings(&func.locals, &mut h);
    hash_bindings(&func.params, &mut h);
    hash_nir_type(&func.return_type, &mut h);
    h.finish()
}

fn hash_opt_str(s: Option<&String>, h: &mut FxHasher) {
    match s {
        None => 0u8.hash(h),
        Some(v) => {
            1u8.hash(h);
            v.hash(h);
        }
    }
}

fn hash_nir_type(ty: &NirType, h: &mut FxHasher) {
    match ty {
        NirType::Unknown => 0u8.hash(h),
        NirType::Bool => 1u8.hash(h),
        NirType::Int { bits, signed } => {
            2u8.hash(h);
            bits.hash(h);
            signed.hash(h);
        }
        NirType::Ptr(pointee) => {
            3u8.hash(h);
            hash_nir_type(pointee, h);
        }
        NirType::Aggregate { size, fields } => {
            4u8.hash(h);
            size.hash(h);
            fields.len().hash(h);
            for StructField { offset, ty, name } in fields {
                offset.hash(h);
                hash_nir_type(ty, h);
                name.hash(h);
            }
        }
        NirType::Vector(shape) => {
            6u8.hash(h);
            shape.lane().tag().hash(h);
            shape.lanes().hash(h);
        }
        NirType::Float { bits } => {
            5u8.hash(h);
            bits.hash(h);
        }
    }
}

fn hash_binding_origin(origin: Option<NirBindingOrigin>, h: &mut FxHasher) {
    match origin {
        None => 0u8.hash(h),
        Some(kind) => {
            1u8.hash(h);
            match kind {
                NirBindingOrigin::ParamIndex(idx) => {
                    0u8.hash(h);
                    idx.hash(h);
                }
                NirBindingOrigin::StackOffset(off) => {
                    1u8.hash(h);
                    off.hash(h);
                }
                NirBindingOrigin::HomeSlot(off) => {
                    2u8.hash(h);
                    off.hash(h);
                }
                NirBindingOrigin::OutgoingArgSlot(off) => {
                    3u8.hash(h);
                    off.hash(h);
                }
                NirBindingOrigin::VaRegion => 4u8.hash(h),
                NirBindingOrigin::ReturnScaffold => 5u8.hash(h),
                NirBindingOrigin::DerivedFromStackOffset(off) => {
                    6u8.hash(h);
                    off.hash(h);
                }
                NirBindingOrigin::Temp => 7u8.hash(h),
                NirBindingOrigin::TempPreserved => 8u8.hash(h),
                NirBindingOrigin::EntryFloatRegister { position, bits } => {
                    9u8.hash(h);
                    position.hash(h);
                    bits.hash(h);
                }
            }
        }
    }
}

fn hash_bindings(bindings: &[PreHirBinding], h: &mut FxHasher) {
    bindings.len().hash(h);
    for PreHirBinding {
        name,
        ty,
        surface_type_name,
        origin,
        initializer,
    } in bindings
    {
        name.hash(h);
        hash_nir_type(ty, h);
        hash_opt_str(surface_type_name.as_ref(), h);
        hash_binding_origin(*origin, h);
        match initializer {
            None => 0u8.hash(h),
            Some(expr) => {
                1u8.hash(h);
                hash_prehir_expr(expr, h);
            }
        }
    }
}

fn hash_stmts(stmts: &[PreHirStmt], h: &mut FxHasher) {
    stmts.len().hash(h);
    for stmt in stmts {
        hash_prehir_stmt(stmt, h);
    }
}

fn hash_prehir_stmt(stmt: &PreHirStmt, h: &mut FxHasher) {
    match stmt {
        PreHirStmt::Assign {
            lhs,
            rhs,
            origin: _,
        } => {
            0u8.hash(h);
            hash_prehir_lvalue(lhs, h);
            hash_prehir_expr(rhs, h);
        }
        PreHirStmt::Expr(expr, _) => {
            1u8.hash(h);
            hash_prehir_expr(expr, h);
        }
        PreHirStmt::VaStart {
            va_list,
            last_named_param,
        } => {
            2u8.hash(h);
            hash_prehir_expr(va_list, h);
            last_named_param.hash(h);
        }
        PreHirStmt::Block(stmts) => {
            3u8.hash(h);
            hash_stmts(stmts, h);
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            origin: _,
        } => {
            4u8.hash(h);
            hash_prehir_expr(expr, h);
            cases.len().hash(h);
            for PreHirSwitchCase { values, body } in cases {
                values.hash(h);
                hash_stmts(body, h);
            }
            hash_stmts(default, h);
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            origin: _,
        } => {
            5u8.hash(h);
            hash_prehir_expr(cond, h);
            hash_stmts(then_body, h);
            hash_stmts(else_body, h);
        }
        PreHirStmt::While {
            cond,
            body,
            origin: _,
        } => {
            6u8.hash(h);
            hash_prehir_expr(cond, h);
            hash_stmts(body, h);
        }
        PreHirStmt::DoWhile {
            body,
            cond,
            origin: _,
        } => {
            7u8.hash(h);
            hash_stmts(body, h);
            hash_prehir_expr(cond, h);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            origin: _,
        } => {
            8u8.hash(h);
            match init {
                None => 0u8.hash(h),
                Some(s) => {
                    1u8.hash(h);
                    hash_prehir_stmt(s, h);
                }
            }
            match cond {
                None => 0u8.hash(h),
                Some(e) => {
                    1u8.hash(h);
                    hash_prehir_expr(e, h);
                }
            }
            match update {
                None => 0u8.hash(h),
                Some(s) => {
                    1u8.hash(h);
                    hash_prehir_stmt(s, h);
                }
            }
            hash_stmts(body, h);
        }
        PreHirStmt::Label(name) => {
            9u8.hash(h);
            name.hash(h);
        }
        PreHirStmt::Goto(label) => {
            10u8.hash(h);
            label.hash(h);
        }
        PreHirStmt::Return(expr, _) => {
            11u8.hash(h);
            match expr {
                None => 0u8.hash(h),
                Some(e) => {
                    1u8.hash(h);
                    hash_prehir_expr(e, h);
                }
            }
        }
        PreHirStmt::Break => 12u8.hash(h),
        PreHirStmt::Continue => 13u8.hash(h),
    }
}

fn hash_prehir_lvalue(lhs: &PreHirLValue, h: &mut FxHasher) {
    match lhs {
        PreHirLValue::Var(name) => {
            0u8.hash(h);
            name.hash(h);
        }
        PreHirLValue::Deref { ptr, ty } => {
            1u8.hash(h);
            hash_prehir_expr(ptr, h);
            hash_nir_type(ty, h);
        }
        PreHirLValue::Index {
            base,
            index,
            elem_ty,
        } => {
            2u8.hash(h);
            hash_prehir_expr(base, h);
            hash_prehir_expr(index, h);
            hash_nir_type(elem_ty, h);
        }
        PreHirLValue::FieldAccess {
            base,
            field_name,
            offset,
            ty,
        } => {
            3u8.hash(h);
            hash_prehir_expr(base, h);
            field_name.hash(h);
            offset.hash(h);
            hash_nir_type(ty, h);
        }
    }
}

fn hash_prehir_expr(expr: &PreHirExpr, h: &mut FxHasher) {
    match expr {
        PreHirExpr::Var(name) => {
            0u8.hash(h);
            name.hash(h);
        }
        PreHirExpr::AddressOfGlobal(name) => {
            1u8.hash(h);
            name.hash(h);
        }
        PreHirExpr::AddressOfLocal(name) => {
            2u8.hash(h);
            name.hash(h);
        }
        PreHirExpr::Const(val, ty) => {
            3u8.hash(h);
            val.hash(h);
            hash_nir_type(ty, h);
        }
        PreHirExpr::Cast { ty, expr } => {
            4u8.hash(h);
            hash_nir_type(ty, h);
            hash_prehir_expr(expr, h);
        }
        PreHirExpr::Unary { op, expr, ty } => {
            5u8.hash(h);
            std::mem::discriminant(op).hash(h);
            hash_prehir_expr(expr, h);
            hash_nir_type(ty, h);
        }
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            6u8.hash(h);
            std::mem::discriminant(op).hash(h);
            hash_prehir_expr(lhs, h);
            hash_prehir_expr(rhs, h);
            hash_nir_type(ty, h);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ty,
        } => {
            7u8.hash(h);
            hash_prehir_expr(cond, h);
            hash_prehir_expr(then_expr, h);
            hash_prehir_expr(else_expr, h);
            hash_nir_type(ty, h);
        }
        PreHirExpr::Call {
            origin: _,
            target,
            args,
            ty,
        } => {
            8u8.hash(h);
            target.hash(h);
            args.len().hash(h);
            for arg in args {
                hash_prehir_expr(arg, h);
            }
            hash_nir_type(ty, h);
        }
        PreHirExpr::Load { ptr, ty } => {
            9u8.hash(h);
            hash_prehir_expr(ptr, h);
            hash_nir_type(ty, h);
        }
        PreHirExpr::PtrOffset { base, offset } => {
            10u8.hash(h);
            hash_prehir_expr(base, h);
            offset.hash(h);
        }
        PreHirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            11u8.hash(h);
            hash_prehir_expr(base, h);
            hash_prehir_expr(index, h);
            hash_nir_type(elem_ty, h);
        }
        PreHirExpr::FieldAccess {
            base,
            field_name,
            offset,
            ty,
        } => {
            12u8.hash(h);
            hash_prehir_expr(base, h);
            field_name.hash(h);
            offset.hash(h);
            hash_nir_type(ty, h);
        }
        PreHirExpr::AggregateCopy { src, size } => {
            13u8.hash(h);
            hash_prehir_expr(src, h);
            size.hash(h);
        }
    }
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

pub trait Pass: Send + Sync {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::PreHirUnaryOp;
    use fission_midend_core::ir::{CallOrigin, StmtOrigin};

    fn sample_func() -> PreHirFunction {
        PreHirFunction {
            name: "alpha".to_string(),
            params: vec![PreHirBinding {
                name: "p0".to_string(),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![PreHirBinding {
                name: "x".to_string(),
                ty: NirType::Bool,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: Some(PreHirExpr::Const(0, NirType::Bool)),
            }],
            return_type: NirType::Int {
                bits: 32,
                signed: true,
            },
            body: vec![PreHirStmt::Assign {
                origin: StmtOrigin::at(0x1000),
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: PreHirExpr::Call {
                    origin: Some(CallOrigin {
                        instruction_address: 0x1004,
                        pcode_sequence: 1,
                    }),
                    target: "callee".to_string(),
                    args: vec![PreHirExpr::Unary {
                        op: PreHirUnaryOp::Not,
                        expr: Box::new(PreHirExpr::Var("p0".to_string())),
                        ty: NirType::Bool,
                    }],
                    ty: NirType::Bool,
                },
            }],
            ..Default::default()
        }
    }

    #[test]
    fn norm_trace_hash_is_deterministic_and_ignores_provenance_and_bookkeeping() {
        let base = sample_func();
        let mut other = sample_func();
        other.name = "beta".to_string();
        if let PreHirStmt::Assign { origin, rhs, .. } = &mut other.body[0] {
            *origin = StmtOrigin::NONE;
            if let PreHirExpr::Call { origin, .. } = rhs {
                *origin = None;
            }
        }
        assert_eq!(norm_trace_hash(&base), norm_trace_hash(&sample_func()));
        assert_eq!(norm_trace_hash(&base), norm_trace_hash(&other));
    }

    #[test]
    fn norm_trace_hash_detects_mutations_in_body_locals_params_and_return_type() {
        let base_hash = norm_trace_hash(&sample_func());

        let mut mod_body = sample_func();
        if let PreHirStmt::Assign { rhs, .. } = &mut mod_body.body[0]
            && let PreHirExpr::Call { args, .. } = rhs
        {
            args[0] = PreHirExpr::Const(1, NirType::Bool);
        }
        assert_ne!(base_hash, norm_trace_hash(&mod_body));

        let mut mod_local = sample_func();
        mod_local.locals[0].ty = NirType::Unknown;
        assert_ne!(base_hash, norm_trace_hash(&mod_local));

        let mut mod_param = sample_func();
        mod_param.params[0].name = "p1".to_string();
        assert_ne!(base_hash, norm_trace_hash(&mod_param));

        let mut mod_ret = sample_func();
        mod_ret.return_type = NirType::Unknown;
        assert_ne!(base_hash, norm_trace_hash(&mod_ret));
    }
}
