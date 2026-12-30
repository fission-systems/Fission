//! Shared deterministic IR metrics used across pipeline snapshots and HIR
//! presentation (BA-00).
//!
//! Structural counts ([`IrStructuralMetrics`]) tally syntax nodes verbatim
//! across statements, assignment LHS lvalues, binding initializers, and
//! expressions — every `HirExpr::Call` (including intrinsics) and every
//! explicit `HirExpr::Load` (excluding bare global `HirExpr::Var` reads).
//! Effect-sensitive counts used by the presentation firewall live separately
//! in [`PresentationEffectMetrics`] so the two definitions are never conflated.

use super::{HirExpr, HirFunction, HirLValue, HirStmt};

/// Deterministic AST node counts over a [`HirFunction`] (or converted PreHIR).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IrStructuralMetrics {
    pub stmts: usize,
    pub gotos: usize,
    pub labels: usize,
    pub params: usize,
    pub locals: usize,
    pub casts: usize,
    pub calls: usize,
    pub loads: usize,
}

/// Signed per-field difference `after - before` for [`IrStructuralMetrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IrStructuralDelta {
    pub stmts: isize,
    pub gotos: isize,
    pub labels: isize,
    pub params: isize,
    pub locals: isize,
    pub casts: isize,
    pub calls: isize,
    pub loads: isize,
}

/// Effect-sensitive counts computed by the presentation structural firewall.
///
/// Unlike [`IrStructuralMetrics`], `real_calls` excludes pure intrinsics and
/// `observable_loads` includes reads of file-scope globals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PresentationEffectMetrics {
    pub real_calls: usize,
    pub observable_loads: usize,
}

/// Isolated metrics for the HIR presentation stage (excluding type overlay and
/// global symbol recovery).
///
/// When the structural firewall rolls back, `after` and `effect_after` match
/// `before` and `effect_before`, while `candidate` and `effect_candidate`
/// retain the rejected post-polish tree's metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PresentationStageMetrics {
    pub before: IrStructuralMetrics,
    pub after: IrStructuralMetrics,
    pub candidate: Option<IrStructuralMetrics>,
    pub effect_before: PresentationEffectMetrics,
    pub effect_after: PresentationEffectMetrics,
    pub effect_candidate: Option<PresentationEffectMetrics>,
}

impl IrStructuralMetrics {
    /// Count structural AST nodes in `func`, including assignment LHS lvalues
    /// and parameter/local binding initializers.
    pub fn of_hir(func: &HirFunction) -> Self {
        let mut metrics = Self {
            params: func.params.len(),
            locals: func.locals.len(),
            ..Self::default()
        };
        for binding in func.params.iter().chain(&func.locals) {
            if let Some(init) = &binding.initializer {
                accumulate_expr(init, &mut metrics);
            }
        }
        accumulate_stmts(&func.body, &mut metrics);
        metrics
    }

    /// Compute `self - before` as signed deltas.
    pub fn delta_from(&self, before: &Self) -> IrStructuralDelta {
        IrStructuralDelta {
            stmts: self.stmts as isize - before.stmts as isize,
            gotos: self.gotos as isize - before.gotos as isize,
            labels: self.labels as isize - before.labels as isize,
            params: self.params as isize - before.params as isize,
            locals: self.locals as isize - before.locals as isize,
            casts: self.casts as isize - before.casts as isize,
            calls: self.calls as isize - before.calls as isize,
            loads: self.loads as isize - before.loads as isize,
        }
    }
}

fn accumulate_stmts(stmts: &[HirStmt], metrics: &mut IrStructuralMetrics) {
    for stmt in stmts {
        metrics.stmts += 1;
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                accumulate_lvalue(lhs, metrics);
                accumulate_expr(rhs, metrics);
            }
            HirStmt::Expr(expr, _)
            | HirStmt::Return(Some(expr), _)
            | HirStmt::VaStart { va_list: expr, .. } => accumulate_expr(expr, metrics),
            HirStmt::Return(None, _) | HirStmt::Break | HirStmt::Continue => {}
            HirStmt::Label(_) => metrics.labels += 1,
            HirStmt::Goto(_) => metrics.gotos += 1,
            HirStmt::Block(body) => accumulate_stmts(body, metrics),
            HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
                accumulate_expr(cond, metrics);
                accumulate_stmts(body, metrics);
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                accumulate_expr(cond, metrics);
                accumulate_stmts(then_body, metrics);
                accumulate_stmts(else_body, metrics);
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    accumulate_stmts(std::slice::from_ref(init.as_ref()), metrics);
                }
                if let Some(cond) = cond {
                    accumulate_expr(cond, metrics);
                }
                if let Some(update) = update {
                    accumulate_stmts(std::slice::from_ref(update.as_ref()), metrics);
                }
                accumulate_stmts(body, metrics);
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                accumulate_expr(expr, metrics);
                for case in cases {
                    accumulate_stmts(&case.body, metrics);
                }
                accumulate_stmts(default, metrics);
            }
        }
    }
}

fn accumulate_lvalue(lvalue: &HirLValue, metrics: &mut IrStructuralMetrics) {
    match lvalue {
        HirLValue::Var(_) => {}
        HirLValue::Deref { ptr, .. } => accumulate_expr(ptr, metrics),
        HirLValue::Index { base, index, .. } => {
            accumulate_expr(base, metrics);
            accumulate_expr(index, metrics);
        }
        HirLValue::FieldAccess { base, .. } => accumulate_expr(base, metrics),
    }
}

fn accumulate_expr(expr: &HirExpr, metrics: &mut IrStructuralMetrics) {
    match expr {
        HirExpr::Cast { expr, .. } => {
            metrics.casts += 1;
            accumulate_expr(expr, metrics);
        }
        HirExpr::Load { ptr, .. } => {
            metrics.loads += 1;
            accumulate_expr(ptr, metrics);
        }
        HirExpr::Call { args, .. } => {
            metrics.calls += 1;
            for arg in args {
                accumulate_expr(arg, metrics);
            }
        }
        HirExpr::Unary { expr, .. }
        | HirExpr::PtrOffset { base: expr, .. }
        | HirExpr::FieldAccess { base: expr, .. }
        | HirExpr::AggregateCopy { src: expr, .. } => accumulate_expr(expr, metrics),
        HirExpr::Binary { lhs, rhs, .. }
        | HirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            accumulate_expr(lhs, metrics);
            accumulate_expr(rhs, metrics);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            accumulate_expr(cond, metrics);
            accumulate_expr(then_expr, metrics);
            accumulate_expr(else_expr, metrics);
        }
        HirExpr::Var(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::Const(_, _) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{NirBinding, NirType};

    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    fn ptr_u32() -> NirType {
        NirType::Ptr(Box::new(u32_ty()))
    }

    #[test]
    fn structural_metrics_counts_assign_lhs_and_binding_initializers() {
        let func = HirFunction {
            params: vec![NirBinding {
                name: "p".into(),
                ty: ptr_u32(),
                surface_type_name: None,
                origin: None,
                initializer: Some(HirExpr::Cast {
                    ty: ptr_u32(),
                    expr: Box::new(HirExpr::Load {
                        ptr: Box::new(HirExpr::Call {
                            origin: None,
                            target: "init_src".into(),
                            args: vec![],
                            ty: ptr_u32(),
                        }),
                        ty: u32_ty(),
                    }),
                }),
            }],
            locals: vec![NirBinding {
                name: "l".into(),
                ty: u32_ty(),
                surface_type_name: None,
                origin: None,
                initializer: Some(HirExpr::Cast {
                    ty: u32_ty(),
                    expr: Box::new(HirExpr::Const(1, u32_ty())),
                }),
            }],
            body: vec![HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Cast {
                        ty: ptr_u32(),
                        expr: Box::new(HirExpr::Call {
                            origin: None,
                            target: "get_ptr".into(),
                            args: vec![],
                            ty: ptr_u32(),
                        }),
                    }),
                    ty: u32_ty(),
                },
                rhs: HirExpr::Load {
                    ptr: Box::new(HirExpr::Var("p".into())),
                    ty: u32_ty(),
                },
            }],
            ..HirFunction::default()
        };

        let metrics = IrStructuralMetrics::of_hir(&func);
        assert_eq!(metrics.params, 1);
        assert_eq!(metrics.locals, 1);
        assert_eq!(metrics.stmts, 1);
        assert_eq!(metrics.casts, 3);
        assert_eq!(metrics.calls, 2);
        assert_eq!(metrics.loads, 2);
    }

    #[test]
    fn delta_from_computes_signed_differences() {
        let before = IrStructuralMetrics {
            stmts: 10,
            gotos: 4,
            labels: 3,
            params: 1,
            locals: 5,
            casts: 6,
            calls: 2,
            loads: 3,
        };
        let after = IrStructuralMetrics {
            stmts: 7,
            gotos: 1,
            labels: 1,
            params: 1,
            locals: 6,
            casts: 2,
            calls: 2,
            loads: 3,
        };
        let delta = after.delta_from(&before);
        assert_eq!(delta.stmts, -3);
        assert_eq!(delta.gotos, -3);
        assert_eq!(delta.labels, -2);
        assert_eq!(delta.locals, 1);
        assert_eq!(delta.casts, -4);
        assert_eq!(delta.calls, 0);
        assert_eq!(delta.loads, 0);
    }
}
