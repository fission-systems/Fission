use crate::HashMap;
use crate::cleanup::expr_has_side_effects;
use crate::prelude::*;
use fission_midend_prehir::util::expr_type;

/// Normalizes floating-point sign bit manipulation patterns (equivalent to Ghidra's RuleFloatSign):
/// - `x & 0x7fffffff` -> `fabsf(x)`
/// - `x ^ 0x80000000` -> `-x`
/// - `y & 0x7fffffffffffffff` -> `fabs(y)`
/// - `y ^ 0x8000000000000000` -> `-y`
///
/// And a sum with a negated term, as `VMLS` and `VNMLS` compute it, is the
/// difference it was written as:
/// - `x + -y` -> `x - y`
/// - `-x + y` -> `y - x`
pub fn apply_float_sign_pass(func: &mut PreHirFunction) -> bool {
    let mut var_types = HashMap::default();
    for binding in &func.params {
        var_types.insert(binding.name.clone(), binding.ty.clone());
    }
    for binding in &func.locals {
        var_types.insert(binding.name.clone(), binding.ty.clone());
    }

    let mut changed = false;
    for stmt in &mut func.body {
        changed |= visit_stmt(stmt, &var_types);
    }
    changed
}

fn resolve_float_expr(
    expr: &PreHirExpr,
    var_types: &HashMap<String, NirType>,
) -> Option<(PreHirExpr, u32)> {
    match expr {
        PreHirExpr::Cast {
            ty: NirType::Float { bits: cast_bits },
            expr: inner,
        } => {
            let (inner_float, inner_bits) = resolve_float_expr(inner, var_types)?;
            (*cast_bits == inner_bits).then_some((inner_float, inner_bits))
        }
        PreHirExpr::Cast { .. } => None,
        PreHirExpr::Var(name) => {
            if let Some(NirType::Float { bits }) = var_types.get(name) {
                Some((expr.clone(), *bits))
            } else {
                None
            }
        }
        _ => {
            if let NirType::Float { bits } = expr_type(expr) {
                Some((expr.clone(), bits))
            } else {
                None
            }
        }
    }
}

fn matches_abs_mask(val: i64, bits: u32) -> bool {
    match bits {
        32 => val == 0x7fffffff || val == 2147483647,
        64 => val == 0x7fffffffffffffff || val == i64::MAX,
        _ => false,
    }
}

fn matches_neg_mask(val: i64, bits: u32) -> bool {
    match bits {
        32 => val == 0x80000000 || val == 2147483648 || val == -2147483648,
        64 => val == i64::MIN || val as u64 == 0x8000000000000000_u64,
        _ => false,
    }
}

/// IEEE 754 defines `x - y` as `x + -y`, so only a NaN's sign can differ, which
/// C does not specify. `-x + y` swaps its terms, so neither may have effects.
fn subtract_negated_term(expr: &mut PreHirExpr) -> bool {
    let PreHirExpr::Binary {
        op: op @ PreHirBinaryOp::Add,
        lhs,
        rhs,
        ty: ty @ NirType::Float { .. },
    } = expr
    else {
        return false;
    };
    let negated = |term: &PreHirExpr| match term {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Neg,
            expr,
            ty: term_ty,
        } if term_ty == ty => Some(expr.clone()),
        _ => None,
    };
    if let Some(term) = negated(rhs) {
        *rhs = term;
    } else if let Some(term) = negated(lhs)
        && !expr_has_side_effects(lhs)
        && !expr_has_side_effects(rhs)
    {
        *lhs = std::mem::replace(rhs, term);
    } else {
        return false;
    }
    *op = PreHirBinaryOp::Sub;
    true
}

fn visit_expr(expr: &mut PreHirExpr, var_types: &HashMap<String, NirType>) -> bool {
    let mut changed = false;

    // Recurse first
    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            changed |= visit_expr(inner, var_types);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            changed |= visit_expr(lhs, var_types);
            changed |= visit_expr(rhs, var_types);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                changed |= visit_expr(arg, var_types);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= visit_expr(cond, var_types);
            changed |= visit_expr(then_expr, var_types);
            changed |= visit_expr(else_expr, var_types);
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= visit_expr(base, var_types);
            changed |= visit_expr(index, var_types);
        }
        _ => {}
    }

    changed |= subtract_negated_term(expr);

    // Try simplifying FLOAT_ABS / FLOAT_NEG patterns
    if let PreHirExpr::Binary { op, lhs, rhs, .. } = expr {
        if *op == PreHirBinaryOp::And {
            if let Some((inner, bits)) = resolve_float_expr(lhs, var_types) {
                if let PreHirExpr::Const(val, _) = rhs.as_ref() {
                    if matches_abs_mask(*val, bits) {
                        let fn_name = if bits == 32 { "fabsf" } else { "fabs" };
                        *expr = PreHirExpr::Call {
                            origin: None,
                            target: fn_name.to_string(),
                            args: vec![inner],
                            ty: NirType::Float { bits },
                        };
                        return true;
                    }
                }
            }
            if let Some((inner, bits)) = resolve_float_expr(rhs, var_types) {
                if let PreHirExpr::Const(val, _) = lhs.as_ref() {
                    if matches_abs_mask(*val, bits) {
                        let fn_name = if bits == 32 { "fabsf" } else { "fabs" };
                        *expr = PreHirExpr::Call {
                            origin: None,
                            target: fn_name.to_string(),
                            args: vec![inner],
                            ty: NirType::Float { bits },
                        };
                        return true;
                    }
                }
            }
        } else if *op == PreHirBinaryOp::Xor {
            if let Some((inner, bits)) = resolve_float_expr(lhs, var_types) {
                if let PreHirExpr::Const(val, _) = rhs.as_ref() {
                    if matches_neg_mask(*val, bits) {
                        *expr = PreHirExpr::Unary {
                            op: PreHirUnaryOp::Neg,
                            expr: Box::new(inner),
                            ty: NirType::Float { bits },
                        };
                        return true;
                    }
                }
            }
            if let Some((inner, bits)) = resolve_float_expr(rhs, var_types) {
                if let PreHirExpr::Const(val, _) = lhs.as_ref() {
                    if matches_neg_mask(*val, bits) {
                        *expr = PreHirExpr::Unary {
                            op: PreHirUnaryOp::Neg,
                            expr: Box::new(inner),
                            ty: NirType::Float { bits },
                        };
                        return true;
                    }
                }
            }
        }
    }

    changed
}

fn visit_stmt(stmt: &mut PreHirStmt, var_types: &HashMap<String, NirType>) -> bool {
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            changed |= visit_expr(rhs, var_types);
            match lhs {
                PreHirLValue::Deref { ptr, .. } => {
                    changed |= visit_expr(ptr, var_types);
                }
                PreHirLValue::Index { base, index, .. } => {
                    changed |= visit_expr(base, var_types);
                    changed |= visit_expr(index, var_types);
                }
                PreHirLValue::FieldAccess { base, .. } => {
                    changed |= visit_expr(base, var_types);
                }
                _ => {}
            }
        }
        PreHirStmt::Expr(expr, _) => {
            changed |= visit_expr(expr, var_types);
        }
        PreHirStmt::VaStart { va_list, .. } => {
            changed |= visit_expr(va_list, var_types);
        }
        PreHirStmt::Block(body) => {
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                changed |= visit_stmt(s, var_types);
            }
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
            changed |= visit_expr(cond, var_types);
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                changed |= visit_stmt(s, var_types);
            }
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                changed |= visit_stmt(i.as_mut(), var_types);
            }
            if let Some(c) = cond {
                changed |= visit_expr(c, var_types);
            }
            if let Some(u) = update {
                changed |= visit_stmt(u.as_mut(), var_types);
            }
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                changed |= visit_stmt(s, var_types);
            }
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= visit_expr(cond, var_types);
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body) {
                changed |= visit_stmt(s, var_types);
            }
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body) {
                changed |= visit_stmt(s, var_types);
            }
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= visit_expr(expr, var_types);
            for case in cases {
                for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body) {
                    changed |= visit_stmt(s, var_types);
                }
            }
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default) {
                changed |= visit_stmt(s, var_types);
            }
        }
        PreHirStmt::Return(Some(expr), _) => {
            changed |= visit_expr(expr, var_types);
        }
        _ => {}
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sum_with_a_negated_term_is_a_difference() {
        let float = NirType::Float { bits: 32 };
        let var = |name: &str| Box::new(PreHirExpr::Var(name.to_string()));
        let neg = |expr| {
            Box::new(PreHirExpr::Unary {
                op: PreHirUnaryOp::Neg,
                expr,
                ty: float.clone(),
            })
        };
        let call = || {
            Box::new(PreHirExpr::Call {
                origin: None,
                target: "f".to_string(),
                args: vec![],
                ty: float.clone(),
            })
        };
        let binary = |op, lhs, rhs, ty: &NirType| PreHirExpr::Binary {
            op,
            lhs,
            rhs,
            ty: ty.clone(),
        };
        let (add, sub) = (PreHirBinaryOp::Add, PreHirBinaryOp::Sub);
        let int = NirType::Int {
            bits: 32,
            signed: true,
        };
        for (before, after) in [
            (
                binary(add, var("x"), neg(var("y")), &float),
                Some(binary(sub, var("x"), var("y"), &float)),
            ),
            (
                binary(add, neg(var("x")), var("y"), &float),
                Some(binary(sub, var("y"), var("x"), &float)),
            ),
            (
                binary(add, call(), neg(call()), &float),
                Some(binary(sub, call(), call(), &float)),
            ),
            (binary(add, neg(call()), call(), &float), None),
            (binary(add, var("x"), neg(var("y")), &int), None),
        ] {
            let mut func = PreHirFunction {
                body: vec![PreHirStmt::Return(Some(before.clone()), Default::default())],
                ..Default::default()
            };
            assert_eq!(apply_float_sign_pass(&mut func), after.is_some());
            let PreHirStmt::Return(Some(result), _) = &func.body[0] else {
                panic!("{:?}", func.body);
            };
            assert_eq!(result, &after.unwrap_or(before));
        }
    }

    #[test]
    fn rejects_float_sign_through_value_converting_casts() {
        let f32_ty = NirType::Float { bits: 32 };
        let f64_ty = NirType::Float { bits: 64 };
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };

        let mut func = PreHirFunction {
            locals: vec![PreHirBinding {
                name: "f".to_string(),
                ty: f32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            body: vec![
                // `((int32_t)f) & 0x7fffffff` converts float->int, not raw bits.
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("r1".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Cast {
                            ty: i32_ty.clone(),
                            expr: Box::new(PreHirExpr::Var("f".to_string())),
                        }),
                        rhs: Box::new(PreHirExpr::Const(0x7fff_ffff, u32_ty.clone())),
                        ty: i32_ty,
                    },
                },
                // `((double)f) ^ 0x80000000` widens f32->f64, not f32 raw bits.
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("r2".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Xor,
                        lhs: Box::new(PreHirExpr::Cast {
                            ty: f64_ty,
                            expr: Box::new(PreHirExpr::Var("f".to_string())),
                        }),
                        rhs: Box::new(PreHirExpr::Const(0x8000_0000, u32_ty.clone())),
                        ty: u32_ty,
                    },
                },
            ],
            ..Default::default()
        };

        assert!(!apply_float_sign_pass(&mut func));
    }
}
