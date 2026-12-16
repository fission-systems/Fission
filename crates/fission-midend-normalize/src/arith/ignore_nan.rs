use crate::HashSet;
use crate::prelude::*;

/// Simplifies floating-point comparison expressions by removing NaN guards
/// only when the guarded comparison already has the same NaN behavior.
///
/// - `!__isnan(x) && (x < y)` -> `x < y` (ordered compares are false on NaN)
/// - `!__isnan(x) && (x != y)` is left alone (`!=` is true on NaN)
/// - `__isnan(x) || (x != y)` -> `x != y` (`!=` is unordered-true)
/// - `__isnan(x) || (x < y)` is left alone (`<` is false on NaN, the guard
///   makes the whole expression true)
pub fn apply_ignore_nan_pass(func: &mut PreHirFunction) -> bool {
    let mut changed = false;
    for stmt in &mut func.body {
        changed |= visit_stmt(stmt);
    }
    changed
}

fn get_var_name(expr: &PreHirExpr) -> Option<&str> {
    match expr {
        PreHirExpr::Var(name) => Some(name),
        PreHirExpr::Cast { expr: inner, .. } => get_var_name(inner),
        _ => None,
    }
}

fn get_isnan_var(expr: &PreHirExpr) -> Option<&str> {
    match expr {
        PreHirExpr::Call { target, args, .. } if target == "__isnan" => {
            if args.len() == 1 {
                get_var_name(&args[0])
            } else {
                None
            }
        }
        _ => None,
    }
}

fn get_negated_isnan_var(expr: &PreHirExpr) -> Option<&str> {
    match expr {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: inner,
            ..
        } => get_isnan_var(inner),
        _ => None,
    }
}

/// The unordered half of an x86 floating-point compare.
///
/// `fucompe` (x86 `ia.sinc`) is what `ucomisd`/`comiss` and friends expand to,
/// and it defines the three flags a conditional jump can read as:
///
/// ```text
/// PF = nan(a) || nan(b)
/// ZF = PF | ( a f== b )
/// CF = PF | ( a f<  b )
/// ```
///
/// `PF` has one use in each of the other two, so it inlines, and every
/// comparison that survives to the emitted C carries its own
/// `__isnan(a) || __isnan(b)`.  A five-node source range check comes out
/// holding eleven `||`s.  Dropping the unordered case would change IEEE
/// behavior (e.g. `isnan(x) || x < 1.0` is true for NaN while `x < 1.0` is
/// false), so only `!=` -- which is already unordered-true -- may lose its
/// guard.
///
/// `PF` read on its own is left alone -- that is a real `jp`/`jnp` NaN test,
/// not this idiom.
fn nan_guard_args(expr: &PreHirExpr, out: &mut Vec<PreHirExpr>) -> bool {
    match expr {
        PreHirExpr::Call { target, args, .. } if target == "__isnan" && args.len() == 1 => {
            out.push(strip_casts(&args[0]).clone());
            true
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr | PreHirBinaryOp::Or,
            lhs,
            rhs,
            ..
        } => nan_guard_args(lhs, out) && nan_guard_args(rhs, out),
        PreHirExpr::Cast { expr: inner, .. } => nan_guard_args(inner, out),
        _ => false,
    }
}

fn strip_casts(expr: &PreHirExpr) -> &PreHirExpr {
    match expr {
        PreHirExpr::Cast { expr: inner, .. } => strip_casts(inner),
        _ => expr,
    }
}

/// Structural match that ignores the width a cast claims and the type a
/// constant carries.  `nan(0)` and the `0` in `x f> 0` are the same operand
/// even though the guard reads it as a double and the compare as a float.
fn same_operand(a: &PreHirExpr, b: &PreHirExpr) -> bool {
    match (strip_casts(a), strip_casts(b)) {
        (PreHirExpr::Const(x, _), PreHirExpr::Const(y, _)) => x == y,
        (x, y) => x == y,
    }
}

/// Whether evaluating `expr` has no effects and reads no memory a guard
/// removal could newly evaluate or skip.
fn is_nan_fold_effect_free(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => true,
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            is_nan_fold_effect_free(expr)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            is_nan_fold_effect_free(lhs) && is_nan_fold_effect_free(rhs)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            is_nan_fold_effect_free(cond)
                && is_nan_fold_effect_free(then_expr)
                && is_nan_fold_effect_free(else_expr)
        }
        // `__isnan` itself is a pure probe of its operand.
        PreHirExpr::Call { target, args, .. } if target == "__isnan" => {
            args.iter().all(is_nan_fold_effect_free)
        }
        PreHirExpr::Call { .. }
        | PreHirExpr::Load { .. }
        | PreHirExpr::PtrOffset { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::AggregateCopy { .. } => false,
    }
}

/// `(nan(a) || nan(b)) | (a != b)` -> `a != b`.
///
/// Every operand the guard tests has to appear in the comparison, and only
/// `!=` is unordered-true, so `isnan(a) || a < b` and friends are left alone:
/// removing the guard would turn a NaN-true expression into false.
fn fold_unordered_compare(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr | PreHirBinaryOp::Or,
        lhs,
        rhs,
        ..
    } = expr
    else {
        return None;
    };
    for (guard, other) in [(lhs, rhs), (rhs, lhs)] {
        let mut args = Vec::new();
        if !nan_guard_args(guard, &mut args) || args.is_empty() {
            continue;
        }
        let PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: cmp_lhs,
            rhs: cmp_rhs,
            ..
        } = &**other
        else {
            continue;
        };
        if !is_nan_fold_effect_free(other) {
            continue;
        }
        let operands = [&**cmp_lhs, &**cmp_rhs];
        if args
            .iter()
            .all(|arg| operands.iter().any(|o| same_operand(arg, o)))
        {
            return Some((**other).clone());
        }
    }
    None
}

/// Whether `operand` is a direct comparison involving `var_name` whose result
/// on NaN matches what removing the guard needs.
fn operand_is_comparison_involving_var(
    operand: &PreHirExpr,
    var_name: &str,
    accepts: fn(PreHirBinaryOp) -> bool,
) -> bool {
    let PreHirExpr::Binary { op, lhs, rhs, .. } = operand else {
        return false;
    };
    accepts(*op) && (get_var_name(lhs) == Some(var_name) || get_var_name(rhs) == Some(var_name))
}

/// Ordered comparisons are false when either operand is NaN.
fn ordered_nan_false(op: PreHirBinaryOp) -> bool {
    matches!(
        op,
        PreHirBinaryOp::Eq
            | PreHirBinaryOp::Lt
            | PreHirBinaryOp::Le
            | PreHirBinaryOp::Gt
            | PreHirBinaryOp::Ge
    )
}

/// `!=` is the one C comparison that is true when an operand is NaN.
fn unordered_nan_true(op: PreHirBinaryOp) -> bool {
    matches!(op, PreHirBinaryOp::Ne)
}

fn collect_and_operands(expr: &PreHirExpr, operands: &mut Vec<PreHirExpr>) {
    if let PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs,
        rhs,
        ..
    } = expr
    {
        collect_and_operands(lhs, operands);
        collect_and_operands(rhs, operands);
    } else {
        operands.push(expr.clone());
    }
}

fn collect_or_operands(expr: &PreHirExpr, operands: &mut Vec<PreHirExpr>) {
    if let PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr,
        lhs,
        rhs,
        ..
    } = expr
    {
        collect_or_operands(lhs, operands);
        collect_or_operands(rhs, operands);
    } else {
        operands.push(expr.clone());
    }
}

fn rebuild_and_tree(mut operands: Vec<PreHirExpr>) -> PreHirExpr {
    if operands.is_empty() {
        return PreHirExpr::Const(1, NirType::Bool);
    }
    let mut expr = operands.remove(0);
    for op in operands {
        expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(expr),
            rhs: Box::new(op),
            ty: NirType::Bool,
        };
    }
    expr
}

fn rebuild_or_tree(mut operands: Vec<PreHirExpr>) -> PreHirExpr {
    if operands.is_empty() {
        return PreHirExpr::Const(0, NirType::Bool);
    }
    let mut expr = operands.remove(0);
    for op in operands {
        expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs: Box::new(expr),
            rhs: Box::new(op),
            ty: NirType::Bool,
        };
    }
    expr
}

fn visit_expr(expr: &mut PreHirExpr) -> bool {
    let mut changed = false;

    // Recurse first
    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            changed |= visit_expr(inner);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            changed |= visit_expr(lhs);
            changed |= visit_expr(rhs);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                changed |= visit_expr(arg);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= visit_expr(cond);
            changed |= visit_expr(then_expr);
            changed |= visit_expr(else_expr);
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= visit_expr(base);
            changed |= visit_expr(index);
        }
        _ => {}
    }

    // The unordered-compare idiom first: it rewrites the operand the
    // And/Or rules below want to look at.
    if let Some(folded) = fold_unordered_compare(expr) {
        *expr = folded;
        return true;
    }

    // Now try optimizing the current expression
    if let PreHirExpr::Binary { op, .. } = expr {
        if *op == PreHirBinaryOp::LogicalAnd {
            let mut operands = Vec::new();
            collect_and_operands(expr, &mut operands);

            let mut to_remove = HashSet::default();
            for (idx, operand) in operands.iter().enumerate() {
                if let Some(var_name) = get_negated_isnan_var(operand) {
                    // `!isnan(x) && (x < y)` is `x < y`: an ordered compare is
                    // false on NaN, matching the guard. A `!=` compare is
                    // true on NaN, so that guard must stay.
                    let has_ordered_comparison =
                        operands.iter().enumerate().any(|(o_idx, o_operand)| {
                            o_idx != idx
                                && operand_is_comparison_involving_var(
                                    o_operand,
                                    var_name,
                                    ordered_nan_false,
                                )
                        });
                    if has_ordered_comparison {
                        to_remove.insert(idx);
                    }
                }
            }
            if !to_remove.is_empty()
                && to_remove.len() < operands.len()
                && operands
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| !to_remove.contains(idx))
                    .all(|(_, operand)| is_nan_fold_effect_free(operand))
            {
                let mut new_operands = Vec::new();
                for (idx, operand) in operands.into_iter().enumerate() {
                    if !to_remove.contains(&idx) {
                        new_operands.push(operand);
                    }
                }
                *expr = rebuild_and_tree(new_operands);
                return true;
            }
        } else if *op == PreHirBinaryOp::LogicalOr {
            let mut operands = Vec::new();
            collect_or_operands(expr, &mut operands);

            let mut to_remove = HashSet::default();
            for (idx, operand) in operands.iter().enumerate() {
                if let Some(var_name) = get_isnan_var(operand) {
                    // `isnan(x) || (x != y)` is `x != y`, because `!=` is
                    // true on NaN. For `<`, `==`, ... the guard is the only
                    // operand that is true on NaN, so it must stay.
                    let has_unordered_true_comparison =
                        operands.iter().enumerate().any(|(o_idx, o_operand)| {
                            o_idx != idx
                                && operand_is_comparison_involving_var(
                                    o_operand,
                                    var_name,
                                    unordered_nan_true,
                                )
                        });
                    if has_unordered_true_comparison {
                        to_remove.insert(idx);
                    }
                }
            }
            if !to_remove.is_empty()
                && to_remove.len() < operands.len()
                && operands
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| !to_remove.contains(idx))
                    .all(|(_, operand)| is_nan_fold_effect_free(operand))
            {
                let mut new_operands = Vec::new();
                for (idx, operand) in operands.into_iter().enumerate() {
                    if !to_remove.contains(&idx) {
                        new_operands.push(operand);
                    }
                }
                *expr = rebuild_or_tree(new_operands);
                return true;
            }
        }
    }

    changed
}

fn visit_stmt(stmt: &mut PreHirStmt) -> bool {
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            changed |= visit_expr(rhs);
            match lhs {
                PreHirLValue::Deref { ptr, .. } => {
                    changed |= visit_expr(ptr);
                }
                PreHirLValue::Index { base, index, .. } => {
                    changed |= visit_expr(base);
                    changed |= visit_expr(index);
                }
                PreHirLValue::FieldAccess { base, .. } => {
                    changed |= visit_expr(base);
                }
                _ => {}
            }
        }
        PreHirStmt::Expr(expr, _) => {
            changed |= visit_expr(expr);
        }
        PreHirStmt::VaStart { va_list, .. } => {
            changed |= visit_expr(va_list);
        }
        PreHirStmt::Block(body) => {
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                changed |= visit_stmt(s);
            }
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
            changed |= visit_expr(cond);
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                changed |= visit_stmt(s);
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
                changed |= visit_stmt(i.as_mut());
            }
            if let Some(c) = cond {
                changed |= visit_expr(c);
            }
            if let Some(u) = update {
                changed |= visit_stmt(u.as_mut());
            }
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                changed |= visit_stmt(s);
            }
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= visit_expr(cond);
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body) {
                changed |= visit_stmt(s);
            }
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body) {
                changed |= visit_stmt(s);
            }
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= visit_expr(expr);
            for case in cases {
                for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body) {
                    changed |= visit_stmt(s);
                }
            }
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default) {
                changed |= visit_stmt(s);
            }
        }
        PreHirStmt::Return(Some(expr), _) => {
            changed |= visit_expr(expr);
        }
        _ => {}
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f32_ty() -> NirType {
        NirType::Float { bits: 32 }
    }

    fn bool_ty() -> NirType {
        NirType::Bool
    }

    fn isnan(x: &str) -> PreHirExpr {
        PreHirExpr::Call {
            origin: None,
            target: "__isnan".to_string(),
            args: vec![PreHirExpr::Var(x.to_string())],
            ty: bool_ty(),
        }
    }

    fn not_isnan(x: &str) -> PreHirExpr {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(isnan(x)),
            ty: bool_ty(),
        }
    }

    fn cmp(op: PreHirBinaryOp, x: &str) -> PreHirExpr {
        PreHirExpr::Binary {
            op,
            lhs: Box::new(PreHirExpr::Var(x.to_string())),
            rhs: Box::new(PreHirExpr::Const(1, f32_ty())),
            ty: bool_ty(),
        }
    }

    fn logical(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: bool_ty(),
        }
    }

    fn run_on(rhs: PreHirExpr) -> (bool, PreHirExpr) {
        let mut func = PreHirFunction {
            name: "nan_guard".to_string(),
            body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res".to_string()),
                rhs,
            }],
            ..Default::default()
        };
        let changed = apply_ignore_nan_pass(&mut func);
        let PreHirStmt::Assign { rhs, .. } = func.body.remove(0) else {
            unreachable!()
        };
        (changed, rhs)
    }

    #[test]
    fn keeps_unordered_predicate_for_ordered_comparisons() {
        // isnan(x) || x < 1.0 is true for NaN; x < 1.0 is false.
        let guarded = logical(
            PreHirBinaryOp::LogicalOr,
            isnan("x"),
            cmp(PreHirBinaryOp::Lt, "x"),
        );
        assert!(fold_unordered_compare(&guarded).is_none());
        let (changed, after) = run_on(guarded.clone());
        assert!(!changed);
        assert_eq!(after, guarded);

        // !isnan(x) && x != 1.0 is false for NaN; x != 1.0 is true.
        let and_not = logical(
            PreHirBinaryOp::LogicalAnd,
            not_isnan("x"),
            cmp(PreHirBinaryOp::Ne, "x"),
        );
        let (changed, after) = run_on(and_not.clone());
        assert!(!changed);
        assert_eq!(after, and_not);
    }

    #[test]
    fn removes_only_nan_guards_the_comparison_already_preserves() {
        let ordered = cmp(PreHirBinaryOp::Lt, "x");
        let (changed, after) = run_on(logical(
            PreHirBinaryOp::LogicalAnd,
            not_isnan("x"),
            ordered.clone(),
        ));
        assert!(changed);
        assert_eq!(after, ordered);

        let unordered = cmp(PreHirBinaryOp::Ne, "x");
        let (changed, after) = run_on(logical(
            PreHirBinaryOp::LogicalOr,
            isnan("x"),
            unordered.clone(),
        ));
        assert!(changed);
        assert_eq!(after, unordered);
    }

    #[test]
    fn keeps_guard_when_removal_would_evaluate_a_side_effecting_operand() {
        let call = PreHirExpr::Call {
            origin: None,
            target: "probe".to_string(),
            args: vec![],
            ty: bool_ty(),
        };
        let guarded = logical(
            PreHirBinaryOp::LogicalAnd,
            logical(PreHirBinaryOp::LogicalAnd, not_isnan("x"), call),
            cmp(PreHirBinaryOp::Lt, "x"),
        );
        let (changed, after) = run_on(guarded.clone());
        assert!(!changed);
        assert_eq!(after, guarded);
    }
}
