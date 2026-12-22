use crate::HashMap;
use crate::analysis::defuse::{is_wide, wide_fold_is_exact, wide_fold_is_zero};
use crate::cleanup::expr_has_side_effects;
use crate::prelude::*;
use fission_midend_prehir::util::expr_type;

/// The trait representing an AST simplification rule.
pub trait Rule {
    fn name(&self) -> &'static str;
    fn apply_stmt(&self, _stmt: &mut PreHirStmt) -> bool {
        false
    }
    fn apply_expr(&self, _expr: &mut PreHirExpr) -> bool {
        false
    }
    fn apply_expr_with_types(
        &self,
        expr: &mut PreHirExpr,
        _type_map: &HashMap<String, NirType>,
    ) -> bool {
        self.apply_expr(expr)
    }
}

fn is_bool_expr(expr: &PreHirExpr, type_map: &HashMap<String, NirType>) -> bool {
    match expr {
        PreHirExpr::Var(name) => matches!(type_map.get(name), Some(NirType::Bool)),
        PreHirExpr::Const(v, NirType::Bool) => *v == 0 || *v == 1,
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            ..
        } => true,
        PreHirExpr::Binary {
            op:
                PreHirBinaryOp::Eq
                | PreHirBinaryOp::Ne
                | PreHirBinaryOp::Lt
                | PreHirBinaryOp::Le
                | PreHirBinaryOp::Gt
                | PreHirBinaryOp::Ge
                | PreHirBinaryOp::LogicalAnd
                | PreHirBinaryOp::LogicalOr,
            ..
        } => true,
        _ => expr_type(expr) == NirType::Bool,
    }
}

/// Simplifies double negations: `!(!x)` -> `x` and `~(~x)` -> `x`.
struct RuleSimplifyDoubleNegation;

impl Rule for RuleSimplifyDoubleNegation {
    fn name(&self) -> &'static str {
        "simplify_double_negation"
    }

    fn apply_expr(&self, expr: &mut PreHirExpr) -> bool {
        if let PreHirExpr::Unary {
            op: op1,
            expr: inner1,
            ty: _,
        } = expr
        {
            if let PreHirExpr::Unary {
                op: op2,
                expr: inner2,
                ty: _,
            } = inner1.as_mut()
            {
                if (*op1 == PreHirUnaryOp::Not && *op2 == PreHirUnaryOp::Not)
                    || (*op1 == PreHirUnaryOp::BitNot && *op2 == PreHirUnaryOp::BitNot)
                {
                    *expr = (**inner2).clone();
                    return true;
                }
            }
        }
        false
    }
}

fn int_bit_width(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } if (1..=64).contains(bits) => Some(*bits),
        _ => None,
    }
}

fn zero_extend_bits(value: i64, bits: u32) -> u64 {
    if bits >= 64 {
        value as u64
    } else {
        (value as u64) & ((1_u64 << bits) - 1)
    }
}

fn sign_extend_bits(value: i64, bits: u32) -> i64 {
    if bits >= 64 {
        value
    } else {
        let shift = 64 - bits;
        (value << shift) >> shift
    }
}

fn mask_to_bits(value: i64, bits: u32) -> i64 {
    if bits >= 64 {
        value
    } else {
        value & ((1_i64 << bits).wrapping_sub(1))
    }
}

/// Read a constant shift amount as unsigned at its declared bit width,
/// saturating counts >= `u32::MAX` to `u32::MAX`.
fn constant_u32_saturating(value: i64, ty: &NirType) -> Option<u32> {
    let bits = int_bit_width(ty)?;
    let raw = zero_extend_bits(value, bits);
    Some(u32::try_from(raw).unwrap_or(u32::MAX))
}

/// `op` on two constants, each with its type, as a constant of type `ty`. A result
/// wider than the `i64` that holds a constant folds only when it fits.
fn fold_constants(
    op: PreHirBinaryOp,
    (c1, lhs_ty): (i64, &NirType),
    (c2, rhs_ty): (i64, &NirType),
    ty: &NirType,
) -> Option<i64> {
    if !is_wide(ty) {
        return fold_narrow_constants(op, (c1, lhs_ty), (c2, rhs_ty), ty);
    }
    let value = |constant: i64, ty: &NirType| match ty {
        NirType::Int { bits, signed: true } => sign_extend_bits(constant, *bits),
        _ => constant,
    };
    let (a, b) = (value(c1, lhs_ty), value(c2, rhs_ty));
    if wide_fold_is_zero(op, a, b) {
        return Some(0);
    }
    // Neither is negative and the result fits, so it is that of 64 bits.
    let word = &NirType::Int {
        bits: 64,
        signed: false,
    };
    wide_fold_is_exact(op, a, b)
        .then(|| fold_narrow_constants(op, (a, word), (b, word), word))
        .flatten()
        .filter(|&result| result >= 0)
}

fn fold_narrow_constants(
    op: PreHirBinaryOp,
    (c1, lhs_ty): (i64, &NirType),
    (c2, rhs_ty): (i64, &NirType),
    ty: &NirType,
) -> Option<i64> {
    match op {
        PreHirBinaryOp::Add => Some(c1.wrapping_add(c2)),
        PreHirBinaryOp::Sub => Some(c1.wrapping_sub(c2)),
        PreHirBinaryOp::Mul => Some(c1.wrapping_mul(c2)),
        PreHirBinaryOp::Div if c2 != 0 => Some(c1.wrapping_div(c2)),
        PreHirBinaryOp::Mod if c2 != 0 => Some(c1.wrapping_rem(c2)),
        PreHirBinaryOp::And => Some(c1 & c2),
        PreHirBinaryOp::Or => Some(c1 | c2),
        PreHirBinaryOp::Xor => Some(c1 ^ c2),
        PreHirBinaryOp::Shl | PreHirBinaryOp::Shr | PreHirBinaryOp::Sar => {
            fold_constant_shift(op, c1, lhs_ty, c2, rhs_ty, ty)
        }
        _ => None,
    }
}

fn fold_constant_shift(
    op: PreHirBinaryOp,
    lhs_val: i64,
    lhs_ty: &NirType,
    rhs_val: i64,
    rhs_ty: &NirType,
    out_ty: &NirType,
) -> Option<i64> {
    let bits = int_bit_width(out_ty)?;
    let lhs_bits = int_bit_width(lhs_ty)?;
    // A left operand narrower than the result is only ever produced by an
    // extension (e.g. ARM `movt`: `zext(const:2) << 16`). Widen it first:
    // unsigned operands come from INT_ZEXT, signed ones from INT_SEXT.
    // A wider operand would be a truncation, which this rule does not model.
    if lhs_bits > bits {
        return None;
    }
    let lhs_val = if lhs_bits == bits {
        lhs_val
    } else if matches!(lhs_ty, NirType::Int { signed: true, .. }) {
        sign_extend_bits(lhs_val, lhs_bits)
    } else {
        zero_extend_bits(lhs_val, lhs_bits) as i64
    };
    let shift = constant_u32_saturating(rhs_val, rhs_ty)?;
    match op {
        PreHirBinaryOp::Shl => {
            if shift >= bits {
                Some(0)
            } else {
                Some(mask_to_bits(lhs_val.wrapping_shl(shift), bits))
            }
        }
        PreHirBinaryOp::Shr => {
            if shift >= bits {
                Some(0)
            } else {
                Some((zero_extend_bits(lhs_val, bits) >> shift) as i64)
            }
        }
        PreHirBinaryOp::Sar => {
            let signed = sign_extend_bits(lhs_val, bits);
            if shift >= bits {
                Some(if signed < 0 {
                    mask_to_bits(-1, bits)
                } else {
                    0
                })
            } else {
                Some(mask_to_bits(signed >> shift, bits))
            }
        }
        _ => None,
    }
}

/// Folds constant expressions and simplifies algebraic identities:
/// - `C1 + C2` -> `C`
/// - `x + 0` -> `x`
/// - `x - 0` -> `x`
/// - `x * 0` -> `0`
/// - `x * 1` -> `x`
struct RuleFoldConstants;

impl Rule for RuleFoldConstants {
    fn name(&self) -> &'static str {
        "fold_constants"
    }

    fn apply_expr(&self, expr: &mut PreHirExpr) -> bool {
        match expr {
            PreHirExpr::Binary { op, lhs, rhs, ty } => {
                if matches!(ty, NirType::Float { .. } | NirType::Vector(_))
                    || matches!(
                        lhs.as_ref(),
                        PreHirExpr::Const(_, NirType::Float { .. } | NirType::Vector(_))
                    )
                    || matches!(
                        rhs.as_ref(),
                        PreHirExpr::Const(_, NirType::Float { .. } | NirType::Vector(_))
                    )
                {
                    return false;
                }
                match (lhs.as_ref(), rhs.as_ref()) {
                    // Fold double constants
                    (PreHirExpr::Const(c1, lhs_ty), PreHirExpr::Const(c2, rhs_ty)) => {
                        if let Some(v) = fold_constants(*op, (*c1, lhs_ty), (*c2, rhs_ty), ty) {
                            *expr = PreHirExpr::Const(v, ty.clone());
                            return true;
                        }
                    }
                    // x + 0 -> x
                    (other, PreHirExpr::Const(0, _)) if *op == PreHirBinaryOp::Add => {
                        *expr = crate::arith::identity_operand(other, ty);
                        return true;
                    }
                    (PreHirExpr::Const(0, _), other) if *op == PreHirBinaryOp::Add => {
                        *expr = crate::arith::identity_operand(other, ty);
                        return true;
                    }
                    // x - 0 -> x
                    (other, PreHirExpr::Const(0, _)) if *op == PreHirBinaryOp::Sub => {
                        *expr = crate::arith::identity_operand(other, ty);
                        return true;
                    }
                    // x * 0 -> 0 (only if x is pure), x * 1 -> x
                    (other, PreHirExpr::Const(c, _)) if *op == PreHirBinaryOp::Mul => {
                        if *c == 0 && !expr_has_side_effects(other) {
                            *expr = PreHirExpr::Const(0, ty.clone());
                            return true;
                        } else if *c == 1 {
                            *expr = crate::arith::identity_operand(other, ty);
                            return true;
                        }
                    }
                    (PreHirExpr::Const(c, _), other) if *op == PreHirBinaryOp::Mul => {
                        if *c == 0 && !expr_has_side_effects(other) {
                            *expr = PreHirExpr::Const(0, ty.clone());
                            return true;
                        } else if *c == 1 {
                            *expr = crate::arith::identity_operand(other, ty);
                            return true;
                        }
                    }
                    _ => {}
                }
            }
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Neg,
                expr: inner,
                ty,
            } => {
                if matches!(ty, NirType::Float { .. } | NirType::Vector(_)) {
                    return false;
                }
                if let PreHirExpr::Const(c, inner_ty) = inner.as_ref()
                    && !matches!(inner_ty, NirType::Float { .. } | NirType::Vector(_))
                {
                    *expr = PreHirExpr::Const(c.wrapping_neg(), ty.clone());
                    return true;
                }
            }
            _ => {}
        }
        false
    }
}

/// Simplifies bitwise identities:
/// - `x & 0` -> `0`
/// - `x & -1` -> `x`
/// - `x | 0` -> `x`
/// - `x ^ 0` -> `x`
struct RuleBitwiseIdentities;

impl Rule for RuleBitwiseIdentities {
    fn name(&self) -> &'static str {
        "bitwise_identities"
    }

    fn apply_expr(&self, expr: &mut PreHirExpr) -> bool {
        if let PreHirExpr::Binary { op, lhs, rhs, ty } = expr {
            match op {
                PreHirBinaryOp::And => match (lhs.as_ref(), rhs.as_ref()) {
                    (other, PreHirExpr::Const(0, _)) if !expr_has_side_effects(other) => {
                        *expr = PreHirExpr::Const(0, ty.clone());
                        return true;
                    }
                    (PreHirExpr::Const(0, _), other) if !expr_has_side_effects(other) => {
                        *expr = PreHirExpr::Const(0, ty.clone());
                        return true;
                    }
                    (other, PreHirExpr::Const(-1, _)) => {
                        *expr = other.clone();
                        return true;
                    }
                    (PreHirExpr::Const(-1, _), other) => {
                        *expr = other.clone();
                        return true;
                    }
                    _ => {}
                },
                PreHirBinaryOp::Or => match (lhs.as_ref(), rhs.as_ref()) {
                    (other, PreHirExpr::Const(0, _)) => {
                        *expr = other.clone();
                        return true;
                    }
                    (PreHirExpr::Const(0, _), other) => {
                        *expr = other.clone();
                        return true;
                    }
                    _ => {}
                },
                PreHirBinaryOp::Xor => match (lhs.as_ref(), rhs.as_ref()) {
                    (other, PreHirExpr::Const(0, _)) => {
                        *expr = other.clone();
                        return true;
                    }
                    (PreHirExpr::Const(0, _), other) => {
                        *expr = other.clone();
                        return true;
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        false
    }
}

/// Simplifies logical identities:
/// - `b && true` -> `b` (for boolean `b`)
/// - `b || false` -> `b` (for boolean `b`)
struct RuleLogicalIdentities;

impl Rule for RuleLogicalIdentities {
    fn name(&self) -> &'static str {
        "logical_identities"
    }

    fn apply_expr(&self, expr: &mut PreHirExpr) -> bool {
        self.apply_expr_with_types(expr, &HashMap::default())
    }

    fn apply_expr_with_types(
        &self,
        expr: &mut PreHirExpr,
        type_map: &HashMap<String, NirType>,
    ) -> bool {
        if let PreHirExpr::Binary {
            op,
            lhs,
            rhs,
            ty: _,
        } = expr
        {
            match op {
                PreHirBinaryOp::LogicalAnd => match (lhs.as_ref(), rhs.as_ref()) {
                    (other, PreHirExpr::Const(c, _))
                        if *c != 0 && is_bool_expr(other, type_map) =>
                    {
                        *expr = other.clone();
                        return true;
                    }
                    (PreHirExpr::Const(c, _), other)
                        if *c != 0 && is_bool_expr(other, type_map) =>
                    {
                        *expr = other.clone();
                        return true;
                    }
                    (lhs_expr, PreHirExpr::Const(0, _)) if !expr_has_side_effects(lhs_expr) => {
                        *expr = PreHirExpr::Const(0, NirType::Bool);
                        return true;
                    }
                    (PreHirExpr::Const(0, _), _) => {
                        *expr = PreHirExpr::Const(0, NirType::Bool);
                        return true;
                    }
                    _ => {}
                },
                PreHirBinaryOp::LogicalOr => match (lhs.as_ref(), rhs.as_ref()) {
                    (other, PreHirExpr::Const(0, _)) if is_bool_expr(other, type_map) => {
                        *expr = other.clone();
                        return true;
                    }
                    (PreHirExpr::Const(0, _), other) if is_bool_expr(other, type_map) => {
                        *expr = other.clone();
                        return true;
                    }
                    (lhs_expr, PreHirExpr::Const(c, _))
                        if *c != 0 && !expr_has_side_effects(lhs_expr) =>
                    {
                        *expr = PreHirExpr::Const(1, NirType::Bool);
                        return true;
                    }
                    (PreHirExpr::Const(c, _), _) if *c != 0 => {
                        *expr = PreHirExpr::Const(1, NirType::Bool);
                        return true;
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        false
    }
}

/// Collapses zero offset pointer calculations or redundant casts:
/// - `PtrOffset(base, 0)` -> `base`
struct RuleCollapseZeroOffset;

impl Rule for RuleCollapseZeroOffset {
    fn name(&self) -> &'static str {
        "collapse_zero_offset"
    }

    fn apply_expr(&self, expr: &mut PreHirExpr) -> bool {
        if let PreHirExpr::PtrOffset { base, offset: 0 } = expr {
            *expr = (**base).clone();
            return true;
        }
        false
    }
}

struct RuleSimplifyMulToShl;

impl Rule for RuleSimplifyMulToShl {
    fn name(&self) -> &'static str {
        "simplify_mul_to_shl"
    }

    fn apply_expr(&self, expr: &mut PreHirExpr) -> bool {
        if let PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs,
            rhs,
            ty,
        } = expr
        {
            match (lhs.as_ref(), rhs.as_ref()) {
                (other, PreHirExpr::Const(2, _)) => {
                    *expr = PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shl,
                        lhs: Box::new(other.clone()),
                        rhs: Box::new(PreHirExpr::Const(1, ty.clone())),
                        ty: ty.clone(),
                    };
                    return true;
                }
                (PreHirExpr::Const(2, _), other) => {
                    *expr = PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shl,
                        lhs: Box::new(other.clone()),
                        rhs: Box::new(PreHirExpr::Const(1, ty.clone())),
                        ty: ty.clone(),
                    };
                    return true;
                }
                _ => {}
            }
        }
        false
    }
}

struct RuleSimplifySelect;

impl Rule for RuleSimplifySelect {
    fn name(&self) -> &'static str {
        "simplify_select"
    }

    fn apply_expr(&self, expr: &mut PreHirExpr) -> bool {
        if let PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } = expr
        {
            // Rule 1: cond ? A : A -> A (only if cond is pure)
            if then_expr == else_expr && !expr_has_side_effects(cond) {
                *expr = (**then_expr).clone();
                return true;
            }
            // Rule 2: true ? A : B -> A, false ? A : B -> B
            if let PreHirExpr::Const(val, _) = cond.as_ref() {
                if *val != 0 {
                    *expr = (**then_expr).clone();
                } else {
                    *expr = (**else_expr).clone();
                }
                return true;
            }
        }
        false
    }
}

/// Applies a list of rules to the function AST iteratively until convergence.
pub fn apply_rule_normalization(func: &mut PreHirFunction) -> bool {
    let mut type_map = HashMap::default();
    for binding in func.params.iter().chain(func.locals.iter()) {
        type_map.insert(binding.name.clone(), binding.ty.clone());
    }

    let rules: Vec<Box<dyn Rule>> = vec![
        Box::new(RuleSimplifyDoubleNegation),
        Box::new(RuleFoldConstants),
        Box::new(RuleBitwiseIdentities),
        Box::new(RuleLogicalIdentities),
        Box::new(RuleCollapseZeroOffset),
        Box::new(RuleSimplifyMulToShl),
        Box::new(RuleSimplifySelect),
    ];

    let mut changed = false;
    let mut loop_changed = true;
    let mut round = 0;

    while loop_changed && round < 15 {
        loop_changed = false;
        round += 1;

        loop_changed |= apply_rules_to_stmts(&mut func.body, &rules, &type_map);
        changed |= loop_changed;
    }

    changed
}

fn apply_rules_to_stmts(
    stmts: &mut [PreHirStmt],
    rules: &[Box<dyn Rule>],
    type_map: &HashMap<String, NirType>,
) -> bool {
    let mut changed = false;
    for stmt in stmts {
        changed |= apply_rules_to_stmt(stmt, rules, type_map);
    }
    changed
}

fn apply_rules_to_stmt(
    stmt: &mut PreHirStmt,
    rules: &[Box<dyn Rule>],
    type_map: &HashMap<String, NirType>,
) -> bool {
    let mut changed = false;

    // Apply rules directly to the statement
    for rule in rules {
        changed |= rule.apply_stmt(stmt);
    }

    // Recurse and apply to inner expressions/statements
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            changed |= apply_rules_to_lvalue(lhs, rules, type_map);
            changed |= apply_rules_to_expr(rhs, rules, type_map);
        }
        PreHirStmt::Expr(expr, _)
        | PreHirStmt::Return(Some(expr), _)
        | PreHirStmt::VaStart { va_list: expr, .. } => {
            changed |= apply_rules_to_expr(expr, rules, type_map);
        }
        PreHirStmt::Block(body) => {
            changed |= apply_rules_to_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                rules,
                type_map,
            );
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            changed |= apply_rules_to_expr(cond, rules, type_map);
            changed |= apply_rules_to_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                rules,
                type_map,
            );
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                changed |= apply_rules_to_stmt(init, rules, type_map);
            }
            if let Some(cond) = cond {
                changed |= apply_rules_to_expr(cond, rules, type_map);
            }
            if let Some(update) = update {
                changed |= apply_rules_to_stmt(update, rules, type_map);
            }
            changed |= apply_rules_to_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                rules,
                type_map,
            );
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= apply_rules_to_expr(cond, rules, type_map);
            changed |= apply_rules_to_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                rules,
                type_map,
            );
            changed |= apply_rules_to_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                rules,
                type_map,
            );
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= apply_rules_to_expr(expr, rules, type_map);
            for case in cases {
                changed |= apply_rules_to_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    rules,
                    type_map,
                );
            }
            changed |= apply_rules_to_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                rules,
                type_map,
            );
        }
        _ => {}
    }

    changed
}

fn apply_rules_to_lvalue(
    lhs: &mut PreHirLValue,
    rules: &[Box<dyn Rule>],
    type_map: &HashMap<String, NirType>,
) -> bool {
    let mut changed = false;
    match lhs {
        PreHirLValue::Deref { ptr, .. } | PreHirLValue::FieldAccess { base: ptr, .. } => {
            changed |= apply_rules_to_expr(ptr, rules, type_map);
        }
        PreHirLValue::Index { base, index, .. } => {
            changed |= apply_rules_to_expr(base, rules, type_map);
            changed |= apply_rules_to_expr(index, rules, type_map);
        }
        PreHirLValue::Var(_) => {}
    }
    changed
}

fn apply_rules_to_expr(
    expr: &mut PreHirExpr,
    rules: &[Box<dyn Rule>],
    type_map: &HashMap<String, NirType>,
) -> bool {
    let mut changed = false;

    // First apply rules to sub-expressions recursively
    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. } => {
            changed |= apply_rules_to_expr(inner, rules, type_map);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            changed |= apply_rules_to_expr(lhs, rules, type_map);
            changed |= apply_rules_to_expr(rhs, rules, type_map);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= apply_rules_to_expr(cond, rules, type_map);
            changed |= apply_rules_to_expr(then_expr, rules, type_map);
            changed |= apply_rules_to_expr(else_expr, rules, type_map);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                changed |= apply_rules_to_expr(arg, rules, type_map);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= apply_rules_to_expr(base, rules, type_map);
            changed |= apply_rules_to_expr(index, rules, type_map);
        }
        _ => {}
    }

    // Apply rules directly to this expression
    for rule in rules {
        changed |= rule.apply_expr_with_types(expr, type_map);
    }

    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent

    /// An operation wider than an `i64` folds when the value fits, and only then:
    /// `0 >> 71` stayed in the output, `4294967295 << 64` became another number.
    #[test]
    fn a_wide_operation_folds_when_its_value_fits() {
        let int = |bits, signed| NirType::Int { bits, signed };
        let fold = |op, (a, a_ty): (i64, NirType), b: i64| {
            let mut expr = PreHirExpr::Binary {
                op,
                lhs: Box::new(PreHirExpr::Const(a, a_ty)),
                rhs: Box::new(PreHirExpr::Const(b, int(128, false))),
                ty: int(128, false),
            };
            RuleFoldConstants.apply_expr(&mut expr);
            match expr {
                PreHirExpr::Const(value, _) => Some(value),
                _ => None,
            }
        };
        let wide = |value| (value, int(128, false));
        assert_eq!(fold(PreHirBinaryOp::Shr, wide(0), 71), Some(0));
        assert_eq!(fold(PreHirBinaryOp::Shr, wide(0xffff), 8), Some(0xff));
        assert_eq!(fold(PreHirBinaryOp::Div, wide(0), i64::MIN), Some(0));
        assert_eq!(fold(PreHirBinaryOp::Shl, wide(1), 62), Some(1 << 62));
        assert_eq!(fold(PreHirBinaryOp::Shl, wide(1), 63), None);
        assert_eq!(fold(PreHirBinaryOp::Shl, wide(0xffff_ffff), 64), None);
        assert_eq!(fold(PreHirBinaryOp::Or, wide(-1), 1), None);
        assert_eq!(fold(PreHirBinaryOp::Sub, wide(1), 2), None);
        let minus_one = (0xffff_ffff, int(32, true));
        assert_eq!(fold(PreHirBinaryOp::Shr, minus_one, 4), None);
    }

    #[test]
    fn test_rule_simplify_select() {
        let cond = PreHirExpr::Var("cond".to_string());
        let val = PreHirExpr::Var("val".to_string());
        let mut select_expr = PreHirExpr::Select {
            cond: Box::new(cond.clone()),
            then_expr: Box::new(val.clone()),
            else_expr: Box::new(val.clone()),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
        };
        let rule = RuleSimplifySelect;
        let changed = rule.apply_expr(&mut select_expr);
        assert!(changed);
        assert_eq!(select_expr, val);
    }

    /// #2064: gcc's AArch64 `-O0` loop test `n-- > 0` lowers to a signed
    /// compare over `(uint)n - 0` typed `int`. Folding the `- 0` must keep
    /// the `int` reading, or the test prints as `(uint)n < 0` and never holds.
    #[test]
    fn identity_folds_keep_the_result_signedness_of_their_operand() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let unsigned_view = PreHirExpr::Cast {
            ty: u32_ty.clone(),
            expr: Box::new(PreHirExpr::Var("n".to_string())),
        };
        let mut sub_zero = PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs: Box::new(unsigned_view.clone()),
            rhs: Box::new(PreHirExpr::Const(0, i32_ty.clone())),
            ty: i32_ty.clone(),
        };
        assert!(RuleFoldConstants.apply_expr(&mut sub_zero));
        assert_eq!(
            sub_zero,
            PreHirExpr::Cast {
                ty: i32_ty.clone(),
                expr: Box::new(unsigned_view.clone()),
            }
        );

        // At the operand's own signedness the fold stays a plain operand.
        let mut same_sign = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(unsigned_view.clone()),
            rhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
            ty: u32_ty,
        };
        assert!(RuleFoldConstants.apply_expr(&mut same_sign));
        assert_eq!(same_sign, unsigned_view);
    }

    #[test]
    fn does_not_drop_side_effects_in_zero_absorbing_or_select_rules() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let side_effect = PreHirExpr::Call {
            origin: None,
            target: "tick".to_string(),
            args: vec![],
            ty: u32_ty.clone(),
        };
        let mut func = PreHirFunction {
            name: "side_effects".to_string(),
            body: vec![
                PreHirStmt::Expr(
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Mul,
                        lhs: Box::new(side_effect.clone()),
                        rhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
                        ty: u32_ty.clone(),
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(side_effect.clone()),
                        rhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
                        ty: u32_ty.clone(),
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::LogicalAnd,
                        lhs: Box::new(side_effect.clone()),
                        rhs: Box::new(PreHirExpr::Const(0, NirType::Bool)),
                        ty: NirType::Bool,
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::LogicalOr,
                        lhs: Box::new(side_effect.clone()),
                        rhs: Box::new(PreHirExpr::Const(1, NirType::Bool)),
                        ty: NirType::Bool,
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Select {
                        cond: Box::new(side_effect),
                        then_expr: Box::new(PreHirExpr::Const(5, u32_ty.clone())),
                        else_expr: Box::new(PreHirExpr::Const(5, u32_ty.clone())),
                        ty: u32_ty,
                    },
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        assert!(!apply_rule_normalization(&mut func));
        assert!(
            func.body
                .iter()
                .all(|s| !matches!(s, PreHirStmt::Expr(PreHirExpr::Const(_, _), _)))
        );
    }

    #[test]
    fn does_not_reduce_non_bool_logical_identities() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let binding = |name: &str, ty: NirType| PreHirBinding {
            name: name.to_string(),
            ty,
            surface_type_name: None,
            origin: None,
            initializer: None,
        };
        let mut func = PreHirFunction {
            name: "logical_bool_only".to_string(),
            locals: vec![binding("x", u32_ty.clone()), binding("b", NirType::Bool)],
            body: vec![
                PreHirStmt::Return(
                    Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::LogicalAnd,
                        lhs: Box::new(PreHirExpr::Var("x".to_string())),
                        rhs: Box::new(PreHirExpr::Const(1, NirType::Bool)),
                        ty: NirType::Bool,
                    }),
                    Default::default(),
                ),
                PreHirStmt::Return(
                    Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::LogicalOr,
                        lhs: Box::new(PreHirExpr::Var("x".to_string())),
                        rhs: Box::new(PreHirExpr::Const(0, NirType::Bool)),
                        ty: NirType::Bool,
                    }),
                    Default::default(),
                ),
                PreHirStmt::Return(
                    Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::LogicalAnd,
                        lhs: Box::new(PreHirExpr::Var("b".to_string())),
                        rhs: Box::new(PreHirExpr::Const(1, NirType::Bool)),
                        ty: NirType::Bool,
                    }),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        assert!(apply_rule_normalization(&mut func));
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Return(
                Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::LogicalAnd,
                    ..
                }),
                _
            )
        ));
        assert!(matches!(
            &func.body[1],
            PreHirStmt::Return(
                Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::LogicalOr,
                    ..
                }),
                _
            )
        ));
        assert_eq!(
            func.body[2],
            PreHirStmt::Return(Some(PreHirExpr::Var("b".to_string())), Default::default())
        );
    }

    #[test]
    fn traverses_loop_conditions_for_headers_vastart_and_field_access() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let add_zero = |name: &str| PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var(name.to_string())),
            rhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        let mut func = PreHirFunction {
            name: "traversal".to_string(),
            body: vec![
                PreHirStmt::While {
                    origin: Default::default(),
                    cond: add_zero("w"),
                    body: vec![].into(),
                },
                PreHirStmt::DoWhile {
                    origin: Default::default(),
                    body: vec![].into(),
                    cond: add_zero("dw"),
                },
                PreHirStmt::For {
                    origin: Default::default(),
                    init: Some(Box::new(PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("i".to_string()),
                        rhs: add_zero("init_v"),
                    })),
                    cond: Some(add_zero("fc")),
                    update: Some(Box::new(PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("i".to_string()),
                        rhs: add_zero("upd_v"),
                    })),
                    body: vec![].into(),
                },
                PreHirStmt::VaStart {
                    va_list: PreHirExpr::PtrOffset {
                        base: Box::new(PreHirExpr::Var("ap".to_string())),
                        offset: 0,
                    },
                    last_named_param: "n".to_string(),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::FieldAccess {
                        base: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("obj".to_string())),
                            offset: 0,
                        }),
                        field_name: "f".to_string(),
                        offset: 0,
                        ty: u32_ty.clone(),
                    },
                    rhs: PreHirExpr::FieldAccess {
                        base: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("src".to_string())),
                            offset: 0,
                        }),
                        field_name: "g".to_string(),
                        offset: 0,
                        ty: u32_ty,
                    },
                },
            ],
            ..Default::default()
        };

        assert!(apply_rule_normalization(&mut func));
        assert!(matches!(
            &func.body[0],
            PreHirStmt::While {
                cond: PreHirExpr::Var(n),
                ..
            } if n == "w"
        ));
        assert!(matches!(
            &func.body[1],
            PreHirStmt::DoWhile {
                cond: PreHirExpr::Var(n),
                ..
            } if n == "dw"
        ));
        assert!(matches!(
            &func.body[2],
            PreHirStmt::For {
                init: Some(init),
                cond: Some(PreHirExpr::Var(c)),
                update: Some(upd),
                ..
            } if c == "fc"
                && matches!(init.as_ref(), PreHirStmt::Assign { rhs: PreHirExpr::Var(iv), .. } if iv == "init_v")
                && matches!(upd.as_ref(), PreHirStmt::Assign { rhs: PreHirExpr::Var(uv), .. } if uv == "upd_v")
        ));
        assert!(matches!(
            &func.body[3],
            PreHirStmt::VaStart {
                va_list: PreHirExpr::Var(n),
                ..
            } if n == "ap"
        ));
        assert!(matches!(
            &func.body[4],
            PreHirStmt::Assign {
                lhs: PreHirLValue::FieldAccess { base: lhs_base, .. },
                rhs: PreHirExpr::FieldAccess { base: rhs_base, .. }, .. } if matches!(lhs_base.as_ref(), PreHirExpr::Var(l) if l == "obj")
                && matches!(rhs_base.as_ref(), PreHirExpr::Var(r) if r == "src")
        ));
    }

    #[test]
    fn fold_constant_shifts_respects_pcode_overshift_semantics_across_widths() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let rule = RuleFoldConstants;

        for bits in [8u32, 16, 32, 64] {
            let val_ty = NirType::Int {
                bits,
                signed: false,
            };
            let s_ty = NirType::Int { bits, signed: true };
            let width_mask = if bits == 64 {
                -1i64
            } else {
                (1i64 << bits) - 1
            };
            let sign_bit = if bits == 64 {
                i64::MIN
            } else {
                1i64 << (bits - 1)
            };

            let counts = [
                0i64,
                i64::from(bits - 1),
                i64::from(bits),
                i64::from(bits + 1),
                1i64 << 32,
            ];
            for &count in &counts {
                let effective_shift = (count as u64).min(u64::from(u32::MAX)) as u32;

                // Shl
                let mut expr_shl = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shl,
                    lhs: Box::new(PreHirExpr::Const(-1, val_ty.clone())),
                    rhs: Box::new(PreHirExpr::Const(count, u64_ty.clone())),
                    ty: val_ty.clone(),
                };
                assert!(rule.apply_expr(&mut expr_shl));
                let expected_shl = if effective_shift >= bits {
                    0
                } else {
                    ((-1i64).wrapping_shl(effective_shift)) & width_mask
                };
                assert_eq!(
                    expr_shl,
                    PreHirExpr::Const(expected_shl, val_ty.clone()),
                    "Shl mismatch for bits={bits} count={count}"
                );

                // Shr (unsigned)
                let mut expr_shr = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shr,
                    lhs: Box::new(PreHirExpr::Const(-1, val_ty.clone())),
                    rhs: Box::new(PreHirExpr::Const(count, u64_ty.clone())),
                    ty: val_ty.clone(),
                };
                assert!(rule.apply_expr(&mut expr_shr));
                let expected_shr = if effective_shift >= bits {
                    0
                } else {
                    (((width_mask as u64) >> effective_shift) & (width_mask as u64)) as i64
                };
                assert_eq!(
                    expr_shr,
                    PreHirExpr::Const(expected_shr, val_ty.clone()),
                    "Shr mismatch for bits={bits} count={count}"
                );

                // Sar (negative value with sign bit set in declared width)
                let mut expr_sar_neg = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sar,
                    lhs: Box::new(PreHirExpr::Const(sign_bit, s_ty.clone())),
                    rhs: Box::new(PreHirExpr::Const(count, u64_ty.clone())),
                    ty: s_ty.clone(),
                };
                assert!(rule.apply_expr(&mut expr_sar_neg));
                let expected_sar_neg = if effective_shift >= bits {
                    width_mask
                } else {
                    ((sign_extend_bits(sign_bit, bits)) >> effective_shift) & width_mask
                };
                assert_eq!(
                    expr_sar_neg,
                    PreHirExpr::Const(expected_sar_neg, s_ty.clone()),
                    "Sar(neg) mismatch for bits={bits} count={count}"
                );

                // Sar (positive value without sign bit)
                let mut expr_sar_pos = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sar,
                    lhs: Box::new(PreHirExpr::Const(0x24, s_ty.clone())),
                    rhs: Box::new(PreHirExpr::Const(count, u64_ty.clone())),
                    ty: s_ty.clone(),
                };
                assert!(rule.apply_expr(&mut expr_sar_pos));
                let expected_sar_pos = if effective_shift >= bits {
                    0
                } else {
                    (0x24i64 >> effective_shift) & width_mask
                };
                assert_eq!(
                    expr_sar_pos,
                    PreHirExpr::Const(expected_sar_pos, s_ty.clone()),
                    "Sar(pos) mismatch for bits={bits} count={count}"
                );
            }
        }
    }

    #[test]
    fn fold_constant_shifts_reads_count_at_declared_width_and_rejects_mismatched_or_unknown_widths()
    {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let rule = RuleFoldConstants;

        // 1. u8 count 0x100 truncates to 0 at 8-bit width -> keeps lhs masked to u32.
        let mut expr_u8_wrap = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs: Box::new(PreHirExpr::Const(0x1234, u32_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(0x100, u8_ty.clone())),
            ty: u32_ty.clone(),
        };
        assert!(rule.apply_expr(&mut expr_u8_wrap));
        assert_eq!(expr_u8_wrap, PreHirExpr::Const(0x1234, u32_ty.clone()));

        // 2. u32 count (1 << 32) truncates to 0 at 32-bit width, whereas u64 count saturates to overshift.
        let mut expr_u32_count = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Const(0x8000_0000_u32 as i64, u32_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(1i64 << 32, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        assert!(rule.apply_expr(&mut expr_u32_count));
        assert_eq!(
            expr_u32_count,
            PreHirExpr::Const(0x8000_0000_u32 as i64, u32_ty.clone())
        );

        let mut expr_u64_count = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Const(-1, u64_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(1i64 << 32, u64_ty.clone())),
            ty: u64_ty.clone(),
        };
        assert!(rule.apply_expr(&mut expr_u64_count));
        assert_eq!(expr_u64_count, PreHirExpr::Const(0, u64_ty.clone()));

        // 3. Signed/negative constant -1 with 8-bit width is unsigned 255 -> overshift.
        let mut expr_u8_ff = PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs: Box::new(PreHirExpr::Const(0x80, u8_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(-1, u8_ty.clone())),
            ty: u8_ty.clone(),
        };
        assert!(rule.apply_expr(&mut expr_u8_ff));
        assert_eq!(expr_u8_ff, PreHirExpr::Const(0xFF, u8_ty.clone()));

        // 4. A wider left operand (truncation) or Unknown types are left unfolded.
        for (lhs_ty, rhs_ty, out_ty) in [
            (u64_ty.clone(), u32_ty.clone(), u32_ty.clone()),
            (NirType::Unknown, u64_ty.clone(), u64_ty.clone()),
            (u64_ty.clone(), NirType::Unknown, u64_ty.clone()),
            (u64_ty, u32_ty, NirType::Unknown),
        ] {
            let mut skipped = PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(PreHirExpr::Const(1, lhs_ty)),
                rhs: Box::new(PreHirExpr::Const(64, rhs_ty)),
                ty: out_ty,
            };
            assert!(!rule.apply_expr(&mut skipped), "{skipped:?} must not fold");
        }
    }

    #[test]
    fn fold_constant_shift_widens_narrower_lhs_for_arm_movt_shape() {
        let u16_ty = NirType::Int {
            bits: 16,
            signed: false,
        };
        let i16_ty = NirType::Int {
            bits: 16,
            signed: true,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let rule = RuleFoldConstants;
        let shl = |lhs: PreHirExpr| PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs: Box::new(lhs),
            rhs: Box::new(PreHirExpr::Const(16, u32_ty.clone())),
            ty: u32_ty.clone(),
        };

        // movw r0,#0x250; movt r0,#0x3 => (3 << 16) | 0x250 == 0x30250.
        let mut hi = shl(PreHirExpr::Const(3, u16_ty.clone()));
        assert!(rule.apply_expr(&mut hi));
        assert_eq!(hi, PreHirExpr::Const(0x30000, u32_ty.clone()));
        let mut movt = PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(hi),
            rhs: Box::new(PreHirExpr::Const(0x250, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        assert!(rule.apply_expr(&mut movt));
        assert_eq!(movt, PreHirExpr::Const(0x30250, u32_ty.clone()));

        // Unsigned operand is zero-extended: the high bit of u16 must not leak.
        let mut zext = shl(PreHirExpr::Const(0x8000, u16_ty));
        assert!(rule.apply_expr(&mut zext));
        assert_eq!(zext, PreHirExpr::Const(0x8000_0000, u32_ty.clone()));

        // Signed narrower operand comes from a sign extension.
        let mut sext = shl(PreHirExpr::Const(-1, i16_ty));
        assert!(rule.apply_expr(&mut sext));
        assert_eq!(sext, PreHirExpr::Const(0xFFFF_0000, u32_ty));
    }

    #[test]
    fn fold_constants_does_not_integer_fold_float_constants() {
        let rule = RuleFoldConstants;
        let f64_ty = NirType::Float { bits: 64 };
        let neg_zero = 0x8000_0000_0000_0000_u64 as i64;
        let smallest_subnormal = 1_i64;

        let mut add = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Const(
                (1.0_f64).to_bits() as i64,
                f64_ty.clone(),
            )),
            rhs: Box::new(PreHirExpr::Const(
                (2.0_f64).to_bits() as i64,
                f64_ty.clone(),
            )),
            ty: f64_ty.clone(),
        };
        assert!(!rule.apply_expr(&mut add));

        let mut add_zero = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("x".to_string())),
            rhs: Box::new(PreHirExpr::Const(0, f64_ty.clone())),
            ty: f64_ty.clone(),
        };
        assert!(!rule.apply_expr(&mut add_zero));

        let mut mul_subnormal = PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs: Box::new(PreHirExpr::Var("x".to_string())),
            rhs: Box::new(PreHirExpr::Const(smallest_subnormal, f64_ty.clone())),
            ty: f64_ty.clone(),
        };
        assert!(!rule.apply_expr(&mut mul_subnormal));

        let mut neg = PreHirExpr::Unary {
            op: PreHirUnaryOp::Neg,
            expr: Box::new(PreHirExpr::Const(neg_zero, f64_ty.clone())),
            ty: f64_ty,
        };
        assert!(!rule.apply_expr(&mut neg));
    }
}
