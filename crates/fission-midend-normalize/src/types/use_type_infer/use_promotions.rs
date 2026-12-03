//! Specialized use-site type promotions.
//!
//! These refinements are intentionally separate from the generic constraint
//! collector in the parent module. Each pass uses whole-function evidence from
//! return values, unknown calls, stored values, or narrowing return expressions
//! to strengthen types after the ordinary use constraints have been merged.

use super::binding_roles::BindingUseRole;
use super::constraints::UseConstraint;
use super::expression_types::{collect_known_binding_types, nir_type_bits, return_expr_type};
use crate::HashMap;
use crate::prelude::*;

pub(super) fn promote_return_signedness_from_returns(func: &mut PreHirFunction) -> bool {
    if func.surface_return_type_name.is_some() {
        return false;
    }
    let NirType::Int {
        bits: return_bits,
        signed: false,
    } = &func.return_type
    else {
        return false;
    };
    let return_bits = *return_bits;

    let known_binding_types = collect_known_binding_types(func);
    let mut candidates = Vec::new();
    let value_return_count =
        collect_value_return_types(&func.body, &known_binding_types, &mut candidates);
    if value_return_count == 0 || candidates.len() != value_return_count {
        return false;
    }
    if candidates.iter().all(|ty| {
        matches!(
            ty,
            NirType::Int {
                bits,
                signed: true
            } if *bits == return_bits
        )
    }) {
        func.return_type = NirType::Int {
            bits: return_bits,
            signed: true,
        };
        true
    } else {
        false
    }
}

fn collect_value_return_types(
    stmts: &[PreHirStmt],
    known_binding_types: &HashMap<String, NirType>,
    out: &mut Vec<NirType>,
) -> usize {
    let mut value_return_count = 0usize;
    for stmt in stmts {
        value_return_count += collect_value_return_types_stmt(stmt, known_binding_types, out);
    }
    value_return_count
}

fn collect_value_return_types_stmt(
    stmt: &PreHirStmt,
    known_binding_types: &HashMap<String, NirType>,
    out: &mut Vec<NirType>,
) -> usize {
    match stmt {
        PreHirStmt::Return(Some(expr)) => {
            if let Some(ty) = return_expr_type(expr, known_binding_types) {
                out.push(ty);
            }
            1
        }
        PreHirStmt::Return(None) => 0,
        PreHirStmt::Block(stmts)
        | PreHirStmt::While { body: stmts, .. }
        | PreHirStmt::DoWhile { body: stmts, .. }
        | PreHirStmt::For { body: stmts, .. } => {
            collect_value_return_types(stmts, known_binding_types, out)
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            collect_value_return_types(then_body, known_binding_types, out)
                + collect_value_return_types(else_body, known_binding_types, out)
        }
        PreHirStmt::Switch { cases, default, .. } => {
            let mut value_return_count = 0;
            for case in cases {
                value_return_count +=
                    collect_value_return_types(&case.body, known_binding_types, out);
            }
            value_return_count + collect_value_return_types(default, known_binding_types, out)
        }
        _ => 0,
    }
}

pub(super) fn promote_unknown_call_return_type(func: &mut PreHirFunction) -> bool {
    if func.surface_return_type_name.is_some() || func.return_type != NirType::Unknown {
        return false;
    }
    let mut value_return_count = 0usize;
    let mut unknown_call_return_count = 0usize;
    collect_unknown_call_returns(
        &func.body,
        &mut value_return_count,
        &mut unknown_call_return_count,
    );
    if value_return_count == 0 || value_return_count != unknown_call_return_count {
        return false;
    }
    func.return_type = native_unsigned_word_type(func);
    true
}

fn native_unsigned_word_type(func: &PreHirFunction) -> NirType {
    NirType::Int {
        bits: if func.is_64bit { 64 } else { 32 },
        signed: false,
    }
}

fn collect_unknown_call_returns(
    stmts: &[PreHirStmt],
    value_return_count: &mut usize,
    unknown_call_return_count: &mut usize,
) {
    for stmt in stmts {
        collect_unknown_call_returns_stmt(stmt, value_return_count, unknown_call_return_count);
    }
}

fn collect_unknown_call_returns_stmt(
    stmt: &PreHirStmt,
    value_return_count: &mut usize,
    unknown_call_return_count: &mut usize,
) {
    match stmt {
        PreHirStmt::Return(Some(expr)) => {
            *value_return_count += 1;
            if is_unknown_call_result(expr) {
                *unknown_call_return_count += 1;
            }
        }
        PreHirStmt::Block(stmts)
        | PreHirStmt::While { body: stmts, .. }
        | PreHirStmt::DoWhile { body: stmts, .. }
        | PreHirStmt::For { body: stmts, .. } => {
            collect_unknown_call_returns(stmts, value_return_count, unknown_call_return_count);
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            collect_unknown_call_returns(then_body, value_return_count, unknown_call_return_count);
            collect_unknown_call_returns(else_body, value_return_count, unknown_call_return_count);
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                collect_unknown_call_returns(
                    &case.body,
                    value_return_count,
                    unknown_call_return_count,
                );
            }
            collect_unknown_call_returns(default, value_return_count, unknown_call_return_count);
        }
        PreHirStmt::Assign { .. }
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Expr(_)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(None)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

fn is_unknown_call_result(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { ty, .. } => *ty == NirType::Unknown,
        PreHirExpr::Cast { expr, ty } if *ty == NirType::Unknown => is_unknown_call_result(expr),
        _ => false,
    }
}

fn count_var_uses_expr(expr: &PreHirExpr, out: &mut HashMap<String, usize>) {
    match expr {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => {
            *out.entry(name.clone()).or_default() += 1;
        }
        PreHirExpr::Const(_, _) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => count_var_uses_expr(expr, out),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            count_var_uses_expr(lhs, out);
            count_var_uses_expr(rhs, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                count_var_uses_expr(arg, out);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            count_var_uses_expr(base, out);
            count_var_uses_expr(index, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            count_var_uses_expr(cond, out);
            count_var_uses_expr(then_expr, out);
            count_var_uses_expr(else_expr, out);
        }
    }
}

fn count_var_uses_lvalue(lhs: &PreHirLValue, out: &mut HashMap<String, usize>) {
    match lhs {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, .. } => count_var_uses_expr(ptr, out),
        PreHirLValue::Index { base, index, .. } => {
            count_var_uses_expr(base, out);
            count_var_uses_expr(index, out);
        }
        PreHirLValue::FieldAccess { base, .. } => {
            count_var_uses_expr(base, out);
        }
    }
}

fn count_var_uses_stmt(stmt: &PreHirStmt, out: &mut HashMap<String, usize>) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs } => {
            count_var_uses_lvalue(lhs, out);
            count_var_uses_expr(rhs, out);
        }
        PreHirStmt::VaStart { va_list, .. } | PreHirStmt::Expr(va_list) => {
            count_var_uses_expr(va_list, out);
        }
        PreHirStmt::Block(stmts)
        | PreHirStmt::While { body: stmts, .. }
        | PreHirStmt::DoWhile { body: stmts, .. } => count_var_uses_stmts(stmts, out),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            count_var_uses_expr(cond, out);
            count_var_uses_stmts(then_body, out);
            count_var_uses_stmts(else_body, out);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            if let Some(init) = init {
                count_var_uses_stmt(init, out);
            }
            if let Some(cond) = cond {
                count_var_uses_expr(cond, out);
            }
            if let Some(update) = update {
                count_var_uses_stmt(update, out);
            }
            count_var_uses_stmts(body, out);
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
        } => {
            count_var_uses_expr(expr, out);
            for case in cases {
                count_var_uses_stmts(&case.body, out);
            }
            count_var_uses_stmts(default, out);
        }
        PreHirStmt::Return(Some(expr)) => count_var_uses_expr(expr, out),
        PreHirStmt::Return(None)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

fn count_var_uses_stmts(stmts: &[PreHirStmt], out: &mut HashMap<String, usize>) {
    for stmt in stmts {
        count_var_uses_stmt(stmt, out);
    }
}

fn store_value_var_name(expr: &PreHirExpr) -> Option<&str> {
    match expr {
        PreHirExpr::Var(name) => Some(name.as_str()),
        PreHirExpr::Cast { expr, .. } => store_value_var_name(expr),
        _ => None,
    }
}

fn count_store_value_uses_stmt(stmt: &PreHirStmt, out: &mut HashMap<String, usize>) {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Deref { .. } | PreHirLValue::Index { .. },
            rhs,
        } => {
            if let Some(name) = store_value_var_name(rhs) {
                *out.entry(name.to_owned()).or_default() += 1;
            }
        }
        PreHirStmt::Block(stmts)
        | PreHirStmt::While { body: stmts, .. }
        | PreHirStmt::DoWhile { body: stmts, .. } => count_store_value_uses_stmts(stmts, out),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            count_store_value_uses_stmts(then_body, out);
            count_store_value_uses_stmts(else_body, out);
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            if let Some(init) = init {
                count_store_value_uses_stmt(init, out);
            }
            if let Some(update) = update {
                count_store_value_uses_stmt(update, out);
            }
            count_store_value_uses_stmts(body, out);
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                count_store_value_uses_stmts(&case.body, out);
            }
            count_store_value_uses_stmts(default, out);
        }
        PreHirStmt::Assign { .. }
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Expr(_)
        | PreHirStmt::Return(_)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

fn count_store_value_uses_stmts(stmts: &[PreHirStmt], out: &mut HashMap<String, usize>) {
    for stmt in stmts {
        count_store_value_uses_stmt(stmt, out);
    }
}

pub(super) fn promote_store_value_only_unsigned_params(func: &mut PreHirFunction) -> bool {
    let mut all_uses = HashMap::default();
    count_var_uses_stmts(&func.body, &mut all_uses);
    let mut store_value_uses = HashMap::default();
    count_store_value_uses_stmts(&func.body, &mut store_value_uses);

    let mut changed = false;
    for binding in &mut func.params {
        if binding.surface_type_name.is_some()
            || !matches!(binding.origin, Some(NirBindingOrigin::ParamIndex(_)))
        {
            continue;
        }
        let NirType::Int {
            bits: 32,
            signed: false,
        } = binding.ty
        else {
            continue;
        };
        let all = all_uses.get(&binding.name).copied().unwrap_or(0);
        let stores = store_value_uses.get(&binding.name).copied().unwrap_or(0);
        if all > 0 && all == stores {
            binding.ty = NirType::Int {
                bits: 32,
                signed: true,
            };
            changed = true;
        }
    }
    changed
}

pub(super) fn promote_store_value_only_aggregate_bindings(
    func: &mut PreHirFunction,
    constraints: &HashMap<String, Vec<UseConstraint>>,
    roles: &HashMap<String, BindingUseRole>,
) -> bool {
    let mut all_uses = HashMap::default();
    count_var_uses_stmts(&func.body, &mut all_uses);
    let mut store_value_uses = HashMap::default();
    count_store_value_uses_stmts(&func.body, &mut store_value_uses);

    let mut changed = false;
    for binding in func.params.iter_mut().chain(func.locals.iter_mut()) {
        if binding.surface_type_name.is_some() {
            continue;
        }
        let all = all_uses.get(&binding.name).copied().unwrap_or(0);
        let stores = store_value_uses.get(&binding.name).copied().unwrap_or(0);
        let has_conflicting_role = roles
            .get(&binding.name)
            .is_some_and(|role| role.scalar_use || role.address_use);
        if all == 0 || (all != stores && has_conflicting_role) {
            continue;
        }
        let Some(expected) = constraints.get(&binding.name).and_then(|items| {
            let mut aggregates = items.iter().filter_map(|item| match item {
                UseConstraint::Exact(ty @ NirType::Aggregate { fields, .. })
                    if fields.is_empty() =>
                {
                    Some(ty)
                }
                _ => None,
            });
            let first = aggregates.next()?;
            aggregates.all(|ty| ty == first).then(|| first.clone())
        }) else {
            continue;
        };
        if binding.ty != expected {
            binding.ty = expected;
            changed = true;
        }
    }
    changed
}

fn wrapping_narrow_op(op: PreHirBinaryOp) -> bool {
    matches!(
        op,
        PreHirBinaryOp::Add
            | PreHirBinaryOp::Sub
            | PreHirBinaryOp::Mul
            | PreHirBinaryOp::And
            | PreHirBinaryOp::Or
            | PreHirBinaryOp::Xor
    )
}

/// Single-statement-level definitions of plain variables, for
/// [`collect_wrapping_narrow_return_vars`] to see through.
///
/// A name maps to its defining expression only if the whole body assigns it
/// exactly once; a second assignment removes it, so the map never claims a
/// definition that some other path overwrites.
fn collect_single_var_defs<'a>(
    stmts: &'a [PreHirStmt],
    defs: &mut HashMap<String, Option<&'a PreHirExpr>>,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
            } => match defs.entry(name.clone()) {
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    slot.insert(None);
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(Some(rhs));
                }
            },
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => collect_single_var_defs(body, defs),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_single_var_defs(then_body, defs);
                collect_single_var_defs(else_body, defs);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_single_var_defs(&case.body, defs);
                }
                collect_single_var_defs(default, defs);
            }
            _ => {}
        }
    }
}

/// What [`collect_wrapping_narrow_return_vars`] needs to see through a
/// returned temporary: the single definition of each name, and how many times
/// the whole body uses it.
struct WrappingNarrowCtx<'a> {
    single_defs: &'a HashMap<String, Option<&'a PreHirExpr>>,
    all_uses: &'a HashMap<String, usize>,
}

fn collect_wrapping_narrow_return_vars(
    expr: &PreHirExpr,
    context_bits: u32,
    out: &mut HashMap<String, usize>,
    ctx: Option<&WrappingNarrowCtx<'_>>,
    seen: &mut Vec<String>,
) {
    match expr {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => {
            // `return rax` after `rax = (int)(param_1 + param_2)` constrains the
            // params exactly as `return (int)(param_1 + param_2)` does, but the
            // params are not in the return expression, so without following the
            // definition they look unconstrained and stay 64-bit.
            //
            // Only a name the body uses ONCE may be followed. A second use is a
            // second consumer that this walk does not see, and it could observe
            // the operands at full width -- the truncation guarding this one
            // read is no evidence about that one.
            if let Some(ctx) = ctx {
                if ctx.all_uses.get(name).copied().unwrap_or(0) == 1
                    && !seen.iter().any(|s| s == name)
                {
                    if let Some(Some(def)) = ctx.single_defs.get(name) {
                        seen.push(name.clone());
                        collect_wrapping_narrow_return_vars(
                            def,
                            context_bits,
                            out,
                            Some(ctx),
                            seen,
                        );
                        seen.pop();
                        return;
                    }
                }
            }
            *out.entry(name.clone()).or_default() += 1;
        }
        PreHirExpr::Cast { ty, expr } => {
            let bits = nir_type_bits(ty).unwrap_or(context_bits).min(context_bits);
            collect_wrapping_narrow_return_vars(expr, bits, out, ctx, seen);
        }
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Neg,
            expr,
            ..
        } => collect_wrapping_narrow_return_vars(expr, context_bits, out, ctx, seen),
        PreHirExpr::Binary { op, lhs, rhs, .. } if wrapping_narrow_op(*op) => {
            collect_wrapping_narrow_return_vars(lhs, context_bits, out, ctx, seen);
            collect_wrapping_narrow_return_vars(rhs, context_bits, out, ctx, seen);
        }
        PreHirExpr::Const(_, _)
        | PreHirExpr::Unary { .. }
        | PreHirExpr::Binary { .. }
        | PreHirExpr::Call { .. }
        | PreHirExpr::Load { .. }
        | PreHirExpr::PtrOffset { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::Select { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::AggregateCopy { .. } => {}
    }
}

fn collect_wrapping_narrow_return_vars_stmt(
    stmt: &PreHirStmt,
    return_bits: u32,
    out: &mut HashMap<String, usize>,
    ctx: Option<&WrappingNarrowCtx<'_>>,
) {
    match stmt {
        PreHirStmt::Return(Some(expr)) => {
            collect_wrapping_narrow_return_vars(expr, return_bits, out, ctx, &mut Vec::new())
        }
        PreHirStmt::Block(stmts)
        | PreHirStmt::While { body: stmts, .. }
        | PreHirStmt::DoWhile { body: stmts, .. }
        | PreHirStmt::For { body: stmts, .. } => {
            collect_wrapping_narrow_return_vars_stmts(stmts, return_bits, out, ctx)
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            collect_wrapping_narrow_return_vars_stmts(then_body, return_bits, out, ctx);
            collect_wrapping_narrow_return_vars_stmts(else_body, return_bits, out, ctx);
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                collect_wrapping_narrow_return_vars_stmts(&case.body, return_bits, out, ctx);
            }
            collect_wrapping_narrow_return_vars_stmts(default, return_bits, out, ctx);
        }
        _ => {}
    }
}

fn collect_wrapping_narrow_return_vars_stmts(
    stmts: &[PreHirStmt],
    return_bits: u32,
    out: &mut HashMap<String, usize>,
    ctx: Option<&WrappingNarrowCtx<'_>>,
) {
    for stmt in stmts {
        collect_wrapping_narrow_return_vars_stmt(stmt, return_bits, out, ctx);
    }
}

pub(super) fn narrow_integer_params_from_wrapping_return_uses(func: &mut PreHirFunction) -> bool {
    let NirType::Int {
        bits: return_bits,
        signed: return_signed,
    } = &func.return_type
    else {
        return false;
    };
    let return_bits = *return_bits;
    let return_signed = *return_signed;
    if return_bits >= 64 {
        return false;
    }

    let mut all_uses = HashMap::default();
    count_var_uses_stmts(&func.body, &mut all_uses);
    let mut constrained_uses = HashMap::default();
    {
        // Borrows of the body end before `func.params` is written below.
        let mut single_defs = HashMap::default();
        collect_single_var_defs(&func.body, &mut single_defs);
        let ctx = WrappingNarrowCtx {
            single_defs: &single_defs,
            all_uses: &all_uses,
        };
        collect_wrapping_narrow_return_vars_stmts(
            &func.body,
            return_bits,
            &mut constrained_uses,
            Some(&ctx),
        );
    }

    let mut changed = false;
    for binding in &mut func.params {
        if binding.surface_type_name.is_some() {
            continue;
        }
        if !matches!(binding.origin, Some(NirBindingOrigin::ParamIndex(_))) {
            continue;
        }
        let NirType::Int { bits, .. } = binding.ty else {
            continue;
        };
        if bits <= return_bits {
            continue;
        }
        let all = all_uses.get(&binding.name).copied().unwrap_or(0);
        let constrained = constrained_uses.get(&binding.name).copied().unwrap_or(0);
        if all > 0 && all == constrained {
            binding.ty = NirType::Int {
                bits: return_bits,
                signed: return_signed,
            };
            changed = true;
        }
    }
    changed
}

/// The signedness a narrowing view reads its bits with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sign {
    /// A store or a frame slot: memory holds bits, not a signedness.
    Any,
    Signed,
    Unsigned,
    /// Casts of the same width disagree (`(char)x < 0` next to
    /// `(uchar)x % 128`): no one declaration makes both casts no-ops, and a
    /// cleanup that drops either changes the operation it feeds.
    Mixed,
}

impl Sign {
    fn of(signed: bool) -> Sign {
        if signed { Sign::Signed } else { Sign::Unsigned }
    }

    fn join(self, other: Sign) -> Sign {
        match (self, other) {
            (Sign::Any, s) | (s, Sign::Any) => s,
            (a, b) if a == b => a,
            _ => Sign::Mixed,
        }
    }
}

/// How many low bits of a value its consumer can observe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Demand {
    /// The value is never observed (a copy into a local nothing reads).
    Zero,
    /// Only the low `bits` are observed, read with `sign`.
    /// `arithmetic` records that the value reached that consumer through an
    /// additive or bitwise operation.
    Low {
        bits: u32,
        sign: Sign,
        arithmetic: bool,
    },
    /// Any bit may be observed.
    All,
}

impl Demand {
    fn join(self, other: Demand) -> Demand {
        match (self, other) {
            (Demand::Zero, d) | (d, Demand::Zero) => d,
            (Demand::All, _) | (_, Demand::All) => Demand::All,
            (
                Demand::Low {
                    bits: a_bits,
                    sign: a_sign,
                    arithmetic: a_arith,
                },
                Demand::Low {
                    bits: b_bits,
                    sign: b_sign,
                    arithmetic: b_arith,
                },
            ) => Demand::Low {
                bits: a_bits.max(b_bits),
                // A narrower view stays a real truncating cast after
                // narrowing; only views of the declared width must agree.
                sign: match a_bits.cmp(&b_bits) {
                    std::cmp::Ordering::Greater => a_sign,
                    std::cmp::Ordering::Less => b_sign,
                    std::cmp::Ordering::Equal => a_sign.join(b_sign),
                },
                arithmetic: a_arith || b_arith,
            },
        }
    }

    /// The demand on a cast's operand, given the demand on the cast.
    fn through_cast(self, ty: &NirType) -> Demand {
        match (self, ty) {
            (Demand::Zero, _) => Demand::Zero,
            (
                Demand::Low { bits, .. },
                NirType::Int {
                    bits: cast_bits, ..
                },
            ) if bits <= *cast_bits => self,
            (_, NirType::Int { bits, signed }) => Demand::Low {
                bits: *bits,
                sign: Sign::of(*signed),
                arithmetic: false,
            },
            _ => Demand::All,
        }
    }

    /// The demand a store or frame slot of `ty` places on the stored value.
    fn stored_as(ty: &NirType) -> Demand {
        match ty {
            NirType::Int { bits, .. } => Demand::Low {
                bits: *bits,
                sign: Sign::Any,
                arithmetic: false,
            },
            _ => Demand::All,
        }
    }

    /// The demand on an operand of `+ - & | ^`, negation or complement: the
    /// low result bits depend only on the operands' low bits.
    fn through_arithmetic(self) -> Demand {
        match self {
            Demand::Low { bits, sign, .. } => Demand::Low {
                bits,
                sign,
                arithmetic: true,
            },
            other => other,
        }
    }
}

/// Operations whose low N result bits depend only on the operands' low N
/// bits and which cannot overflow once narrow operands are promoted to `int`.
/// Multiplication is excluded: two `ushort` operands promote to signed `int`
/// and their product can overflow where the original unsigned product
/// wrapped.
fn low_bits_preserving_op(op: PreHirBinaryOp) -> bool {
    matches!(
        op,
        PreHirBinaryOp::Add
            | PreHirBinaryOp::Sub
            | PreHirBinaryOp::And
            | PreHirBinaryOp::Or
            | PreHirBinaryOp::Xor
    )
}

/// What [`DemandedBits::solve`] proves about a function's names.
struct SolvedDemand {
    demand: HashMap<String, Demand>,
    assigned: HashSet<String>,
    sign_extended: HashSet<String>,
}

/// Demanded low bits per name: a backward walk from every consumer.
///
/// A local assigned from an expression passes its own demand on to that
/// expression, so the analysis follows values through copies and additive
/// arithmetic into other locals. Demands only grow, and are recomputed from
/// the previous round's until nothing changes.
struct DemandedBits<'a> {
    /// The previous round's demand per name; absent means `Zero`.
    previous: HashMap<String, Demand>,
    current: HashMap<String, Demand>,
    /// Integer frame-slot bindings, by name: storing into one writes exactly
    /// the slot's width.
    home_slots: &'a HashMap<String, (u32, bool)>,
    /// Names whose readers this function sees: its own locals and formals,
    /// minus global storage. An assignment to any other name -- a named
    /// global (`try_global_memory_lvalue` lowers those to `Var`) -- is
    /// observed outside the function, at full width.
    function_locals: &'a HashSet<String>,
    /// The declared width of each formal's home slot, and each home slot's
    /// own width: a cast of one of these names to a wider *signed* integer
    /// reads it as a sign-extended value.
    narrow_widths: &'a HashMap<String, u32>,
    /// Names read through such a sign-extending cast.
    sign_extended: HashSet<String>,
    assigned: HashSet<String>,
    visited_bodies: HashSet<*const Vec<PreHirStmt>>,
}

impl DemandedBits<'_> {
    fn demand_of(&self, name: &str) -> Demand {
        self.previous.get(name).copied().unwrap_or(Demand::Zero)
    }

    /// What an assignment into `name` demands of the assigned value: what the
    /// name's own readers demand, and -- for a frame slot -- the slot's width.
    fn assignment_demand(&self, name: &str) -> Demand {
        if !self.function_locals.contains(name) {
            return Demand::All;
        }
        let demand = self.demand_of(name);
        match self.home_slots.get(name) {
            Some(&(bits, _)) => demand.join(Demand::Low {
                bits,
                sign: Sign::Any,
                arithmetic: false,
            }),
            None => demand,
        }
    }

    fn record(&mut self, name: &str, demand: Demand) {
        if demand == Demand::Zero {
            return;
        }
        let joined = self
            .current
            .get(name)
            .copied()
            .unwrap_or(Demand::Zero)
            .join(demand);
        self.current.insert(name.to_owned(), joined);
    }

    fn expr(&mut self, expr: &PreHirExpr, demand: Demand) {
        match expr {
            PreHirExpr::Var(name) => self.record(name, demand),
            PreHirExpr::AddressOfGlobal(name) | PreHirExpr::AddressOfLocal(name) => {
                // The storage escapes; any width of it may be observed.
                self.record(name, Demand::All);
            }
            PreHirExpr::Const(_, _) => {}
            PreHirExpr::Cast { ty, expr } => {
                if let (NirType::Int { bits, signed: true }, PreHirExpr::Var(name)) =
                    (ty, expr.as_ref())
                    && self
                        .narrow_widths
                        .get(name)
                        .is_some_and(|&width| width < *bits)
                {
                    self.sign_extended.insert(name.clone());
                }
                self.expr(expr, demand.through_cast(ty))
            }
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Neg | PreHirUnaryOp::BitNot,
                expr,
                ..
            } => self.expr(expr, demand.through_arithmetic()),
            PreHirExpr::Binary { op, lhs, rhs, .. } if low_bits_preserving_op(*op) => {
                self.expr(lhs, demand.through_arithmetic());
                self.expr(rhs, demand.through_arithmetic());
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.expr(cond, Demand::All);
                self.expr(then_expr, demand);
                self.expr(else_expr, demand);
            }
            PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. } => self.expr(expr, Demand::All),
            PreHirExpr::Binary { lhs, rhs, .. }
            | PreHirExpr::Index {
                base: lhs,
                index: rhs,
                ..
            } => {
                self.expr(lhs, Demand::All);
                self.expr(rhs, Demand::All);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    self.expr(arg, Demand::All);
                }
            }
        }
    }

    fn assign(&mut self, lhs: &PreHirLValue, rhs: &PreHirExpr) {
        // A store writes exactly its access width: `*(uchar *)p = x` keeps
        // the low byte of `x` and nothing else.
        let demand = match lhs {
            PreHirLValue::Var(name) => {
                self.assigned.insert(name.clone());
                self.assignment_demand(name)
            }
            PreHirLValue::Deref { ptr, ty } => {
                self.expr(ptr, Demand::All);
                Demand::stored_as(ty)
            }
            PreHirLValue::Index {
                base,
                index,
                elem_ty,
            } => {
                self.expr(base, Demand::All);
                self.expr(index, Demand::All);
                Demand::stored_as(elem_ty)
            }
            PreHirLValue::FieldAccess { base, ty, .. } => {
                self.expr(base, Demand::All);
                Demand::stored_as(ty)
            }
        };
        self.expr(rhs, demand);
    }

    fn body(&mut self, body: &std::rc::Rc<Vec<PreHirStmt>>) {
        // PreHIR bodies are shared through `Rc`; one visit records every read.
        if self.visited_bodies.insert(std::rc::Rc::as_ptr(body)) {
            self.stmts(body);
        }
    }

    fn stmts(&mut self, stmts: &[PreHirStmt]) {
        for stmt in stmts {
            self.stmt(stmt);
        }
    }

    fn stmt(&mut self, stmt: &PreHirStmt) {
        match stmt {
            PreHirStmt::Assign { lhs, rhs } => self.assign(lhs, rhs),
            PreHirStmt::Expr(expr) | PreHirStmt::Return(Some(expr)) => self.expr(expr, Demand::All),
            PreHirStmt::VaStart {
                va_list,
                last_named_param,
            } => {
                self.expr(va_list, Demand::All);
                self.record(last_named_param, Demand::All);
            }
            PreHirStmt::Block(body) => self.body(body),
            PreHirStmt::While { cond, body } | PreHirStmt::DoWhile { body, cond } => {
                self.expr(cond, Demand::All);
                self.body(body);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
            } => {
                if let Some(init) = init {
                    self.stmt(init);
                }
                if let Some(cond) = cond {
                    self.expr(cond, Demand::All);
                }
                if let Some(update) = update {
                    self.stmt(update);
                }
                self.body(body);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.expr(cond, Demand::All);
                self.body(then_body);
                self.body(else_body);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
            } => {
                self.expr(expr, Demand::All);
                for case in cases {
                    self.body(&case.body);
                }
                self.body(default);
            }
            PreHirStmt::Return(None)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }

    /// Demanded bits of every name and the names assigned anywhere, or `None`
    /// when the rounds do not settle.
    fn solve(
        func: &PreHirFunction,
        home_slots: &HashMap<String, (u32, bool)>,
        narrow_widths: &HashMap<String, u32>,
    ) -> Option<SolvedDemand> {
        const MAX_ROUNDS: usize = 16;
        let globals = crate::pipeline::global_storage_names();
        let function_locals: HashSet<String> = func
            .locals
            .iter()
            .chain(func.params.iter())
            .map(|binding| binding.name.clone())
            .filter(|name| !globals.contains(name))
            .collect();
        let mut previous = HashMap::default();
        for _ in 0..MAX_ROUNDS {
            let mut round = DemandedBits {
                previous,
                current: HashMap::default(),
                home_slots,
                function_locals: &function_locals,
                narrow_widths,
                sign_extended: HashSet::default(),
                assigned: HashSet::default(),
                visited_bodies: HashSet::default(),
            };
            round.stmts(&func.body);
            for binding in func.locals.iter().chain(func.params.iter()) {
                if let Some(init) = &binding.initializer {
                    let demand = round.assignment_demand(&binding.name);
                    round.expr(init, demand);
                }
            }
            if round.current == round.previous {
                return Some(SolvedDemand {
                    demand: round.current,
                    assigned: round.assigned,
                    sign_extended: round.sign_extended,
                });
            }
            previous = round.current;
        }
        None
    }
}

/// The formal an incoming-argument spill stores: `slot = formal` or `slot =
/// (intN)formal`, the formal itself, unmodified apart from the truncation.
fn spilled_formal<'e>(rhs: &'e PreHirExpr, formals: &HashSet<&str>) -> Option<&'e str> {
    match rhs {
        PreHirExpr::Var(name) if formals.contains(name.as_str()) => Some(name),
        PreHirExpr::Cast {
            ty: NirType::Int { .. },
            expr,
        } => match expr.as_ref() {
            PreHirExpr::Var(name) if formals.contains(name.as_str()) => Some(name),
            _ => None,
        },
        _ => None,
    }
}

/// The width of each formal's home slot: a frame slot whose first write, in
/// the function's straight-line entry, is the formal itself.
///
/// That is the shape of an incoming-argument spill, the one store that
/// records the declared width (`mov [rbp-0x24], dil` for a `char`). A frame
/// slot that first receives anything else -- `(ushort)(param + 1)`, another
/// value, a value after a branch -- is an ordinary local and says nothing
/// about the formal's declaration.
fn formal_home_slot_widths(
    func: &PreHirFunction,
    home_slots: &HashMap<String, (u32, bool)>,
) -> HashMap<String, u32> {
    let formals: HashSet<&str> = func
        .params
        .iter()
        .map(|binding| binding.name.as_str())
        .collect();
    let mut widths = HashMap::<String, u32>::default();
    let mut written = HashSet::<String>::default();
    let mut spill = |slot: &str, rhs: &PreHirExpr, written: &mut HashSet<String>| {
        if !written.insert(slot.to_owned()) {
            return;
        }
        if let (Some(&(bits, _)), Some(formal)) =
            (home_slots.get(slot), spilled_formal(rhs, &formals))
        {
            // Two homes for one formal (a reload, a copy) must agree.
            let width = widths.entry(formal.to_owned()).or_insert(bits);
            if *width != bits {
                *width = 0;
            }
        }
    };
    for binding in &func.locals {
        if let Some(init) = &binding.initializer {
            spill(&binding.name, init, &mut written);
        }
    }
    // The entry: leading statements up to the first control flow, looking
    // through a leading block the way O0 output often wraps its body.
    let mut entry: &[PreHirStmt] = &func.body;
    while let [PreHirStmt::Block(inner), ..] = entry {
        entry = inner;
    }
    for stmt in entry {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
            } => spill(name, rhs, &mut written),
            PreHirStmt::Assign { .. } | PreHirStmt::Expr(_) => {}
            _ => break,
        }
    }
    widths.retain(|_, width| *width != 0);
    widths
}

/// The home slots of each formal (see [`formal_home_slot_widths`]), by name.
fn formal_home_slot_names(
    func: &PreHirFunction,
    home_slots: &HashMap<String, (u32, bool)>,
) -> HashMap<String, Vec<String>> {
    let formals: HashSet<&str> = func
        .params
        .iter()
        .map(|binding| binding.name.as_str())
        .collect();
    let mut slots = HashMap::<String, Vec<String>>::default();
    let mut written = HashSet::<String>::default();
    let mut note = |slot: &str, rhs: &PreHirExpr| {
        if written.insert(slot.to_owned())
            && home_slots.contains_key(slot)
            && let Some(formal) = spilled_formal(rhs, &formals)
        {
            slots
                .entry(formal.to_owned())
                .or_default()
                .push(slot.to_owned());
        }
    };
    for binding in &func.locals {
        if let Some(init) = &binding.initializer {
            note(&binding.name, init);
        }
    }
    let mut entry: &[PreHirStmt] = &func.body;
    while let [PreHirStmt::Block(inner), ..] = entry {
        entry = inner;
    }
    for stmt in entry {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
            } => note(name, rhs),
            PreHirStmt::Assign { .. } | PreHirStmt::Expr(_) => {}
            _ => break,
        }
    }
    slots
}

/// Narrow an integer formal to the width of the frame slot it is kept in.
///
/// A formal arrives in a register wider than its C type: a `char` argument
/// occupies the low byte of a 32/64-bit register, and the ABI leaves the bits
/// above the declared width unspecified. Where the compiler gives the formal
/// a home in the frame (every formal at `-O0`), its entry spill stores
/// exactly the declared width -- `mov [rbp-0x24], dil` for a `char`, `mov
/// [rbp-0x14], edi` for an `int` -- so the home slot's width is the formal's
/// declared width. The register width is not: the formal was declared
/// `uint param_2` and read as `(uchar)param_2` at every use.
///
/// Truncating reads alone are not that evidence. An `int c` stored as a
/// byte (`*p = c`) and a `char c` stored as a byte are the same machine
/// code, and a 64-bit CRC accumulator that only ever reads its low 32 bits is
/// still declared 64-bit. Narrowing on uses alone was measured to retype
/// more correctly-declared `int`/`long` formals than it fixed. Nor is a
/// narrow frame slot that receives a value derived from the formal: only the
/// spill (`formal_home_slot_widths`) is.
///
/// And the narrower declaration must read the same bits every use already
/// reads. A whole-function demanded-bits analysis checks that: a consumer
/// demands only the low N bits through an explicit integer cast to N, an
/// N-bit store, or an assignment into an N-bit frame slot; the demand flows
/// back through `+ - & | ^`, negation, complement, a select's arms and
/// assignments into the function's own locals; every other consumer -- a
/// compare, a multiply, a shift, a call argument, an address, a return, a
/// write to a global -- demands every bit. A formal never assigned, whose
/// widest demand is N < its width and whose home slot is N bits wide, is
/// declared N bits wide, with the signedness its N-bit casts read it with --
/// unless those casts disagree (`(char)x < 0` beside `(uchar)x % 128`: one
/// of them would turn into a no-op that changes the operation it feeds), or
/// N is 32 and the formal feeds arithmetic:
/// a `char`/`short` operand of `+ - & | ^` is promoted to `int`, where those
/// cannot overflow, but an `int` is not, and the machine's wider operation
/// wrapped.
pub(super) fn narrow_integer_params_from_truncating_reads(func: &mut PreHirFunction) -> bool {
    let home_slots: HashMap<String, (u32, bool)> = func
        .locals
        .iter()
        .filter(|binding| {
            matches!(
                binding.origin,
                Some(NirBindingOrigin::StackOffset(_) | NirBindingOrigin::HomeSlot(_))
            )
        })
        .filter_map(|binding| match binding.ty {
            NirType::Int { bits, signed } => Some((binding.name.clone(), (bits, signed))),
            _ => None,
        })
        .collect();
    let homes = formal_home_slot_widths(func, &home_slots);
    let narrow_widths: HashMap<String, u32> = homes
        .iter()
        .map(|(name, &bits)| (name.clone(), bits))
        .chain(
            home_slots
                .iter()
                .map(|(name, &(bits, _))| (name.clone(), bits)),
        )
        .collect();
    if homes.is_empty() {
        return false;
    }
    let Some(SolvedDemand {
        demand,
        assigned,
        sign_extended,
    }) = DemandedBits::solve(func, &home_slots, &narrow_widths)
    else {
        return false;
    };
    // The home slots each formal is spilled to, for the sign-extension check.
    let slots_of = formal_home_slot_names(func, &home_slots);

    let mut changed = false;
    for binding in &mut func.params {
        if binding.surface_type_name.is_some()
            || !matches!(binding.origin, Some(NirBindingOrigin::ParamIndex(_)))
            || assigned.contains(&binding.name)
        {
            continue;
        }
        let NirType::Int { bits, .. } = binding.ty else {
            continue;
        };
        let Some(&home_bits) = homes.get(&binding.name) else {
            continue;
        };
        let Some(Demand::Low {
            bits: read_bits,
            sign,
            arithmetic,
        }) = demand.get(&binding.name).copied()
        else {
            continue;
        };
        let sign_extended_somewhere = sign_extended.contains(&binding.name)
            || slots_of
                .get(&binding.name)
                .is_some_and(|slots| slots.iter().any(|slot| sign_extended.contains(slot)));
        let read_signed = match sign {
            Sign::Signed => true,
            // A sign-extending read next to unsigned or unspecified narrow
            // views: the value is used as both, so one declaration would
            // silently change the other reads.
            Sign::Unsigned | Sign::Any if sign_extended_somewhere => continue,
            Sign::Unsigned | Sign::Any => false,
            Sign::Mixed => continue,
        };
        // A `char`/`short` operand of `+ - & | ^` is promoted to `int`, where
        // those cannot overflow. A 32-bit one is not promoted: narrowed from
        // a 64-bit register into arithmetic, `int` could overflow where the
        // machine's 64-bit operation wrapped, so that case is declined.
        let promotes_safely = !arithmetic || read_bits < 32;
        if read_bits == home_bits
            && read_bits < bits
            && matches!(read_bits, 8 | 16 | 32)
            && promotes_safely
        {
            binding.ty = NirType::Int {
                bits: read_bits,
                signed: read_signed,
            };
            changed = true;
        }
    }
    changed
}

fn const_fits_width(val: i64, bits: u32) -> bool {
    if bits >= 64 {
        return true;
    }
    let min_signed = -(1_i128 << (bits - 1));
    let max_unsigned = (1_i128 << bits) - 1;
    let v = i128::from(val);
    v >= min_signed && v <= max_unsigned
}

fn def_int_type_for_widening(
    expr: &PreHirExpr,
    target_bits: u32,
    known_binding_types: &HashMap<String, NirType>,
) -> Option<(u32, bool)> {
    match expr {
        PreHirExpr::Const(val, NirType::Int { bits, signed }) => {
            (!const_fits_width(*val, target_bits)).then_some((*bits, *signed))
        }
        // A bare variable copy (`flag = carrier`) may intentionally slice the low lane
        // of a wider multi-definition register carrier; do not widen from `Var` alone.
        PreHirExpr::Var(_) => None,
        other => match return_expr_type(other, known_binding_types) {
            Some(NirType::Int { bits, signed }) => Some((bits, signed)),
            _ => None,
        },
    }
}

fn collect_wider_temp_defs_stmts(
    stmts: &[PreHirStmt],
    known_binding_types: &HashMap<String, NirType>,
    widened: &mut HashMap<String, (u32, bool)>,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
            } => {
                if let Some(NirType::Int { bits: cur_bits, .. }) = known_binding_types.get(name)
                    && let Some((rhs_bits, rhs_signed)) =
                        def_int_type_for_widening(rhs, *cur_bits, known_binding_types)
                    && rhs_bits > *cur_bits
                    && rhs_bits <= 64
                {
                    widened
                        .entry(name.clone())
                        .and_modify(|(max_bits, signed)| {
                            if rhs_bits > *max_bits {
                                *max_bits = rhs_bits;
                                *signed = rhs_signed;
                            } else if rhs_bits == *max_bits {
                                *signed |= rhs_signed;
                            }
                        })
                        .or_insert((rhs_bits, rhs_signed));
                }
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => {
                collect_wider_temp_defs_stmts(body, known_binding_types, widened);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_wider_temp_defs_stmts(then_body, known_binding_types, widened);
                collect_wider_temp_defs_stmts(else_body, known_binding_types, widened);
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    collect_wider_temp_defs_stmts(
                        std::slice::from_ref(init.as_ref()),
                        known_binding_types,
                        widened,
                    );
                }
                if let Some(update) = update {
                    collect_wider_temp_defs_stmts(
                        std::slice::from_ref(update.as_ref()),
                        known_binding_types,
                        widened,
                    );
                }
                collect_wider_temp_defs_stmts(body, known_binding_types, widened);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_wider_temp_defs_stmts(&case.body, known_binding_types, widened);
                }
                collect_wider_temp_defs_stmts(default, known_binding_types, widened);
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_)
            | PreHirStmt::Return(_)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

/// Widen register-backed temp locals that receive an integer definition wider
/// than their declared width (for example when a carrier holds a byte boolean
/// early and later receives a 32-bit subtraction result).
pub(super) fn widen_integer_temps_from_wider_defs(func: &mut PreHirFunction) -> bool {
    let known_binding_types = collect_known_binding_types(func);
    let mut widened: HashMap<String, (u32, bool)> = HashMap::default();
    collect_wider_temp_defs_stmts(&func.body, &known_binding_types, &mut widened);

    let mut changed = false;
    for binding in &mut func.locals {
        if binding.surface_type_name.is_some()
            || !matches!(
                binding.origin,
                Some(NirBindingOrigin::Temp | NirBindingOrigin::TempPreserved)
            )
        {
            continue;
        }
        let NirType::Int {
            bits: cur_bits,
            signed: cur_signed,
        } = binding.ty
        else {
            continue;
        };
        let mut best = widened.get(&binding.name).copied();
        if let Some(init) = binding.initializer.as_ref()
            && let Some((rhs_bits, rhs_signed)) =
                def_int_type_for_widening(init, cur_bits, &known_binding_types)
            && rhs_bits > cur_bits
            && rhs_bits <= 64
        {
            best = Some(match best {
                Some((b, s)) if b > rhs_bits => (b, s),
                Some((b, s)) if b == rhs_bits => (b, s || rhs_signed),
                _ => (rhs_bits, rhs_signed),
            });
        }
        if let Some((max_bits, saw_signed)) = best
            && max_bits > cur_bits
        {
            binding.ty = NirType::Int {
                bits: max_bits,
                signed: cur_signed || saw_signed,
            };
            changed = true;
        }
    }
    changed
}
