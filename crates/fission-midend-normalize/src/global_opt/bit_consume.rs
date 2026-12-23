use crate::HashMap;
use crate::analysis::defuse::collect_address_taken_locals;
use crate::prelude::*;
use fission_midend_prehir::util::expr_type;

/// Bit-level consumed-mask backward propagation pass.
///
/// This is the HIR-level analog of Ghidra's `ActionDeadCode` + `ActionNonzeroMask`.
///
/// ## Algorithm
///
/// 1. **Seed**: All variable reads that are not subject to mask narrowing are seeded
///    with a fully-consumed mask (all bits).  Reads inside comparisons, call arguments,
///    return values, and memory stores are treated as fully consuming.
///
/// 2. **Backward propagation** (worklist): For single-defined variables, propagate the
///    consumed mask backward through the defining expression using operator-specific
///    bit-mask transfer functions:
///    - `x = y & C`    → consumed[y] |= consumed[x] & C
///    - `x = y >> n`   → consumed[y] |= consumed[x] << n
///    - `x = y << n`   → consumed[y] |= consumed[x] >> n
///    - `x = (TN)y`    (narrow cast) → consumed[y] |= consumed[x] & narrow_mask(N)
///    - `x = y | z`    → consumed[y] |= consumed[x], consumed[z] |= consumed[x]
///    - `x = y + z`    → consumed[y] |= consumed[x] (conservative)
///    - `x = y`        → consumed[y] |= consumed[x]
///
/// 3. **Simplification**:
///    - `x = y | C` where `consumed[x] & C == 0` → `x = y`  (dead OR bits)
///    - `x = y | C` where `consumed[x] & C == consumed[x]` and `consumed[y] == 0`
///      → `x = C` (y bits dead, constant wins)
///    - `x = y & C` where `consumed[x] == 0` → assignment dead (handled by dead-assign)
///    - `x = ZEXT(y)` where `consumed[x] ≤ narrow_mask(y)` → `x = y` (ZEXT redundant)
///
/// ## Limitations
///
/// Variables with multiple definitions are treated conservatively (fully consumed).
/// Loop-carried variables are also treated conservatively.
pub fn apply_bit_consume_dead_code_pass(func: &mut PreHirFunction) -> bool {
    // --- Phase 1: collect definitions and multi-def variables ---
    let mut def_map: HashMap<String, PreHirExpr> = HashMap::default();
    let mut multi_def: crate::HashSet<String> = crate::HashSet::default();
    collect_definitions(&func.body, &mut def_map, &mut multi_def);
    for param in &func.params {
        multi_def.insert(param.name.clone());
    }
    for local in &func.locals {
        if local.initializer.is_some() {
            multi_def.insert(local.name.clone());
        }
    }
    multi_def.extend(collect_address_taken_locals(&func.body));
    let init_stmts: Vec<PreHirStmt> = func
        .locals
        .iter()
        .filter_map(|local| {
            local
                .initializer
                .clone()
                .map(|expr| PreHirStmt::Expr(expr, Default::default()))
        })
        .collect();
    if !init_stmts.is_empty() {
        multi_def.extend(collect_address_taken_locals(&init_stmts));
    }

    // --- Phase 2: build initial consumed seeds from all use sites ---
    let mut consumed: HashMap<String, u64> = HashMap::default();
    collect_consumed_seeds(&func.body, &mut consumed, &def_map, &multi_def);

    // --- Phase 3: backward propagation worklist ---
    // Each iteration propagates consumed masks backward through def_map entries.
    // We iterate until convergence (no change in any consumed mask).
    let mut changed_masks = true;
    let mut iters = 0;
    while changed_masks && iters < 32 {
        changed_masks = false;
        iters += 1;
        for (var, expr) in &def_map {
            if multi_def.contains(var) {
                continue;
            }
            let out_consume = consumed.get(var).copied().unwrap_or(0);
            if out_consume == 0 {
                continue;
            }
            let propagations = backward_propagate(expr, out_consume);
            for (src_var, mask) in propagations {
                let entry = consumed.entry(src_var).or_insert(0);
                let old = *entry;
                *entry |= mask;
                if *entry != old {
                    changed_masks = true;
                }
            }
        }
    }

    // --- Phase 4: simplify the body ---
    let type_map = func
        .params
        .iter()
        .chain(func.locals.iter())
        .map(|binding| (binding.name.clone(), binding.ty.clone()))
        .collect();
    let mut any_changed = false;
    simplify_stmts(
        &mut func.body,
        &consumed,
        &multi_def,
        &type_map,
        &mut any_changed,
    );
    any_changed
}

// ── Phase 1: definition collection ───────────────────────────────────────────

fn collect_definitions(
    stmts: &[PreHirStmt],
    def_map: &mut HashMap<String, PreHirExpr>,
    multi_def: &mut crate::HashSet<String>,
) {
    for stmt in stmts {
        collect_def_stmt(stmt, def_map, multi_def);
    }
}

fn collect_def_stmt(
    stmt: &PreHirStmt,
    def_map: &mut HashMap<String, PreHirExpr>,
    multi_def: &mut crate::HashSet<String>,
) {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } => {
            if def_map.contains_key(name.as_str()) {
                multi_def.insert(name.clone());
            } else {
                def_map.insert(name.clone(), rhs.clone());
            }
        }
        PreHirStmt::Assign { lhs, .. } => {
            let mut root = match lhs {
                PreHirLValue::FieldAccess { base, .. } | PreHirLValue::Index { base, .. } => {
                    Some(base.as_ref())
                }
                PreHirLValue::Var(_) | PreHirLValue::Deref { .. } => None,
            };
            while let Some(expr) = root {
                match expr {
                    PreHirExpr::Var(name) => {
                        multi_def.insert(name.clone());
                        break;
                    }
                    PreHirExpr::FieldAccess { base, .. } | PreHirExpr::Index { base, .. } => {
                        root = Some(base.as_ref());
                    }
                    _ => break,
                }
            }
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => {
            collect_definitions(body, def_map, multi_def);
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            if let Some(i) = init {
                collect_def_stmt(i, def_map, multi_def);
            }
            if let Some(u) = update {
                collect_def_stmt(u, def_map, multi_def);
            }
            collect_definitions(body, def_map, multi_def);
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            collect_definitions(then_body, def_map, multi_def);
            collect_definitions(else_body, def_map, multi_def);
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                collect_definitions(&case.body, def_map, multi_def);
            }
            collect_definitions(default, def_map, multi_def);
        }
        _ => {}
    }
}

fn low_bits_through_highest(mask: u64) -> u64 {
    if mask == 0 {
        0
    } else {
        u64::MAX >> mask.leading_zeros()
    }
}

// ── Phase 2: seed consumed masks from use sites ───────────────────────────────

fn collect_consumed_seeds(
    stmts: &[PreHirStmt],
    consumed: &mut HashMap<String, u64>,
    def_map: &HashMap<String, PreHirExpr>,
    multi_def: &crate::HashSet<String>,
) {
    for stmt in stmts {
        seed_stmt(stmt, consumed, def_map, multi_def);
    }
}

fn seed_stmt(
    stmt: &PreHirStmt,
    consumed: &mut HashMap<String, u64>,
    def_map: &HashMap<String, PreHirExpr>,
    multi_def: &crate::HashSet<String>,
) {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } => {
            // The RHS seeds the consumed mask for variables it reads.
            // This is the forward-seed pass: we look at how `rhs` reads variables.
            seed_expr_uses(rhs, consumed, true /*can_narrow*/);
        }
        PreHirStmt::Assign { lhs, rhs, .. } => {
            // Memory write: all operands fully consumed.
            seed_lvalue_fully(lhs, consumed);
            seed_expr_fully(rhs, consumed);
        }
        PreHirStmt::Expr(expr, _) => seed_expr_fully(expr, consumed),
        PreHirStmt::Return(Some(expr), _) => seed_expr_fully(expr, consumed),
        PreHirStmt::Return(None, _) => {}
        PreHirStmt::Break | PreHirStmt::Continue | PreHirStmt::Label(_) | PreHirStmt::Goto(_) => {}
        PreHirStmt::VaStart { va_list, .. } => seed_expr_fully(va_list, consumed),
        PreHirStmt::Block(body) => {
            collect_consumed_seeds(body, consumed, def_map, multi_def);
        }
        PreHirStmt::While { cond, body, .. } => {
            seed_expr_fully(cond, consumed);
            collect_consumed_seeds(body, consumed, def_map, multi_def);
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            collect_consumed_seeds(body, consumed, def_map, multi_def);
            seed_expr_fully(cond, consumed);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                seed_stmt(i, consumed, def_map, multi_def);
            }
            if let Some(c) = cond {
                seed_expr_fully(c, consumed);
            }
            if let Some(u) = update {
                seed_stmt(u, consumed, def_map, multi_def);
            }
            collect_consumed_seeds(body, consumed, def_map, multi_def);
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            seed_expr_fully(cond, consumed);
            collect_consumed_seeds(then_body, consumed, def_map, multi_def);
            collect_consumed_seeds(else_body, consumed, def_map, multi_def);
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            seed_expr_fully(expr, consumed);
            for case in cases {
                collect_consumed_seeds(&case.body, consumed, def_map, multi_def);
            }
            collect_consumed_seeds(default, consumed, def_map, multi_def);
        }
    }
}

/// Seed variables in `expr` as their bits in context determine.
/// `can_narrow = true` means we track the operator-level narrowing (AND/cast).
fn seed_expr_uses(expr: &PreHirExpr, consumed: &mut HashMap<String, u64>, can_narrow: bool) {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs,
            rhs,
            ..
        } if can_narrow => {
            // `_ = lhs & const_mask`: only those bits of lhs are initially consumed.
            if let PreHirExpr::Const(mask, _) = rhs.as_ref() {
                seed_expr_with_mask(lhs, *mask as u64, consumed);
                // mask itself is a constant, no variable
                return;
            }
            if let PreHirExpr::Const(mask, _) = lhs.as_ref() {
                seed_expr_with_mask(rhs, *mask as u64, consumed);
                return;
            }
            // Non-const AND: treat fully
            seed_expr_fully(lhs, consumed);
            seed_expr_fully(rhs, consumed);
        }
        PreHirExpr::Cast { ty, expr: inner } if can_narrow => {
            // Narrow cast: only narrow bits of inner are consumed initially.
            let narrow_mask = type_bitmask(ty);
            seed_expr_with_mask(inner, narrow_mask, consumed);
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs,
            rhs: shift,
            ..
        } if can_narrow => {
            // `_ = lhs >> n`: not narrowing – treat lhs fully, shift fully.
            seed_expr_fully(lhs, consumed);
            seed_expr_fully(shift, consumed);
        }
        // Everything else: fully consumed.
        _ => seed_expr_fully(expr, consumed),
    }
}

fn seed_expr_with_mask(expr: &PreHirExpr, mask: u64, consumed: &mut HashMap<String, u64>) {
    match expr {
        PreHirExpr::Var(name) => {
            let entry = consumed.entry(name.clone()).or_insert(0);
            *entry |= mask;
        }
        // Non-variable: seed children fully (conservative).
        _ => seed_expr_fully(expr, consumed),
    }
}

fn seed_expr_fully(expr: &PreHirExpr, consumed: &mut HashMap<String, u64>) {
    match expr {
        PreHirExpr::Var(name) => {
            *consumed.entry(name.clone()).or_insert(0) = u64::MAX;
        }
        PreHirExpr::Const(_, _) => {}
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => seed_expr_fully(inner, consumed),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            seed_expr_fully(lhs, consumed);
            seed_expr_fully(rhs, consumed);
        }
        PreHirExpr::Call { args, .. } => {
            for a in args {
                seed_expr_fully(a, consumed);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            seed_expr_fully(base, consumed);
            seed_expr_fully(index, consumed);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            seed_expr_fully(cond, consumed);
            seed_expr_fully(then_expr, consumed);
            seed_expr_fully(else_expr, consumed);
        }
        PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => {}
    }
}

fn seed_lvalue_fully(lhs: &PreHirLValue, consumed: &mut HashMap<String, u64>) {
    match lhs {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, .. } => seed_expr_fully(ptr, consumed),
        PreHirLValue::Index { base, index, .. } => {
            seed_expr_fully(base, consumed);
            seed_expr_fully(index, consumed);
        }
        PreHirLValue::FieldAccess { base, .. } => seed_expr_fully(base, consumed),
    }
}

// ── Phase 3: backward propagation ────────────────────────────────────────────

/// Given a definition `x = expr` and `out_consume` = consumed mask of `x`,
/// compute additional consumed contributions for variables appearing in `expr`.
fn backward_propagate(expr: &PreHirExpr, out_consume: u64) -> Vec<(String, u64)> {
    let mut result = Vec::new();
    backward_propagate_inner(expr, out_consume, &mut result);
    result
}

fn backward_propagate_inner(expr: &PreHirExpr, out_consume: u64, result: &mut Vec<(String, u64)>) {
    match expr {
        // x = y        → consumed[y] |= consumed[x]
        PreHirExpr::Var(name) => {
            result.push((name.clone(), out_consume));
        }

        // x = y & C    → consumed[y] |= consumed[x] & C
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs,
            rhs,
            ..
        } => {
            if let PreHirExpr::Const(mask, _) = rhs.as_ref() {
                backward_propagate_inner(lhs, out_consume & (*mask as u64), result);
                // mask is a constant, no variable contribution
            } else if let PreHirExpr::Const(mask, _) = lhs.as_ref() {
                backward_propagate_inner(rhs, out_consume & (*mask as u64), result);
            } else {
                // Non-const AND: conservative
                backward_propagate_inner(lhs, out_consume, result);
                backward_propagate_inner(rhs, out_consume, result);
            }
        }

        // x = y | z   → consumed[y] |= consumed[x], consumed[z] |= consumed[x]
        // Special: x = y | C → consumed[y] |= consumed[x] & ~C (those bits not covered by C)
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs,
            rhs,
            ..
        } => {
            if let PreHirExpr::Const(c, _) = rhs.as_ref() {
                // Bits covered by constant: variable contributes if constant didn't already cover
                let var_mask = out_consume & !(*c as u64);
                backward_propagate_inner(lhs, var_mask, result);
            } else if let PreHirExpr::Const(c, _) = lhs.as_ref() {
                let var_mask = out_consume & !(*c as u64);
                backward_propagate_inner(rhs, var_mask, result);
            } else {
                backward_propagate_inner(lhs, out_consume, result);
                backward_propagate_inner(rhs, out_consume, result);
            }
        }

        // x = y ^ z   → consumed[y] |= consumed[x], consumed[z] |= consumed[x]
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Xor,
            lhs,
            rhs,
            ..
        } => {
            backward_propagate_inner(lhs, out_consume, result);
            backward_propagate_inner(rhs, out_consume, result);
        }

        // x = y << n (const) → consumed[y] |= consumed[x] >> n
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs,
            rhs: shift,
            ..
        } => {
            if let PreHirExpr::Const(n, _) = shift.as_ref() {
                let n = (*n).clamp(0, 63) as u32;
                let src_mask = out_consume >> n;
                if src_mask != 0 {
                    backward_propagate_inner(lhs, src_mask, result);
                }
            } else {
                // Variable shift: conservative
                let full = if out_consume == 0 { 0 } else { u64::MAX };
                backward_propagate_inner(lhs, full, result);
                backward_propagate_inner(shift, full, result);
            }
        }

        // x = y >> n (const, logical) → consumed[y] |= consumed[x] << n
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs,
            rhs: shift,
            ..
        } => {
            if let PreHirExpr::Const(n, _) = shift.as_ref() {
                let n = (*n).clamp(0, 63) as u32;
                let src_mask = out_consume << n;
                backward_propagate_inner(lhs, src_mask, result);
            } else {
                let full = if out_consume == 0 { 0 } else { u64::MAX };
                backward_propagate_inner(lhs, full, result);
                backward_propagate_inner(shift, full, result);
            }
        }

        // x = y >>s n (const, arithmetic) → same as logical for consumed-mask purposes
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs,
            rhs: shift,
            ..
        } => {
            if let PreHirExpr::Const(n, _) = shift.as_ref() {
                let n = (*n).clamp(0, 63) as u32;
                // Arithmetic shift: sign-bit may replicate; treat upper bits as consumed too
                // `n == 0` replicates nothing; `64 - n` would be a shift by 64.
                let src_mask = (out_consume << n)
                    | (if n != 0 && out_consume >> 63 != 0 {
                        u64::MAX << (64 - n)
                    } else {
                        0
                    });
                backward_propagate_inner(lhs, src_mask, result);
            } else {
                let full = if out_consume == 0 { 0 } else { u64::MAX };
                backward_propagate_inner(lhs, full, result);
                backward_propagate_inner(shift, full, result);
            }
        }

        // x = (NarrowType)y → consumed[y] |= consumed[x] & narrow_mask
        PreHirExpr::Cast { ty, expr: inner } => {
            let narrow_mask = type_bitmask(ty);
            let src_mask = out_consume & narrow_mask;
            backward_propagate_inner(inner, src_mask, result);
        }

        // x = ~y -> bit-local; x = -y -> borrows/carries from 0..=highest_bit;
        // x = !y -> depends on whether any bit of y is non-zero.
        PreHirExpr::Unary {
            op: PreHirUnaryOp::BitNot,
            expr: inner,
            ..
        } => {
            backward_propagate_inner(inner, out_consume, result);
        }
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Neg,
            expr: inner,
            ..
        } => {
            backward_propagate_inner(inner, low_bits_through_highest(out_consume), result);
        }
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: inner,
            ..
        } => {
            let need = if out_consume == 0 { 0 } else { u64::MAX };
            backward_propagate_inner(inner, need, result);
        }
        PreHirExpr::FieldAccess { base, .. } => {
            backward_propagate_inner(base, out_consume, result);
        }

        // x = y + z / y - z / y * z -> bit k depends on all low bits 0..=k via carry/borrow.
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add | PreHirBinaryOp::Sub | PreHirBinaryOp::Mul,
            lhs,
            rhs,
            ..
        } => {
            let need = low_bits_through_highest(out_consume);
            backward_propagate_inner(lhs, need, result);
            backward_propagate_inner(rhs, need, result);
        }

        // Comparisons, div, mod: treat all inputs as fully consumed
        PreHirExpr::Binary { lhs, rhs, .. } => {
            let full = if out_consume == 0 { 0 } else { u64::MAX };
            backward_propagate_inner(lhs, full, result);
            backward_propagate_inner(rhs, full, result);
        }

        PreHirExpr::Load { ptr, .. } => {
            if out_consume != 0 {
                backward_propagate_inner(ptr, u64::MAX, result);
            }
        }
        PreHirExpr::PtrOffset { base, .. } => {
            if out_consume != 0 {
                backward_propagate_inner(base, u64::MAX, result);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            if out_consume != 0 {
                backward_propagate_inner(base, u64::MAX, result);
                backward_propagate_inner(index, u64::MAX, result);
            }
        }
        PreHirExpr::Call { args, .. } => {
            if out_consume != 0 {
                for arg in args {
                    backward_propagate_inner(arg, u64::MAX, result);
                }
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            if out_consume != 0 {
                backward_propagate_inner(cond, u64::MAX, result);
                backward_propagate_inner(then_expr, out_consume, result);
                backward_propagate_inner(else_expr, out_consume, result);
            }
        }
        PreHirExpr::AggregateCopy { src, .. } => {
            if out_consume != 0 {
                backward_propagate_inner(src, out_consume, result);
            }
        }
        PreHirExpr::Const(_, _)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => {}
    }
}

// ── Phase 4: simplification ───────────────────────────────────────────────────

fn simplify_stmts(
    stmts: &mut Vec<PreHirStmt>,
    consumed: &HashMap<String, u64>,
    multi_def: &crate::HashSet<String>,
    type_map: &HashMap<String, NirType>,
    any_changed: &mut bool,
) {
    for stmt in stmts.iter_mut() {
        simplify_stmt(stmt, consumed, multi_def, type_map, any_changed);
    }
}

fn simplify_stmt(
    stmt: &mut PreHirStmt,
    consumed: &HashMap<String, u64>,
    multi_def: &crate::HashSet<String>,
    type_map: &HashMap<String, NirType>,
    any_changed: &mut bool,
) {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } => {
            // Only simplify single-defined, non-multi-def variables.
            if multi_def.contains(name.as_str()) {
                simplify_expr(rhs, consumed, any_changed);
                return;
            }
            let out_consume = consumed.get(name.as_str()).copied().unwrap_or(0);
            simplify_assign_rhs(rhs, out_consume, consumed, type_map, any_changed);
        }
        PreHirStmt::Assign { lhs, rhs, .. } => {
            simplify_lvalue(lhs, consumed, any_changed);
            simplify_expr(rhs, consumed, any_changed);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            simplify_expr(expr, consumed, any_changed);
        }
        PreHirStmt::VaStart { va_list, .. } => simplify_expr(va_list, consumed, any_changed),
        PreHirStmt::Block(body) => {
            simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                consumed,
                multi_def,
                type_map,
                any_changed,
            );
        }
        PreHirStmt::While { cond, body, .. } => {
            simplify_expr(cond, consumed, any_changed);
            simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                consumed,
                multi_def,
                type_map,
                any_changed,
            );
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                consumed,
                multi_def,
                type_map,
                any_changed,
            );
            simplify_expr(cond, consumed, any_changed);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                simplify_stmt(i, consumed, multi_def, type_map, any_changed);
            }
            if let Some(c) = cond {
                simplify_expr(c, consumed, any_changed);
            }
            if let Some(u) = update {
                simplify_stmt(u, consumed, multi_def, type_map, any_changed);
            }
            simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                consumed,
                multi_def,
                type_map,
                any_changed,
            );
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            simplify_expr(cond, consumed, any_changed);
            simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                consumed,
                multi_def,
                type_map,
                any_changed,
            );
            simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                consumed,
                multi_def,
                type_map,
                any_changed,
            );
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            simplify_expr(expr, consumed, any_changed);
            for case in cases.iter_mut() {
                simplify_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    consumed,
                    multi_def,
                    type_map,
                    any_changed,
                );
            }
            simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                consumed,
                multi_def,
                type_map,
                any_changed,
            );
        }
        _ => {}
    }
}

/// Simplify the RHS of `name = rhs` given the consumed mask of `name`.
fn simplify_assign_rhs(
    rhs: &mut PreHirExpr,
    out_consume: u64,
    consumed: &HashMap<String, u64>,
    type_map: &HashMap<String, NirType>,
    any_changed: &mut bool,
) {
    // Rule 1: `x = y | C` where no consumed bit overlaps with C → `x = y`
    // This removes dead OR-with-constant branches.
    if let PreHirExpr::Binary {
        op: PreHirBinaryOp::Or,
        lhs,
        rhs: rhs_inner,
        ty,
    } = rhs
    {
        if let PreHirExpr::Const(c, _) = rhs_inner.as_ref() {
            let dead_bits = *c as u64 & !out_consume;
            if dead_bits == *c as u64 && *c != 0 {
                // All bits of C are never consumed → strip the OR
                let inner = *lhs.clone();
                *rhs = inner;
                *any_changed = true;
                // Recurse into the new simpler expr
                simplify_expr(rhs, consumed, any_changed);
                return;
            }
        }
        if let PreHirExpr::Const(c, _) = lhs.as_ref() {
            let dead_bits = *c as u64 & !out_consume;
            if dead_bits == *c as u64 && *c != 0 {
                let inner = *rhs_inner.clone();
                *rhs = inner;
                *any_changed = true;
                simplify_expr(rhs, consumed, any_changed);
                return;
            }
        }
    }

    // Rule 2: `x = y & C` where C covers more than consumed[x] AND the inner
    //  type of y is already narrow enough → we can replace with cast.
    // (Safe but conservative; subvar_flow handles the full case.)

    // Rule 3: a widening cast is redundant when consumers only need bits that
    // already exist in the source. A narrowing cast always changes the value.
    if let PreHirExpr::Cast { ty, expr: inner } = rhs {
        let source_ty = expr_type_with_bindings(inner, type_map);
        let same_signedness = match (&*ty, &source_ty) {
            (NirType::Int { signed: t_s, .. }, NirType::Int { signed: s_s, .. }) => t_s == s_s,
            _ => true,
        };
        // The consumed mask stops at bit 63, so past that only an identity
        // cast is known to be redundant. A widening one also has to stay
        // where later copy propagation can see it: `x = rax` becomes `x = -1`,
        // which in a 128-bit `x` is all ones.
        let can_remove = same_signedness
            && type_width(ty).zip(type_width(&source_ty)).is_some_and(
                |(target_bits, source_bits)| {
                    target_bits >= source_bits
                        && (target_bits <= u64::BITS || target_bits == source_bits)
                },
            );
        let source_mask = type_bitmask(&source_ty);
        if can_remove && source_mask != 0 && (out_consume & !source_mask) == 0 {
            // Consumer only needs bits within inner's natural width → remove cast
            let new_expr = *inner.clone();
            *rhs = new_expr;
            *any_changed = true;
            simplify_expr(rhs, consumed, any_changed);
            return;
        }
    }

    // Default: recurse into the RHS children.
    simplify_expr(rhs, consumed, any_changed);
}

fn simplify_expr(expr: &mut PreHirExpr, consumed: &HashMap<String, u64>, any_changed: &mut bool) {
    match expr {
        PreHirExpr::Binary { lhs, rhs, .. } => {
            simplify_expr(lhs, consumed, any_changed);
            simplify_expr(rhs, consumed, any_changed);
        }
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            simplify_expr(inner, consumed, any_changed);
        }
        PreHirExpr::Load { ptr, .. } | PreHirExpr::PtrOffset { base: ptr, .. } => {
            simplify_expr(ptr, consumed, any_changed);
        }
        PreHirExpr::Call { args, .. } => {
            for a in args.iter_mut() {
                simplify_expr(a, consumed, any_changed);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            simplify_expr(base, consumed, any_changed);
            simplify_expr(index, consumed, any_changed);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            simplify_expr(cond, consumed, any_changed);
            simplify_expr(then_expr, consumed, any_changed);
            simplify_expr(else_expr, consumed, any_changed);
        }
        PreHirExpr::AggregateCopy { src, .. } => simplify_expr(src, consumed, any_changed),
        _ => {}
    }
}

fn simplify_lvalue(
    lhs: &mut PreHirLValue,
    consumed: &HashMap<String, u64>,
    any_changed: &mut bool,
) {
    match lhs {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, .. } => simplify_expr(ptr, consumed, any_changed),
        PreHirLValue::Index { base, index, .. } => {
            simplify_expr(base, consumed, any_changed);
            simplify_expr(index, consumed, any_changed);
        }
        PreHirLValue::FieldAccess { base, .. } => simplify_expr(base, consumed, any_changed),
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Return the bitmask for bits that are valid in `ty`.
/// Returns `u64::MAX` for unknown / pointer types (conservative).
fn type_bitmask(ty: &NirType) -> u64 {
    match ty {
        NirType::Bool => 0x1,
        NirType::Int { bits, .. } => {
            if *bits == 0 {
                return u64::MAX;
            }
            if *bits >= 64 {
                return u64::MAX;
            }
            (1u64 << bits) - 1
        }
        _ => u64::MAX,
    }
}

fn type_width(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } if *bits > 0 => Some(*bits),
        _ => None,
    }
}

fn expr_type_with_bindings(expr: &PreHirExpr, type_map: &HashMap<String, NirType>) -> NirType {
    match expr {
        PreHirExpr::Var(name) => type_map.get(name).cloned().unwrap_or(NirType::Unknown),
        _ => expr_type(expr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent

    fn uint(bits: u32) -> NirType {
        NirType::Int {
            bits,
            signed: false,
        }
    }

    #[test]
    fn preserves_narrowing_cast_from_wide_binding() {
        let mut func = PreHirFunction {
            name: "narrow_lane".into(),
            locals: vec![
                PreHirBinding {
                    name: "wide".into(),
                    ty: uint(32),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
                PreHirBinding {
                    name: "narrowed".into(),
                    ty: uint(32),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
            ],
            return_type: uint(32),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("narrowed".into()),
                    rhs: PreHirExpr::Cast {
                        ty: uint(8),
                        expr: Box::new(PreHirExpr::Var("wide".into())),
                    },
                },
                PreHirStmt::Return(Some(PreHirExpr::Var("narrowed".into())), Default::default()),
            ],
            ..Default::default()
        };

        assert!(!apply_bit_consume_dead_code_pass(&mut func));
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign {
                rhs: PreHirExpr::Cast {
                    ty: NirType::Int { bits: 8, .. },
                    ..
                },
                ..
            }
        ));
    }

    /// Stripping a widening past bit 63 left `x = -1`, or `x = rax` for copy
    /// propagation to turn into that, in a 128-bit variable.
    #[test]
    fn keeps_a_widening_cast_that_reaches_past_bit_63() {
        let cast = |bits, inner| PreHirExpr::Cast {
            ty: uint(bits),
            expr: Box::new(inner),
        };
        let simplified = |target: u32, rhs: PreHirExpr| {
            let binding = |name: &str, bits| PreHirBinding {
                name: name.into(),
                ty: uint(bits),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            };
            let mut func = PreHirFunction {
                name: "wide_cast".into(),
                locals: vec![
                    binding("x", target),
                    binding("y", 64),
                    binding("z", 32),
                    binding("low", 32),
                ],
                return_type: uint(32),
                body: vec![
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("x".into()),
                        rhs,
                    },
                    // Only the low 32 bits of `x` are consumed.
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("low".into()),
                        rhs: cast(32, PreHirExpr::Var("x".into())),
                    },
                    PreHirStmt::Return(Some(PreHirExpr::Var("low".into())), Default::default()),
                ],
                ..Default::default()
            };
            apply_bit_consume_dead_code_pass(&mut func);
            match &func.body[0] {
                PreHirStmt::Assign { rhs, .. } => rhs.clone(),
                other => panic!("the assignment survives: {other:?}"),
            }
        };

        let all_ones = cast(128, PreHirExpr::Const(-1, uint(64)));
        assert_eq!(simplified(128, all_ones.clone()), all_ones);
        let from_register = cast(128, PreHirExpr::Var("y".into()));
        assert_eq!(simplified(128, from_register.clone()), from_register);

        // Control: the mask does cover a widening up to 64 bits.
        assert_eq!(
            simplified(64, cast(64, PreHirExpr::Var("z".into()))),
            PreHirExpr::Var("z".into())
        );
    }

    #[test]
    fn seeds_while_condition_variable_uses() {
        let mut func = PreHirFunction {
            name: "while_cond_used".into(),
            locals: vec![PreHirBinding {
                name: "cond_var".into(),
                ty: uint(32),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            }],
            return_type: uint(32),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("cond_var".into()),
                    rhs: PreHirExpr::Const(1, uint(32)),
                },
                PreHirStmt::While {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("cond_var".into()),
                    body: vec![PreHirStmt::Break].into(),
                },
            ],
            ..Default::default()
        };

        // cond_var is read in while cond, so its assignment is not stripped or zeroed
        apply_bit_consume_dead_code_pass(&mut func);
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } if name == "cond_var"
        ));
    }

    #[test]
    fn sar_by_zero_does_not_replicate_sign_bit() {
        // `x >>s 0` is the identity: the sign bit has nothing to replicate
        // into, and the replication mask must not shift by 64.
        let expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs: Box::new(PreHirExpr::Var("x".into())),
            rhs: Box::new(PreHirExpr::Const(0, uint(32))),
            ty: uint(64),
        };
        let consumed = backward_propagate(&expr, 1u64 << 63);
        assert_eq!(consumed, vec![("x".to_string(), 1u64 << 63)]);
    }

    /// `x = y | 1; foo(&x); return 0;` -- `foo` reads `x` through its
    /// address, which no use-site seed sees, so `| 1` is live.
    #[test]
    fn keeps_or_bits_of_a_local_whose_address_is_taken() {
        let binding = |name: &str, origin| PreHirBinding {
            name: name.into(),
            ty: uint(32),
            surface_type_name: None,
            origin,
            initializer: None,
        };
        let body = |arg: PreHirExpr| {
            vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".into()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Or,
                        lhs: Box::new(PreHirExpr::Var("y".into())),
                        rhs: Box::new(PreHirExpr::Const(1, uint(32))),
                        ty: uint(32),
                    },
                },
                PreHirStmt::Expr(
                    PreHirExpr::Call {
                        origin: None,
                        target: "foo".into(),
                        args: vec![arg],
                        ty: NirType::Unknown,
                    },
                    Default::default(),
                ),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("r".into()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Var("x".into())),
                        rhs: Box::new(PreHirExpr::Const(2, uint(32))),
                        ty: uint(32),
                    },
                },
                PreHirStmt::Return(Some(PreHirExpr::Var("r".into())), Default::default()),
            ]
        };
        let func = |arg| PreHirFunction {
            name: "addr_taken".into(),
            params: vec![binding("y", Some(NirBindingOrigin::ParamIndex(0)))],
            locals: vec![binding("x", None), binding("r", None)],
            body: body(arg),
            ..Default::default()
        };
        let keeps_or = |f: &PreHirFunction| {
            matches!(
                &f.body[0],
                PreHirStmt::Assign {
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Or,
                        ..
                    },
                    ..
                }
            )
        };

        let mut taken = func(PreHirExpr::AddressOfLocal("x".into()));
        apply_bit_consume_dead_code_pass(&mut taken);
        assert!(keeps_or(&taken), "{:#?}", taken.body);

        // Control: without the address only bit 1 of `x` is read, so `| 1` goes.
        let mut plain = func(PreHirExpr::Const(0, uint(32)));
        assert!(apply_bit_consume_dead_code_pass(&mut plain));
        assert!(!keeps_or(&plain), "{:#?}", plain.body);
    }

    #[test]
    fn preserves_low_bits_feeding_add_carry_logical_not_and_param_multi_def() {
        // 1. `x = y | 1; z = (x + 1) & 2;`: bit 0 of x carries into bit 1 of (x + 1),
        // so `| 1` must be preserved.
        let mut add_carry_func = PreHirFunction {
            name: "add_carry".into(),
            params: vec![PreHirBinding {
                name: "y".into(),
                ty: uint(32),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![
                PreHirBinding {
                    name: "x".into(),
                    ty: uint(32),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
                PreHirBinding {
                    name: "z".into(),
                    ty: uint(32),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".into()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Or,
                        lhs: Box::new(PreHirExpr::Var("y".into())),
                        rhs: Box::new(PreHirExpr::Const(1, uint(32))),
                        ty: uint(32),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("z".into()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(PreHirExpr::Var("x".into())),
                            rhs: Box::new(PreHirExpr::Const(1, uint(32))),
                            ty: uint(32),
                        }),
                        rhs: Box::new(PreHirExpr::Const(2, uint(32))),
                        ty: uint(32),
                    },
                },
                PreHirStmt::Return(Some(PreHirExpr::Var("z".into())), Default::default()),
            ],
            ..Default::default()
        };
        apply_bit_consume_dead_code_pass(&mut add_carry_func);
        assert!(matches!(
            &add_carry_func.body[0],
            PreHirStmt::Assign {
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Or,
                    ..
                },
                ..
            }
        ));

        // 2. `x = y | 2; z = (!x) & 1;`: `!x` reads all bits of `x`, so `| 2` must stay.
        let mut not_func = PreHirFunction {
            name: "logical_not".into(),
            params: vec![PreHirBinding {
                name: "y".into(),
                ty: uint(32),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![
                PreHirBinding {
                    name: "x".into(),
                    ty: uint(32),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
                PreHirBinding {
                    name: "z".into(),
                    ty: uint(32),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".into()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Or,
                        lhs: Box::new(PreHirExpr::Var("y".into())),
                        rhs: Box::new(PreHirExpr::Const(2, uint(32))),
                        ty: uint(32),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("z".into()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Unary {
                            op: PreHirUnaryOp::Not,
                            expr: Box::new(PreHirExpr::Var("x".into())),
                            ty: uint(32),
                        }),
                        rhs: Box::new(PreHirExpr::Const(1, uint(32))),
                        ty: uint(32),
                    },
                },
                PreHirStmt::Return(Some(PreHirExpr::Var("z".into())), Default::default()),
            ],
            ..Default::default()
        };
        apply_bit_consume_dead_code_pass(&mut not_func);
        assert!(matches!(
            &not_func.body[0],
            PreHirStmt::Assign {
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Or,
                    ..
                },
                ..
            }
        ));

        // 3. A parameter assigned once inside a branch must be treated as multi_def,
        // so `if (c) p = q | 2; return p & 1;` must NOT strip `| 2`.
        let mut param_func = PreHirFunction {
            name: "param_redef".into(),
            params: vec![
                PreHirBinding {
                    name: "c".into(),
                    ty: NirType::Bool,
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::ParamIndex(0)),
                    initializer: None,
                },
                PreHirBinding {
                    name: "p".into(),
                    ty: uint(32),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::ParamIndex(1)),
                    initializer: None,
                },
                PreHirBinding {
                    name: "q".into(),
                    ty: uint(32),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::ParamIndex(2)),
                    initializer: None,
                },
            ],
            body: vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("c".into()),
                    then_body: vec![PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("p".into()),
                        rhs: PreHirExpr::Binary {
                            op: PreHirBinaryOp::Or,
                            lhs: Box::new(PreHirExpr::Var("q".into())),
                            rhs: Box::new(PreHirExpr::Const(2, uint(32))),
                            ty: uint(32),
                        },
                    }]
                    .into(),
                    else_body: vec![].into(),
                },
                PreHirStmt::Return(
                    Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Var("p".into())),
                        rhs: Box::new(PreHirExpr::Const(1, uint(32))),
                        ty: uint(32),
                    }),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };
        apply_bit_consume_dead_code_pass(&mut param_func);
        let PreHirStmt::If { then_body, .. } = &param_func.body[0] else {
            panic!("expected If");
        };
        assert!(matches!(
            &then_body[0],
            PreHirStmt::Assign {
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Or,
                    ..
                },
                ..
            }
        ));
    }
}
