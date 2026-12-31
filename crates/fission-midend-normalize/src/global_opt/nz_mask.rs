use crate::HashMap;
use crate::analysis::defuse::collect_address_taken_locals;
use crate::prelude::*;
use fission_midend_prehir::util::expr_type;

pub fn type_mask(ty: &NirType) -> u64 {
    match ty {
        NirType::Bool => 1,
        NirType::Int { bits, .. } => {
            if *bits >= 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            }
        }
        _ => u64::MAX,
    }
}

fn type_bits(ty: &NirType) -> u32 {
    match ty {
        NirType::Bool => 1,
        NirType::Int { bits, .. } => *bits,
        _ => 64,
    }
}

trait TypeLookup {
    fn get_type(&self, name: &str) -> Option<&NirType>;
}

impl TypeLookup for HashMap<String, NirType> {
    fn get_type(&self, name: &str) -> Option<&NirType> {
        self.get(name)
    }
}

impl TypeLookup for HashMap<&str, &NirType> {
    fn get_type(&self, name: &str) -> Option<&NirType> {
        self.get(name).copied()
    }
}

fn eval_expr_nz_mask_inner<T: TypeLookup>(
    expr: &PreHirExpr,
    var_masks: &HashMap<String, u64>,
    type_map: &T,
) -> u64 {
    match expr {
        PreHirExpr::Const(val, _) => *val as u64,
        PreHirExpr::Var(name) => *var_masks.get(name).unwrap_or(&u64::MAX),
        PreHirExpr::Cast { ty, expr } => {
            let inner_mask = eval_expr_nz_mask_inner(expr, var_masks, type_map);
            let outer_mask = type_mask(ty);
            let signed_bits = match expr.as_ref() {
                PreHirExpr::Var(name) => match type_map.get_type(name) {
                    Some(NirType::Int { bits, signed: true }) => Some(*bits),
                    _ => None,
                },
                other => match expr_type(other) {
                    NirType::Int { bits, signed: true } => Some(bits),
                    _ => None,
                },
            };
            if let (
                Some(inner_bits),
                NirType::Int {
                    bits: outer_bits, ..
                },
            ) = (signed_bits, ty)
            {
                if *outer_bits > inner_bits {
                    // Sign extension check
                    // A width outside 1..=64 has no sign bit in a `u64` mask.
                    let sign_bit = 1u64.checked_shl(inner_bits.wrapping_sub(1)).unwrap_or(0);
                    if (inner_mask & sign_bit) != 0 {
                        let inner_type_mask = if inner_bits >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << inner_bits) - 1
                        };
                        return inner_mask | (outer_mask & !inner_type_mask);
                    }
                }
            }
            inner_mask & outer_mask
        }
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            let left_mask = eval_expr_nz_mask_inner(lhs, var_masks, type_map);
            let right_mask = eval_expr_nz_mask_inner(rhs, var_masks, type_map);
            let out_mask = type_mask(ty);
            match op {
                PreHirBinaryOp::And => left_mask & right_mask & out_mask,
                PreHirBinaryOp::Or | PreHirBinaryOp::Xor => (left_mask | right_mask) & out_mask,
                PreHirBinaryOp::Add => {
                    let h1 = 64 - left_mask.leading_zeros();
                    let h2 = 64 - right_mask.leading_zeros();
                    let max_h = std::cmp::max(h1, h2);
                    let sum_h = std::cmp::min(max_h + 1, type_bits(ty));
                    if sum_h >= 64 {
                        out_mask
                    } else {
                        ((1u64 << sum_h) - 1) & out_mask
                    }
                }
                PreHirBinaryOp::Shl => {
                    if let PreHirExpr::Const(sa, _) = &**rhs {
                        let sa = *sa as u32;
                        if sa >= 64 {
                            0
                        } else {
                            (left_mask << sa) & out_mask
                        }
                    } else {
                        out_mask
                    }
                }
                PreHirBinaryOp::Shr => {
                    if let PreHirExpr::Const(sa, _) = &**rhs {
                        let sa = *sa as u32;
                        if sa >= 64 {
                            0
                        } else {
                            (left_mask >> sa) & out_mask
                        }
                    } else {
                        out_mask
                    }
                }
                PreHirBinaryOp::Sar => {
                    if let PreHirExpr::Const(sa, _) = &**rhs {
                        let sa = *sa as u32;
                        if sa >= 64 {
                            out_mask
                        } else {
                            let shifted = left_mask >> sa;
                            let sign_bit =
                                1u64.checked_shl(type_bits(ty).wrapping_sub(1)).unwrap_or(0);
                            if (left_mask & sign_bit) != 0 {
                                (shifted | (out_mask & !(out_mask >> sa))) & out_mask
                            } else {
                                shifted & out_mask
                            }
                        }
                    } else {
                        out_mask
                    }
                }
                PreHirBinaryOp::LogicalAnd
                | PreHirBinaryOp::LogicalOr
                | PreHirBinaryOp::Eq
                | PreHirBinaryOp::Ne
                | PreHirBinaryOp::Lt
                | PreHirBinaryOp::Le
                | PreHirBinaryOp::Gt
                | PreHirBinaryOp::Ge
                | PreHirBinaryOp::SLt
                | PreHirBinaryOp::SLe
                | PreHirBinaryOp::SGt
                | PreHirBinaryOp::SGe => 1,
                _ => out_mask,
            }
        }
        PreHirExpr::Select {
            then_expr,
            else_expr,
            ty,
            ..
        } => {
            let t_mask = eval_expr_nz_mask_inner(then_expr, var_masks, type_map);
            let e_mask = eval_expr_nz_mask_inner(else_expr, var_masks, type_map);
            (t_mask | e_mask) & type_mask(ty)
        }
        PreHirExpr::Unary { op, ty, .. } => {
            let out_mask = type_mask(ty);
            match op {
                PreHirUnaryOp::Not => 1,
                _ => out_mask,
            }
        }
        _ => {
            let ty = expr_type(expr);
            type_mask(&ty)
        }
    }
}

pub fn eval_expr_nz_mask(
    expr: &PreHirExpr,
    var_masks: &HashMap<String, u64>,
    type_map: &HashMap<String, NirType>,
) -> u64 {
    eval_expr_nz_mask_inner(expr, var_masks, type_map)
}

fn collect_assignments_in_stmt(
    stmt: &PreHirStmt,
    var_masks: &mut HashMap<String, u64>,
    type_map: &HashMap<&str, &NirType>,
) -> bool {
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } => {
            let new_mask = eval_expr_nz_mask_inner(rhs, var_masks, type_map);
            if let Some(slot) = var_masks.get_mut(name.as_str()) {
                let merged = *slot | new_mask;
                if merged != *slot {
                    *slot = merged;
                    changed = true;
                }
            } else if new_mask != 0 {
                var_masks.insert(name.clone(), new_mask);
                changed = true;
            }
        }
        PreHirStmt::Assign { lhs, .. } => {
            if let Some(base_name) = lvalue_root_var(lhs) {
                let full_mask = type_map.get(base_name).map_or(u64::MAX, |ty| type_mask(ty));
                if let Some(slot) = var_masks.get_mut(base_name) {
                    let merged = *slot | full_mask;
                    if merged != *slot {
                        *slot = merged;
                        changed = true;
                    }
                } else if full_mask != 0 {
                    var_masks.insert(base_name.to_string(), full_mask);
                    changed = true;
                }
            }
        }
        PreHirStmt::Block(stmts)
        | PreHirStmt::While { body: stmts, .. }
        | PreHirStmt::DoWhile { body: stmts, .. } => {
            for s in stmts.iter() {
                changed |= collect_assignments_in_stmt(s, var_masks, type_map);
            }
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for s in then_body.iter() {
                changed |= collect_assignments_in_stmt(s, var_masks, type_map);
            }
            for s in else_body.iter() {
                changed |= collect_assignments_in_stmt(s, var_masks, type_map);
            }
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            if let Some(i) = init {
                changed |= collect_assignments_in_stmt(i, var_masks, type_map);
            }
            if let Some(u) = update {
                changed |= collect_assignments_in_stmt(u, var_masks, type_map);
            }
            for s in body.iter() {
                changed |= collect_assignments_in_stmt(s, var_masks, type_map);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for s in case.body.iter() {
                    changed |= collect_assignments_in_stmt(s, var_masks, type_map);
                }
            }
            for s in default.iter() {
                changed |= collect_assignments_in_stmt(s, var_masks, type_map);
            }
        }
        _ => {}
    }
    changed
}

fn lvalue_root_var(lhs: &PreHirLValue) -> Option<&str> {
    fn expr_root_var(mut expr: &PreHirExpr) -> Option<&str> {
        loop {
            match expr {
                PreHirExpr::Var(name) => return Some(name.as_str()),
                PreHirExpr::FieldAccess { base, .. } | PreHirExpr::Index { base, .. } => {
                    expr = base;
                }
                _ => return None,
            }
        }
    }

    match lhs {
        PreHirLValue::Var(name) => Some(name.as_str()),
        PreHirLValue::FieldAccess { base, .. } | PreHirLValue::Index { base, .. } => {
            expr_root_var(base)
        }
        PreHirLValue::Deref { .. } => None,
    }
}

fn build_borrowed_type_map<'a>(
    params: &'a [PreHirBinding],
    locals: &'a [PreHirBinding],
) -> HashMap<&'a str, &'a NirType> {
    let mut type_map =
        HashMap::with_capacity_and_hasher(params.len() + locals.len(), Default::default());
    for binding in params.iter().chain(locals.iter()) {
        type_map.insert(binding.name.as_str(), &binding.ty);
    }
    type_map
}

/// Rounds that grow the masks by exactly what each assignment stores. The
/// masks grow from "no bits", so they say nothing until they stop growing. A
/// loop that shifts by one, or counts up, gains one bit a round and would
/// take up to 64; what still grows after these rounds is given every bit of
/// its type instead.
const EXACT_ROUNDS: usize = 20;

fn compute_nz_masks_with_types(
    func: &PreHirFunction,
    type_map: &HashMap<&str, &NirType>,
) -> HashMap<String, u64> {
    // A local starts with no bits and gains those its assignments can
    // store. That is only its whole value set if no read can see what it
    // held on entry -- a global, a register live into the function, a slot
    // written through its address. Those hold any value of their type, like
    // a parameter.
    let mut entry_values = crate::analysis::entry_values::names_reading_entry_values(&func.body);
    entry_values.extend(crate::analysis::exposure::exposed_locals(func));
    // A global also changes where no assignment here shows it: in a callee,
    // in another thread, before any read. There is a name per symbol of the
    // binary, so the locals are asked about rather than the names copied.
    let storage_names = crate::pipeline::global_storage_names();
    let mut var_masks = HashMap::with_capacity_and_hasher(type_map.len(), Default::default());
    for param in &func.params {
        var_masks.insert(param.name.clone(), type_mask(&param.ty));
    }
    for local in &func.locals {
        let entry = if entry_values.contains(&local.name) || storage_names.contains(&local.name) {
            type_mask(&local.ty)
        } else {
            0
        };
        var_masks.insert(local.name.clone(), entry);
    }

    let mut round = 0;
    loop {
        let before = (round >= EXACT_ROUNDS).then(|| var_masks.clone());
        let mut changed = false;
        for local in &func.locals {
            if let Some(init) = &local.initializer {
                let init_mask = eval_expr_nz_mask_inner(init, &var_masks, type_map);
                if let Some(slot) = var_masks.get_mut(local.name.as_str()) {
                    let merged = *slot | init_mask;
                    if merged != *slot {
                        *slot = merged;
                        changed = true;
                    }
                } else if init_mask != 0 {
                    var_masks.insert(local.name.clone(), init_mask);
                    changed = true;
                }
            }
        }
        for stmt in &func.body {
            changed |= collect_assignments_in_stmt(stmt, &mut var_masks, type_map);
        }
        if !changed {
            break;
        }
        if let Some(before) = before {
            for (name, mask) in &mut var_masks {
                if before.get(name) != Some(mask) {
                    let whole = type_map
                        .get(name.as_str())
                        .map_or(u64::MAX, |ty| type_mask(ty));
                    // Bits past its own type leave nothing to say of it.
                    *mask = if *mask & !whole == 0 { whole } else { u64::MAX };
                }
            }
        }
        round += 1;
    }

    for (&name, &ty) in type_map {
        if !var_masks.contains_key(name) {
            var_masks.insert(name.to_string(), type_mask(ty));
        }
    }

    var_masks
}

pub fn compute_nz_masks(func: &PreHirFunction) -> HashMap<String, u64> {
    let type_map = build_borrowed_type_map(&func.params, &func.locals);
    compute_nz_masks_with_types(func, &type_map)
}

fn expr_has_const_bitand(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs,
            rhs,
            ..
        } => {
            matches!(lhs.as_ref(), PreHirExpr::Const(_, _))
                || matches!(rhs.as_ref(), PreHirExpr::Const(_, _))
                || expr_has_const_bitand(lhs)
                || expr_has_const_bitand(rhs)
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => expr_has_const_bitand(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_has_const_bitand(lhs) || expr_has_const_bitand(rhs)
        }
        PreHirExpr::Call { args, .. } => args.iter().any(expr_has_const_bitand),
        PreHirExpr::Index { base, index, .. } => {
            expr_has_const_bitand(base) || expr_has_const_bitand(index)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_has_const_bitand(cond)
                || expr_has_const_bitand(then_expr)
                || expr_has_const_bitand(else_expr)
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::Const(_, _) => false,
    }
}

fn stmts_have_const_bitand(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().any(stmt_has_const_bitand)
}

fn stmt_has_const_bitand(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            let lhs_has = match lhs {
                PreHirLValue::Deref { ptr, .. } => expr_has_const_bitand(ptr),
                PreHirLValue::Index { base, index, .. } => {
                    expr_has_const_bitand(base) || expr_has_const_bitand(index)
                }
                _ => false,
            };
            lhs_has || expr_has_const_bitand(rhs)
        }
        PreHirStmt::Expr(expr, _)
        | PreHirStmt::Return(Some(expr), _)
        | PreHirStmt::VaStart { va_list: expr, .. } => expr_has_const_bitand(expr),
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => stmts_have_const_bitand(body),
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref().is_some_and(stmt_has_const_bitand)
                || cond.as_ref().is_some_and(expr_has_const_bitand)
                || update.as_deref().is_some_and(stmt_has_const_bitand)
                || stmts_have_const_bitand(body)
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_has_const_bitand(cond)
                || stmts_have_const_bitand(then_body)
                || stmts_have_const_bitand(else_body)
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_has_const_bitand(expr)
                || cases.iter().any(|c| stmts_have_const_bitand(&c.body))
                || stmts_have_const_bitand(default)
        }
        PreHirStmt::Return(None, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => false,
    }
}

fn simplify_expr(
    expr: &mut PreHirExpr,
    nz_masks: &HashMap<String, u64>,
    type_map: &HashMap<&str, &NirType>,
) -> bool {
    let mut changed = false;

    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. } => {
            changed |= simplify_expr(inner, nz_masks, type_map);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            changed |= simplify_expr(lhs, nz_masks, type_map);
            changed |= simplify_expr(rhs, nz_masks, type_map);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                changed |= simplify_expr(arg, nz_masks, type_map);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= simplify_expr(base, nz_masks, type_map);
            changed |= simplify_expr(index, nz_masks, type_map);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= simplify_expr(cond, nz_masks, type_map);
            changed |= simplify_expr(then_expr, nz_masks, type_map);
            changed |= simplify_expr(else_expr, nz_masks, type_map);
        }
        _ => {}
    }

    if let PreHirExpr::Binary {
        op: PreHirBinaryOp::And,
        lhs,
        rhs,
        ..
    } = expr
    {
        enum KeepSide {
            None,
            Left,
            Right,
        }
        let keep = if let PreHirExpr::Const(mask, _) = &**rhs {
            let active = eval_expr_nz_mask_inner(lhs, nz_masks, type_map);
            if (active & !(*mask as u64)) == 0 {
                KeepSide::Left
            } else {
                KeepSide::None
            }
        } else if let PreHirExpr::Const(mask, _) = &**lhs {
            let active = eval_expr_nz_mask_inner(rhs, nz_masks, type_map);
            if (active & !(*mask as u64)) == 0 {
                KeepSide::Right
            } else {
                KeepSide::None
            }
        } else {
            KeepSide::None
        };
        match keep {
            KeepSide::Left => {
                let PreHirExpr::Binary { lhs, .. } =
                    std::mem::replace(expr, PreHirExpr::Const(0, NirType::Bool))
                else {
                    unreachable!();
                };
                *expr = *lhs;
                return true;
            }
            KeepSide::Right => {
                let PreHirExpr::Binary { rhs, .. } =
                    std::mem::replace(expr, PreHirExpr::Const(0, NirType::Bool))
                else {
                    unreachable!();
                };
                *expr = *rhs;
                return true;
            }
            KeepSide::None => {}
        }
    }

    changed
}

fn simplify_stmt(
    stmt: &mut PreHirStmt,
    nz_masks: &HashMap<String, u64>,
    type_map: &HashMap<&str, &NirType>,
) -> bool {
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                PreHirLValue::Deref { ptr, .. } => {
                    changed |= simplify_expr(ptr, nz_masks, type_map);
                }
                PreHirLValue::Index { base, index, .. } => {
                    changed |= simplify_expr(base, nz_masks, type_map);
                    changed |= simplify_expr(index, nz_masks, type_map);
                }
                _ => {}
            }
            changed |= simplify_expr(rhs, nz_masks, type_map);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            changed |= simplify_expr(expr, nz_masks, type_map);
        }
        PreHirStmt::VaStart { va_list, .. } => {
            changed |= simplify_expr(va_list, nz_masks, type_map);
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
            if !body.is_empty() =>
        {
            changed |= simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                nz_masks,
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
            if let Some(i) = init {
                changed |= simplify_stmt(i, nz_masks, type_map);
            }
            if let Some(c) = cond {
                changed |= simplify_expr(c, nz_masks, type_map);
            }
            if let Some(u) = update {
                changed |= simplify_stmt(u, nz_masks, type_map);
            }
            if !body.is_empty() {
                changed |= simplify_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    nz_masks,
                    type_map,
                );
            }
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= simplify_expr(cond, nz_masks, type_map);
            if !then_body.is_empty() {
                changed |= simplify_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    nz_masks,
                    type_map,
                );
            }
            if !else_body.is_empty() {
                changed |= simplify_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    nz_masks,
                    type_map,
                );
            }
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= simplify_expr(expr, nz_masks, type_map);
            for case in cases {
                if !case.body.is_empty() {
                    changed |= simplify_stmts(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        nz_masks,
                        type_map,
                    );
                }
            }
            if !default.is_empty() {
                changed |= simplify_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    nz_masks,
                    type_map,
                );
            }
        }
        _ => {}
    }
    changed
}

fn simplify_stmts(
    stmts: &mut [PreHirStmt],
    nz_masks: &HashMap<String, u64>,
    type_map: &HashMap<&str, &NirType>,
) -> bool {
    let mut changed = false;
    for stmt in stmts {
        changed |= simplify_stmt(stmt, nz_masks, type_map);
    }
    changed
}

pub fn apply_nz_mask_simplification_pass(func: &mut PreHirFunction) -> bool {
    if !stmts_have_const_bitand(&func.body) {
        return false;
    }
    let nz_masks = compute_nz_masks(func);
    let type_map = build_borrowed_type_map(&func.params, &func.locals);
    simplify_stmts(&mut func.body, &nz_masks, &type_map)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int(bits: u32, signed: bool) -> NirType {
        NirType::Int { bits, signed }
    }

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.into())
    }

    fn local(name: &str, ty: NirType) -> PreHirBinding {
        PreHirBinding {
            name: name.into(),
            ty,
            surface_type_name: None,
            origin: None,
            initializer: None,
        }
    }

    /// `u = g; u = u & 0xf000; if (u == 0x8000) ...` with `g` a global the
    /// body reads but never writes (the `S_ISREG` test on a `stat` buffer).
    /// `g` holds any value, so the mask is not redundant. It used to start
    /// at "no bits" like a local nothing assigned, and the `& 0xf000` was
    /// deleted, turning the test into `g == 0x8000`.
    #[test]
    fn a_mask_over_a_value_read_on_entry_is_kept() {
        let u32_ty = int(32, false);
        let masked = PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(var("u")),
            rhs: Box::new(PreHirExpr::Const(0xf000, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        let assign = |rhs| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("u".into()),
            rhs,
        };
        let mut func = PreHirFunction {
            locals: vec![local("g", u32_ty.clone()), local("u", u32_ty.clone())],
            body: vec![assign(var("g")), assign(masked.clone())],
            ..PreHirFunction::default()
        };
        apply_nz_mask_simplification_pass(&mut func);
        assert_eq!(func.body[1], assign(masked.clone()), "{:?}", func.body);

        // Control: when every value `u` can hold is the constant 0x8000, the
        // mask really is redundant and still goes.
        let mut narrow = PreHirFunction {
            locals: vec![local("u", u32_ty.clone())],
            body: vec![
                assign(PreHirExpr::Const(0x8000, u32_ty.clone())),
                assign(masked),
            ],
            ..PreHirFunction::default()
        };
        assert!(apply_nz_mask_simplification_pass(&mut narrow));
        assert_eq!(narrow.body[1], assign(var("u")));
    }

    /// `g = 0x8000; u = g & 0xf000;` with `g` file-scope storage the builder
    /// declared among the locals. The assignment is all this body shows of
    /// `g`, but a callee or another thread may store to it, so the mask
    /// stays. Nothing but the storage name tells the two cases apart.
    #[test]
    fn a_mask_over_a_global_this_body_writes_is_kept() {
        let u32_ty = int(32, false);
        let masked = PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(var("g")),
            rhs: Box::new(PreHirExpr::Const(0xf000, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        let assign = |name: &str, rhs| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.into()),
            rhs,
        };
        let func = PreHirFunction {
            locals: vec![local("g", u32_ty.clone()), local("u", u32_ty.clone())],
            body: vec![
                assign("g", PreHirExpr::Const(0x8000, u32_ty.clone())),
                assign("u", masked.clone()),
            ],
            ..PreHirFunction::default()
        };

        // Control: a local of the function holds 0x8000 and nothing else.
        let mut owned = func.clone();
        assert!(apply_nz_mask_simplification_pass(&mut owned));
        assert_eq!(owned.body[1], assign("u", var("g")));

        let context = crate::pipeline::NormalizeContext {
            global_symbols: Some(crate::pipeline::GlobalSymbolContext {
                storage_names: ["g".to_string()].into_iter().collect(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let _guard = crate::pipeline::NormalizeContextGuard::install(&context);
        let mut shared = func;
        assert!(!apply_nz_mask_simplification_pass(&mut shared));
        assert_eq!(shared.body[1], assign("u", masked), "{:?}", shared.body);
    }

    /// `x = 1; while (n) { x = ((x << 1) & 0xffffffe) | 1; }` gains one bit a
    /// round, so its masks still grew when the rounds ran out. What they held
    /// then, 21 bits, was read as the answer and the mask was deleted.
    #[test]
    fn a_mask_over_a_value_a_loop_shifts_up_is_kept() {
        let u32_ty = int(32, false);
        let constant = |value| Box::new(PreHirExpr::Const(value, u32_ty.clone()));
        let binary = |op, lhs, rhs| PreHirExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs,
            ty: u32_ty.clone(),
        };
        let assign = |rhs| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("x".into()),
            rhs,
        };
        let shifted_loop = |mask: i64| PreHirFunction {
            params: vec![local("n", u32_ty.clone())],
            locals: vec![local("x", u32_ty.clone())],
            body: vec![
                assign(PreHirExpr::Const(1, u32_ty.clone())),
                PreHirStmt::While {
                    cond: var("n"),
                    body: vec![assign(binary(
                        PreHirBinaryOp::Or,
                        binary(
                            PreHirBinaryOp::And,
                            binary(PreHirBinaryOp::Shl, var("x"), constant(1)),
                            constant(mask),
                        ),
                        constant(1),
                    ))]
                    .into(),
                    origin: Default::default(),
                },
                PreHirStmt::Return(
                    Some(binary(PreHirBinaryOp::And, var("x"), constant(mask | 1))),
                    Default::default(),
                ),
            ],
            ..PreHirFunction::default()
        };

        let mut wide = shifted_loop(0x0fff_fffe);
        let before = wide.body.clone();
        assert!(!apply_nz_mask_simplification_pass(&mut wide));
        assert_eq!(wide.body, before);

        // Control: the bits of a loop that settles in time are known, so the
        // mask over its result goes and the one that bounds it stays.
        let mut narrow = shifted_loop(0xfe);
        let before = narrow.body.clone();
        assert!(apply_nz_mask_simplification_pass(&mut narrow));
        assert_eq!(narrow.body[1], before[1]);
        assert_eq!(
            narrow.body[2],
            PreHirStmt::Return(Some(var("x")), Default::default())
        );

        // Control: a mask of the whole type is redundant whatever `x` holds.
        let mut whole = shifted_loop(0xffff_fffe);
        apply_nz_mask_simplification_pass(&mut whole);
        assert_eq!(
            whole.body[2],
            PreHirStmt::Return(Some(var("x")), Default::default())
        );
    }

    /// A width past 64 bits has no sign bit in a `u64` mask. Asking for one
    /// shifted by 127, which traps in a build with overflow checks.
    #[test]
    fn arithmetic_shift_of_a_wide_type_has_no_sign_bit_to_replicate() {
        let wide = int(128, true);
        let expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs: Box::new(var("x")),
            rhs: Box::new(PreHirExpr::Const(4, wide.clone())),
            ty: wide,
        };
        let masks: HashMap<String, u64> = [("x".to_string(), u64::MAX)].into_iter().collect();
        let types: HashMap<String, NirType> = HashMap::default();
        assert_eq!(eval_expr_nz_mask(&expr, &masks, &types), u64::MAX >> 4);
    }

    /// Zero-width and over-wide inner types in a widening cast likewise.
    #[test]
    fn widening_cast_from_an_unrepresentable_width_does_not_overflow() {
        for inner_bits in [0u32, 96] {
            let inner = int(inner_bits, true);
            let expr = PreHirExpr::Cast {
                ty: int(128, true),
                expr: Box::new(var("x")),
            };
            let masks: HashMap<String, u64> = [("x".to_string(), u64::MAX)].into_iter().collect();
            let types: HashMap<String, NirType> = [("x".to_string(), inner)].into_iter().collect();
            let _ = eval_expr_nz_mask(&expr, &masks, &types);
        }
    }

    #[test]
    fn keeps_and_mask_for_initialized_address_taken_and_partial_written_locals() {
        let u32_ty = int(32, false);
        let mask_255 = |name: &str| PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(var(name)),
            rhs: Box::new(PreHirExpr::Const(0xFF, u32_ty.clone())),
            ty: u32_ty.clone(),
        };

        // 1. Local initialized with 0x100 must retain `& 0xFF`.
        let mut init_func = PreHirFunction {
            locals: vec![PreHirBinding {
                name: "x".to_string(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: Some(PreHirExpr::Const(0x100, u32_ty.clone())),
            }],
            body: vec![PreHirStmt::Return(Some(mask_255("x")), Default::default())],
            ..Default::default()
        };
        assert!(!apply_nz_mask_simplification_pass(&mut init_func));

        // 2. Local assigned 0 then passed by address to `foo(&x)` must retain `& 0xFF`.
        let mut addr_func = PreHirFunction {
            locals: vec![local("x", u32_ty.clone())],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Const(0, u32_ty.clone()),
                },
                PreHirStmt::Expr(
                    PreHirExpr::Call {
                        origin: None,
                        target: "foo".to_string(),
                        args: vec![PreHirExpr::AddressOfLocal("x".to_string())],
                        ty: NirType::Unknown,
                    },
                    Default::default(),
                ),
                PreHirStmt::Return(Some(mask_255("x")), Default::default()),
            ],
            ..Default::default()
        };
        assert!(!apply_nz_mask_simplification_pass(&mut addr_func));

        // 3. Local written via FieldAccess/Index after zero-init must retain `& 0xFF`.
        let mut field_func = PreHirFunction {
            locals: vec![local("x", u32_ty.clone())],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Const(0, u32_ty.clone()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::FieldAccess {
                        base: Box::new(var("x")),
                        field_name: "hi".to_string(),
                        offset: 2,
                        ty: u32_ty.clone(),
                    },
                    rhs: PreHirExpr::Const(1, u32_ty.clone()),
                },
                PreHirStmt::Return(Some(mask_255("x")), Default::default()),
            ],
            ..Default::default()
        };
        assert!(!apply_nz_mask_simplification_pass(&mut field_func));

        // 4. Function without any bitwise-AND constant mask returns false via fast-path.
        let mut no_and_func = PreHirFunction {
            locals: vec![local("x", u32_ty.clone())],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Const(1, u32_ty),
                },
                PreHirStmt::Return(Some(var("x")), Default::default()),
            ],
            ..Default::default()
        };
        assert!(!apply_nz_mask_simplification_pass(&mut no_and_func));
    }
}
