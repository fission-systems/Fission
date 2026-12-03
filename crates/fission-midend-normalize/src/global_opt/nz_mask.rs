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

fn get_expr_type(expr: &PreHirExpr, type_map: &HashMap<String, NirType>) -> NirType {
    match expr {
        PreHirExpr::Var(name) => type_map.get(name).cloned().unwrap_or(NirType::Unknown),
        _ => expr_type(expr),
    }
}

pub fn eval_expr_nz_mask(
    expr: &PreHirExpr,
    var_masks: &HashMap<String, u64>,
    type_map: &HashMap<String, NirType>,
) -> u64 {
    match expr {
        PreHirExpr::Const(val, _) => *val as u64,
        PreHirExpr::Var(name) => *var_masks.get(name).unwrap_or(&u64::MAX),
        PreHirExpr::Cast { ty, expr } => {
            let inner_mask = eval_expr_nz_mask(expr, var_masks, type_map);
            let outer_mask = type_mask(ty);
            let inner_ty = get_expr_type(expr, type_map);
            if let NirType::Int {
                bits: inner_bits,
                signed: true,
            } = inner_ty
            {
                if let NirType::Int {
                    bits: outer_bits, ..
                } = ty
                {
                    if *outer_bits > inner_bits {
                        // Sign extension check
                        // A width outside 1..=64 has no sign bit in a `u64` mask.
                        let sign_bit = 1u64.checked_shl(inner_bits.wrapping_sub(1)).unwrap_or(0);
                        if (inner_mask & sign_bit) != 0 {
                            return inner_mask | (outer_mask & !type_mask(&inner_ty));
                        }
                    }
                }
            }
            inner_mask & outer_mask
        }
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            let left_mask = eval_expr_nz_mask(lhs, var_masks, type_map);
            let right_mask = eval_expr_nz_mask(rhs, var_masks, type_map);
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
            let t_mask = eval_expr_nz_mask(then_expr, var_masks, type_map);
            let e_mask = eval_expr_nz_mask(else_expr, var_masks, type_map);
            (t_mask | e_mask) & type_mask(ty)
        }
        PreHirExpr::Unary { op, expr, ty } => {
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

fn collect_assignments_in_stmt(
    stmt: &PreHirStmt,
    var_masks: &mut HashMap<String, u64>,
    type_map: &HashMap<String, NirType>,
) -> bool {
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } => {
            let new_mask = eval_expr_nz_mask(rhs, var_masks, type_map);
            let old_mask = var_masks.get(name).copied().unwrap_or(0);
            let merged = old_mask | new_mask;
            if merged != old_mask {
                var_masks.insert(name.clone(), merged);
                changed = true;
            }
        }
        PreHirStmt::Assign { lhs, .. } => {
            if let Some(base_name) = lvalue_root_var(lhs) {
                let full_mask = type_map.get(base_name).map_or(u64::MAX, type_mask);
                let old_mask = var_masks.get(base_name).copied().unwrap_or(0);
                let merged = old_mask | full_mask;
                if merged != old_mask {
                    var_masks.insert(base_name.to_string(), merged);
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

pub fn compute_nz_masks(func: &PreHirFunction) -> HashMap<String, u64> {
    let mut type_map = HashMap::default();
    for binding in func.params.iter().chain(func.locals.iter()) {
        type_map.insert(binding.name.clone(), binding.ty.clone());
    }

    // A local starts with no bits and gains those its assignments can
    // store. That is only its whole value set if no read can see what it
    // held on entry -- a global, a register live into the function, a slot
    // written through its address. Those hold any value of their type, like
    // a parameter.
    let mut entry_values = crate::analysis::entry_values::names_reading_entry_values(&func.body);
    entry_values.extend(collect_address_taken_locals(&func.body));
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
        entry_values.extend(collect_address_taken_locals(&init_stmts));
    }
    // A global also changes where no assignment here shows it: in a callee,
    // in another thread, before any read.
    entry_values.extend(crate::pipeline::global_storage_names());
    let mut var_masks = HashMap::default();
    for param in &func.params {
        var_masks.insert(param.name.clone(), type_mask(&param.ty));
    }
    for local in &func.locals {
        let entry = if entry_values.contains(&local.name) {
            type_mask(&local.ty)
        } else {
            0
        };
        var_masks.insert(local.name.clone(), entry);
    }

    let mut iterations = 0;
    while iterations < 20 {
        let mut changed = false;
        for local in &func.locals {
            if let Some(init) = &local.initializer {
                let init_mask = eval_expr_nz_mask(init, &var_masks, &type_map);
                let old_mask = var_masks.get(&local.name).copied().unwrap_or(0);
                let merged = old_mask | init_mask;
                if merged != old_mask {
                    var_masks.insert(local.name.clone(), merged);
                    changed = true;
                }
            }
        }
        for stmt in &func.body {
            changed |= collect_assignments_in_stmt(stmt, &mut var_masks, &type_map);
        }
        if !changed {
            break;
        }
        iterations += 1;
    }

    for (name, ty) in &type_map {
        if !var_masks.contains_key(name) {
            var_masks.insert(name.clone(), type_mask(ty));
        }
    }

    var_masks
}

fn simplify_expr(
    expr: &mut PreHirExpr,
    nz_masks: &HashMap<String, u64>,
    type_map: &HashMap<String, NirType>,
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
        if let PreHirExpr::Const(mask, _) = &**rhs {
            let active = eval_expr_nz_mask(lhs, nz_masks, type_map);
            if (active & !(*mask as u64)) == 0 {
                *expr = (**lhs).clone();
                return true;
            }
        } else if let PreHirExpr::Const(mask, _) = &**lhs {
            let active = eval_expr_nz_mask(rhs, nz_masks, type_map);
            if (active & !(*mask as u64)) == 0 {
                *expr = (**rhs).clone();
                return true;
            }
        }
    }

    changed
}

fn simplify_stmt(
    stmt: &mut PreHirStmt,
    nz_masks: &HashMap<String, u64>,
    type_map: &HashMap<String, NirType>,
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
        | PreHirStmt::DoWhile { body, .. } => {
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
            changed |= simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                nz_masks,
                type_map,
            );
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= simplify_expr(cond, nz_masks, type_map);
            changed |= simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                nz_masks,
                type_map,
            );
            changed |= simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                nz_masks,
                type_map,
            );
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= simplify_expr(expr, nz_masks, type_map);
            for case in cases {
                changed |= simplify_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    nz_masks,
                    type_map,
                );
            }
            changed |= simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                nz_masks,
                type_map,
            );
        }
        _ => {}
    }
    changed
}

fn simplify_stmts(
    stmts: &mut [PreHirStmt],
    nz_masks: &HashMap<String, u64>,
    type_map: &HashMap<String, NirType>,
) -> bool {
    let mut changed = false;
    for stmt in stmts {
        changed |= simplify_stmt(stmt, nz_masks, type_map);
    }
    changed
}

pub fn apply_nz_mask_simplification_pass(func: &mut PreHirFunction) -> bool {
    let nz_masks = compute_nz_masks(func);
    let mut type_map = HashMap::default();
    for binding in func.params.iter().chain(func.locals.iter()) {
        type_map.insert(binding.name.clone(), binding.ty.clone());
    }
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
    }
}
