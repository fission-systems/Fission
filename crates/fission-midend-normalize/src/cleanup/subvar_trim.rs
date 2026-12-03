use crate::HashMap;
use crate::HashSet;
use crate::analysis::defuse::{DefUseMap, collect_address_taken_locals};
use crate::prelude::*;
use fission_midend_prehir::util::expr_type;

pub fn apply_subvar_trim_pass(func: &mut PreHirFunction) -> bool {
    let mut assignments = HashMap::default();
    find_all_assignments(&func.body, &mut assignments);

    // Names storage can change without an assignment: an `&local` taken
    // anywhere, and stack slots, whose address a frame pointer can carry
    // into a store or a call with no `&local` in the tree.
    let mut memory_backed = collect_address_taken_locals(&func.body);
    memory_backed.extend(
        func.params
            .iter()
            .chain(func.locals.iter())
            .filter(|b| {
                matches!(
                    b.origin,
                    Some(
                        NirBindingOrigin::StackOffset(_)
                            | NirBindingOrigin::DerivedFromStackOffset(_)
                            | NirBindingOrigin::HomeSlot(_)
                            | NirBindingOrigin::OutgoingArgSlot(_)
                            | NirBindingOrigin::VaRegion
                    )
                )
            })
            .map(|b| b.name.clone()),
    );
    let facts = TrimFacts {
        defuse: DefUseMap::build(&func.body),
        memory_backed,
    };

    let mut local_types = HashMap::default();
    for local in &func.locals {
        local_types.insert(local.name.clone(), local.ty.clone());
    }
    for param in &func.params {
        local_types.insert(param.name.clone(), param.ty.clone());
    }

    let mut changed = false;
    changed |= simplify_stmts(&mut func.body, &assignments, &facts, &local_types);
    changed
}

struct TrimFacts {
    defuse: DefUseMap,
    memory_backed: HashSet<String>,
}

/// Whether `expr` has the same value wherever it is evaluated in the
/// function: no memory read or call, and only names nothing writes (no
/// assignment, and no storage reachable through an address). The cast patterns below
/// move a temporary's defining expression to the temporary's use, and this
/// pass has no position facts to show nothing redefines its operands between
/// the two (`t = (u64)y; y = 7; r = (u32)t;`), so only such an expression may
/// move.
fn value_is_position_independent(expr: &PreHirExpr, facts: &TrimFacts) -> bool {
    match expr {
        PreHirExpr::Const(..) => true,
        PreHirExpr::Var(name) => {
            facts.defuse.def_count.get(name).copied().unwrap_or(0) == 0
                && !facts.memory_backed.contains(name)
        }
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            value_is_position_independent(expr, facts)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            value_is_position_independent(lhs, facts) && value_is_position_independent(rhs, facts)
        }
        _ => false,
    }
}

fn int_type_bits(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } => Some(*bits),
        _ => None,
    }
}

fn get_expr_type(expr: &PreHirExpr, local_types: &HashMap<String, NirType>) -> NirType {
    match expr {
        PreHirExpr::Var(name) => {
            if let Some(ty) = local_types.get(name) {
                ty.clone()
            } else {
                NirType::Unknown
            }
        }
        PreHirExpr::Cast { ty, .. } => ty.clone(),
        _ => expr_type(expr),
    }
}

fn find_all_assignments(stmts: &[PreHirStmt], assignments: &mut HashMap<String, Vec<PreHirExpr>>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => {
                assignments
                    .entry(name.clone())
                    .or_default()
                    .push(rhs.clone());
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => {
                find_all_assignments(body, assignments);
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    find_all_assignments(std::slice::from_ref(init.as_ref()), assignments);
                }
                if let Some(update) = update {
                    find_all_assignments(std::slice::from_ref(update.as_ref()), assignments);
                }
                find_all_assignments(body, assignments);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                find_all_assignments(then_body, assignments);
                find_all_assignments(else_body, assignments);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    find_all_assignments(&case.body, assignments);
                }
                find_all_assignments(default, assignments);
            }
            _ => {}
        }
    }
}

fn simplify_stmts(
    stmts: &mut [PreHirStmt],
    assignments: &HashMap<String, Vec<PreHirExpr>>,
    facts: &TrimFacts,
    local_types: &HashMap<String, NirType>,
) -> bool {
    let mut changed = false;
    for stmt in stmts {
        changed |= simplify_stmt(stmt, assignments, facts, local_types);
    }
    changed
}

fn simplify_stmt(
    stmt: &mut PreHirStmt,
    assignments: &HashMap<String, Vec<PreHirExpr>>,
    facts: &TrimFacts,
    local_types: &HashMap<String, NirType>,
) -> bool {
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            changed |= simplify_expr(rhs, assignments, facts, local_types);
            changed |= simplify_lvalue(lhs, assignments, facts, local_types);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            changed |= simplify_expr(expr, assignments, facts, local_types);
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => {
            changed |= simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                assignments,
                facts,
                local_types,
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
                changed |= simplify_stmt(i.as_mut(), assignments, facts, local_types);
            }
            if let Some(c) = cond {
                changed |= simplify_expr(c, assignments, facts, local_types);
            }
            if let Some(u) = update {
                changed |= simplify_stmt(u.as_mut(), assignments, facts, local_types);
            }
            changed |= simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                assignments,
                facts,
                local_types,
            );
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= simplify_expr(cond, assignments, facts, local_types);
            changed |= simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                assignments,
                facts,
                local_types,
            );
            changed |= simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                assignments,
                facts,
                local_types,
            );
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= simplify_expr(expr, assignments, facts, local_types);
            for case in cases {
                changed |= simplify_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    assignments,
                    facts,
                    local_types,
                );
            }
            changed |= simplify_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                assignments,
                facts,
                local_types,
            );
        }
        PreHirStmt::VaStart { va_list, .. } => {
            changed |= simplify_expr(va_list, assignments, facts, local_types);
        }
        _ => {}
    }
    changed
}

fn simplify_lvalue(
    lval: &mut PreHirLValue,
    assignments: &HashMap<String, Vec<PreHirExpr>>,
    facts: &TrimFacts,
    local_types: &HashMap<String, NirType>,
) -> bool {
    let mut changed = false;
    match lval {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, .. } => {
            changed |= simplify_expr(ptr, assignments, facts, local_types);
        }
        PreHirLValue::Index { base, index, .. } => {
            changed |= simplify_expr(base, assignments, facts, local_types);
            changed |= simplify_expr(index, assignments, facts, local_types);
        }
        PreHirLValue::FieldAccess { base, .. } => {
            changed |= simplify_expr(base, assignments, facts, local_types);
        }
    }
    changed
}

fn simplify_expr(
    expr: &mut PreHirExpr,
    assignments: &HashMap<String, Vec<PreHirExpr>>,
    facts: &TrimFacts,
    local_types: &HashMap<String, NirType>,
) -> bool {
    let mut changed = false;

    // Recurse first bottom-up
    match expr {
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            changed |= simplify_expr(inner, assignments, facts, local_types);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            changed |= simplify_expr(lhs, assignments, facts, local_types);
            changed |= simplify_expr(rhs, assignments, facts, local_types);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                changed |= simplify_expr(arg, assignments, facts, local_types);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= simplify_expr(cond, assignments, facts, local_types);
            changed |= simplify_expr(then_expr, assignments, facts, local_types);
            changed |= simplify_expr(else_expr, assignments, facts, local_types);
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= simplify_expr(base, assignments, facts, local_types);
            changed |= simplify_expr(index, assignments, facts, local_types);
        }
        _ => {}
    }

    if let PreHirExpr::Cast {
        ty: target_ty,
        expr: inner_cast_expr,
    } = expr
    {
        if let PreHirExpr::Var(name) = inner_cast_expr.as_ref() {
            if let Some(exprs) = assignments.get(name) {
                // A temporary reached through its address can change without
                // an assignment, so its one assignment is not its value.
                if exprs.len() == 1 && !facts.memory_backed.contains(name) {
                    let def_expr = &exprs[0];
                    let use_count = facts.defuse.use_count.get(name).copied().unwrap_or(0);
                    let is_safe_to_dup =
                        matches!(def_expr, PreHirExpr::Var(_) | PreHirExpr::Const(_, _))
                            || use_count <= 1;

                    if is_safe_to_dup {
                        // Pattern 1: (target_ty)(intermediate_ty)inner_expr where inner_expr: target_ty
                        // Only safe when both target_ty and intermediate_ty are integer/bool scalars
                        // and intermediate_ty is at least as wide as target_ty.
                        if let PreHirExpr::Cast {
                            ty: inter_ty,
                            expr: inner_val,
                        } = def_expr
                        {
                            let inner_val_ty = get_expr_type(inner_val, local_types);
                            if &inner_val_ty == target_ty
                                && value_is_position_independent(inner_val, facts)
                                && matches!(
                                    (int_type_bits(inter_ty), int_type_bits(target_ty)),
                                    (Some(inter_bits), Some(target_bits)) if inter_bits >= target_bits
                                )
                            {
                                *expr = inner_val.as_ref().clone();
                                return true;
                            }
                        }

                        // Pattern 2: (target_ty)(val & mask)  where mask == full_mask(target_ty)
                        if let PreHirExpr::Binary {
                            op: PreHirBinaryOp::And,
                            lhs: and_lhs,
                            rhs: and_rhs,
                            ..
                        } = def_expr
                        {
                            let target_width = int_type_bits(target_ty);
                            if let Some(w) = target_width {
                                // No constant narrower than the type exists past 64 bits.
                                let expected_mask = match w {
                                    64 => Some(-1_i64),
                                    _ => 1_i64.checked_shl(w).map(|m| m.wrapping_sub(1)),
                                };
                                if let (Some(expected_mask), PreHirExpr::Const(mask_val, _)) =
                                    (expected_mask, and_rhs.as_ref())
                                {
                                    if *mask_val == expected_mask
                                        && value_is_position_independent(and_lhs, facts)
                                    {
                                        *expr = PreHirExpr::Cast {
                                            ty: target_ty.clone(),
                                            expr: and_lhs.clone(),
                                        };
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    changed
}
