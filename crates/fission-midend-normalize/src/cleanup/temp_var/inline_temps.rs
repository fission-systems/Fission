use super::super::c_reading::reads_other_signedness;
use super::super::casts::{for_each_child_expr_mut, rewrite_exprs_in_stmt};
use super::super::utils::{
    count_var_uses_in_stmt, is_trivial_temp_name, replace_var_in_stmt, retain_unmarked_stmts,
};
use super::inline_safety::{
    MentionIndex, count_uses_until_redef, expr_is_low_cost_inline_candidate, expr_is_pure_copy_rhs,
    expr_prefers_stable_materialization, find_inline_forward_target,
    stmt_uses_var_in_predicate_position,
};
use super::predicate_copies::collapse_adjacent_pure_copy_into_if_with_counts;
use crate::analysis::defuse::DefUseMap;
use crate::analysis::preservation::should_skip_inline_for_preserved_temp;
use crate::prelude::*;
use crate::{HashMap, HashSet};

pub fn inline_single_use_temps(
    stmts: &mut Vec<PreHirStmt>,
    preserved_temps: &HashSet<&str>,
) -> bool {
    inline_single_use_temps_with_bindings(stmts, preserved_temps, None)
}

/// [`inline_single_use_temps`] with the function's binding types, which let
/// an inlined definition keep the extension its variable held (see
/// [`keep_binding_extension_under_casts`]).
pub fn inline_single_use_temps_with_bindings(
    stmts: &mut Vec<PreHirStmt>,
    preserved_temps: &HashSet<&str>,
    binding_types: Option<&HashMap<String, NirType>>,
) -> bool {
    // Whole-function use counts: nested scopes must see post-loop uses so
    // loop-carried temps (def in loop, use after) are not falsely single-use.
    let use_counts = DefUseMap::build_uses(stmts);
    inline_single_use_temps_recursive(stmts, preserved_temps, &use_counts, binding_types)
}

/// Before `name` is replaced by its definition `rhs`, keep the extension the
/// variable held under a cast that would read it differently.
///
/// A variable wider than the value assigned to it holds that value extended
/// by the value's own signedness: `iVar1 = (ushort)x` with `iVar1: int`
/// holds a zero extension. A widening cast in this IR extends by its
/// destination's signedness instead (`INT_SEXT` is lowered to a signed
/// cast; `canonicalize_extension_binding_casts`). So once `rhs` replaces the
/// variable under a cast that widens past `rhs` with the other signedness,
/// the cast extends `rhs` itself the wrong way: `(int)iVar1` becomes
/// `(int)(ushort)x`, a sign extension (#1985). Give such a use the extension
/// the binding held, `(int)(uint)(ushort)x`. Every other use reads the same
/// value either way and is left alone.
///
/// A computed value of the binding's width is read in its own signedness once
/// it replaces the variable, which [`wrap_var_read_otherwise`] restates.
fn keep_binding_extension_under_casts(
    stmt: &mut PreHirStmt,
    name: &str,
    rhs: &PreHirExpr,
    binding_types: Option<&HashMap<String, NirType>>,
) {
    let Some(types) = binding_types else {
        return;
    };
    let Some(&NirType::Int {
        bits: binding_bits,
        signed: binding_signed,
    }) = types.get(name)
    else {
        return;
    };
    let NirType::Int {
        bits: rhs_bits,
        signed: rhs_signed,
    } = expr_type(rhs)
    else {
        return;
    };
    if rhs_bits == binding_bits {
        // A variable is the canonicalizer's to view and a constant the
        // printer's to spell; a computed value is neither's.
        if binding_bits >= 32 && !matches!(rhs, PreHirExpr::Var(_) | PreHirExpr::Const(..)) {
            let binding = (binding_bits, binding_signed);
            rewrite_exprs_in_stmt(stmt, &mut |expr| {
                wrap_var_read_otherwise(expr, name, rhs, binding, types)
            });
        }
        return;
    }
    if rhs_bits > binding_bits {
        return;
    }
    let held = NirType::Int {
        bits: binding_bits,
        signed: rhs_signed,
    };
    rewrite_exprs_in_stmt(stmt, &mut |expr| {
        wrap_var_under_extending_casts(expr, name, rhs_bits, rhs_signed, &held)
    });
}

fn wrap_var_under_extending_casts(
    expr: &mut PreHirExpr,
    name: &str,
    rhs_bits: u32,
    rhs_signed: bool,
    held: &NirType,
) -> bool {
    if let PreHirExpr::Cast {
        ty: NirType::Int { bits, signed },
        expr: inner,
    } = expr
        && *bits > rhs_bits
        && *signed != rhs_signed
        && matches!(inner.as_ref(), PreHirExpr::Var(var) if var == name)
    {
        let var = std::mem::replace(inner.as_mut(), PreHirExpr::Const(0, NirType::Unknown));
        **inner = PreHirExpr::Cast {
            ty: held.clone(),
            expr: Box::new(var),
        };
        return true;
    }
    let mut changed = false;
    for_each_child_expr_mut(expr, &mut |child| {
        changed |= wrap_var_under_extending_casts(child, name, rhs_bits, rhs_signed, held);
    });
    changed
}

/// `name` as `(T)name` under a widening cast and under `/` or `%`, where C
/// would read the computed `rhs` of the same width in the other signedness:
/// the cast's under a widening cast, the variable's under a division.
fn wrap_var_read_otherwise(
    expr: &mut PreHirExpr,
    name: &str,
    rhs: &PreHirExpr,
    binding: (u32, bool),
    types: &HashMap<String, NirType>,
) -> bool {
    let (bits, binding_signed) = binding;
    let view = |operand: &mut PreHirExpr, signed: bool| {
        if !matches!(operand, PreHirExpr::Var(var) if var == name)
            || !reads_other_signedness(rhs, types, bits, signed)
        {
            return false;
        }
        let var = std::mem::replace(operand, PreHirExpr::Const(0, NirType::Unknown));
        *operand = PreHirExpr::Cast {
            ty: NirType::Int { bits, signed },
            expr: Box::new(var),
        };
        true
    };
    let mut changed = false;
    match expr {
        PreHirExpr::Cast {
            ty: NirType::Int { bits: to, signed },
            expr: inner,
        } if *to > bits => {
            changed |= view(inner, *signed);
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Div | PreHirBinaryOp::Mod,
            lhs,
            rhs: divisor,
            ..
        } => {
            changed |= view(lhs, binding_signed);
            changed |= view(divisor, binding_signed);
        }
        _ => {}
    }
    for_each_child_expr_mut(expr, &mut |child| {
        changed |= wrap_var_read_otherwise(child, name, rhs, binding, types);
    });
    changed
}

fn inline_single_use_temps_recursive(
    stmts: &mut Vec<PreHirStmt>,
    preserved_temps: &HashSet<&str>,
    use_counts: &HashMap<String, usize>,
    binding_types: Option<&HashMap<String, NirType>>,
) -> bool {
    let mut changed = false;
    let mut to_remove: Vec<bool> = Vec::new();
    // Of this list, built for the first copy that needs a sequential count
    // and kept in step with the substitutions made below.
    let mut mentions: Option<MentionIndex> = None;
    let mut idx = 0usize;
    while idx + 1 < stmts.len() {
        let (name, rhs) = match &stmts[idx] {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } if is_trivial_temp_name(name) => (name.as_str(), rhs),
            _ => {
                idx += 1;
                continue;
            }
        };
        if should_skip_inline_for_preserved_temp(name, preserved_temps) {
            idx += 1;
            continue;
        }

        let prefers_stable_materialization = expr_prefers_stable_materialization(rhs);
        let Some(target_idx) =
            find_inline_forward_target(stmts, idx, name, prefers_stable_materialization)
        else {
            idx += 1;
            continue;
        };
        let target_uses = count_var_uses_in_stmt(&stmts[target_idx], name);
        let total_uses = use_counts.get(name).copied().unwrap_or(0);
        // Pure Var/Const/Cast-of-Var copies: allow when all whole-function uses
        // are covered by the sequential live range up to the forward target.
        // This inlines `t = a; if (t <= 0)` inside loops without treating
        // multi-def or post-loop uses as single-use (loop-carried / CDQ-safe).
        let pure_copy = expr_is_pure_copy_rhs(rhs);
        // Both forms of the budget need `total_uses == target_uses`: with a
        // sequential count it asks for `sequential == target` and `total ==
        // sequential`. The two known numbers are compared first, so the walk
        // to the next redefinition (the rest of the list, for a name assigned
        // once) runs only for a temp the budget can still admit.
        let use_budget_ok = total_uses == target_uses
            && (!pure_copy || {
                let sequential_uses = if stmts.len() < MentionIndex::MIN_STMTS {
                    count_uses_until_redef(stmts, idx, name)
                } else {
                    mentions
                        .get_or_insert_with(|| MentionIndex::build(stmts))
                        .count_uses_until_redef(stmts, idx, name)
                };
                sequential_uses == 0 || sequential_uses == target_uses
            });
        if !use_budget_ok {
            idx += 1;
            continue;
        }
        let predicate_sensitive = stmt_uses_var_in_predicate_position(&stmts[target_idx], name);
        let low_cost_inline = expr_is_low_cost_inline_candidate(rhs);
        if target_uses > 1 && prefers_stable_materialization {
            idx += 1;
            continue;
        }
        if predicate_sensitive && !low_cost_inline {
            idx += 1;
            continue;
        }
        if target_uses > 1 && !low_cost_inline {
            idx += 1;
            continue;
        }
        if target_idx > idx {
            let (left, right) = stmts.split_at_mut(target_idx);
            let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name_ref),
                rhs: rhs_ref,
                ..
            } = &left[idx]
            else {
                unreachable!();
            };
            keep_binding_extension_under_casts(&mut right[0], name_ref, rhs_ref, binding_types);
            replace_var_in_stmt(&mut right[0], name_ref, rhs_ref);
        } else {
            let name_owned = name.to_string();
            let rhs_owned = rhs.clone();
            keep_binding_extension_under_casts(
                &mut stmts[target_idx],
                &name_owned,
                &rhs_owned,
                binding_types,
            );
            replace_var_in_stmt(&mut stmts[target_idx], &name_owned, &rhs_owned);
        }
        if let Some(mentions) = mentions.as_mut() {
            mentions.note_stmt(target_idx, &stmts[target_idx]);
        }
        if to_remove.is_empty() {
            to_remove.resize(stmts.len(), false);
        }
        to_remove[idx] = true;
        changed = true;
        idx += 1;
    }
    if changed {
        retain_unmarked_stmts(stmts, &to_remove);
    }

    for stmt in stmts.iter_mut() {
        match stmt {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
                if !body.is_empty() =>
            {
                changed |= inline_single_use_temps_recursive(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    preserved_temps,
                    use_counts,
                    binding_types,
                );
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(i) = init
                    && let PreHirStmt::Block(b) = &mut **i
                    && !b.is_empty()
                {
                    changed |= inline_single_use_temps_recursive(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(b),
                        preserved_temps,
                        use_counts,
                        binding_types,
                    );
                }
                if let Some(u) = update
                    && let PreHirStmt::Block(b) = &mut **u
                    && !b.is_empty()
                {
                    changed |= inline_single_use_temps_recursive(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(b),
                        preserved_temps,
                        use_counts,
                        binding_types,
                    );
                }
                if !body.is_empty() {
                    changed |= inline_single_use_temps_recursive(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                        preserved_temps,
                        use_counts,
                        binding_types,
                    );
                }
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                if !then_body.is_empty() {
                    changed |= inline_single_use_temps_recursive(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                        preserved_temps,
                        use_counts,
                        binding_types,
                    );
                }
                if !else_body.is_empty() {
                    changed |= inline_single_use_temps_recursive(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                        preserved_temps,
                        use_counts,
                        binding_types,
                    );
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    if !case.body.is_empty() {
                        changed |= inline_single_use_temps_recursive(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                            preserved_temps,
                            use_counts,
                            binding_types,
                        );
                    }
                }
                if !default.is_empty() {
                    changed |= inline_single_use_temps_recursive(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                        preserved_temps,
                        use_counts,
                        binding_types,
                    );
                }
            }
            _ => {}
        }
    }

    changed
}
