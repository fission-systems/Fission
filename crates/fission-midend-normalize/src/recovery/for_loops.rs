use crate::HashSet;
use crate::prelude::*;

pub fn apply_for_loop_folding(stmts: &mut Vec<PreHirStmt>) -> bool {
    let mut changed = false;

    // Apply to children first
    for stmt in stmts.iter_mut() {
        match stmt {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                changed |= apply_for_loop_folding(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body));
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |=
                    apply_for_loop_folding(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body));
                changed |=
                    apply_for_loop_folding(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body));
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= apply_for_loop_folding(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(
                        &mut case.body,
                    ));
                }
                changed |=
                    apply_for_loop_folding(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default));
            }
            _ => {}
        }
    }

    if stmts.is_empty() {
        return changed;
    }

    let mut new_stmts = Vec::new();
    let mut i = 0;
    while i < stmts.len() {
        if let Some((mut inits, cond, update, body, consumed_init_count)) =
            try_collapse_while_to_for_algorithmic(stmts, i)
        {
            for _ in 0..consumed_init_count {
                if !new_stmts.is_empty() {
                    new_stmts.pop();
                }
            }

            new_stmts.push(PreHirStmt::For {
                // The `while` whose test this `for` keeps.
                origin: stmts[i].origin(),
                init: inits.pop(),
                cond: Some(cond),
                update: update.map(Box::new),
                body: body.into(),
            });
            changed = true;
        } else {
            new_stmts.push(stmts[i].clone());
        }
        i += 1;
    }
    *stmts = new_stmts;
    changed
}

fn try_collapse_while_to_for_algorithmic(
    stmts: &[PreHirStmt],
    idx: usize,
) -> Option<(
    Vec<Box<PreHirStmt>>,
    PreHirExpr,
    Option<PreHirStmt>,
    Vec<PreHirStmt>,
    usize,
)> {
    let stmt = &stmts[idx];

    let (cond, mut body) = match stmt {
        PreHirStmt::While { cond, body, .. } => (cond.clone(), (**body).clone()),
        _ => return None,
    };

    let mut vars = HashSet::default();
    collect_cond_vars(&cond, &mut vars);
    if vars.is_empty() {
        return None;
    }

    // ALGORITHMIC SAFETY CHECK:
    // In Fission AST, a `Continue` statement explicitly bypasses the rest of the loop
    // and jumps to the condition block. If we extract an `update` statement into the For loop update field,
    // the semantic effect of `Continue` changes to jump to the `update` block instead!
    // Thus, an algorithmic check MUST ensure no inner `Continue` statements break the backward dominance of update.
    if stmt_list_contains_continue(&body) {
        return None;
    }

    let mut body_writes = HashSet::default();
    collect_written_vars(&body, &mut body_writes);

    let mut update = None;
    let mut update_var = None;
    if let Some(last) = body.last() {
        if is_var_modification(last, &vars) {
            if let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } = last
            {
                update_var = Some(name.clone());
            }
            update = Some(body.pop().unwrap());
        }
    }

    // ALGORITHMIC UPWARD CODE MOTION CHECK:
    // Scan backwards strictly enforcing independence (dataflow preservation).
    // The initializer MUST target the induction variable:
    // - If update was extracted, init MUST match that same induction variable.
    // - If update was not extracted, init MUST be a variable modified in the loop body (when multiple condition vars exist),
    //   preventing invariant loop bounds (e.g. `n = 10` in `while (i < n)`) from being stolen as `init`.
    let mut inits = Vec::new();
    let mut consumed_idx = 0;

    let mut scan_idx = idx;
    while scan_idx > 0 {
        scan_idx -= 1;
        let prev_stmt = &stmts[scan_idx];

        if let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            ..
        } = prev_stmt
        {
            if vars.contains(name) {
                let is_iv = if let Some(ref iv) = update_var {
                    name == iv
                } else {
                    body_writes.contains(name)
                };

                if is_iv {
                    inits.push(Box::new(prev_stmt.clone()));
                    consumed_idx += 1;
                    break;
                } else {
                    // Loop invariant limit or unrelated assignment: stop upward motion.
                    break;
                }
            } else {
                break;
            }
        } else {
            // Block upward reach if the statement contains side effects, control flow, or reads our vars.
            // Since we do not have a robust dependency checker here, breaking early is the only sound algorithmic choice.
            break;
        }
    }

    if inits.is_empty() && update.is_none() {
        return None;
    }

    Some((inits, cond, update, body, consumed_idx))
}

pub(super) fn stmt_list_contains_continue_pub(stmts: &[PreHirStmt]) -> bool {
    stmt_list_contains_continue(stmts)
}

fn stmt_list_contains_continue(stmts: &[PreHirStmt]) -> bool {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Continue => return true,
            PreHirStmt::Block(b) => {
                if stmt_list_contains_continue(b) {
                    return true;
                }
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                if stmt_list_contains_continue(then_body) || stmt_list_contains_continue(else_body)
                {
                    return true;
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for c in cases {
                    if stmt_list_contains_continue(&c.body) {
                        return true;
                    }
                }
                if stmt_list_contains_continue(default) {
                    return true;
                }
            }
            // `Continue` in a nested loop refers to the nested loop, not the outer one.
            PreHirStmt::While { .. } | PreHirStmt::DoWhile { .. } | PreHirStmt::For { .. } => {}
            _ => {}
        }
    }
    false
}

fn collect_cond_vars(expr: &PreHirExpr, vars: &mut HashSet<String>) {
    match expr {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => {
            vars.insert(name.clone());
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => collect_cond_vars(expr, vars),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_cond_vars(lhs, vars);
            collect_cond_vars(rhs, vars);
        }
        PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
            collect_cond_vars(base, vars)
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_cond_vars(base, vars);
            collect_cond_vars(index, vars);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_cond_vars(cond, vars);
            collect_cond_vars(then_expr, vars);
            collect_cond_vars(else_expr, vars);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_cond_vars(arg, vars);
            }
        }
        _ => {}
    }
}

fn is_var_modification(stmt: &PreHirStmt, vars: &HashSet<String>) -> bool {
    let PreHirStmt::Assign { lhs, .. } = stmt else {
        return false;
    };
    let PreHirLValue::Var(name) = lhs else {
        return false;
    };
    vars.contains(name)
}

fn collect_written_vars(stmts: &[PreHirStmt], written: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => {
                written.insert(name.clone());
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                collect_written_vars(body, written);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_written_vars(then_body, written);
                collect_written_vars(else_body, written);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_written_vars(&case.body, written);
                }
                collect_written_vars(default, written);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: true,
        }
    }

    #[test]
    fn for_loop_recovery_does_not_steal_invariant_bound_as_init() {
        let mut func = PreHirFunction {
            name: "test_invariant_bound".to_string(),
            locals: vec![
                PreHirBinding {
                    name: "i".to_string(),
                    ty: int_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
                PreHirBinding {
                    name: "n".to_string(),
                    ty: int_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
            ],
            return_type: int_ty(),
            body: vec![
                // n = 10; (loop invariant bound)
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("n".to_string()),
                    rhs: PreHirExpr::Const(10, int_ty()),
                },
                // while (i < n) { i = i + 1; }
                PreHirStmt::While {
                    origin: Default::default(),
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::SLt,
                        lhs: Box::new(PreHirExpr::Var("i".to_string())),
                        rhs: Box::new(PreHirExpr::Var("n".to_string())),
                        ty: NirType::Bool,
                    },
                    body: vec![PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("i".to_string()),
                        rhs: PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(PreHirExpr::Var("i".to_string())),
                            rhs: Box::new(PreHirExpr::Const(1, int_ty())),
                            ty: int_ty(),
                        },
                    }]
                    .into(),
                },
            ],
            ..Default::default()
        };

        // When only `n = 10` precedes `while (i < n)`, `n` must NOT be stolen as `init` for `for`.
        let recovered = apply_for_loop_folding(&mut func.body);
        assert!(recovered);
        // It forms a for loop with update `i = i + 1`, BUT `init` must be None (not `n = 10`).
        // `n = 10` remains intact before the loop!
        assert_eq!(func.body.len(), 2);
        assert!(matches!(
            func.body[0],
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(ref n),
                ..
            } if n == "n"
        ));
        let PreHirStmt::For { init, .. } = &func.body[1] else {
            panic!("expected for loop");
        };
        assert!(
            init.is_none(),
            "loop invariant bound must not be stolen as init"
        );
    }

    #[test]
    fn for_loop_recovery_matches_matching_induction_var_init() {
        let mut func = PreHirFunction {
            name: "test_matching_iv".to_string(),
            locals: vec![PreHirBinding {
                name: "i".to_string(),
                ty: int_ty(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            return_type: int_ty(),
            body: vec![
                // i = 0;
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("i".to_string()),
                    rhs: PreHirExpr::Const(0, int_ty()),
                },
                // while (i < 10) { i = i + 1; }
                PreHirStmt::While {
                    origin: Default::default(),
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::SLt,
                        lhs: Box::new(PreHirExpr::Var("i".to_string())),
                        rhs: Box::new(PreHirExpr::Const(10, int_ty())),
                        ty: NirType::Bool,
                    },
                    body: vec![PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("i".to_string()),
                        rhs: PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(PreHirExpr::Var("i".to_string())),
                            rhs: Box::new(PreHirExpr::Const(1, int_ty())),
                            ty: int_ty(),
                        },
                    }]
                    .into(),
                },
            ],
            ..Default::default()
        };

        let recovered = apply_for_loop_folding(&mut func.body);
        assert!(recovered);
        assert_eq!(func.body.len(), 1);
        let PreHirStmt::For { init, .. } = &func.body[0] else {
            panic!("expected for loop");
        };
        assert!(init.is_some(), "matching iv init should be folded");
    }

    #[test]
    fn for_loop_recovery_does_not_steal_invariant_bound_with_indexed_lhs() {
        let mut func = PreHirFunction {
            name: "test_invariant_bound_indexed".to_string(),
            locals: vec![
                PreHirBinding {
                    name: "i".to_string(),
                    ty: int_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
                PreHirBinding {
                    name: "limit".to_string(),
                    ty: int_ty(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
            ],
            return_type: int_ty(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("limit".to_string()),
                    rhs: PreHirExpr::Const(10, int_ty()),
                },
                PreHirStmt::While {
                    origin: Default::default(),
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::SLt,
                        lhs: Box::new(PreHirExpr::Index {
                            base: Box::new(PreHirExpr::Var("arr".to_string())),
                            index: Box::new(PreHirExpr::Var("i".to_string())),
                            elem_ty: int_ty(),
                        }),
                        rhs: Box::new(PreHirExpr::Var("limit".to_string())),
                        ty: NirType::Bool,
                    },
                    body: vec![PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("i".to_string()),
                        rhs: PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(PreHirExpr::Var("i".to_string())),
                            rhs: Box::new(PreHirExpr::Const(1, int_ty())),
                            ty: int_ty(),
                        },
                    }]
                    .into(),
                },
            ],
            ..Default::default()
        };

        let _ = apply_for_loop_folding(&mut func.body);
        assert!(
            matches!(
                &func.body[0],
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(n),
                    ..
                } if n == "limit"
            ),
            "invariant `limit = 10` must stay outside For.init: {:?}",
            func.body
        );
    }
}
