//! Post-assignment value representative recovery.
//!
//! The HIR builder lowers p-code SSA values into mutable C-like variables.  In
//! straight-line regions, a branch condition can still contain the exact pure
//! expression that was just assigned to a representative variable:
//!
//! ```text
//! x = x + 2;
//! if (x + 2 - end) goto loop;
//! ```
//!
//! In the original SSA value graph the condition consumes the assigned value,
//! not the post-assignment C expression `x + 2`.  This pass tracks pure
//! expression representatives inside a single straight-line statement list and
//! rewrites control expressions to use the latest representative.
//!
//! `x + 2` after `x = x + 2` is the stale reading only in a condition, where
//! the flags of the addition are what is tested. A stored, returned or passed
//! `x + 2` adds again, and an assignment that does not read its own variable
//! is the only one that can stand for a value there.

use super::super::analysis::expr_key::{PureExprMap, invalidate_pure_map, pure_expr_key};
use crate::HashSet;
use crate::prelude::*;

pub fn apply_post_assign_value_representative_pass(func: &mut PreHirFunction) -> bool {
    let addr_taken = crate::analysis::exposure::exposed_locals(func);
    let mut reps = PureExprMap::default();
    stabilize_stmts(&mut func.body, &mut reps, &addr_taken)
}

/// What an expression is read for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    Condition,
    Value,
}

fn expr_has_call_pa(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { .. } => true,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => expr_has_call_pa(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_has_call_pa(lhs) || expr_has_call_pa(rhs),
        PreHirExpr::Index { base, index, .. } => expr_has_call_pa(base) || expr_has_call_pa(index),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => expr_has_call_pa(cond) || expr_has_call_pa(then_expr) || expr_has_call_pa(else_expr),
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
    }
}

fn lvalue_base_var_pa(lhs: &PreHirLValue) -> Option<&str> {
    let mut cur = match lhs {
        PreHirLValue::Var(_) | PreHirLValue::Deref { .. } => return None,
        PreHirLValue::Index { base, .. } | PreHirLValue::FieldAccess { base, .. } => base.as_ref(),
    };
    loop {
        match cur {
            PreHirExpr::Var(name) => return Some(name.as_str()),
            PreHirExpr::FieldAccess { base, .. }
            | PreHirExpr::Index { base, .. }
            | PreHirExpr::Cast { expr: base, .. } => cur = base,
            _ => return None,
        }
    }
}

fn collect_modified_in_stmt(
    stmt: &PreHirStmt,
    touches_addr_taken: &mut bool,
    out: &mut HashSet<String>,
) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                PreHirLValue::Var(name) => {
                    out.insert(name.clone());
                }
                PreHirLValue::Deref { .. } => {
                    *touches_addr_taken = true;
                }
                PreHirLValue::Index { .. } | PreHirLValue::FieldAccess { .. } => {
                    if let Some(root) = lvalue_base_var_pa(lhs) {
                        out.insert(root.to_string());
                    }
                    *touches_addr_taken = true;
                }
            }
            if expr_has_call_pa(rhs) {
                *touches_addr_taken = true;
            }
        }
        PreHirStmt::VaStart { va_list, .. } => {
            if let PreHirExpr::Var(name) = va_list {
                out.insert(name.clone());
            }
            *touches_addr_taken = true;
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            if expr_has_call_pa(expr) {
                *touches_addr_taken = true;
            }
        }
        PreHirStmt::Block(body) => collect_modified_in_stmts(body, touches_addr_taken, out),
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            if expr_has_call_pa(cond) {
                *touches_addr_taken = true;
            }
            collect_modified_in_stmts(body, touches_addr_taken, out);
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            if expr_has_call_pa(cond) {
                *touches_addr_taken = true;
            }
            collect_modified_in_stmts(then_body, touches_addr_taken, out);
            collect_modified_in_stmts(else_body, touches_addr_taken, out);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                collect_modified_in_stmt(init, touches_addr_taken, out);
            }
            if let Some(cond) = cond
                && expr_has_call_pa(cond)
            {
                *touches_addr_taken = true;
            }
            collect_modified_in_stmts(body, touches_addr_taken, out);
            if let Some(update) = update {
                collect_modified_in_stmt(update, touches_addr_taken, out);
            }
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            if expr_has_call_pa(expr) {
                *touches_addr_taken = true;
            }
            for case in cases {
                collect_modified_in_stmts(&case.body, touches_addr_taken, out);
            }
            collect_modified_in_stmts(default, touches_addr_taken, out);
        }
        PreHirStmt::Return(None, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

fn collect_modified_in_stmts(
    stmts: &[PreHirStmt],
    touches_addr_taken: &mut bool,
    out: &mut HashSet<String>,
) {
    for stmt in stmts {
        collect_modified_in_stmt(stmt, touches_addr_taken, out);
    }
}

fn invalidate_vars(reps: &mut PureExprMap, vars: &HashSet<String>) {
    if reps.is_empty() || vars.is_empty() {
        return;
    }
    for var in vars {
        invalidate_pure_map(reps, var);
        invalidate_representative(reps, var);
    }
}

fn stabilize_stmts(
    stmts: &mut [PreHirStmt],
    reps: &mut PureExprMap,
    addr_taken: &HashSet<String>,
) -> bool {
    let mut changed = false;
    for stmt in stmts {
        changed |= stabilize_stmt(stmt, reps, addr_taken);
    }
    changed
}

fn stabilize_stmt(
    stmt: &mut PreHirStmt,
    reps: &mut PureExprMap,
    addr_taken: &HashSet<String>,
) -> bool {
    let mut changed = false;
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            if let PreHirLValue::Var(name) = lhs {
                if expr_has_call_pa(rhs) {
                    invalidate_vars(reps, addr_taken);
                }
                if !reps.is_empty() {
                    invalidate_pure_map(reps, name);
                    invalidate_representative(reps, name);
                }
                if !matches!(
                    rhs,
                    PreHirExpr::Var(_)
                        | PreHirExpr::AddressOfGlobal(_)
                        | PreHirExpr::AddressOfLocal(_)
                        | PreHirExpr::Const(_, _)
                ) && let Some(key) = pure_expr_key(rhs)
                {
                    reps.insert(key, name.clone());
                }
            } else {
                changed |= stabilize_lvalue(lhs, reps);
                changed |= stabilize_expr(rhs, reps, Use::Value);
                if !reps.is_empty() {
                    if let Some(root) = lvalue_base_var_pa(lhs) {
                        invalidate_pure_map(reps, root);
                        invalidate_representative(reps, root);
                    }
                    invalidate_vars(reps, addr_taken);
                }
            }
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= stabilize_expr(cond, reps, Use::Condition);
            if expr_has_call_pa(cond) {
                invalidate_vars(reps, addr_taken);
            }
            if !then_body.is_empty() && !else_body.is_empty() {
                let mut then_reps = reps.clone();
                changed |= stabilize_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    &mut then_reps,
                    addr_taken,
                );
                changed |= stabilize_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    reps,
                    addr_taken,
                );
            } else if !then_body.is_empty() {
                changed |= stabilize_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    reps,
                    addr_taken,
                );
            } else if !else_body.is_empty() {
                changed |= stabilize_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    reps,
                    addr_taken,
                );
            }
            reps.clear();
        }
        PreHirStmt::While { cond, body, .. } => {
            if !reps.is_empty() {
                let mut modified = HashSet::default();
                let mut touches_addr_taken = expr_has_call_pa(cond);
                collect_modified_in_stmts(body, &mut touches_addr_taken, &mut modified);
                invalidate_vars(reps, &modified);
                if touches_addr_taken {
                    invalidate_vars(reps, addr_taken);
                }
                changed |= stabilize_expr(cond, reps, Use::Condition);
                if expr_has_call_pa(cond) {
                    invalidate_vars(reps, addr_taken);
                }
            }
            if !body.is_empty() {
                changed |= stabilize_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    reps,
                    addr_taken,
                );
            }
            reps.clear();
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            if !reps.is_empty() {
                let mut modified = HashSet::default();
                let mut touches_addr_taken = expr_has_call_pa(cond);
                collect_modified_in_stmts(body, &mut touches_addr_taken, &mut modified);
                invalidate_vars(reps, &modified);
                if touches_addr_taken {
                    invalidate_vars(reps, addr_taken);
                }
            }
            if !body.is_empty() {
                changed |= stabilize_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    reps,
                    addr_taken,
                );
            }
            changed |= stabilize_expr(cond, reps, Use::Condition);
            reps.clear();
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                changed |= stabilize_stmt(init, reps, addr_taken);
            }
            if !reps.is_empty() {
                let mut modified = HashSet::default();
                let mut touches_addr_taken = cond.as_ref().is_some_and(expr_has_call_pa);
                collect_modified_in_stmts(body, &mut touches_addr_taken, &mut modified);
                if let Some(update) = update.as_ref() {
                    collect_modified_in_stmt(update, &mut touches_addr_taken, &mut modified);
                }
                invalidate_vars(reps, &modified);
                if touches_addr_taken {
                    invalidate_vars(reps, addr_taken);
                }
                if let Some(cond) = cond {
                    changed |= stabilize_expr(cond, reps, Use::Condition);
                    if expr_has_call_pa(cond) {
                        invalidate_vars(reps, addr_taken);
                    }
                }
            }
            if !body.is_empty() {
                changed |= stabilize_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    reps,
                    addr_taken,
                );
            }
            if let Some(update) = update {
                changed |= stabilize_stmt(update, reps, addr_taken);
            }
            reps.clear();
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= stabilize_expr(expr, reps, Use::Condition);
            if expr_has_call_pa(expr) {
                invalidate_vars(reps, addr_taken);
            }
            let default_non_empty = !default.is_empty();
            let last_non_empty_case = cases.iter().rposition(|c| !c.body.is_empty());
            for (idx, case) in cases.iter_mut().enumerate() {
                if case.body.is_empty() {
                    continue;
                }
                if default_non_empty || Some(idx) != last_non_empty_case {
                    let mut case_reps = reps.clone();
                    changed |= stabilize_stmts(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        &mut case_reps,
                        addr_taken,
                    );
                } else {
                    changed |= stabilize_stmts(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        reps,
                        addr_taken,
                    );
                }
            }
            if default_non_empty {
                changed |= stabilize_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    reps,
                    addr_taken,
                );
            }
            reps.clear();
        }
        PreHirStmt::Block(body) => {
            if !body.is_empty() {
                changed |= stabilize_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    reps,
                    addr_taken,
                );
            }
        }
        PreHirStmt::VaStart { va_list: expr, .. } => {
            changed |= stabilize_expr(expr, reps, Use::Value);
            if !reps.is_empty() {
                if let PreHirExpr::Var(name) = expr {
                    invalidate_pure_map(reps, name);
                    invalidate_representative(reps, name);
                }
                invalidate_vars(reps, addr_taken);
            }
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            changed |= stabilize_expr(expr, reps, Use::Value);
            if expr_has_call_pa(expr) {
                invalidate_vars(reps, addr_taken);
            }
        }
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {
            reps.clear();
        }
    }
    changed
}

fn stabilize_lvalue(lhs: &mut PreHirLValue, reps: &PureExprMap) -> bool {
    if reps.is_empty() {
        return false;
    }
    match lhs {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, .. } => stabilize_expr(ptr, reps, Use::Value),
        PreHirLValue::Index { base, index, .. } => {
            let base_changed = stabilize_expr(base, reps, Use::Value);
            let index_changed = stabilize_expr(index, reps, Use::Value);
            base_changed || index_changed
        }
        PreHirLValue::FieldAccess { base, .. } => stabilize_expr(base, reps, Use::Value),
    }
}

fn stabilize_expr(expr: &mut PreHirExpr, reps: &PureExprMap, read_for: Use) -> bool {
    if reps.is_empty() {
        return false;
    }
    if let Some(key) = pure_expr_key(expr) {
        if let Some(name) = reps.get(&key)
            && (read_for == Use::Condition || !key.contains(&format!("V({name})")))
        {
            *expr = PreHirExpr::Var(name.clone());
            return true;
        }
    }

    let mut changed = false;
    match expr {
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => {
            changed |= stabilize_expr(expr, reps, read_for);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            changed |= stabilize_expr(lhs, reps, read_for);
            changed |= stabilize_expr(rhs, reps, read_for);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                changed |= stabilize_expr(arg, reps, Use::Value);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= stabilize_expr(base, reps, read_for);
            changed |= stabilize_expr(index, reps, read_for);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= stabilize_expr(cond, reps, read_for);
            changed |= stabilize_expr(then_expr, reps, read_for);
            changed |= stabilize_expr(else_expr, reps, read_for);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
    changed
}

fn invalidate_representative(map: &mut PureExprMap, defined_var: &str) {
    map.retain(|_, representative| representative != defined_var);
}

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent

    fn int(bits: u32) -> NirType {
        NirType::Int {
            bits,
            signed: false,
        }
    }

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    #[test]
    fn stabilizes_self_referential_assignment_before_do_while_condition() {
        let mut func = PreHirFunction {
            name: "test_post_assign_do_while".to_string(),
            int_param_offsets: Vec::new(),
            return_type: NirType::Unknown,
            body: vec![PreHirStmt::DoWhile {
                origin: Default::default(),
                body: vec![PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("p".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(var("p")),
                        rhs: Box::new(PreHirExpr::Const(2, int(64))),
                        ty: int(64),
                    },
                }]
                .into(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sub,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(var("p")),
                        rhs: Box::new(PreHirExpr::Const(2, int(64))),
                        ty: int(64),
                    }),
                    rhs: Box::new(var("end")),
                    ty: int(64),
                },
            }],
            ..Default::default()
        };

        assert!(apply_post_assign_value_representative_pass(&mut func));
        let PreHirStmt::DoWhile { cond, .. } = &func.body[0] else {
            panic!("expected do-while");
        };
        let PreHirExpr::Binary { lhs, .. } = cond else {
            panic!("expected binary condition");
        };
        assert_eq!(lhs.as_ref(), &var("p"));
    }

    #[test]
    fn stabilizes_self_referential_assignment_before_if_condition() {
        let mut func = PreHirFunction {
            name: "test_post_assign_if".to_string(),
            int_param_offsets: Vec::new(),
            return_type: NirType::Unknown,
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("i".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(var("i")),
                        rhs: Box::new(PreHirExpr::Const(1, int(32))),
                        ty: int(32),
                    },
                },
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Sub,
                        lhs: Box::new(var("rows")),
                        rhs: Box::new(PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(var("i")),
                            rhs: Box::new(PreHirExpr::Const(1, int(32))),
                            ty: int(32),
                        }),
                        ty: int(32),
                    },
                    then_body: vec![PreHirStmt::Goto("loop".to_string())].into(),
                    else_body: vec![].into(),
                },
            ],
            ..Default::default()
        };

        assert!(apply_post_assign_value_representative_pass(&mut func));
        let PreHirStmt::If { cond, .. } = &func.body[1] else {
            panic!("expected if");
        };
        let PreHirExpr::Binary { rhs, .. } = cond else {
            panic!("expected binary condition");
        };
        assert_eq!(rhs.as_ref(), &var("i"));
    }

    #[test]
    fn invalidates_representative_when_representative_var_is_reassigned() {
        let mut func = PreHirFunction {
            name: "test_post_assign_invalidation".to_string(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("r".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(var("a")),
                        rhs: Box::new(var("b")),
                        ty: int(32),
                    },
                },
                // r is reassigned
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("r".to_string()),
                    rhs: PreHirExpr::Const(10, int(32)),
                },
                // if (a + b) must NOT be rewritten to if (r)
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(var("a")),
                        rhs: Box::new(var("b")),
                        ty: int(32),
                    },
                    then_body: vec![PreHirStmt::Return(None, Default::default())].into(),
                    else_body: vec![].into(),
                },
            ],
            ..Default::default()
        };

        apply_post_assign_value_representative_pass(&mut func);
        let PreHirStmt::If { cond, .. } = &func.body[2] else {
            panic!()
        };
        assert!(matches!(cond, PreHirExpr::Binary { .. }));
    }

    #[test]
    fn does_not_carry_pre_loop_representative_when_loop_mutates_operand() {
        let add_ab = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(var("a")),
            rhs: Box::new(var("b")),
            ty: int(32),
        };
        let mut func = PreHirFunction {
            name: "test_post_assign_while_invalidation".to_string(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("r".to_string()),
                    rhs: add_ab.clone(),
                },
                PreHirStmt::While {
                    origin: Default::default(),
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Lt,
                        lhs: Box::new(add_ab),
                        rhs: Box::new(var("n")),
                        ty: NirType::Bool,
                    },
                    body: vec![PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("a".to_string()),
                        rhs: PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(var("a")),
                            rhs: Box::new(PreHirExpr::Const(1, int(32))),
                            ty: int(32),
                        },
                    }]
                    .into(),
                },
            ],
            ..Default::default()
        };

        assert!(!apply_post_assign_value_representative_pass(&mut func));
        let PreHirStmt::While { cond, .. } = &func.body[1] else {
            panic!("expected while");
        };
        let PreHirExpr::Binary { lhs, .. } = cond else {
            panic!("expected binary cond");
        };
        assert!(matches!(
            lhs.as_ref(),
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                ..
            }
        ));
    }

    #[test]
    fn does_not_carry_pre_loop_representative_into_do_while_or_for_when_mutated() {
        let add_ab = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(var("a")),
            rhs: Box::new(var("b")),
            ty: int(32),
        };
        let mut func = PreHirFunction {
            name: "test_post_assign_do_for_invalidation".to_string(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("r".to_string()),
                    rhs: add_ab.clone(),
                },
                PreHirStmt::DoWhile {
                    origin: Default::default(),
                    body: vec![
                        PreHirStmt::If {
                            origin: Default::default(),
                            cond: PreHirExpr::Binary {
                                op: PreHirBinaryOp::Lt,
                                lhs: Box::new(add_ab.clone()),
                                rhs: Box::new(var("n")),
                                ty: NirType::Bool,
                            },
                            then_body: vec![PreHirStmt::Break].into(),
                            else_body: vec![].into(),
                        },
                        PreHirStmt::Assign {
                            origin: Default::default(),
                            lhs: PreHirLValue::Var("a".to_string()),
                            rhs: PreHirExpr::Binary {
                                op: PreHirBinaryOp::Add,
                                lhs: Box::new(var("a")),
                                rhs: Box::new(PreHirExpr::Const(1, int(32))),
                                ty: int(32),
                            },
                        },
                    ]
                    .into(),
                    cond: PreHirExpr::Const(1, int(32)),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("r2".to_string()),
                    rhs: add_ab.clone(),
                },
                PreHirStmt::For {
                    origin: Default::default(),
                    init: None,
                    cond: Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Lt,
                        lhs: Box::new(add_ab),
                        rhs: Box::new(var("n")),
                        ty: NirType::Bool,
                    }),
                    update: Some(Box::new(PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("b".to_string()),
                        rhs: PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(var("b")),
                            rhs: Box::new(PreHirExpr::Const(1, int(32))),
                            ty: int(32),
                        },
                    })),
                    body: vec![].into(),
                },
            ],
            ..Default::default()
        };

        assert!(!apply_post_assign_value_representative_pass(&mut func));
    }

    #[test]
    fn empty_reps_loop_and_single_arm_if_preserve_post_assign_semantics() {
        let add_ab = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(var("a")),
            rhs: Box::new(var("b")),
            ty: int(32),
        };
        let mut func = PreHirFunction {
            name: "test_post_assign_single_arm_and_empty_loop".to_string(),
            body: vec![PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Const(1, NirType::Bool),
                body: vec![
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("r".to_string()),
                        rhs: add_ab.clone(),
                    },
                    PreHirStmt::If {
                        origin: Default::default(),
                        cond: add_ab,
                        then_body: vec![PreHirStmt::Break].into(),
                        else_body: vec![].into(),
                    },
                ]
                .into(),
            }],
            ..Default::default()
        };
        assert!(apply_post_assign_value_representative_pass(&mut func));
        let PreHirStmt::While { body, .. } = &func.body[0] else {
            panic!("expected while");
        };
        let PreHirStmt::If { cond, .. } = &body[1] else {
            panic!("expected if");
        };
        assert_eq!(cond, &var("r"));
    }

    /// `lea rsi, [rdi + rdx]` after `add rdx, rdi`: the second sum is not the
    /// first.
    #[test]
    fn a_sum_with_the_assigned_variable_is_added_again_where_its_value_is_used() {
        let sum = || PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(var("x")),
            rhs: Box::new(var("y")),
            ty: int(64),
        };
        let call = || PreHirExpr::Call {
            origin: Default::default(),
            target: "g".to_string(),
            args: vec![sum(), var("x")],
            ty: int(64),
        };
        let store = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(var("p")),
                ty: int(64),
            },
            rhs: sum(),
        };
        let uses = vec![
            PreHirStmt::Expr(call(), Default::default()),
            store,
            PreHirStmt::If {
                origin: Default::default(),
                cond: call(),
                then_body: vec![].into(),
                else_body: vec![].into(),
            },
            PreHirStmt::Return(Some(sum()), Default::default()),
        ];
        for reader in uses {
            let assigned = |name: &str| PreHirFunction {
                name: "test_post_assign_value_use".to_string(),
                body: vec![
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var(name.to_string()),
                        rhs: sum(),
                    },
                    reader.clone(),
                ],
                ..Default::default()
            };
            let mut func = assigned("x");
            assert!(!apply_post_assign_value_representative_pass(&mut func));
            assert_eq!(func.body[1], reader);

            let mut func = assigned("z");
            assert!(apply_post_assign_value_representative_pass(&mut func));
            assert_ne!(func.body[1], reader);
        }
    }
}
