//! Variable renaming helpers shared by normalize passes and preview type hints.

use crate::ir::{HirExpr, HirLValue, HirStmt, NirType};

pub fn rename_vars_in_stmts(body: &mut [HirStmt], renames: &[(String, String)]) {
    for stmt in body {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                rename_var_in_lvalue(lhs, renames);
                rename_var_in_expr(rhs, renames);
            }
            HirStmt::VaStart {
                va_list,
                last_named_param,
            } => {
                rename_var_in_expr(va_list, renames);
                rename_var_name(last_named_param, renames);
            }
            HirStmt::Expr(expr, _) | HirStmt::Return(Some(expr), _) => {
                rename_var_in_expr(expr, renames)
            }
            HirStmt::Block(stmts) => rename_vars_in_stmts(stmts, renames),
            HirStmt::While { cond, body, .. } => {
                rename_var_in_expr(cond, renames);
                rename_vars_in_stmts(body, renames);
            }
            HirStmt::DoWhile { body, cond, .. } => {
                rename_vars_in_stmts(body, renames);
                rename_var_in_expr(cond, renames);
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init_stmt) = init {
                    rename_vars_in_stmts(std::slice::from_mut(init_stmt.as_mut()), renames);
                }
                if let Some(cond_expr) = cond {
                    rename_var_in_expr(cond_expr, renames);
                }
                if let Some(update_stmt) = update {
                    rename_vars_in_stmts(std::slice::from_mut(update_stmt.as_mut()), renames);
                }
                rename_vars_in_stmts(body, renames);
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                rename_var_in_expr(expr, renames);
                for case in cases {
                    rename_vars_in_stmts(&mut case.body, renames);
                }
                rename_vars_in_stmts(default, renames);
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                rename_var_in_expr(cond, renames);
                rename_vars_in_stmts(then_body, renames);
                rename_vars_in_stmts(else_body, renames);
            }
            HirStmt::Label(_)
            | HirStmt::Goto(_)
            | HirStmt::Return(None, _)
            | HirStmt::Break
            | HirStmt::Continue => {}
        }
    }
}

fn rename_var_in_lvalue(lvalue: &mut HirLValue, renames: &[(String, String)]) {
    match lvalue {
        HirLValue::Var(name) => rename_var_name(name, renames),
        HirLValue::Deref { ptr, .. } => rename_var_in_expr(ptr, renames),
        HirLValue::Index { base, index, .. } => {
            rename_var_in_expr(base, renames);
            rename_var_in_expr(index, renames);
        }
        HirLValue::FieldAccess { base, .. } => rename_var_in_expr(base, renames),
    }
}

pub fn rename_var_in_expr(expr: &mut HirExpr, renames: &[(String, String)]) {
    match expr {
        HirExpr::Var(name) | HirExpr::AddressOfLocal(name) => {
            rename_var_name(name, renames);
        }
        HirExpr::AddressOfGlobal(_) => {}
        HirExpr::Cast { expr, .. }
        | HirExpr::Unary { expr, .. }
        | HirExpr::Load { ptr: expr, .. }
        | HirExpr::AggregateCopy { src: expr, .. } => rename_var_in_expr(expr, renames),
        HirExpr::Binary { lhs, rhs, .. } => {
            rename_var_in_expr(lhs, renames);
            rename_var_in_expr(rhs, renames);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            rename_var_in_expr(cond, renames);
            rename_var_in_expr(then_expr, renames);
            rename_var_in_expr(else_expr, renames);
        }
        HirExpr::Call { args, .. } => {
            for arg in args {
                rename_var_in_expr(arg, renames);
            }
        }
        HirExpr::PtrOffset { base, .. } => rename_var_in_expr(base, renames),
        HirExpr::Index { base, index, .. } => {
            rename_var_in_expr(base, renames);
            rename_var_in_expr(index, renames);
        }
        HirExpr::FieldAccess { base, .. } => rename_var_in_expr(base, renames),
        HirExpr::Const(_, _) => {}
    }
}

fn rename_var_name(name: &mut String, renames: &[(String, String)]) {
    if let Some((_, replacement)) = renames.iter().find(|(from, _)| from == name) {
        *name = replacement.clone();
    }
}

/// Rewrite `HirExpr::FieldAccess`/`HirLValue::FieldAccess` field names for a
/// specific `(base variable name, byte offset)` key.
///
/// `FieldAccess` nodes are constructed once, during normalize's
/// pointer-arithmetic recovery (`fission-midend-normalize::memory::
/// ptr_arith`), which bakes `field_name` into the AST node at that point --
/// it does not read the name lazily from the base binding's `NirType::
/// Aggregate` fields at print time. So a later pass that wants to rename a
/// field (e.g. overlaying a real debug-info name onto a synthetic
/// `field_8`) must rewrite these already-built AST nodes directly, not just
/// the type-level `StructField` annotation.
///
/// `renames` is keyed by `(base_var_name, offset)`. A base matches when it is
/// a variable or a chain of pointer casts rooted directly at that variable.
/// Other expressions (including pointer arithmetic and indexing) remain
/// deliberately unmatched, preserving the same single-level-of-indirection
/// scope as the `StructField` overlay that motivates this rewrite.
pub fn rewrite_field_access_names_in_stmts(
    body: &mut [HirStmt],
    renames: &std::collections::HashMap<(String, u32), String>,
) {
    if renames.is_empty() {
        return;
    }
    for stmt in body {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                rewrite_field_access_names_in_lvalue(lhs, renames);
                rewrite_field_access_names_in_expr(rhs, renames);
            }
            HirStmt::VaStart { va_list, .. } => {
                rewrite_field_access_names_in_expr(va_list, renames)
            }
            HirStmt::Expr(expr, _) | HirStmt::Return(Some(expr), _) => {
                rewrite_field_access_names_in_expr(expr, renames)
            }
            HirStmt::Block(stmts) => rewrite_field_access_names_in_stmts(stmts, renames),
            HirStmt::While { cond, body, .. } => {
                rewrite_field_access_names_in_expr(cond, renames);
                rewrite_field_access_names_in_stmts(body, renames);
            }
            HirStmt::DoWhile { body, cond, .. } => {
                rewrite_field_access_names_in_stmts(body, renames);
                rewrite_field_access_names_in_expr(cond, renames);
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init_stmt) = init {
                    rewrite_field_access_names_in_stmts(
                        std::slice::from_mut(init_stmt.as_mut()),
                        renames,
                    );
                }
                if let Some(cond_expr) = cond {
                    rewrite_field_access_names_in_expr(cond_expr, renames);
                }
                if let Some(update_stmt) = update {
                    rewrite_field_access_names_in_stmts(
                        std::slice::from_mut(update_stmt.as_mut()),
                        renames,
                    );
                }
                rewrite_field_access_names_in_stmts(body, renames);
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                rewrite_field_access_names_in_expr(expr, renames);
                for case in cases {
                    rewrite_field_access_names_in_stmts(&mut case.body, renames);
                }
                rewrite_field_access_names_in_stmts(default, renames);
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                rewrite_field_access_names_in_expr(cond, renames);
                rewrite_field_access_names_in_stmts(then_body, renames);
                rewrite_field_access_names_in_stmts(else_body, renames);
            }
            HirStmt::Label(_)
            | HirStmt::Goto(_)
            | HirStmt::Return(None, _)
            | HirStmt::Break
            | HirStmt::Continue => {}
        }
    }
}

fn rewrite_field_access_names_in_lvalue(
    lvalue: &mut HirLValue,
    renames: &std::collections::HashMap<(String, u32), String>,
) {
    match lvalue {
        HirLValue::Var(_) => {}
        HirLValue::Deref { ptr, .. } => rewrite_field_access_names_in_expr(ptr, renames),
        HirLValue::Index { base, index, .. } => {
            rewrite_field_access_names_in_expr(base, renames);
            rewrite_field_access_names_in_expr(index, renames);
        }
        HirLValue::FieldAccess {
            base,
            field_name,
            offset,
            ..
        } => {
            apply_field_rename(base, *offset, field_name, renames);
            rewrite_field_access_names_in_expr(base, renames);
        }
    }
}

fn rewrite_field_access_names_in_expr(
    expr: &mut HirExpr,
    renames: &std::collections::HashMap<(String, u32), String>,
) {
    match expr {
        HirExpr::Var(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::Const(_, _) => {}
        HirExpr::Cast { expr, .. }
        | HirExpr::Unary { expr, .. }
        | HirExpr::Load { ptr: expr, .. }
        | HirExpr::AggregateCopy { src: expr, .. } => {
            rewrite_field_access_names_in_expr(expr, renames)
        }
        HirExpr::Binary { lhs, rhs, .. } => {
            rewrite_field_access_names_in_expr(lhs, renames);
            rewrite_field_access_names_in_expr(rhs, renames);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            rewrite_field_access_names_in_expr(cond, renames);
            rewrite_field_access_names_in_expr(then_expr, renames);
            rewrite_field_access_names_in_expr(else_expr, renames);
        }
        HirExpr::Call { args, .. } => {
            for arg in args {
                rewrite_field_access_names_in_expr(arg, renames);
            }
        }
        HirExpr::PtrOffset { base, .. } => rewrite_field_access_names_in_expr(base, renames),
        HirExpr::Index { base, index, .. } => {
            rewrite_field_access_names_in_expr(base, renames);
            rewrite_field_access_names_in_expr(index, renames);
        }
        HirExpr::FieldAccess {
            base,
            field_name,
            offset,
            ..
        } => {
            apply_field_rename(base, *offset, field_name, renames);
            rewrite_field_access_names_in_expr(base, renames);
        }
    }
}

fn apply_field_rename(
    base: &HirExpr,
    offset: u32,
    field_name: &mut String,
    renames: &std::collections::HashMap<(String, u32), String>,
) {
    let mut base = base;
    let base_name = loop {
        match base {
            HirExpr::Var(base_name) => break base_name,
            HirExpr::Cast {
                expr,
                ty: NirType::Ptr(_),
            } => base = expr,
            _ => return,
        }
    };
    if let Some(new_name) = renames.get(&(base_name.clone(), offset)) {
        *field_name = new_name.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rename_vars_renames_vastart_last_named_param() {
        let mut stmts = vec![HirStmt::VaStart {
            va_list: HirExpr::Var("ap".to_string()),
            last_named_param: "param_1".to_string(),
        }];
        rename_vars_in_stmts(
            &mut stmts,
            &[
                ("ap".to_string(), "args".to_string()),
                ("param_1".to_string(), "format".to_string()),
            ],
        );
        match &stmts[0] {
            HirStmt::VaStart {
                va_list,
                last_named_param,
            } => {
                assert_eq!(va_list, &HirExpr::Var("args".to_string()));
                assert_eq!(last_named_param, "format");
            }
            _ => panic!("expected VaStart"),
        }
    }

    #[test]
    fn rename_var_in_expr_preserves_addressofglobal() {
        let mut global_expr = HirExpr::AddressOfGlobal("g_target".to_string());
        let mut local_expr = HirExpr::AddressOfLocal("local_target".to_string());
        let renames = [
            ("g_target".to_string(), "renamed_global".to_string()),
            ("local_target".to_string(), "renamed_local".to_string()),
        ];

        rename_var_in_expr(&mut global_expr, &renames);
        rename_var_in_expr(&mut local_expr, &renames);

        assert_eq!(
            global_expr,
            HirExpr::AddressOfGlobal("g_target".to_string())
        );
        assert_eq!(
            local_expr,
            HirExpr::AddressOfLocal("renamed_local".to_string())
        );
    }
}
