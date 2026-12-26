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
    base: &mut HirExpr,
    offset: u32,
    field_name: &mut String,
    renames: &std::collections::HashMap<(String, u32), String>,
) {
    let mut name_holder: &HirExpr = base;
    let base_name = loop {
        match name_holder {
            HirExpr::Var(base_name) => break base_name,
            HirExpr::Cast {
                expr,
                ty: NirType::Ptr(_),
            } => name_holder = expr,
            _ => return,
        }
    };
    let Some(new_name) = renames.get(&(base_name.clone(), offset)) else {
        return;
    };
    *field_name = new_name.clone();
    rename_cast_fields(base, offset, new_name);
}

/// A cast on the way to the binding names the struct the member is looked up
/// in, so that struct has to declare it under the same name.
fn rename_cast_fields(mut base: &mut HirExpr, offset: u32, new_name: &str) {
    while let HirExpr::Cast {
        expr,
        ty: NirType::Ptr(inner),
    } = base
    {
        if let NirType::Aggregate { fields, .. } = inner.as_mut() {
            for field in fields.iter_mut().filter(|field| field.offset == offset) {
                field.name = new_name.to_string();
            }
        }
        base = expr;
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

    #[test]
    fn a_renamed_field_is_renamed_in_the_cast_that_looks_it_up() {
        // `((struct s64 *)strm)->field_38`: the member is looked up in the
        // cast's struct, so that struct has to declare the new name.
        let field = |name: &str| crate::ir::StructField {
            offset: 56,
            ty: NirType::Unknown,
            name: name.to_string(),
        };
        let cast = |name: &str| HirExpr::Cast {
            ty: NirType::Ptr(Box::new(NirType::Aggregate {
                size: 64,
                fields: vec![field(name)],
            })),
            expr: Box::new(HirExpr::Var("strm".to_string())),
        };
        let access = |name: &str| HirExpr::FieldAccess {
            base: Box::new(cast(name)),
            field_name: name.to_string(),
            offset: 56,
            ty: NirType::Unknown,
        };
        let mut stmts = vec![
            HirStmt::Return(Some(access("field_38")), Default::default()),
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::FieldAccess {
                    base: Box::new(cast("field_38")),
                    field_name: "field_38".to_string(),
                    offset: 56,
                    ty: NirType::Unknown,
                },
                rhs: HirExpr::Var("x".to_string()),
            },
        ];

        rewrite_field_access_names_in_stmts(
            &mut stmts,
            &std::collections::HashMap::from([(("strm".to_string(), 56), "state".to_string())]),
        );

        assert_eq!(
            stmts[0],
            HirStmt::Return(Some(access("state")), Default::default())
        );
        let HirStmt::Assign {
            lhs: HirLValue::FieldAccess {
                base, field_name, ..
            },
            ..
        } = &stmts[1]
        else {
            panic!("{:?}", stmts[1]);
        };
        assert_eq!(
            (field_name.as_str(), base.as_ref()),
            ("state", &cast("state"))
        );
    }
}
