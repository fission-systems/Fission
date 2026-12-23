//! Variable renaming helpers shared by normalize passes and preview type hints.

use crate::ir::{PreHirExpr, PreHirLValue, PreHirStmt};

enum RenameLookup<'a> {
    Slice(&'a [(String, String)]),
    Map(rustc_hash::FxHashMap<&'a str, &'a str>),
}

impl<'a> RenameLookup<'a> {
    fn new(renames: &'a [(String, String)]) -> Self {
        if renames.len() < 4 {
            Self::Slice(renames)
        } else {
            let mut map =
                rustc_hash::FxHashMap::with_capacity_and_hasher(renames.len(), Default::default());
            for (from, to) in renames {
                map.entry(from.as_str()).or_insert(to.as_str());
            }
            Self::Map(map)
        }
    }

    fn get(&self, name: &str) -> Option<&str> {
        match self {
            Self::Slice(renames) => renames
                .iter()
                .find(|(from, _)| from == name)
                .map(|(_, to)| to.as_str()),
            Self::Map(map) => map.get(name).copied(),
        }
    }
}

pub fn rename_vars_in_stmts(body: &mut [PreHirStmt], renames: &[(String, String)]) {
    if renames.is_empty() || body.is_empty() {
        return;
    }
    let lookup = RenameLookup::new(renames);
    rename_vars_in_stmts_with(body, &lookup);
}

fn rename_vars_in_stmts_with(body: &mut [PreHirStmt], renames: &RenameLookup<'_>) {
    for stmt in body {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                rename_var_in_lvalue(lhs, renames);
                rename_var_in_expr_with(rhs, renames);
            }
            PreHirStmt::VaStart {
                va_list,
                last_named_param,
            } => {
                rename_var_in_expr_with(va_list, renames);
                rename_var_name(last_named_param, renames);
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                rename_var_in_expr_with(expr, renames)
            }
            PreHirStmt::Block(stmts) => {
                rename_vars_in_stmts_with(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts), renames)
            }
            PreHirStmt::While { cond, body, .. } => {
                rename_var_in_expr_with(cond, renames);
                rename_vars_in_stmts_with(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body), renames);
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                rename_vars_in_stmts_with(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body), renames);
                rename_var_in_expr_with(cond, renames);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init_stmt) = init {
                    rename_vars_in_stmts_with(std::slice::from_mut(init_stmt.as_mut()), renames);
                }
                if let Some(cond_expr) = cond {
                    rename_var_in_expr_with(cond_expr, renames);
                }
                if let Some(update_stmt) = update {
                    rename_vars_in_stmts_with(std::slice::from_mut(update_stmt.as_mut()), renames);
                }
                rename_vars_in_stmts_with(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body), renames);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                rename_var_in_expr_with(expr, renames);
                for case in cases {
                    rename_vars_in_stmts_with(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        renames,
                    );
                }
                rename_vars_in_stmts_with(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    renames,
                );
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                rename_var_in_expr_with(cond, renames);
                rename_vars_in_stmts_with(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    renames,
                );
                rename_vars_in_stmts_with(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    renames,
                );
            }
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

fn rename_var_in_lvalue(lvalue: &mut PreHirLValue, renames: &RenameLookup<'_>) {
    match lvalue {
        PreHirLValue::Var(name) => rename_var_name(name, renames),
        PreHirLValue::Deref { ptr, .. } => rename_var_in_expr_with(ptr, renames),
        PreHirLValue::Index { base, index, .. } => {
            rename_var_in_expr_with(base, renames);
            rename_var_in_expr_with(index, renames);
        }
        PreHirLValue::FieldAccess { base, .. } => rename_var_in_expr_with(base, renames),
    }
}

pub fn rename_var_in_expr(expr: &mut PreHirExpr, renames: &[(String, String)]) {
    if renames.is_empty() {
        return;
    }
    let lookup = RenameLookup::new(renames);
    rename_var_in_expr_with(expr, &lookup);
}

fn rename_var_in_expr_with(expr: &mut PreHirExpr, renames: &RenameLookup<'_>) {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => {
            rename_var_name(name, renames);
        }
        PreHirExpr::AddressOfGlobal(_) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => rename_var_in_expr_with(expr, renames),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            rename_var_in_expr_with(lhs, renames);
            rename_var_in_expr_with(rhs, renames);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            rename_var_in_expr_with(cond, renames);
            rename_var_in_expr_with(then_expr, renames);
            rename_var_in_expr_with(else_expr, renames);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                rename_var_in_expr_with(arg, renames);
            }
        }
        PreHirExpr::PtrOffset { base, .. } => rename_var_in_expr_with(base, renames),
        PreHirExpr::Index { base, index, .. } => {
            rename_var_in_expr_with(base, renames);
            rename_var_in_expr_with(index, renames);
        }
        PreHirExpr::FieldAccess { base, .. } => rename_var_in_expr_with(base, renames),
        PreHirExpr::Const(_, _) => {}
    }
}

/// Rename variable references in a standalone expression.
///
/// This complements [`rename_vars_in_stmts`] for function binding
/// initializers, which live outside the statement body.
pub fn rename_vars_in_expr(expr: &mut PreHirExpr, renames: &[(String, String)]) {
    rename_var_in_expr(expr, renames);
}

/// Rename variable references across both `func.body` and any parameter/local
/// binding `initializer` expressions (does not rename `binding.name` itself).
pub fn rename_vars_in_function_refs(
    func: &mut crate::ir::PreHirFunction,
    renames: &[(String, String)],
) {
    if renames.is_empty() {
        return;
    }
    let lookup = RenameLookup::new(renames);
    if !func.body.is_empty() {
        rename_vars_in_stmts_with(&mut func.body, &lookup);
    }
    for binding in func.params.iter_mut().chain(func.locals.iter_mut()) {
        if let Some(initializer) = binding.initializer.as_mut() {
            rename_var_in_expr_with(initializer, &lookup);
        }
    }
}

fn rename_var_name(name: &mut String, renames: &RenameLookup<'_>) {
    if let Some(replacement) = renames.get(name.as_str()) {
        *name = replacement.to_string();
    }
}

/// Rewrite `PreHirExpr::FieldAccess`/`PreHirLValue::FieldAccess` field names for a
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
/// `renames` is keyed by `(base_var_name, offset)`; only `FieldAccess` nodes
/// whose `base` is exactly `PreHirExpr::Var(base_var_name)` are matched --
/// deliberately narrow, matching the same single-level-of-indirection scope
/// as the `StructField` overlay that motivates this rewrite.
pub fn rewrite_field_access_names_in_stmts(
    body: &mut [PreHirStmt],
    renames: &std::collections::HashMap<(String, u32), String>,
) {
    if renames.is_empty() {
        return;
    }
    for stmt in body {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                rewrite_field_access_names_in_lvalue(lhs, renames);
                rewrite_field_access_names_in_expr(rhs, renames);
            }
            PreHirStmt::VaStart { va_list, .. } => {
                rewrite_field_access_names_in_expr(va_list, renames)
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                rewrite_field_access_names_in_expr(expr, renames)
            }
            PreHirStmt::Block(stmts) => rewrite_field_access_names_in_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts),
                renames,
            ),
            PreHirStmt::While { cond, body, .. } => {
                rewrite_field_access_names_in_expr(cond, renames);
                rewrite_field_access_names_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    renames,
                );
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                rewrite_field_access_names_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    renames,
                );
                rewrite_field_access_names_in_expr(cond, renames);
            }
            PreHirStmt::For {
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
                rewrite_field_access_names_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    renames,
                );
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                rewrite_field_access_names_in_expr(expr, renames);
                for case in cases {
                    rewrite_field_access_names_in_stmts(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        renames,
                    );
                }
                rewrite_field_access_names_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    renames,
                );
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                rewrite_field_access_names_in_expr(cond, renames);
                rewrite_field_access_names_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    renames,
                );
                rewrite_field_access_names_in_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    renames,
                );
            }
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

fn rewrite_field_access_names_in_lvalue(
    lvalue: &mut PreHirLValue,
    renames: &std::collections::HashMap<(String, u32), String>,
) {
    match lvalue {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, .. } => rewrite_field_access_names_in_expr(ptr, renames),
        PreHirLValue::Index { base, index, .. } => {
            rewrite_field_access_names_in_expr(base, renames);
            rewrite_field_access_names_in_expr(index, renames);
        }
        PreHirLValue::FieldAccess {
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
    expr: &mut PreHirExpr,
    renames: &std::collections::HashMap<(String, u32), String>,
) {
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => {
            rewrite_field_access_names_in_expr(expr, renames)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            rewrite_field_access_names_in_expr(lhs, renames);
            rewrite_field_access_names_in_expr(rhs, renames);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            rewrite_field_access_names_in_expr(cond, renames);
            rewrite_field_access_names_in_expr(then_expr, renames);
            rewrite_field_access_names_in_expr(else_expr, renames);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                rewrite_field_access_names_in_expr(arg, renames);
            }
        }
        PreHirExpr::PtrOffset { base, .. } => rewrite_field_access_names_in_expr(base, renames),
        PreHirExpr::Index { base, index, .. } => {
            rewrite_field_access_names_in_expr(base, renames);
            rewrite_field_access_names_in_expr(index, renames);
        }
        PreHirExpr::FieldAccess {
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
    base: &PreHirExpr,
    offset: u32,
    field_name: &mut String,
    renames: &std::collections::HashMap<(String, u32), String>,
) {
    let PreHirExpr::Var(base_name) = base else {
        return;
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
        let mut stmts = vec![PreHirStmt::VaStart {
            va_list: PreHirExpr::Var("ap".to_string()),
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
            PreHirStmt::VaStart {
                va_list,
                last_named_param,
            } => {
                assert_eq!(va_list, &PreHirExpr::Var("args".to_string()));
                assert_eq!(last_named_param, "format");
            }
            _ => panic!("expected VaStart"),
        }
    }

    #[test]
    fn rename_var_in_expr_preserves_addressofglobal() {
        let mut global_expr = PreHirExpr::AddressOfGlobal("g_target".to_string());
        let mut local_expr = PreHirExpr::AddressOfLocal("local_target".to_string());
        let renames = [
            ("g_target".to_string(), "renamed_global".to_string()),
            ("local_target".to_string(), "renamed_local".to_string()),
        ];

        rename_var_in_expr(&mut global_expr, &renames);
        rename_var_in_expr(&mut local_expr, &renames);

        assert_eq!(
            global_expr,
            PreHirExpr::AddressOfGlobal("g_target".to_string())
        );
        assert_eq!(
            local_expr,
            PreHirExpr::AddressOfLocal("renamed_local".to_string())
        );
    }

    #[test]
    fn rename_vars_in_function_refs_updates_body_and_local_initializers() {
        use crate::ir::{NirType, PreHirBinding, PreHirFunction};
        use fission_midend_core::ir::NirBindingOrigin;
        let ptr_ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));
        let mut func = PreHirFunction {
            name: "f".to_string(),
            params: vec![PreHirBinding {
                name: "p_renamed".to_string(),
                ty: ptr_ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![PreHirBinding {
                name: "slot_1".to_string(),
                ty: ptr_ty,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: Some(PreHirExpr::PtrOffset {
                    base: Box::new(PreHirExpr::Var("param_1".to_string())),
                    offset: 1,
                }),
            }],
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Var("param_1".to_string())),
                Default::default(),
            )],
            ..Default::default()
        };

        rename_vars_in_function_refs(
            &mut func,
            &[("param_1".to_string(), "p_renamed".to_string())],
        );
        assert_eq!(
            func.body,
            vec![PreHirStmt::Return(
                Some(PreHirExpr::Var("p_renamed".to_string())),
                Default::default()
            )]
        );
        assert_eq!(
            func.locals[0].initializer,
            Some(PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::Var("p_renamed".to_string())),
                offset: 1,
            })
        );
    }

    #[test]
    fn rename_vars_map_threshold_preserves_first_match_order() {
        let mk_stmts = || {
            vec![
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var("a".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: crate::ir::PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("b".to_string())),
                        rhs: Box::new(PreHirExpr::Var("dup".to_string())),
                        ty: crate::ir::NirType::Unknown,
                    },
                    origin: Default::default(),
                },
                PreHirStmt::Return(Some(PreHirExpr::Var("d".to_string())), Default::default()),
            ]
        };
        let renames = vec![
            ("dup".to_string(), "first_dup".to_string()),
            ("a".to_string(), "a_new".to_string()),
            ("b".to_string(), "b_new".to_string()),
            ("c".to_string(), "c_new".to_string()),
            ("d".to_string(), "d_new".to_string()),
            ("dup".to_string(), "second_dup".to_string()),
        ];

        let mut via_map = mk_stmts();
        rename_vars_in_stmts(&mut via_map, &renames);

        let mut via_slice = mk_stmts();
        let small = RenameLookup::Slice(&renames);
        rename_vars_in_stmts_with(&mut via_slice, &small);

        assert_eq!(via_map, via_slice);
        assert_eq!(
            via_map[1],
            PreHirStmt::Return(
                Some(PreHirExpr::Var("d_new".to_string())),
                Default::default()
            )
        );
    }
}
