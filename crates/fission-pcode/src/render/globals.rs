//! Global symbol recovery before print (name aliases / pointer sugar).
//!
//! Mutates the structured tree for presentation of known globals only.
//! Does not perform semantic recovery beyond address→name rewrites.

use super::{HirExpr, HirFunction, HirLValue, HirStmt, MlilPreviewOptions};
use fission_midend_core::ir::NirType;
use std::collections::{HashMap, HashSet};

/// Known globals by address, and the byte size of each named object.
struct Globals {
    names: HashMap<u64, String>,
    sizes: HashMap<String, u64>,
}

impl Globals {
    /// A name is the whole object: an access of another width through its
    /// address stays an access through its address. `*(uint *)&g` on an
    /// 8-byte `g` reads or writes 4 bytes; `g` would be all 8.
    fn names_whole_object(&self, name: &str, access: &NirType) -> bool {
        match (self.sizes.get(name), super::printer::type_byte_size(access)) {
            (Some(&size), Some(width)) => size == u64::from(width),
            _ => true,
        }
    }
}

pub(crate) fn recover_global_symbol_accesses(hir: &mut HirFunction, options: &MlilPreviewOptions) {
    let names = global_symbol_name_map(hir, options);
    if names.is_empty() {
        return;
    }
    // Several globals can share a name (file-scope statics of different
    // translation units), and a name-keyed map keeps one of them. Visiting in
    // address order makes the kept one the same on every run, and the same one
    // `global_decl_types` declares; iterating the `HashMap` let the size check
    // below see 8 bytes on one run and 45 on the next.
    let sizes = globals_in_address_order(&names)
        .filter_map(|(addr, name)| Some((name.clone(), *options.global_sizes.get(&addr)?)))
        .collect();
    let globals = Globals { names, sizes };
    let mut aliases = HashMap::new();
    recover_global_symbol_accesses_in_stmts(&mut hir.body, &globals, &mut aliases);
}

/// `globals` sorted by address. A name-keyed map built from this keeps the
/// highest-addressed global of each name, deterministically.
pub(crate) fn globals_in_address_order(
    globals: &HashMap<u64, String>,
) -> impl Iterator<Item = (u64, &String)> {
    let mut by_address: Vec<(u64, &String)> =
        globals.iter().map(|(addr, name)| (*addr, name)).collect();
    by_address.sort_unstable_by_key(|(addr, _)| *addr);
    by_address.into_iter()
}

fn global_symbol_name_map(hir: &HirFunction, options: &MlilPreviewOptions) -> HashMap<u64, String> {
    options
        .global_names
        .iter()
        .filter(|(_, name)| is_c_identifier(name))
        .filter(|(_, name)| {
            name.as_str() != hir.name
                && !hir.params.iter().any(|binding| binding.name == **name)
                && !hir.locals.iter().any(|binding| binding.name == **name)
        })
        .map(|(addr, name)| (*addr, name.clone()))
        .collect()
}

fn recover_global_symbol_accesses_in_stmts(
    stmts: &mut [HirStmt],
    globals: &Globals,
    aliases: &mut HashMap<String, String>,
) {
    for stmt in stmts {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                recover_global_symbol_accesses_in_expr(rhs, globals, aliases);
                recover_global_symbol_accesses_in_lvalue(lhs, globals, aliases);
                if let HirLValue::Var(name) = lhs {
                    if let Some(global_name) = global_pointer_alias(rhs, &globals.names) {
                        aliases.insert(name.clone(), global_name);
                    } else {
                        aliases.remove(name);
                    }
                }
            }
            HirStmt::Expr(expr, _) | HirStmt::Return(Some(expr), _) => {
                recover_global_symbol_accesses_in_expr(expr, globals, aliases);
            }
            HirStmt::VaStart { va_list, .. } => {
                recover_global_symbol_accesses_in_expr(va_list, globals, aliases);
            }
            HirStmt::Block(body) => {
                recover_global_symbol_accesses_in_stmts(body, globals, aliases);
            }
            HirStmt::While { cond, body, .. } => {
                let mut assigned = HashSet::new();
                collect_assigned_vars_in_stmts(body, &mut assigned);
                let mut loop_aliases = aliases.clone();
                loop_aliases.retain(|name, _| !assigned.contains(name));
                recover_global_symbol_accesses_in_expr(cond, globals, &loop_aliases);
                recover_global_symbol_accesses_in_stmts(body, globals, &mut loop_aliases);
                aliases.retain(|name, _| !assigned.contains(name));
            }
            HirStmt::DoWhile { body, cond, .. } => {
                let mut assigned = HashSet::new();
                collect_assigned_vars_in_stmts(body, &mut assigned);
                let mut loop_aliases = aliases.clone();
                loop_aliases.retain(|name, _| !assigned.contains(name));
                recover_global_symbol_accesses_in_stmts(body, globals, &mut loop_aliases);
                recover_global_symbol_accesses_in_expr(cond, globals, &loop_aliases);
                aliases.retain(|name, _| !assigned.contains(name));
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                recover_global_symbol_accesses_in_expr(expr, globals, aliases);
                let mut all_assigned = HashSet::new();
                let mut fallthrough_assigned = HashSet::new();
                for case in cases {
                    let mut case_assigned = HashSet::new();
                    collect_assigned_vars_in_stmts(&case.body, &mut case_assigned);
                    let mut case_aliases = aliases.clone();
                    case_aliases.retain(|name, _| !fallthrough_assigned.contains(name));
                    recover_global_symbol_accesses_in_stmts(
                        &mut case.body,
                        globals,
                        &mut case_aliases,
                    );
                    all_assigned.extend(case_assigned.iter().cloned());
                    if stmts_end_unconditionally(&case.body) {
                        fallthrough_assigned.clear();
                    } else {
                        fallthrough_assigned.extend(case_assigned);
                    }
                }
                collect_assigned_vars_in_stmts(default, &mut all_assigned);
                let mut default_aliases = aliases.clone();
                default_aliases.retain(|name, _| !fallthrough_assigned.contains(name));
                recover_global_symbol_accesses_in_stmts(default, globals, &mut default_aliases);
                aliases.retain(|name, _| !all_assigned.contains(name));
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                recover_global_symbol_accesses_in_expr(cond, globals, aliases);
                let mut then_aliases = aliases.clone();
                let mut else_aliases = aliases.clone();
                recover_global_symbol_accesses_in_stmts(then_body, globals, &mut then_aliases);
                recover_global_symbol_accesses_in_stmts(else_body, globals, &mut else_aliases);
                aliases.retain(|name, global| {
                    then_aliases
                        .get(name)
                        .is_some_and(|then_global| then_global == global)
                        && else_aliases
                            .get(name)
                            .is_some_and(|else_global| else_global == global)
                });
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init.as_mut() {
                    recover_global_symbol_accesses_in_stmts(
                        std::slice::from_mut(init),
                        globals,
                        aliases,
                    );
                }
                let mut assigned = HashSet::new();
                if let Some(update) = update.as_deref() {
                    collect_assigned_vars_in_stmt(update, &mut assigned);
                }
                collect_assigned_vars_in_stmts(body, &mut assigned);
                let mut loop_aliases = aliases.clone();
                loop_aliases.retain(|name, _| !assigned.contains(name));
                if let Some(cond) = cond {
                    recover_global_symbol_accesses_in_expr(cond, globals, &loop_aliases);
                }
                if let Some(update) = update.as_mut() {
                    let mut update_aliases = loop_aliases.clone();
                    recover_global_symbol_accesses_in_stmts(
                        std::slice::from_mut(update),
                        globals,
                        &mut update_aliases,
                    );
                }
                recover_global_symbol_accesses_in_stmts(body, globals, &mut loop_aliases);
                aliases.retain(|name, _| !assigned.contains(name));
            }
            HirStmt::Return(None, _)
            | HirStmt::Label(_)
            | HirStmt::Goto(_)
            | HirStmt::Break
            | HirStmt::Continue => {}
        }
    }
}

fn recover_global_symbol_accesses_in_lvalue(
    lvalue: &mut HirLValue,
    globals: &Globals,
    aliases: &HashMap<String, String>,
) {
    match lvalue {
        HirLValue::Deref { ptr, ty } => {
            recover_global_symbol_accesses_in_expr(ptr, globals, aliases);
            if let Some(name) = global_pointer_alias(ptr, &globals.names)
                .or_else(|| global_pointer_alias_from_expr(ptr, aliases))
                && globals.names_whole_object(&name, ty)
            {
                *lvalue = HirLValue::Var(name);
            }
        }
        HirLValue::Index { base, index, .. } => {
            recover_global_symbol_accesses_in_expr(base, globals, aliases);
            recover_global_symbol_accesses_in_expr(index, globals, aliases);
        }
        HirLValue::Var(_) => {}
        HirLValue::FieldAccess { base, .. } => {
            recover_global_symbol_accesses_in_expr(base, globals, aliases);
        }
    }
}

fn recover_global_symbol_accesses_in_expr(
    expr: &mut HirExpr,
    globals: &Globals,
    aliases: &HashMap<String, String>,
) {
    match expr {
        HirExpr::Load { ptr, ty } => {
            recover_global_symbol_accesses_in_expr(ptr, globals, aliases);
            if let Some(name) = global_pointer_alias(ptr, &globals.names)
                .or_else(|| global_pointer_alias_from_expr(ptr, aliases))
                && globals.names_whole_object(&name, ty)
            {
                *expr = HirExpr::Var(name);
            }
        }
        HirExpr::Cast { expr: inner, .. }
        | HirExpr::Unary { expr: inner, .. }
        | HirExpr::PtrOffset { base: inner, .. }
        | HirExpr::AggregateCopy { src: inner, .. }
        | HirExpr::FieldAccess { base: inner, .. } => {
            recover_global_symbol_accesses_in_expr(inner, globals, aliases);
        }
        HirExpr::Binary { lhs, rhs, .. } => {
            recover_global_symbol_accesses_in_expr(lhs, globals, aliases);
            recover_global_symbol_accesses_in_expr(rhs, globals, aliases);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            recover_global_symbol_accesses_in_expr(cond, globals, aliases);
            recover_global_symbol_accesses_in_expr(then_expr, globals, aliases);
            recover_global_symbol_accesses_in_expr(else_expr, globals, aliases);
        }
        HirExpr::Call { args, .. } => {
            for arg in args {
                recover_global_symbol_accesses_in_expr(arg, globals, aliases);
            }
        }
        HirExpr::Index { base, index, .. } => {
            recover_global_symbol_accesses_in_expr(base, globals, aliases);
            recover_global_symbol_accesses_in_expr(index, globals, aliases);
        }
        HirExpr::Var(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::Const(_, _) => {}
    }
}

fn global_pointer_alias(expr: &HirExpr, globals: &HashMap<u64, String>) -> Option<String> {
    match expr {
        HirExpr::Const(value, _) => u64::try_from(*value)
            .ok()
            .and_then(|addr| globals.get(&addr).cloned()),
        HirExpr::Cast { expr, .. }
        | HirExpr::PtrOffset {
            base: expr,
            offset: 0,
        } => global_pointer_alias(expr, globals),
        HirExpr::AddressOfGlobal(name) => Some(name.clone()),
        _ => None,
    }
}

fn global_pointer_alias_from_expr(
    expr: &HirExpr,
    aliases: &HashMap<String, String>,
) -> Option<String> {
    match expr {
        HirExpr::Var(name) => aliases.get(name).cloned(),
        HirExpr::Cast { expr, .. }
        | HirExpr::PtrOffset {
            base: expr,
            offset: 0,
        } => global_pointer_alias_from_expr(expr, aliases),
        HirExpr::AddressOfGlobal(name) => Some(name.clone()),
        _ => None,
    }
}

pub(crate) fn is_c_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn collect_assigned_vars_in_stmts(stmts: &[HirStmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        collect_assigned_vars_in_stmt(stmt, out);
    }
}

fn collect_assigned_vars_in_stmt(stmt: &HirStmt, out: &mut HashSet<String>) {
    match stmt {
        HirStmt::Assign { lhs, .. } => {
            if let HirLValue::Var(name) = lhs {
                out.insert(name.clone());
            }
        }
        HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
            collect_assigned_vars_in_stmts(body, out);
        }
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            collect_assigned_vars_in_stmts(then_body, out);
            collect_assigned_vars_in_stmts(else_body, out);
        }
        HirStmt::For {
            init, update, body, ..
        } => {
            if let Some(init) = init.as_deref() {
                collect_assigned_vars_in_stmt(init, out);
            }
            if let Some(update) = update.as_deref() {
                collect_assigned_vars_in_stmt(update, out);
            }
            collect_assigned_vars_in_stmts(body, out);
        }
        HirStmt::Switch { cases, default, .. } => {
            for case in cases {
                collect_assigned_vars_in_stmts(&case.body, out);
            }
            collect_assigned_vars_in_stmts(default, out);
        }
        HirStmt::Expr(_, _)
        | HirStmt::Return(_, _)
        | HirStmt::VaStart { .. }
        | HirStmt::Label(_)
        | HirStmt::Goto(_)
        | HirStmt::Break
        | HirStmt::Continue => {}
    }
}

fn stmts_end_unconditionally(stmts: &[HirStmt]) -> bool {
    let Some(last) = stmts.last() else {
        return false;
    };
    match last {
        HirStmt::Break | HirStmt::Continue | HirStmt::Return(_, _) | HirStmt::Goto(_) => true,
        HirStmt::Block(body) => stmts_end_unconditionally(body),
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            !else_body.is_empty()
                && stmts_end_unconditionally(then_body)
                && stmts_end_unconditionally(else_body)
        }
        _ => false,
    }
}
