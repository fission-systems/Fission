//! Global symbol recovery before print (name aliases / pointer sugar).
//!
//! Mutates the structured tree for presentation of known globals only.
//! Does not perform semantic recovery beyond address→name rewrites.

use super::{HirExpr, HirFunction, HirLValue, HirStmt, MlilPreviewOptions};
use fission_midend_core::ir::NirType;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::HashMap;

/// On-demand view of known globals and shadowed local/parameter/function names.
///
/// Resolving global symbols lazily avoids cloning and sorting the entire
/// binary's global symbol table (`O(G log G)`) for every decompiled function.
struct GlobalsView<'a> {
    raw_names: &'a HashMap<u64, String>,
    raw_sizes: &'a HashMap<u64, u64>,
    shadowed: FxHashSet<&'a str>,
    size_cache: FxHashMap<String, Option<u64>>,
    has_any_valid: Option<bool>,
}

impl<'a> GlobalsView<'a> {
    fn new(
        fn_name: &'a str,
        params: &'a [crate::midend::NirBinding],
        locals: &'a [crate::midend::NirBinding],
        options: &'a MlilPreviewOptions,
    ) -> Self {
        let mut shadowed = FxHashSet::with_capacity_and_hasher(
            1 + params.len() + locals.len(),
            Default::default(),
        );
        shadowed.insert(fn_name);
        for binding in params {
            shadowed.insert(binding.name.as_str());
        }
        for binding in locals {
            shadowed.insert(binding.name.as_str());
        }
        Self {
            raw_names: &options.global_names,
            raw_sizes: &options.global_sizes,
            shadowed,
            size_cache: FxHashMap::default(),
            has_any_valid: None,
        }
    }

    #[inline]
    fn is_valid_unshadowed(&self, name: &str) -> bool {
        is_c_identifier(name) && !self.shadowed.contains(name)
    }

    #[inline]
    fn get_name_at(&mut self, addr: u64) -> Option<String> {
        let name = self.raw_names.get(&addr)?;
        if self.is_valid_unshadowed(name) {
            self.has_any_valid = Some(true);
            Some(name.clone())
        } else {
            None
        }
    }

    fn any_valid_global(&mut self) -> bool {
        if let Some(cached) = self.has_any_valid {
            return cached;
        }
        let valid = self
            .raw_names
            .values()
            .any(|name| self.is_valid_unshadowed(name));
        self.has_any_valid = Some(valid);
        valid
    }

    fn size_for_name(&mut self, name: &str) -> Option<u64> {
        if self.raw_sizes.is_empty() {
            return None;
        }
        if let Some(&cached) = self.size_cache.get(name) {
            return cached;
        }
        // Several globals can share a name (file-scope statics of different
        // translation units), and a name-keyed map keeps the highest-addressed
        // valid entry deterministically, matching ascending address-order
        // insertion.
        let mut best_addr: Option<u64> = None;
        let mut best_size: Option<u64> = None;
        if self.is_valid_unshadowed(name) {
            for (&addr, entry_name) in self.raw_names {
                if entry_name == name
                    && let Some(&size) = self.raw_sizes.get(&addr)
                    && best_addr.is_none_or(|prev| addr > prev)
                {
                    best_addr = Some(addr);
                    best_size = Some(size);
                }
            }
        }
        self.size_cache.insert(name.to_string(), best_size);
        best_size
    }

    /// A name is the whole object: an access of another width through its
    /// address stays an access through its address. `*(uint *)&g` on an
    /// 8-byte `g` reads or writes 4 bytes; `g` would be all 8.
    fn names_whole_object(&mut self, name: &str, access: &NirType) -> bool {
        let Some(width) = super::printer::type_byte_size(access) else {
            return true;
        };
        match self.size_for_name(name) {
            Some(size) => size == u64::from(width),
            None => true,
        }
    }
}

pub(crate) fn recover_global_symbol_accesses(hir: &mut HirFunction, options: &MlilPreviewOptions) {
    if options.global_names.is_empty() {
        return;
    }
    let mut globals = GlobalsView::new(&hir.name, &hir.params, &hir.locals, options);
    let mut aliases = FxHashMap::default();
    recover_global_symbol_accesses_in_stmts(&mut hir.body, &mut globals, &mut aliases);
}

fn recover_global_symbol_accesses_in_stmts(
    stmts: &mut [HirStmt],
    globals: &mut GlobalsView<'_>,
    aliases: &mut FxHashMap<String, String>,
) {
    for stmt in stmts {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                recover_global_symbol_accesses_in_expr(rhs, globals, aliases);
                recover_global_symbol_accesses_in_lvalue(lhs, globals, aliases);
                if let HirLValue::Var(name) = lhs {
                    if let Some(global_name) = global_pointer_alias(rhs, globals) {
                        aliases.insert(name.clone(), global_name);
                    } else {
                        aliases.remove(name.as_str());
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
                forget_aliases_if_entered_by_label(body, aliases);
                let mut loop_aliases = if aliases.is_empty() {
                    FxHashMap::default()
                } else {
                    let mut assigned = FxHashSet::default();
                    collect_assigned_vars_in_stmts(body, &mut assigned);
                    let mut map = aliases.clone();
                    map.retain(|name, _| !assigned.contains(name.as_str()));
                    aliases.retain(|name, _| !assigned.contains(name.as_str()));
                    map
                };
                recover_global_symbol_accesses_in_expr(cond, globals, &loop_aliases);
                recover_global_symbol_accesses_in_stmts(body, globals, &mut loop_aliases);
            }
            HirStmt::DoWhile { body, cond, .. } => {
                forget_aliases_if_entered_by_label(body, aliases);
                let mut loop_aliases = if aliases.is_empty() {
                    FxHashMap::default()
                } else {
                    let mut assigned = FxHashSet::default();
                    collect_assigned_vars_in_stmts(body, &mut assigned);
                    let mut map = aliases.clone();
                    map.retain(|name, _| !assigned.contains(name.as_str()));
                    aliases.retain(|name, _| !assigned.contains(name.as_str()));
                    map
                };
                recover_global_symbol_accesses_in_stmts(body, globals, &mut loop_aliases);
                recover_global_symbol_accesses_in_expr(cond, globals, &loop_aliases);
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                recover_global_symbol_accesses_in_expr(expr, globals, aliases);
                if cases.iter().any(|case| stmts_contain_label(&case.body))
                    || stmts_contain_label(default)
                {
                    aliases.clear();
                }
                if aliases.is_empty() {
                    let mut case_aliases = FxHashMap::default();
                    for case in cases {
                        case_aliases.clear();
                        recover_global_symbol_accesses_in_stmts(
                            &mut case.body,
                            globals,
                            &mut case_aliases,
                        );
                    }
                    case_aliases.clear();
                    recover_global_symbol_accesses_in_stmts(default, globals, &mut case_aliases);
                } else {
                    let mut all_assigned = FxHashSet::default();
                    let mut fallthrough_assigned = FxHashSet::default();
                    for case in cases {
                        let mut case_assigned = FxHashSet::default();
                        collect_assigned_vars_in_stmts(&case.body, &mut case_assigned);
                        let mut case_aliases = aliases.clone();
                        case_aliases
                            .retain(|name, _| !fallthrough_assigned.contains(name.as_str()));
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
                    default_aliases.retain(|name, _| !fallthrough_assigned.contains(name.as_str()));
                    recover_global_symbol_accesses_in_stmts(default, globals, &mut default_aliases);
                    aliases.retain(|name, _| !all_assigned.contains(name.as_str()));
                }
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                recover_global_symbol_accesses_in_expr(cond, globals, aliases);
                if aliases.is_empty() {
                    let mut then_aliases = FxHashMap::default();
                    let mut else_aliases = FxHashMap::default();
                    recover_global_symbol_accesses_in_stmts(then_body, globals, &mut then_aliases);
                    recover_global_symbol_accesses_in_stmts(else_body, globals, &mut else_aliases);
                } else {
                    let mut then_aliases = aliases.clone();
                    let mut else_aliases = aliases.clone();
                    recover_global_symbol_accesses_in_stmts(then_body, globals, &mut then_aliases);
                    recover_global_symbol_accesses_in_stmts(else_body, globals, &mut else_aliases);
                    aliases.retain(|name, global| {
                        then_aliases
                            .get(name.as_str())
                            .is_some_and(|then_global| then_global == global)
                            && else_aliases
                                .get(name.as_str())
                                .is_some_and(|else_global| else_global == global)
                    });
                }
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
                if update.as_deref().is_some_and(stmt_contains_label) {
                    aliases.clear();
                }
                forget_aliases_if_entered_by_label(body, aliases);
                if aliases.is_empty() {
                    let mut loop_aliases = FxHashMap::default();
                    if let Some(cond) = cond {
                        recover_global_symbol_accesses_in_expr(cond, globals, &loop_aliases);
                    }
                    if let Some(update) = update.as_mut() {
                        let mut update_aliases = FxHashMap::default();
                        recover_global_symbol_accesses_in_stmts(
                            std::slice::from_mut(update),
                            globals,
                            &mut update_aliases,
                        );
                    }
                    recover_global_symbol_accesses_in_stmts(body, globals, &mut loop_aliases);
                } else {
                    let mut assigned = FxHashSet::default();
                    if let Some(update) = update.as_deref() {
                        collect_assigned_vars_in_stmt(update, &mut assigned);
                    }
                    collect_assigned_vars_in_stmts(body, &mut assigned);
                    let mut loop_aliases = aliases.clone();
                    loop_aliases.retain(|name, _| !assigned.contains(name.as_str()));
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
                    aliases.retain(|name, _| !assigned.contains(name.as_str()));
                }
            }
            // A goto can reach a label with any binding, so no alias made
            // before the label holds after it.
            HirStmt::Label(_) => aliases.clear(),
            HirStmt::Return(None, _) | HirStmt::Goto(_) | HirStmt::Break | HirStmt::Continue => {}
        }
    }
}

/// A goto into a loop or `switch` body skips the entry those constructs
/// assume: it reaches the label with whatever bindings the goto had, the loop
/// back edge carries them to the top of the body, and the exit carries them to
/// the statements after the construct. Forget every alias before such a body.
fn forget_aliases_if_entered_by_label(body: &[HirStmt], aliases: &mut FxHashMap<String, String>) {
    if stmts_contain_label(body) {
        aliases.clear();
    }
}

fn stmts_contain_label(stmts: &[HirStmt]) -> bool {
    stmts.iter().any(stmt_contains_label)
}

fn stmt_contains_label(stmt: &HirStmt) -> bool {
    match stmt {
        HirStmt::Label(_) => true,
        HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
            stmts_contain_label(body)
        }
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => stmts_contain_label(then_body) || stmts_contain_label(else_body),
        HirStmt::For {
            init, update, body, ..
        } => {
            init.as_deref().is_some_and(stmt_contains_label)
                || update.as_deref().is_some_and(stmt_contains_label)
                || stmts_contain_label(body)
        }
        HirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|case| stmts_contain_label(&case.body)) || stmts_contain_label(default)
        }
        HirStmt::Assign { .. }
        | HirStmt::Expr(_, _)
        | HirStmt::Return(_, _)
        | HirStmt::VaStart { .. }
        | HirStmt::Goto(_)
        | HirStmt::Break
        | HirStmt::Continue => false,
    }
}

fn recover_global_symbol_accesses_in_lvalue(
    lvalue: &mut HirLValue,
    globals: &mut GlobalsView<'_>,
    aliases: &FxHashMap<String, String>,
) {
    match lvalue {
        HirLValue::Deref { ptr, ty } => {
            recover_global_symbol_accesses_in_expr(ptr, globals, aliases);
            if let Some(name) = global_pointer_alias(ptr, globals)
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
    globals: &mut GlobalsView<'_>,
    aliases: &FxHashMap<String, String>,
) {
    match expr {
        HirExpr::Load { ptr, ty } => {
            recover_global_symbol_accesses_in_expr(ptr, globals, aliases);
            if let Some(name) = global_pointer_alias(ptr, globals)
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

fn global_pointer_alias(expr: &HirExpr, globals: &mut GlobalsView<'_>) -> Option<String> {
    match expr {
        HirExpr::Const(value, _) => u64::try_from(*value)
            .ok()
            .and_then(|addr| globals.get_name_at(addr)),
        HirExpr::Cast { expr, .. }
        | HirExpr::PtrOffset {
            base: expr,
            offset: 0,
        } => global_pointer_alias(expr, globals),
        HirExpr::AddressOfGlobal(name) => globals.any_valid_global().then(|| name.clone()),
        _ => None,
    }
}

fn global_pointer_alias_from_expr(
    expr: &HirExpr,
    aliases: &FxHashMap<String, String>,
) -> Option<String> {
    match expr {
        HirExpr::Var(name) => aliases.get(name.as_str()).cloned(),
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

fn collect_assigned_vars_in_stmts(stmts: &[HirStmt], out: &mut FxHashSet<String>) {
    for stmt in stmts {
        collect_assigned_vars_in_stmt(stmt, out);
    }
}

fn collect_assigned_vars_in_stmt(stmt: &HirStmt, out: &mut FxHashSet<String>) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::midend::NirBinding;

    fn i64_const(addr: u64) -> HirExpr {
        HirExpr::Const(
            addr as i64,
            NirType::Int {
                bits: 64,
                signed: false,
            },
        )
    }

    #[test]
    fn recover_global_symbol_accesses_uses_highest_address_size_and_respects_shadowing() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut options = MlilPreviewOptions::default();
        options.global_names.insert(0x1000, "dup_global".into());
        options.global_names.insert(0x2000, "dup_global".into());
        options.global_names.insert(0x3000, "param_shadow".into());
        options.global_sizes.insert(0x1000, 8);
        options.global_sizes.insert(0x2000, 4);
        options.global_sizes.insert(0x3000, 4);

        let mut hir = HirFunction {
            name: "caller".into(),
            params: vec![NirBinding {
                name: "param_shadow".into(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            }],
            body: vec![
                // *(uint32*)0x1000 uses highest-addressed "dup_global" size (4 bytes) -> rewrites to Var
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Load {
                        ptr: Box::new(i64_const(0x1000)),
                        ty: u32_ty.clone(),
                    },
                },
                // Shadowed by parameter -> remains dereference
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("y".into()),
                    rhs: HirExpr::Load {
                        ptr: Box::new(i64_const(0x3000)),
                        ty: u32_ty,
                    },
                },
            ],
            ..HirFunction::default()
        };

        recover_global_symbol_accesses(&mut hir, &options);

        assert!(matches!(
            &hir.body[0],
            HirStmt::Assign {
                rhs: HirExpr::Var(name),
                ..
            } if name == "dup_global"
        ));
        assert!(matches!(
            &hir.body[1],
            HirStmt::Assign {
                rhs: HirExpr::Load { .. },
                ..
            }
        ));
    }
}
