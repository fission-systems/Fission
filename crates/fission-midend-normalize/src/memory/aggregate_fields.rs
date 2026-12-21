use super::partition::type_byte_size_with_pointer_bytes;
use super::typed_facts::{
    TypedAccessFacts, collect_typed_fact_inventory,
    inferred_aggregate_size as inferred_size_from_facts,
    should_infer_aggregate as should_infer_aggregate_from_facts,
};
/// Aggregate field layout recovery pass.
///
/// This pass examines typed pointer accesses after pointer-arithmetic recovery,
/// including constant-index accesses whose element index is converted to a
/// byte offset, and accumulates the observed offsets for each pointer object.
/// It then:
///
/// 1. **Builds an offset → field-type map** for each aggregate variable by
///    scanning pointer loads/stores and already-recovered field/index accesses.
/// 2. **Annotates** the `NirType::Aggregate` with a sorted `Vec<StructField>`,
///    giving each field the name `field_{offset:x}` (e.g. `field_8`).
/// 3. **Updates the printer** indirectly: `render/printer/` checks for a non-empty
///    `fields` vec and emits `base->field_8` instead of the raw byte-offset form.
///
/// ### Algorithm
///
/// The algorithm is purely data-flow / use-site driven:
///
/// - Only constant byte offsets feed a fixed aggregate shape. A runtime
///   `Index` retains its stride for other analyses but is not treated as a
///   fixed field.
/// - When two accesses at the same offset have different type widths, the
///   wider type wins (conservative union-field model; no Rust-level union is
///   emitted, the smaller access simply becomes a nested cast at the use-site).
/// - Existing field names, offsets, and known types are preserved; discovered
///   access types fill only matching `Unknown` fields. Re-running is safe.
///
/// This pass is architecture-agnostic and has no binary-specific thresholds.
use crate::prelude::*;
use crate::{HashMap, HashSet};
use fission_midend_core::wave_stats::{
    add_object_root_recoveries, add_object_shape_recoveries, add_surface_binding_promotions,
    add_typed_object_shape_refinements,
};

fn can_upgrade_binding_to_aggregate(
    binding: &PreHirBinding,
    accesses: &std::collections::BTreeMap<u32, TypedAccessFacts>,
    pointer_bytes: u32,
) -> bool {
    let NirType::Ptr(inner) = &binding.ty else {
        return false;
    };
    match inner.as_ref() {
        NirType::Unknown => return true,
        // Keep a populated aggregate's field identities and trusted types.
        // `update_binding` below can still refine its Unknown fields from the
        // observed access widths at matching byte offsets.
        NirType::Aggregate { fields, .. } if fields.is_empty() => return true,
        NirType::Aggregate { .. } => return false,
        _ => {}
    }
    // A homogeneous scalar array can expose several constant offsets and
    // must remain `T *`. Distinct access widths at those offsets cannot be
    // explained by that homogeneous pointee, however, and are strong record
    // evidence (for example a 32-bit value followed by a pointer-width link).
    // This lets prior scalar inference yield to stronger object-shape facts
    // without turning ordinary `int[2]`-style accesses into structures.
    if !matches!(inner.as_ref(), NirType::Int { .. }) {
        return false;
    }
    let widths = accesses
        .values()
        .filter_map(|facts| type_byte_size_with_pointer_bytes(&facts.ty, pointer_bytes))
        .filter(|width| *width > 0)
        .collect::<std::collections::BTreeSet<_>>();
    widths.len() >= 2
}

fn infer_storage_class(binding: &PreHirBinding) -> StorageClass {
    match binding.origin {
        Some(NirBindingOrigin::ParamIndex(_)) => StorageClass::Param,
        Some(
            NirBindingOrigin::StackOffset(_)
            | NirBindingOrigin::DerivedFromStackOffset(_)
            | NirBindingOrigin::HomeSlot(_)
            | NirBindingOrigin::OutgoingArgSlot(_)
            | NirBindingOrigin::ReturnScaffold,
        ) => StorageClass::StackLocal,
        _ => StorageClass::Unknown,
    }
}

fn should_emit_surface_binding(
    binding: &PreHirBinding,
    offset_count: usize,
    has_stores: bool,
) -> bool {
    if matches!(&binding.ty, NirType::Ptr(inner) if matches!(inner.as_ref(), NirType::Unknown)) {
        return offset_count > 0;
    }
    match infer_storage_class(binding) {
        StorageClass::Param => offset_count > 0,
        StorageClass::StackLocal => offset_count >= 2 || has_stores,
        _ => offset_count >= 2,
    }
}

fn should_emit_surface_binding_from_facts(
    binding: &PreHirBinding,
    offsets: &std::collections::BTreeMap<u32, TypedAccessFacts>,
) -> bool {
    should_emit_surface_binding(
        binding,
        offsets.len(),
        offsets.values().any(|facts| facts.stores > 0),
    )
}

/// Apply aggregate field layout recovery to a function.
///
/// Returns `true` if any `NirType::Aggregate` had fields added to it.
pub fn apply_aggregate_fields_pass(func: &mut PreHirFunction) -> bool {
    let inventory = collect_typed_fact_inventory(func, true);
    if inventory.objects.is_empty() {
        return false;
    }

    let pointer_bytes = if func.is_64bit { 8 } else { 4 };
    let mut changed = false;
    let object_root_count = inventory.objects.len();
    if object_root_count > 0 {
        add_object_root_recoveries(object_root_count);
    }

    for binding in func.locals.iter_mut().chain(func.params.iter_mut()) {
        let Some(facts) = inventory.objects.get(&binding.name) else {
            continue;
        };
        if !can_upgrade_binding_to_aggregate(binding, &facts.accesses, pointer_bytes)
            || !should_infer_aggregate_from_facts(&facts.accesses)
        {
            continue;
        }
        let Some(size) = inferred_size_from_facts(&facts.accesses, pointer_bytes) else {
            continue;
        };
        binding.ty = NirType::Ptr(Box::new(NirType::Aggregate {
            size,
            fields: Vec::new(),
        }));
        changed = true;
        add_object_shape_recoveries(1);
    }

    // Update each PreHirBinding that is Ptr(Aggregate { .. }) with discovered fields.
    let update_binding = |binding: &mut PreHirBinding| -> bool {
        let Some(object_facts) = inventory.objects.get(&binding.name) else {
            return false;
        };
        let can_surface = should_emit_surface_binding_from_facts(binding, &object_facts.accesses);
        if !can_surface {
            return false;
        }
        if object_facts.shape.fields.is_empty() {
            return false;
        }
        let shape_changed = {
            let NirType::Ptr(inner) = &mut binding.ty else {
                return false;
            };
            let NirType::Aggregate { fields, .. } = inner.as_mut() else {
                return false;
            };
            if fields.is_empty() {
                *fields = object_facts.shape.fields.clone();
                true
            } else {
                let mut changed = false;
                for observed in &object_facts.shape.fields {
                    let Some(existing) = fields
                        .iter_mut()
                        .find(|field| field.offset == observed.offset)
                    else {
                        continue;
                    };
                    if existing.ty == NirType::Unknown && observed.ty != NirType::Unknown {
                        existing.ty = observed.ty.clone();
                        changed = true;
                    }
                }
                changed
            }
        };
        if !shape_changed {
            return false;
        }
        let named_fields = match &binding.ty {
            NirType::Ptr(inner) => match inner.as_ref() {
                NirType::Aggregate { fields, .. } => {
                    fields.iter().any(|field| !field.name.starts_with("field_"))
                }
                _ => false,
            },
            _ => false,
        };
        if named_fields {
            add_typed_object_shape_refinements(1);
        }
        if binding.surface_type_name.is_none()
            && let Some(struct_name) = object_facts.resolved_struct_name.as_ref()
        {
            binding.surface_type_name = Some(format!("{struct_name} *"));
        }
        true
    };

    for binding in func.locals.iter_mut() {
        if update_binding(binding) {
            add_surface_binding_promotions(1);
            changed = true;
        }
    }
    for binding in func.params.iter_mut() {
        if update_binding(binding) {
            add_surface_binding_promotions(1);
            changed = true;
        }
    }

    changed
}

#[derive(Debug, Clone)]
struct AggregateAlias {
    root: PreHirExpr,
    base_offset: i64,
    elem_ty: NirType,
}

pub fn apply_aggregate_alias_access_rewrite_pass(func: &mut PreHirFunction) -> bool {
    let assigned_vars = assigned_var_names(&func.body);
    let aliases = func
        .locals
        .iter()
        .filter(|binding| !assigned_vars.contains(binding.name.as_str()))
        .filter_map(|binding| {
            let initializer = binding.initializer.as_ref()?;
            let (root, base_offset) = aggregate_alias_root(initializer)?;
            if !root_is_typed_object_carrier(func, &root) {
                return None;
            }
            let NirType::Ptr(elem_ty) = &binding.ty else {
                return None;
            };
            Some((
                binding.name.clone(),
                AggregateAlias {
                    root,
                    base_offset,
                    elem_ty: elem_ty.as_ref().clone(),
                },
            ))
        })
        .collect::<HashMap<_, _>>();
    if aliases.is_empty() {
        return false;
    }
    let pointer_bytes = if func.is_64bit { 8 } else { 4 };
    let mut changed = rewrite_alias_stmts(&mut func.body, &aliases, pointer_bytes);
    if changed {
        let init_reads = crate::analysis::defuse::names_read_by_initializers(func);
        func.locals.retain(|binding| {
            let remove = aliases.contains_key(binding.name.as_str())
                && !stmt_list_uses_var(&func.body, &binding.name)
                && !init_reads.contains(&binding.name);
            changed |= remove;
            !remove
        });
    }
    changed
}

fn assigned_var_names(stmts: &[PreHirStmt]) -> HashSet<String> {
    fn visit(stmts: &[PreHirStmt], out: &mut HashSet<String>) {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } => {
                    out.insert(name.clone());
                }
                PreHirStmt::Block(body)
                | PreHirStmt::While { body, .. }
                | PreHirStmt::DoWhile { body, .. } => {
                    visit(body, out);
                }
                PreHirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    visit(then_body, out);
                    visit(else_body, out);
                }
                PreHirStmt::For {
                    init, update, body, ..
                } => {
                    if let Some(init) = init.as_deref() {
                        visit(std::slice::from_ref(init), out);
                    }
                    if let Some(update) = update.as_deref() {
                        visit(std::slice::from_ref(update), out);
                    }
                    visit(body, out);
                }
                PreHirStmt::Switch { cases, default, .. } => {
                    for case in cases {
                        visit(&case.body, out);
                    }
                    visit(default, out);
                }
                _ => {}
            }
        }
    }

    let mut out = HashSet::default();
    visit(stmts, &mut out);
    out
}

fn aggregate_alias_root(expr: &PreHirExpr) -> Option<(PreHirExpr, i64)> {
    match expr {
        PreHirExpr::Cast { expr, .. } => aggregate_alias_root(expr),
        PreHirExpr::PtrOffset { base, offset } => {
            if let Some((root, inner_offset)) = aggregate_alias_root(base) {
                Some((root, inner_offset.checked_add(*offset)?))
            } else {
                Some(((**base).clone(), *offset))
            }
        }
        _ => None,
    }
}

fn root_is_typed_object_carrier(func: &PreHirFunction, root: &PreHirExpr) -> bool {
    match root {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => func
            .params
            .iter()
            .chain(func.locals.iter())
            .find(|binding| binding.name == *name)
            .is_some_and(|binding| {
                matches!(
                    binding.origin,
                    Some(
                        NirBindingOrigin::ParamIndex(_)
                            | NirBindingOrigin::StackOffset(_)
                            | NirBindingOrigin::DerivedFromStackOffset(_)
                            | NirBindingOrigin::HomeSlot(_)
                            | NirBindingOrigin::OutgoingArgSlot(_)
                    )
                )
            }),
        PreHirExpr::Cast { expr, .. } | PreHirExpr::PtrOffset { base: expr, .. } => {
            root_is_typed_object_carrier(func, expr)
        }
        _ => false,
    }
}

fn stmt_list_uses_var(stmts: &[PreHirStmt], name: &str) -> bool {
    stmts.iter().any(|stmt| stmt_uses_var(stmt, name))
}

fn stmt_uses_var(stmt: &PreHirStmt, name: &str) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            lvalue_uses_var(lhs, name) || expr_uses_var(rhs, name)
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => expr_uses_var(expr, name),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_uses_var(cond, name)
                || stmt_list_uses_var(then_body, name)
                || stmt_list_uses_var(else_body, name)
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            expr_uses_var(cond, name) || stmt_list_uses_var(body, name)
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref()
                .is_some_and(|stmt| stmt_uses_var(stmt, name))
                || cond.as_ref().is_some_and(|expr| expr_uses_var(expr, name))
                || update
                    .as_deref()
                    .is_some_and(|stmt| stmt_uses_var(stmt, name))
                || stmt_list_uses_var(body, name)
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_uses_var(expr, name)
                || cases
                    .iter()
                    .any(|case| stmt_list_uses_var(&case.body, name))
                || stmt_list_uses_var(default, name)
        }
        PreHirStmt::Block(body) => stmt_list_uses_var(body, name),
        PreHirStmt::Return(None, _)
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => false,
    }
}

fn lvalue_uses_var(lhs: &PreHirLValue, name: &str) -> bool {
    match lhs {
        PreHirLValue::Var(var) => var == name,
        PreHirLValue::Deref { ptr, .. } => expr_uses_var(ptr, name),
        PreHirLValue::Index { base, index, .. } => {
            expr_uses_var(base, name) || expr_uses_var(index, name)
        }
        PreHirLValue::FieldAccess { base, .. } => expr_uses_var(base, name),
    }
}

fn expr_uses_var(expr: &PreHirExpr, name: &str) -> bool {
    match expr {
        PreHirExpr::Var(var)
        | PreHirExpr::AddressOfGlobal(var)
        | PreHirExpr::AddressOfLocal(var) => var == name,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => expr_uses_var(expr, name),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_uses_var(lhs, name) || expr_uses_var(rhs, name),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_uses_var(cond, name)
                || expr_uses_var(then_expr, name)
                || expr_uses_var(else_expr, name)
        }
        PreHirExpr::Call { args, .. } => args.iter().any(|arg| expr_uses_var(arg, name)),
        PreHirExpr::Index { base, index, .. } => {
            expr_uses_var(base, name) || expr_uses_var(index, name)
        }
        PreHirExpr::Const(_, _) => false,
    }
}

fn alias_const_index_offset(
    alias: &AggregateAlias,
    index: &PreHirExpr,
    pointer_bytes: u32,
) -> Option<i64> {
    let PreHirExpr::Const(index, _) = index else {
        return None;
    };
    let elem_size = i64::from(type_byte_size_with_pointer_bytes(
        &alias.elem_ty,
        pointer_bytes,
    )?);
    alias.base_offset.checked_add(index.checked_mul(elem_size)?)
}

fn alias_ptr_offset(alias: &AggregateAlias, offset: i64) -> PreHirExpr {
    if offset == 0 {
        alias.root.clone()
    } else {
        PreHirExpr::PtrOffset {
            base: Box::new(alias.root.clone()),
            offset,
        }
    }
}

fn rewrite_alias_stmts(
    stmts: &mut [PreHirStmt],
    aliases: &HashMap<String, AggregateAlias>,
    pointer_bytes: u32,
) -> bool {
    let mut changed = false;
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                changed |= rewrite_alias_lvalue(lhs, aliases, pointer_bytes);
                changed |= rewrite_alias_expr(rhs, aliases, pointer_bytes);
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                changed |= rewrite_alias_expr(expr, aliases, pointer_bytes);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                changed |= rewrite_alias_expr(cond, aliases, pointer_bytes);
                changed |= rewrite_alias_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    aliases,
                    pointer_bytes,
                );
                changed |= rewrite_alias_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    aliases,
                    pointer_bytes,
                );
            }
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                changed |= rewrite_alias_expr(cond, aliases, pointer_bytes);
                changed |= rewrite_alias_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    aliases,
                    pointer_bytes,
                );
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init.as_deref_mut() {
                    changed |=
                        rewrite_alias_stmts(std::slice::from_mut(init), aliases, pointer_bytes);
                }
                if let Some(cond) = cond {
                    changed |= rewrite_alias_expr(cond, aliases, pointer_bytes);
                }
                if let Some(update) = update.as_deref_mut() {
                    changed |=
                        rewrite_alias_stmts(std::slice::from_mut(update), aliases, pointer_bytes);
                }
                changed |= rewrite_alias_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    aliases,
                    pointer_bytes,
                );
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                changed |= rewrite_alias_expr(expr, aliases, pointer_bytes);
                for case in cases {
                    changed |= rewrite_alias_stmts(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        aliases,
                        pointer_bytes,
                    );
                }
                changed |= rewrite_alias_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    aliases,
                    pointer_bytes,
                );
            }
            PreHirStmt::Block(body) => {
                changed |= rewrite_alias_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    aliases,
                    pointer_bytes,
                );
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
    changed
}

fn rewrite_alias_lvalue(
    lhs: &mut PreHirLValue,
    aliases: &HashMap<String, AggregateAlias>,
    pointer_bytes: u32,
) -> bool {
    match lhs {
        PreHirLValue::Deref { ptr, .. } => rewrite_alias_expr(ptr, aliases, pointer_bytes),
        PreHirLValue::Index {
            base,
            index,
            elem_ty,
        } => {
            let mut changed = rewrite_alias_expr(base, aliases, pointer_bytes)
                | rewrite_alias_expr(index, aliases, pointer_bytes);
            if let PreHirExpr::Var(name) = base.as_ref()
                && let Some(alias) = aliases.get(name)
                && let Some(offset) = alias_const_index_offset(alias, index, pointer_bytes)
            {
                *lhs = PreHirLValue::Deref {
                    ptr: Box::new(alias_ptr_offset(alias, offset)),
                    ty: elem_ty.clone(),
                };
                changed = true;
            }
            changed
        }
        PreHirLValue::Var(_) => false,
        PreHirLValue::FieldAccess { base, .. } => rewrite_alias_expr(base, aliases, pointer_bytes),
    }
}

fn rewrite_alias_expr(
    expr: &mut PreHirExpr,
    aliases: &HashMap<String, AggregateAlias>,
    pointer_bytes: u32,
) -> bool {
    let changed = match expr {
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => {
            rewrite_alias_expr(expr, aliases, pointer_bytes)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            rewrite_alias_expr(lhs, aliases, pointer_bytes)
                | rewrite_alias_expr(rhs, aliases, pointer_bytes)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            rewrite_alias_expr(cond, aliases, pointer_bytes)
                | rewrite_alias_expr(then_expr, aliases, pointer_bytes)
                | rewrite_alias_expr(else_expr, aliases, pointer_bytes)
        }
        PreHirExpr::Call { args, .. } => args.iter_mut().fold(false, |acc, arg| {
            rewrite_alias_expr(arg, aliases, pointer_bytes) | acc
        }),
        PreHirExpr::Load { ptr, .. } => rewrite_alias_expr(ptr, aliases, pointer_bytes),
        PreHirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            let mut changed = rewrite_alias_expr(base, aliases, pointer_bytes)
                | rewrite_alias_expr(index, aliases, pointer_bytes);
            if let PreHirExpr::Var(name) = base.as_ref()
                && let Some(alias) = aliases.get(name)
                && let Some(offset) = alias_const_index_offset(alias, index, pointer_bytes)
            {
                *expr = PreHirExpr::Load {
                    ptr: Box::new(alias_ptr_offset(alias, offset)),
                    ty: elem_ty.clone(),
                };
                changed = true;
            }
            changed
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
    };
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent

    fn ptr_unknown() -> NirType {
        NirType::Ptr(Box::new(NirType::Unknown))
    }

    fn ptr_u8() -> NirType {
        NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }))
    }

    #[test]
    fn aggregate_fields_upgrades_unknown_pointer_to_aggregate() {
        let mut func = PreHirFunction {
            variadic_fixed_arity: None,
            name: "test".to_string(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: Default::default(),
            params: vec![PreHirBinding {
                name: "param_1".to_string(),
                ty: ptr_unknown(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: Vec::new(),
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::PtrOffset {
                        base: Box::new(PreHirExpr::Var("param_1".to_string())),
                        offset: 8,
                    }),
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                }),
                Default::default(),
            )],
            calling_convention: Default::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            callee_observed_max_arity: Default::default(),
            callee_summaries: Default::default(),
        };

        assert!(apply_aggregate_fields_pass(&mut func));
        let NirType::Ptr(inner) = &func.params[0].ty else {
            panic!("expected pointer param");
        };
        let NirType::Aggregate { size, fields } = inner.as_ref() else {
            panic!("expected inferred aggregate");
        };
        assert_eq!(*size, 12);
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].offset, 8);
    }

    #[test]
    fn aggregate_fields_upgrades_byte_pointer_when_shape_is_structured() {
        let mut func = PreHirFunction {
            variadic_fixed_arity: None,
            name: "shape".to_string(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: Default::default(),
            params: vec![PreHirBinding {
                name: "param_1".to_string(),
                ty: ptr_u8(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: Vec::new(),
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: vec![
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 4,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 8,
                        }),
                        ty: NirType::Int {
                            bits: 16,
                            signed: false,
                        },
                    },
                    rhs: PreHirExpr::Const(
                        0,
                        NirType::Int {
                            bits: 16,
                            signed: false,
                        },
                    ),
                },
            ],
            calling_convention: Default::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            callee_observed_max_arity: Default::default(),
            callee_summaries: Default::default(),
        };

        assert!(apply_aggregate_fields_pass(&mut func));
        let NirType::Ptr(inner) = &func.params[0].ty else {
            panic!("expected pointer param");
        };
        let NirType::Aggregate { fields, .. } = inner.as_ref() else {
            panic!("expected inferred aggregate");
        };
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].offset, 4);
        assert_eq!(fields[1].offset, 8);
    }

    #[test]
    fn aggregate_fields_refines_unknown_named_fields_from_access_widths() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut func = PreHirFunction {
            variadic_fixed_arity: None,
            name: "typed_fields".to_string(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: Default::default(),
            params: vec![PreHirBinding {
                name: "node".to_string(),
                ty: NirType::Ptr(Box::new(NirType::Aggregate {
                    size: 8,
                    fields: vec![
                        StructField {
                            offset: 0,
                            ty: NirType::Unknown,
                            name: "flags".to_string(),
                        },
                        StructField {
                            offset: 4,
                            ty: NirType::Unknown,
                            name: "value".to_string(),
                        },
                    ],
                })),
                surface_type_name: Some("ConfigNode *".to_string()),
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: Vec::new(),
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: vec![
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("node".to_string())),
                        ty: u8_ty.clone(),
                    },
                    Default::default(),
                ),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Index {
                        base: Box::new(PreHirExpr::Var("node".to_string())),
                        index: Box::new(PreHirExpr::Const(
                            1,
                            NirType::Int {
                                bits: 32,
                                signed: true,
                            },
                        )),
                        elem_ty: u32_ty.clone(),
                    },
                    rhs: PreHirExpr::Const(0x1234_5678, u32_ty.clone()),
                },
            ],
            calling_convention: Default::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            callee_observed_max_arity: Default::default(),
            callee_summaries: Default::default(),
        };

        assert!(apply_aggregate_fields_pass(&mut func));
        let NirType::Ptr(inner) = &func.params[0].ty else {
            panic!("expected pointer parameter");
        };
        let NirType::Aggregate { size, fields } = inner.as_ref() else {
            panic!("expected aggregate parameter");
        };
        assert_eq!(*size, 8);
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].offset, 0);
        assert_eq!(fields[0].name, "flags");
        assert_eq!(fields[0].ty, u8_ty);
        assert_eq!(fields[1].offset, 4);
        assert_eq!(fields[1].name, "value");
        assert_eq!(fields[1].ty, u32_ty);
    }

    #[test]
    fn aggregate_fields_do_not_treat_dynamic_indices_as_fixed_fields() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut func = PreHirFunction {
            name: "dynamic_index_is_not_a_field".to_string(),
            params: vec![PreHirBinding {
                name: "node".to_string(),
                ty: NirType::Ptr(Box::new(NirType::Aggregate {
                    size: 8,
                    fields: vec![
                        StructField {
                            offset: 0,
                            ty: NirType::Unknown,
                            name: "flags".to_string(),
                        },
                        StructField {
                            offset: 4,
                            ty: NirType::Unknown,
                            name: "value".to_string(),
                        },
                    ],
                })),
                surface_type_name: Some("ConfigNode *".to_string()),
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            body: vec![
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("node".to_string())),
                        ty: u8_ty.clone(),
                    },
                    Default::default(),
                ),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Index {
                        base: Box::new(PreHirExpr::Var("node".to_string())),
                        index: Box::new(PreHirExpr::Var("i".to_string())),
                        elem_ty: u32_ty,
                    },
                    rhs: PreHirExpr::Const(
                        1,
                        NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    ),
                },
            ],
            ..Default::default()
        };

        assert!(apply_aggregate_fields_pass(&mut func));
        let NirType::Ptr(inner) = &func.params[0].ty else {
            panic!("expected pointer parameter");
        };
        let NirType::Aggregate { fields, .. } = inner.as_ref() else {
            panic!("expected aggregate parameter");
        };
        assert_eq!(fields[0].ty, u8_ty);
        assert_eq!(fields[1].ty, NirType::Unknown);
    }

    #[test]
    fn aggregate_fields_preserves_known_member_type_for_narrower_access() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut func = PreHirFunction {
            variadic_fixed_arity: None,
            name: "preserve_known_field".to_string(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: Default::default(),
            params: vec![PreHirBinding {
                name: "node".to_string(),
                ty: NirType::Ptr(Box::new(NirType::Aggregate {
                    size: 8,
                    fields: vec![
                        StructField {
                            offset: 0,
                            ty: u32_ty.clone(),
                            name: "flags".to_string(),
                        },
                        StructField {
                            offset: 4,
                            ty: NirType::Unknown,
                            name: "value".to_string(),
                        },
                    ],
                })),
                surface_type_name: Some("ConfigNode *".to_string()),
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: Vec::new(),
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: vec![
                PreHirStmt::Expr(
                    PreHirExpr::FieldAccess {
                        base: Box::new(PreHirExpr::Var("node".to_string())),
                        field_name: "flags".to_string(),
                        offset: 0,
                        ty: u8_ty,
                    },
                    Default::default(),
                ),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::FieldAccess {
                        base: Box::new(PreHirExpr::Var("node".to_string())),
                        field_name: "value".to_string(),
                        offset: 4,
                        ty: u32_ty.clone(),
                    },
                    rhs: PreHirExpr::Const(0x1234_5678, u32_ty.clone()),
                },
            ],
            calling_convention: Default::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            callee_observed_max_arity: Default::default(),
            callee_summaries: Default::default(),
        };

        assert!(apply_aggregate_fields_pass(&mut func));
        let NirType::Ptr(inner) = &func.params[0].ty else {
            panic!("expected pointer parameter");
        };
        let NirType::Aggregate { fields, .. } = inner.as_ref() else {
            panic!("expected aggregate parameter");
        };
        assert_eq!(fields[0].name, "flags");
        assert_eq!(fields[0].ty, u32_ty);
        assert_eq!(fields[1].name, "value");
        assert_eq!(fields[1].ty, u32_ty);
    }

    #[test]
    fn aggregate_fields_keeps_homogeneous_integer_pointers_array_like() {
        for bits in [8, 16, 32, 64] {
            let u32_ty = NirType::Int {
                bits,
                signed: false,
            };
            let mut func = PreHirFunction {
                variadic_fixed_arity: None,
                name: "homogeneous_scalar_offsets".to_string(),
                int_param_offsets: Vec::new(),
                float_param_offsets: Vec::new(),
                float_param_regs: Vec::new(),
                float_shares_int_slots: false,
                abi_register_names: Default::default(),
                params: vec![PreHirBinding {
                    name: "values".to_string(),
                    ty: NirType::Ptr(Box::new(u32_ty.clone())),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::ParamIndex(0)),
                    initializer: None,
                }],
                locals: Vec::new(),
                return_type: NirType::Unknown,
                surface_return_type_name: None,
                body: vec![
                    PreHirStmt::Expr(
                        PreHirExpr::Load {
                            ptr: Box::new(PreHirExpr::Var("values".to_string())),
                            ty: u32_ty.clone(),
                        },
                        Default::default(),
                    ),
                    PreHirStmt::Expr(
                        PreHirExpr::Load {
                            ptr: Box::new(PreHirExpr::PtrOffset {
                                base: Box::new(PreHirExpr::Var("values".to_string())),
                                offset: i64::from(bits / 8),
                            }),
                            ty: u32_ty.clone(),
                        },
                        Default::default(),
                    ),
                ],
                calling_convention: Default::default(),
                is_64bit: true,
                is_big_endian: false,
                suppress_entry_register_params: false,
                callee_observed_max_arity: Default::default(),
                callee_summaries: Default::default(),
            };

            assert!(!apply_aggregate_fields_pass(&mut func));
            assert_eq!(func.params[0].ty, NirType::Ptr(Box::new(u32_ty.clone())));
            // Known record fields remain authoritative even when homogeneous.
            let known = NirType::Ptr(Box::new(NirType::Aggregate {
                size: bits / 4,
                fields: vec![
                    StructField {
                        offset: 0,
                        ty: u32_ty.clone(),
                        name: "first".into(),
                    },
                    StructField {
                        offset: bits / 8,
                        ty: u32_ty,
                        name: "second".into(),
                    },
                ],
            }));
            func.params[0].ty = known.clone();
            func.params[0].surface_type_name = Some("KnownRecord *".into());
            assert!(!apply_aggregate_fields_pass(&mut func));
            assert_eq!(func.params[0].ty, known);
        }
    }

    #[test]
    fn aggregate_fields_uses_windows_struct_field_names_when_surface_type_known() {
        let mut func = PreHirFunction {
            variadic_fixed_arity: None,
            name: "rect_shape".to_string(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: Default::default(),
            params: vec![PreHirBinding {
                name: "param_1".to_string(),
                ty: ptr_unknown(),
                surface_type_name: Some("LPRECT".to_string()),
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: Vec::new(),
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: vec![
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 0,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 4,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 8,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 12,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    },
                    Default::default(),
                ),
            ],
            calling_convention: Default::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            callee_observed_max_arity: Default::default(),
            callee_summaries: Default::default(),
        };

        assert!(apply_aggregate_fields_pass(&mut func));
        let NirType::Ptr(inner) = &func.params[0].ty else {
            panic!("expected pointer param");
        };
        let NirType::Aggregate { fields, .. } = inner.as_ref() else {
            panic!("expected inferred aggregate");
        };
        let names = fields
            .iter()
            .map(|field| field.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["left", "top", "right", "bottom"]);
    }

    #[test]
    fn aggregate_fields_infers_aggregate_from_multi_offset_accesses() {
        // Verify the aggregate field pass fires and infers correct field offsets
        // from multiple memory accesses on a pointer parameter.
        let mut func = PreHirFunction {
            variadic_fixed_arity: None,
            name: "process_info_infer".to_string(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: Default::default(),
            params: vec![PreHirBinding {
                name: "param_1".to_string(),
                ty: ptr_unknown(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: Vec::new(),
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: vec![
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 0,
                        }),
                        ty: NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 8,
                        }),
                        ty: NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 16,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 20,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
            ],
            calling_convention: Default::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            callee_observed_max_arity: Default::default(),
            callee_summaries: Default::default(),
        };

        // The aggregate fields pass must fire: a pointer is being accessed at
        // multiple offsets so the binding is upgraded to an aggregate.
        assert!(apply_aggregate_fields_pass(&mut func));
        let NirType::Ptr(inner) = &func.params[0].ty else {
            panic!("expected pointer param");
        };
        let NirType::Aggregate { size, fields } = inner.as_ref() else {
            panic!("expected inferred aggregate");
        };
        // Inferred size = offset 20 + 4 bytes (u32) = 24.
        assert_eq!(*size, 24);
        // All four accessed offsets must appear as fields.
        assert_eq!(fields.len(), 4);
        let offsets: std::collections::BTreeSet<u32> = fields.iter().map(|f| f.offset).collect();
        assert_eq!(
            offsets,
            [0u32, 8, 16, 20]
                .into_iter()
                .collect::<std::collections::BTreeSet<u32>>()
        );
    }

    #[test]
    fn aggregate_fields_infers_process_information_surface_from_explicit_hint() {
        // When the caller supplies an explicit surface_type_name matching a known
        // Win32 struct (via LP prefix stripping), the aggregate pass must resolve
        // that name and propagate the surface type correctly.
        let mut func = PreHirFunction {
            variadic_fixed_arity: None,
            name: "process_info_hint".to_string(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: Default::default(),
            params: vec![PreHirBinding {
                name: "param_1".to_string(),
                ty: ptr_unknown(),
                surface_type_name: Some("LPPROCESS_INFORMATION".to_string()),
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: Vec::new(),
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: vec![
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 0,
                        }),
                        ty: NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 8,
                        }),
                        ty: NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 16,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: 20,
                        }),
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
            ],
            calling_convention: Default::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            callee_observed_max_arity: Default::default(),
            callee_summaries: Default::default(),
        };

        assert!(apply_aggregate_fields_pass(&mut func));
        // With an explicit "LPPROCESS_INFORMATION" hint the aggregate pass resolves
        // "PROCESS_INFORMATION" and assigns canonical field names from that struct.
        let NirType::Ptr(inner) = &func.params[0].ty else {
            panic!("expected pointer param");
        };
        let NirType::Aggregate { fields, .. } = inner.as_ref() else {
            panic!("expected inferred aggregate");
        };
        let names: std::collections::BTreeSet<&str> =
            fields.iter().map(|f| f.name.as_str()).collect();
        // All four PROCESS_INFORMATION field names must be present.
        assert!(
            names.contains("hProcess"),
            "expected hProcess field, got: {names:?}"
        );
        assert!(
            names.contains("hThread"),
            "expected hThread field, got: {names:?}"
        );
        assert!(
            names.contains("dwProcessId"),
            "expected dwProcessId field, got: {names:?}"
        );
        assert!(
            names.contains("dwThreadId"),
            "expected dwThreadId field, got: {names:?}"
        );
    }

    #[test]
    fn aggregate_alias_root_flattens_nested_ptr_offsets() {
        let root_expr = PreHirExpr::Var("s".to_string());
        let inner = PreHirExpr::PtrOffset {
            base: Box::new(root_expr.clone()),
            offset: 16,
        };
        let outer = PreHirExpr::PtrOffset {
            base: Box::new(inner),
            offset: 8,
        };
        let (resolved_root, total_offset) = super::aggregate_alias_root(&outer).expect("flatten");
        assert_eq!(resolved_root, root_expr);
        assert_eq!(total_offset, 24);
    }

    #[test]
    fn i686_struct_with_pointer_field_gets_single_aggregate_across_passes() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };

        for (is_64bit, expected_size) in [(false, 100u32), (true, 104u32)] {
            let mut func = PreHirFunction {
                name: "i686_agg_consistency".to_string(),
                params: vec![PreHirBinding {
                    name: "param_1".to_string(),
                    ty: ptr_unknown(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::ParamIndex(0)),
                    initializer: None,
                }],
                body: vec![
                    PreHirStmt::Expr(
                        PreHirExpr::Load {
                            ptr: Box::new(PreHirExpr::PtrOffset {
                                base: Box::new(PreHirExpr::Var("param_1".to_string())),
                                offset: 0x58,
                            }),
                            ty: u32_ty.clone(),
                        },
                        Default::default(),
                    ),
                    PreHirStmt::Expr(
                        PreHirExpr::Load {
                            ptr: Box::new(PreHirExpr::PtrOffset {
                                base: Box::new(PreHirExpr::Var("param_1".to_string())),
                                offset: 0x60,
                            }),
                            ty: ptr_u8(),
                        },
                        Default::default(),
                    ),
                ],
                is_64bit,
                ..Default::default()
            };

            assert!(apply_aggregate_fields_pass(&mut func));
            let expected_agg = NirType::Aggregate {
                size: expected_size,
                fields: vec![
                    StructField {
                        offset: 0x58,
                        ty: u32_ty.clone(),
                        name: "field_58".to_string(),
                    },
                    StructField {
                        offset: 0x60,
                        ty: ptr_u8(),
                        name: "field_60".to_string(),
                    },
                ],
            };
            assert_eq!(
                func.params[0].ty,
                NirType::Ptr(Box::new(expected_agg.clone()))
            );

            // Once FieldAccess nodes exist, constraint propagation must agree on the exact
            // same aggregate size and must not wrap `param_1` in a second cast.
            func.body = vec![
                PreHirStmt::Expr(
                    PreHirExpr::FieldAccess {
                        base: Box::new(PreHirExpr::Var("param_1".to_string())),
                        offset: 0x58,
                        field_name: "field_58".to_string(),
                        ty: u32_ty.clone(),
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::FieldAccess {
                        base: Box::new(PreHirExpr::Var("param_1".to_string())),
                        offset: 0x60,
                        field_name: "field_60".to_string(),
                        ty: ptr_u8(),
                    },
                    Default::default(),
                ),
            ];

            crate::types::apply_type_constraint_propagation(&mut func);
            assert_eq!(func.params[0].ty, NirType::Ptr(Box::new(expected_agg)));
            assert!(
                func.body.iter().all(|stmt| matches!(
                    stmt,
                    PreHirStmt::Expr(PreHirExpr::FieldAccess { base, .. }, _)
                        if matches!(base.as_ref(), PreHirExpr::Var(name) if name == "param_1")
                )),
                "unexpected cast wrapped around base for is_64bit={is_64bit}: {:?}",
                func.body
            );
        }
    }

    #[test]
    fn aggregate_alias_rewrite_uses_target_pointer_stride() {
        let ptr_ptr_u8 = NirType::Ptr(Box::new(ptr_u8()));
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };

        for (is_64bit, expected_offset) in [(false, 20i64), (true, 24i64)] {
            let mut func = PreHirFunction {
                name: "alias_ptr_stride".to_string(),
                params: vec![PreHirBinding {
                    name: "param_1".to_string(),
                    ty: ptr_unknown(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::ParamIndex(0)),
                    initializer: None,
                }],
                locals: vec![PreHirBinding {
                    name: "alias".to_string(),
                    ty: ptr_ptr_u8.clone(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: Some(PreHirExpr::PtrOffset {
                        base: Box::new(PreHirExpr::Var("param_1".to_string())),
                        offset: 16,
                    }),
                }],
                body: vec![PreHirStmt::Return(
                    Some(PreHirExpr::Index {
                        base: Box::new(PreHirExpr::Var("alias".to_string())),
                        index: Box::new(PreHirExpr::Const(1, u32_ty.clone())),
                        elem_ty: ptr_u8(),
                    }),
                    Default::default(),
                )],
                is_64bit,
                ..Default::default()
            };

            assert!(apply_aggregate_alias_access_rewrite_pass(&mut func));
            assert_eq!(
                func.body,
                vec![PreHirStmt::Return(
                    Some(PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("param_1".to_string())),
                            offset: expected_offset,
                        }),
                        ty: ptr_u8(),
                    }),
                    Default::default()
                )]
            );
        }
    }
}
