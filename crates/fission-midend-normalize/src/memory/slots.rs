use super::super::cleanup::expr_has_side_effects;
use super::super::pipeline::normalize_expr;
use super::partition::{collect_partitioned_memory_accesses, type_byte_size_with_pointer_bytes};
use super::typed_facts::collect_typed_fact_inventory;
use crate::analysis::defuse::{collect_assigned_names, collect_expr_vars};
use crate::prelude::*;
use crate::{HashMap, HashSet};
use fission_midend_core::wave_stats::add_surface_binding_promotions;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct MemorySlotKey {
    base_repr: String,
    offset: i64,
    access_size: u32,
    stride: Option<i64>,
}

#[derive(Debug, Clone)]
struct MemorySlotCandidate {
    key: MemorySlotKey,
    base: PreHirExpr,
    offset: i64,
    elem_ty: NirType,
    count: usize,
    first_seen: usize,
}

#[derive(Debug, Clone)]
struct MemorySlotPattern {
    key: MemorySlotKey,
    base: PreHirExpr,
    elem_ty: NirType,
    index: Option<PreHirExpr>,
}

#[derive(Debug, Default, Clone)]
struct AddressParts {
    base: Option<PreHirExpr>,
    const_offset: i64,
    scaled_index: Option<(PreHirExpr, i64)>,
}

#[derive(Debug, Clone)]
struct MemorySlotAlias {
    alias: String,
    elem_ty: NirType,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MemorySlotFamilyKey {
    base_repr: String,
    family_offset: i64,
    access_size: u32,
    stride: i64,
}

pub fn normalize_binding_initializers(bindings: &mut [PreHirBinding]) {
    for binding in bindings {
        if let Some(initializer) = &mut binding.initializer {
            normalize_expr(initializer);
        }
    }
}

pub fn apply_memory_slot_surfacing(func: &mut PreHirFunction) -> bool {
    apply_memory_slot_surfacing_with_mode(func, false)
}

pub fn apply_memory_slot_surfacing_cheap(func: &mut PreHirFunction) -> bool {
    apply_memory_slot_surfacing_with_mode(func, true)
}

fn apply_memory_slot_surfacing_with_mode(func: &mut PreHirFunction, cheap_only: bool) -> bool {
    let pointer_bytes = if func.is_64bit { 8 } else { 4 };
    let mut candidates = HashMap::<MemorySlotKey, MemorySlotCandidate>::default();
    collect_memory_slot_candidates(func, pointer_bytes, &mut candidates);
    let alias_defs = collect_single_var_aliases(&func.body);
    let mut assigned = HashSet::default();
    collect_assigned_names(&func.body, &mut assigned);
    let assigned: HashSet<String> = assigned.into_iter().map(str::to_string).collect();
    let mut ordered_candidates = candidates.values().collect::<Vec<_>>();
    ordered_candidates.sort_by(|lhs, rhs| {
        lhs.first_seen.cmp(&rhs.first_seen).then_with(|| {
            lhs.key
                .base_repr
                .cmp(&rhs.key.base_repr)
                .then_with(|| lhs.key.offset.cmp(&rhs.key.offset))
                .then_with(|| lhs.key.access_size.cmp(&rhs.key.access_size))
                .then_with(|| lhs.key.stride.cmp(&rhs.key.stride))
                .then_with(|| lhs.offset.cmp(&rhs.offset))
                .then_with(|| lhs.count.cmp(&rhs.count))
                .then_with(|| format_expr_key(&lhs.base).cmp(&format_expr_key(&rhs.base)))
                .then_with(|| format!("{:?}", lhs.elem_ty).cmp(&format!("{:?}", rhs.elem_ty)))
        })
    });
    let inventory = collect_typed_fact_inventory(func, false);
    let mut family_counts = HashMap::<MemorySlotFamilyKey, usize>::default();
    let mut family_lanes = HashMap::<MemorySlotFamilyKey, HashSet<i64>>::default();
    let mut family_base_offsets = HashMap::<MemorySlotFamilyKey, i64>::default();
    for candidate in &ordered_candidates {
        let family_key = memory_slot_family_key(&candidate.key);
        *family_counts.entry(family_key.clone()).or_insert(0) += candidate.count;
        family_lanes
            .entry(family_key.clone())
            .or_default()
            .insert(candidate.key.offset);
        family_base_offsets
            .entry(family_key)
            .and_modify(|offset| *offset = (*offset).min(candidate.key.offset))
            .or_insert(candidate.key.offset);
    }
    let mut aliases = HashMap::<MemorySlotKey, MemorySlotAlias>::default();
    let mut used_names = func
        .params
        .iter()
        .chain(func.locals.iter())
        .map(|binding| binding.name.clone())
        .collect::<HashSet<_>>();

    let abi_register_names = &func.abi_register_names;
    let mut promoted_bindings = Vec::new();
    for candidate in ordered_candidates {
        if cheap_only && !is_cheap_slot_candidate(candidate, abi_register_names) {
            continue;
        }
        let family_key = memory_slot_family_key(&candidate.key);
        let family_total = family_counts.get(&family_key).copied().unwrap_or(0);
        let family_lane_count = family_lanes.get(&family_key).map(HashSet::len).unwrap_or(0);
        let exact_indexable = candidate.key.stride.is_none()
            || candidate.key.stride == Some(i64::from(candidate.key.access_size));
        if !((exact_indexable && candidate.count >= 2)
            || (family_total >= 2 && family_lane_count >= 2))
        {
            continue;
        }
        let display_base = resolve_slot_alias_base(func, &alias_defs, &candidate.base);
        if !is_surface_stable_slot_display_base(func, &inventory, &display_base, candidate.offset) {
            continue;
        }
        // The alias is a declaration with an initializer, which runs before
        // the body. A base the body assigns -- a cursor walked through a
        // loop -- has no single value for it to read.
        let mut read = HashSet::default();
        collect_expr_vars(&display_base, &mut read);
        if read.iter().any(|name| assigned.contains(name.as_str())) {
            continue;
        }
        let family_base = family_base_offsets
            .get(&memory_slot_family_key(&candidate.key))
            .copied();
        let alias = next_slot_alias_name(&candidate.key, family_base, &mut used_names);
        aliases.insert(
            candidate.key.clone(),
            MemorySlotAlias {
                alias: alias.clone(),
                elem_ty: candidate.elem_ty.clone(),
            },
        );
        let derived_origin = derive_slot_alias_origin(func, &display_base);
        promoted_bindings.push(PreHirBinding {
            name: alias,
            ty: NirType::Ptr(Box::new(candidate.elem_ty.clone())),
            surface_type_name: None,
            origin: derived_origin,
            initializer: Some(PreHirExpr::Cast {
                ty: NirType::Ptr(Box::new(candidate.elem_ty.clone())),
                expr: Box::new(PreHirExpr::PtrOffset {
                    base: Box::new(display_base),
                    offset: candidate.offset,
                }),
            }),
        });
    }

    promoted_bindings.sort_by(|lhs, rhs| lhs.name.cmp(&rhs.name));
    func.locals.extend(promoted_bindings);

    add_surface_binding_promotions(aliases.len());

    rewrite_memory_slot_stmts(&mut func.body, &aliases, pointer_bytes)
}

fn slot_surface_type_name(
    base: &PreHirExpr,
    func: &PreHirFunction,
    inventory: &super::typed_facts::TypedFactInventory,
) -> Option<String> {
    let PreHirExpr::Var(name) = base else {
        return None;
    };
    if let Some(object_facts) = inventory.objects.get(name)
        && let Some(struct_name) = object_facts.resolved_struct_name.as_ref()
    {
        return Some(struct_name.clone());
    }
    func.params
        .iter()
        .chain(func.locals.iter())
        .find(|binding| binding.name == *name)
        .and_then(|binding| binding.surface_type_name.clone())
}

fn collect_single_var_aliases(stmts: &[PreHirStmt]) -> HashMap<String, PreHirExpr> {
    let mut counts = HashMap::<String, usize>::default();
    let mut defs = HashMap::<String, PreHirExpr>::default();

    fn visit_stmt(
        stmt: &PreHirStmt,
        counts: &mut HashMap<String, usize>,
        defs: &mut HashMap<String, PreHirExpr>,
    ) {
        match stmt {
            // Every assignment counts, whatever it assigns: `p = q` followed
            // by `p = p + 16` in a loop leaves `p` an alias of `q` for one
            // iteration only.
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => {
                let entry = counts.entry(name.clone()).or_insert(0);
                *entry += 1;
                if *entry == 1 && matches!(rhs, PreHirExpr::Var(_)) {
                    defs.insert(name.clone(), rhs.clone());
                } else {
                    defs.remove(name);
                }
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => {
                for nested in body.iter() {
                    visit_stmt(nested, counts, defs);
                }
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                for nested in then_body.iter() {
                    visit_stmt(nested, counts, defs);
                }
                for nested in else_body.iter() {
                    visit_stmt(nested, counts, defs);
                }
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init.as_deref() {
                    visit_stmt(init, counts, defs);
                }
                if let Some(update) = update.as_deref() {
                    visit_stmt(update, counts, defs);
                }
                for nested in body.iter() {
                    visit_stmt(nested, counts, defs);
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    for nested in case.body.iter() {
                        visit_stmt(nested, counts, defs);
                    }
                }
                for nested in default.iter() {
                    visit_stmt(nested, counts, defs);
                }
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_) => {}
        }
    }

    for stmt in stmts {
        visit_stmt(stmt, &mut counts, &mut defs);
    }
    defs
}

fn resolve_slot_alias_base(
    func: &PreHirFunction,
    alias_defs: &HashMap<String, PreHirExpr>,
    base: &PreHirExpr,
) -> PreHirExpr {
    fn resolve_var(
        func: &PreHirFunction,
        alias_defs: &HashMap<String, PreHirExpr>,
        name: &str,
        depth: usize,
    ) -> PreHirExpr {
        if depth >= 8 {
            return PreHirExpr::Var(name.to_string());
        }
        if let Some(PreHirExpr::Var(other)) = alias_defs.get(name)
            && other != name
        {
            return resolve_var(func, alias_defs, other, depth + 1);
        }
        let maybe_initializer = func
            .params
            .iter()
            .chain(func.locals.iter())
            .find(|binding| binding.name == name)
            .and_then(|binding| binding.initializer.as_ref());
        let Some(initializer) = maybe_initializer else {
            return PreHirExpr::Var(name.to_string());
        };
        match initializer {
            PreHirExpr::Var(other) if other != name => {
                resolve_var(func, alias_defs, other, depth + 1)
            }
            _ => PreHirExpr::Var(name.to_string()),
        }
    }

    match base {
        // Only a variable has a value to trace back. `&g` is the object's
        // address; resolving it as the variable `g` printed the object's
        // contents where its address was meant.
        PreHirExpr::Var(name) => resolve_var(func, alias_defs, name, 0),
        PreHirExpr::Cast { ty, expr } => PreHirExpr::Cast {
            ty: ty.clone(),
            expr: Box::new(resolve_slot_alias_base(func, alias_defs, expr)),
        },
        PreHirExpr::PtrOffset { base, offset } => PreHirExpr::PtrOffset {
            base: Box::new(resolve_slot_alias_base(func, alias_defs, base)),
            offset: *offset,
        },
        _ => base.clone(),
    }
}

fn derive_slot_alias_origin(func: &PreHirFunction, base: &PreHirExpr) -> Option<NirBindingOrigin> {
    match base {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => func
            .params
            .iter()
            .chain(func.locals.iter())
            .find(|binding| binding.name == *name)
            .and_then(|binding| match binding.origin {
                Some(NirBindingOrigin::StackOffset(offset))
                | Some(NirBindingOrigin::DerivedFromStackOffset(offset)) => {
                    Some(NirBindingOrigin::DerivedFromStackOffset(offset))
                }
                _ => None,
            }),
        PreHirExpr::Cast { expr, .. } => derive_slot_alias_origin(func, expr),
        PreHirExpr::PtrOffset { base, .. } => derive_slot_alias_origin(func, base),
        _ => None,
    }
}

fn is_surface_stable_slot_display_base(
    func: &PreHirFunction,
    inventory: &super::typed_facts::TypedFactInventory,
    base: &PreHirExpr,
    // Retained for API compatibility with callers that reasoned about the
    // *promoted slot's own* offset from `base` -- irrelevant to whether
    // `base` itself is a stable value to hoist an initializer expression
    // ahead of. A promoted local's initializer is only order-safe if
    // everything it reads (including `base`, whatever offset it sits at)
    // is already defined at the top of the function; the offset a
    // downstream slot happens to sit at doesn't change that. This used to
    // short-circuit to `true` for any non-zero offset, which let
    // temp-like bases (SSA values only assigned later in the body, e.g.
    // `uVar1 = sp;`) through unchecked -- producing a hoisted declaration
    // whose initializer read an as-yet-undefined variable.
    _offset: i64,
) -> bool {
    match base {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => {
            if is_cheap_slot_base(base, &func.abi_register_names)
                || slot_surface_type_name(base, func, inventory).is_some()
            {
                return true;
            }
            if let Some(binding) = func
                .params
                .iter()
                .chain(func.locals.iter())
                .find(|binding| binding.name == *name)
                && binding.is_temp_like()
            {
                return false;
            }
            // `binding.is_temp_like()` defaults to `false` when a binding's
            // `origin` is `None` (unclassified at this point in the
            // pipeline) -- that's not the same as *confirmed* stable, so
            // still fall back to the name-pattern heuristic rather than
            // trusting an absence of classification as a green light.
            !looks_like_synthetic_temp_name(name)
        }
        PreHirExpr::Cast { expr, .. } => {
            is_surface_stable_slot_display_base(func, inventory, expr, 0)
        }
        PreHirExpr::Load { ptr, .. } => {
            is_surface_stable_slot_display_base(func, inventory, ptr, 0)
        }
        PreHirExpr::PtrOffset { base, .. } => {
            is_surface_stable_slot_display_base(func, inventory, base, 0)
        }
        // Pointer arithmetic sometimes surfaces as raw `Binary::Add`/`Sub`
        // rather than `PtrOffset` (e.g. `uVar1 + 12`, not yet canonicalized
        // at this point in the pipeline) -- either operand could carry a
        // temp-like base, so both must check out stable.
        PreHirExpr::Binary { lhs, rhs, .. } => {
            is_surface_stable_slot_display_base(func, inventory, lhs, 0)
                && is_surface_stable_slot_display_base(func, inventory, rhs, 0)
        }
        _ => true,
    }
}

fn looks_like_synthetic_temp_name(name: &str) -> bool {
    name.starts_with("uVar")
        || name.starts_with("iVar")
        || name.starts_with("xVar")
        || name.starts_with("bVar")
}

fn is_cheap_slot_candidate(candidate: &MemorySlotCandidate, names: &AbiRegisterNames) -> bool {
    is_cheap_slot_base(&candidate.base, names)
        && candidate
            .key
            .stride
            .is_none_or(|stride| stride == i64::from(candidate.key.access_size))
}

/// A slot base is cheap when it is the frame itself (the convention's stack
/// or frame pointer) or a parameter or stack-home name.
fn is_cheap_slot_base(expr: &PreHirExpr, names: &AbiRegisterNames) -> bool {
    match expr {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => {
            names.is_stack_or_frame_pointer(name)
                || name.starts_with("param_")
                || name.starts_with("local_")
        }
        PreHirExpr::Cast { expr, .. } => is_cheap_slot_base(expr, names),
        _ => false,
    }
}

fn memory_slot_family_key(key: &MemorySlotKey) -> MemorySlotFamilyKey {
    let (family_offset, _) = slot_family_layout(key);
    MemorySlotFamilyKey {
        base_repr: key.base_repr.clone(),
        family_offset,
        access_size: key.access_size,
        stride: key.stride.unwrap_or(i64::from(key.access_size)),
    }
}

fn collect_memory_slot_candidates(
    func: &PreHirFunction,
    pointer_bytes: u32,
    candidates: &mut HashMap<MemorySlotKey, MemorySlotCandidate>,
) {
    for (first_seen, access) in collect_partitioned_memory_accesses(&func.body, func.is_64bit)
        .into_iter()
        .enumerate()
    {
        let access_size = match type_byte_size_with_pointer_bytes(&access.access_ty, pointer_bytes)
        {
            Some(size) => size,
            None => continue,
        };
        let key = MemorySlotKey {
            base_repr: access.base_repr.clone(),
            offset: access.const_offset,
            access_size,
            stride: access.stride,
        };
        candidates
            .entry(key.clone())
            .and_modify(|candidate| candidate.count += 1)
            .or_insert_with(|| MemorySlotCandidate {
                key: key.clone(),
                base: access.base.clone(),
                offset: access.const_offset,
                elem_ty: access.access_ty.clone(),
                count: 1,
                first_seen,
            });
    }
}

fn rewrite_memory_slot_stmts(
    stmts: &mut [PreHirStmt],
    aliases: &HashMap<MemorySlotKey, MemorySlotAlias>,
    pointer_bytes: u32,
) -> bool {
    let mut changed = false;
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                changed |= rewrite_memory_slot_lvalue(lhs, aliases, pointer_bytes);
                changed |= rewrite_memory_slot_expr(rhs, aliases, pointer_bytes);
            }
            PreHirStmt::VaStart { va_list, .. } => {
                changed |= rewrite_memory_slot_expr(va_list, aliases, pointer_bytes);
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                changed |= rewrite_memory_slot_expr(expr, aliases, pointer_bytes);
            }
            PreHirStmt::Block(stmts) => {
                changed |= rewrite_memory_slot_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts),
                    aliases,
                    pointer_bytes,
                );
            }
            PreHirStmt::While {
                cond, body: stmts, ..
            }
            | PreHirStmt::DoWhile {
                body: stmts, cond, ..
            } => {
                changed |= rewrite_memory_slot_expr(cond, aliases, pointer_bytes);
                changed |= rewrite_memory_slot_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts),
                    aliases,
                    pointer_bytes,
                );
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body: stmts,
                ..
            } => {
                if let Some(init) = init {
                    changed |= rewrite_memory_slot_stmts(
                        std::slice::from_mut(init.as_mut()),
                        aliases,
                        pointer_bytes,
                    );
                }
                if let Some(cond) = cond {
                    changed |= rewrite_memory_slot_expr(cond, aliases, pointer_bytes);
                }
                changed |= rewrite_memory_slot_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts),
                    aliases,
                    pointer_bytes,
                );
                if let Some(update) = update {
                    changed |= rewrite_memory_slot_stmts(
                        std::slice::from_mut(update.as_mut()),
                        aliases,
                        pointer_bytes,
                    );
                }
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                changed |= rewrite_memory_slot_expr(expr, aliases, pointer_bytes);
                for case in cases {
                    changed |= rewrite_memory_slot_stmts(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        aliases,
                        pointer_bytes,
                    );
                }
                changed |= rewrite_memory_slot_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    aliases,
                    pointer_bytes,
                );
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                changed |= rewrite_memory_slot_expr(cond, aliases, pointer_bytes);
                changed |= rewrite_memory_slot_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    aliases,
                    pointer_bytes,
                );
                changed |= rewrite_memory_slot_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    aliases,
                    pointer_bytes,
                );
            }
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
    changed
}

fn rewrite_memory_slot_lvalue(
    lhs: &mut PreHirLValue,
    aliases: &HashMap<MemorySlotKey, MemorySlotAlias>,
    pointer_bytes: u32,
) -> bool {
    match lhs {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, ty } => {
            let changed = rewrite_memory_slot_expr(ptr, aliases, pointer_bytes);
            if let Some(pattern) = parse_memory_slot_pattern(ptr, ty, pointer_bytes)
                && let Some(alias) = aliases.get(&pattern.key)
            {
                *lhs = if let Some(index) = pattern.index {
                    PreHirLValue::Index {
                        base: Box::new(PreHirExpr::Var(alias.alias.clone())),
                        index: Box::new(index),
                        elem_ty: alias.elem_ty.clone(),
                    }
                } else {
                    PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::Var(alias.alias.clone())),
                        ty: alias.elem_ty.clone(),
                    }
                };
                return true;
            }
            changed
        }
        PreHirLValue::Index { base, index, .. } => {
            let mut changed = rewrite_memory_slot_expr(base, aliases, pointer_bytes);
            changed |= rewrite_memory_slot_expr(index, aliases, pointer_bytes);
            changed
        }
        PreHirLValue::FieldAccess { base, .. } => {
            rewrite_memory_slot_expr(base, aliases, pointer_bytes)
        }
    }
}

fn rewrite_memory_slot_expr(
    expr: &mut PreHirExpr,
    aliases: &HashMap<MemorySlotKey, MemorySlotAlias>,
    pointer_bytes: u32,
) -> bool {
    let mut changed = false;
    match expr {
        PreHirExpr::Load { ptr, ty } => {
            changed |= rewrite_memory_slot_expr(ptr, aliases, pointer_bytes);
            if let Some(pattern) = parse_memory_slot_pattern(ptr, ty, pointer_bytes)
                && let Some(alias) = aliases.get(&pattern.key)
            {
                *expr = if let Some(index) = pattern.index {
                    PreHirExpr::Index {
                        base: Box::new(PreHirExpr::Var(alias.alias.clone())),
                        index: Box::new(index),
                        elem_ty: ty.clone(),
                    }
                } else {
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var(alias.alias.clone())),
                        ty: ty.clone(),
                    }
                };
                return true;
            }
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => {
            changed |= rewrite_memory_slot_expr(expr, aliases, pointer_bytes);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            changed |= rewrite_memory_slot_expr(lhs, aliases, pointer_bytes);
            changed |= rewrite_memory_slot_expr(rhs, aliases, pointer_bytes);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                changed |= rewrite_memory_slot_expr(arg, aliases, pointer_bytes);
            }
        }
        PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
            changed |= rewrite_memory_slot_expr(base, aliases, pointer_bytes);
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= rewrite_memory_slot_expr(base, aliases, pointer_bytes);
            changed |= rewrite_memory_slot_expr(index, aliases, pointer_bytes);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= rewrite_memory_slot_expr(cond, aliases, pointer_bytes);
            changed |= rewrite_memory_slot_expr(then_expr, aliases, pointer_bytes);
            changed |= rewrite_memory_slot_expr(else_expr, aliases, pointer_bytes);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
    changed
}

fn parse_memory_slot_pattern(
    ptr: &PreHirExpr,
    elem_ty: &NirType,
    pointer_bytes: u32,
) -> Option<MemorySlotPattern> {
    let access_size = type_byte_size_with_pointer_bytes(elem_ty, pointer_bytes)?;
    let elem_size = i64::from(access_size);
    let mut parts = AddressParts::default();
    collect_address_parts(ptr, &mut parts, pointer_bytes, 1)?;
    let base = parts.base?;
    if expr_has_side_effects(&base) {
        return None;
    }
    let stride = parts.scaled_index.as_ref().map(|(_, stride)| *stride);
    let index = match parts.scaled_index {
        Some((index, stride)) if stride == elem_size => Some(index),
        Some((index, stride)) if stride > elem_size && stride % elem_size == 0 => Some(index),
        Some(_) => return None,
        None => None,
    };
    let key = MemorySlotKey {
        base_repr: format_expr_key(&base),
        offset: parts.const_offset,
        access_size,
        stride,
    };
    Some(MemorySlotPattern {
        key,
        base,
        elem_ty: elem_ty.clone(),
        index,
    })
}

fn collect_address_parts(
    expr: &PreHirExpr,
    parts: &mut AddressParts,
    pointer_bytes: u32,
    sign: i64,
) -> Option<()> {
    match expr {
        PreHirExpr::Const(value, _) => {
            parts.const_offset += sign * *value;
            Some(())
        }
        PreHirExpr::Cast { expr, .. } => collect_address_parts(expr, parts, pointer_bytes, sign),
        PreHirExpr::PtrOffset { base, offset } => {
            parts.const_offset += sign * *offset;
            collect_address_parts(base, parts, pointer_bytes, sign)
        }
        PreHirExpr::FieldAccess { base, offset, .. } => {
            parts.const_offset += sign * i64::from(*offset);
            collect_address_parts(base, parts, pointer_bytes, sign)
        }
        PreHirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            let stride = i64::from(type_byte_size_with_pointer_bytes(elem_ty, pointer_bytes)?);
            if stride <= 0 {
                return None;
            }
            collect_address_parts(base, parts, pointer_bytes, sign)?;
            if let PreHirExpr::Const(index, _) = index.as_ref() {
                let offset = index.checked_mul(stride)?.checked_mul(sign)?;
                parts.const_offset = parts.const_offset.checked_add(offset)?;
                Some(())
            } else {
                add_scaled_index(parts, index.as_ref().clone(), sign.checked_mul(stride)?)
            }
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs,
            rhs,
            ty,
        } => {
            if let NirType::Ptr(elem_ty) = ty {
                if let Some(elem_sz) =
                    type_byte_size_with_pointer_bytes(elem_ty, pointer_bytes).filter(|&sz| sz > 1)
                {
                    let elem_sz_i = elem_sz as i64;
                    if let PreHirExpr::Const(val, _) = rhs.as_ref() {
                        collect_address_parts(lhs, parts, pointer_bytes, sign)?;
                        let offset = val.checked_mul(elem_sz_i)?.checked_mul(sign)?;
                        parts.const_offset = parts.const_offset.checked_add(offset)?;
                        return Some(());
                    }
                    if let PreHirExpr::Const(val, _) = lhs.as_ref() {
                        collect_address_parts(rhs, parts, pointer_bytes, sign)?;
                        let offset = val.checked_mul(elem_sz_i)?.checked_mul(sign)?;
                        parts.const_offset = parts.const_offset.checked_add(offset)?;
                        return Some(());
                    }
                }
            }
            collect_address_parts(lhs, parts, pointer_bytes, sign)?;
            collect_address_parts(rhs, parts, pointer_bytes, sign)
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs,
            rhs,
            ty,
        } => {
            if let NirType::Ptr(elem_ty) = ty {
                if let Some(elem_sz) =
                    type_byte_size_with_pointer_bytes(elem_ty, pointer_bytes).filter(|&sz| sz > 1)
                {
                    let elem_sz_i = elem_sz as i64;
                    if let PreHirExpr::Const(val, _) = rhs.as_ref() {
                        collect_address_parts(lhs, parts, pointer_bytes, sign)?;
                        let offset = val.checked_mul(elem_sz_i)?.checked_mul(-sign)?;
                        parts.const_offset = parts.const_offset.checked_add(offset)?;
                        return Some(());
                    }
                }
            }
            collect_address_parts(lhs, parts, pointer_bytes, sign)?;
            collect_address_parts(rhs, parts, pointer_bytes, -sign)
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs,
            rhs,
            ..
        } => {
            if let PreHirExpr::Const(value, _) = lhs.as_ref() {
                return add_scaled_index_expr(parts, rhs, sign * *value);
            }
            if let PreHirExpr::Const(value, _) = rhs.as_ref() {
                return add_scaled_index_expr(parts, lhs, sign * *value);
            }
            add_base_expr(parts, expr.clone(), sign)
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs,
            rhs,
            ..
        } => {
            let PreHirExpr::Const(shift, _) = rhs.as_ref() else {
                return add_base_expr(parts, expr.clone(), sign);
            };
            if *shift < 0 || *shift > 30 {
                return add_base_expr(parts, expr.clone(), sign);
            }
            add_scaled_index_expr(parts, lhs, sign * (1_i64 << shift))
        }
        _ => add_base_expr(parts, expr.clone(), sign),
    }
}

fn add_scaled_index_expr(parts: &mut AddressParts, expr: &PreHirExpr, stride: i64) -> Option<()> {
    if let PreHirExpr::Const(value, _) = expr {
        parts.const_offset += stride * *value;
        return Some(());
    }
    if let Some((index, bias)) = extract_index_bias(expr) {
        parts.const_offset += stride * bias;
        return add_scaled_index(parts, index, stride);
    }
    add_scaled_index(parts, expr.clone(), stride)
}

fn extract_index_bias(expr: &PreHirExpr) -> Option<(PreHirExpr, i64)> {
    match expr {
        PreHirExpr::Cast { expr, .. } => extract_index_bias(expr),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs,
            rhs,
            ..
        } => {
            if let PreHirExpr::Const(value, _) = lhs.as_ref() {
                let (index, bias) = extract_index_bias(rhs)?;
                return Some((index, bias + *value));
            }
            if let PreHirExpr::Const(value, _) = rhs.as_ref() {
                let (index, bias) = extract_index_bias(lhs)?;
                return Some((index, bias + *value));
            }
            if !expr_has_side_effects(expr) {
                Some((expr.clone(), 0))
            } else {
                None
            }
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs,
            rhs,
            ..
        } => {
            if let PreHirExpr::Const(value, _) = rhs.as_ref() {
                let (index, bias) = extract_index_bias(lhs)?;
                return Some((index, bias - *value));
            }
            if !expr_has_side_effects(expr) {
                Some((expr.clone(), 0))
            } else {
                None
            }
        }
        _ if !expr_has_side_effects(expr) => Some((expr.clone(), 0)),
        _ => None,
    }
}

fn add_base_expr(parts: &mut AddressParts, expr: PreHirExpr, sign: i64) -> Option<()> {
    if sign != 1 || matches!(expr, PreHirExpr::Const(_, _)) {
        return None;
    }
    match &parts.base {
        Some(existing) if existing != &expr => None,
        Some(_) => Some(()),
        None => {
            parts.base = Some(expr);
            Some(())
        }
    }
}

fn add_scaled_index(parts: &mut AddressParts, expr: PreHirExpr, stride: i64) -> Option<()> {
    if stride <= 0 || expr_has_side_effects(&expr) {
        return None;
    }
    match &parts.scaled_index {
        Some((existing, existing_stride)) if existing != &expr || *existing_stride != stride => {
            None
        }
        Some(_) => Some(()),
        None => {
            parts.scaled_index = Some((expr, stride));
            Some(())
        }
    }
}

fn next_slot_alias_name(
    key: &MemorySlotKey,
    family_base: Option<i64>,
    used_names: &mut HashSet<String>,
) -> String {
    let (family_offset, lane) = slot_family_name_layout(key, family_base);
    let base = if family_offset >= 0 {
        format!("slot_{family_offset:x}")
    } else {
        format!("slot_neg_{:x}", family_offset.unsigned_abs())
    };
    let base = if lane > 0 {
        format!("{base}_lane{lane}")
    } else {
        base
    };
    if used_names.insert(base.clone()) {
        return base;
    }
    let sized = format!("{base}_{}", key.access_size);
    if used_names.insert(sized.clone()) {
        return sized;
    }
    let mut idx = 1usize;
    loop {
        let candidate = format!("{sized}_{idx}");
        if used_names.insert(candidate.clone()) {
            return candidate;
        }
        idx += 1;
    }
}

fn slot_family_name_layout(key: &MemorySlotKey, family_base: Option<i64>) -> (i64, i64) {
    if let Some(family_base) = family_base
        && key.offset >= family_base
    {
        let lane_bytes = key.offset - family_base;
        if lane_bytes % i64::from(key.access_size) == 0 {
            return (family_base, lane_bytes / i64::from(key.access_size));
        }
    }
    slot_family_layout(key)
}

fn slot_family_layout(key: &MemorySlotKey) -> (i64, i64) {
    let Some(stride) = key.stride else {
        return (key.offset, 0);
    };
    if stride <= i64::from(key.access_size) {
        return (key.offset, 0);
    }
    let lane_bytes = key.offset.rem_euclid(stride);
    if lane_bytes % i64::from(key.access_size) != 0 {
        return (key.offset, 0);
    }
    let family_offset = key.offset - lane_bytes;
    let lane = lane_bytes / i64::from(key.access_size);
    (family_offset, lane)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MIPS addresses its frame through `sp`: a slot on it is as cheap as an
    /// x86 slot on `esp`, and a slot on an argument register is not.
    #[test]
    fn sp_based_slot_is_a_cheap_slot_on_mips() {
        let mips = AbiRegisterNames {
            stack_pointer: vec!["sp".to_owned()],
            frame_pointer: vec!["fp".to_owned(), "s8".to_owned()],
            ..AbiRegisterNames::default()
        };
        let var = |name: &str| PreHirExpr::Var(name.to_owned());
        assert!(is_cheap_slot_base(&var("sp"), &mips));
        assert!(is_cheap_slot_base(&var("s8"), &mips));
        assert!(!is_cheap_slot_base(&var("a0"), &mips));
        assert!(is_cheap_slot_base(&var("param_1"), &mips));
    }

    #[test]
    fn collect_address_parts_scales_typed_pointer_binary_add() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ptr_u32_ty = NirType::Ptr(Box::new(u32_ty.clone()));
        let expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("p".to_string())),
            rhs: Box::new(PreHirExpr::Const(5, u32_ty.clone())),
            ty: ptr_u32_ty,
        };
        let mut parts = AddressParts::default();
        collect_address_parts(&expr, &mut parts, 8, 1).expect("collect parts");
        assert_eq!(parts.const_offset, 20); // 5 elements * 4 bytes = 20
        assert_eq!(parts.base, Some(PreHirExpr::Var("p".to_string())));
    }

    #[test]
    fn collect_address_parts_handles_constant_index() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let expr = PreHirExpr::Index {
            base: Box::new(PreHirExpr::Var("arr".to_string())),
            index: Box::new(PreHirExpr::Const(2, u32_ty.clone())),
            elem_ty: u32_ty,
        };
        let mut parts = AddressParts::default();
        collect_address_parts(&expr, &mut parts, 8, 1).expect("collect parts");
        assert_eq!(parts.const_offset, 8); // 2 elements * 4 bytes = 8
        assert_eq!(parts.base, Some(PreHirExpr::Var("arr".to_string())));
    }
    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    fn pointer_local(name: &str) -> PreHirBinding {
        PreHirBinding {
            name: name.to_string(),
            ty: NirType::Ptr(Box::new(u32_ty())),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::StackOffset(-8)),
            initializer: None,
        }
    }

    fn surfacing_func(body: Vec<PreHirStmt>) -> PreHirFunction {
        PreHirFunction {
            variadic_fixed_arity: None,
            name: "f".to_string(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: Default::default(),
            params: vec![PreHirBinding {
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                ..pointer_local("param_1")
            }],
            locals: vec![pointer_local("local_8")],
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body,
            calling_convention: CallingConvention::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            callee_observed_max_arity: Default::default(),
            callee_summaries: Default::default(),
        }
    }

    /// `*(local_8 + 4) |= bit` -- a field read and written through the same
    /// pointer, the shape the pass gives a `slot_4` alias.
    fn field_update(bit: i64) -> [PreHirStmt; 2] {
        let field = || PreHirExpr::PtrOffset {
            base: Box::new(PreHirExpr::Var("local_8".to_string())),
            offset: 4,
        };
        [
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("v".to_string()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(field()),
                    ty: u32_ty(),
                },
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(field()),
                    ty: u32_ty(),
                },
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Or,
                    lhs: Box::new(PreHirExpr::Var("v".to_string())),
                    rhs: Box::new(PreHirExpr::Const(bit, u32_ty())),
                    ty: u32_ty(),
                },
            },
        ]
    }

    fn cursor_from_param() -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("local_8".to_string()),
            rhs: PreHirExpr::Var("param_1".to_string()),
        }
    }

    fn slot_initializers(func: &PreHirFunction) -> Vec<String> {
        func.locals
            .iter()
            .filter(|binding| binding.name.starts_with("slot_"))
            .map(|binding| format!("{:?}", binding.initializer))
            .collect()
    }

    /// Two reads of a field of the global object `g` get an alias whose
    /// initializer is `&g + 32` -- the object's address. Resolving the base
    /// as a variable made it `g + 32`, the object's contents plus 32.
    #[test]
    fn a_slot_alias_of_a_global_field_is_rooted_at_the_globals_address() {
        let field = || PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::AddressOfGlobal("g".to_string())),
                offset: 32,
            }),
            ty: u32_ty(),
        };
        let body = ["a", "b"]
            .into_iter()
            .map(|name| PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var(name.to_string()),
                rhs: field(),
            })
            .collect();
        let mut func = surfacing_func(body);
        assert!(apply_memory_slot_surfacing(&mut func), "{:?}", func.body);
        let initializers = slot_initializers(&func);
        assert_eq!(initializers.len(), 1, "{initializers:?}");
        assert!(
            initializers[0].contains("AddressOfGlobal(\"g\")"),
            "{initializers:?}"
        );
    }

    /// `a = *(g + 160); f(); b = *(g + 160);` where `g` is a global the body
    /// reads but never assigns. A call may store to it, so it does not hold
    /// its entry value: an alias declaration would read it before the call.
    /// A large function surfaces only cheap slots, and this one is not.
    #[test]
    fn a_global_the_body_never_assigns_is_not_a_cheap_slot_base() {
        let field = || PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::Var("tmp_1000".to_string())),
                offset: 160,
            }),
            ty: u32_ty(),
        };
        let read = |name: &str| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs: field(),
        };
        let call = PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "f".to_string(),
                args: Vec::new(),
                ty: NirType::Unknown,
            },
            Default::default(),
        );
        let mut func = surfacing_func(vec![read("a"), call, read("b")]);
        apply_memory_slot_surfacing_cheap(&mut func);
        assert!(slot_initializers(&func).is_empty(), "{:?}", func.locals);
    }

    /// Control for the test below: a pointer copied once out of its
    /// parameter gets the alias, rooted at the parameter.
    #[test]
    fn a_pointer_assigned_once_gets_a_slot_alias_rooted_at_its_source() {
        let mut body = vec![cursor_from_param()];
        body.extend(field_update(1));
        let mut func = surfacing_func(body);
        assert!(apply_memory_slot_surfacing(&mut func), "{:?}", func.body);
        let initializers = slot_initializers(&func);
        assert_eq!(initializers.len(), 1, "{initializers:?}");
        assert!(initializers[0].contains("param_1"), "{initializers:?}");
        assert!(!initializers[0].contains("local_8"), "{initializers:?}");
    }

    /// `p = param; while (..) { p->f |= 1; p = p + 16; }`. The alias is a
    /// declaration whose initializer runs once, before the loop: rooted at
    /// the parameter it names the first element on every iteration, rooted
    /// at the cursor it reads the cursor before anything assigned it.
    #[test]
    fn a_cursor_the_body_advances_gets_no_slot_alias() {
        let mut loop_body = field_update(1).to_vec();
        loop_body.push(PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("local_8".to_string()),
            rhs: PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::Var("local_8".to_string())),
                offset: 16,
            },
        });
        let mut func = surfacing_func(vec![
            cursor_from_param(),
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Var("more".to_string()),
                body: loop_body.into(),
            },
        ]);
        apply_memory_slot_surfacing(&mut func);
        assert!(slot_initializers(&func).is_empty(), "{:?}", func.locals);
    }

    #[test]
    fn rewrites_slot_in_while_cond_and_matches_32bit_ptr_stride() {
        let ptr_ty = NirType::Ptr(Box::new(u32_ty()));
        let ptr_load = |off: i64, scale_i: i64| PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::PtrOffset {
                    base: Box::new(PreHirExpr::Var("rbp".to_string())),
                    offset: off,
                }),
                rhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Mul,
                    lhs: Box::new(PreHirExpr::Var("i".to_string())),
                    rhs: Box::new(PreHirExpr::Const(scale_i, u32_ty())),
                    ty: u32_ty(),
                }),
                ty: ptr_ty.clone(),
            }),
            ty: ptr_ty.clone(),
        };
        let mut func = PreHirFunction {
            name: "f32".to_string(),
            is_64bit: false,
            params: vec![PreHirBinding {
                name: "i".to_string(),
                ty: u32_ty(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![PreHirBinding {
                name: "rbp".to_string(),
                ty: ptr_ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::StackOffset(0)),
                initializer: None,
            }],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("a".to_string()),
                    rhs: ptr_load(-16, 4),
                },
                PreHirStmt::While {
                    origin: Default::default(),
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Ne,
                        lhs: Box::new(ptr_load(-16, 4)),
                        rhs: Box::new(PreHirExpr::Const(0, ptr_ty.clone())),
                        ty: NirType::Bool,
                    },
                    body: vec![].into(),
                },
            ],
            ..Default::default()
        };

        assert!(apply_memory_slot_surfacing(&mut func));
        let PreHirStmt::While { cond, .. } = &func.body[1] else {
            panic!("expected while");
        };
        let PreHirExpr::Binary { lhs, .. } = cond else {
            panic!("expected binary cond");
        };
        assert!(matches!(lhs.as_ref(), PreHirExpr::Index { .. }));
    }
}
