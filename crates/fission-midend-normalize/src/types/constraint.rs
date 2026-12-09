use super::type_flow::{MAX_PTR_NESTING_DEPTH, ptr_nesting_depth};
use crate::prelude::*;
use crate::{HashMap, HashSet};

#[derive(Clone, Default)]
enum FieldResolution {
    #[default]
    Empty,
    Resolved(NirType),
    Conflict,
}

#[derive(Clone, Default)]
struct FieldEvidence {
    observations: Vec<NirType>,
    resolution: FieldResolution,
}

fn record_field_access(
    field_accesses: &mut HashMap<String, HashMap<u32, FieldEvidence>>,
    base_name: &str,
    offset: u32,
    ty: &NirType,
) {
    let entry = field_accesses
        .entry(base_name.to_owned())
        .or_default()
        .entry(offset)
        .or_default();
    if !entry.observations.contains(ty) {
        entry.observations.push(ty.clone());
    }
    entry.resolution = match &entry.resolution {
        FieldResolution::Empty => FieldResolution::Resolved(ty.clone()),
        FieldResolution::Resolved(existing) => match unify_types(existing, ty) {
            Some(unified) => FieldResolution::Resolved(unified),
            None => FieldResolution::Conflict,
        },
        FieldResolution::Conflict => FieldResolution::Conflict,
    };
}

/// Summarize collected per-offset evidence into the minimum observed byte
/// extent and any non-conflicting field definitions.
fn summarize_field_evidence(
    fields: &HashMap<u32, FieldEvidence>,
    pointer_bytes: u32,
) -> (u32, Vec<StructField>) {
    let mut observed_extent = 0u32;
    let mut struct_fields = Vec::new();
    for (&offset, evidence) in fields {
        for ty in &evidence.observations {
            let size = type_byte_size(ty, pointer_bytes).unwrap_or(1).max(1);
            if let Some(end) = offset.checked_add(size) {
                observed_extent = observed_extent.max(end);
            }
        }
        if let FieldResolution::Resolved(ty) = &evidence.resolution
            && let Some(size) = type_byte_size(ty, pointer_bytes).or(Some(1))
            && offset.checked_add(size.max(1)).is_some()
        {
            struct_fields.push(StructField {
                offset,
                ty: ty.clone(),
                name: format!("field_{:x}", offset),
            });
        }
    }
    struct_fields.sort_by_key(|f| f.offset);
    (observed_extent, struct_fields)
}

/// Algebraic Type Constraint Propagator pass.
///
/// Discovers struct and array structures by propagating constraints algebraically
/// (using a fixed-point solver) forward and backward along the dataflow graph.
pub fn apply_type_constraint_propagation(func: &mut PreHirFunction) -> bool {
    let pointer_bytes = if func.is_64bit { 8 } else { 4 };
    let mut changed = scalarize_fieldless_aggregate_values(&mut func.body);

    // 1. Initialize constraints for each local and parameter variable
    let mut var_types = HashMap::default();
    for binding in func.params.iter().chain(func.locals.iter()) {
        if binding.ty != NirType::Unknown {
            var_types.insert(binding.name.clone(), binding.ty.clone());
        }
    }

    // 2. Scan the body to collect constraints from memory/pointer accesses
    // and assignments (dataflow edges)
    let mut field_accesses = HashMap::<String, HashMap<u32, FieldEvidence>>::default();
    let mut pointer_bases = HashSet::<String>::default();
    let mut assignments = Vec::new(); // Pairs of (lhs_var, rhs_expr)
    let mut whole_aggregate_store_values = HashSet::default();

    collect_constraints(
        &func.body,
        &mut field_accesses,
        &mut pointer_bases,
        &mut assignments,
    );
    collect_whole_aggregate_store_values(&func.body, &mut whole_aggregate_store_values);

    // Initial upgrade of variables to Aggregate or Ptr(Aggregate) if they have field accesses
    for (var_name, fields) in &field_accesses {
        let current_ty = var_types.get(var_name).cloned().unwrap_or(NirType::Unknown);
        if let NirType::Unknown = current_ty {
            let (observed_extent, struct_fields) = summarize_field_evidence(fields, pointer_bytes);
            if observed_extent == 0 && struct_fields.is_empty() {
                continue;
            }

            let agg = NirType::Aggregate {
                size: observed_extent,
                fields: struct_fields,
            };
            let new_ty = if pointer_bases.contains(var_name) {
                NirType::Ptr(Box::new(agg))
            } else {
                agg
            };
            var_types.insert(var_name.clone(), new_ty);
            changed = true;
        }
    }

    // 3. Fixed-point propagation loop
    let mut loop_changed = true;
    let mut rounds = 0;
    while loop_changed && rounds < 10 {
        loop_changed = false;
        rounds += 1;

        // Propagate across assignments: lhs = rhs
        for (lhs, rhs) in &assignments {
            let lhs_ty = var_types.get(lhs).cloned().unwrap_or(NirType::Unknown);
            let rhs_ty = get_expr_type(rhs, &var_types);

            let has_whole_store_use = match &lhs_ty {
                NirType::Aggregate { size, fields } if fields.is_empty() => {
                    whole_aggregate_store_values.contains(&(lhs.clone(), *size))
                }
                _ => false,
            };
            let unified = if is_fieldless_aggregate(&lhs_ty)
                && rhs_ty != NirType::Unknown
                && !has_whole_store_use
            {
                Some(rhs_ty.clone())
            } else {
                unify_types(&lhs_ty, &rhs_ty)
            };
            if let Some(unified) = unified {
                if unified != lhs_ty {
                    var_types.insert(lhs.clone(), unified.clone());
                    loop_changed = true;
                }
                // Back-propagation to RHS variable if RHS is a variable
                if let PreHirExpr::Var(rhs_name) = rhs {
                    let prev_rhs_ty = var_types.get(rhs_name).cloned().unwrap_or(NirType::Unknown);
                    if unified != prev_rhs_ty {
                        var_types.insert(rhs_name.clone(), unified.clone());
                        loop_changed = true;
                    }
                }
                // Back-propagation to Deref pointer variable if RHS is a Load.
                //
                // Occurs check: in `p = *p` the equation is `type(p) =
                // Ptr(type(p))`, which has no finite solution; each round
                // would wrap one more `Ptr` around p. Longer cycles
                // (`a = *b; b = a`) do the same through several names, so the
                // shared nesting cap bounds them too.
                if let PreHirExpr::Load { ptr, .. } = rhs {
                    if let PreHirExpr::Var(ptr_var) = ptr.as_ref()
                        && ptr_var != lhs
                    {
                        let prev_ptr_ty =
                            var_types.get(ptr_var).cloned().unwrap_or(NirType::Unknown);
                        let ptr_constraint = NirType::Ptr(Box::new(unified.clone()));
                        if let Some(unified_ptr) = unify_types(&prev_ptr_ty, &ptr_constraint)
                            .filter(|ty| ptr_nesting_depth(ty) <= MAX_PTR_NESTING_DEPTH)
                        {
                            if unified_ptr != prev_ptr_ty {
                                var_types.insert(ptr_var.clone(), unified_ptr);
                                loop_changed = true;
                            }
                        }
                    }
                }
            }
        }
    }

    changed |= loop_changed;

    // 4. Update types of local and parameter bindings
    let update_binding = |binding: &mut PreHirBinding| -> bool {
        if let Some(solved_ty) = var_types.get(&binding.name) {
            if *solved_ty != NirType::Unknown && binding.ty != *solved_ty {
                binding.ty = solved_ty.clone();
                return true;
            }
        }
        false
    };

    for binding in &mut func.locals {
        changed |= update_binding(binding);
    }
    for binding in &mut func.params {
        changed |= update_binding(binding);
    }

    // 5. Walk AST and update expression/statement type annotations where necessary
    if changed {
        update_ast_types(&mut func.body, &var_types, pointer_bytes);
    }

    changed |= reconcile_assignment_access_types(&mut func.body, &var_types, pointer_bytes);
    let surface_overrides = func
        .params
        .iter()
        .chain(func.locals.iter())
        .filter_map(|binding| {
            binding
                .surface_type_name
                .as_ref()
                .map(|_| binding.name.clone())
        })
        .collect::<HashSet<_>>();
    changed |= cast_mismatched_field_access_bases(
        &mut func.body,
        &var_types,
        &field_accesses,
        &surface_overrides,
        pointer_bytes,
    );

    changed
}

fn is_fieldless_aggregate(ty: &NirType) -> bool {
    matches!(ty, NirType::Aggregate { fields, .. } if fields.is_empty())
}

fn fieldless_aggregate_int(ty: &NirType) -> Option<NirType> {
    let NirType::Aggregate { size, fields } = ty else {
        return None;
    };
    fields.is_empty().then(|| NirType::Int {
        bits: size.saturating_mul(8),
        signed: false,
    })
}

fn scalarize_fieldless_aggregate_values(stmts: &mut [PreHirStmt]) -> bool {
    fn expr(e: &mut PreHirExpr) -> bool {
        let mut changed = false;
        match e {
            PreHirExpr::Const(_, ty) => {
                if let Some(int_ty) = fieldless_aggregate_int(ty) {
                    *ty = int_ty;
                    changed = true;
                }
            }
            PreHirExpr::Cast { ty, expr: inner }
            | PreHirExpr::Unary {
                ty, expr: inner, ..
            } => {
                changed |= expr(inner);
                if let Some(int_ty) = fieldless_aggregate_int(ty) {
                    *ty = int_ty;
                    changed = true;
                }
            }
            PreHirExpr::Binary { lhs, rhs, ty, .. } => {
                changed |= expr(lhs);
                changed |= expr(rhs);
                if let Some(int_ty) = fieldless_aggregate_int(ty) {
                    *ty = int_ty;
                    changed = true;
                }
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                changed |= expr(cond);
                changed |= expr(then_expr);
                changed |= expr(else_expr);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    changed |= expr(arg);
                }
            }
            PreHirExpr::Load { ptr, .. }
            | PreHirExpr::PtrOffset { base: ptr, .. }
            | PreHirExpr::FieldAccess { base: ptr, .. }
            | PreHirExpr::AggregateCopy { src: ptr, .. } => changed |= expr(ptr),
            PreHirExpr::Index { base, index, .. } => {
                changed |= expr(base);
                changed |= expr(index);
            }
            PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => {
            }
        }
        changed
    }

    fn lvalue(lhs: &mut PreHirLValue) -> bool {
        match lhs {
            PreHirLValue::Var(_) => false,
            PreHirLValue::Deref { ptr, .. } | PreHirLValue::FieldAccess { base: ptr, .. } => {
                expr(ptr)
            }
            PreHirLValue::Index { base, index, .. } => expr(base) | expr(index),
        }
    }

    let mut changed = false;
    for stmt in stmts {
        changed |= match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => lvalue(lhs) | expr(rhs),
            PreHirStmt::VaStart { va_list, .. }
            | PreHirStmt::Expr(va_list, _)
            | PreHirStmt::Return(Some(va_list), _) => expr(va_list),
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => {
                scalarize_fieldless_aggregate_values(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body))
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                expr(cond)
                    | scalarize_fieldless_aggregate_values(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    )
                    | scalarize_fieldless_aggregate_values(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    )
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                init.as_mut().is_some_and(|stmt| {
                    scalarize_fieldless_aggregate_values(std::slice::from_mut(stmt.as_mut()))
                }) | cond.as_mut().is_some_and(expr)
                    | update.as_mut().is_some_and(|stmt| {
                        scalarize_fieldless_aggregate_values(std::slice::from_mut(stmt.as_mut()))
                    })
                    | scalarize_fieldless_aggregate_values(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    )
            }
            PreHirStmt::Switch {
                expr: switch_expr,
                cases,
                default,
                ..
            } => {
                let mut inner_changed = expr(switch_expr);
                for case in cases {
                    inner_changed |=
                        scalarize_fieldless_aggregate_values(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        );
                }
                inner_changed
                    | scalarize_fieldless_aggregate_values(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    )
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => false,
        };
    }
    changed
}

fn type_byte_size(ty: &NirType, pointer_bytes: u32) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } => Some(bits / 8),
        NirType::Ptr(_) => Some(pointer_bytes),
        NirType::Aggregate { size, .. } => Some(*size),
        NirType::Vector(shape) => Some(shape.bytes() as u32),
        NirType::Float { bits } => Some(bits / 8),
        NirType::Unknown => None,
    }
}

fn same_byte_width(lhs: &NirType, rhs: &NirType, pointer_bytes: u32) -> bool {
    matches!(
        (
            type_byte_size(lhs, pointer_bytes),
            type_byte_size(rhs, pointer_bytes)
        ),
        (Some(lhs_bytes), Some(rhs_bytes)) if lhs_bytes > 0 && lhs_bytes == rhs_bytes
    )
}

fn collect_constraints(
    stmts: &[PreHirStmt],
    field_accesses: &mut HashMap<String, HashMap<u32, FieldEvidence>>,
    pointer_bases: &mut HashSet<String>,
    assignments: &mut Vec<(String, PreHirExpr)>,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                if let PreHirLValue::Var(lhs_name) = lhs {
                    assignments.push((lhs_name.clone(), rhs.clone()));
                }
                collect_constraints_expr(rhs, field_accesses, pointer_bases);
                collect_constraints_lvalue(lhs, field_accesses, pointer_bases);
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                collect_constraints_expr(expr, field_accesses, pointer_bases);
            }
            PreHirStmt::Block(body) => {
                collect_constraints(body, field_accesses, pointer_bases, assignments);
            }
            PreHirStmt::While { cond, body, .. } => {
                collect_constraints_expr(cond, field_accesses, pointer_bases);
                collect_constraints(body, field_accesses, pointer_bases, assignments);
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                collect_constraints(body, field_accesses, pointer_bases, assignments);
                collect_constraints_expr(cond, field_accesses, pointer_bases);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init_stmt) = init {
                    collect_constraints(
                        std::slice::from_ref(init_stmt.as_ref()),
                        field_accesses,
                        pointer_bases,
                        assignments,
                    );
                }
                if let Some(cond_expr) = cond {
                    collect_constraints_expr(cond_expr, field_accesses, pointer_bases);
                }
                if let Some(update_stmt) = update {
                    collect_constraints(
                        std::slice::from_ref(update_stmt.as_ref()),
                        field_accesses,
                        pointer_bases,
                        assignments,
                    );
                }
                collect_constraints(body, field_accesses, pointer_bases, assignments);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_constraints_expr(cond, field_accesses, pointer_bases);
                collect_constraints(then_body, field_accesses, pointer_bases, assignments);
                collect_constraints(else_body, field_accesses, pointer_bases, assignments);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_constraints_expr(expr, field_accesses, pointer_bases);
                for case in cases {
                    collect_constraints(&case.body, field_accesses, pointer_bases, assignments);
                }
                collect_constraints(default, field_accesses, pointer_bases, assignments);
            }
            _ => {}
        }
    }
}

fn direct_value_binding(expr: &PreHirExpr) -> Option<&str> {
    match expr {
        PreHirExpr::Var(name) => Some(name),
        PreHirExpr::Cast { expr, .. } | PreHirExpr::AggregateCopy { src: expr, .. } => {
            direct_value_binding(expr)
        }
        _ => None,
    }
}

/// Record bindings whose full aggregate value is stored through a memory
/// access. A narrow assignment to one of these bindings describes an
/// initialized portion of the aggregate; it must not collapse the binding to
/// that one assignment's scalar type.
fn collect_whole_aggregate_store_values(stmts: &[PreHirStmt], out: &mut HashSet<(String, u32)>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                let access_ty = match lhs {
                    PreHirLValue::Deref { ty, .. } => Some(ty),
                    PreHirLValue::Index { elem_ty, .. } => Some(elem_ty),
                    PreHirLValue::FieldAccess { ty, .. } => Some(ty),
                    _ => None,
                };
                if let (Some(NirType::Aggregate { size, .. }), Some(value)) =
                    (access_ty, direct_value_binding(rhs))
                {
                    out.insert((value.to_owned(), *size));
                }
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => {
                collect_whole_aggregate_store_values(body, out);
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(stmt) = init {
                    collect_whole_aggregate_store_values(std::slice::from_ref(stmt.as_ref()), out);
                }
                if let Some(stmt) = update {
                    collect_whole_aggregate_store_values(std::slice::from_ref(stmt.as_ref()), out);
                }
                collect_whole_aggregate_store_values(body, out);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_whole_aggregate_store_values(then_body, out);
                collect_whole_aggregate_store_values(else_body, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_whole_aggregate_store_values(&case.body, out);
                }
                collect_whole_aggregate_store_values(default, out);
            }
            PreHirStmt::Expr(_, _)
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

fn collect_constraints_lvalue(
    lhs: &PreHirLValue,
    field_accesses: &mut HashMap<String, HashMap<u32, FieldEvidence>>,
    pointer_bases: &mut HashSet<String>,
) {
    match lhs {
        PreHirLValue::Deref { ptr, ty } => {
            if let PreHirExpr::PtrOffset { base, offset } = ptr.as_ref() {
                if let PreHirExpr::Var(base_name) = base.as_ref() {
                    pointer_bases.insert(base_name.clone());
                    if let Ok(off) = u32::try_from(*offset) {
                        record_field_access(field_accesses, base_name, off, ty);
                    }
                }
            } else if let PreHirExpr::Var(base_name) = ptr.as_ref() {
                pointer_bases.insert(base_name.clone());
            }
            collect_constraints_expr(ptr, field_accesses, pointer_bases);
        }
        PreHirLValue::Index {
            base,
            index,
            elem_ty: _,
        } => {
            collect_constraints_expr(base, field_accesses, pointer_bases);
            collect_constraints_expr(index, field_accesses, pointer_bases);
        }
        PreHirLValue::FieldAccess {
            base, offset, ty, ..
        } => {
            if let PreHirExpr::Var(base_name) = base.as_ref() {
                record_field_access(field_accesses, base_name, *offset, ty);
            }
            collect_constraints_expr(base, field_accesses, pointer_bases);
        }
        PreHirLValue::Var(_) => {}
    }
}

fn collect_constraints_expr(
    expr: &PreHirExpr,
    field_accesses: &mut HashMap<String, HashMap<u32, FieldEvidence>>,
    pointer_bases: &mut HashSet<String>,
) {
    match expr {
        PreHirExpr::Load { ptr, ty } => {
            if let PreHirExpr::PtrOffset { base, offset } = ptr.as_ref() {
                if let PreHirExpr::Var(base_name) = base.as_ref() {
                    pointer_bases.insert(base_name.clone());
                    if let Ok(off) = u32::try_from(*offset) {
                        record_field_access(field_accesses, base_name, off, ty);
                    }
                }
            } else if let PreHirExpr::Var(base_name) = ptr.as_ref() {
                pointer_bases.insert(base_name.clone());
            }
            collect_constraints_expr(ptr, field_accesses, pointer_bases);
        }
        PreHirExpr::PtrOffset { base, .. } => {
            if let PreHirExpr::Var(base_name) = base.as_ref() {
                pointer_bases.insert(base_name.clone());
            }
            collect_constraints_expr(base, field_accesses, pointer_bases);
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => {
            collect_constraints_expr(expr, field_accesses, pointer_bases);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_constraints_expr(lhs, field_accesses, pointer_bases);
            collect_constraints_expr(rhs, field_accesses, pointer_bases);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_constraints_expr(cond, field_accesses, pointer_bases);
            collect_constraints_expr(then_expr, field_accesses, pointer_bases);
            collect_constraints_expr(else_expr, field_accesses, pointer_bases);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_constraints_expr(arg, field_accesses, pointer_bases);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_constraints_expr(base, field_accesses, pointer_bases);
            collect_constraints_expr(index, field_accesses, pointer_bases);
        }
        PreHirExpr::FieldAccess {
            base, offset, ty, ..
        } => {
            if let PreHirExpr::Var(base_name) = base.as_ref() {
                record_field_access(field_accesses, base_name, *offset, ty);
            }
            collect_constraints_expr(base, field_accesses, pointer_bases);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }
}

fn get_expr_type(expr: &PreHirExpr, var_types: &HashMap<String, NirType>) -> NirType {
    match expr {
        PreHirExpr::Var(name) => var_types.get(name).cloned().unwrap_or(NirType::Unknown),
        PreHirExpr::Const(_, ty) => ty.clone(),
        PreHirExpr::Cast { ty, .. } => ty.clone(),
        PreHirExpr::Unary { ty, .. } => ty.clone(),
        PreHirExpr::Binary { ty, .. } => ty.clone(),
        PreHirExpr::Select { ty, .. } => ty.clone(),
        PreHirExpr::Call { ty, .. } => ty.clone(),
        PreHirExpr::Load { ty, .. } => ty.clone(),
        PreHirExpr::Index { elem_ty, .. } => elem_ty.clone(),
        PreHirExpr::FieldAccess { ty, .. } => ty.clone(),
        PreHirExpr::AddressOfGlobal(name)
            if let Some(width) = fission_midend_core::ir::string_literal_width(name) =>
        {
            // `char` is signed here; a UTF-16 unit is `wchar_t`/`char16_t`.
            NirType::Ptr(Box::new(NirType::Int {
                bits: width.unit_bits(),
                signed: width == fission_midend_core::ir::StringLiteralWidth::Narrow,
            }))
        }
        PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => {
            NirType::Ptr(Box::new(NirType::Unknown))
        }
        PreHirExpr::PtrOffset { base, .. } => {
            let base_ty = get_expr_type(base, var_types);
            if let NirType::Ptr(inner) = base_ty {
                NirType::Ptr(inner)
            } else {
                NirType::Unknown
            }
        }
        _ => NirType::Unknown,
    }
}

fn unify_types(t1: &NirType, t2: &NirType) -> Option<NirType> {
    if *t1 == NirType::Unknown {
        return Some(t2.clone());
    }
    if *t2 == NirType::Unknown {
        return Some(t1.clone());
    }

    match (t1, t2) {
        (NirType::Ptr(i1), NirType::Ptr(i2)) => {
            let unified_inner = unify_types(i1, i2)?;
            Some(NirType::Ptr(Box::new(unified_inner)))
        }
        (
            NirType::Aggregate {
                size: s1,
                fields: f1,
            },
            NirType::Aggregate {
                size: s2,
                fields: f2,
            },
        ) => {
            let mut merged_fields = HashMap::default();
            for field in f1 {
                merged_fields.insert(field.offset, field.clone());
            }
            for field in f2 {
                if let Some(existing) = merged_fields.get_mut(&field.offset) {
                    // A shared offset and type do not identify a named field
                    // when the two aggregate views disagree on its name.
                    if existing.name != field.name {
                        return None;
                    }
                    existing.ty = unify_types(&existing.ty, &field.ty)?;
                } else {
                    merged_fields.insert(field.offset, field.clone());
                }
            }
            let mut fields_vec: Vec<StructField> = merged_fields.into_values().collect();
            fields_vec.sort_by_key(|f| f.offset);

            Some(NirType::Aggregate {
                size: (*s1).max(*s2),
                fields: fields_vec,
            })
        }
        _ => {
            if t1 == t2 {
                Some(t1.clone())
            } else {
                None
            }
        }
    }
}

fn is_nonaggregate_value_type(ty: &NirType) -> bool {
    matches!(
        ty,
        NirType::Bool | NirType::Int { .. } | NirType::Float { .. } | NirType::Ptr(_)
    )
}

fn reconcile_assignment_access_types(
    stmts: &mut [PreHirStmt],
    var_types: &HashMap<String, NirType>,
    pointer_bytes: u32,
) -> bool {
    fn assignment(
        lhs: &mut PreHirLValue,
        rhs: &mut PreHirExpr,
        var_types: &HashMap<String, NirType>,
        pointer_bytes: u32,
    ) -> bool {
        let mut changed = false;
        if let PreHirLValue::Var(name) = lhs {
            let expected = var_types.get(name).cloned().unwrap_or(NirType::Unknown);
            if is_nonaggregate_value_type(&expected) {
                match rhs {
                    PreHirExpr::Load { ty, .. }
                        if matches!(ty, NirType::Aggregate { .. })
                            && same_byte_width(ty, &expected, pointer_bytes) =>
                    {
                        *ty = expected;
                        changed = true;
                    }
                    PreHirExpr::Index { elem_ty, .. }
                        if matches!(elem_ty, NirType::Aggregate { .. })
                            && same_byte_width(elem_ty, &expected, pointer_bytes) =>
                    {
                        *elem_ty = expected;
                        changed = true;
                    }
                    _ => {}
                }
            }
            return changed;
        }

        if matches!(rhs, PreHirExpr::Const(0, _)) {
            let aggregate_size = match lhs {
                PreHirLValue::Deref {
                    ty: NirType::Aggregate { size, .. },
                    ..
                }
                | PreHirLValue::Index {
                    elem_ty: NirType::Aggregate { size, .. },
                    ..
                } => Some(*size),
                _ => None,
            };
            if let Some(size) = aggregate_size {
                let scalar = NirType::Int {
                    bits: size.saturating_mul(8),
                    signed: false,
                };
                match lhs {
                    PreHirLValue::Deref { ty, .. } => *ty = scalar,
                    PreHirLValue::Index { elem_ty, .. } => *elem_ty = scalar,
                    _ => unreachable!(),
                }
                return true;
            }
        }

        let rhs_ty = get_expr_type(rhs, var_types);
        if !is_nonaggregate_value_type(&rhs_ty) {
            return false;
        }
        match lhs {
            PreHirLValue::Deref { ty, .. } if matches!(ty, NirType::Aggregate { .. }) => {
                if same_byte_width(ty, &rhs_ty, pointer_bytes) {
                    *ty = rhs_ty;
                    changed = true;
                }
            }
            PreHirLValue::Index { elem_ty, .. } if matches!(elem_ty, NirType::Aggregate { .. }) => {
                if same_byte_width(elem_ty, &rhs_ty, pointer_bytes) {
                    *elem_ty = rhs_ty;
                    changed = true;
                }
            }
            _ => {}
        }
        changed
    }

    let mut changed = false;
    for stmt in stmts {
        changed |= match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => assignment(lhs, rhs, var_types, pointer_bytes),
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => reconcile_assignment_access_types(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                var_types,
                pointer_bytes,
            ),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                reconcile_assignment_access_types(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    var_types,
                    pointer_bytes,
                ) | reconcile_assignment_access_types(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    var_types,
                    pointer_bytes,
                )
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                init.as_mut().is_some_and(|stmt| {
                    reconcile_assignment_access_types(
                        std::slice::from_mut(stmt.as_mut()),
                        var_types,
                        pointer_bytes,
                    )
                }) | update.as_mut().is_some_and(|stmt| {
                    reconcile_assignment_access_types(
                        std::slice::from_mut(stmt.as_mut()),
                        var_types,
                        pointer_bytes,
                    )
                }) | reconcile_assignment_access_types(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    var_types,
                    pointer_bytes,
                )
            }
            PreHirStmt::Switch { cases, default, .. } => {
                let mut inner_changed = false;
                for case in cases {
                    inner_changed |= reconcile_assignment_access_types(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        var_types,
                        pointer_bytes,
                    );
                }
                inner_changed
                    | reconcile_assignment_access_types(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                        var_types,
                        pointer_bytes,
                    )
            }
            _ => false,
        };
    }
    changed
}

/// Build the struct a set of recorded field accesses describes, if it is one.
///
/// A single access at offset 0 that spans the whole width is not a struct --
/// it is the value itself. Wrapping it anyway produces an aggregate whose one
/// field has the aggregate's own size, and the printer names aggregates by
/// size, so the emitted typedef refers to itself:
///
/// ```text
/// struct s16 { struct s16 field_0; };
/// ```
///
/// That type has no finite size and no compiler accepts it.
fn aggregate_type_from_fields(
    fields: &HashMap<u32, FieldEvidence>,
    pointer_bytes: u32,
) -> Option<NirType> {
    let (size, struct_fields) = summarize_field_evidence(fields, pointer_bytes);
    if struct_fields.is_empty()
        || (fields.len() == 1
            && struct_fields.len() == 1
            && struct_fields[0].offset == 0
            && matches!(struct_fields[0].ty, NirType::Aggregate { .. }))
    {
        return None;
    }
    Some(NirType::Aggregate {
        size,
        fields: struct_fields,
    })
}

fn cast_mismatched_field_access_bases(
    stmts: &mut [PreHirStmt],
    var_types: &HashMap<String, NirType>,
    field_accesses: &HashMap<String, HashMap<u32, FieldEvidence>>,
    surface_overrides: &HashSet<String>,
    pointer_bytes: u32,
) -> bool {
    fn expr(
        e: &mut PreHirExpr,
        var_types: &HashMap<String, NirType>,
        field_accesses: &HashMap<String, HashMap<u32, FieldEvidence>>,
        surface_overrides: &HashSet<String>,
        pointer_bytes: u32,
    ) -> bool {
        let mut changed = false;
        match e {
            PreHirExpr::FieldAccess {
                base,
                field_name,
                offset,
                ..
            } => {
                changed |= expr(
                    base,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                );
                let PreHirExpr::Var(name) = base.as_ref() else {
                    return changed;
                };
                let Some(aggregate) = field_accesses
                    .get(name)
                    .and_then(|fields| aggregate_type_from_fields(fields, pointer_bytes))
                    .filter(|agg| {
                        matches!(
                            agg,
                            NirType::Aggregate { fields, .. }
                                if fields.iter().any(|field| field.offset == *offset)
                        )
                    })
                else {
                    return changed;
                };
                let expected = NirType::Ptr(Box::new(aggregate));
                let actual = var_types.get(name).cloned().unwrap_or(NirType::Unknown);
                let surface_mismatch =
                    field_name.starts_with("field_") && surface_overrides.contains(name);
                if actual != expected || surface_mismatch {
                    let inner =
                        std::mem::replace(base, Box::new(PreHirExpr::Const(0, NirType::Unknown)));
                    *base = Box::new(PreHirExpr::Cast {
                        ty: expected,
                        expr: inner,
                    });
                    changed = true;
                }
            }
            PreHirExpr::Cast { expr: inner, .. }
            | PreHirExpr::Unary { expr: inner, .. }
            | PreHirExpr::Load { ptr: inner, .. }
            | PreHirExpr::PtrOffset { base: inner, .. }
            | PreHirExpr::AggregateCopy { src: inner, .. } => {
                changed |= expr(
                    inner,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                )
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                changed |= expr(
                    lhs,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                );
                changed |= expr(
                    rhs,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                );
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                changed |= expr(
                    cond,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                );
                changed |= expr(
                    then_expr,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                );
                changed |= expr(
                    else_expr,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                );
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    changed |= expr(
                        arg,
                        var_types,
                        field_accesses,
                        surface_overrides,
                        pointer_bytes,
                    );
                }
            }
            PreHirExpr::Index { base, index, .. } => {
                changed |= expr(
                    base,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                );
                changed |= expr(
                    index,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                );
            }
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(_, _) => {}
        }
        changed
    }

    fn lvalue(
        lhs: &mut PreHirLValue,
        var_types: &HashMap<String, NirType>,
        field_accesses: &HashMap<String, HashMap<u32, FieldEvidence>>,
        surface_overrides: &HashSet<String>,
        pointer_bytes: u32,
    ) -> bool {
        match lhs {
            PreHirLValue::FieldAccess {
                base,
                field_name,
                offset,
                ..
            } => {
                let mut wrapper = PreHirExpr::FieldAccess {
                    base: std::mem::replace(base, Box::new(PreHirExpr::Const(0, NirType::Unknown))),
                    field_name: field_name.clone(),
                    offset: *offset,
                    ty: NirType::Unknown,
                };
                let changed = expr(
                    &mut wrapper,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                );
                let PreHirExpr::FieldAccess {
                    base: rewritten, ..
                } = wrapper
                else {
                    unreachable!();
                };
                *base = rewritten;
                changed
            }
            PreHirLValue::Deref { ptr, .. } => expr(
                ptr,
                var_types,
                field_accesses,
                surface_overrides,
                pointer_bytes,
            ),
            PreHirLValue::Index { base, index, .. } => {
                expr(
                    base,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                ) | expr(
                    index,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                )
            }
            PreHirLValue::Var(_) => false,
        }
    }

    let mut changed = false;
    for stmt in stmts {
        changed |= match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                lvalue(
                    lhs,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                ) | expr(
                    rhs,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                )
            }
            PreHirStmt::VaStart { va_list, .. }
            | PreHirStmt::Expr(va_list, _)
            | PreHirStmt::Return(Some(va_list), _) => expr(
                va_list,
                var_types,
                field_accesses,
                surface_overrides,
                pointer_bytes,
            ),
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => cast_mismatched_field_access_bases(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                var_types,
                field_accesses,
                surface_overrides,
                pointer_bytes,
            ),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                expr(
                    cond,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                ) | cast_mismatched_field_access_bases(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                ) | cast_mismatched_field_access_bases(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                )
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                init.as_mut().is_some_and(|stmt| {
                    cast_mismatched_field_access_bases(
                        std::slice::from_mut(stmt.as_mut()),
                        var_types,
                        field_accesses,
                        surface_overrides,
                        pointer_bytes,
                    )
                }) | cond.as_mut().is_some_and(|cond| {
                    expr(
                        cond,
                        var_types,
                        field_accesses,
                        surface_overrides,
                        pointer_bytes,
                    )
                }) | update.as_mut().is_some_and(|stmt| {
                    cast_mismatched_field_access_bases(
                        std::slice::from_mut(stmt.as_mut()),
                        var_types,
                        field_accesses,
                        surface_overrides,
                        pointer_bytes,
                    )
                }) | cast_mismatched_field_access_bases(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                )
            }
            PreHirStmt::Switch {
                expr: switch_expr,
                cases,
                default,
                ..
            } => {
                let mut inner_changed = expr(
                    switch_expr,
                    var_types,
                    field_accesses,
                    surface_overrides,
                    pointer_bytes,
                );
                for case in cases {
                    inner_changed |= cast_mismatched_field_access_bases(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        var_types,
                        field_accesses,
                        surface_overrides,
                        pointer_bytes,
                    );
                }
                inner_changed
                    | cast_mismatched_field_access_bases(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                        var_types,
                        field_accesses,
                        surface_overrides,
                        pointer_bytes,
                    )
            }
            _ => false,
        };
    }
    changed
}

fn update_ast_types(
    stmts: &mut [PreHirStmt],
    var_types: &HashMap<String, NirType>,
    pointer_bytes: u32,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                update_ast_lvalue(lhs, var_types, pointer_bytes);
                update_ast_expr(rhs, var_types, pointer_bytes);
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                update_ast_expr(expr, var_types, pointer_bytes);
            }
            PreHirStmt::Block(body) => {
                update_ast_types(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    var_types,
                    pointer_bytes,
                );
            }
            PreHirStmt::While { cond, body, .. } => {
                update_ast_expr(cond, var_types, pointer_bytes);
                update_ast_types(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    var_types,
                    pointer_bytes,
                );
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                update_ast_types(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    var_types,
                    pointer_bytes,
                );
                update_ast_expr(cond, var_types, pointer_bytes);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init_stmt) = init {
                    update_ast_types(
                        std::slice::from_mut(init_stmt.as_mut()),
                        var_types,
                        pointer_bytes,
                    );
                }
                if let Some(cond_expr) = cond {
                    update_ast_expr(cond_expr, var_types, pointer_bytes);
                }
                if let Some(update_stmt) = update {
                    update_ast_types(
                        std::slice::from_mut(update_stmt.as_mut()),
                        var_types,
                        pointer_bytes,
                    );
                }
                update_ast_types(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    var_types,
                    pointer_bytes,
                );
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                update_ast_expr(cond, var_types, pointer_bytes);
                update_ast_types(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    var_types,
                    pointer_bytes,
                );
                update_ast_types(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    var_types,
                    pointer_bytes,
                );
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                update_ast_expr(expr, var_types, pointer_bytes);
                for case in cases {
                    update_ast_types(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        var_types,
                        pointer_bytes,
                    );
                }
                update_ast_types(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    var_types,
                    pointer_bytes,
                );
            }
            _ => {}
        }
    }
}

fn update_ast_lvalue(
    lhs: &mut PreHirLValue,
    var_types: &HashMap<String, NirType>,
    pointer_bytes: u32,
) {
    match lhs {
        PreHirLValue::Deref { ptr, ty } => {
            update_ast_expr(ptr, var_types, pointer_bytes);
            let ptr_ty = get_expr_type(ptr, var_types);
            if let NirType::Ptr(inner) = ptr_ty
                && pointee_may_retype_access(&inner, ty, pointer_bytes)
            {
                *ty = *inner;
            }
        }
        PreHirLValue::Index {
            base,
            index,
            elem_ty,
        } => {
            update_ast_expr(base, var_types, pointer_bytes);
            update_ast_expr(index, var_types, pointer_bytes);
            let base_ty = get_expr_type(base, var_types);
            if let NirType::Ptr(inner) = base_ty
                && pointee_may_retype_access(&inner, elem_ty, pointer_bytes)
            {
                *elem_ty = *inner;
            }
        }
        _ => {}
    }
}

fn update_ast_expr(
    expr: &mut PreHirExpr,
    var_types: &HashMap<String, NirType>,
    pointer_bytes: u32,
) {
    match expr {
        PreHirExpr::Load { ptr, ty } => {
            update_ast_expr(ptr, var_types, pointer_bytes);
            let ptr_ty = get_expr_type(ptr, var_types);
            // A load's type is also how many bytes it reads. The pointee
            // may refine it (signedness, pointer-ness) only when it preserves
            // the exact machine width under `pointer_bytes`.
            if let NirType::Ptr(inner) = ptr_ty
                && pointee_may_retype_access(&inner, ty, pointer_bytes)
            {
                *ty = *inner;
            }
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => {
            update_ast_expr(expr, var_types, pointer_bytes);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            update_ast_expr(lhs, var_types, pointer_bytes);
            update_ast_expr(rhs, var_types, pointer_bytes);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            update_ast_expr(cond, var_types, pointer_bytes);
            update_ast_expr(then_expr, var_types, pointer_bytes);
            update_ast_expr(else_expr, var_types, pointer_bytes);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                update_ast_expr(arg, var_types, pointer_bytes);
            }
        }
        PreHirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            update_ast_expr(base, var_types, pointer_bytes);
            update_ast_expr(index, var_types, pointer_bytes);
            let base_ty = get_expr_type(base, var_types);
            if let NirType::Ptr(inner) = base_ty
                && pointee_may_retype_access(&inner, elem_ty, pointer_bytes)
            {
                *elem_ty = *inner;
            }
        }
        _ => {}
    }
}

/// Whether a pointer's inferred pointee may replace the type of a memory
/// access made through it.
///
/// The access type of a load, a store or an indexed element is also how many
/// bytes the machine moves (and, for an index, the scale of the address), and
/// that width comes from the p-code op, not from inference. The pointee may
/// refine it -- signedness, pointer-ness -- only when both sides have a known,
/// identical byte width under `pointer_bytes`.
fn pointee_may_retype_access(pointee: &NirType, access: &NirType, pointer_bytes: u32) -> bool {
    same_byte_width(pointee, access, pointer_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(name: &str, ty: NirType) -> PreHirBinding {
        PreHirBinding {
            name: name.to_owned(),
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }
    }

    fn aggregate(size: u32) -> NirType {
        NirType::Aggregate {
            size,
            fields: Vec::new(),
        }
    }

    /// `x = *(uint *)(&g + 8)`: the address of a field of an object whose
    /// type is unknown has an unknown pointee. Taking it for the load's type
    /// made
    /// the load `Unknown` -- `*(undefined *)` in the text, and a read of no
    /// particular width.
    #[test]
    fn a_load_keeps_its_width_when_the_pointee_is_unknown() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let load = |ty: NirType| PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::AddressOfGlobal("g".to_owned())),
                offset: 8,
            }),
            ty,
        };
        let run = || -> PreHirExpr {
            let mut func = PreHirFunction {
                // `y` has a type to solve, so the pass rewrites the tree.
                locals: vec![binding("x", u32_ty.clone()), binding("y", NirType::Unknown)],
                body: vec![
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("x".to_owned()),
                        rhs: load(u32_ty.clone()),
                    },
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("y".to_owned()),
                        rhs: PreHirExpr::Var("x".to_owned()),
                    },
                ],
                ..Default::default()
            };
            apply_type_constraint_propagation(&mut func);
            let PreHirStmt::Assign { rhs, .. } = &func.body[0] else {
                panic!("expected the assignment");
            };
            rhs.clone()
        };
        assert_eq!(run(), load(u32_ty.clone()));
    }

    /// Run the pass over `stmt` with `p` bound to `p_ty`, and return the
    /// rewritten statement. `y` has a type to solve, so the pass rewrites the
    /// tree.
    fn propagate_one(p_ty: NirType, stmt: PreHirStmt) -> PreHirStmt {
        let mut func = PreHirFunction {
            locals: vec![binding("p", p_ty), binding("y", NirType::Unknown)],
            body: vec![
                stmt,
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("y".to_owned()),
                    rhs: PreHirExpr::Var("p".to_owned()),
                },
            ],
            ..Default::default()
        };
        apply_type_constraint_propagation(&mut func);
        func.body[0].clone()
    }

    fn byte(signed: bool) -> NirType {
        NirType::Int { bits: 8, signed }
    }

    /// `movb $0, (%rax)` through a pointer inferred as `struct *`: the store
    /// is one byte. Taking the pointee for its type printed
    /// `*(fission_agg44 *)p = 0`, a 44-byte store.
    #[test]
    fn a_store_keeps_its_width_when_the_pointee_is_wider() {
        let store = |ty: NirType| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                ty,
            },
            rhs: PreHirExpr::Const(0, byte(false)),
        };
        let p_ty = NirType::Ptr(Box::new(aggregate(44)));
        assert_eq!(propagate_one(p_ty, store(byte(false))), store(byte(false)));
    }

    /// An indexed element's type is also the scale of its address: `p[i]`
    /// over bytes must not become `p[i]` over eight-byte words.
    #[test]
    fn an_indexed_store_keeps_its_element_width() {
        let store = |elem_ty: NirType| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Index {
                base: Box::new(PreHirExpr::Var("p".to_owned())),
                index: Box::new(PreHirExpr::Const(3, NirType::Unknown)),
                elem_ty,
            },
            rhs: PreHirExpr::Const(0, byte(false)),
        };
        let p_ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 64,
            signed: false,
        }));
        assert_eq!(propagate_one(p_ty, store(byte(false))), store(byte(false)));
    }

    /// The pointee may still refine a store of the same width.
    #[test]
    fn a_same_width_pointee_still_refines_a_store() {
        let store = |ty: NirType| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                ty,
            },
            rhs: PreHirExpr::Const(0, byte(false)),
        };
        let p_ty = NirType::Ptr(Box::new(byte(true)));
        assert_eq!(propagate_one(p_ty, store(byte(false))), store(byte(true)));
    }

    /// The retype rule on its own: both sides must have a known, identical
    /// byte width under the target's pointer size, with no pointer or
    /// `Unknown` bypasses.
    #[test]
    fn pointee_retypes_an_access_only_without_changing_its_width() {
        let int = |bits| NirType::Int { bits, signed: true };
        let ptr = || NirType::Ptr(Box::new(int(8)));
        // An unknown pointee or access has no proven width to compare.
        assert!(!pointee_may_retype_access(&NirType::Unknown, &int(32), 8));
        assert!(!pointee_may_retype_access(
            &NirType::Unknown,
            &NirType::Unknown,
            8
        ));
        assert!(!pointee_may_retype_access(&int(16), &NirType::Unknown, 8));
        // Pointers follow target pointer width, never bypassing size checks.
        assert!(!pointee_may_retype_access(&ptr(), &int(8), 8));
        assert!(!pointee_may_retype_access(&ptr(), &int(16), 8));
        assert!(!pointee_may_retype_access(&int(16), &ptr(), 8));
        assert!(!pointee_may_retype_access(&ptr(), &int(32), 8));
        assert!(pointee_may_retype_access(&ptr(), &int(64), 8));
        assert!(pointee_may_retype_access(&int(64), &ptr(), 8));
        assert!(pointee_may_retype_access(&ptr(), &int(32), 4));
        assert!(pointee_may_retype_access(&int(32), &ptr(), 4));
        assert!(pointee_may_retype_access(&ptr(), &ptr(), 4));
        // Equal-width scalar refinement still holds.
        assert!(pointee_may_retype_access(
            &int(32),
            &NirType::Float { bits: 32 },
            8
        ));
        assert!(!pointee_may_retype_access(&int(64), &int(8), 8));
        assert!(!pointee_may_retype_access(&aggregate(44), &int(8), 8));
    }

    #[test]
    fn fieldless_aggregate_constant_refines_binding_to_same_width_integer() {
        let agg = aggregate(16);
        let mut func = PreHirFunction {
            locals: vec![binding("wide", agg.clone())],
            body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("wide".to_owned()),
                rhs: PreHirExpr::Const(0, agg),
            }],
            ..Default::default()
        };

        assert!(apply_type_constraint_propagation(&mut func));
        let int128 = NirType::Int {
            bits: 128,
            signed: false,
        };
        assert_eq!(func.locals[0].ty, int128);
        let PreHirStmt::Assign {
            rhs: PreHirExpr::Const(_, rhs_ty),
            ..
        } = &func.body[0]
        else {
            panic!("expected constant assignment");
        };
        assert_eq!(rhs_ty, &int128);
    }

    #[test]
    fn narrow_initializer_does_not_scalarize_whole_aggregate_store_value() {
        let agg = aggregate(16);
        let narrow = NirType::Int {
            bits: 16,
            signed: false,
        };
        let mut func = PreHirFunction {
            locals: vec![
                binding("buffer", agg.clone()),
                binding("output", NirType::Ptr(Box::new(agg.clone()))),
                binding("initial_bytes", narrow.clone()),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("buffer".to_owned()),
                    rhs: PreHirExpr::Var("initial_bytes".to_owned()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::FieldAccess {
                        base: Box::new(PreHirExpr::Var("output".to_owned())),
                        field_name: "field_20".to_owned(),
                        offset: 32,
                        ty: agg.clone(),
                    },
                    rhs: PreHirExpr::Var("buffer".to_owned()),
                },
            ],
            ..Default::default()
        };

        apply_type_constraint_propagation(&mut func);

        assert_eq!(func.locals[0].ty, agg);
        let PreHirStmt::Assign {
            lhs: PreHirLValue::FieldAccess { ty, .. },
            rhs: PreHirExpr::Var(value),
            ..
        } = &func.body[1]
        else {
            panic!("expected whole-value aggregate store");
        };
        assert_eq!(ty, &agg);
        assert_eq!(value, "buffer");
    }

    #[test]
    fn wide_zero_store_uses_scalar_access_without_flattening_pointer_binding() {
        let agg = aggregate(16);
        let mut func = PreHirFunction {
            locals: vec![binding("p", NirType::Ptr(Box::new(agg.clone())))],
            body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                    ty: agg.clone(),
                },
                rhs: PreHirExpr::Const(0, agg.clone()),
            }],
            ..Default::default()
        };

        assert!(apply_type_constraint_propagation(&mut func));
        assert_eq!(func.locals[0].ty, NirType::Ptr(Box::new(agg)));
        let PreHirStmt::Assign {
            lhs: PreHirLValue::Deref { ty, .. },
            ..
        } = &func.body[0]
        else {
            panic!("expected dereference store");
        };
        assert_eq!(
            ty,
            &NirType::Int {
                bits: 128,
                signed: false,
            }
        );
    }

    #[test]
    fn generic_field_access_casts_a_surface_scalar_pointer_to_recovered_owner() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let mut base = binding(
            "text",
            NirType::Ptr(Box::new(NirType::Aggregate {
                size: 3,
                fields: vec![StructField {
                    offset: 1,
                    ty: u8_ty.clone(),
                    name: "field_1".to_owned(),
                }],
            })),
        );
        base.surface_type_name = Some("char*".to_owned());
        let mut func = PreHirFunction {
            locals: vec![base, binding("value", u8_ty.clone())],
            body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("value".to_owned()),
                rhs: PreHirExpr::FieldAccess {
                    base: Box::new(PreHirExpr::Var("text".to_owned())),
                    field_name: "field_1".to_owned(),
                    offset: 1,
                    ty: u8_ty,
                },
            }],
            ..Default::default()
        };

        assert!(apply_type_constraint_propagation(&mut func));
        let PreHirStmt::Assign {
            rhs: PreHirExpr::FieldAccess { base, .. },
            ..
        } = &func.body[0]
        else {
            panic!("expected field access");
        };
        assert!(
            matches!(base.as_ref(), PreHirExpr::Cast { ty: NirType::Ptr(inner), .. } if matches!(inner.as_ref(), NirType::Aggregate { .. }))
        );
    }

    #[test]
    fn local_struct_value_with_field_access_is_not_typed_as_pointer() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut func = PreHirFunction {
            locals: vec![binding("pt", NirType::Unknown)],
            body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::FieldAccess {
                    base: Box::new(PreHirExpr::Var("pt".to_owned())),
                    field_name: "field_0".to_owned(),
                    offset: 0,
                    ty: u32_ty.clone(),
                },
                rhs: PreHirExpr::Const(42, u32_ty),
            }],
            ..Default::default()
        };

        assert!(apply_type_constraint_propagation(&mut func));
        let pt_ty = &func.locals.iter().find(|l| l.name == "pt").unwrap().ty;
        assert!(
            matches!(pt_ty, NirType::Aggregate { size: 4, .. }),
            "value struct accessed via field access directly must be Aggregate, not Ptr(Aggregate): got {:?}",
            pt_ty
        );
    }

    #[test]
    fn pointer_struct_with_deref_offset_is_typed_as_pointer() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut func = PreHirFunction {
            locals: vec![binding("p", NirType::Unknown)],
            body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::PtrOffset {
                        base: Box::new(PreHirExpr::Var("p".to_owned())),
                        offset: 4,
                    }),
                    ty: u32_ty.clone(),
                },
                rhs: PreHirExpr::Const(42, u32_ty),
            }],
            ..Default::default()
        };

        assert!(apply_type_constraint_propagation(&mut func));
        let p_ty = &func.locals.iter().find(|l| l.name == "p").unwrap().ty;
        assert!(
            matches!(p_ty, NirType::Ptr(inner) if matches!(**inner, NirType::Aggregate { .. })),
            "pointer struct accessed via deref must be Ptr(Aggregate): got {:?}",
            p_ty
        );
    }

    fn pointer_depth(ty: &NirType) -> u32 {
        match ty {
            NirType::Ptr(inner) => 1 + pointer_depth(inner),
            _ => 0,
        }
    }

    /// `p = *p` (a list walk reusing one variable) says p's type is a pointer
    /// to p's type -- an equation with no finite solution. Back-propagating
    /// the load onto its own pointer added one `Ptr` per solver round and one
    /// more per call; the pipeline calls this pass repeatedly, so real
    /// functions reached depths past 60 and overflowed `type_specificity` in
    /// type_flow (a debug-build panic; release silently wrapped the u8).
    #[test]
    fn pointer_chase_through_one_variable_does_not_nest_pointers_without_bound() {
        let ptr_unknown = NirType::Ptr(Box::new(NirType::Unknown));
        let mut func = PreHirFunction {
            locals: vec![binding("p", ptr_unknown.clone())],
            body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("p".to_owned()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                    ty: ptr_unknown,
                },
            }],
            ..Default::default()
        };

        for _ in 0..8 {
            apply_type_constraint_propagation(&mut func);
        }

        let depth = pointer_depth(&func.locals[0].ty);
        assert!(
            depth <= 1,
            "p = *p must not wrap p in a pointer to itself; depth {depth}: {:?}",
            func.locals[0].ty
        );
    }

    /// The same equation through two names (`a = *b; b = a`) has no occurs
    /// check to catch it; the nesting cap shared with type_flow bounds it.
    #[test]
    fn pointer_chase_through_two_variables_stays_under_the_nesting_cap() {
        let ptr_unknown = NirType::Ptr(Box::new(NirType::Unknown));
        let mut func = PreHirFunction {
            locals: vec![
                binding("a", ptr_unknown.clone()),
                binding("b", ptr_unknown.clone()),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("a".to_owned()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("b".to_owned())),
                        ty: ptr_unknown,
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("b".to_owned()),
                    rhs: PreHirExpr::Var("a".to_owned()),
                },
            ],
            ..Default::default()
        };

        for _ in 0..8 {
            apply_type_constraint_propagation(&mut func);
        }

        for local in &func.locals {
            let depth = pointer_depth(&local.ty);
            assert!(
                depth <= MAX_PTR_NESTING_DEPTH,
                "{} reached pointer depth {depth}",
                local.name
            );
        }
    }

    #[test]
    fn pointee_width_mismatch_does_not_resize_load_or_deref_access() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let mut func = PreHirFunction {
            locals: vec![
                binding("p", NirType::Ptr(Box::new(u64_ty))),
                binding("q", NirType::Ptr(Box::new(u8_ty.clone()))),
                binding("out", NirType::Unknown),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("out".to_owned()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                        ty: u8_ty.clone(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::Var("q".to_owned())),
                        ty: u32_ty.clone(),
                    },
                    rhs: PreHirExpr::Const(1, u32_ty.clone()),
                },
            ],
            ..Default::default()
        };

        apply_type_constraint_propagation(&mut func);

        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign {
                rhs: PreHirExpr::Load { ty, .. },
                ..
            } if *ty == u8_ty
        ));
        assert!(matches!(
            &func.body[1],
            PreHirStmt::Assign {
                lhs: PreHirLValue::Deref { ty, .. },
                ..
            } if *ty == u32_ty
        ));
    }

    #[test]
    fn negative_ptr_offset_does_not_overflow_or_synthesize_huge_aggregate() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let mut func = PreHirFunction {
            locals: vec![
                binding("p", NirType::Unknown),
                binding("out", NirType::Unknown),
            ],
            body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("out".to_owned()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::PtrOffset {
                        base: Box::new(PreHirExpr::Var("p".to_owned())),
                        offset: -4,
                    }),
                    ty: i32_ty,
                },
            }],
            ..Default::default()
        };

        apply_type_constraint_propagation(&mut func);

        let p_ty = &func.locals[0].ty;
        assert!(
            !matches!(p_ty, NirType::Ptr(inner) if matches!(inner.as_ref(), NirType::Aggregate { size, .. } if *size > 0x1000)),
            "negative PtrOffset must not synthesize a ~4GB Aggregate: {p_ty:?}"
        );
    }

    #[test]
    fn pointer_pointee_cannot_resize_byte_or_halfword_access_or_index_stride() {
        let u16_ty = NirType::Int {
            bits: 16,
            signed: false,
        };
        let p_byte_ptr = NirType::Ptr(Box::new(NirType::Ptr(Box::new(byte(false)))));
        let p_u16_ptr = NirType::Ptr(Box::new(NirType::Ptr(Box::new(u16_ty.clone()))));

        for is_64bit in [true, false] {
            let store = PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                    ty: byte(false),
                },
                rhs: PreHirExpr::Const(0, byte(false)),
            };
            let mut store_fn = PreHirFunction {
                locals: vec![
                    binding("p", p_byte_ptr.clone()),
                    binding("y", NirType::Unknown),
                ],
                body: vec![
                    store.clone(),
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("y".to_owned()),
                        rhs: PreHirExpr::Var("p".to_owned()),
                    },
                ],
                is_64bit,
                ..Default::default()
            };
            apply_type_constraint_propagation(&mut store_fn);
            assert_eq!(store_fn.body[0], store, "is_64bit={is_64bit}");

            let halfword_load = PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("v".to_owned()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                    ty: u16_ty.clone(),
                },
            };
            let mut load_fn = PreHirFunction {
                locals: vec![
                    binding("p", p_u16_ptr.clone()),
                    binding("v", u16_ty.clone()),
                    binding("y", NirType::Unknown),
                ],
                body: vec![
                    halfword_load.clone(),
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("y".to_owned()),
                        rhs: PreHirExpr::Var("p".to_owned()),
                    },
                ],
                is_64bit,
                ..Default::default()
            };
            apply_type_constraint_propagation(&mut load_fn);
            assert_eq!(load_fn.body[0], halfword_load, "is_64bit={is_64bit}");

            let indexed = PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Index {
                    base: Box::new(PreHirExpr::Var("p".to_owned())),
                    index: Box::new(PreHirExpr::Const(
                        1,
                        NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    )),
                    elem_ty: u16_ty.clone(),
                },
                rhs: PreHirExpr::Const(0, u16_ty.clone()),
            };
            let mut index_fn = PreHirFunction {
                locals: vec![
                    binding("p", p_u16_ptr.clone()),
                    binding("y", NirType::Unknown),
                ],
                body: vec![
                    indexed.clone(),
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("y".to_owned()),
                        rhs: PreHirExpr::Var("p".to_owned()),
                    },
                ],
                is_64bit,
                ..Default::default()
            };
            apply_type_constraint_propagation(&mut index_fn);
            assert_eq!(index_fn.body[0], indexed, "is_64bit={is_64bit}");
        }
    }

    #[test]
    fn pointer_pointee_retypes_same_width_word_access_for_target_width() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let inner_ptr = NirType::Ptr(Box::new(byte(false)));
        let outer_ptr = NirType::Ptr(Box::new(inner_ptr.clone()));

        // Same-width 64-bit word access on 64-bit target promotes to pointer.
        let mut fn64 = PreHirFunction {
            locals: vec![
                binding("p", outer_ptr.clone()),
                binding("y", NirType::Unknown),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                        ty: u64_ty,
                    },
                    rhs: PreHirExpr::Const(0, byte(false)),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("y".to_owned()),
                    rhs: PreHirExpr::Var("p".to_owned()),
                },
            ],
            is_64bit: true,
            ..Default::default()
        };
        apply_type_constraint_propagation(&mut fn64);
        assert!(matches!(
            &fn64.body[0],
            PreHirStmt::Assign { lhs: PreHirLValue::Deref { ty, .. }, .. } if *ty == inner_ptr
        ));

        // 32-bit target matches u32 access, while 64-bit target preserves u32 width.
        for is_64bit in [false, true] {
            let mut func = PreHirFunction {
                locals: vec![
                    binding("p", outer_ptr.clone()),
                    binding("y", NirType::Unknown),
                ],
                body: vec![
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Deref {
                            ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                            ty: u32_ty.clone(),
                        },
                        rhs: PreHirExpr::Const(0, u32_ty.clone()),
                    },
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("y".to_owned()),
                        rhs: PreHirExpr::Var("p".to_owned()),
                    },
                ],
                is_64bit,
                ..Default::default()
            };
            apply_type_constraint_propagation(&mut func);
            let expected = if is_64bit { &u32_ty } else { &inner_ptr };
            assert!(matches!(
                &func.body[0],
                PreHirStmt::Assign { lhs: PreHirLValue::Deref { ty, .. }, .. } if ty == expected
            ));
        }
    }

    #[test]
    fn aggregate_load_and_index_are_not_shrunk_to_narrower_scalar_binding() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let agg16 = NirType::Aggregate {
            size: 16,
            fields: vec![StructField {
                offset: 0,
                ty: u32_ty.clone(),
                name: "field_0".to_owned(),
            }],
        };
        let mut func = PreHirFunction {
            locals: vec![
                binding("p", NirType::Ptr(Box::new(agg16.clone()))),
                binding("s", u32_ty.clone()),
                binding("t", u32_ty.clone()),
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("s".to_owned()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                        ty: agg16.clone(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("t".to_owned()),
                    rhs: PreHirExpr::Index {
                        base: Box::new(PreHirExpr::Var("p".to_owned())),
                        index: Box::new(PreHirExpr::Const(1, u32_ty)),
                        elem_ty: agg16.clone(),
                    },
                },
            ],
            ..Default::default()
        };

        apply_type_constraint_propagation(&mut func);

        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign { rhs: PreHirExpr::Load { ty, .. }, .. } if *ty == agg16
        ));
        assert!(matches!(
            &func.body[1],
            PreHirStmt::Assign { rhs: PreHirExpr::Index { elem_ty, .. }, .. } if *elem_ty == agg16
        ));
    }

    #[test]
    fn same_width_fieldless_aggregate_load_still_reconciles_to_scalar() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let agg4 = aggregate(4);
        let mut func = PreHirFunction {
            locals: vec![
                binding("p", NirType::Ptr(Box::new(agg4.clone()))),
                binding("s", u32_ty.clone()),
            ],
            body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("s".to_owned()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("p".to_owned())),
                    ty: agg4,
                },
            }],
            ..Default::default()
        };

        assert!(apply_type_constraint_propagation(&mut func));
        assert!(matches!(
            &func.body[0],
            PreHirStmt::Assign { rhs: PreHirExpr::Load { ty, .. }, .. } if *ty == u32_ty
        ));
    }

    #[test]
    fn mixed_width_field_reads_preserve_max_extent_and_omit_conflicting_field_regardless_of_order()
    {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };

        let load_at_4 = |ty: NirType| PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::Var("p".to_owned())),
                offset: 4,
            }),
            ty,
        };

        let run = |first_ty: NirType, second_ty: NirType| {
            let mut func = PreHirFunction {
                is_64bit: true,
                params: vec![
                    binding("p", NirType::Unknown),
                    binding("cond", NirType::Bool),
                ],
                locals: vec![
                    binding("a", first_ty.clone()),
                    binding("b", second_ty.clone()),
                ],
                body: vec![
                    PreHirStmt::Assign {
                        lhs: PreHirLValue::Var("a".to_owned()),
                        rhs: load_at_4(first_ty),
                        origin: Default::default(),
                    },
                    PreHirStmt::Assign {
                        lhs: PreHirLValue::Var("b".to_owned()),
                        rhs: load_at_4(second_ty),
                        origin: Default::default(),
                    },
                ],
                ..Default::default()
            };
            apply_type_constraint_propagation(&mut func);
            func
        };

        let forward = run(u32_ty.clone(), u8_ty.clone());
        let reversed = run(u8_ty.clone(), u32_ty.clone());

        let expected = NirType::Ptr(Box::new(NirType::Aggregate {
            size: 8,
            fields: Vec::new(),
        }));
        assert_eq!(forward.params[0].ty, expected);
        assert_eq!(reversed.params[0].ty, expected);

        // Negative control: load widths on the memory accesses themselves remain unchanged.
        assert!(matches!(
            &forward.body[0],
            PreHirStmt::Assign { rhs: PreHirExpr::Load { ty, .. }, .. } if *ty == u32_ty
        ));
        assert!(matches!(
            &forward.body[1],
            PreHirStmt::Assign { rhs: PreHirExpr::Load { ty, .. }, .. } if *ty == u8_ty
        ));
    }

    #[test]
    fn if_else_arm_permutation_with_mixed_field_views_produces_identical_param_type() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let f32_ty = NirType::Float { bits: 32 };

        let write_at = |offset: i64, out: &str, ty: NirType| PreHirStmt::Assign {
            lhs: PreHirLValue::Var(out.to_owned()),
            rhs: PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::PtrOffset {
                    base: Box::new(PreHirExpr::Var("p".to_owned())),
                    offset,
                }),
                ty,
            },
            origin: Default::default(),
        };

        let make_func = |then_arm: Vec<PreHirStmt>, else_arm: Vec<PreHirStmt>, negate: bool| {
            let cond = if negate {
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(PreHirExpr::Var("cond".to_owned())),
                    ty: NirType::Bool,
                }
            } else {
                PreHirExpr::Var("cond".to_owned())
            };
            let mut func = PreHirFunction {
                is_64bit: true,
                params: vec![
                    binding("p", NirType::Unknown),
                    binding("cond", NirType::Bool),
                ],
                locals: vec![
                    binding("x", NirType::Unknown),
                    binding("y", NirType::Unknown),
                    binding("z", NirType::Unknown),
                ],
                body: vec![PreHirStmt::If {
                    cond,
                    then_body: std::rc::Rc::new(then_arm),
                    else_body: std::rc::Rc::new(else_arm),
                    origin: Default::default(),
                }],
                ..Default::default()
            };
            apply_type_constraint_propagation(&mut func);
            func.params[0].ty.clone()
        };

        let first = make_func(
            vec![
                write_at(0, "x", u32_ty.clone()),
                write_at(4, "y", u32_ty.clone()),
            ],
            vec![
                write_at(4, "z", u8_ty.clone()),
                write_at(8, "z", f32_ty.clone()),
            ],
            false,
        );
        let permuted = make_func(
            vec![write_at(4, "z", u8_ty), write_at(8, "z", f32_ty.clone())],
            vec![
                write_at(0, "x", u32_ty.clone()),
                write_at(4, "y", u32_ty.clone()),
            ],
            true,
        );

        let expected = NirType::Ptr(Box::new(NirType::Aggregate {
            size: 12,
            fields: vec![
                StructField {
                    offset: 0,
                    ty: u32_ty,
                    name: "field_0".to_owned(),
                },
                StructField {
                    offset: 8,
                    ty: f32_ty,
                    name: "field_8".to_owned(),
                },
            ],
        }));
        assert_eq!(first, expected);
        assert_eq!(permuted, expected);
    }

    #[test]
    fn compatible_duplicate_field_observations_still_recover_field() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut func = PreHirFunction {
            is_64bit: true,
            params: vec![binding("p", NirType::Unknown)],
            locals: vec![binding("a", u32_ty.clone()), binding("b", u32_ty.clone())],
            body: vec![
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var("a".to_owned()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("p".to_owned())),
                            offset: 4,
                        }),
                        ty: u32_ty.clone(),
                    },
                    origin: Default::default(),
                },
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::PtrOffset {
                            base: Box::new(PreHirExpr::Var("p".to_owned())),
                            offset: 4,
                        }),
                        ty: u32_ty.clone(),
                    },
                    rhs: PreHirExpr::Const(1, u32_ty.clone()),
                    origin: Default::default(),
                },
            ],
            ..Default::default()
        };

        apply_type_constraint_propagation(&mut func);
        assert_eq!(
            func.params[0].ty,
            NirType::Ptr(Box::new(NirType::Aggregate {
                size: 8,
                fields: vec![StructField {
                    offset: 4,
                    ty: u32_ty,
                    name: "field_4".to_owned(),
                }],
            }))
        );
    }

    #[test]
    fn conflicting_nested_field_names_preserve_extent_in_either_order() {
        let pointer_view = |name: &str| {
            NirType::Ptr(Box::new(NirType::Aggregate {
                size: 4,
                fields: vec![StructField {
                    offset: 0,
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                    name: name.to_owned(),
                }],
            }))
        };
        let length = pointer_view("length");
        let capacity = pointer_view("capacity");
        for (first, second) in [(&length, &capacity), (&capacity, &length)] {
            let mut accesses = HashMap::default();
            record_field_access(&mut accesses, "base", 4, first);
            record_field_access(&mut accesses, "base", 4, second);

            let fields = &accesses["base"];
            assert!(matches!(fields[&4].resolution, FieldResolution::Conflict));
            assert_eq!(fields[&4].observations.len(), 2);
            assert_eq!(summarize_field_evidence(fields, 8), (12, Vec::new()));
        }
        assert_eq!(unify_types(&length, &length), Some(length));
    }

    #[test]
    fn unify_types_rejects_incompatible_same_offset_aggregate_fields_symmetrically() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let f32_ty = NirType::Float { bits: 32 };

        let agg_u32 = NirType::Aggregate {
            size: 8,
            fields: vec![StructField {
                offset: 4,
                ty: u32_ty.clone(),
                name: "field_4".to_owned(),
            }],
        };
        let agg_f32 = NirType::Aggregate {
            size: 8,
            fields: vec![StructField {
                offset: 4,
                ty: f32_ty.clone(),
                name: "field_4".to_owned(),
            }],
        };
        let agg_u8 = NirType::Aggregate {
            size: 8,
            fields: vec![StructField {
                offset: 4,
                ty: u8_ty,
                name: "field_4".to_owned(),
            }],
        };

        assert_eq!(unify_types(&agg_u32, &agg_f32), None);
        assert_eq!(unify_types(&agg_f32, &agg_u32), None);
        assert_eq!(unify_types(&agg_u32, &agg_u8), None);
        assert_eq!(unify_types(&agg_u8, &agg_u32), None);

        // Positive controls: disjoint fields and Unknown at the same offset unify symmetrically.
        let agg_other_offset = NirType::Aggregate {
            size: 4,
            fields: vec![StructField {
                offset: 0,
                ty: u32_ty.clone(),
                name: "field_0".to_owned(),
            }],
        };
        let agg_unknown_at_4 = NirType::Aggregate {
            size: 8,
            fields: vec![StructField {
                offset: 4,
                ty: NirType::Unknown,
                name: "field_4".to_owned(),
            }],
        };

        assert_eq!(
            unify_types(&agg_f32, &agg_other_offset),
            unify_types(&agg_other_offset, &agg_f32)
        );
        assert_eq!(
            unify_types(&agg_u32, &agg_unknown_at_4),
            Some(agg_u32.clone())
        );
        assert_eq!(unify_types(&agg_unknown_at_4, &agg_u32), Some(agg_u32));
    }

    #[test]
    fn initial_upgrade_uses_target_pointer_width_for_32bit_struct_size() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ptr_u8 = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));

        for (is_64bit, expected_size) in [(false, 100u32), (true, 104u32)] {
            let mut func = PreHirFunction {
                locals: vec![binding("p", NirType::Unknown)],
                body: vec![
                    PreHirStmt::Expr(
                        PreHirExpr::Load {
                            ptr: Box::new(PreHirExpr::PtrOffset {
                                base: Box::new(PreHirExpr::Var("p".to_owned())),
                                offset: 0x58,
                            }),
                            ty: u32_ty.clone(),
                        },
                        Default::default(),
                    ),
                    PreHirStmt::Expr(
                        PreHirExpr::Load {
                            ptr: Box::new(PreHirExpr::PtrOffset {
                                base: Box::new(PreHirExpr::Var("p".to_owned())),
                                offset: 0x60,
                            }),
                            ty: ptr_u8.clone(),
                        },
                        Default::default(),
                    ),
                ],
                is_64bit,
                ..Default::default()
            };

            apply_type_constraint_propagation(&mut func);
            let NirType::Ptr(inner) = &func.locals[0].ty else {
                panic!("expected pointer to aggregate, got {:?}", func.locals[0].ty);
            };
            let NirType::Aggregate { size, .. } = inner.as_ref() else {
                panic!("expected aggregate pointee, got {:?}", inner);
            };
            assert_eq!(*size, expected_size, "is_64bit={is_64bit}");
        }
    }

    #[test]
    fn mismatched_field_access_cast_uses_target_pointer_width_for_32bit_struct_size() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ptr_u8 = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        }));

        for (is_64bit, expected_size) in [(false, 100u32), (true, 104u32)] {
            let mut func = PreHirFunction {
                locals: vec![binding("p", NirType::Ptr(Box::new(u32_ty.clone())))],
                body: vec![
                    PreHirStmt::Expr(
                        PreHirExpr::FieldAccess {
                            base: Box::new(PreHirExpr::Var("p".to_owned())),
                            offset: 0x58,
                            field_name: "field_58".to_owned(),
                            ty: u32_ty.clone(),
                        },
                        Default::default(),
                    ),
                    PreHirStmt::Expr(
                        PreHirExpr::FieldAccess {
                            base: Box::new(PreHirExpr::Var("p".to_owned())),
                            offset: 0x60,
                            field_name: "field_60".to_owned(),
                            ty: ptr_u8.clone(),
                        },
                        Default::default(),
                    ),
                ],
                is_64bit,
                ..Default::default()
            };

            apply_type_constraint_propagation(&mut func);
            let PreHirStmt::Expr(PreHirExpr::FieldAccess { base, .. }, _) = &func.body[0] else {
                panic!("expected FieldAccess stmt");
            };
            let PreHirExpr::Cast { ty, .. } = base.as_ref() else {
                panic!("expected cast around mismatched FieldAccess base, got {base:?}");
            };
            let NirType::Ptr(inner) = ty else {
                panic!("expected pointer cast, got {ty:?}");
            };
            let NirType::Aggregate { size, .. } = inner.as_ref() else {
                panic!("expected aggregate cast pointee, got {inner:?}");
            };
            assert_eq!(*size, expected_size, "is_64bit={is_64bit}");
        }
    }
}
