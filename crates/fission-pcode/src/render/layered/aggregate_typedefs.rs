//! Collecting referenced aggregate typedefs from the tree.

use super::*;

/// size → (offset → (field_name, field_ty)). Fields are merged across all
/// references so `Index`/`FieldAccess` recovery can emit named members that
/// compile (not just `unsigned char bytes[N]` placeholders).
pub(super) fn collect_referenced_aggregate_typedefs<'a>(
    hir: &'a HirFunction,
    global_decl_types: impl IntoIterator<Item = &'a NirType>,
) -> AggregateLayouts {
    let mut aggs = AggregateShapes {
        return_type: Some(hir.return_type.clone()),
        ..AggregateShapes::default()
    };
    collect_aggregate_typedefs_from_type(&hir.return_type, &mut aggs);
    for binding in hir.params.iter().chain(hir.locals.iter()) {
        aggs.var_types
            .insert(binding.name.clone(), binding.ty.clone());
        collect_aggregate_typedefs_from_type(&binding.ty, &mut aggs);
    }
    for ty in global_decl_types {
        collect_aggregate_typedefs_from_type(ty, &mut aggs);
    }
    collect_aggregate_typedefs_from_stmts(&hir.body, &mut aggs);
    for initializer in hir
        .locals
        .iter()
        .filter_map(|local| local.initializer.as_ref().map(|init| (local, init)))
    {
        let (local, initializer) = initializer;
        let value = aggs.flow_type(initializer);
        aggs.flow(&value, &local.ty);
        aggs.link(&HirLValue::Var(local.name.clone()), initializer);
        collect_aggregate_typedefs_from_expr(initializer, &mut aggs);
    }
    aggs.resolve()
}

pub(super) fn collect_aggregate_typedefs_from_type(ty: &NirType, aggs: &mut AggregateShapes) {
    match ty {
        NirType::Ptr(inner) => collect_aggregate_typedefs_from_type(inner, aggs),
        NirType::Aggregate { size, fields } => {
            aggs.add_type(*size, fields);
            for f in fields {
                if !field_would_be_self_referential(*size, &f.ty) {
                    collect_aggregate_typedefs_from_type(&f.ty, aggs);
                }
            }
        }
        NirType::Unknown | NirType::Bool | NirType::Int { .. } | NirType::Float { .. } => {}
    }
}

pub(super) fn collect_aggregate_typedefs_from_stmts(stmts: &[HirStmt], aggs: &mut AggregateShapes) {
    for stmt in stmts {
        collect_aggregate_typedefs_from_stmt(stmt, aggs);
    }
}

pub(super) fn collect_aggregate_typedefs_from_stmt(stmt: &HirStmt, aggs: &mut AggregateShapes) {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            let (target, value) = (aggs.lvalue_type(lhs), aggs.flow_type(rhs));
            aggs.flow(&value, &target);
            aggs.link(lhs, rhs);
            collect_aggregate_typedefs_from_lvalue(lhs, aggs);
            collect_aggregate_typedefs_from_expr(rhs, aggs);
        }
        HirStmt::Return(Some(value), _) => {
            let value_ty = aggs.flow_type(value);
            if let Some(returned) = aggs.return_type.clone() {
                aggs.flow(&value_ty, &returned);
            }
            collect_aggregate_typedefs_from_expr(value, aggs);
        }
        HirStmt::VaStart { va_list, .. } | HirStmt::Expr(va_list, _) => {
            collect_aggregate_typedefs_from_expr(va_list, aggs);
        }
        HirStmt::Block(body) => collect_aggregate_typedefs_from_stmts(body, aggs),
        HirStmt::While { cond, body, .. } | HirStmt::DoWhile { cond, body, .. } => {
            collect_aggregate_typedefs_from_expr(cond, aggs);
            collect_aggregate_typedefs_from_stmts(body, aggs);
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_aggregate_typedefs_from_expr(cond, aggs);
            collect_aggregate_typedefs_from_stmts(then_body, aggs);
            collect_aggregate_typedefs_from_stmts(else_body, aggs);
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(init) = init {
                collect_aggregate_typedefs_from_stmt(init, aggs);
            }
            if let Some(cond) = cond {
                collect_aggregate_typedefs_from_expr(cond, aggs);
            }
            if let Some(update) = update {
                collect_aggregate_typedefs_from_stmt(update, aggs);
            }
            collect_aggregate_typedefs_from_stmts(body, aggs);
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            collect_aggregate_typedefs_from_expr(expr, aggs);
            for case in cases {
                collect_aggregate_typedefs_from_stmts(&case.body, aggs);
            }
            collect_aggregate_typedefs_from_stmts(default, aggs);
        }
        HirStmt::Label(_)
        | HirStmt::Goto(_)
        | HirStmt::Return(None, _)
        | HirStmt::Break
        | HirStmt::Continue => {}
    }
}

pub(super) fn collect_aggregate_typedefs_from_lvalue(lhs: &HirLValue, aggs: &mut AggregateShapes) {
    match lhs {
        HirLValue::Var(_) => {}
        HirLValue::Deref { ptr, ty } => {
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_aggregate_typedefs_from_expr(ptr, aggs);
        }
        HirLValue::Index {
            base,
            index,
            elem_ty,
        } => {
            collect_aggregate_typedefs_from_type(elem_ty, aggs);
            collect_aggregate_typedefs_from_expr(base, aggs);
            collect_aggregate_typedefs_from_expr(index, aggs);
        }
        HirLValue::FieldAccess {
            base,
            field_name,
            offset,
            ty,
        } => {
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_field_access_into_aggregate(base, field_name, *offset, ty, aggs);
            collect_aggregate_typedefs_from_expr(base, aggs);
        }
    }
}

pub(super) fn collect_aggregate_typedefs_from_expr(expr: &HirExpr, aggs: &mut AggregateShapes) {
    match expr {
        HirExpr::Var(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::Const(_, _) => {}
        HirExpr::Cast { ty, expr } => {
            // A pointer cast hands on the same value: the layouts at its two
            // ends are one layout.
            let inner = aggs.flow_type(expr);
            aggs.flow(&inner, ty);
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_aggregate_typedefs_from_expr(expr, aggs);
        }
        HirExpr::Unary { ty, expr, .. } | HirExpr::Load { ty, ptr: expr } => {
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_aggregate_typedefs_from_expr(expr, aggs);
        }
        HirExpr::Binary { lhs, rhs, ty, .. } => {
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_aggregate_typedefs_from_expr(lhs, aggs);
            collect_aggregate_typedefs_from_expr(rhs, aggs);
        }
        HirExpr::Call {
            args, ty, target, ..
        } => {
            collect_aggregate_typedefs_from_type(ty, aggs);
            for (index, arg) in args.iter().enumerate() {
                let arg_ty = aggs.flow_type(arg);
                aggs.flow_argument(target, index, &arg_ty);
                collect_aggregate_typedefs_from_expr(arg, aggs);
            }
        }
        HirExpr::PtrOffset { base, .. } => collect_aggregate_typedefs_from_expr(base, aggs),
        HirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            collect_aggregate_typedefs_from_type(elem_ty, aggs);
            collect_aggregate_typedefs_from_expr(base, aggs);
            collect_aggregate_typedefs_from_expr(index, aggs);
        }
        HirExpr::AggregateCopy { src, size } => {
            aggs.copied.insert(*size);
            collect_aggregate_typedefs_from_expr(src, aggs);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ty,
        } => {
            for arm in [then_expr, else_expr] {
                let arm_ty = aggs.flow_type(arm);
                aggs.flow(&arm_ty, ty);
            }
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_aggregate_typedefs_from_expr(cond, aggs);
            collect_aggregate_typedefs_from_expr(then_expr, aggs);
            collect_aggregate_typedefs_from_expr(else_expr, aggs);
        }
        HirExpr::FieldAccess {
            base,
            field_name,
            offset,
            ty,
        } => {
            collect_aggregate_typedefs_from_type(ty, aggs);
            collect_field_access_into_aggregate(base, field_name, *offset, ty, aggs);
            collect_aggregate_typedefs_from_expr(base, aggs);
        }
    }
}

/// When `base[i].field` is recovered, attach `field` to the Index element
/// aggregate so the typedef has a real member (not only `bytes[N]`).
pub(super) fn collect_field_access_into_aggregate(
    base: &HirExpr,
    field_name: &str,
    offset: u32,
    field_ty: &NirType,
    aggs: &mut AggregateShapes,
) {
    // The layout a read belongs to is the type of the object it is read from:
    // an element, or what a cast or a variable points to.
    let object = match base {
        HirExpr::Index { elem_ty, .. } => Some(elem_ty),
        HirExpr::Cast { ty, .. } => Some(ty),
        HirExpr::Var(name) => aggs.var_types.get(name),
        HirExpr::FieldAccess { ty, .. } => Some(ty),
        _ => None,
    };
    let aggregate = match object {
        Some(NirType::Ptr(inner)) => match inner.as_ref() {
            NirType::Aggregate { size, fields } => Some((*size, fields.clone())),
            _ => None,
        },
        Some(NirType::Aggregate { size, fields }) => Some((*size, fields.clone())),
        _ => None,
    };
    let Some((size, fields)) = aggregate else {
        return;
    };
    let shape = aggs.add_type(size, &fields);
    shape.read.insert((offset, field_name.to_string()));
    if matches!(base, HirExpr::Index { .. }) || fields.is_empty() {
        // An element read adds the member to the layout. So does a read
        // through a reference that recovered no members of its own: the read
        // is all that says which layout it is.
        shape
            .accessed
            .entry(offset)
            .or_insert_with(|| (field_name.to_string(), field_ty.clone()));
    }
}
