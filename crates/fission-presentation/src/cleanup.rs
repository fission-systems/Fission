//! Final HIR presentation cleanup: cast simplification, dead writes, and unused locals.
//!
//! These passes run after the structural presentation fixed point. They own
//! only presentation-local cleanup; semantic recovery remains in the
//! normalization and structuring layers.

use super::*;

/// Peel redundant integer casts in the presentation tree (HIR only).
pub(super) fn simplify_presentation_casts(func: &mut HirFunction) {
    let var_types = binding_types(func);
    simplify_casts_in_stmts(&mut func.body, &var_types);
}

fn binding_types(func: &HirFunction) -> HashMap<String, NirType> {
    func.params
        .iter()
        .chain(func.locals.iter())
        .map(|b| (b.name.clone(), b.ty.clone()))
        .collect()
}

/// `t = g;` converts what `g` holds to the type of `t`. Moving the read to
/// where `t` is used loses that: the `return t;` of a wider function widens
/// `t`, `return g;` widens `g`. So the conversion is written down before any
/// pass moves a read of memory, and [`drop_implicit_read_conversions`] takes it
/// off where C makes it anyway. Returns the conversions written.
pub(super) fn spell_read_conversions(
    func: &mut HirFunction,
    globals: &HashSet<String>,
) -> Vec<HirExpr> {
    let types = binding_types(func);
    let mut written = Vec::new();
    for_each_stmt_mut(&mut func.body, &mut |stmt| {
        let HirStmt::Assign {
            lhs: HirLValue::Var(name),
            rhs,
            ..
        } = stmt
        else {
            return;
        };
        if globals.contains(name) {
            return;
        }
        let Some(ty @ NirType::Int { signed, .. }) = types.get(name) else {
            return;
        };
        let read_signed = match rhs {
            // A global the function holds no binding for is declared unsigned.
            HirExpr::Var(source) if globals.contains(source) => {
                matches!(types.get(source), Some(NirType::Int { signed: true, .. }))
            }
            HirExpr::Load {
                ty: NirType::Int { signed, .. },
                ..
            }
            | HirExpr::Index {
                elem_ty: NirType::Int { signed, .. },
                ..
            }
            | HirExpr::FieldAccess {
                ty: NirType::Int { signed, .. },
                ..
            } => *signed,
            _ => return,
        };
        if *signed != read_signed {
            *rhs = HirExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(rhs.clone()),
            };
            written.push(rhs.clone());
        }
    });
    written
}

/// `x = (T)g;` with `x` a `T`, and `return (T)g;` in a function returning `T`,
/// say nothing that `x = g;` and `return g;` do not. Takes off the conversions
/// of `written` that ended up in such a place.
pub(super) fn drop_implicit_read_conversions(func: &mut HirFunction, written: &[HirExpr]) {
    let types: HashMap<String, NirType> = func
        .params
        .iter()
        .chain(func.locals.iter())
        .filter(|b| b.surface_type_name.is_none())
        .map(|b| (b.name.clone(), b.ty.clone()))
        .collect();
    let return_type = func
        .surface_return_type_name
        .is_none()
        .then(|| func.return_type.clone());
    for_each_stmt_mut(&mut func.body, &mut |stmt| {
        let (target, value) = match stmt {
            HirStmt::Assign {
                lhs: HirLValue::Var(name),
                rhs,
                ..
            } => (types.get(name), rhs),
            HirStmt::Return(Some(value), _) => (return_type.as_ref(), value),
            _ => return,
        };
        if written.contains(value)
            && let HirExpr::Cast { ty, expr } = value
            && target == Some(&*ty)
        {
            *value = expr.as_ref().clone();
        }
    });
}

fn for_each_stmt_mut(stmts: &mut [HirStmt], visit: &mut impl FnMut(&mut HirStmt)) {
    for stmt in stmts {
        visit_stmt_mut(stmt, visit);
    }
}

fn visit_stmt_mut(stmt: &mut HirStmt, visit: &mut impl FnMut(&mut HirStmt)) {
    visit(stmt);
    match stmt {
        HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
            for_each_stmt_mut(body, visit)
        }
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for_each_stmt_mut(then_body, visit);
            for_each_stmt_mut(else_body, visit);
        }
        HirStmt::For {
            init, update, body, ..
        } => {
            if let Some(init) = init {
                visit_stmt_mut(init, visit);
            }
            if let Some(update) = update {
                visit_stmt_mut(update, visit);
            }
            for_each_stmt_mut(body, visit);
        }
        HirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for_each_stmt_mut(&mut case.body, visit);
            }
            for_each_stmt_mut(default, visit);
        }
        _ => {}
    }
}

fn simplify_casts_in_stmts(stmts: &mut [HirStmt], var_types: &HashMap<String, NirType>) {
    for stmt in stmts.iter_mut() {
        simplify_casts_in_stmt(stmt, var_types);
    }
}

fn simplify_casts_in_stmt(stmt: &mut HirStmt, var_types: &HashMap<String, NirType>) {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            simplify_casts_in_lvalue(lhs, var_types);
            simplify_casts_in_expr(rhs, var_types);
        }
        HirStmt::Expr(e, _) | HirStmt::Return(Some(e), _) | HirStmt::VaStart { va_list: e, .. } => {
            simplify_casts_in_expr(e, var_types)
        }
        HirStmt::Block(b) => simplify_casts_in_stmts(b, var_types),
        HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
            simplify_casts_in_expr(cond, var_types);
            simplify_casts_in_stmts(body, var_types);
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            simplify_casts_in_expr(cond, var_types);
            simplify_casts_in_stmts(then_body, var_types);
            simplify_casts_in_stmts(else_body, var_types);
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                simplify_casts_in_stmt(i, var_types);
            }
            if let Some(c) = cond {
                simplify_casts_in_expr(c, var_types);
            }
            if let Some(u) = update {
                simplify_casts_in_stmt(u, var_types);
            }
            simplify_casts_in_stmts(body, var_types);
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            simplify_casts_in_expr(expr, var_types);
            for case in cases {
                simplify_casts_in_stmts(&mut case.body, var_types);
            }
            simplify_casts_in_stmts(default, var_types);
        }
        _ => {}
    }
}

fn simplify_casts_in_lvalue(lhs: &mut HirLValue, var_types: &HashMap<String, NirType>) {
    match lhs {
        HirLValue::Var(_) => {}
        HirLValue::Deref { ptr, .. } => simplify_casts_in_expr(ptr, var_types),
        HirLValue::Index { base, index, .. } => {
            simplify_casts_in_expr(base, var_types);
            simplify_casts_in_expr(index, var_types);
        }
        HirLValue::FieldAccess { base, .. } => simplify_casts_in_expr(base, var_types),
    }
}

fn simplify_casts_in_expr(expr: &mut HirExpr, var_types: &HashMap<String, NirType>) {
    match expr {
        HirExpr::Cast { ty, expr: inner } => {
            simplify_casts_in_expr(inner, var_types);
            // Peel (T)(T)x
            if let HirExpr::Cast {
                ty: inner_ty,
                expr: deeper,
            } = inner.as_ref()
            {
                if inner_ty == ty {
                    *inner = deeper.clone();
                    simplify_casts_in_expr(expr, var_types);
                    return;
                }
                // Peel outer wider unsigned over inner unsigned int cast family:
                // (ulonglong)(uint)x → (ulonglong)x when only width sugar.
                if let (
                    NirType::Int {
                        bits: outer_bits,
                        signed: false,
                    },
                    NirType::Int {
                        bits: inner_bits,
                        signed: false,
                    },
                ) = (&*ty, inner_ty)
                {
                    // Removing the inner cast is safe only when it changes
                    // nothing: the expression underneath is already unsigned
                    // and no wider than the cast.  A signed 32-bit value
                    // needs the inner u32 conversion before the outer u64
                    // widening, otherwise a negative lane is sign-extended to
                    // 64 bits; a wider value needs it because the cast is a
                    // truncation (`(uint)(uchar)x` for a 32-bit `x`).
                    if outer_bits >= inner_bits
                        && unsigned_integer_width(deeper, var_types)
                            .is_some_and(|bits| bits <= *inner_bits)
                    {
                        *inner = deeper.clone();
                    }
                }
            }
            // (T)v when v is declared as T → v
            if let HirExpr::Var(name) = inner.as_ref() {
                if var_types.get(name.as_str()).is_some_and(|vt| vt == &*ty) {
                    *expr = HirExpr::Var(name.clone());
                    return;
                }
            }
            // (T)const when const already carries T
            if let HirExpr::Const(v, cty) = inner.as_ref() {
                if cty == &*ty {
                    *expr = HirExpr::Const(*v, ty.clone());
                }
            }
        }
        HirExpr::Unary { expr: e, .. } => simplify_casts_in_expr(e, var_types),
        HirExpr::Binary { lhs, rhs, .. } => {
            simplify_casts_in_expr(lhs, var_types);
            simplify_casts_in_expr(rhs, var_types);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            simplify_casts_in_expr(cond, var_types);
            simplify_casts_in_expr(then_expr, var_types);
            simplify_casts_in_expr(else_expr, var_types);
        }
        HirExpr::Call { args, .. } => {
            for a in args {
                simplify_casts_in_expr(a, var_types);
            }
        }
        HirExpr::Load { ptr, .. }
        | HirExpr::PtrOffset { base: ptr, .. }
        | HirExpr::FieldAccess { base: ptr, .. }
        | HirExpr::AggregateCopy { src: ptr, .. } => simplify_casts_in_expr(ptr, var_types),
        HirExpr::Index { base, index, .. } => {
            simplify_casts_in_expr(base, var_types);
            simplify_casts_in_expr(index, var_types);
        }
        HirExpr::Var(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::Const(_, _) => {}
    }
}

/// The width of `expr` when it is an unsigned integer, `None` otherwise.
fn unsigned_integer_width(expr: &HirExpr, var_types: &HashMap<String, NirType>) -> Option<u32> {
    let ty = match expr {
        HirExpr::Var(name) => var_types.get(name.as_str()),
        HirExpr::Const(_, ty)
        | HirExpr::Cast { ty, .. }
        | HirExpr::Unary { ty, .. }
        | HirExpr::Binary { ty, .. }
        | HirExpr::Call { ty, .. }
        | HirExpr::Load { ty, .. }
        | HirExpr::FieldAccess { ty, .. }
        | HirExpr::Select { ty, .. } => Some(ty),
        HirExpr::Index { elem_ty, .. } => Some(elem_ty),
        HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::PtrOffset { .. }
        | HirExpr::AggregateCopy { .. } => None,
    }?;
    match ty {
        NirType::Int {
            bits,
            signed: false,
        } => Some(*bits),
        _ => None,
    }
}

pub(super) fn eliminate_pure_dead_assigns(
    func: &mut HirFunction,
    globals: &HashSet<String>,
) -> bool {
    let formal: HashSet<&str> = func.params.iter().map(|b| b.name.as_str()).collect();
    // A stack slot's store is observable through a pointer into the frame, so
    // an unread *name* is not evidence the write is dead. `main` builds a
    // six-byte string across `local_6` and `local_2` and passes `&local_6` to
    // its callees: neither name is ever read, and dropping either write hands
    // the callees a frame that was never filled in. This is the same rule
    // `eliminate_dead_local_clobber_assigns` holds in normalize.
    let stack_backed: HashSet<&str> = func
        .locals
        .iter()
        .filter(|binding| {
            matches!(
                binding.origin,
                Some(
                    NirBindingOrigin::StackOffset(_)
                        | NirBindingOrigin::DerivedFromStackOffset(_)
                        | NirBindingOrigin::HomeSlot(_)
                        | NirBindingOrigin::OutgoingArgSlot(_)
                )
            ) || fission_midend_core::ir::name_is_stack_slot(&binding.name)
        })
        .map(|binding| binding.name.as_str())
        .collect();
    // Whole-function use counts only. Nested subtree-local counts incorrectly
    // treat `if { x = e; } return x;` as dead `x` (use lives outside the if body).
    let mut any = false;
    for _ in 0..16 {
        let mut use_counts = HashMap::new();
        count_all_uses_in_stmts(&func.body, &mut use_counts);
        let changed = eliminate_pure_dead_in_stmts(
            &mut func.body,
            &formal,
            &stack_backed,
            &use_counts,
            globals,
        );
        if !changed {
            break;
        }
        any = true;
    }
    any
}

fn eliminate_pure_dead_in_stmts(
    stmts: &mut Vec<HirStmt>,
    formal: &HashSet<&str>,
    stack_backed: &HashSet<&str>,
    use_counts: &HashMap<String, usize>,
    globals: &HashSet<String>,
) -> bool {
    let mut changed = false;
    let before = stmts.len();
    stmts.retain(|stmt| match stmt {
        HirStmt::Assign {
            lhs: HirLValue::Var(name),
            rhs,
            ..
        } if !formal.contains(name.as_str())
            && !stack_backed.contains(name.as_str())
            && !globals.contains(name.as_str())
            && use_counts.get(name.as_str()).copied().unwrap_or(0) == 0
            && expr_is_presentation_pure(rhs)
            // An unused read of a global is still a load the program does.
            && !expr_reads_global(rhs, globals) =>
        {
            // Includes flag (zf/sf/…) and pure-intrinsic temps once unused.
            changed = true;
            false
        }
        _ => true,
    });
    if stmts.len() != before {
        changed = true;
    }

    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
                changed |=
                    eliminate_pure_dead_in_stmts(body, formal, stack_backed, use_counts, globals);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= eliminate_pure_dead_in_stmts(
                    then_body,
                    formal,
                    stack_backed,
                    use_counts,
                    globals,
                );
                changed |= eliminate_pure_dead_in_stmts(
                    else_body,
                    formal,
                    stack_backed,
                    use_counts,
                    globals,
                );
            }
            HirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init_stmt) = init {
                    if let HirStmt::Block(b) = init_stmt.as_mut() {
                        changed |= eliminate_pure_dead_in_stmts(
                            b,
                            formal,
                            stack_backed,
                            use_counts,
                            globals,
                        );
                    }
                }
                if let Some(upd) = update {
                    if let HirStmt::Block(b) = upd.as_mut() {
                        changed |= eliminate_pure_dead_in_stmts(
                            b,
                            formal,
                            stack_backed,
                            use_counts,
                            globals,
                        );
                    }
                }
                changed |=
                    eliminate_pure_dead_in_stmts(body, formal, stack_backed, use_counts, globals);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= eliminate_pure_dead_in_stmts(
                        &mut case.body,
                        formal,
                        stack_backed,
                        use_counts,
                        globals,
                    );
                }
                changed |= eliminate_pure_dead_in_stmts(
                    default,
                    formal,
                    stack_backed,
                    use_counts,
                    globals,
                );
            }
            _ => {}
        }
    }
    changed
}

pub(super) fn drop_unused_presentation_locals(func: &mut HirFunction) {
    let mut used = HashSet::new();
    collect_used_names_stmts(&func.body, &mut used);
    for p in &func.params {
        used.insert(p.name.clone());
    }
    // A kept binding's initializer is printed with its declaration, so the
    // names it reads are referenced too -- `int x_sub32 = (uint)x;` needs `x`
    // declared. The body walk alone cannot see them. Only a *kept* binding's
    // initializer counts (a dropped one is not printed), so grow the set to a
    // fixpoint over the bindings already in it.
    loop {
        let before = used.len();
        for binding in func.params.iter().chain(func.locals.iter()) {
            if let Some(init) = &binding.initializer {
                if used.contains(&binding.name) {
                    collect_used_names_expr(init, &mut used);
                }
            }
        }
        if used.len() == before {
            break;
        }
    }
    // Drop any never-referenced local for HIR presentation (including home
    // scaffold and temps whose assigns were folded away).
    func.locals.retain(|b| used.contains(&b.name));
}

fn collect_used_names_stmts(stmts: &[HirStmt], out: &mut HashSet<String>) {
    for s in stmts {
        collect_used_names_stmt(s, out);
    }
}

fn collect_used_names_stmt(stmt: &HirStmt, out: &mut HashSet<String>) {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            collect_used_names_lvalue(lhs, out);
            collect_used_names_expr(rhs, out);
        }
        HirStmt::Expr(e, _) | HirStmt::Return(Some(e), _) => collect_used_names_expr(e, out),
        HirStmt::Return(None, _) => {}
        HirStmt::Block(body) => collect_used_names_stmts(body, out),
        HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
            collect_used_names_expr(cond, out);
            collect_used_names_stmts(body, out);
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_used_names_expr(cond, out);
            collect_used_names_stmts(then_body, out);
            collect_used_names_stmts(else_body, out);
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                collect_used_names_stmt(i, out);
            }
            if let Some(c) = cond {
                collect_used_names_expr(c, out);
            }
            if let Some(u) = update {
                collect_used_names_stmt(u, out);
            }
            collect_used_names_stmts(body, out);
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            collect_used_names_expr(expr, out);
            for case in cases {
                collect_used_names_stmts(&case.body, out);
            }
            collect_used_names_stmts(default, out);
        }
        HirStmt::VaStart { va_list, .. } => collect_used_names_expr(va_list, out),
        _ => {}
    }
}

fn collect_used_names_lvalue(lhs: &HirLValue, out: &mut HashSet<String>) {
    match lhs {
        // Assigned vars still need a declaration while the assign remains.
        HirLValue::Var(n) => {
            out.insert(n.clone());
        }
        HirLValue::Deref { ptr, .. } => collect_used_names_expr(ptr, out),
        HirLValue::Index { base, index, .. } => {
            collect_used_names_expr(base, out);
            collect_used_names_expr(index, out);
        }
        HirLValue::FieldAccess { base, .. } => collect_used_names_expr(base, out),
    }
}

fn collect_used_names_expr(expr: &HirExpr, out: &mut HashSet<String>) {
    match expr {
        HirExpr::Var(n) | HirExpr::AddressOfGlobal(n) | HirExpr::AddressOfLocal(n) => {
            out.insert(n.clone());
        }
        HirExpr::Const(_, _) => {}
        HirExpr::Unary { expr, .. } | HirExpr::Cast { expr, .. } => {
            collect_used_names_expr(expr, out)
        }
        HirExpr::Binary { lhs, rhs, .. } => {
            collect_used_names_expr(lhs, out);
            collect_used_names_expr(rhs, out);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_used_names_expr(cond, out);
            collect_used_names_expr(then_expr, out);
            collect_used_names_expr(else_expr, out);
        }
        HirExpr::Call { args, .. } => {
            for a in args {
                collect_used_names_expr(a, out);
            }
        }
        HirExpr::Load { ptr, .. }
        | HirExpr::PtrOffset { base: ptr, .. }
        | HirExpr::FieldAccess { base: ptr, .. }
        | HirExpr::AggregateCopy { src: ptr, .. } => collect_used_names_expr(ptr, out),
        HirExpr::Index { base, index, .. } => {
            collect_used_names_expr(base, out);
            collect_used_names_expr(index, out);
        }
    }
}
