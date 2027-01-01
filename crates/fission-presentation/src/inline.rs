//! Single-use pure-assignment inlining and trivial assign/return collapse.

use super::*;

pub(super) fn build_binding_types<'a>(
    params: &'a [fission_midend_core::ir::NirBinding],
    locals: &'a [fission_midend_core::ir::NirBinding],
) -> HashMap<&'a str, &'a NirType> {
    let mut out = HashMap::new();
    for binding in params.iter().chain(locals.iter()) {
        out.insert(binding.name.as_str(), &binding.ty);
    }
    out
}

pub(super) fn is_scalar_int_or_bool(ty: &NirType) -> bool {
    matches!(ty, NirType::Int { bits: 1..=64, .. } | NirType::Bool)
}

fn expr_declared_scalar_type<'a>(
    expr: &'a HirExpr,
    binding_types: &HashMap<&str, &'a NirType>,
) -> Option<&'a NirType> {
    match expr {
        HirExpr::Var(name) => binding_types.get(name.as_str()).copied(),
        HirExpr::Const(_, ty)
        | HirExpr::Cast { ty, .. }
        | HirExpr::Unary { ty, .. }
        | HirExpr::Binary { ty, .. }
        | HirExpr::Select { ty, .. }
        | HirExpr::Call { ty, .. }
        | HirExpr::Load { ty, .. }
        | HirExpr::FieldAccess { ty, .. } => Some(ty),
        HirExpr::Index { elem_ty, .. } => Some(elem_ty),
        HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::PtrOffset { .. }
        | HirExpr::AggregateCopy { .. } => None,
    }
}

fn const_fits_in_type(value: i64, ty: &NirType) -> bool {
    match *ty {
        NirType::Bool => value == 0 || value == 1,
        NirType::Int { bits: 64, .. } => true,
        NirType::Int {
            bits: bits @ 1..=63,
            signed: false,
        } => value >= 0 && (value as u64) <= (1u64 << bits) - 1,
        NirType::Int {
            bits: bits @ 1..=63,
            signed: true,
        } => {
            let min = -(1i64 << (bits - 1));
            let max = (1i64 << (bits - 1)) - 1;
            value >= min && value <= max
        }
        _ => false,
    }
}

fn preserve_local_type(
    rhs: HirExpr,
    local_ty: Option<&NirType>,
    binding_types: &HashMap<&str, &NirType>,
) -> HirExpr {
    if let Some(ty) = local_ty
        && is_scalar_int_or_bool(ty)
    {
        if expr_declared_scalar_type(&rhs, binding_types) == Some(ty) {
            return rhs;
        }
        // Re-type a literal that already fits losslessly instead of emitting `(uint)7`.
        if let HirExpr::Const(v, _) = rhs
            && const_fits_in_type(v, ty)
        {
            return HirExpr::Const(v, ty.clone());
        }
        return HirExpr::Cast {
            ty: ty.clone(),
            expr: Box::new(rhs),
        };
    }
    rhs
}

/// Collapse `x = rhs; return x` → `return rhs` (labels between are skipped).
/// Allows call/select RHS: single evaluation is preserved.
/// `x = e; return x;` -> `return e;`. Not for a global: assigning one is a
/// store the program makes, and `g = g - 1; return g;` folded to
/// `return g - 1;` lost it.
pub(super) fn collapse_trivial_assign_returns(
    stmts: &mut Vec<HirStmt>,
    globals: &HashSet<String>,
    binding_types: &HashMap<&str, &NirType>,
    return_type: Option<&NirType>,
) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i < stmts.len() {
        let HirStmt::Assign {
            lhs: HirLValue::Var(name),
            rhs,
            ..
        } = &stmts[i]
        else {
            i += 1;
            continue;
        };
        if globals.contains(name) {
            i += 1;
            continue;
        }
        let name = name.clone();
        let rhs = rhs.clone();
        // Do not fold across intermediate labels (a branch target may enter
        // with a different value in `name`).
        let j = i + 1;
        if j < stmts.len() {
            if let HirStmt::Return(Some(HirExpr::Var(ret)), _) = &stmts[j] {
                if ret == &name {
                    let local_ty = binding_types.get(name.as_str()).copied();
                    // When the local has the function's own return type, the
                    // `return` statement performs the exact same conversion.
                    let typed_rhs = if local_ty.is_some() && local_ty == return_type {
                        rhs
                    } else {
                        preserve_local_type(rhs, local_ty, binding_types)
                    };
                    stmts[j] = HirStmt::Return(Some(typed_rhs), stmts[j].origin());
                    stmts.remove(i);
                    changed = true;
                    continue;
                }
            }
        }
        i += 1;
    }
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
                changed |=
                    collapse_trivial_assign_returns(body, globals, binding_types, return_type);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |=
                    collapse_trivial_assign_returns(then_body, globals, binding_types, return_type);
                changed |=
                    collapse_trivial_assign_returns(else_body, globals, binding_types, return_type);
            }
            HirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init_stmt) = init {
                    if let HirStmt::Block(b) = init_stmt.as_mut() {
                        changed |=
                            collapse_trivial_assign_returns(b, globals, binding_types, return_type);
                    }
                }
                if let Some(upd) = update {
                    if let HirStmt::Block(b) = upd.as_mut() {
                        changed |=
                            collapse_trivial_assign_returns(b, globals, binding_types, return_type);
                    }
                }
                changed |=
                    collapse_trivial_assign_returns(body, globals, binding_types, return_type);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= collapse_trivial_assign_returns(
                        &mut case.body,
                        globals,
                        binding_types,
                        return_type,
                    );
                }
                changed |=
                    collapse_trivial_assign_returns(default, globals, binding_types, return_type);
            }
            _ => {}
        }
    }
    changed
}

/// Inline single-def, single-use pure assigns into their use site (temps + noise).
///
/// A global is memory, not a temporary: an assignment to one is a store this
/// function makes, and a read of one is a load another function (a callee)
/// can change. So `g = 5; f(); return g;` keeps both the store and the read.
pub(super) fn inline_single_use_pure_assigns(
    func: &mut HirFunction,
    globals: &HashSet<String>,
) -> bool {
    let formal: HashSet<&str> = func.params.iter().map(|b| b.name.as_str()).collect();
    let mut def_counts = HashMap::new();
    count_defs_in_stmts(&func.body, &mut def_counts);
    // A nested list is not a liveness boundary. Reads in its enclosing
    // condition, continuation or another branch must keep the definition.
    let mut use_counts = HashMap::new();
    count_all_uses_in_stmts(&func.body, &mut use_counts);
    for binding in &func.locals {
        if let Some(initializer) = &binding.initializer {
            count_all_uses_in_expr(initializer, &mut use_counts);
        }
    }
    let binding_types = build_binding_types(&func.params, &func.locals);
    inline_single_use_in_stmts(
        &mut func.body,
        &formal,
        &def_counts,
        &use_counts,
        globals,
        &binding_types,
    )
}

pub(super) fn inline_single_use_in_stmts(
    stmts: &mut Vec<HirStmt>,
    formal: &HashSet<&str>,
    def_counts: &HashMap<String, usize>,
    use_counts: &HashMap<String, usize>,
    globals: &HashSet<String>,
    binding_types: &HashMap<&str, &NirType>,
) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i < stmts.len() {
        let candidate = match &stmts[i] {
            HirStmt::Assign {
                lhs: HirLValue::Var(name),
                rhs,
                ..
            } if !formal.contains(name.as_str())
                && !globals.contains(name.as_str())
                && def_counts.get(name.as_str()).copied().unwrap_or(0) == 1
                && use_counts.get(name.as_str()).copied().unwrap_or(0) == 1
                && (expr_is_presentation_pure(rhs) || expr_is_movable_read(rhs))
                && !expr_mentions_var(rhs, name) =>
            {
                Some((name.clone(), rhs.clone()))
            }
            _ => None,
        };
        if let Some((name, rhs)) = candidate {
            // The single function-wide use must also lie in this linear
            // suffix; a use before the definition or after the enclosing
            // statement is not an inline target.
            //
            // Find the unique use site in the linear suffix; only inline when
            // it is an adjacent pure consumer (return / assign) without a
            // redefinition of a dependency in between. For presentation we
            // allow a short pure-assign gap only when the use is still 1.
            //
            // A target is the one statement of the suffix that uses the name,
            // so its uses are the uses of the whole suffix. Counting those
            // over the rest of the list first read a long body to its end
            // once per assignment in it; the search for the target stops at
            // the first statement that rules one out.
            if let Some(target) = find_single_use_target(stmts, i + 1, &name)
                && count_uses_in_stmt(&stmts[target], &name) == 1
            {
                // `rbx = rax; …; rax = g(); rax += rbx` must not become
                // `rax += rax` — refuse inline if any free var of the RHS
                // is redefined before the use.
                // A load may be moved to its use only across a span that
                // writes no memory; a pure expression needs no such check.
                let reads_memory =
                    !expr_is_presentation_pure(&rhs) || expr_reads_global(&rhs, globals);
                if reads_memory && memory_clobbered_between(stmts, i + 1, target, globals) {
                    i += 1;
                    continue;
                }
                if pure_expr_free_var_redefined_before(stmts, i + 1, target, &rhs) {
                    i += 1;
                    continue;
                }
                // A loop test runs again after the body: the read would
                // cross every iteration, not just the span above.
                if reads_memory && loop_retest_may_write_memory(&stmts[target], globals) {
                    i += 1;
                    continue;
                }
                let typed_rhs = preserve_local_type(
                    rhs,
                    binding_types.get(name.as_str()).copied(),
                    binding_types,
                );
                replace_var_in_stmt(&mut stmts[target], &name, &typed_rhs);
                stmts.remove(i);
                changed = true;
                continue;
            }
        }
        i += 1;
    }

    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
                changed |= inline_single_use_in_stmts(
                    body,
                    formal,
                    def_counts,
                    use_counts,
                    globals,
                    binding_types,
                );
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= inline_single_use_in_stmts(
                    then_body,
                    formal,
                    def_counts,
                    use_counts,
                    globals,
                    binding_types,
                );
                changed |= inline_single_use_in_stmts(
                    else_body,
                    formal,
                    def_counts,
                    use_counts,
                    globals,
                    binding_types,
                );
            }
            HirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init_stmt) = init {
                    if let HirStmt::Block(b) = init_stmt.as_mut() {
                        changed |= inline_single_use_in_stmts(
                            b,
                            formal,
                            def_counts,
                            use_counts,
                            globals,
                            binding_types,
                        );
                    }
                }
                if let Some(upd) = update {
                    if let HirStmt::Block(b) = upd.as_mut() {
                        changed |= inline_single_use_in_stmts(
                            b,
                            formal,
                            def_counts,
                            use_counts,
                            globals,
                            binding_types,
                        );
                    }
                }
                changed |= inline_single_use_in_stmts(
                    body,
                    formal,
                    def_counts,
                    use_counts,
                    globals,
                    binding_types,
                );
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= inline_single_use_in_stmts(
                        &mut case.body,
                        formal,
                        def_counts,
                        use_counts,
                        globals,
                        binding_types,
                    );
                }
                changed |= inline_single_use_in_stmts(
                    default,
                    formal,
                    def_counts,
                    use_counts,
                    globals,
                    binding_types,
                );
            }
            _ => {}
        }
    }
    changed
}

/// Whether a loop can write memory between two evaluations of its test.
///
/// `t = *p; while (t != 0) { g(); }` reads `*p` once; `while (*p != 0)
/// { g(); }` reads it before every test, after `g()` may have changed it. A
/// value read before a loop may therefore move into a test the loop
/// re-evaluates only if nothing the loop runs between two tests writes
/// memory: the body (which a `do`/`while` runs before even the first test),
/// a `for` update, and the test itself (`t != 0 && g()` runs `g()` before the
/// next `t`). A `for` init counts too: it runs after the value was read and
/// before the first test. Anything else is evaluated once and returns false.
pub(super) fn loop_retest_may_write_memory(stmt: &HirStmt, globals: &HashSet<String>) -> bool {
    match stmt {
        HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
            !expr_is_movable_read(cond) || stmts_may_write_memory(body, globals)
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref()
                .is_some_and(|s| stmt_may_write_memory(s, globals))
                || cond.as_ref().is_some_and(|c| !expr_is_movable_read(c))
                || update
                    .as_deref()
                    .is_some_and(|s| stmt_may_write_memory(s, globals))
                || stmts_may_write_memory(body, globals)
        }
        _ => false,
    }
}

fn stmts_may_write_memory(stmts: &[HirStmt], globals: &HashSet<String>) -> bool {
    stmts.iter().any(|s| stmt_may_write_memory(s, globals))
}

/// Whether running `stmt` may write memory a load could read.
///
/// Unlike [`stmt_clobbers_memory`], which treats every compound statement as
/// a barrier, this looks inside one, so a loop body made only of local
/// arithmetic and reads (the common counted loop) does not block the fold. An
/// assignment to a global is a store, not a local copy, and a label or goto
/// counts as a write (control can arrive from code this walk does not see).
fn stmt_may_write_memory(stmt: &HirStmt, globals: &HashSet<String>) -> bool {
    match stmt {
        HirStmt::Assign {
            lhs: HirLValue::Var(name),
            ..
        } if globals.contains(name.as_str()) => true,
        HirStmt::Block(body) => stmts_may_write_memory(body, globals),
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            !expr_is_movable_read(cond)
                || stmts_may_write_memory(then_body, globals)
                || stmts_may_write_memory(else_body, globals)
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            !expr_is_movable_read(expr)
                || cases
                    .iter()
                    .any(|case| stmts_may_write_memory(&case.body, globals))
                || stmts_may_write_memory(default, globals)
        }
        HirStmt::While { .. } | HirStmt::DoWhile { .. } | HirStmt::For { .. } => {
            loop_retest_may_write_memory(stmt, globals)
        }
        // A label in a loop body is an entry: `goto L` from anywhere (after a
        // call, say) reaches the next test without passing the snapshot.
        // Nothing local proves where a goto lands, so both count.
        HirStmt::Label(_) | HirStmt::Goto(_) => true,
        _ => stmt_clobbers_memory(stmt, globals),
    }
}

/// True if a free variable of an expression is assigned before its use.
///
/// A condition on a loop is evaluated again after the loop body, so a write in
/// the target loop body also counts as "before" later uses.  Treating only
/// top-level assignments as redefinitions would incorrectly move an entry
/// snapshot such as `end = data + length` into `data != end` after `data` is
/// advanced by the body.
pub(super) fn pure_expr_free_var_redefined_before(
    stmts: &[HirStmt],
    start: usize,
    end: usize,
    expr: &HirExpr,
) -> bool {
    let mut free = HashSet::new();
    collect_free_vars_in_expr(expr, &mut free);
    if free.is_empty() {
        return false;
    }
    for stmt in stmts.iter().take(end).skip(start) {
        if free
            .iter()
            .any(|name| assigns_var_name(stmt, name.as_str()))
        {
            return true;
        }
    }
    stmts.get(end).is_some_and(|stmt| {
        let body = match stmt {
            HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => Some(body),
            HirStmt::For { body, update, .. } => {
                if free.iter().any(|name| {
                    update
                        .as_ref()
                        .is_some_and(|s| assigns_var_name(s, name.as_str()))
                }) {
                    return true;
                }
                Some(body)
            }
            _ => None,
        };
        body.is_some_and(|body| {
            free.iter()
                .any(|name| body.iter().any(|s| assigns_var_name(s, name.as_str())))
        })
    })
}

pub(super) fn collect_free_vars_in_expr(expr: &HirExpr, out: &mut HashSet<String>) {
    match expr {
        HirExpr::Var(n) | HirExpr::AddressOfLocal(n) => {
            out.insert(n.clone());
        }
        HirExpr::AddressOfGlobal(_) | HirExpr::Const(_, _) => {}
        HirExpr::Unary { expr, .. } | HirExpr::Cast { expr, .. } => {
            collect_free_vars_in_expr(expr, out);
        }
        HirExpr::Binary { lhs, rhs, .. } => {
            collect_free_vars_in_expr(lhs, out);
            collect_free_vars_in_expr(rhs, out);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_free_vars_in_expr(cond, out);
            collect_free_vars_in_expr(then_expr, out);
            collect_free_vars_in_expr(else_expr, out);
        }
        HirExpr::Call { args, .. } => {
            for a in args {
                collect_free_vars_in_expr(a, out);
            }
        }
        HirExpr::Load { ptr, .. }
        | HirExpr::PtrOffset { base: ptr, .. }
        | HirExpr::FieldAccess { base: ptr, .. }
        | HirExpr::AggregateCopy { src: ptr, .. } => collect_free_vars_in_expr(ptr, out),
        HirExpr::Index { base, index, .. } => {
            collect_free_vars_in_expr(base, out);
            collect_free_vars_in_expr(index, out);
        }
    }
}

pub(super) fn find_single_use_target(stmts: &[HirStmt], start: usize, name: &str) -> Option<usize> {
    let mut found = None;
    for (idx, stmt) in stmts.iter().enumerate().skip(start) {
        let uses = count_uses_in_stmt(stmt, name);
        if uses > 0 {
            if found.is_some() {
                return None;
            }
            // Assign / return / expr, or predicate-only use in if/while.
            let ok = match stmt {
                HirStmt::Assign { .. } | HirStmt::Return(_, _) | HirStmt::Expr(_, _) => uses == 1,
                HirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    count_uses_in_expr(cond, name) == uses
                        && count_uses_in_stmts(then_body, name) == 0
                        && count_uses_in_stmts(else_body, name) == 0
                }
                HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
                    count_uses_in_expr(cond, name) == uses && count_uses_in_stmts(body, name) == 0
                }
                _ => false,
            };
            if !ok {
                return None;
            }
            found = Some(idx);
        }
        // Stop scanning past control-flow barriers without a use.
        if uses == 0
            && matches!(
                stmt,
                HirStmt::If { .. }
                    | HirStmt::While { .. }
                    | HirStmt::DoWhile { .. }
                    | HirStmt::For { .. }
                    | HirStmt::Switch { .. }
                    | HirStmt::Goto(_)
                    | HirStmt::Label(_)
                    | HirStmt::Break
                    | HirStmt::Continue
            )
        {
            return None;
        }
    }
    found
}

/// Pure assign of a single var: `name = pure_expr`.
pub(super) fn pure_var_assign(stmt: &HirStmt) -> Option<(&str, &HirExpr)> {
    match stmt {
        HirStmt::Assign {
            lhs: HirLValue::Var(name),
            rhs,
            ..
        } if expr_is_presentation_pure(rhs) => Some((name.as_str(), rhs)),
        _ => None,
    }
}
