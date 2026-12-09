//! Work budget, variable liveness helpers and condition-prefix folding.

use crate::HashSet;
use crate::host::StructuringHost;
use crate::linear_types::IfLoweringBudget;
use crate::linear_types::LoweredTerminator;
use crate::linear_types::structuring_diag_enabled;
use fission_midend_core::ir::MlilPreviewError;
use fission_midend_prehir::PreHirExpr;
use fission_midend_prehir::PreHirLValue;
use fission_midend_prehir::PreHirStmt;
use fission_midend_prehir::util::expr_has_side_effecting_call;

/// Deterministic replacement for the old shared 5000ms wall-clock "total
/// structuring" pre-check: counts checkpoint calls (shared with
/// `IfLoweringBudget::checkpoint`) instead of measuring elapsed time, so
/// how far a structuring attempt gets no longer depends on machine speed.
pub(super) fn structuring_total_work_budget_exceeded(host: &impl StructuringHost) -> bool {
    let counter = host.structuring_total_work_counter();
    let total = counter.get() + 1;
    counter.set(total);
    let limit = host.options().resource_limits.structuring_total_work;
    host.resource_usage()
        .structuring_total_work
        .observe(total, limit);
    total > limit
}

// ---------------------------------------------------------------------------
// Condition-prefix folding: fold a trivial pure temp-assignment chain that
// only feeds the branch condition directly into the condition expression,
// so a head that materializes its comparison through an intermediate
// variable (the common -O0 "flag temp" pattern) still gets the clean
// `while(cond)` shape instead of the conservative `while(1){prefix; if
// (!cond) break; ...}` guard. Ghidra avoids needing this because its
// pcode-level copy-propagation already eliminates such temps before
// structuring ever runs; Fission's structuring stage sees the raw prefix.
// ---------------------------------------------------------------------------

pub(super) fn count_var_refs(expr: &PreHirExpr, name: &str) -> usize {
    match expr {
        PreHirExpr::Var(n) | PreHirExpr::AddressOfLocal(n) => usize::from(n == name),
        PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(..) => 0,
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            count_var_refs(expr, name)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            count_var_refs(lhs, name) + count_var_refs(rhs, name)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            count_var_refs(cond, name)
                + count_var_refs(then_expr, name)
                + count_var_refs(else_expr, name)
        }
        PreHirExpr::Call { args, .. } => args.iter().map(|a| count_var_refs(a, name)).sum(),
        PreHirExpr::Load { ptr, .. } => count_var_refs(ptr, name),
        PreHirExpr::PtrOffset { base, .. } => count_var_refs(base, name),
        PreHirExpr::Index { base, index, .. } => {
            count_var_refs(base, name) + count_var_refs(index, name)
        }
        PreHirExpr::FieldAccess { base, .. } => count_var_refs(base, name),
        PreHirExpr::AggregateCopy { src, .. } => count_var_refs(src, name),
    }
}

pub(super) fn substitute_var(
    expr: &PreHirExpr,
    name: &str,
    replacement: &PreHirExpr,
) -> PreHirExpr {
    match expr {
        PreHirExpr::Var(n) if n == name => replacement.clone(),
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(..) => expr.clone(),
        PreHirExpr::Cast { ty, expr: inner } => PreHirExpr::Cast {
            ty: ty.clone(),
            expr: Box::new(substitute_var(inner, name, replacement)),
        },
        PreHirExpr::Unary {
            op,
            expr: inner,
            ty,
        } => PreHirExpr::Unary {
            op: *op,
            expr: Box::new(substitute_var(inner, name, replacement)),
            ty: ty.clone(),
        },
        PreHirExpr::Binary { op, lhs, rhs, ty } => PreHirExpr::Binary {
            op: *op,
            lhs: Box::new(substitute_var(lhs, name, replacement)),
            rhs: Box::new(substitute_var(rhs, name, replacement)),
            ty: ty.clone(),
        },
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ty,
        } => PreHirExpr::Select {
            cond: Box::new(substitute_var(cond, name, replacement)),
            then_expr: Box::new(substitute_var(then_expr, name, replacement)),
            else_expr: Box::new(substitute_var(else_expr, name, replacement)),
            ty: ty.clone(),
        },
        PreHirExpr::Call {
            target,
            args,
            ty,
            origin,
        } => PreHirExpr::Call {
            origin: *origin,
            target: target.clone(),
            args: args
                .iter()
                .map(|a| substitute_var(a, name, replacement))
                .collect(),
            ty: ty.clone(),
        },
        PreHirExpr::Load { ptr, ty } => PreHirExpr::Load {
            ptr: Box::new(substitute_var(ptr, name, replacement)),
            ty: ty.clone(),
        },
        PreHirExpr::PtrOffset { base, offset } => PreHirExpr::PtrOffset {
            base: Box::new(substitute_var(base, name, replacement)),
            offset: *offset,
        },
        PreHirExpr::Index {
            base,
            index,
            elem_ty,
        } => PreHirExpr::Index {
            base: Box::new(substitute_var(base, name, replacement)),
            index: Box::new(substitute_var(index, name, replacement)),
            elem_ty: elem_ty.clone(),
        },
        PreHirExpr::FieldAccess {
            base,
            field_name,
            offset,
            ty,
        } => PreHirExpr::FieldAccess {
            base: Box::new(substitute_var(base, name, replacement)),
            field_name: field_name.clone(),
            offset: *offset,
            ty: ty.clone(),
        },
        PreHirExpr::AggregateCopy { src, size } => PreHirExpr::AggregateCopy {
            src: Box::new(substitute_var(src, name, replacement)),
            size: *size,
        },
    }
}

pub(super) fn lvalue_references_var(lv: &PreHirLValue, name: &str) -> bool {
    match lv {
        PreHirLValue::Var(n) => n == name,
        PreHirLValue::Deref { ptr, .. } => count_var_refs(ptr, name) > 0,
        PreHirLValue::Index { base, index, .. } => {
            count_var_refs(base, name) > 0 || count_var_refs(index, name) > 0
        }
        PreHirLValue::FieldAccess { base, .. } => count_var_refs(base, name) > 0,
    }
}

pub(super) fn stmt_references_var(stmt: &PreHirStmt, name: &str) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            lvalue_references_var(lhs, name) || count_var_refs(rhs, name) > 0
        }
        PreHirStmt::Expr(expr, _) => count_var_refs(expr, name) > 0,
        PreHirStmt::VaStart { va_list, .. } => count_var_refs(va_list, name) > 0,
        PreHirStmt::Block(body) => stmts_reference_var(body, name),
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            count_var_refs(expr, name) > 0
                || cases.iter().any(|c| stmts_reference_var(&c.body, name))
                || stmts_reference_var(default, name)
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            count_var_refs(cond, name) > 0
                || stmts_reference_var(then_body, name)
                || stmts_reference_var(else_body, name)
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            count_var_refs(cond, name) > 0 || stmts_reference_var(body, name)
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref()
                .is_some_and(|s| stmt_references_var(s, name))
                || cond.as_ref().is_some_and(|c| count_var_refs(c, name) > 0)
                || update
                    .as_deref()
                    .is_some_and(|s| stmt_references_var(s, name))
                || stmts_reference_var(body, name)
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {
            false
        }
        PreHirStmt::Return(expr, _) => expr.as_ref().is_some_and(|e| count_var_refs(e, name) > 0),
    }
}

pub(super) fn stmts_reference_var(stmts: &[PreHirStmt], name: &str) -> bool {
    stmts.iter().any(|s| stmt_references_var(s, name))
}

/// True only when the *first* body statement (in program order) that
/// touches `name` at all is a plain top-level `name = rhs` overwrite whose
/// own rhs doesn't itself read `name` -- i.e. every possible execution path
/// through `body` clobbers the variable before any read can observe the
/// value a dropped cond-prefix statement would have left behind. Any other
/// shape (first touch inside an `If`/`Switch`/nested loop, a self-referential
/// assign, or a plain read) is conservatively unsafe.
pub(super) fn body_overwrites_before_any_read(body: &[PreHirStmt], name: &str) -> bool {
    for stmt in body {
        if !stmt_references_var(stmt, name) {
            continue;
        }
        return match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n),
                rhs,
                ..
            } if n == name => count_var_refs(rhs, name) == 0,
            _ => false,
        };
    }
    false
}

pub(super) fn lvalue_reads_var(lv: &PreHirLValue, name: &str) -> bool {
    match lv {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, .. } => count_var_refs(ptr, name) > 0,
        PreHirLValue::Index { base, index, .. } => {
            count_var_refs(base, name) > 0 || count_var_refs(index, name) > 0
        }
        PreHirLValue::FieldAccess { base, .. } => count_var_refs(base, name) > 0,
    }
}

pub(super) fn stmt_reads_var(stmt: &PreHirStmt, name: &str) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            lvalue_reads_var(lhs, name) || count_var_refs(rhs, name) > 0
        }
        _ => stmt_references_var(stmt, name),
    }
}

pub(super) const LOOP_LIVENESS_BLOCK_BUDGET: usize = 64;

/// Whether some path from `starts` reads one of `names` before writing it.
///
/// The walk lowers the blocks it visits, and lowering mints names and
/// bindings (see [`StructuringHost::lower_isolated`]), so it runs under
/// [`StructuringHost::lower_observed`]: answering the question leaves the
/// host as it found it.
pub(super) fn any_var_read_before_write_from(
    host: &mut impl StructuringHost,
    starts: &[usize],
    names: &[&str],
) -> Result<bool, MlilPreviewError> {
    if names.is_empty() || starts.is_empty() {
        return Ok(false);
    }
    host.lower_observed(|observed| var_read_before_write_walk(observed, starts, names))
}

pub(super) fn var_read_before_write_walk(
    host: &mut impl StructuringHost,
    starts: &[usize],
    names: &[&str],
) -> Result<bool, MlilPreviewError> {
    let mut followed_into: crate::HashMap<usize, HashSet<&str>> = crate::HashMap::default();
    let mut pending: Vec<(usize, Vec<&str>)> = starts
        .iter()
        .map(|&start| (start, names.to_vec()))
        .collect();
    let mut entered = 0usize;
    let diag = structuring_diag_enabled();
    let live = |why: &str, block: usize, names: &[&str]| {
        if diag {
            eprintln!("[DIAG] loop_liveness live: block_idx={block} reason={why} names={names:?}");
        }
        Ok(true)
    };
    while let Some((idx, arriving)) = pending.pop() {
        if idx >= host.block_count() {
            return live("unknown_block", idx, &arriving);
        }
        let already = followed_into.entry(idx).or_default();
        let mut unwritten: Vec<&str> = arriving
            .into_iter()
            .filter(|name| already.insert(*name))
            .collect();
        if unwritten.is_empty() {
            continue;
        }
        entered += 1;
        if entered > LOOP_LIVENESS_BLOCK_BUDGET {
            return live("block_budget", idx, &unwritten);
        }
        // A block the host cannot lower is a block whose reads are unknown:
        // decline the fold rather than fail the whole loop lowering.
        let (Ok(stmts), Ok(terminator)) = (
            host.lower_block_stmts(idx),
            host.lower_block_terminator(idx),
        ) else {
            return live("lowering_failed", idx, &unwritten);
        };
        for stmt in &stmts {
            if unwritten.iter().any(|name| stmt_reads_var(stmt, name)) {
                return live("stmt_read", idx, &unwritten);
            }
            if let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(written),
                ..
            } = stmt
            {
                unwritten.retain(|name| name != written);
            }
        }
        if unwritten.is_empty() {
            continue;
        }
        let term_expr = match &terminator {
            LoweredTerminator::Cond { cond: e, .. }
            | LoweredTerminator::Switch { expr: e, .. }
            | LoweredTerminator::Return(Some(e), _) => Some(e),
            LoweredTerminator::Unsupported {
                evidence,
                target_expr,
            } => {
                if target_expr
                    .as_ref()
                    .is_some_and(|e| unwritten.iter().any(|name| count_var_refs(e, name) > 0))
                {
                    return live("unsupported_target_read", idx, &unwritten);
                }
                if is_recovered_tail_call(evidence, target_expr.as_ref()) {
                    // Control leaves the function into the callee, and the
                    // call's arguments are the only values it carries.
                    continue;
                }
                // An indirect jump whose targets are unknown may land on a
                // block that reads the variable.
                return live("unsupported_transfer", idx, &unwritten);
            }
            LoweredTerminator::Return(None, _)
            | LoweredTerminator::Goto(_)
            | LoweredTerminator::Fallthrough(_) => None,
        };
        if let Some(expr) = term_expr
            && unwritten.iter().any(|name| count_var_refs(expr, name) > 0)
        {
            return live("terminator_read", idx, &unwritten);
        }
        let mut nexts = host.successors()[idx].clone();
        for &(from, to) in host.fas_virtual_edges() {
            if from == idx && !nexts.contains(&to) {
                nexts.push(to);
            }
        }
        for succ in nexts {
            pending.push((succ, unwritten.clone()));
        }
    }
    Ok(false)
}

/// Whether an unsupported transfer is a recovered tail call: an indirect or
/// direct jump that permanently leaves the function into a callee whose
/// arguments `target_expr` spells out. This is the shape the builder renders
/// as `return callee(args)` (`emit_unsupported_control_surface`).
pub(super) fn is_recovered_tail_call(
    evidence: &fission_midend_core::ir::UnsupportedControlEvidence,
    target_expr: Option<&PreHirExpr>,
) -> bool {
    use fission_midend_core::ir::IndirectControlSurface;
    matches!(
        evidence.surface,
        IndirectControlSurface::BranchInd | IndirectControlSurface::SwitchLike
    ) && matches!(target_expr, Some(PreHirExpr::Call { .. }))
}

/// Every block outside the natural loop headed at `head` that some loop
/// block reaches by a CFG or FAS-virtual edge: the head's exit and every side
/// exit of the body.
pub(super) fn loop_exit_blocks(host: &impl StructuringHost, head: usize) -> Vec<usize> {
    let Some(lb) = host.get_loop_body(head) else {
        return Vec::new();
    };
    let body: HashSet<usize> = lb.body.iter().copied().collect();
    let mut exits: Vec<usize> = lb.all_exits.clone();
    exits.extend(lb.exit_idx);
    for &member in &lb.body {
        exits.extend(
            host.successors()
                .get(member)
                .into_iter()
                .flatten()
                .copied()
                .filter(|succ| !body.contains(succ)),
        );
    }
    exits.extend(
        host.fas_virtual_edges()
            .iter()
            .filter(|(from, to)| body.contains(from) && !body.contains(to))
            .map(|&(_, to)| to),
    );
    exits.sort_unstable();
    exits.dedup();
    exits
}

/// Fold call-free assignments in `cond_prefix` into a call-free `cond`,
/// processing statements innermost-use-first
/// (reverse program order) so chained temps (`a = x + 1; b = a & mask; if (b)`)
/// resolve correctly. Bails (returns `None`, leaving the existing
/// conservative shape untouched) unless every prefix variable is either (a)
/// used exactly once in the condition built so far, and gets substituted
/// in, or (b) unused (0 references) in both the condition-so-far and
/// `body`, and gets dropped as dead code -- the common case for a raw
/// x86 CMP's unused flag byproducts (PF/OF/etc. computed alongside the ZF
/// the branch actually reads). `body` must never reference a prefix
/// variable that survives folding/dropping: folding moves the computation
/// into a per-iteration re-evaluated `while` condition, so any other read
/// of the same variable inside the loop body would otherwise go stale.
pub(super) fn try_fold_cond_prefix(
    cond_prefix: &[PreHirStmt],
    cond: &PreHirExpr,
    body: &[PreHirStmt],
) -> Option<PreHirExpr> {
    // Combining a call and another expression can change their evaluation
    // order, including when the sibling expression reads through an alias.
    // Pure intrinsics (`__carry`, `__sborrow`, ...) neither write nor read
    // memory, so only other calls count.
    if cond_prefix.is_empty() || expr_has_side_effecting_call(cond) {
        return None;
    }
    let diag = structuring_diag_enabled();
    let mut folded = cond.clone();
    for stmt in cond_prefix.iter().rev() {
        let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } = stmt
        else {
            if diag {
                eprintln!(
                    "[DIAG] try_fold_cond_prefix bail: reason=not_var_assign stmt={:?}",
                    stmt
                );
            }
            return None;
        };
        // `x = x` changes nothing; dropping it is sound wherever `x` is read.
        if matches!(rhs, PreHirExpr::Var(read) if read == name) {
            continue;
        }
        if stmts_reference_var(body, name) && !body_overwrites_before_any_read(body, name) {
            if diag {
                eprintln!(
                    "[DIAG] try_fold_cond_prefix bail: reason=used_in_body var={}",
                    name
                );
            }
            return None;
        }
        if expr_has_side_effecting_call(rhs) {
            if diag {
                eprintln!(
                    "[DIAG] try_fold_cond_prefix bail: reason=call_in_prefix var={}",
                    name
                );
            }
            return None;
        }
        match count_var_refs(&folded, name) {
            0 => {}
            1 => folded = substitute_var(&folded, name, rhs),
            n => {
                if diag {
                    eprintln!(
                        "[DIAG] try_fold_cond_prefix bail: reason=multi_use var={} count={}",
                        name, n
                    );
                }
                return None;
            }
        }
    }
    // The fold drops every prefix assignment. If the folded condition still
    // reads a name the prefix assigns, that read sees the value from before
    // the prefix, while the dropped assignment is what the next iteration
    // (or a later read in the prefix) depended on: `x = f(x)` reading its own
    // old value, a chain through a temporary (`t = x + 1; x = t; x == 10`
    // folds to `x + 1 == 10` and loses the increment), or the binding's
    // storage (`AddressOfLocal`, which value substitution leaves intact).
    // Either way the assignment still has to execute.
    if let Some(name) = cond_prefix.iter().find_map(|stmt| match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } if !matches!(rhs, PreHirExpr::Var(read) if read == name)
            && count_var_refs(&folded, name) != 0 =>
        {
            Some(name)
        }
        _ => None,
    }) {
        if diag {
            eprintln!(
                "[DIAG] try_fold_cond_prefix bail: reason=reads_prefix_def var={}",
                name
            );
        }
        return None;
    }
    Some(folded)
}
