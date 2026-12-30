//! Purity and memory-clobber queries the presentation folds use to decide
//! whether an expression may be moved, duplicated or dropped.

use super::*;
use fission_midend_core::ir::CallOrigin;
use fission_midend_core::rounds_to_integral;

/// Whether a call to `target` only computes a value: a flag or bit-count
/// intrinsic, or a user operation that rounds a float. A program's function
/// with the name of a user operation has an origin.
pub(super) fn is_presentation_pure_call(target: &str, origin: Option<&CallOrigin>) -> bool {
    matches!(
        target,
        "__popcount"
            | "__popcount64"
            | "__lzcnt"
            | "__carry"
            | "__scarry"
            | "__sborrow"
            | "__parity"
    ) || (origin.is_none() && rounds_to_integral(target))
}

pub(super) fn expr_is_presentation_pure(expr: &HirExpr) -> bool {
    match expr {
        HirExpr::Var(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::Const(_, _) => true,
        HirExpr::Cast { expr, .. } | HirExpr::Unary { expr, .. } => expr_is_presentation_pure(expr),
        HirExpr::Binary { lhs, rhs, .. } => {
            expr_is_presentation_pure(lhs) && expr_is_presentation_pure(rhs)
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_is_presentation_pure(cond)
                && expr_is_presentation_pure(then_expr)
                && expr_is_presentation_pure(else_expr)
        }
        // These are safe to inline or drop when unused.
        HirExpr::Call {
            origin,
            target,
            args,
            ..
        } if is_presentation_pure_call(target, origin.as_ref()) => {
            args.iter().all(expr_is_presentation_pure)
        }
        // Loads, real calls, aggregate copies, and field/index may alias memory.
        HirExpr::Call { .. }
        | HirExpr::Load { .. }
        | HirExpr::AggregateCopy { .. }
        | HirExpr::PtrOffset { .. }
        | HirExpr::Index { .. }
        | HirExpr::FieldAccess { .. } => false,
    }
}

/// Like [`expr_is_presentation_pure`], but also admits reads of memory.
///
/// A load is not pure -- a store between its definition and its use changes
/// what it reads -- but it is *movable* across a span that contains no store
/// and no call. Refusing it outright is why most temporaries stay
/// unfolded: on a measured 97-function binary, 38% of body lines are
/// temp-variable plumbing, and the seed of nearly every chain is a memory
/// read. Callers must pair this with [`memory_clobbered_between`].
pub(super) fn expr_is_movable_read(expr: &HirExpr) -> bool {
    match expr {
        HirExpr::Load { ptr: inner, .. }
        | HirExpr::PtrOffset { base: inner, .. }
        | HirExpr::FieldAccess { base: inner, .. } => expr_is_movable_read(inner),
        HirExpr::Index { base, index, .. } => {
            expr_is_movable_read(base) && expr_is_movable_read(index)
        }
        HirExpr::Cast { expr, .. } | HirExpr::Unary { expr, .. } => expr_is_movable_read(expr),
        HirExpr::Binary { lhs, rhs, .. } => expr_is_movable_read(lhs) && expr_is_movable_read(rhs),
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_is_movable_read(cond)
                && expr_is_movable_read(then_expr)
                && expr_is_movable_read(else_expr)
        }
        // A real call may write anything; an aggregate copy is a store.
        HirExpr::Call { .. } | HirExpr::AggregateCopy { .. } => expr_is_presentation_pure(expr),
        _ => expr_is_presentation_pure(expr),
    }
}

/// Whether anything in `stmts[from..to]` could write memory a load might read.
///
/// `globals` names file-scope storage. An assignment to one is a store, not a
/// local copy: `DAT_401000 = 5` writes the same memory `*p` may read, exactly
/// as `*(uint *)0x401000 = 5` did before the access was named.
pub(super) fn memory_clobbered_between(
    stmts: &[HirStmt],
    from: usize,
    to: usize,
    globals: &HashSet<String>,
) -> bool {
    stmts[from..to.min(stmts.len())]
        .iter()
        .any(|stmt| stmt_clobbers_memory(stmt, globals))
}

/// Whether `expr` reads file-scope storage through one of `globals`.
///
/// Such a read is a memory read for every movement decision even though
/// [`expr_is_presentation_pure`] admits it: evaluating it has no effect, but
/// a store or call between its definition and its use changes its value.
pub(super) fn expr_reads_global(expr: &HirExpr, globals: &HashSet<String>) -> bool {
    globals.iter().any(|global| expr_mentions_var(expr, global))
}

pub(super) fn stmt_clobbers_memory(stmt: &HirStmt, globals: &HashSet<String>) -> bool {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            !matches!(lhs, HirLValue::Var(name) if !globals.contains(name.as_str()))
                || !expr_is_movable_read(rhs)
        }
        HirStmt::Expr(expr, _) | HirStmt::Return(Some(expr), _) => !expr_is_movable_read(expr),
        HirStmt::Return(None, _)
        | HirStmt::Break
        | HirStmt::Continue
        | HirStmt::Label(_)
        | HirStmt::Goto(_) => false,
        // Anything with a body is a barrier `find_single_use_target` already
        // refuses to scan past; treat it as clobbering so this stays sound if
        // that ever changes.
        _ => true,
    }
}

/// Whether `name` is one the builder mints for a stack slot.
///
/// The origin alone is not enough by the time presentation runs: a binding
/// pruned by a name-based liveness pass and then put back by
/// `rescue_undeclared_bindings` comes back as `Temp`, losing the one field
/// that said it was a frame slot. `local_2` -- the second half of a six-byte
/// string `main` passes to two callees -- arrives here exactly that way. The
/// prefixes are the same ones `partition.rs` and `slots.rs` already key on.
pub(super) fn name_is_stack_slot(name: &str) -> bool {
    name.starts_with("local_")
        || name.starts_with("stack_")
        || name.starts_with("home_")
        || name.starts_with("arg_out_")
        || name.starts_with("ret_scaffold_")
}

/// Names whose writes are observable memory: file-scope globals, stack-backed
/// locals, and locals whose address is taken anywhere in the function.
///
/// Seed folding and select-join cleanup must not erase a write to one of
/// these or move a read across one: a store is an effect, and a pointer (or
/// callee) can observe it even when the name itself is not read back.
pub(super) fn protected_store_targets(
    func: &HirFunction,
    globals: &HashSet<String>,
) -> HashSet<String> {
    let mut protected = globals.clone();
    for binding in &func.locals {
        if matches!(
            binding.origin,
            Some(
                NirBindingOrigin::StackOffset(_)
                    | NirBindingOrigin::DerivedFromStackOffset(_)
                    | NirBindingOrigin::HomeSlot(_)
                    | NirBindingOrigin::OutgoingArgSlot(_)
            )
        ) || name_is_stack_slot(&binding.name)
        {
            protected.insert(binding.name.clone());
        }
        if let Some(initializer) = &binding.initializer {
            collect_address_taken_in_expr(initializer, &mut protected);
        }
    }
    for binding in &func.params {
        if let Some(initializer) = &binding.initializer {
            collect_address_taken_in_expr(initializer, &mut protected);
        }
    }
    for stmt in &func.body {
        collect_address_taken_in_stmt(stmt, &mut protected);
    }
    protected
}

fn collect_address_taken_in_stmt(stmt: &HirStmt, out: &mut HashSet<String>) {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            collect_address_taken_in_lvalue(lhs, out);
            collect_address_taken_in_expr(rhs, out);
        }
        HirStmt::Expr(e, _) | HirStmt::Return(Some(e), _) | HirStmt::VaStart { va_list: e, .. } => {
            collect_address_taken_in_expr(e, out);
        }
        HirStmt::Return(None, _)
        | HirStmt::Label(_)
        | HirStmt::Goto(_)
        | HirStmt::Break
        | HirStmt::Continue => {}
        HirStmt::Block(body) => {
            for s in body {
                collect_address_taken_in_stmt(s, out);
            }
        }
        HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
            collect_address_taken_in_expr(cond, out);
            for s in body {
                collect_address_taken_in_stmt(s, out);
            }
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_address_taken_in_expr(cond, out);
            for s in then_body {
                collect_address_taken_in_stmt(s, out);
            }
            for s in else_body {
                collect_address_taken_in_stmt(s, out);
            }
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(s) = init {
                collect_address_taken_in_stmt(s, out);
            }
            if let Some(c) = cond {
                collect_address_taken_in_expr(c, out);
            }
            if let Some(s) = update {
                collect_address_taken_in_stmt(s, out);
            }
            for s in body {
                collect_address_taken_in_stmt(s, out);
            }
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            collect_address_taken_in_expr(expr, out);
            for case in cases {
                for s in &case.body {
                    collect_address_taken_in_stmt(s, out);
                }
            }
            for s in default {
                collect_address_taken_in_stmt(s, out);
            }
        }
    }
}

fn collect_address_taken_in_lvalue(lhs: &HirLValue, out: &mut HashSet<String>) {
    match lhs {
        HirLValue::Var(_) => {}
        HirLValue::Deref { ptr, .. } => collect_address_taken_in_expr(ptr, out),
        HirLValue::Index { base, index, .. } => {
            collect_address_taken_in_expr(base, out);
            collect_address_taken_in_expr(index, out);
        }
        HirLValue::FieldAccess { base, .. } => collect_address_taken_in_expr(base, out),
    }
}

fn collect_address_taken_in_expr(expr: &HirExpr, out: &mut HashSet<String>) {
    match expr {
        HirExpr::AddressOfLocal(name) => {
            out.insert(name.clone());
        }
        HirExpr::Var(_) | HirExpr::AddressOfGlobal(_) | HirExpr::Const(_, _) => {}
        HirExpr::Cast { expr, .. } | HirExpr::Unary { expr, .. } => {
            collect_address_taken_in_expr(expr, out);
        }
        HirExpr::Binary { lhs, rhs, .. } => {
            collect_address_taken_in_expr(lhs, out);
            collect_address_taken_in_expr(rhs, out);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_address_taken_in_expr(cond, out);
            collect_address_taken_in_expr(then_expr, out);
            collect_address_taken_in_expr(else_expr, out);
        }
        HirExpr::Call { args, .. } => {
            for arg in args {
                collect_address_taken_in_expr(arg, out);
            }
        }
        HirExpr::Load { ptr, .. }
        | HirExpr::PtrOffset { base: ptr, .. }
        | HirExpr::FieldAccess { base: ptr, .. }
        | HirExpr::AggregateCopy { src: ptr, .. } => collect_address_taken_in_expr(ptr, out),
        HirExpr::Index { base, index, .. } => {
            collect_address_taken_in_expr(base, out);
            collect_address_taken_in_expr(index, out);
        }
    }
}
