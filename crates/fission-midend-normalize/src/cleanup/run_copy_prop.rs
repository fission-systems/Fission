//! Run-scoped copy propagation on the structured body.
//!
//! The pre-structuring `copy_propagation_pass` has to reason about a body whose
//! control flow is still gotos and labels, so it proves safety with a
//! whole-function definition count plus a `TempPreserved` veto. After
//! structuring, control flow is `If`/`While`/`DoWhile`/`For`/`Switch` nodes and
//! a *statement list is a straight-line run*. That makes a much simpler
//! argument available, and it is the one this pass uses:
//!
//! > A copy is carried forward only within one statement list, and the active
//! > set is dropped at anything that can transfer control or clobber state --
//! > a nested construct, a `Label`, a `Goto`, or any statement containing a
//! > `Call`. Nested bodies are walked with their own empty set.
//!
//! Nothing crosses an edge, so no dataflow analysis is needed to justify the
//! substitution. `TempPreserved` gets no veto here for the reason given in
//! `scratch_liveness`: the marker holds a materialisation point for
//! builder-stage consumers that have all run by the time this body exists.
//!
//! Two transforms share that scope:
//!
//! 1. **Alias propagation.** `x = y` where `y` is a variable, constant, or a
//!    cast over those. Later reads of `x` in the same run become `y`, and the
//!    copy is dropped once nothing in the run still reads it.
//! 2. **Single-read expression folding.** A builder temp written once and read
//!    exactly once *in the whole function* can have its defining expression
//!    moved to that one use, which reassembles a split address computation
//!    (`t = i * 4; p = base + t; *p`) into one expression. The read must be
//!    inside the same run and must come after the definition with nothing that
//!    could change the operands in between.
//!
//! Both are bounded and rerun to a fixpoint, because folding exposes new
//! single-read temps that a first pass could not see.
use crate::analysis::defuse::collect_expr_vars;
use crate::cleanup::expr_reads_memory;
use crate::prelude::*;
use crate::{HashMap, HashSet};

use super::scratch_liveness::is_builder_minted_temp;

const MAX_ROUNDS: usize = 8;

/// Collects every local whose address is taken anywhere in `stmts` (including loop conditions).
fn collect_addr_taken_locals(stmts: &[PreHirStmt], out: &mut HashSet<String>) {
    fn walk_expr(expr: &PreHirExpr, out: &mut HashSet<String>) {
        match expr {
            PreHirExpr::AddressOfLocal(name) => {
                out.insert(name.clone());
            }
            PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(..) => {}
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => walk_expr(expr, out),
            PreHirExpr::Binary { lhs, rhs, .. } => {
                walk_expr(lhs, out);
                walk_expr(rhs, out);
            }
            PreHirExpr::Index { base, index, .. } => {
                walk_expr(base, out);
                walk_expr(index, out);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                walk_expr(cond, out);
                walk_expr(then_expr, out);
                walk_expr(else_expr, out);
            }
            PreHirExpr::Call { args, .. } => {
                for a in args {
                    walk_expr(a, out);
                }
            }
        }
    }

    for s in stmts {
        match s {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                match lhs {
                    PreHirLValue::Var(_) => {}
                    PreHirLValue::Deref { ptr, .. } => walk_expr(ptr, out),
                    PreHirLValue::Index { base, index, .. } => {
                        walk_expr(base, out);
                        walk_expr(index, out);
                    }
                    PreHirLValue::FieldAccess { base, .. } => walk_expr(base, out),
                }
                walk_expr(rhs, out);
            }
            PreHirStmt::VaStart { va_list: e, .. }
            | PreHirStmt::Expr(e, _)
            | PreHirStmt::Return(Some(e), _) => walk_expr(e, out),
            PreHirStmt::Block(body) => collect_addr_taken_locals(body, out),
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                walk_expr(cond, out);
                collect_addr_taken_locals(body, out);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                walk_expr(cond, out);
                collect_addr_taken_locals(then_body, out);
                collect_addr_taken_locals(else_body, out);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(i) = init {
                    collect_addr_taken_locals(std::slice::from_ref(i.as_ref()), out);
                }
                if let Some(c) = cond {
                    walk_expr(c, out);
                }
                collect_addr_taken_locals(body, out);
                if let Some(u) = update {
                    collect_addr_taken_locals(std::slice::from_ref(u.as_ref()), out);
                }
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                walk_expr(expr, out);
                for c in cases {
                    collect_addr_taken_locals(&c.body, out);
                }
                collect_addr_taken_locals(default, out);
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

/// Propagate aliases and fold single-read temps within straight-line runs.
pub fn propagate_copies_in_runs(func: &mut PreHirFunction) -> bool {
    let scratch: HashSet<String> = func
        .locals
        .iter()
        .filter(|b| b.is_temp_like() && is_builder_minted_temp(&b.name))
        .map(|b| b.name.clone())
        .collect();
    if scratch.is_empty() {
        return false;
    }
    // A pointer-typed temp carries type information its defining expression
    // does not. `xVar12` declared `uchar *` makes `(ulonglong)xVar12` a
    // pointer-to-integer cast; fold the definition in and the same cast can
    // become redundant-looking and be dropped, leaving `ptr + ptr`. Restrict
    // expression folding to temps whose declared type is not a pointer.
    // Alias propagation is unaffected: it substitutes a variable or constant,
    // not a computed expression. This is the untyped half of the design; the
    // typed variant needs recovered types to prove the destination is scalar.
    let foldable: HashSet<String> = func
        .locals
        .iter()
        .filter(|b| scratch.contains(&b.name) && !matches!(b.ty, NirType::Ptr(_)))
        .map(|b| b.name.clone())
        .collect();

    let mut addr_taken = HashSet::default();
    collect_addr_taken_locals(&func.body, &mut addr_taken);
    let types: HashMap<String, NirType> = func
        .params
        .iter()
        .chain(func.locals.iter())
        .map(|b| (b.name.clone(), b.ty.clone()))
        .collect();

    let mut any = false;
    for _ in 0..MAX_ROUNDS {
        let reads = count_reads(&func.body);
        let mut changed = false;
        run(
            &mut func.body,
            &scratch,
            &foldable,
            &addr_taken,
            &reads,
            &types,
            &mut changed,
        );
        if !changed {
            break;
        }
        any = true;
    }
    if any {
        // A binding goes only when nothing names it any more. A write with no
        // reader -- `xVar18 = f();`, kept because the call is not this pass's
        // to delete -- still needs its declaration.
        let uses = crate::analysis::defuse::DefUseMap::build(&func.body);
        func.locals.retain(|b| {
            !scratch.contains(&b.name)
                || addr_taken.contains(&b.name)
                || uses.use_count.contains_key(&b.name)
                || uses.def_count.contains_key(&b.name)
        });
    }
    any
}

/// Whole-function rvalue read counts. A fold needs the *global* count: a temp
/// read once in this run may also be read after the loop that contains it.
fn count_reads(stmts: &[PreHirStmt]) -> HashMap<String, usize> {
    let mut out = HashMap::default();
    fn expr(e: &PreHirExpr, out: &mut HashMap<String, usize>) {
        count_occurrences(e, out);
    }
    fn walk(stmts: &[PreHirStmt], out: &mut HashMap<String, usize>) {
        for s in stmts {
            match s {
                PreHirStmt::Assign { lhs, rhs, .. } => {
                    match lhs {
                        PreHirLValue::Var(_) => {}
                        PreHirLValue::Deref { ptr, .. } => expr(ptr, out),
                        PreHirLValue::Index { base, index, .. } => {
                            expr(base, out);
                            expr(index, out);
                        }
                        PreHirLValue::FieldAccess { base, .. } => expr(base, out),
                    }
                    expr(rhs, out);
                }
                PreHirStmt::Expr(e, _) | PreHirStmt::Return(Some(e), _) => expr(e, out),
                PreHirStmt::VaStart { va_list, .. } => expr(va_list, out),
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    expr(cond, out);
                    walk(then_body, out);
                    walk(else_body, out);
                }
                PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                    expr(cond, out);
                    walk(body, out);
                }
                PreHirStmt::For {
                    init,
                    cond,
                    update,
                    body,
                    ..
                } => {
                    for h in [init, update].into_iter().flatten() {
                        walk(std::slice::from_ref(h), out);
                    }
                    if let Some(c) = cond {
                        expr(c, out);
                    }
                    walk(body, out);
                }
                PreHirStmt::Switch {
                    expr: d,
                    cases,
                    default,
                    ..
                } => {
                    expr(d, out);
                    for c in cases {
                        walk(&c.body, out);
                    }
                    walk(default, out);
                }
                PreHirStmt::Block(body) => walk(body, out),
                PreHirStmt::Return(None, _)
                | PreHirStmt::Label(_)
                | PreHirStmt::Goto(_)
                | PreHirStmt::Break
                | PreHirStmt::Continue => {}
            }
        }
    }
    walk(stmts, &mut out);
    out
}

/// Read counts contributed by one statement, used to decide whether a value is
/// observed before it is overwritten.
fn walk_one(s: &PreHirStmt, out: &mut HashMap<String, usize>) {
    match s {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                PreHirLValue::Var(_) => {}
                PreHirLValue::Deref { ptr, .. } => count_occurrences(ptr, out),
                PreHirLValue::Index { base, index, .. } => {
                    count_occurrences(base, out);
                    count_occurrences(index, out);
                }
                PreHirLValue::FieldAccess { base, .. } => count_occurrences(base, out),
            }
            count_occurrences(rhs, out);
        }
        PreHirStmt::Expr(e, _) | PreHirStmt::Return(Some(e), _) => count_occurrences(e, out),
        PreHirStmt::VaStart { va_list, .. } => count_occurrences(va_list, out),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            count_occurrences(cond, out);
            for stmt in then_body.iter() {
                walk_one(stmt, out);
            }
            for stmt in else_body.iter() {
                walk_one(stmt, out);
            }
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            count_occurrences(cond, out);
            for stmt in body.iter() {
                walk_one(stmt, out);
            }
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            for h in [init, update].into_iter().flatten() {
                walk_one(h, out);
            }
            if let Some(c) = cond {
                count_occurrences(c, out);
            }
            for stmt in body.iter() {
                walk_one(stmt, out);
            }
        }
        PreHirStmt::Switch {
            expr: d,
            cases,
            default,
            ..
        } => {
            count_occurrences(d, out);
            for c in cases {
                for stmt in c.body.iter() {
                    walk_one(stmt, out);
                }
            }
            for stmt in default.iter() {
                walk_one(stmt, out);
            }
        }
        PreHirStmt::Block(body) => {
            for stmt in body.iter() {
                walk_one(stmt, out);
            }
        }
        PreHirStmt::Return(None, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

fn count_occurrences(e: &PreHirExpr, out: &mut HashMap<String, usize>) {
    match e {
        PreHirExpr::Var(n) | PreHirExpr::AddressOfLocal(n) => {
            if let Some(cnt) = out.get_mut(n.as_str()) {
                *cnt += 1;
            } else {
                out.insert(n.clone(), 1);
            }
        }
        PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(..) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => count_occurrences(expr, out),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            count_occurrences(lhs, out);
            count_occurrences(rhs, out);
        }
        PreHirExpr::Index { base, index, .. } => {
            count_occurrences(base, out);
            count_occurrences(index, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            count_occurrences(cond, out);
            count_occurrences(then_expr, out);
            count_occurrences(else_expr, out);
        }
        PreHirExpr::Call { args, .. } => {
            for a in args {
                count_occurrences(a, out);
            }
        }
        PreHirExpr::AggregateCopy { src, .. } => count_occurrences(src, out),
    }
}

/// Is this expression safe to carry forward as an alias?
fn is_pure_copyable(e: &PreHirExpr) -> bool {
    match e {
        PreHirExpr::Var(_)
        | PreHirExpr::Const(..)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => true,
        PreHirExpr::Cast { expr, .. } => is_pure_copyable(expr),
        _ => false,
    }
}

fn expr_has_call(e: &PreHirExpr) -> bool {
    match e {
        PreHirExpr::Call { .. } => true,
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(..) => false,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => expr_has_call(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_has_call(lhs) || expr_has_call(rhs),
        PreHirExpr::Index { base, index, .. } => expr_has_call(base) || expr_has_call(index),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => expr_has_call(cond) || expr_has_call(then_expr) || expr_has_call(else_expr),
        PreHirExpr::AggregateCopy { src, .. } => expr_has_call(src),
    }
}

fn lvalue_has_call(lhs: &PreHirLValue) -> bool {
    match lhs {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, .. } => expr_has_call(ptr),
        PreHirLValue::Index { base, index, .. } => expr_has_call(base) || expr_has_call(index),
        PreHirLValue::FieldAccess { base, .. } => expr_has_call(base),
    }
}

fn stmt_has_call(s: &PreHirStmt) -> bool {
    match s {
        PreHirStmt::Assign { lhs, rhs, .. } => lvalue_has_call(lhs) || expr_has_call(rhs),
        PreHirStmt::Expr(e, _) | PreHirStmt::Return(Some(e), _) => expr_has_call(e),
        PreHirStmt::VaStart { .. } => true,
        _ => false,
    }
}

fn expr_root_var(e: &PreHirExpr) -> Option<&str> {
    let mut cur = e;
    loop {
        match cur {
            PreHirExpr::Var(n) => return Some(n.as_str()),
            PreHirExpr::FieldAccess { base, .. }
            | PreHirExpr::Index { base, .. }
            | PreHirExpr::Cast { expr: base, .. } => cur = base,
            _ => return None,
        }
    }
}

fn lvalue_base_var(lhs: &PreHirLValue) -> Option<&str> {
    match lhs {
        PreHirLValue::Var(_) | PreHirLValue::Deref { .. } => None,
        PreHirLValue::FieldAccess { base, .. } | PreHirLValue::Index { base, .. } => {
            expr_root_var(base)
        }
    }
}

fn stmt_writes_memory(s: &PreHirStmt) -> bool {
    match s {
        PreHirStmt::Assign { lhs, .. } => !matches!(lhs, PreHirLValue::Var(_)),
        PreHirStmt::VaStart { .. } => true,
        _ => false,
    }
}

/// Aliases `dst = src` between integer variables of different widths: maps
/// `dst` to the type of the conversion the assignment performed implicitly
/// (see `copy_conversion_view`), so a cast applied to `dst` can keep saying
/// so after `src` replaces it.
type ZextViews = HashMap<String, NirType>;

fn subst_expr(
    e: &mut PreHirExpr,
    map: &HashMap<String, PreHirExpr>,
    views: &ZextViews,
    changed: &mut bool,
) {
    if let PreHirExpr::Var(n) = e {
        if let Some(rep) = map.get(n) {
            *e = rep.clone();
            *changed = true;
            return;
        }
    }
    // `(T)dst` where `dst = src` converts between integer widths: the
    // assignment extended (by `src`'s signedness) or truncated (to `dst`'s
    // type). Substituting the bare `src` leaves `(T)src`, and in this IR a
    // widening cast's destination signedness names the extension, so the late
    // extension canonicalizer would re-read the cast by `T` instead
    // (`(int)(short)param_1` for a zero-extended `ushort`). Keep the
    // conversion explicit.
    if let PreHirExpr::Cast { ty, expr: inner } = e
        && let PreHirExpr::Var(n) = inner.as_ref()
        && let Some(rep) = map.get(n)
        && let Some(view) = views.get(n)
    {
        let converted = PreHirExpr::Cast {
            ty: view.clone(),
            expr: Box::new(rep.clone()),
        };
        // `(T)(T)src` is `(T)src`.
        if ty == view {
            *e = converted;
        } else {
            **inner = converted;
        }
        *changed = true;
        return;
    }
    match e {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(..) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => subst_expr(expr, map, views, changed),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            subst_expr(lhs, map, views, changed);
            subst_expr(rhs, map, views, changed);
        }
        PreHirExpr::Index { base, index, .. } => {
            subst_expr(base, map, views, changed);
            subst_expr(index, map, views, changed);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            subst_expr(cond, map, views, changed);
            subst_expr(then_expr, map, views, changed);
            subst_expr(else_expr, map, views, changed);
        }
        PreHirExpr::Call { args, .. } => {
            for a in args {
                subst_expr(a, map, views, changed);
            }
        }
        PreHirExpr::AggregateCopy { src, .. } => subst_expr(src, map, views, changed),
    }
}

fn subst_stmt(
    s: &mut PreHirStmt,
    map: &HashMap<String, PreHirExpr>,
    views: &ZextViews,
    changed: &mut bool,
) {
    match s {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                PreHirLValue::Var(_) => {}
                PreHirLValue::Deref { ptr, .. } => subst_expr(ptr, map, views, changed),
                PreHirLValue::Index { base, index, .. } => {
                    subst_expr(base, map, views, changed);
                    subst_expr(index, map, views, changed);
                }
                PreHirLValue::FieldAccess { base, .. } => subst_expr(base, map, views, changed),
            }
            subst_expr(rhs, map, views, changed);
        }
        PreHirStmt::Expr(e, _) | PreHirStmt::Return(Some(e), _) => {
            subst_expr(e, map, views, changed)
        }
        PreHirStmt::VaStart { va_list, .. } => subst_expr(va_list, map, views, changed),
        _ => {}
    }
}

/// Names written by a statement, at any depth.
fn writes_of(s: &PreHirStmt, out: &mut HashSet<String>) {
    match s {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(n),
            ..
        } => {
            out.insert(n.clone());
        }
        // A store to a global is spelled `*&g = v` while its reads are `g`:
        // it writes `g` all the same. Missing it carried `x = g` across the
        // store, so `x = g; *&g = x + 1; buf[x] = c` printed `buf[g]`.
        PreHirStmt::Assign { lhs, .. } => {
            if let PreHirLValue::Deref { ptr, .. } = lhs {
                let mut target = ptr.as_ref();
                while let PreHirExpr::Cast { expr, .. } = target {
                    target = expr;
                }
                if let PreHirExpr::AddressOfGlobal(n) = target {
                    out.insert(n.clone());
                }
            } else if let Some(base) = lvalue_base_var(lhs) {
                out.insert(base.to_string());
            }
        }
        PreHirStmt::VaStart { va_list, .. } => {
            if let Some(n) = expr_root_var(va_list) {
                out.insert(n.to_string());
            } else if let PreHirExpr::AddressOfLocal(n) = va_list {
                out.insert(n.clone());
            }
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for b in [then_body, else_body] {
                for s in b.iter() {
                    writes_of(s, out);
                }
            }
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => {
            for s in body.iter() {
                writes_of(s, out);
            }
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            for h in [init, update].into_iter().flatten() {
                writes_of(h, out);
            }
            for s in body.iter() {
                writes_of(s, out);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for c in cases.iter() {
                for s in c.body.iter() {
                    writes_of(s, out);
                }
            }
            for s in default.iter() {
                writes_of(s, out);
            }
        }
        _ => {}
    }
}

/// For `dst = src` between integer variables of different widths: the type of
/// the conversion the assignment performs, spelled as a cast over `src`.
/// Widening extends by the *source's* signedness (C converts by the source
/// type), narrowing truncates to `dst`'s own type. `None` for same-width
/// copies, non-integer types and non-variable sources, which need no view.
fn copy_conversion_view(
    dst: &str,
    rhs: &PreHirExpr,
    types: &HashMap<String, NirType>,
) -> Option<NirType> {
    let PreHirExpr::Var(src) = rhs else {
        return None;
    };
    let (
        NirType::Int {
            bits: dst_bits,
            signed: dst_signed,
        },
        NirType::Int {
            bits: src_bits,
            signed: src_signed,
        },
    ) = (types.get(dst)?, types.get(src.as_str())?)
    else {
        return None;
    };
    match src_bits.cmp(dst_bits) {
        std::cmp::Ordering::Less => Some(NirType::Int {
            bits: *dst_bits,
            signed: *src_signed,
        }),
        std::cmp::Ordering::Greater => Some(NirType::Int {
            bits: *dst_bits,
            signed: *dst_signed,
        }),
        std::cmp::Ordering::Equal => None,
    }
}

fn run(
    stmts: &mut Vec<PreHirStmt>,
    scratch: &HashSet<String>,
    foldable: &HashSet<String>,
    addr_taken: &HashSet<String>,
    reads: &HashMap<String, usize>,
    types: &HashMap<String, NirType>,
    changed: &mut bool,
) {
    // Recurse first so inner runs are simplified before this one substitutes.
    for s in stmts.iter_mut() {
        match s {
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                run(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    scratch,
                    foldable,
                    addr_taken,
                    reads,
                    types,
                    changed,
                );
                run(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    scratch,
                    foldable,
                    addr_taken,
                    reads,
                    types,
                    changed,
                );
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                run(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    scratch,
                    foldable,
                    addr_taken,
                    reads,
                    types,
                    changed,
                );
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for c in cases.iter_mut() {
                    run(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut c.body),
                        scratch,
                        foldable,
                        addr_taken,
                        reads,
                        types,
                        changed,
                    );
                }
                run(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    scratch,
                    foldable,
                    addr_taken,
                    reads,
                    types,
                    changed,
                );
            }
            _ => {}
        }
    }

    // What this run reads before it is rewritten, so a later comparison against
    // the whole-function count can tell "nobody reads it" from "somebody
    // outside this list reads it".
    let run_reads = count_reads(stmts);

    let mut map: HashMap<String, PreHirExpr> = HashMap::default();
    let mut folded: HashSet<String> = HashSet::default();
    let mut views: ZextViews = HashMap::default();

    for i in 0..stmts.len() {
        // Clear the active set at anything that can transfer control or clobber
        // state. Nothing is carried across such a boundary.
        let boundary = matches!(
            stmts[i],
            PreHirStmt::Label(_)
                | PreHirStmt::Goto(_)
                | PreHirStmt::Break
                | PreHirStmt::Continue
                | PreHirStmt::If { .. }
                | PreHirStmt::While { .. }
                | PreHirStmt::DoWhile { .. }
                | PreHirStmt::For { .. }
                | PreHirStmt::Switch { .. }
                | PreHirStmt::Block(_)
        ) || stmt_has_call(&stmts[i]);

        if boundary {
            // The statement still gets whatever is already known substituted
            // into the expressions it evaluates, then the set is dropped.
            subst_stmt(&mut stmts[i], &map, &views, changed);
            map.clear();
            views.clear();
            continue;
        }

        subst_stmt(&mut stmts[i], &map, &views, changed);

        // Anything this statement writes invalidates a carried copy that names
        // it, on either side.
        let mut written = HashSet::default();
        writes_of(&stmts[i], &mut written);
        let writes_mem = stmt_writes_memory(&stmts[i]);
        if !written.is_empty() || writes_mem {
            map.retain(|dst, src| {
                if written.contains(dst) {
                    return false;
                }
                let mut names = HashSet::default();
                collect_expr_vars(src, &mut names);
                if !names.is_disjoint(&written) {
                    return false;
                }
                if writes_mem {
                    if expr_reads_memory(src)
                        || addr_taken.contains(dst)
                        || !names.is_disjoint(addr_taken)
                    {
                        return false;
                    }
                }
                true
            });
        }

        // Record a new copy.
        if let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(dst),
            rhs,
            ..
        } = &stmts[i]
        {
            let mut src_names = HashSet::default();
            collect_expr_vars(rhs, &mut src_names);
            if src_names.contains(dst) {
                continue; // self-referential
            }
            views.remove(dst);
            if is_pure_copyable(rhs) {
                if let Some(view) = copy_conversion_view(dst, rhs, types) {
                    views.insert(dst.clone(), view);
                }
                map.insert(dst.clone(), rhs.clone());
            } else if foldable.contains(dst) && reads.get(dst).copied().unwrap_or(0) == 1 {
                // Single-read expression folding: the one consumer must be in
                // this same run, which the substitution below enforces because
                // the map is dropped at every boundary.
                map.insert(dst.clone(), rhs.clone());
                folded.insert(dst.clone());
            }
        }
    }

    // Copy propagation exposes dead stores: once the reload it fed was folded
    // away, `x = A; x = B;` writes A into a slot nothing observes before B
    // overwrites it. Drop the first write, within this run only, and never
    // when its right-hand side calls.
    let mut drop_idx: Vec<usize> = Vec::new();
    for i in 0..stmts.len() {
        let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(dst),
            rhs,
            ..
        } = &stmts[i]
        else {
            continue;
        };
        if !scratch.contains(dst) || addr_taken.contains(dst) || expr_has_call(rhs) {
            continue;
        }
        // A `for` header reads names defined in its body -- `for (; ; p = t)`
        // over a body that computes `t`. Those reads are not in this statement
        // list, so a run-local count says zero and the definition looks dead.
        // Anything read more than this run can see is off limits.
        if reads.get(dst).copied().unwrap_or(0) > run_reads.get(dst).copied().unwrap_or(0) {
            continue;
        }
        for j in i + 1..stmts.len() {
            // Any boundary ends the window: control may not reach the
            // overwrite, so the first write is not provably dead.
            let ends = matches!(
                stmts[j],
                PreHirStmt::Label(_)
                    | PreHirStmt::Goto(_)
                    | PreHirStmt::Break
                    | PreHirStmt::Continue
                    | PreHirStmt::If { .. }
                    | PreHirStmt::While { .. }
                    | PreHirStmt::DoWhile { .. }
                    | PreHirStmt::For { .. }
                    | PreHirStmt::Switch { .. }
                    | PreHirStmt::Block(_)
            );
            let mut reads_here = HashMap::default();
            walk_one(&stmts[j], &mut reads_here);
            if reads_here.contains_key(dst) {
                break; // observed before any overwrite
            }
            if ends {
                break;
            }
            if matches!(&stmts[j], PreHirStmt::Assign { lhs: PreHirLValue::Var(d2), .. } if d2 == dst)
            {
                drop_idx.push(i);
                break;
            }
        }
    }
    if !drop_idx.is_empty() {
        let mut i = 0usize;
        stmts.retain(|_| {
            let keep = !drop_idx.contains(&i);
            i += 1;
            keep
        });
        *changed = true;
    }

    // A copy whose destination no longer has any reader in this run is dead.
    // Recount over the (already substituted) run rather than trusting the
    // pre-pass count.
    let after = count_reads(stmts);
    let before = stmts.len();
    stmts.retain(|s| match s {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(dst),
            rhs,
            ..
        } => {
            // `after` only sees this statement list. A name this run never
            // reads may still be read by an enclosing `for` header, so the
            // whole-function count has to agree that it is dead.
            !(scratch.contains(dst)
                && !addr_taken.contains(dst)
                && after.get(dst).copied().unwrap_or(0) == 0
                && reads.get(dst).copied().unwrap_or(0) <= run_reads.get(dst).copied().unwrap_or(0)
                && !expr_has_call(rhs))
        }
        _ => true,
    });
    if stmts.len() != before {
        *changed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_midend_core::{NirBindingOrigin, NirType};
    use fission_midend_prehir::PreHirBinding;
    use std::rc::Rc;

    fn ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }
    fn temp(n: &str) -> PreHirBinding {
        PreHirBinding {
            name: n.into(),
            ty: ty(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }
    }
    fn local(n: &str) -> PreHirBinding {
        PreHirBinding {
            name: n.into(),
            ty: ty(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }
    }
    fn set(d: &str, r: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(d.into()),
            rhs: r,
        }
    }
    fn var(n: &str) -> PreHirExpr {
        PreHirExpr::Var(n.into())
    }
    fn k(v: i64) -> PreHirExpr {
        PreHirExpr::Const(v, ty())
    }
    fn add(a: PreHirExpr, b: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(a),
            rhs: Box::new(b),
            ty: ty(),
        }
    }
    fn func(l: Vec<PreHirBinding>, b: Vec<PreHirStmt>) -> PreHirFunction {
        PreHirFunction {
            name: "t".into(),
            int_param_offsets: Vec::new(),
            locals: l,
            body: b,
            ..Default::default()
        }
    }
    fn render(f: &PreHirFunction) -> String {
        format!("{:?}", f.body)
    }

    /// `xVar1 = local_4; local_8 = xVar1;` -- the alias folds and the copy goes.
    #[test]
    fn folds_a_pure_alias_within_one_run() {
        let mut f = func(
            vec![temp("xVar1"), local("local_4"), local("local_8")],
            vec![set("xVar1", var("local_4")), set("local_8", var("xVar1"))],
        );
        assert!(propagate_copies_in_runs(&mut f));
        assert_eq!(f.body.len(), 1, "{}", render(&f));
        assert!(render(&f).contains("local_4"));
    }

    fn int_ty(bits: u32, signed: bool) -> NirType {
        NirType::Int { bits, signed }
    }

    /// `xVar1 = narrow; out = (int)xVar1 >> 8` where `narrow` is a `ushort`:
    /// `xVar1 = narrow` zero-extends, so after the alias folds the cast must
    /// still say so. A bare `(int)narrow` reads as a sign extension and the
    /// late extension canonicalizer turns it into `(int)(short)narrow`,
    /// which `Sar` then shifts sign bits into.
    /// Run `xVar1 = narrow; out = <outer>(xVar1)`, the alias fold, then the
    /// late extension canonicalizer; return the surviving statement.
    fn alias_then_canonicalize(dst: NirType, src: NirType, outer: NirType, shift: bool) -> String {
        let mut xvar = temp("xVar1");
        xvar.ty = dst;
        let mut narrow = local("narrow");
        narrow.ty = src;
        let mut out = local("out");
        out.ty = outer.clone();
        let cast = PreHirExpr::Cast {
            ty: outer.clone(),
            expr: Box::new(var("xVar1")),
        };
        let rhs = if shift {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Sar,
                lhs: Box::new(cast),
                rhs: Box::new(PreHirExpr::Const(8, int_ty(32, true))),
                ty: outer,
            }
        } else {
            cast
        };
        let mut f = func(
            vec![xvar, narrow, out],
            vec![set("xVar1", var("narrow")), set("out", rhs)],
        );
        assert!(propagate_copies_in_runs(&mut f));
        crate::cleanup::canonicalize_extension_binding_casts_over_variables(&mut f);
        assert_eq!(f.body.len(), 1, "{}", render(&f));
        render(&f)
    }

    fn cast_of_narrow(bits: u32, signed: bool) -> String {
        format!("Cast {{ ty: Int {{ bits: {bits}, signed: {signed} }}, expr: Var(\"narrow\") }}")
    }

    /// `xVar1:int = narrow:ushort; (int)xVar1 >> 8`: the assignment
    /// zero-extends, so the cast must not become `(int)(short)narrow`.
    #[test]
    fn zero_extending_alias_keeps_its_extension_under_a_signed_cast() {
        let r =
            alias_then_canonicalize(int_ty(32, true), int_ty(16, false), int_ty(32, true), true);
        assert!(r.contains(&cast_of_narrow(32, false)), "{r}");
        assert!(!r.contains("bits: 16, signed: true"), "{r}");
    }

    /// Negative control: `xVar1:int = narrow:short` sign-extends, and that
    /// stays a sign extension.
    #[test]
    fn sign_extending_alias_stays_a_sign_extension_under_sar() {
        let r = alias_then_canonicalize(int_ty(32, true), int_ty(16, true), int_ty(32, true), true);
        assert!(r.contains(&cast_of_narrow(32, true)), "{r}");
        assert!(!r.contains("signed: false"), "{r}");
    }

    /// `xVar1:int = narrow:short; (uint)xVar1`: sign-extended to 32 bits, then
    /// reinterpreted. Must not become `(uint)(ushort)narrow`.
    #[test]
    fn sign_extending_alias_under_an_unsigned_cast_is_not_zero_extended() {
        let r =
            alias_then_canonicalize(int_ty(32, true), int_ty(16, true), int_ty(32, false), false);
        assert!(r.contains(&cast_of_narrow(32, true)), "{r}");
        assert!(!r.contains("bits: 16, signed: false"), "{r}");
    }

    /// `xVar1:int = narrow:short; (ulong)xVar1` keeps bits 16..31 of a
    /// negative value: the 32-bit sign extension survives under the widening.
    #[test]
    fn sign_extending_alias_under_a_wider_cast_keeps_the_32_bit_value() {
        let r =
            alias_then_canonicalize(int_ty(32, true), int_ty(16, true), int_ty(64, false), false);
        assert!(r.contains(&cast_of_narrow(32, true)), "{r}");
        assert!(!r.contains("bits: 16, signed: false"), "{r}");
    }

    /// Narrowing alias `xVar1:schar = narrow:ushort; (int)xVar1`: the 8-bit
    /// truncation is part of the value and must stay.
    #[test]
    fn narrowing_alias_keeps_its_truncation_under_a_cast() {
        let r =
            alias_then_canonicalize(int_ty(8, true), int_ty(16, false), int_ty(32, true), false);
        assert!(r.contains(&cast_of_narrow(8, true)), "{r}");
        assert!(!r.contains("bits: 16, signed: true"), "{r}");
    }

    /// The outer cast already is the conversion: no `(uint)(uint)narrow`.
    #[test]
    fn a_cast_equal_to_the_conversion_gets_no_second_layer() {
        let r = alias_then_canonicalize(
            int_ty(32, true),
            int_ty(16, false),
            int_ty(32, false),
            false,
        );
        assert_eq!(r.matches("Cast").count(), 1, "{r}");
        assert!(r.contains(&cast_of_narrow(32, false)), "{r}");
    }

    /// Same-width and non-cast uses get no view: the bare source replaces the
    /// alias exactly as before.
    #[test]
    fn same_width_and_non_cast_uses_are_plain_substitution() {
        let mut xvar = temp("xVar1");
        xvar.ty = int_ty(32, true);
        let mut narrow = local("narrow");
        narrow.ty = int_ty(32, false);
        let mut out = local("out");
        out.ty = int_ty(32, true);
        let mut f = func(
            vec![xvar, narrow, out],
            vec![
                set("xVar1", var("narrow")),
                set("out", add(var("xVar1"), k(1))),
            ],
        );
        assert!(propagate_copies_in_runs(&mut f));
        assert!(!render(&f).contains("Cast"), "{}", render(&f));
    }

    /// The split address computation Glaurung's module doc names:
    /// `t = i + 4; p = base + t` becomes one expression.
    #[test]
    fn folds_a_single_read_expression_into_its_one_consumer() {
        let mut f = func(
            vec![temp("xVar1"), local("local_4"), local("local_8")],
            vec![
                set("xVar1", add(var("local_4"), k(4))),
                set("local_8", add(var("local_8"), var("xVar1"))),
            ],
        );
        assert!(propagate_copies_in_runs(&mut f));
        assert_eq!(f.body.len(), 1, "{}", render(&f));
    }

    /// `xVar1 = local_4; local_8 = xVar1; xVar2 = f();` -- the alias folds and
    /// `xVar1` goes; `xVar2` is never read but its write stays, and so must its
    /// declaration, or the body assigns an undeclared name.
    #[test]
    fn a_written_but_unread_temp_keeps_its_declaration() {
        let call = PreHirExpr::Call {
            origin: None,
            target: "f".into(),
            args: vec![],
            ty: ty(),
        };
        let mut f = func(
            vec![
                temp("xVar1"),
                temp("xVar2"),
                local("local_4"),
                local("local_8"),
            ],
            vec![
                set("xVar1", var("local_4")),
                set("local_8", var("xVar1")),
                set("xVar2", call),
            ],
        );
        assert!(propagate_copies_in_runs(&mut f));
        assert!(render(&f).contains("xVar2"), "{}", render(&f));
        let names: Vec<_> = f.locals.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(names, vec!["xVar2", "local_4", "local_8"]);
    }

    /// A temp read twice is not single-read and must keep its own statement.
    #[test]
    fn keeps_an_expression_temp_that_is_read_twice() {
        let mut f = func(
            vec![temp("xVar1"), local("local_8")],
            vec![
                set("xVar1", add(var("local_8"), k(1))),
                set("local_8", add(var("xVar1"), var("xVar1"))),
            ],
        );
        assert!(!propagate_copies_in_runs(&mut f));
        assert_eq!(f.body.len(), 2, "{}", render(&f));
    }

    /// A Label ends the run: nothing may be carried past a jump target.
    #[test]
    fn does_not_carry_a_copy_across_a_label() {
        let mut f = func(
            vec![temp("xVar1"), local("local_4"), local("local_8")],
            vec![
                set("xVar1", var("local_4")),
                PreHirStmt::Label("L1".into()),
                set("local_8", var("xVar1")),
            ],
        );
        propagate_copies_in_runs(&mut f);
        assert!(
            render(&f).contains("xVar1"),
            "alias must survive the label: {}",
            render(&f)
        );
    }

    /// A Goto ends the run for the same reason.
    #[test]
    fn does_not_carry_a_copy_across_a_goto() {
        let mut f = func(
            vec![temp("xVar1"), local("local_4"), local("local_8")],
            vec![
                set("xVar1", var("local_4")),
                PreHirStmt::Goto("L1".into()),
                set("local_8", var("xVar1")),
            ],
        );
        propagate_copies_in_runs(&mut f);
        assert!(render(&f).contains("xVar1"), "{}", render(&f));
    }

    /// A call can clobber caller-saved state, so the set is dropped there.
    #[test]
    fn does_not_carry_a_copy_across_a_call() {
        let mut f = func(
            vec![temp("xVar1"), local("local_4"), local("local_8")],
            vec![
                set("xVar1", var("local_4")),
                PreHirStmt::Expr(
                    PreHirExpr::Call {
                        origin: None,
                        target: "f".into(),
                        args: vec![],
                        ty: ty(),
                    },
                    Default::default(),
                ),
                set("local_8", var("xVar1")),
            ],
        );
        propagate_copies_in_runs(&mut f);
        assert!(render(&f).contains("xVar1"), "{}", render(&f));
    }

    /// A copy must not be carried into a loop body: the source may be updated
    /// by the body and is therefore not invariant on later iterations.
    #[test]
    fn does_not_carry_a_copy_into_a_loop_body() {
        let mut f = func(
            vec![temp("xVar1"), local("local_4"), local("local_8")],
            vec![
                set("xVar1", var("local_4")),
                PreHirStmt::While {
                    origin: Default::default(),
                    cond: var("local_4"),
                    body: Rc::new(vec![set("local_8", var("xVar1"))]),
                },
            ],
        );
        propagate_copies_in_runs(&mut f);
        assert!(render(&f).contains("xVar1"), "{}", render(&f));
    }

    /// A store to a global is spelled `*&g = v`. It rewrites `g` as surely
    /// as `g = v` does: `x = g; *&g = x + 1; out = x` keeps `x`, the value
    /// before the store (gzip `send_bits`' `outbuf[outcnt++]`).
    #[test]
    fn a_store_to_a_global_invalidates_a_copy_of_it() {
        let store_g = |rhs| PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::AddressOfGlobal("g".into())),
                ty: ty(),
            },
            rhs,
        };
        let body =
            |write: PreHirStmt| vec![set("xVar1", var("g")), write, set("local_8", var("xVar1"))];
        let mut f = func(
            vec![temp("xVar1"), local("g"), local("local_8")],
            body(store_g(add(var("xVar1"), k(1)))),
        );
        propagate_copies_in_runs(&mut f);
        assert!(
            render(&f).contains(r#"lhs: Var("local_8"), rhs: Var("xVar1")"#),
            "{}",
            render(&f)
        );
        // Control: a store elsewhere leaves the copy free to fold.
        let mut elsewhere = func(
            vec![temp("xVar1"), local("g"), local("local_8")],
            body(PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::AddressOfGlobal("h".into())),
                    ty: ty(),
                },
                rhs: k(1),
            }),
        );
        propagate_copies_in_runs(&mut elsewhere);
        assert!(
            render(&elsewhere).contains(r#"lhs: Var("local_8"), rhs: Var("g")"#),
            "{}",
            render(&elsewhere)
        );
    }

    /// Rewriting the source invalidates the carried copy.
    #[test]
    fn invalidates_a_copy_when_its_source_is_rewritten() {
        let mut f = func(
            vec![temp("xVar1"), local("local_4"), local("local_8")],
            vec![
                set("xVar1", var("local_4")),
                set("local_4", k(99)),
                set("local_8", var("xVar1")),
            ],
        );
        propagate_copies_in_runs(&mut f);
        let out = render(&f);
        assert!(
            out.contains("xVar1"),
            "must not substitute the new local_4: {out}"
        );
    }

    /// A `for` header reads names its body defines. The body is a separate
    /// statement list, so a run-local read count sees zero for such a name and
    /// would retire the definition out from under the loop -- which is what
    /// happened to `list_sum` at clang -O0, where `for (; ; p = xVar26)` lost
    /// both statements that computed `xVar26`.
    #[test]
    fn keeps_a_definition_that_only_the_enclosing_for_header_reads() {
        let mut f = func(
            vec![temp("xVar26"), local("local_18")],
            vec![PreHirStmt::For {
                origin: Default::default(),
                init: Some(Box::new(set("local_18", k(1)))),
                cond: Some(var("local_18")),
                update: Some(Box::new(set("local_18", var("xVar26")))),
                body: Rc::new(vec![set("xVar26", add(var("local_18"), k(8)))]),
            }],
        );
        propagate_copies_in_runs(&mut f);
        let out = render(&f);
        assert!(
            out.contains("xVar26"),
            "the body's definition of xVar26 must survive: {out}"
        );
        let PreHirStmt::For { body, .. } = &f.body[0] else {
            panic!("expected For");
        };
        assert!(
            !body.is_empty(),
            "loop body must still define the update's source: {out}"
        );
    }

    /// A global symbol registered as `Temp` is not builder-minted, so it is
    /// never treated as a foldable scratch value.
    #[test]
    fn never_folds_a_resolved_global_symbol() {
        let mut f = func(
            vec![temp("result_sink"), local("local_4")],
            vec![
                set("result_sink", var("local_4")),
                PreHirStmt::Return(Some(var("local_4")), Default::default()),
            ],
        );
        assert!(!propagate_copies_in_runs(&mut f));
        assert!(render(&f).contains("result_sink"), "{}", render(&f));
    }

    #[test]
    fn does_not_fold_memory_load_across_store() {
        let mut f = func(
            vec![temp("xVar1"), local("p"), local("q")],
            vec![
                set(
                    "xVar1",
                    PreHirExpr::Load {
                        ptr: Box::new(var("p")),
                        ty: ty(),
                    },
                ),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(var("p")),
                        ty: ty(),
                    },
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(var("q")),
                        ty: ty(),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(var("q")),
                        ty: ty(),
                    },
                    rhs: var("xVar1"),
                },
            ],
        );
        assert!(!propagate_copies_in_runs(&mut f));
        assert!(
            matches!(
                f.body.last(),
                Some(PreHirStmt::Assign {
                    rhs: PreHirExpr::Var(n),
                    ..
                }) if n == "xVar1"
            ),
            "memory load must not fold past intervening store: {}",
            render(&f)
        );
    }

    #[test]
    fn treats_call_in_assign_lhs_as_boundary() {
        let mut f = func(
            vec![temp("xVar1"), local("x"), local("y")],
            vec![
                set("xVar1", var("x")),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(PreHirExpr::Call {
                            origin: None,
                            target: "pick".into(),
                            args: vec![PreHirExpr::AddressOfLocal("x".into())],
                            ty: NirType::Ptr(Box::new(ty())),
                        }),
                        ty: ty(),
                    },
                    rhs: k(1),
                },
                set("y", var("xVar1")),
            ],
        );
        propagate_copies_in_runs(&mut f);
        assert!(
            matches!(
                f.body.last(),
                Some(PreHirStmt::Assign {
                    rhs: PreHirExpr::Var(n),
                    ..
                }) if n == "xVar1"
            ),
            "call in lhs must clear active copy map: {}",
            render(&f)
        );
    }
}
