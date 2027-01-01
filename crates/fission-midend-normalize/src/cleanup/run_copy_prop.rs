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
use crate::memory::{AliasAnalysisContext, MemoryAddressSpace};
use crate::prelude::*;
use crate::{HashMap, HashSet};

use super::scratch_liveness::is_builder_minted_temp;

const MAX_ROUNDS: usize = 8;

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

    let addr_taken = crate::analysis::exposure::exposed_locals(func);
    let globals = Globals::named_in(func);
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
            globals.as_ref(),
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
        let init_reads = crate::analysis::defuse::names_read_by_initializers(func);
        func.locals.retain(|b| {
            !scratch.contains(&b.name)
                || init_reads.contains(&b.name)
                || addr_taken.contains(&b.name)
                || uses.use_count.contains_key(&b.name)
                || uses.def_count.contains_key(&b.name)
        });
    }
    any
}

/// The globals a function names. A read of one is spelled like a read of a
/// local, but it is a load: `x = g; *p = v; return x;` returns what `g` held
/// before a store that may have been to `g`.
struct Globals {
    names: HashSet<String>,
    accesses: AliasAnalysisContext,
}

impl Globals {
    /// `None` when `func` names no global.
    fn named_in(func: &PreHirFunction) -> Option<Self> {
        let names: HashSet<String> = crate::pipeline::storage_named_in(&func.body)
            .into_iter()
            .collect();
        (!names.is_empty()).then(|| Self {
            names,
            accesses: AliasAnalysisContext::for_function(func),
        })
    }

    /// Whether `stmt` stores through a pointer, other than into the frame.
    fn may_be_written_by(&self, stmt: &PreHirStmt) -> bool {
        let PreHirStmt::Assign { lhs, .. } = stmt else {
            return false;
        };
        let access = match lhs {
            PreHirLValue::Var(_) => return false,
            PreHirLValue::Deref { ptr, ty } => self.accesses.describe_deref(ptr, ty),
            PreHirLValue::Index {
                base,
                index,
                elem_ty,
            } => self.accesses.describe_index_access(base, index, elem_ty),
            PreHirLValue::FieldAccess {
                base, offset, ty, ..
            } => self.accesses.describe_field_access(base, *offset, ty),
        };
        access.address_space != MemoryAddressSpace::StackFrame
    }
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

/// For an alias `dst = src` that changes an integer's width or signedness: the
/// explicit expression, over the alias root, that has `dst`'s exact value and
/// type (see `alias_explicit_value`), and that type. A cast applied to `dst`
/// takes this expression in place of the bare root, so the extension or
/// truncation the assignments performed stays spelled out.
type AliasViews = HashMap<String, AliasView>;

#[derive(Clone)]
enum AliasView {
    /// The root is a variable of this function, or a cast of one. The late
    /// extension canonicalizer still reads a cast over a variable, so the
    /// casts are the ones it would have written, and all of them stay.
    Canonical(PreHirExpr, NirType),
    /// The root is an expression that was folded in, or a global. Nothing
    /// reads a cast over it again except C, so only the conversions that
    /// change the value are written.
    Computed(PreHirExpr, Vec<IntType>),
}

/// Width in bits and signedness.
type IntType = (u32, bool);

fn int_type(ty: &NirType) -> Option<IntType> {
    match ty {
        NirType::Int { bits, signed } => Some((*bits, *signed)),
        _ => None,
    }
}

/// Wider than every integer type and signed, so it holds any integer exactly:
/// the type of an operand nothing is known about, and of a cast to something
/// other than an integer, which reads its operand's value.
const EXACT_INTEGER: IntType = (u32::MAX, true);

/// What a chain of C integer conversions computes from its first operand: the
/// low `kept` bits, sign- or zero-extended to `extended` bits, zero above. Two
/// chains over the same operand have the same value for every input exactly
/// when these are equal.
#[derive(PartialEq, Eq, Clone, Copy)]
struct ConversionChain {
    kept: u32,
    extended: u32,
    sign_extended: bool,
}

impl ConversionChain {
    fn of(first: IntType, conversions: impl IntoIterator<Item = IntType>) -> Self {
        let (mut width, mut signed) = first;
        let mut chain = Self {
            kept: width,
            extended: width,
            sign_extended: false,
        };
        for (bits, to_signed) in conversions {
            if bits > width {
                // The new bits copy the top bit, which is zero unless the
                // extension so far reaches it with the sign.
                let top_is_sign =
                    chain.extended == width && (chain.kept == width || chain.sign_extended);
                if signed && top_is_sign {
                    chain.sign_extended = true;
                    chain.extended = bits;
                }
            } else {
                chain.kept = chain.kept.min(bits);
                chain.extended = chain.extended.min(bits);
                chain.sign_extended &= chain.extended > chain.kept;
            }
            (width, signed) = (bits, to_signed);
        }
        chain
    }
}

/// The type `root`'s innermost integer conversion starts from, and the integer
/// casts written over it, innermost first.
fn conversions_within(root: &PreHirExpr) -> (IntType, Vec<IntType>) {
    let mut casts = Vec::new();
    let mut base = root;
    while let PreHirExpr::Cast { ty, expr } = base
        && let Some(ty) = int_type(ty)
    {
        casts.push(ty);
        base = expr;
    }
    // A conversion from something else (a float) is not one of the chain: the
    // chain then starts at its result.
    let first = int_type(&expr_type(base)).or_else(|| casts.pop());
    casts.reverse();
    (first.unwrap_or(EXACT_INTEGER), casts)
}

/// `root` after `conversions`, applied in order, as the operand of a cast to
/// `outer`, without the conversions that do not change the value `outer` gets.
fn operand_after_conversions(
    root: &PreHirExpr,
    conversions: &[IntType],
    outer: &NirType,
) -> PreHirExpr {
    let (first, within) = conversions_within(root);
    let outer = int_type(outer).unwrap_or(EXACT_INTEGER);
    let value_of = |steps: &[IntType]| {
        let chain = within.iter().chain(steps).copied().chain([outer]);
        ConversionChain::of(first, chain)
    };
    let value = value_of(conversions);
    let mut steps = conversions.to_vec();
    // Leaving one out can make another idle, so start over after each.
    while let Some(shorter) = (0..steps.len()).find_map(|i| {
        let mut shorter = steps.clone();
        shorter.remove(i);
        (value_of(&shorter) == value).then_some(shorter)
    }) {
        steps = shorter;
    }
    steps
        .into_iter()
        .fold(root.clone(), |value, (bits, signed)| PreHirExpr::Cast {
            ty: NirType::Int { bits, signed },
            expr: Box::new(value),
        })
}

fn subst_expr(
    e: &mut PreHirExpr,
    map: &HashMap<String, PreHirExpr>,
    views: &AliasViews,
    changed: &mut bool,
) {
    if let PreHirExpr::Var(n) = e {
        if let Some(rep) = map.get(n) {
            *e = rep.clone();
            *changed = true;
            return;
        }
    }
    // `(T)dst` where the alias chain behind `dst` converted integer widths or
    // signedness: substituting the bare root leaves `(T)root`, and in this IR a
    // widening cast's destination signedness names the extension, so the late
    // extension canonicalizer would re-read the cast by `T` instead of by the
    // conversion the assignments performed (`(int)(short)param_1` for a
    // zero-extended `ushort`). Substitute the explicit value expression of
    // type `D` (`dst`'s own), spelled the way the canonicalizer spells `(T)dst`
    // for a variable of type `D` (a widening to a differently signed `T` goes
    // through `D`'s width with `T`'s signedness). The canonicalizer leaves a
    // non-variable operand alone, so the result is final and equals what it
    // would have produced for the unfolded `(T)dst`.
    if let PreHirExpr::Cast { ty, expr: inner } = e
        && let PreHirExpr::Var(n) = inner.as_ref()
        && map.contains_key(n)
        && let Some(AliasView::Computed(root, conversions)) = views.get(n)
    {
        let mut conversions = conversions.clone();
        if let (Some((to_bits, to_signed)), Some((bits, signed))) =
            (int_type(ty), conversions.last().copied())
            && bits < to_bits
            && signed != to_signed
        {
            conversions.push((bits, to_signed));
        }
        **inner = operand_after_conversions(root, &conversions, ty);
        *changed = true;
        return;
    }
    if let PreHirExpr::Cast { ty, expr: inner } = e
        && let PreHirExpr::Var(n) = inner.as_ref()
        && map.contains_key(n)
        && let Some(AliasView::Canonical(value, value_ty)) = views.get(n)
    {
        let mut operand = value.clone();
        if let (
            NirType::Int {
                bits: to_bits,
                signed: to_signed,
            },
            NirType::Int {
                bits: from_bits,
                signed: from_signed,
            },
        ) = (&*ty, value_ty)
            && from_bits < to_bits
            && from_signed != to_signed
        {
            operand = PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: *from_bits,
                    signed: *to_signed,
                },
                expr: Box::new(operand),
            };
        }
        // `(T)(T)x` is `(T)x`; and `(T)(D)(T)x` with all three the same
        // width only reinterprets bits twice.
        let collapsed = match &operand {
            PreHirExpr::Cast { ty: top, .. } if top == ty => Some(operand.clone()),
            PreHirExpr::Cast {
                ty: NirType::Int { bits: top_bits, .. },
                expr: middle,
            } => match middle.as_ref() {
                PreHirExpr::Cast {
                    ty: mid @ NirType::Int { bits: mid_bits, .. },
                    ..
                } if mid == ty && mid_bits == top_bits => Some(middle.as_ref().clone()),
                _ => None,
            },
            _ => None,
        };
        if let Some(collapsed) = collapsed {
            *e = collapsed;
        } else {
            **inner = operand;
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
    views: &AliasViews,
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

/// `value` (of integer type `from`) converted to integer type `to` the way C's
/// assignment does, spelled with casts the extension canonicalizer leaves
/// alone: a widening is a cast to the wider type with the *source's*
/// signedness (then a same-width reinterpretation when `to` differs), a
/// narrowing or same-width change is one cast to `to`. `None` unless both are
/// integers.
fn convert_int(value: PreHirExpr, from: &NirType, to: &NirType) -> Option<PreHirExpr> {
    let (
        NirType::Int {
            bits: from_bits,
            signed: from_signed,
        },
        NirType::Int {
            bits: to_bits,
            signed: to_signed,
        },
    ) = (from, to)
    else {
        return None;
    };
    if to_bits > from_bits {
        let extended = PreHirExpr::Cast {
            ty: NirType::Int {
                bits: *to_bits,
                signed: *from_signed,
            },
            expr: Box::new(value),
        };
        if from_signed == to_signed {
            return Some(extended);
        }
        return Some(PreHirExpr::Cast {
            ty: to.clone(),
            expr: Box::new(extended),
        });
    }
    if to_bits == from_bits && from_signed == to_signed {
        return Some(value);
    }
    Some(PreHirExpr::Cast {
        ty: to.clone(),
        expr: Box::new(value),
    })
}

/// Whether `expr` is a constant or a variable of this function under its casts.
fn canonicalizer_reads_casts_of(expr: &PreHirExpr, types: &HashMap<String, NirType>) -> bool {
    match expr {
        PreHirExpr::Cast { expr, .. } => canonicalizer_reads_casts_of(expr, types),
        PreHirExpr::Var(name) => types.contains_key(name.as_str()),
        PreHirExpr::Const(..) => true,
        _ => false,
    }
}

/// For `dst = rhs`, `rhs` being the right-hand side after substitution: the
/// view of `dst`'s exact value and type, composing the conversion of every
/// step. `rhs` is the alias root variable (`n`, the variable it read before
/// substitution, may itself carry a view), a cast of one to an integer type (a
/// cast-copy: the assignment then converts again from the cast's type to
/// `dst`'s), a computed expression, or a global, which has no binding here and
/// whose declaration this pass does not see. `None` when `dst` needs no
/// spelling out or an operand is not an integer.
fn alias_explicit_value(
    dst: &str,
    n: Option<&str>,
    rhs: &PreHirExpr,
    views: &AliasViews,
    types: &HashMap<String, NirType>,
) -> Option<AliasView> {
    let dst_ty = types.get(dst)?;
    // A copy of a variable that itself carries a view continues that view,
    // whatever shape its (plain) substitute took.
    let inherited = n.filter(|n| *n != dst).and_then(|n| views.get(n));
    let (base, base_ty) = match (inherited, rhs) {
        (Some(AliasView::Canonical(value, ty)), _) => (value.clone(), ty.clone()),
        (Some(AliasView::Computed(root, conversions)), _) => {
            let mut conversions = conversions.clone();
            conversions.push(int_type(dst_ty)?);
            return Some(AliasView::Computed(root.clone(), conversions));
        }
        (None, PreHirExpr::Var(root)) if types.contains_key(root.as_str()) => {
            (rhs.clone(), types[root.as_str()].clone())
        }
        (
            None,
            PreHirExpr::Cast {
                ty: cast_ty @ NirType::Int { .. },
                ..
            },
        ) if canonicalizer_reads_casts_of(rhs, types) => (rhs.clone(), cast_ty.clone()),
        (None, _) => {
            if !matches!(rhs, PreHirExpr::Var(_)) {
                int_type(&expr_type(rhs))?;
            }
            return Some(AliasView::Computed(rhs.clone(), vec![int_type(dst_ty)?]));
        }
    };
    let value = convert_int(base, &base_ty, dst_ty)?;
    // A bare root needing no conversion needs no view. A cast-copy always
    // gets one: its value is a `dst`-typed expression that a cast over `dst`
    // must see spelled the way the canonicalizer spells it for `dst`.
    (matches!(rhs, PreHirExpr::Cast { .. }) || value != *rhs)
        .then(|| AliasView::Canonical(value, dst_ty.clone()))
}

/// `dst = root` where reading the bare `root` in place of `dst` cannot denote
/// `dst`'s value at `dst`'s width, and `convert_int` cannot spell the
/// conversion: `root` is an aggregate (an `undefinedN` local) of another byte
/// size than `dst`, or `root` has no known type. C converts on the assignment
/// (`x = agg` keeps the low bytes), and `dst` is that value from then on, so a
/// comparison or arithmetic over the bare root would run on all of `root`'s
/// bytes. Not covered, and left as on `main`: an integer-to-integer alias read
/// without a cast (`xVar1:u32 = root:u64; xVar1 == 0` still folds to a read of
/// the 64-bit root; `alias_explicit_value` records the conversion only for a
/// cast read). That gap is tracked by #2109 and blocked on #2158: applying the
/// conversion at plain reads makes a wrongly narrow declared type (a 64-bit
/// register declared `char`) truncate addresses and arguments.
fn alias_changes_width_without_conversion(
    dst: &str,
    rhs: &PreHirExpr,
    types: &HashMap<String, NirType>,
) -> bool {
    let PreHirExpr::Var(root) = rhs else {
        return false;
    };
    let (Some(dst_ty), Some(root_ty)) = (types.get(dst), types.get(root.as_str())) else {
        return false;
    };
    if dst_ty.contains_vector() || root_ty.contains_vector() {
        return dst_ty != root_ty;
    }
    let scalar_bits = |ty: &NirType| match ty {
        NirType::Int { bits, .. } | NirType::Float { bits } => Some(*bits),
        NirType::Bool => Some(8),
        _ => None,
    };
    match (dst_ty, root_ty) {
        (NirType::Aggregate { size: d, .. }, NirType::Aggregate { size: r, .. }) => d != r,
        (scalar, NirType::Aggregate { size, .. }) | (NirType::Aggregate { size, .. }, scalar)
            if scalar_bits(scalar).is_some() =>
        {
            scalar_bits(scalar) != Some(size.saturating_mul(8))
        }
        // A pointer is 4 or 8 bytes; an aggregate of any other size cannot be
        // one.
        (NirType::Ptr(_), NirType::Aggregate { size, .. })
        | (NirType::Aggregate { size, .. }, NirType::Ptr(_)) => *size != 4 && *size != 8,
        (_, NirType::Unknown) => *dst_ty != NirType::Unknown,
        _ => false,
    }
}

fn run(
    stmts: &mut Vec<PreHirStmt>,
    scratch: &HashSet<String>,
    foldable: &HashSet<String>,
    addr_taken: &HashSet<String>,
    globals: Option<&Globals>,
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
                    globals,
                    reads,
                    types,
                    changed,
                );
                run(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    scratch,
                    foldable,
                    addr_taken,
                    globals,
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
                    globals,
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
                        globals,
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
                    globals,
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
    let mut views: AliasViews = HashMap::default();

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

        // The variable this copy read *before* substitution: when it was itself
        // an alias, its conversion is part of the chain.
        let pre_alias_source = match &stmts[i] {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(_),
                rhs: PreHirExpr::Var(n),
                ..
            } => Some(n.clone()),
            _ => None,
        };
        subst_stmt(&mut stmts[i], &map, &views, changed);

        // Anything this statement writes invalidates a carried copy that names
        // it, on either side.
        let mut written = HashSet::default();
        writes_of(&stmts[i], &mut written);
        let writes_mem = stmt_writes_memory(&stmts[i]);
        let written_globals = globals.filter(|globals| globals.may_be_written_by(&stmts[i]));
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
                if written_globals.is_some_and(|globals| {
                    globals.names.contains(dst) || !names.is_disjoint(&globals.names)
                }) {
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
            views.retain(|name, _| map.contains_key(name));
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
            let explicit =
                alias_explicit_value(dst, pre_alias_source.as_deref(), rhs, &views, types);
            views.remove(dst);
            if alias_changes_width_without_conversion(dst, rhs, types) {
                // `dst = root` converts between widths the printer cannot
                // spell as a cast: every read of `dst` is the converted
                // value, and the bare root is not.
                continue;
            }
            if is_pure_copyable(rhs) {
                if let Some(view) = explicit {
                    views.insert(dst.clone(), view);
                }
                map.insert(dst.clone(), rhs.clone());
            } else if foldable.contains(dst) && reads.get(dst).copied().unwrap_or(0) == 1 {
                // Single-read expression folding: the one consumer must be in
                // this same run, which the substitution below enforces because
                // the map is dropped at every boundary.
                if let Some(view) = explicit {
                    views.insert(dst.clone(), view);
                }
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

    fn agg_ty(size: u32) -> NirType {
        NirType::Aggregate {
            size,
            fields: Vec::new(),
        }
    }

    /// `dst = root; out = (dst == 0)`: the read of `dst` is a compare, the
    /// issue's shape. Returns whether the pass changed anything and the
    /// rendered reader.
    fn alias_then_compare(dst_ty: NirType, root_ty: NirType) -> (bool, String) {
        let mut xvar = temp("xVar1");
        xvar.ty = dst_ty;
        let mut root = local("root");
        root.ty = root_ty;
        let mut out = local("out");
        out.ty = int_ty(8, false);
        let cmp = PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(var("xVar1")),
            rhs: Box::new(k(0)),
            ty: int_ty(8, false),
        };
        let mut f = func(
            vec![xvar, root, out],
            vec![set("xVar1", var("root")), set("out", cmp)],
        );
        let changed = propagate_copies_in_runs(&mut f);
        (
            changed,
            format!("{:?}", f.body.last().expect("the reader survives")),
        )
    }

    /// The read must still be of the alias, at the alias's width: never a bare
    /// read of a root of another width.
    fn assert_alias_kept(dst_ty: NirType, root_ty: NirType) {
        let (_, read) = alias_then_compare(dst_ty.clone(), root_ty.clone());
        assert!(
            read.contains("xVar1") && !read.contains("root"),
            "{dst_ty:?} = {root_ty:?}: the read of the alias became a read of the root: {read}"
        );
    }

    fn assert_alias_folds(dst_ty: NirType, root_ty: NirType) {
        let (changed, read) = alias_then_compare(dst_ty.clone(), root_ty.clone());
        assert!(
            changed && !read.contains("xVar1") && read.contains("root"),
            "{dst_ty:?} = {root_ty:?} must still fold: {read}"
        );
    }

    /// `xVar1 = agg16; out = (xVar1 == 0)`: the assignment keeps the low 8
    /// bytes, and the compare must not run over all 16.
    #[test]
    fn an_alias_of_a_wider_aggregate_is_not_folded() {
        assert_alias_kept(int_ty(64, false), agg_ty(16));
        assert_alias_kept(NirType::Float { bits: 64 }, agg_ty(16));
    }

    #[test]
    fn a_pointer_alias_of_a_wider_aggregate_is_not_folded() {
        assert_alias_kept(NirType::Ptr(Box::new(NirType::Unknown)), agg_ty(16));
    }

    #[test]
    fn an_aggregate_alias_of_a_wider_aggregate_is_not_folded() {
        assert_alias_kept(agg_ty(8), agg_ty(16));
    }

    #[test]
    fn an_aggregate_alias_of_a_narrower_integer_is_not_folded() {
        assert_alias_kept(agg_ty(16), int_ty(64, false));
        assert_alias_kept(agg_ty(16), NirType::Ptr(Box::new(NirType::Unknown)));
    }

    #[test]
    fn an_alias_of_an_unknown_root_is_not_folded() {
        assert_alias_kept(int_ty(64, false), NirType::Unknown);
    }

    /// Controls: aliases that hold the same number of bytes, or that this
    /// rule does not cover, fold exactly as on `main`.
    #[test]
    fn an_alias_of_a_same_width_aggregate_still_folds() {
        assert_alias_folds(int_ty(64, false), agg_ty(8));
        assert_alias_folds(agg_ty(8), int_ty(64, false));
    }

    #[test]
    fn an_alias_of_a_same_width_integer_still_folds() {
        assert_alias_folds(int_ty(64, false), int_ty(64, false));
    }

    #[test]
    fn a_pointer_alias_of_a_pointer_still_folds() {
        let ptr = NirType::Ptr(Box::new(NirType::Unknown));
        assert_alias_folds(ptr.clone(), ptr);
    }

    #[test]
    fn a_pointer_alias_of_a_same_width_integer_still_folds() {
        assert_alias_folds(NirType::Ptr(Box::new(NirType::Unknown)), int_ty(64, false));
        assert_alias_folds(int_ty(64, false), NirType::Ptr(Box::new(NirType::Unknown)));
    }

    #[test]
    fn a_pointer_alias_of_an_eight_byte_aggregate_still_folds() {
        assert_alias_folds(NirType::Ptr(Box::new(NirType::Unknown)), agg_ty(8));
    }

    #[test]
    fn an_unknown_alias_of_an_unknown_root_still_folds() {
        assert_alias_folds(NirType::Unknown, NirType::Unknown);
    }

    /// Known gap, pinned so a change is deliberate: an integer alias of
    /// another width read WITHOUT a cast still folds to the bare root, as on
    /// `main` (#2109; blocked on #2158).
    #[test]
    fn an_integer_alias_of_another_width_folds_as_on_main() {
        assert_alias_folds(int_ty(32, false), int_ty(64, false));
    }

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

    /// Run `xVar1:int = rhs; out:long = (long)xVar1` through the fold and the
    /// late canonicalizer; return the surviving statement.
    fn fold_then_sign_extend(rhs: PreHirExpr) -> String {
        let mut xvar = temp("xVar1");
        xvar.ty = int_ty(32, true);
        let mut narrow = local("narrow");
        narrow.ty = int_ty(32, false);
        let mut out = local("out");
        out.ty = int_ty(64, true);
        let extended = PreHirExpr::Cast {
            ty: int_ty(64, true),
            expr: Box::new(var("xVar1")),
        };
        let mut f = func(
            vec![xvar, narrow, out],
            vec![set("xVar1", rhs), set("out", extended)],
        );
        assert!(propagate_copies_in_runs(&mut f));
        crate::cleanup::canonicalize_extension_binding_casts_over_variables(&mut f);
        assert_eq!(f.body.len(), 1, "{}", render(&f));
        render(&f)
    }

    /// `xVar1:int = narrow:uint ^ 5; (long)xVar1` sign-extends. Folding the
    /// unsigned expression in must not leave `(long)(narrow ^ 5)`, which C
    /// zero-extends.
    #[test]
    fn a_folded_unsigned_expression_keeps_its_sign_extension() {
        let r = fold_then_sign_extend(PreHirExpr::Binary {
            op: PreHirBinaryOp::Xor,
            lhs: Box::new(var("narrow")),
            rhs: Box::new(PreHirExpr::Const(5, int_ty(32, false))),
            ty: int_ty(32, false),
        });
        assert!(
            r.contains("Cast { ty: Int { bits: 32, signed: true }, expr: Binary"),
            "{r}"
        );
    }

    /// Negative control: a signed expression says its own extension.
    #[test]
    fn a_folded_signed_expression_gets_no_second_cast() {
        let r = fold_then_sign_extend(PreHirExpr::Binary {
            op: PreHirBinaryOp::Xor,
            lhs: Box::new(var("narrow")),
            rhs: Box::new(PreHirExpr::Const(5, int_ty(32, false))),
            ty: int_ty(32, true),
        });
        assert_eq!(r.matches("Cast").count(), 1, "{r}");
    }

    /// `xVar1:int = G0; (long)xVar1`, `G0` a global: no binding says how it is
    /// declared, so the read keeps the type the copy converted it to.
    #[test]
    fn a_folded_global_read_keeps_its_sign_extension() {
        let r = fold_then_sign_extend(var("G0"));
        assert!(
            r.contains("Cast { ty: Int { bits: 32, signed: true }, expr: Var(\"G0\") }"),
            "{r}"
        );
    }

    /// `xVar1:int = (uint)(a + b); (long)xVar1` extends the sign the temp has,
    /// not the zeros of the value folded into it. A cast that extends the way
    /// the value does, or does not extend, takes the bare value.
    #[test]
    fn a_folded_value_is_widened_with_the_sign_of_its_temp() {
        let word = |signed| (32, signed);
        let value = |signed| cast_to(word(signed), add(var("a"), var("b")));
        for (temp_signed, value_signed, outer, operand) in [
            (true, false, (64, true), cast_to(word(true), value(false))),
            (false, true, (64, false), cast_to(word(false), value(true))),
            (true, false, (64, false), value(false)),
            (true, true, (64, true), value(true)),
            (false, false, (64, false), value(false)),
            (true, false, (16, true), value(false)),
        ] {
            let mut f = func(
                vec![
                    binding("xVar1", word(temp_signed), true),
                    local("a"),
                    local("b"),
                    binding("out", outer, false),
                ],
                vec![
                    set("xVar1", value(value_signed)),
                    set("out", cast_to(outer, var("xVar1"))),
                ],
            );
            assert!(propagate_copies_in_runs(&mut f));
            assert_eq!(f.body, vec![set("out", cast_to(outer, operand))]);
        }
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

    // ---- Exhaustive: folding an alias must not change the value of the tree
    // as the late extension canonicalizer will read it. ----

    type IntTy = (u32, bool);

    fn binding(name: &str, ty: IntTy, scratch: bool) -> PreHirBinding {
        let mut b = if scratch { temp(name) } else { local(name) };
        b.ty = int_ty(ty.0, ty.1);
        b
    }

    fn cast_to(ty: IntTy, e: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Cast {
            ty: int_ty(ty.0, ty.1),
            expr: Box::new(e),
        }
    }

    fn mask_bits(v: u64, bits: u32) -> u64 {
        if bits >= 64 {
            v
        } else {
            v & ((1u64 << bits) - 1)
        }
    }

    /// C's conversion of `v` (an integer of type `from`) to type `to`: extend
    /// by the *source's* signedness, truncate to the destination's width.
    fn convert_value(v: u64, from: IntTy, to: IntTy) -> u64 {
        let mut x = mask_bits(v, from.0);
        if to.0 > from.0 && from.1 && from.0 < 64 && (x >> (from.0 - 1)) & 1 == 1 {
            x |= !0u64 << from.0;
        }
        mask_bits(x, to.0)
    }

    fn binding_ty(f: &PreHirFunction, name: &str) -> IntTy {
        let b = f
            .locals
            .iter()
            .chain(f.params.iter())
            .find(|b| b.name == name)
            .unwrap();
        match b.ty {
            NirType::Int { bits, signed } => (bits, signed),
            _ => panic!("not an integer binding"),
        }
    }

    fn eval_expr(f: &PreHirFunction, e: &PreHirExpr, env: &HashMap<String, u64>) -> (u64, IntTy) {
        match e {
            PreHirExpr::Var(n) => (env[n.as_str()], binding_ty(f, n)),
            PreHirExpr::Cast {
                ty: NirType::Int { bits, signed },
                expr,
            } => {
                let (v, t) = eval_expr(f, expr, env);
                (convert_value(v, t, (*bits, *signed)), (*bits, *signed))
            }
            PreHirExpr::Const(v, NirType::Int { bits, signed }) => {
                (mask_bits(*v as u64, *bits), (*bits, *signed))
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Xor,
                lhs,
                rhs,
                ty: NirType::Int { bits, signed },
            } => {
                let value = eval_expr(f, lhs, env).0 ^ eval_expr(f, rhs, env).0;
                (mask_bits(value, *bits), (*bits, *signed))
            }
            other => panic!("unexpected expression {other:?}"),
        }
    }

    fn xor_zero(e: PreHirExpr, ty: IntTy) -> PreHirExpr {
        let ty = int_ty(ty.0, ty.1);
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Xor,
            lhs: Box::new(e),
            rhs: Box::new(PreHirExpr::Const(0, ty.clone())),
            ty,
        }
    }

    fn run_body(f: &PreHirFunction, input: u64) -> u64 {
        let mut env: HashMap<String, u64> = HashMap::default();
        env.insert("narrow".into(), mask_bits(input, binding_ty(f, "narrow").0));
        for stmt in &f.body {
            let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(dst),
                rhs,
                ..
            } = stmt
            else {
                panic!("unexpected statement");
            };
            let (v, t) = eval_expr(f, rhs, &env);
            env.insert(dst.clone(), convert_value(v, t, binding_ty(f, dst)));
        }
        env["out"]
    }

    const INT_TYS: [IntTy; 8] = [
        (8, false),
        (8, true),
        (16, false),
        (16, true),
        (32, false),
        (32, true),
        (64, false),
        (64, true),
    ];
    const SIGN_BIT_INPUTS: [u64; 6] = [0x7f, 0x80, 0x8000, 0x8000_0000, 1 << 63, u64::MAX];

    /// `narrow` -> a chain of aliases -> `out = (T)last`. Each step of
    /// `steps` gives, per alias, the number of casts in its copy: 0 is a plain
    /// copy, 1 is `x = (C)prev`, 2 is `x = (A)(B)prev`.
    /// Fold, canonicalize, and compare with canonicalizing the unfolded tree on
    /// concrete values. Returns `(mismatches, combinations)`; the fold must
    /// fire in every combination.
    /// With `computed`, the first step copies `narrow ^ 0`, an expression of
    /// `narrow`'s type, instead of the variable; the fold must then add no cast
    /// where `(T)` over that step's own right-hand side has the value.
    fn alias_shape_mismatches(
        steps: &[usize],
        redefine_root: bool,
        computed: bool,
    ) -> (Vec<String>, usize) {
        // Type slots: the source, then per step (cast type if a cast-copy,
        // then the alias's own type).
        let slots = 1 + steps.iter().map(|layers| 1 + layers).sum::<usize>();
        let mut combos: Vec<Vec<IntTy>> = vec![vec![]];
        for _ in 0..slots {
            combos = combos
                .into_iter()
                .flat_map(|c| {
                    INT_TYS.iter().map(move |t| {
                        let mut n = c.clone();
                        n.push(*t);
                        n
                    })
                })
                .collect();
        }
        let (mut bad, mut total) = (Vec::new(), 0usize);
        for tys in combos {
            for outer in INT_TYS {
                total += 1;
                let mk = || {
                    let mut locals = vec![binding("narrow", tys[0], false)];
                    let mut body = Vec::new();
                    let mut prev = "narrow".to_string();
                    let mut slot = 1;
                    for (i, layers) in steps.iter().enumerate() {
                        let name = format!("xVar{}", steps.len() - i);
                        let mut rhs = var(&prev);
                        if computed && i == 0 {
                            rhs = xor_zero(rhs, tys[0]);
                        }
                        for _ in 0..*layers {
                            rhs = cast_to(tys[slot], rhs);
                            slot += 1;
                        }
                        locals.push(binding(&name, tys[slot], true));
                        slot += 1;
                        body.push(set(&name, rhs));
                        prev = name;
                        // The root is redefined between the first alias and
                        // the next: nothing carried over it may survive.
                        if redefine_root && i == 0 {
                            body.push(set(
                                "narrow",
                                PreHirExpr::Const(0x55, int_ty(tys[0].0, tys[0].1)),
                            ));
                        }
                    }
                    locals.push(binding("out", outer, false));
                    body.push(set("out", cast_to(outer, var(&prev))));
                    func(locals, body)
                };
                let mut reference = mk();
                crate::cleanup::canonicalize_extension_binding_casts_over_variables(&mut reference);
                let mut folded = mk();
                assert!(
                    propagate_copies_in_runs(&mut folded),
                    "the fold must fire: {tys:?} {outer:?}"
                );
                crate::cleanup::canonicalize_extension_binding_casts_over_variables(&mut folded);
                if computed && steps[1..].iter().all(|layers| *layers == 0) {
                    let plain = tys[1..=steps[0]]
                        .iter()
                        .fold(xor_zero(var("narrow"), tys[0]), |e, ty| cast_to(*ty, e));
                    let bare = func(
                        vec![
                            binding("narrow", tys[0], false),
                            binding("out", outer, false),
                        ],
                        vec![set("out", cast_to(outer, plain))],
                    );
                    let exact = SIGN_BIT_INPUTS
                        .iter()
                        .all(|x| run_body(&reference, *x) == run_body(&bare, *x));
                    if exact && render(&folded) != render(&bare) {
                        bad.push(format!(
                            "{tys:?} outer {outer:?}: idle cast in {:?}",
                            folded.body
                        ));
                    }
                }
                for x in SIGN_BIT_INPUTS {
                    let (want, got) = (run_body(&reference, x), run_body(&folded, x));
                    if want != got {
                        bad.push(format!(
                            "{tys:?} outer {outer:?} x={x:#x}: want {want:#x} got {got:#x}: {:?}",
                            folded.body
                        ));
                        break;
                    }
                }
            }
        }
        (bad, total)
    }

    fn assert_shape_preserved(steps: &[usize], redefine_root: bool, minimum: usize) {
        assert_no_mismatch(alias_shape_mismatches(steps, redefine_root, false), minimum);
    }

    fn assert_no_mismatch((bad, total): (Vec<String>, usize), minimum: usize) {
        assert!(total >= minimum, "{total} combinations");
        assert!(
            bad.is_empty(),
            "{} of {total} mismatch, first: {:?}",
            bad.len(),
            &bad[..bad.len().min(3)]
        );
    }

    /// The same for an expression folded into its one read, directly, through a
    /// second alias, and under one or two casts.
    #[test]
    fn folding_an_expression_preserves_the_canonicalized_value_without_idle_casts() {
        for steps in [&[0][..], &[0, 0], &[1], &[2], &[0, 1], &[1, 0]] {
            let slots = 2 + steps.iter().map(|layers| 1 + layers).sum::<usize>();
            assert_no_mismatch(
                alias_shape_mismatches(steps, false, true),
                8usize.pow(slots as u32),
            );
        }
    }

    #[test]
    fn folding_a_direct_alias_preserves_the_canonicalized_value() {
        assert_shape_preserved(&[0], false, 8 * 8 * 8);
    }

    #[test]
    fn folding_alias_chains_preserves_the_canonicalized_value() {
        assert_shape_preserved(&[0, 0], false, 8 * 8 * 8 * 8);
        assert_shape_preserved(&[0, 0, 0], false, 8 * 8 * 8 * 8 * 8);
    }

    #[test]
    fn folding_a_cast_copy_preserves_the_canonicalized_value() {
        assert_shape_preserved(&[1], false, 8 * 8 * 8 * 8);
    }

    #[test]
    fn folding_an_alias_then_a_cast_copy_preserves_the_canonicalized_value() {
        assert_shape_preserved(&[0, 1], false, 8usize.pow(5));
        assert_shape_preserved(&[1, 0], false, 8usize.pow(5));
        assert_shape_preserved(&[1, 1], false, 8usize.pow(6));
    }

    /// The root is redefined between two aliases (`x2 = [(C)]narrow;
    /// narrow = K; x1 = x2; out = (T)x1`): a view over the old root must not
    /// outlive the alias it was built for.
    #[test]
    fn redefining_the_root_between_aliases_keeps_the_canonicalized_value() {
        assert_shape_preserved(&[0, 0], true, 8usize.pow(4));
        assert_shape_preserved(&[1, 0], true, 8usize.pow(5));
    }

    /// `(T)(T)x` is `(T)x`: a destination equal to the cast over it adds no layer.
    #[test]
    fn a_cast_equal_to_the_alias_conversion_collapses_to_one_cast() {
        let r = alias_then_canonicalize(
            int_ty(32, false),
            int_ty(16, false),
            int_ty(32, false),
            false,
        );
        assert_eq!(r.matches("Cast").count(), 1, "{r}");
    }

    /// `x = (A)(B)narrow`, with and without an alias on either side.
    #[test]
    fn folding_a_two_layer_cast_copy_preserves_the_canonicalized_value() {
        assert_shape_preserved(&[2], false, 8usize.pow(5));
        assert_shape_preserved(&[2, 0], false, 8usize.pow(6));
        assert_shape_preserved(&[0, 2], false, 8usize.pow(6));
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

    /// `x = g; *to = 1; y = x;`: a pointer from elsewhere may point at the
    /// global `g`, so `y` gets what `g` held before the store. The frame holds
    /// no global, and nothing reaches a local whose address was not taken.
    #[test]
    fn a_store_through_a_pointer_ends_an_alias_of_a_global() {
        let frame = || PreHirExpr::AddressOfLocal("slot".into());
        for (g_is_global, to, reader) in [
            (true, var("p"), "xVar1"),
            (true, frame(), "g"),
            (false, var("p"), "g"),
        ] {
            let mut f = func(
                vec![
                    temp("xVar1"),
                    local("p"),
                    local("slot"),
                    local("g"),
                    local("y"),
                ],
                vec![
                    set("xVar1", var("g")),
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Deref {
                            ptr: Box::new(to.clone()),
                            ty: ty(),
                        },
                        rhs: k(1),
                    },
                    set("y", var("xVar1")),
                ],
            );
            crate::pipeline::with_storage_context(g_is_global, false, || {
                propagate_copies_in_runs(&mut f)
            });
            assert_eq!(
                f.body.last(),
                Some(&set("y", var(reader))),
                "g_is_global={g_is_global}, to={to:?}: {}",
                render(&f)
            );
        }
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
