//! ABI-aware return-type recovery for the intra-function type pass.
//!
//! This child module owns return-type consensus, narrow integer/ABI-width
//! recovery, and the corresponding body cast/constant cleanup.  It borrows
//! the parent pass's definition map and binding resolver rather than creating
//! a second type-flow representation.

use super::{DefEntry, infer_type_for_binding, reaching_returns};
use crate::prelude::*;
use crate::{HashMap, HashSet};

/// Re-derive the function's return type from its `return` statements.
///
/// The builder sets `return_type` to `expr_type(return_expr)`, but
/// `expr_type(Var(_)) = Unknown`.  This pass collects ALL non-Unknown return
/// expression types from the full body tree, then picks the consensus:
///
/// - If all non-Unknown candidates agree → use that type.
/// - If there are multiple distinct types, prefer the one that is NOT a Ptr
///   and not Bool (since integer return types are more common in practice).
/// - Fall back to the first candidate when no consensus can be found.
///
/// The function's declared return type is NEVER overwritten when it is already
/// known (non-Unknown) or when `surface_return_type_name` is set.
///
/// Returns whether it settled on `int` with a negative literal among the
/// returned values. `narrow_zero_extended_return_width` then still has to
/// narrow what the body returns, as it does when it picks the `int` itself.
pub(super) fn rederive_return_type(
    return_type: &mut NirType,
    surface_return_type_name: &Option<String>,
    body: &[PreHirStmt],
    params: &[PreHirBinding],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> bool {
    if *return_type != NirType::Unknown || surface_return_type_name.is_some() {
        return false;
    }
    // Collect ALL non-Unknown return candidates across the whole body.
    let mut all: Vec<ReturnCandidate> = Vec::new();
    let reaching = reaching_return_types(body, defs, known_binding_types);
    collect_return_types(body, defs, known_binding_types, &reaching, &mut all);
    if all.is_empty() {
        return false;
    }

    let others: Vec<NirType> = all
        .iter()
        .filter(|c| c.literal.is_none())
        .map(|c| c.ty.clone())
        .collect();
    let literals: Vec<ReturnLiteral> = all.iter().filter_map(|c| c.literal).collect();
    let int = NirType::Int {
        bits: 32,
        signed: true,
    };
    let negative = literals.iter().any(|l| l.is_negative_at(32));
    let consensus =
        |candidates: &[NirType]| return_consensus(candidates, body, defs, known_binding_types);

    if let Some(wide) = kept_wide_type(&all, body, params, defs, known_binding_types) {
        *return_type = wide;
        return false;
    }
    // A literal constrains the return type but does not vote for it, as long
    // as the other returns settle the type on their own: otherwise the choice
    // among `return (int)x` and `return 4294967295` would follow which of the
    // two happens to come first in the text. The chosen integer type must then
    // hold every literal.
    if settles_without_literals(&others) {
        let chosen = consensus(&others);
        let pointer_holds_literals = matches!(chosen, NirType::Ptr(_))
            && !literals.iter().copied().any(contradicts_pointer_return);
        let holds_integers = value_bits(&chosen).is_some() || pointer_holds_literals;
        if literals.is_empty() || (holds_integers && !width_unknown(&chosen, &literals)) {
            *return_type = hold_literals(chosen, &literals);
            return negative && *return_type == int;
        }
    }

    // Otherwise every return votes, the literals included. Among others that
    // disagree (`uint` and `ulong`) a literal written first still decides, and
    // a list of literals alone keeps voting as it always did.
    // A small non-zero or negative integer literal contradicts a pointer return
    // (only 0/NULL or address-like constants can appear on pointer paths), so
    // do not let a pointer candidate win over status returns such as `1` or `-1`.
    let has_scalar_literal = literals.iter().copied().any(contradicts_pointer_return);
    let every: Vec<NirType> = all.iter().map(|c| c.ty.clone()).collect();
    let chosen = literal_consensus(every, has_scalar_literal, consensus);
    if others.is_empty() {
        *return_type = chosen;
        return false;
    }
    // The first of the disagreeing returns was picked. A byte must not cut a
    // register-wide value another return hands back.
    *return_type = hold_literals(register_wide(chosen, &others), &literals);
    negative && *return_type == int
}

/// Whether an integer literal contradicts a pointer return type.
///
/// `0` (`NULL`) and page-or-above unsigned constants (such as unsymbolized
/// static buffer addresses like `0x82d0`) can appear on pointer return paths,
/// whereas small non-zero scalars (`1`, `2`) and negative status codes
/// (`-1` / `4294967295`) cannot.
fn contradicts_pointer_return(literal: ReturnLiteral) -> bool {
    let image = literal.image();
    image != 0 && (literal.is_negative_at(32) || literal.is_negative_at(64) || image < 0x1000)
}

/// Whether a returned byte and a literal settle nothing between them.
///
/// The byte does not say how wide the register is that it was extended into,
/// and 4294967291 in a 64-bit register is -5 only in an `int` function.
fn width_unknown(chosen: &NirType, literals: &[ReturnLiteral]) -> bool {
    value_bits(chosen).is_some_and(|bits| {
        bits < 32 && literals.iter().any(|l| l.bits > 32 && l.is_negative_at(32))
    })
}

/// The type of a function that returns a literal wider than the type its other
/// returns settle on, when one of them is not shown to fit anything narrower:
/// as wide as the widest literal, whichever return comes first. `None` when the
/// literals do not have to decide the width.
fn kept_wide_type(
    all: &[ReturnCandidate],
    body: &[PreHirStmt],
    params: &[PreHirBinding],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> Option<NirType> {
    let literals: Vec<ReturnLiteral> = all.iter().filter_map(|c| c.literal).collect();
    let others: Vec<NirType> = all
        .iter()
        .filter(|c| c.literal.is_none())
        .map(|c| c.ty.clone())
        .collect();
    if !settles_without_literals(&others) {
        return None;
    }
    let chosen = return_consensus(&others, body, defs, known_binding_types);
    let bits = value_bits(&chosen)?;
    let widest = literals.iter().map(|l| l.bits).max()?;
    if widest <= bits || width_unknown(&chosen, &literals) {
        return None;
    }
    let fit = ValueFit {
        body,
        params,
        known_binding_types,
        bits: bits.max(32),
    };
    (!fit.holds_every_return()).then(|| {
        let wide = NirType::Int {
            bits: widest,
            signed: false,
        };
        hold_literals(wide, &literals)
    })
}

/// The width of an integer type, `None` for any other.
fn int_bits(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Int { bits, .. } => Some(*bits),
        _ => None,
    }
}

/// The bits a value of `ty` can set, `None` for a type that is no integer.
fn value_bits(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        _ => int_bits(ty),
    }
}

/// Whether a returned value is shown to fit in `bits` bits, whatever assignment
/// it comes from. A call result is not: its type is the call site's placeholder.
struct ValueFit<'a> {
    body: &'a [PreHirStmt],
    params: &'a [PreHirBinding],
    known_binding_types: &'a HashMap<String, NirType>,
    bits: u32,
}

impl ValueFit<'_> {
    fn type_fits(&self, ty: &NirType) -> bool {
        value_bits(ty).is_some_and(|bits| bits <= self.bits)
    }

    fn holds_every_return(&self) -> bool {
        let reaching = reaching_returns::assignments_reaching_returns(self.body);
        let mut returned = Vec::new();
        collect_all_return_exprs(self.body, &mut returned);
        returned.iter().all(|&expr| {
            let mut visiting = HashSet::default();
            match reaching.returns.get(&(expr as *const PreHirExpr)) {
                Some((_, writes)) => writes.iter().all(|rhs| self.holds(rhs, &mut visiting)),
                // A returned literal is held by widening the type.
                None => integer_literal(expr).is_some() || self.holds(expr, &mut visiting),
            }
        })
    }

    fn holds(&self, expr: &PreHirExpr, visiting: &mut HashSet<String>) -> bool {
        if let Some(literal) = integer_literal(expr) {
            return literal.fits(self.bits);
        }
        match expr {
            PreHirExpr::Call { .. } => false,
            PreHirExpr::Var(name) => {
                if self
                    .known_binding_types
                    .get(name)
                    .is_some_and(|ty| self.type_fits(ty))
                {
                    return true;
                }
                if self.params.iter().any(|param| &param.name == name) {
                    return false;
                }
                if !visiting.insert(name.clone()) {
                    return true;
                }
                let mut writes = Vec::new();
                collect_var_assign_rhs(self.body, name, &mut writes);
                !writes.is_empty() && writes.iter().all(|rhs| self.holds(rhs, visiting))
            }
            PreHirExpr::Select {
                then_expr,
                else_expr,
                ..
            } => self.holds(then_expr, visiting) && self.holds(else_expr, visiting),
            _ if self.type_fits(&expr_type(expr)) => true,
            PreHirExpr::Cast {
                ty: NirType::Int { signed: false, .. },
                expr: inner,
            } => self.holds(inner, visiting),
            // Arithmetic is typed at register width whatever its instruction
            // wrote; as in `reaching_int_type`, its operands say how wide it is.
            PreHirExpr::Binary { op, lhs, rhs, .. } => match op {
                PreHirBinaryOp::Mul | PreHirBinaryOp::Shl => false,
                PreHirBinaryOp::Shr | PreHirBinaryOp::Sar => self.holds(lhs, visiting),
                _ => self.holds(lhs, visiting) && self.holds(rhs, visiting),
            },
            _ => false,
        }
    }
}

/// `chosen`, or, when it is a sub-register integer, the first integer of 32
/// bits or more among `candidates`. No wider than that: a 64-bit candidate is
/// often the placeholder type of a call, and a 64-bit return would sign-extend
/// the `int` another return hands back.
fn register_wide(chosen: NirType, candidates: &[NirType]) -> NirType {
    if int_bits(&chosen).is_none_or(|bits| bits >= 32) {
        return chosen;
    }
    let mut wide = candidates.iter().filter(|ty| int_bits(ty) >= Some(32));
    wide.next().cloned().unwrap_or(chosen)
}

/// Whether `candidates` name one type whatever order they come in: they all
/// agree, one is a pointer, or the integers among them agree.
fn settles_without_literals(candidates: &[NirType]) -> bool {
    let Some(first) = candidates.first() else {
        return false;
    };
    if candidates.iter().all(|t| t == first)
        || candidates.iter().any(|t| matches!(t, NirType::Ptr(_)))
    {
        return true;
    }
    let mut ints = candidates
        .iter()
        .filter(|t| matches!(t, NirType::Int { .. }));
    ints.next()
        .is_some_and(|int| ints.all(|other| other == int))
}

/// The return type a non-empty candidate list names.
fn return_consensus(
    candidates: &[NirType],
    body: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> NirType {
    // Consensus: if all agree, use that type.
    let chosen = if candidates.iter().all(|t| t == &candidates[0]) {
        &candidates[0]
    } else {
        // If there are pointer candidates, prefer Ptr over Int/Bool for
        // disagreement resolution (e.g. pointer return vs NULL/0 return).
        let ptr_candidates: Vec<_> = candidates
            .iter()
            .filter(|t| matches!(t, NirType::Ptr(_)))
            .collect();
        if !ptr_candidates.is_empty() {
            let best_ptr = ptr_candidates
                .iter()
                .find(|t| !matches!(t, NirType::Ptr(inner) if **inner == NirType::Unknown))
                .unwrap_or(&ptr_candidates[0]);
            return (*best_ptr).clone();
        }

        // Prefer integer types over Bool for disagreement resolution, else
        // fall back to the first non-Unknown candidate.
        let int_candidates: Vec<_> = candidates
            .iter()
            .filter(|t| matches!(t, NirType::Int { .. }))
            .collect();
        if !int_candidates.is_empty() && int_candidates.iter().all(|t| *t == int_candidates[0]) {
            int_candidates[0]
        } else {
            &candidates[0]
        }
    };
    // Disagreeing candidates say nothing against the wider writes that reach a
    // returned variable, so every integer choice is raised to them.
    widen_to_reaching_assignments(chosen, body, defs, known_binding_types)
}

/// A returned integer literal: its value and the width of the register image it
/// was written as.
#[derive(Clone, Copy)]
struct ReturnLiteral {
    value: i64,
    bits: u32,
}

impl ReturnLiteral {
    /// Whether a `width`-bit return hands back what the machine wrote.
    ///
    /// `mov eax, -1` is `4294967295` in a 64-bit register and fits 32 bits.
    /// `mov rax, -1` sets all 64 and fits nothing narrower: a negative literal
    /// is not a small one.
    fn fits(self, width: u32) -> bool {
        self.bits <= width || u64::BITS - self.image().leading_zeros() <= width
    }

    /// The bits the machine wrote.
    fn image(self) -> u64 {
        (self.value as u64) & (u64::MAX >> (u64::BITS - self.bits.clamp(1, 64)))
    }

    /// Whether the literal reads as a negative number of `width` bits.
    fn is_negative_at(self, width: u32) -> bool {
        (1..=64).contains(&width) && self.fits(width) && self.image() >> (width - 1) == 1
    }
}

/// Raise an integer return type until it can hold every literal returned.
///
/// A byte or a flag beside a wider literal is an `int`, not a narrower type: a
/// register return has at least 32 bits, and `narrow_zero_extended_return_width`
/// reads sub-register evidence that way too.
///
/// A literal that is negative at the new width, or at 32 bits, makes the type
/// signed: an `int` function returns -5, not 4294967291. A narrower value keeps
/// its meaning there whether it is read as signed or not.
fn hold_literals(chosen: NirType, literals: &[ReturnLiteral]) -> NirType {
    let Some(bits) = value_bits(&chosen) else {
        return chosen;
    };
    let mut signed = matches!(chosen, NirType::Int { signed: true, .. });
    let mut width = bits;
    if literals.iter().any(|l| l.bits > bits) && bits < 32 {
        (width, signed) = (32, true);
    } else if chosen == NirType::Bool {
        return chosen;
    }
    if literals.iter().any(|l| !l.fits(width)) {
        width = 64;
    }
    let negative = literals.iter().any(|l| l.is_negative_at(width));
    NirType::Int {
        bits: width,
        signed: signed || (negative && (width > bits || width == 32)),
    }
}

/// A returned variable's type comes from its first definition (`defs` keeps one
/// entry per name), but every assignment to it can reach the return. A join
/// register written by a 32-bit computation on one path and a 64-bit value on
/// another (`cmov` of an argument over a 32-bit result) would otherwise be
/// typed by whichever write came first, and the return would be narrower than
/// a value that reaches it. Raise an integer return to the widest integer type
/// any assignment to a returned variable produces; the later narrowing passes
/// still lower it when every arm carries zero-extension evidence.
fn widen_to_reaching_assignments(
    chosen: &NirType,
    body: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> NirType {
    let NirType::Int { bits, .. } = chosen else {
        return chosen.clone();
    };
    let mut returned = HashSet::default();
    collect_returned_var_names(body, &mut returned);
    let mut names: Vec<_> = returned.into_iter().collect();
    names.sort();
    let mut widest = chosen.clone();
    let mut widest_bits = *bits;
    let mut memo = HashMap::default();
    for name in names {
        let slot_bits = match known_binding_types.get(&name) {
            Some(NirType::Int { bits: slot, .. }) => *slot,
            _ => u32::MAX,
        };
        for rhs in returned_var_writes(body, &name).into_iter().flatten() {
            let Some(mut ty @ NirType::Int { mut bits, .. }) = reaching_int_type(
                rhs,
                body,
                defs,
                known_binding_types,
                &mut HashSet::default(),
                &mut memo,
            ) else {
                continue;
            };
            if bits > slot_bits
                && let Some(slot @ NirType::Int { .. }) = known_binding_types.get(&name)
            {
                bits = slot_bits;
                ty = slot.clone();
            }
            if bits > widest_bits {
                widest_bits = bits;
                widest = ty;
            }
        }
    }
    widest
}

/// Widest integer type among the values `expr` can evaluate to, looking through
/// a `Select`'s arms and a variable's own writes. A declared 64-bit register
/// that only ever holds zero-extended 32-bit results is not a 64-bit value, so
/// an unsigned widening cast and a variable assigned only such values count at
/// the width of what they carry; a parameter or a variable with no write in the
/// body counts at its declared width.
fn reaching_int_type(
    expr: &PreHirExpr,
    body: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
    visiting: &mut HashSet<String>,
    memo: &mut HashMap<String, Option<NirType>>,
) -> Option<NirType> {
    fn wider(a: Option<NirType>, b: Option<NirType>) -> Option<NirType> {
        match (a, b) {
            (Some(NirType::Int { bits: x, .. }), Some(t @ NirType::Int { bits: y, .. }))
                if y > x =>
            {
                Some(t)
            }
            (a @ Some(_), _) => a,
            (None, b) => b,
        }
    }
    // An operation's result is cut to the width it is typed at.
    fn cut_to(ty: &NirType, value: Option<NirType>) -> Option<NirType> {
        match (&value, ty) {
            (Some(NirType::Int { bits, .. }), NirType::Int { bits: own, .. }) if bits > own => {
                Some(ty.clone())
            }
            _ => value,
        }
    }
    match expr {
        PreHirExpr::Select {
            then_expr,
            else_expr,
            ..
        } => wider(
            reaching_int_type(then_expr, body, defs, known_binding_types, visiting, memo),
            reaching_int_type(else_expr, body, defs, known_binding_types, visiting, memo),
        ),
        // An unsigned widening cast is the zero-extension convention used by the
        // rest of return recovery (`zero_extended_return_candidate_type`): the
        // value carries the inner width. A signed widening cast keeps the sign
        // bits and so the outer width.
        PreHirExpr::Cast {
            ty:
                ty @ NirType::Int {
                    bits: outer,
                    signed: false,
                },
            expr: inner,
        } => match reaching_int_type(inner, body, defs, known_binding_types, visiting, memo) {
            Some(inner_ty @ NirType::Int { bits, .. }) if bits < *outer => Some(inner_ty),
            _ => Some(ty.clone()),
        },
        PreHirExpr::Var(name) => {
            let declared = || match known_binding_types.get(name) {
                Some(ty @ NirType::Int { .. }) => Some(ty.clone()),
                Some(_) => None,
                None => {
                    let mut visited = HashSet::default();
                    match infer_type_for_binding(name, defs, known_binding_types, &mut visited) {
                        ty @ NirType::Int { .. } => Some(ty),
                        _ => None,
                    }
                }
            };
            if let Some(done) = memo.get(name) {
                return done.clone();
            }
            if !visiting.insert(name.clone()) {
                return None;
            }
            let mut writes = Vec::new();
            collect_var_assign_rhs(body, name, &mut writes);
            // Zero-extending a register in place adds nothing to what the
            // other writes left in it; sign-extending it does.
            writes.retain(|rhs| !is_zero_extending_self_view(name, rhs));
            let result = if writes.is_empty() {
                declared()
            } else {
                writes
                    .into_iter()
                    .map(|rhs| {
                        reaching_int_type(rhs, body, defs, known_binding_types, visiting, memo)
                    })
                    .fold(None, wider)
                    .map(|written| match (&written, declared()) {
                        // A slot cannot hold more than its declared width.
                        (NirType::Int { bits: w, .. }, Some(d @ NirType::Int { bits: db, .. }))
                            if db < *w =>
                        {
                            d
                        }
                        _ => written,
                    })
            };
            visiting.remove(name);
            memo.insert(name.clone(), result.clone());
            result
        }
        // Arithmetic on a register typed at register width is typed at register
        // width whether the instruction was 32 or 64 bits, so its own type says
        // nothing more; it is as wide as its operands, up to the type.
        // Multiplication and left shift grow their operand, so they keep their
        // own width.
        PreHirExpr::Binary {
            op,
            lhs,
            rhs,
            ty: ty @ NirType::Int { .. },
        } => match op {
            PreHirBinaryOp::Mul | PreHirBinaryOp::Shl => Some(ty.clone()),
            PreHirBinaryOp::Shr | PreHirBinaryOp::Sar => cut_to(
                ty,
                reaching_int_type(lhs, body, defs, known_binding_types, visiting, memo),
            ),
            _ => cut_to(
                ty,
                wider(
                    reaching_int_type(lhs, body, defs, known_binding_types, visiting, memo),
                    reaching_int_type(rhs, body, defs, known_binding_types, visiting, memo),
                ),
            ),
        },
        PreHirExpr::Unary {
            expr: inner,
            ty: ty @ NirType::Int { .. },
            ..
        } => cut_to(
            ty,
            reaching_int_type(inner, body, defs, known_binding_types, visiting, memo),
        ),
        // A call's result type is the call site's placeholder (the default word
        // for a callee not yet typed), not evidence of what the callee returns.
        PreHirExpr::Call { .. } => None,
        // A constant is typed at register width by the lifter whatever it holds;
        // one that fits in 32 bits carries no more.
        PreHirExpr::Const(value, NirType::Int { bits, .. })
            if *bits > 32 && (*value as u64) <= u64::from(u32::MAX) =>
        {
            Some(NirType::Int {
                bits: 32,
                signed: false,
            })
        }
        other => match expr_type(other) {
            ty @ NirType::Int { .. } => Some(ty),
            _ => None,
        },
    }
}

/// `(T)name` with an unsigned `T`, as an assignment to `name`.
fn is_zero_extending_self_view(name: &str, rhs: &PreHirExpr) -> bool {
    let unsigned = matches!(
        rhs,
        PreHirExpr::Cast {
            ty: NirType::Int { signed: false, .. },
            ..
        }
    );
    unsigned && reaching_returns::is_self_view(name, rhs)
}

/// Whether any write to `name` in `body` can carry more than `bits` bits.
fn wider_write_reaches(
    name: &str,
    bits: u32,
    body: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> bool {
    // A slot declared narrower than `bits` is cut to its own width on every write.
    let slot_bits = match known_binding_types.get(name) {
        Some(NirType::Int { bits: slot, .. }) => *slot,
        _ => u32::MAX,
    };
    let mut memo = HashMap::default();
    returned_var_writes(body, name)
        .into_iter()
        .flatten()
        .any(|rhs| {
            matches!(
                reaching_int_type(
                    rhs,
                    body,
                    defs,
                    known_binding_types,
                    &mut HashSet::default(),
                    &mut memo,
                ),
                Some(NirType::Int { bits: w, .. }) if w.min(slot_bits) > bits
            )
        })
}

/// Preserve a pointer return when the builder's scalar return seed only sees
/// representation-preserving integer casts around a proven pointer binding.
///
/// The builder has to seed a return type from the expression tree before the
/// binding/type fixed point runs, so `return (word)(ptr)` initially looks like
/// an integer even when `ptr` is already known to be `Ptr(T)`.  Only a complete
/// cast-only chain is eligible here: arithmetic, bitwise operations, loads,
/// comparisons, and calls deliberately provide no pointer-return evidence.
/// A zero constant is neutral when another return path supplies the pointer
/// candidate, which covers the usual pointer-or-NULL shape.
pub(super) fn promote_pointer_return_from_casts(
    return_type: &mut NirType,
    surface_return_type_name: &Option<String>,
    body: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> bool {
    if surface_return_type_name.is_some()
        || matches!(
            return_type,
            NirType::Bool
                | NirType::Ptr(_)
                | NirType::Aggregate { .. }
                | NirType::Float { .. }
                | NirType::Vector(_)
        )
    {
        return false;
    }

    let mut candidate = None;
    let mut saw_pointer = false;
    let mut saw_non_pointer = false;
    let mut saw_bare_return = false;
    collect_pointer_return_evidence(
        body,
        defs,
        known_binding_types,
        &mut candidate,
        &mut saw_pointer,
        &mut saw_non_pointer,
        &mut saw_bare_return,
    );

    let Some(candidate) = candidate else {
        return false;
    };
    if !saw_pointer || saw_non_pointer || saw_bare_return || returns_nonzero_literal(body) {
        return false;
    }

    let changed = *return_type != candidate;
    if changed {
        *return_type = candidate;
    }
    changed
}

/// Whether a variable is returned that a non-zero literal was assigned to last,
/// on some path. `defs` has only the first assignment of a name, which need
/// not reach the return: `x = p; ... x = -1; return x;` returns no pointer.
fn returns_nonzero_literal(body: &[PreHirStmt]) -> bool {
    let reaching = reaching_returns::assignments_reaching_returns(body);
    let mut writes = reaching.returns.values().flat_map(|(_, writes)| writes);
    writes.any(|rhs| integer_literal(rhs).is_some_and(|literal| literal.value != 0))
}

fn collect_pointer_return_evidence(
    stmts: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
    candidate: &mut Option<NirType>,
    saw_pointer: &mut bool,
    saw_non_pointer: &mut bool,
    saw_bare_return: &mut bool,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Return(Some(expr), _) => {
                if let Some(pointer_ty) = pointer_return_type_for_expr(
                    expr,
                    defs,
                    known_binding_types,
                    &mut HashSet::default(),
                ) {
                    *saw_pointer = true;
                    if candidate.is_none() {
                        *candidate = Some(pointer_ty);
                    } else if candidate.as_ref() != Some(&pointer_ty) {
                        *saw_non_pointer = true;
                    }
                } else if !is_zero_constant_return(expr) {
                    *saw_non_pointer = true;
                }
            }
            PreHirStmt::Return(None, _) => *saw_bare_return = true,
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => collect_pointer_return_evidence(
                body,
                defs,
                known_binding_types,
                candidate,
                saw_pointer,
                saw_non_pointer,
                saw_bare_return,
            ),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_pointer_return_evidence(
                    then_body,
                    defs,
                    known_binding_types,
                    candidate,
                    saw_pointer,
                    saw_non_pointer,
                    saw_bare_return,
                );
                collect_pointer_return_evidence(
                    else_body,
                    defs,
                    known_binding_types,
                    candidate,
                    saw_pointer,
                    saw_non_pointer,
                    saw_bare_return,
                );
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_pointer_return_evidence(
                        &case.body,
                        defs,
                        known_binding_types,
                        candidate,
                        saw_pointer,
                        saw_non_pointer,
                        saw_bare_return,
                    );
                }
                collect_pointer_return_evidence(
                    default,
                    defs,
                    known_binding_types,
                    candidate,
                    saw_pointer,
                    saw_non_pointer,
                    saw_bare_return,
                );
            }
            _ => {}
        }
    }
}

fn pointer_return_type_for_expr(
    expr: &PreHirExpr,
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
    visited: &mut HashSet<String>,
) -> Option<NirType> {
    match expr {
        PreHirExpr::Var(name) => {
            pointer_return_type_for_binding(name, defs, known_binding_types, visited)
        }
        PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => Some(expr_type(expr)),
        PreHirExpr::Cast {
            ty: NirType::Int { .. },
            expr: inner,
        } => pointer_return_type_for_expr(inner, defs, known_binding_types, visited),
        _ => None,
    }
}

fn pointer_return_type_for_binding(
    name: &str,
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
    visited: &mut HashSet<String>,
) -> Option<NirType> {
    if !visited.insert(name.to_owned()) {
        return None;
    }
    if let Some(ty @ NirType::Ptr(_)) = known_binding_types.get(name) {
        return Some(ty.clone());
    }
    match defs.get(name) {
        Some(DefEntry::Alias(source)) => {
            pointer_return_type_for_binding(source, defs, known_binding_types, visited)
        }
        Some(DefEntry::TypedAlias { source, ty }) => {
            if matches!(ty, NirType::Ptr(_)) {
                Some(ty.clone())
            } else {
                pointer_return_type_for_binding(source, defs, known_binding_types, visited)
            }
        }
        Some(DefEntry::Known(ty) | DefEntry::Derived { ty, .. })
            if matches!(ty, NirType::Ptr(_)) =>
        {
            Some(ty.clone())
        }
        _ => None,
    }
}

fn is_zero_constant_return(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Const(value, _) => *value == 0,
        PreHirExpr::Cast { expr, .. } => is_zero_constant_return(expr),
        _ => false,
    }
}

/// One returned value's type, and its value when the returned expression is an
/// integer literal.
///
/// A literal's type is the width of the register the p-code wrote, not the
/// width of the function's value (`mov eax, -1` and a genuine 64-bit
/// `4294967295` are the same constant), so it is evidence about what the return
/// must be able to hold, not a vote for its width.
struct ReturnCandidate {
    ty: NirType,
    literal: Option<ReturnLiteral>,
}

/// An integer or bool literal expression, `None` for anything else.
fn integer_literal(expr: &PreHirExpr) -> Option<ReturnLiteral> {
    let PreHirExpr::Const(value, ty) = expr else {
        return None;
    };
    let bits = match ty {
        NirType::Int { bits, .. } => *bits,
        NirType::Bool => 1,
        _ => return None,
    };
    Some(ReturnLiteral {
        value: *value,
        bits,
    })
}

/// What the assignments reaching one `return x` say about it.
#[derive(Clone)]
struct ReachingReturn {
    /// The type every reaching assignment gives `x`.
    ty: NirType,
    /// When every reaching assignment is an integer literal, those literals:
    /// `x = 4294967295; ... return x;` returns a literal as surely as `return
    /// 4294967295;` does, and constrains the return type the same way.
    literals: Vec<ReturnLiteral>,
}

/// Each `return x` decided by the assignments that reach it, keyed by the
/// address of the returned `x` expression. Only where every reaching assignment
/// gives the same known type; anything else is left to `defs` (the first
/// assignment).
type ReachingReturnTypes = HashMap<*const PreHirExpr, ReachingReturn>;

fn reaching_return_types(
    body: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> ReachingReturnTypes {
    let mut out = ReachingReturnTypes::default();
    if !first_definition_reading_disagrees(body, defs, known_binding_types) {
        return out;
    }
    let reaching = reaching_returns::assignments_reaching_returns(body);
    let typing = AssignmentTyping {
        defs,
        known_binding_types,
        views: &reaching.views,
    };
    for (stmt, (name, rhss)) in &reaching.returns {
        let Some(ty) = typing.agreed_type(name, rhss, 0) else {
            continue;
        };
        let literals: Option<Vec<ReturnLiteral>> =
            rhss.iter().map(|rhs| integer_literal(rhs)).collect();
        out.insert(
            *stmt,
            ReachingReturn {
                ty,
                literals: literals.unwrap_or_default(),
            },
        );
    }
    out
}

/// Whether the returns, each variable typed by its first assignment, vote for
/// more than one type (literals do not vote when anything else does). Only
/// then does the old reading fall back to whichever return comes first, which
/// is the order dependence the reaching reading removes. Where the old reading
/// agrees it is kept: a reaching type that differs there exposes what the body
/// already gets wrong (a value the returned register no longer holds after a
/// later call) rather than fixing an order dependence, so it is left alone.
fn first_definition_reading_disagrees(
    body: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> bool {
    let mut all = Vec::new();
    collect_return_types(
        body,
        defs,
        known_binding_types,
        &ReachingReturnTypes::default(),
        &mut all,
    );
    let has_non_literal = all.iter().any(|c| c.literal.is_none());
    let mut voting = all
        .iter()
        .filter(|c| !has_non_literal || c.literal.is_none())
        .map(|c| &c.ty);
    match voting.next() {
        Some(first) => voting.any(|ty| ty != first),
        None => false,
    }
}

/// Types assignments the way `defs` would type each were it the first, but
/// sees through a zero-extending self-view to the value it carries.
struct AssignmentTyping<'a, 'b> {
    defs: &'a HashMap<String, DefEntry>,
    known_binding_types: &'a HashMap<String, NirType>,
    views: &'a HashMap<*const PreHirExpr, Vec<&'b PreHirExpr>>,
}

impl AssignmentTyping<'_, '_> {
    /// A chain of self-views longer than this is typed by its last view.
    const MAX_VIEW_DEPTH: usize = 8;

    /// The known type all of `rhss` give `name`, if they agree on one.
    fn agreed_type(&self, name: &str, rhss: &[&PreHirExpr], depth: usize) -> Option<NirType> {
        let mut types = rhss
            .iter()
            .map(|rhs| self.assignment_type(name, rhs, depth));
        let first = types.next()?;
        (first != NirType::Unknown && types.all(|ty| ty == first)).then_some(first)
    }

    /// The type one assignment `name = rhs` gives `name`.
    fn assignment_type(&self, name: &str, rhs: &PreHirExpr, depth: usize) -> NirType {
        let follow = |source: &str| {
            let mut visited = HashSet::default();
            visited.insert(name.to_owned());
            infer_type_for_binding(source, self.defs, self.known_binding_types, &mut visited)
        };
        let declared = || {
            self.known_binding_types
                .get(name)
                .cloned()
                .unwrap_or(NirType::Unknown)
        };
        match rhs {
            PreHirExpr::Var(source) => follow(source),
            PreHirExpr::Cast { ty, expr } if matches!(expr.as_ref(), PreHirExpr::Var(_)) => {
                match (ty, expr.as_ref()) {
                    (NirType::Unknown, PreHirExpr::Var(source)) => follow(source),
                    _ => self
                        .zero_extended_value(name, rhs, ty, depth)
                        .unwrap_or_else(|| ty.clone()),
                }
            }
            other => match expr_type(other) {
                NirType::Unknown => declared(),
                ty => ty,
            },
        }
    }

    /// For a self-view `name = (T)name` that zero-extends (`T` unsigned and
    /// wider than every value reaching it, which agree on one integer type):
    /// that narrower type. The upper bits the view adds are zero, so the value
    /// is the narrower one; `narrow_zero_extended_return_width` reads a
    /// `return (T)x` the same way.
    fn zero_extended_value(
        &self,
        name: &str,
        view: &PreHirExpr,
        view_ty: &NirType,
        depth: usize,
    ) -> Option<NirType> {
        let NirType::Int {
            bits: view_bits,
            signed: false,
        } = view_ty
        else {
            return None;
        };
        if depth >= Self::MAX_VIEW_DEPTH {
            return None;
        }
        let earlier = self.views.get(&(view as *const PreHirExpr))?;
        let carried = self.agreed_type(name, earlier, depth + 1)?;
        matches!(carried, NirType::Int { bits, .. } if bits < *view_bits).then_some(carried)
    }
}

/// Collect all non-Unknown return expression types from a statement list.
fn collect_return_types(
    stmts: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
    reaching: &ReachingReturnTypes,
    out: &mut Vec<ReturnCandidate>,
) {
    let mut returned = Vec::new();
    collect_all_return_exprs(stmts, &mut returned);
    for expr in returned {
        out.extend(return_candidates(expr, defs, known_binding_types, reaching));
    }
}

/// What one `return expr` says about the return type: nothing (`Unknown`), one
/// typed candidate, or, for a variable only literals reach, those literals.
fn return_candidates(
    expr: &PreHirExpr,
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
    reaching: &ReachingReturnTypes,
) -> Vec<ReturnCandidate> {
    let binding_type = |name: &str| {
        let mut visited = HashSet::default();
        infer_type_for_binding(name, defs, known_binding_types, &mut visited)
    };
    let ty = match expr {
        PreHirExpr::Var(name) => match reaching.get(&(expr as *const PreHirExpr)) {
            Some(ReachingReturn { literals, ty }) if !literals.is_empty() => {
                return literals
                    .iter()
                    .map(|&literal| ReturnCandidate {
                        ty: ty.clone(),
                        literal: Some(literal),
                    })
                    .collect();
            }
            Some(ReachingReturn { ty, .. }) => ty.clone(),
            None => binding_type(name),
        },
        PreHirExpr::AddressOfLocal(name) => NirType::Ptr(Box::new(binding_type(name))),
        PreHirExpr::AddressOfGlobal(_) => NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: false,
        })),
        other => expr_type(other),
    };
    if ty == NirType::Unknown {
        return Vec::new();
    }
    vec![ReturnCandidate {
        ty,
        literal: integer_literal(expr),
    }]
}

fn zero_extended_return_candidate_type(
    expr: &PreHirExpr,
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> Option<NirType> {
    match expr {
        PreHirExpr::Cast { ty, expr: inner } => {
            let NirType::Int {
                bits: outer_bits,
                signed: false,
            } = ty
            else {
                return None;
            };
            // Sub-64-bit unsigned cast: the outer type is itself a narrow return candidate.
            // (On x86-64, 32-bit values written to EAX implicitly zero-extend to RAX; the
            // ZExt to u64 may have been stripped by an earlier normalization pass.)
            if *outer_bits < 64 {
                return Some(ty.clone());
            }
            // 64-bit unsigned cast (explicit ZExt): recurse into the inner expression to
            // find the narrower source type.
            let inner_ty = match inner.as_ref() {
                PreHirExpr::Var(name)
                | PreHirExpr::AddressOfGlobal(name)
                | PreHirExpr::AddressOfLocal(name) => {
                    zero_extended_return_candidate_type_for_binding(
                        name,
                        defs,
                        known_binding_types,
                    )?
                }
                other => expr_type(other),
            };
            match inner_ty {
                NirType::Int {
                    bits: inner_bits, ..
                } if inner_bits < *outer_bits => Some(inner_ty),
                _ => None,
            }
        }
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfGlobal(name)
        | PreHirExpr::AddressOfLocal(name) => {
            // Prefer multi-assign aggregation when available via defs map alone first;
            // full body scan is applied in `collect_zero_extended_return_candidates_stmt`.
            let ty =
                zero_extended_return_candidate_type_for_binding(name, defs, known_binding_types)?;
            match ty {
                NirType::Int { bits, .. } if bits < 64 => Some(ty),
                _ => None,
            }
        }
        PreHirExpr::Select {
            then_expr,
            else_expr,
            ..
        } => {
            // Nested ternary return values (signum-style): combine arm candidates.
            let then_ty =
                zero_extended_return_candidate_type(then_expr, defs, known_binding_types)?;
            let else_ty =
                zero_extended_return_candidate_type(else_expr, defs, known_binding_types)?;
            Some(prefer_narrow_return_candidate(Some(then_ty), else_ty))
        }
        other => {
            // 64-bit integer constant whose u64 value fits in 32 bits:
            // treat as a zero-extended (or sign-extended) 32-bit return candidate.
            if let PreHirExpr::Const(value, NirType::Int { bits: 64, .. }) = other {
                let v = *value as u64;
                if v <= 0xFFFF_FFFF {
                    let signed = v >= 0x8000_0000;
                    return Some(NirType::Int { bits: 32, signed });
                }
            }
            // Also accept unsigned-32 Const typed as u32 (printer still shows large decimals).
            if let PreHirExpr::Const(
                value,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            ) = other
            {
                let v = *value as u64;
                if v <= 0xFFFF_FFFF {
                    let signed = v >= 0x8000_0000;
                    return Some(NirType::Int { bits: 32, signed });
                }
            }
            match expr_type(other) {
                ty @ NirType::Int { bits, .. } if bits < 64 => Some(ty),
                _ => None,
            }
        }
    }
}

fn zero_extended_return_candidate_type_for_binding(
    name: &str,
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> Option<NirType> {
    let mut current = name.to_owned();
    let mut visited = HashSet::default();
    let mut best = None;

    loop {
        if !visited.insert(current.clone()) {
            return best;
        }
        if let Some(ty @ NirType::Int { bits, .. }) = known_binding_types.get(&current) {
            if *bits < 64 {
                best = Some(prefer_narrow_return_candidate(best, ty.clone()));
            }
        }
        match defs.get(&current) {
            Some(DefEntry::Known(ty @ NirType::Int { bits, .. })) => {
                if *bits < 64 {
                    best = Some(prefer_narrow_return_candidate(best, ty.clone()));
                }
                // First-def may be a wide u64 (Select/const temp). Keep scanning alias only;
                // multi-assign aggregation happens in `aggregate_return_temp_candidates`.
                return best.or_else(|| {
                    // Wide Known(u64) alone is not a narrow candidate.
                    None
                });
            }
            Some(DefEntry::Known(_)) | None => return best,
            Some(DefEntry::Alias(src)) => {
                current = src.clone();
            }
            Some(DefEntry::TypedAlias { source, ty }) => {
                if let NirType::Int { bits, .. } = ty
                    && *bits < 64
                {
                    best = Some(prefer_narrow_return_candidate(best, ty.clone()));
                }
                current = source.clone();
            }
            Some(DefEntry::Derived { ty, .. }) => {
                if let NirType::Int { bits, .. } = ty
                    && *bits < 64
                {
                    best = Some(prefer_narrow_return_candidate(best, ty.clone()));
                }
                return best;
            }
        }
    }
}

/// Aggregate i32-compatible candidates across *all* assignments to a returned temp.
/// First-def-only maps miss later `x = INT_MIN` / `x = -1` arms (signum/saturating_add).
fn aggregate_return_temp_candidates(
    name: &str,
    stmts: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> Option<NirType> {
    aggregate_return_temp_candidates_guarded(
        name,
        stmts,
        defs,
        known_binding_types,
        &mut HashSet::default(),
    )
}

fn aggregate_return_temp_candidates_guarded(
    name: &str,
    stmts: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
    visiting: &mut HashSet<String>,
) -> Option<NirType> {
    if !visiting.insert(name.to_owned()) {
        return None;
    }
    let mut rhss = Vec::new();
    collect_var_assign_rhs(stmts, name, &mut rhss);
    if rhss.is_empty() {
        return zero_extended_return_candidate_type_for_binding(name, defs, known_binding_types);
    }
    // Multi-assign aggregation is only for return-join patterns that carry
    // high-bit (signed) 32-bit constants or Select arms. Plain loop accumulators
    // (x=0; x=x+c) must keep their wide type.
    if !rhss.iter().any(|rhs| rhs_has_i32_sign_bit_evidence(rhs)) {
        let first_def =
            zero_extended_return_candidate_type_for_binding(name, defs, known_binding_types)?;
        // The first definition says what one write produces. A later write
        // that can carry more bits (a `cmov` of a 64-bit argument over a
        // 32-bit result) reaches the return too, so there is no narrow
        // evidence for the whole variable.
        let NirType::Int { bits, .. } = first_def else {
            return Some(first_def);
        };
        let wider_write_reaches = wider_write_reaches(name, bits, stmts, defs, known_binding_types);
        return (!wider_write_reaches).then_some(first_def);
    }
    let mut best = None;
    for rhs in rhss {
        let ty = match rhs {
            PreHirExpr::Var(src)
            | PreHirExpr::AddressOfGlobal(src)
            | PreHirExpr::AddressOfLocal(src) => {
                aggregate_return_temp_candidates_guarded(
                    src,
                    stmts,
                    defs,
                    known_binding_types,
                    visiting,
                )
                .or_else(|| zero_extended_return_candidate_type(rhs, defs, known_binding_types))
                // Fall back: plain scalar temps assigned only small constants (e.g. local_4=0)
                // still contribute an unsigned i32 arm so signed join temps can narrow.
                .or_else(|| i32_compatible_const_leaf_type(rhs))
                .or_else(|| {
                    // Last resort for unsigned narrowable leaves without high-bit evidence.
                    Some(NirType::Int {
                        bits: 32,
                        signed: false,
                    })
                })?
            }
            other => zero_extended_return_candidate_type(other, defs, known_binding_types)
                .or_else(|| i32_compatible_const_leaf_type(other))?,
        };
        best = Some(prefer_narrow_return_candidate(best, ty));
    }
    best
}

fn i32_compatible_const_leaf_type(expr: &PreHirExpr) -> Option<NirType> {
    match expr {
        PreHirExpr::Const(value, NirType::Int { bits: 32 | 64, .. }) => {
            let v = *value as u64;
            if v <= 0xFFFF_FFFF {
                Some(NirType::Int {
                    bits: 32,
                    signed: v >= 0x8000_0000,
                })
            } else {
                None
            }
        }
        PreHirExpr::Cast { expr, .. } => i32_compatible_const_leaf_type(expr),
        _ => None,
    }
}

fn rhs_has_i32_sign_bit_evidence(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Const(value, NirType::Int { bits: 32 | 64, .. }) => {
            let v = *value as u64;
            v <= 0xFFFF_FFFF && v >= 0x8000_0000
        }
        // `neg` of setnz (signum ≤0 path) yields -1 / 0 in full EAX — signed i32.
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Neg,
            ..
        } => true,
        PreHirExpr::Select {
            then_expr,
            else_expr,
            ..
        } => rhs_has_i32_sign_bit_evidence(then_expr) || rhs_has_i32_sign_bit_evidence(else_expr),
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            rhs_has_i32_sign_bit_evidence(expr)
        }
        _ => false,
    }
}

/// The assignments to `name` that can reach a `return name`: every write that
/// is not overwritten on every path before the return. A register reused as
/// scratch (a call result, then a 32-bit result written over it) must not make
/// the return as wide as the write that the return can no longer see.
/// Unstructured control flow (labels, gotos, break, continue) makes the walk
/// give up (`None`): which writes reach a return is then not known, and the
/// caller leaves the return type as it was rather than widening it by writes
/// that may not reach it.
fn returned_var_writes<'a>(body: &'a [PreHirStmt], name: &str) -> Option<Vec<&'a PreHirExpr>> {
    type Flow<'a> = Option<Vec<&'a PreHirExpr>>;
    fn merge<'a>(a: Flow<'a>, b: Flow<'a>) -> Flow<'a> {
        match (a, b) {
            (None, o) | (o, None) => o,
            (Some(mut x), Some(y)) => {
                for e in y {
                    if !x.iter().any(|seen| std::ptr::eq(*seen, e)) {
                        x.push(e);
                    }
                }
                Some(x)
            }
        }
    }
    fn loop_writes<'a>(
        body: &'a [PreHirStmt],
        update: Option<&'a PreHirStmt>,
        name: &str,
    ) -> Flow<'a> {
        let mut all = Vec::new();
        collect_var_assign_rhs(body, name, &mut all);
        if let Some(u) = update {
            collect_var_assign_rhs_stmt(u, name, &mut all);
        }
        Some(all)
    }
    fn walk<'a>(
        stmts: &'a [PreHirStmt],
        name: &str,
        mut flow: Flow<'a>,
        found: &mut Vec<&'a PreHirExpr>,
    ) -> Option<Flow<'a>> {
        for stmt in stmts {
            flow = walk_stmt(stmt, name, flow, found)?;
        }
        Some(flow)
    }
    fn walk_stmt<'a>(
        stmt: &'a PreHirStmt,
        name: &str,
        flow: Flow<'a>,
        found: &mut Vec<&'a PreHirExpr>,
    ) -> Option<Flow<'a>> {
        Some(match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n),
                rhs,
                ..
            } if n == name => flow.map(|_| vec![rhs]),
            PreHirStmt::Return(Some(PreHirExpr::Var(n)), _) if n == name => {
                for e in flow.into_iter().flatten() {
                    if !found.iter().any(|seen| std::ptr::eq(*seen, e)) {
                        found.push(e);
                    }
                }
                None
            }
            PreHirStmt::Return(..) => None,
            PreHirStmt::Block(body) => walk(body, name, flow, found)?,
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                let t = walk(then_body, name, flow.clone(), found)?;
                let e = walk(else_body, name, flow, found)?;
                merge(t, e)
            }
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                // Every write in the body can reach the loop head on a later
                // iteration; one walk over that superset keeps the cost linear
                // in loop depth.
                let head = merge(flow, loop_writes(body, None, name));
                let out = walk(body, name, head.clone(), found)?;
                merge(head, out)
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                let flow = match init {
                    Some(i) => walk_stmt(i, name, flow, found)?,
                    None => flow,
                };
                let head = merge(flow, loop_writes(body, update.as_deref(), name));
                let out = walk(body, name, head.clone(), found)?;
                merge(head, out)
            }
            PreHirStmt::Switch { cases, default, .. } => {
                let mut out = flow.clone();
                for case in cases {
                    out = merge(out, walk(&case.body, name, flow.clone(), found)?);
                }
                merge(out, walk(default, name, flow, found)?)
            }
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => return None,
            _ => flow,
        })
    }
    let mut found = Vec::new();
    walk(body, name, Some(Vec::new()), &mut found)?;
    Some(found)
}

fn collect_var_assign_rhs<'a>(stmts: &'a [PreHirStmt], name: &str, out: &mut Vec<&'a PreHirExpr>) {
    for stmt in stmts {
        collect_var_assign_rhs_stmt(stmt, name, out);
    }
}

fn collect_var_assign_rhs_stmt<'a>(
    stmt: &'a PreHirStmt,
    name: &str,
    out: &mut Vec<&'a PreHirExpr>,
) {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(n),
            rhs,
            ..
        } if n == name => out.push(rhs),
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => collect_var_assign_rhs(body, name, out),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            collect_var_assign_rhs(then_body, name, out);
            collect_var_assign_rhs(else_body, name, out);
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                collect_var_assign_rhs(&case.body, name, out);
            }
            collect_var_assign_rhs(default, name, out);
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            if let Some(i) = init {
                collect_var_assign_rhs_stmt(i, name, out);
            }
            if let Some(u) = update {
                collect_var_assign_rhs_stmt(u, name, out);
            }
            collect_var_assign_rhs(body, name, out);
        }
        _ => {}
    }
}

fn prefer_narrow_return_candidate(current: Option<NirType>, candidate: NirType) -> NirType {
    /// ABI integer returns live in a full machine register (32-bit on x86-32,
    /// low 32 of RAX on x64). Prefer 32-bit over both 64-bit zext wrappers and
    /// 8/16-bit setcc lanes.
    fn abi_int_rank(bits: u32) -> u8 {
        match bits {
            32 => 0,
            16 | 8 => 1,
            64 => 2,
            _ => 3,
        }
    }
    match (current, candidate) {
        (
            Some(NirType::Int {
                bits: current_bits,
                signed: current_signed,
            }),
            NirType::Int {
                bits: candidate_bits,
                signed: candidate_signed,
            },
        ) if current_bits == candidate_bits => NirType::Int {
            bits: current_bits,
            signed: current_signed || candidate_signed,
        },
        (
            Some(NirType::Int {
                bits: current_bits,
                signed: current_signed,
            }),
            NirType::Int {
                bits: candidate_bits,
                signed: candidate_signed,
            },
        ) => {
            let signed = current_signed || candidate_signed;
            if abi_int_rank(candidate_bits) < abi_int_rank(current_bits) {
                NirType::Int {
                    bits: candidate_bits.max(32),
                    signed: signed || candidate_bits < 32,
                }
            } else {
                NirType::Int {
                    bits: current_bits.max(if current_bits < 32 { 32 } else { current_bits }),
                    signed: signed || current_bits < 32,
                }
            }
        }
        (Some(current), _) => current,
        (None, NirType::Int { bits, signed }) if bits < 32 => NirType::Int {
            bits: 32,
            signed: signed || bits <= 8,
        },
        (None, candidate) => candidate,
    }
}

/// A narrow candidate for each value returned that has one, and the number of
/// values returned.
fn collect_zero_extended_return_candidates(
    body: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> (Vec<NirType>, usize) {
    let mut returned = Vec::new();
    collect_all_return_exprs(body, &mut returned);
    let reaching = reaching_returns::assignments_reaching_returns(body);
    let mut candidates = Vec::new();
    // `return x` that only non-negative 32-bit literals reach.
    let mut small_literal_returns = 0;
    for expr in &returned {
        let candidate = match expr {
            PreHirExpr::Var(name)
            | PreHirExpr::AddressOfGlobal(name)
            | PreHirExpr::AddressOfLocal(name) => {
                let literal = reaching
                    .returns
                    .get(&(*expr as *const PreHirExpr))
                    .and_then(|(_, writes)| literal_return_candidate(writes));
                let negative = matches!(literal, Some(NirType::Int { signed: true, .. }));
                let known = literal.clone().filter(|_| negative).or_else(|| {
                    returned_variable_candidate(name, expr, body, defs, known_binding_types)
                });
                small_literal_returns += usize::from(known.is_none() && literal.is_some());
                known
            }
            _ => zero_extended_return_candidate_type(expr, defs, known_binding_types),
        };
        candidates.extend(candidate);
    }
    // A small literal can be an address in a 64-bit register. It is an `int`
    // only beside a return that is a signed 32-bit value.
    let negative = candidates
        .iter()
        .find(|ty| matches!(ty, NirType::Int { signed: true, .. }))
        .cloned();
    if let Some(negative) = negative {
        candidates.extend(std::iter::repeat_n(negative, small_literal_returns));
    }
    (candidates, returned.len())
}

fn returned_variable_candidate(
    name: &str,
    returned: &PreHirExpr,
    body: &[PreHirStmt],
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> Option<NirType> {
    aggregate_return_temp_candidates(name, body, defs, known_binding_types).or_else(|| {
        // The first definition names what one write produces; a later write
        // that carries more bits also reaches this return.
        let first_def = zero_extended_return_candidate_type(returned, defs, known_binding_types)?;
        let wide = matches!(
            first_def,
            NirType::Int { bits, .. }
                if wider_write_reaches(name, bits, body, defs, known_binding_types)
        );
        (!wide).then_some(first_def)
    })
}

/// The candidate of a `return x` that only integer literals reach, all of them
/// 32-bit register images, whatever else `x` holds elsewhere: what `return
/// <literal>` gives for each, signed when one of them is negative.
fn literal_return_candidate(writes: &[&PreHirExpr]) -> Option<NirType> {
    let literals: Option<Vec<ReturnLiteral>> =
        writes.iter().map(|rhs| integer_literal(rhs)).collect();
    let literals = literals.filter(|literals| literals.iter().all(|l| l.fits(32)))?;
    Some(NirType::Int {
        bits: 32,
        signed: literals.iter().any(|l| l.is_negative_at(32)),
    })
}

fn strip_zero_extended_return_casts(stmts: &mut [PreHirStmt], narrowed_ty: &NirType) -> bool {
    let mut changed = false;
    for stmt in stmts {
        changed |= strip_zero_extended_return_casts_stmt(stmt, narrowed_ty);
    }
    changed
}

fn strip_zero_extended_return_casts_stmt(stmt: &mut PreHirStmt, narrowed_ty: &NirType) -> bool {
    match stmt {
        // Rewrite register-image constants (64-bit, or 32-bit unsigned) to the
        // narrowed 32-bit type: `return 4294967291` of an `int` is `return -5`.
        PreHirStmt::Return(Some(PreHirExpr::Const(value, const_ty)), _) => {
            let register_image = matches!(
                const_ty,
                NirType::Int { bits: 64, .. }
                    | NirType::Int {
                        bits: 32,
                        signed: false
                    }
            );
            if !register_image || const_ty == narrowed_ty {
                return false;
            }
            let NirType::Int {
                bits: 32,
                signed: narrow_signed,
            } = narrowed_ty
            else {
                return false;
            };
            let v = *value as u64;
            if v <= 0xFFFF_FFFF {
                let u32_val = v as u32;
                *value = if *narrow_signed {
                    (u32_val as i32) as i64
                } else {
                    u32_val as i64
                };
                *const_ty = narrowed_ty.clone();
                true
            } else {
                false
            }
        }
        PreHirStmt::Return(Some(PreHirExpr::Cast { ty, expr }), origin) => {
            let should_strip = matches!(
                (ty, narrowed_ty),
                (
                    NirType::Int {
                        bits: outer_bits,
                        signed: false,
                    },
                    NirType::Int {
                        bits: inner_bits,
                        ..
                    },
                ) if inner_bits < outer_bits
            );
            if should_strip {
                let inner = (**expr).clone();
                *stmt = PreHirStmt::Return(Some(inner), *origin);
                true
            } else {
                false
            }
        }
        PreHirStmt::Block(stmts)
        | PreHirStmt::While { body: stmts, .. }
        | PreHirStmt::DoWhile { body: stmts, .. }
        | PreHirStmt::For { body: stmts, .. } => strip_zero_extended_return_casts(
            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts),
            narrowed_ty,
        ),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            strip_zero_extended_return_casts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                narrowed_ty,
            ) | strip_zero_extended_return_casts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                narrowed_ty,
            )
        }
        PreHirStmt::Switch { cases, default, .. } => {
            let mut changed = false;
            for case in cases {
                changed |= strip_zero_extended_return_casts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    narrowed_ty,
                );
            }
            changed
                | strip_zero_extended_return_casts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    narrowed_ty,
                )
        }
        _ => false,
    }
}

pub(super) fn narrow_zero_extended_return_width(
    func: &mut PreHirFunction,
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
    rederived_int: bool,
) -> bool {
    if func.surface_return_type_name.is_some() {
        return false;
    }
    let NirType::Int {
        bits: return_bits,
        signed,
    } = &func.return_type
    else {
        return false;
    };
    if *signed && !rederived_int {
        return false;
    }
    // Zeros above a value are no part of it where one register holds both. A
    // type of two registers says what the second one holds, a zero as well.
    if *return_bits > 64 {
        return false;
    }
    let (candidates, value_return_count) =
        collect_zero_extended_return_candidates(&func.body, defs, known_binding_types);
    if value_return_count == 0 || candidates.len() != value_return_count {
        return false;
    }
    let NirType::Int {
        bits: candidate_bits,
        ..
    } = candidates[0].clone()
    else {
        return false;
    };
    let candidate_signed = candidates
        .iter()
        .any(|ty| matches!(ty, NirType::Int { signed: true, .. }));
    // setcc/movzx alone can look like an 8-bit return, but x86 ABI integer
    // returns stay in EAX. signum: `setnz al; movzx eax,al; neg eax` must not
    // become `uchar` or `-1` recompiles as `255`.
    // Only allow narrowing 64→32 (implicit EAX zext); never shrink below 32.
    let effective_bits = candidate_bits.max(32);
    if effective_bits > *return_bits
        || candidates.iter().any(|ty| {
            !matches!(
                ty,
                NirType::Int { bits, .. } if *bits == candidate_bits
            )
        })
        || (effective_bits == *return_bits && !candidate_signed && candidate_bits >= 32)
    {
        return false;
    }
    // This pass runs again on a type it settled itself. The candidates above
    // read a variable by its first assignment and miss wider writes in a body
    // with `goto`, so ask again whether the width was kept for a reason.
    if effective_bits < *return_bits {
        let mut all = Vec::new();
        let reaching = reaching_return_types(&func.body, defs, known_binding_types);
        collect_return_types(&func.body, defs, known_binding_types, &reaching, &mut all);
        let wide = kept_wide_type(&all, &func.body, &func.params, defs, known_binding_types);
        if wide.is_some() {
            return false;
        }
    }
    // Sub-32 evidence still contributes signedness, but the ABI width is 32.
    let candidate = NirType::Int {
        bits: effective_bits,
        signed: candidate_signed || candidate_bits < 32,
    };
    func.return_type = candidate.clone();
    strip_zero_extended_return_casts(&mut func.body, &candidate);
    // Rewrite join-temp constants only for signed narrow (signum/INT_MIN paths).
    // Unsigned zext narrow must not rewrite body temps (breaks loop-carried casts).
    if candidate_signed {
        let returned = narrowable_returned_vars(func);
        rewrite_i32_compatible_constants_in_body(
            &mut func.body,
            &candidate,
            &returned,
            known_binding_types,
        );
        for binding in &mut func.locals {
            if returned.contains(&binding.name) {
                binding.ty = candidate.clone();
            }
        }
    }
    true
}

/// Width the signed return is narrowed to (`rewrite_i32_compatible_constants_in_expr`
/// only handles 32-bit targets).
const NARROWED_BITS: i64 = 32;

/// Returned variables whose value is read only through the low bits of the
/// narrowed return: every use is a `return`, a truncating cast, a modular
/// operator (`+ - * & | ^ << ~ -`) whose result is used the same way, or the
/// definition of another such variable. A use that reads upper bits (a compare,
/// division, right shift, store, call argument, widening) keeps the variable
/// wide, with the truncation left at the `return`.
fn narrowable_returned_vars(func: &PreHirFunction) -> HashSet<String> {
    let body = &func.body[..];
    let mut candidates = HashSet::default();
    collect_returned_var_names(body, &mut candidates);
    // A returned global is not a local temporary: its definitions are stores,
    // which keep their width.
    candidates.retain(|name| func.locals.iter().any(|b| &b.name == name));
    // An alias local's initializer (`(T *)(&r + off)`, built by the slot pass)
    // exposes `r` to reads and writes of any width, outside `func.body`.
    let initializers = func
        .locals
        .iter()
        .chain(func.params.iter())
        .filter_map(|binding| binding.initializer.clone())
        .map(|expr| PreHirStmt::Expr(expr, Default::default()))
        .collect::<Vec<_>>();
    let escaped = crate::analysis::defuse::collect_address_taken_locals(&initializers);
    candidates.retain(|name| !escaped.contains(name));
    loop {
        let mut unsafe_vars = HashSet::default();
        narrowing_uses_stmts(body, &candidates, &mut unsafe_vars);
        if unsafe_vars.is_empty() {
            return candidates;
        }
        candidates.retain(|name| !unsafe_vars.contains(name));
    }
}

fn narrowing_uses_stmts(stmts: &[PreHirStmt], safe: &HashSet<String>, bad: &mut HashSet<String>) {
    for stmt in stmts {
        narrowing_uses_stmt(stmt, safe, bad);
    }
}

fn narrowing_uses_stmt(stmt: &PreHirStmt, safe: &HashSet<String>, bad: &mut HashSet<String>) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            let sink = matches!(lhs, PreHirLValue::Var(n) if safe.contains(n));
            narrowing_uses_lvalue(lhs, safe, bad);
            narrowing_uses_expr(rhs, sink, safe, bad);
        }
        PreHirStmt::Return(Some(PreHirExpr::Var(_)), _) => {}
        PreHirStmt::Return(Some(expr), _) => narrowing_uses_expr(expr, true, safe, bad),
        PreHirStmt::Expr(expr, _) => narrowing_uses_expr(expr, false, safe, bad),
        PreHirStmt::VaStart { va_list, .. } => narrowing_uses_expr(va_list, false, safe, bad),
        PreHirStmt::Block(body) => narrowing_uses_stmts(body, safe, bad),
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            narrowing_uses_expr(cond, false, safe, bad);
            narrowing_uses_stmts(body, safe, bad);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                narrowing_uses_stmt(i, safe, bad);
            }
            if let Some(c) = cond {
                narrowing_uses_expr(c, false, safe, bad);
            }
            if let Some(u) = update {
                narrowing_uses_stmt(u, safe, bad);
            }
            narrowing_uses_stmts(body, safe, bad);
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            narrowing_uses_expr(cond, false, safe, bad);
            narrowing_uses_stmts(then_body, safe, bad);
            narrowing_uses_stmts(else_body, safe, bad);
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            narrowing_uses_expr(expr, false, safe, bad);
            for case in cases {
                narrowing_uses_stmts(&case.body, safe, bad);
            }
            narrowing_uses_stmts(default, safe, bad);
        }
        PreHirStmt::Return(None, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

fn narrowing_uses_lvalue(lhs: &PreHirLValue, safe: &HashSet<String>, bad: &mut HashSet<String>) {
    match lhs {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, .. } => narrowing_uses_expr(ptr, false, safe, bad),
        PreHirLValue::Index { base, index, .. } => {
            narrowing_uses_expr(base, false, safe, bad);
            narrowing_uses_expr(index, false, safe, bad);
        }
        PreHirLValue::FieldAccess { base, .. } => narrowing_uses_expr(base, false, safe, bad),
    }
}

/// `low_bits_only`: the value of `expr` is consumed through its low 32 bits.
fn narrowing_uses_expr(
    expr: &PreHirExpr,
    low_bits_only: bool,
    safe: &HashSet<String>,
    bad: &mut HashSet<String>,
) {
    match expr {
        PreHirExpr::Var(name) => {
            if !low_bits_only && safe.contains(name) {
                bad.insert(name.clone());
            }
        }
        PreHirExpr::AddressOfLocal(name) | PreHirExpr::AddressOfGlobal(name) => {
            if safe.contains(name) {
                bad.insert(name.clone());
            }
        }
        PreHirExpr::Const(..) => {}
        PreHirExpr::Binary { op, lhs, rhs, .. } => {
            use PreHirBinaryOp::*;
            match op {
                Add | Sub | Mul | And | Or | Xor => {
                    narrowing_uses_expr(lhs, low_bits_only, safe, bad);
                    narrowing_uses_expr(rhs, low_bits_only, safe, bad);
                }
                Shl => {
                    // The low bits of `x << n` depend on the low bits of `x`
                    // only while `n` stays below the narrowed width.
                    let small = matches!(
                        rhs.as_ref(),
                        PreHirExpr::Const(n, _) if (0..NARROWED_BITS).contains(n)
                    );
                    narrowing_uses_expr(lhs, low_bits_only && small, safe, bad);
                    narrowing_uses_expr(rhs, false, safe, bad);
                }
                _ => {
                    narrowing_uses_expr(lhs, false, safe, bad);
                    narrowing_uses_expr(rhs, false, safe, bad);
                }
            }
        }
        PreHirExpr::Unary {
            op, expr: inner, ..
        } => {
            let modular = matches!(op, PreHirUnaryOp::Neg | PreHirUnaryOp::BitNot);
            narrowing_uses_expr(inner, modular && low_bits_only, safe, bad);
        }
        PreHirExpr::Cast { ty, expr: inner } => {
            // Only an integer conversion keeps "low bits only" through it; a
            // float, bool or pointer conversion reads the whole value.
            let int_cast = matches!(ty, NirType::Int { .. });
            let truncates =
                matches!(ty, NirType::Int { bits, .. } if i64::from(*bits) <= NARROWED_BITS);
            narrowing_uses_expr(inner, int_cast && (truncates || low_bits_only), safe, bad);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            narrowing_uses_expr(cond, false, safe, bad);
            narrowing_uses_expr(then_expr, low_bits_only, safe, bad);
            narrowing_uses_expr(else_expr, low_bits_only, safe, bad);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                narrowing_uses_expr(arg, false, safe, bad);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            narrowing_uses_expr(base, false, safe, bad);
            narrowing_uses_expr(index, false, safe, bad);
        }
        PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => {
            narrowing_uses_expr(inner, false, safe, bad)
        }
    }
}

fn narrow_returned_temp_bindings(func: &mut PreHirFunction, narrowed_ty: &NirType) {
    let mut returned = HashSet::default();
    collect_returned_var_names(&func.body, &mut returned);
    for binding in &mut func.locals {
        if returned.contains(&binding.name) {
            binding.ty = narrowed_ty.clone();
        }
    }
}

/// `has_genuine_narrow_return_evidence`, except that a returned variable whose
/// reaching assignments agree on a type (`returned`) is judged by that type and
/// its declared one, never by its textually first assignment.
fn narrow_return_evidence(
    expr: &PreHirExpr,
    returned: Option<NirType>,
    target_bits: u32,
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> bool {
    let narrow = |ty: Option<&NirType>| matches!(ty, Some(NirType::Int { bits, .. }) if *bits == target_bits);
    match (returned, expr) {
        (Some(ty), PreHirExpr::Var(name)) => {
            narrow(Some(&ty)) || narrow(known_binding_types.get(name))
        }
        _ => has_genuine_narrow_return_evidence(expr, target_bits, defs, known_binding_types),
    }
}

fn has_genuine_narrow_return_evidence(
    expr: &PreHirExpr,
    target_bits: u32,
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> bool {
    match expr {
        PreHirExpr::Cast {
            ty: NirType::Int { bits, .. },
            ..
        } if *bits == target_bits => true,
        PreHirExpr::Load {
            ty: NirType::Int { bits, .. },
            ..
        } if *bits == target_bits => true,
        PreHirExpr::Var(name) => {
            if let Some(NirType::Int { bits, .. }) = known_binding_types.get(name) {
                if *bits == target_bits {
                    return true;
                }
            }
            let mut visited = HashSet::default();
            let ty = infer_type_for_binding(name, defs, known_binding_types, &mut visited);
            matches!(ty, NirType::Int { bits, .. } if bits == target_bits)
        }
        _ => false,
    }
}

fn is_truth_constant(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Const(value, _) => matches!(*value, 0 | 1),
        PreHirExpr::Cast { expr, .. } => is_truth_constant(expr),
        _ => false,
    }
}

/// Whether `expr` can only be 0 or 1 because of how it is built: a constant 0
/// or 1, a comparison, a `Bool` binding, or `&`, `|`, `^`, `!` of such values.
fn is_truth_valued(
    expr: &PreHirExpr,
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
    depth: usize,
) -> bool {
    if depth > 8 {
        return false;
    }
    match expr {
        PreHirExpr::Const(..) => is_truth_constant(expr),
        PreHirExpr::Cast { expr, .. } => {
            is_truth_valued(expr, defs, known_binding_types, depth + 1)
        }
        PreHirExpr::Var(name) => {
            let mut visited = HashSet::default();
            infer_type_for_binding(name, defs, known_binding_types, &mut visited) == NirType::Bool
        }
        PreHirExpr::Unary { op, expr, ty } => {
            *ty == NirType::Bool
                || (matches!(op, PreHirUnaryOp::Not)
                    && is_truth_valued(expr, defs, known_binding_types, depth + 1))
        }
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            use PreHirBinaryOp::*;
            *ty == NirType::Bool
                || match op {
                    Eq | Ne | Lt | Le | Gt | Ge | SLt | SLe | SGt | SGe | LogicalAnd
                    | LogicalOr => true,
                    And | Or | Xor => {
                        is_truth_valued(lhs, defs, known_binding_types, depth + 1)
                            && is_truth_valued(rhs, defs, known_binding_types, depth + 1)
                    }
                    _ => false,
                }
        }
        _ => false,
    }
}

/// Lift sub-32 integer return types to ABI-width 32-bit integers.
///
/// setcc/movzx evidence can leave `return_type = uchar`, which makes `return -1`
/// recompile as `255` (signum ≤0 path: setnz; movzx; neg).
pub(super) fn promote_sub32_abi_return_width(
    func: &mut PreHirFunction,
    defs: &HashMap<String, DefEntry>,
    known_binding_types: &HashMap<String, NirType>,
) -> bool {
    if func.surface_return_type_name.is_some() {
        return false;
    }
    let NirType::Int {
        bits,
        signed: was_signed,
    } = &func.return_type
    else {
        return false;
    };
    if *bits >= 32 {
        return false;
    }
    let target_bits = *bits;
    let reaching = reaching_return_types(&func.body, defs, known_binding_types);
    let mut rhss = Vec::new();
    collect_all_return_exprs(&func.body, &mut rhss);
    // A returned variable is typed by the assignments that reach its `return`
    // where they agree, not by the textually first one.
    // A variable that only ever returns literals is left to the old reading.
    let returned_type = |expr: &PreHirExpr| {
        reaching
            .get(&(expr as *const PreHirExpr))
            .filter(|returned| returned.literals.is_empty())
            .map(|returned| returned.ty.clone())
    };

    // Every value returned is a truth value (a comparison, a flag, 0 or 1, or
    // `&`, `|`, `^`, `!` of those): the result is a `bool`, whatever width the
    // setcc left it in. Lifting it to `int` claims a register the machine did
    // not write: the compiler's `mov al, 1` / `and al, cl` define the low
    // byte alone, so the high bits of the register say nothing.
    if !rhss.is_empty()
        && rhss.iter().all(|expr| match returned_type(expr) {
            Some(ty) => ty == NirType::Bool,
            None => is_truth_valued(expr, defs, known_binding_types, 0),
        })
        && rhss.iter().any(|expr| !is_truth_constant(expr))
    {
        func.return_type = NirType::Bool;
        return true;
    }

    let signed_evidence = rhss.iter().any(|e| rhs_has_i32_sign_bit_evidence(e))
        || rhss.iter().any(|e| match e {
            PreHirExpr::Var(name)
            | PreHirExpr::AddressOfGlobal(name)
            | PreHirExpr::AddressOfLocal(name) => {
                let mut assign_rhss = Vec::new();
                collect_var_assign_rhs(&func.body, name, &mut assign_rhss);
                assign_rhss
                    .iter()
                    .any(|rhs| rhs_has_i32_sign_bit_evidence(rhs))
            }
            _ => false,
        });

    // If there is no 32-bit sign evidence and any return expression has genuine narrow
    // evidence (explicit narrow cast, narrow load, or variable with genuine narrow type),
    // preserve the narrow return type instead of flattening it to 32 bits.
    if !signed_evidence
        && rhss.iter().any(|e| {
            narrow_return_evidence(e, returned_type(e), target_bits, defs, known_binding_types)
        })
    {
        return false;
    }
    let _ = (defs, known_binding_types);
    // setcc-derived uchar is almost always a zero/sign-extended machine-word
    // return; promote to signed i32 when Neg/-1 evidence exists, else unsigned i32.
    let promoted = NirType::Int {
        bits: 32,
        signed: *was_signed || signed_evidence || *bits <= 8,
    };
    if func.return_type == promoted {
        return false;
    }
    func.return_type = promoted.clone();
    // Keep returned temps at the promoted width so `return x` is not truncated.
    narrow_returned_temp_bindings(func, &promoted);
    true
}

/// When the ABI return is already ≥32-bit but a returned join temp stayed as
/// setcc/uchar (e.g. `int f(){ uchar x = !zf; x = -x; return x; }`), widen those
/// temps so recompilation does not truncate `-1` to `255`.
pub(super) fn promote_narrow_returned_temps_for_abi_return(func: &mut PreHirFunction) -> bool {
    if func.surface_return_type_name.is_some() {
        return false;
    }
    let NirType::Int {
        bits: ret_bits,
        signed: _,
    } = func.return_type.clone()
    else {
        return false;
    };
    if ret_bits < 32 {
        return false;
    }
    let mut returned = HashSet::default();
    collect_returned_var_names(&func.body, &mut returned);
    if returned.is_empty() {
        return false;
    }
    let mut rhss = Vec::new();
    collect_all_return_exprs(&func.body, &mut rhss);
    let mut sign_ev = rhss.iter().any(|e| rhs_has_i32_sign_bit_evidence(e));
    if !sign_ev {
        for name in &returned {
            let mut assign_rhss = Vec::new();
            collect_var_assign_rhs(&func.body, name, &mut assign_rhss);
            if assign_rhss
                .iter()
                .any(|rhs| rhs_has_i32_sign_bit_evidence(rhs))
            {
                sign_ev = true;
                break;
            }
        }
    }
    if !sign_ev {
        return false;
    }
    // Sign-bit evidence ⇒ signed machine-word temp (matches ABI return width).
    let promoted = NirType::Int {
        bits: ret_bits,
        signed: true,
    };
    let mut changed = false;
    for binding in &mut func.locals {
        if !returned.contains(&binding.name) {
            continue;
        }
        let NirType::Int { bits, .. } = &binding.ty else {
            continue;
        };
        if *bits >= ret_bits {
            continue;
        }
        binding.ty = promoted.clone();
        changed = true;
    }
    changed
}

fn collect_all_return_exprs<'a>(stmts: &'a [PreHirStmt], out: &mut Vec<&'a PreHirExpr>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Return(Some(expr), _) => out.push(expr),
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => collect_all_return_exprs(body, out),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_all_return_exprs(then_body, out);
                collect_all_return_exprs(else_body, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_all_return_exprs(&case.body, out);
                }
                collect_all_return_exprs(default, out);
            }
            _ => {}
        }
    }
}

fn collect_returned_var_names(stmts: &[PreHirStmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Return(
                Some(
                    PreHirExpr::Var(n)
                    | PreHirExpr::AddressOfGlobal(n)
                    | PreHirExpr::AddressOfLocal(n),
                ),
                _,
            ) => {
                out.insert(n.clone());
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => collect_returned_var_names(body, out),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_returned_var_names(then_body, out);
                collect_returned_var_names(else_body, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_returned_var_names(&case.body, out);
                }
                collect_returned_var_names(default, out);
            }
            _ => {}
        }
    }
}

/// Rewrite 32-bit-compatible wide constants in expressions (Select/assign RHS)
/// after the function return type was narrowed to signed/unsigned i32.
fn rewrite_i32_compatible_constants_in_body(
    stmts: &mut [PreHirStmt],
    narrowed_ty: &NirType,
    returned: &HashSet<String>,
    bindings: &HashMap<String, NirType>,
) -> bool {
    let mut changed = false;
    for stmt in stmts {
        changed |= rewrite_i32_compatible_constants_in_stmt(stmt, narrowed_ty, returned, bindings);
    }
    changed
}

fn rewrite_i32_compatible_constants_in_stmt(
    stmt: &mut PreHirStmt,
    narrowed_ty: &NirType,
    returned: &HashSet<String>,
    bindings: &HashMap<String, NirType>,
) -> bool {
    match stmt {
        // Only a returned temporary is narrowed to the return width, so only its
        // definitions may read as 32-bit values. Any other variable keeps its
        // width: retyping `x = (ulong)y` or `x = 0xaaaaaaabUL` there turns a
        // zero-extension into a truncation (or a sign-extending constant) that
        // a later 64-bit use then reads. Constants both types read the same
        // are still retyped, so conditions built beside the join stay equal.
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } if returned.contains(name) => {
            rewrite_i32_compatible_constants_in_expr(rhs, narrowed_ty, bindings)
        }
        PreHirStmt::Assign { rhs, .. } => retype_domain_neutral_constants(rhs, narrowed_ty),
        PreHirStmt::Return(Some(expr), _) => {
            rewrite_i32_compatible_constants_in_expr(expr, narrowed_ty, bindings)
        }
        PreHirStmt::Expr(expr, _) => retype_domain_neutral_constants(expr, narrowed_ty),
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => rewrite_i32_compatible_constants_in_body(
            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
            narrowed_ty,
            returned,
            bindings,
        ),
        PreHirStmt::If {
            then_body,
            else_body,
            cond,
            ..
        } => {
            retype_domain_neutral_constants(cond, narrowed_ty)
                | rewrite_i32_compatible_constants_in_body(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    narrowed_ty,
                    returned,
                    bindings,
                )
                | rewrite_i32_compatible_constants_in_body(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    narrowed_ty,
                    returned,
                    bindings,
                )
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            let mut changed = retype_domain_neutral_constants(expr, narrowed_ty);
            for case in cases {
                changed |= rewrite_i32_compatible_constants_in_body(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    narrowed_ty,
                    returned,
                    bindings,
                );
            }
            changed
                | rewrite_i32_compatible_constants_in_body(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    narrowed_ty,
                    returned,
                    bindings,
                )
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            let mut changed = false;
            if let Some(i) = init {
                changed |=
                    rewrite_i32_compatible_constants_in_stmt(i, narrowed_ty, returned, bindings);
            }
            if let Some(u) = update {
                changed |=
                    rewrite_i32_compatible_constants_in_stmt(u, narrowed_ty, returned, bindings);
            }
            changed
                | rewrite_i32_compatible_constants_in_body(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    narrowed_ty,
                    returned,
                    bindings,
                )
        }
        _ => false,
    }
}

fn rewrite_i32_compatible_constants_in_expr(
    expr: &mut PreHirExpr,
    narrowed_ty: &NirType,
    bindings: &HashMap<String, NirType>,
) -> bool {
    let NirType::Int {
        bits: 32,
        signed: narrow_signed,
    } = narrowed_ty
    else {
        return false;
    };
    match expr {
        PreHirExpr::Const(value, ty) => {
            let width_ok = matches!(
                ty,
                NirType::Int {
                    bits: 64 | 32,
                    signed: false
                }
            );
            if !width_ok {
                return false;
            }
            let v = *value as u64;
            if v > 0xFFFF_FFFF {
                return false;
            }
            let u32_val = v as u32;
            let new_v = if *narrow_signed {
                (u32_val as i32) as i64
            } else {
                u32_val as i64
            };
            if *value == new_v && ty == narrowed_ty {
                return false;
            }
            *value = new_v;
            *ty = narrowed_ty.clone();
            true
        }
        PreHirExpr::Select {
            then_expr,
            else_expr,
            ty,
            ..
        } => {
            let mut changed =
                rewrite_i32_compatible_constants_in_expr(then_expr, narrowed_ty, bindings)
                    | rewrite_i32_compatible_constants_in_expr(else_expr, narrowed_ty, bindings);
            if matches!(
                ty,
                NirType::Int {
                    bits: 64,
                    signed: false
                }
            ) {
                *ty = narrowed_ty.clone();
                changed = true;
            }
            changed
        }
        // A conversion to a float, bool or pointer reads the whole operand:
        // `(double)(ulong)x` is not `(double)(int)x`.
        PreHirExpr::Cast { expr: inner, ty } if !matches!(ty, NirType::Int { .. }) => {
            retype_domain_neutral_constants(inner, narrowed_ty)
        }
        PreHirExpr::Cast { expr: inner, ty } => {
            let mut changed =
                rewrite_i32_compatible_constants_in_expr(inner, narrowed_ty, bindings);
            if matches!(
                ty,
                NirType::Int {
                    bits: 64,
                    signed: false
                }
            ) {
                // Prefer dropping the outer zext by rewriting type; caller may strip later.
                // A cast to a wider signed type sign-extends, so what widens a
                // byte or a short stays an unsigned cast.
                let operand = match inner.as_ref() {
                    PreHirExpr::Var(name) => bindings.get(name).cloned(),
                    other => Some(expr_type(other)),
                };
                let extends = operand.as_ref().and_then(int_bits).is_some_and(|b| b < 32);
                *ty = NirType::Int {
                    bits: 32,
                    signed: *narrow_signed && !extends,
                };
                changed = true;
            }
            changed
        }
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Neg | PreHirUnaryOp::BitNot,
            expr: inner,
            ty: NirType::Int { .. },
        } => rewrite_i32_compatible_constants_in_expr(inner, narrowed_ty, bindings),
        // `!x` (and any non-integer result) reads the whole operand.
        PreHirExpr::Unary { expr: inner, .. } => {
            retype_domain_neutral_constants(inner, narrowed_ty)
        }
        // The operands of `/ % >> < ==` carry the operation's numeric domain:
        // turning `(ulong)x / (ulong)y` into `(int)x / (int)y` makes an
        // unsigned divide signed. Only modular operators may be narrowed
        // through; inside these operands only constants whose value both types
        // read the same are retyped, which changes neither a value nor the
        // text. They are retyped at any depth so that two operands built from
        // the same value stay structurally equal: `x - 0u == 0u` beside
        // `x - 0 < 0` would otherwise stop the flag-condition fold to `x <= 0`.
        PreHirExpr::Binary { op, lhs, rhs, .. } if op.reads_operand_domain() => {
            retype_domain_neutral_constants(lhs, narrowed_ty)
                | retype_domain_neutral_constants(rhs, narrowed_ty)
        }
        // A left shift keeps the low bits of its left operand only while the
        // amount stays below the width the operand is narrowed to: `(ulong)p << 32`
        // is not `(int)p << 32`.
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs,
            rhs,
            ..
        } => {
            let NirType::Int { bits, .. } = narrowed_ty else {
                return false;
            };
            let small_amount = matches!(
                rhs.as_ref(),
                PreHirExpr::Const(n, _) if (0..i64::from(*bits)).contains(n)
            );
            if small_amount {
                rewrite_i32_compatible_constants_in_expr(lhs, narrowed_ty, bindings)
                    | retype_domain_neutral_constants(rhs, narrowed_ty)
            } else {
                retype_domain_neutral_constants(lhs, narrowed_ty)
                    | retype_domain_neutral_constants(rhs, narrowed_ty)
            }
        }
        PreHirExpr::Binary { lhs, rhs, ty, .. } if !matches!(ty, NirType::Int { .. }) => {
            retype_domain_neutral_constants(lhs, narrowed_ty)
                | retype_domain_neutral_constants(rhs, narrowed_ty)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            rewrite_i32_compatible_constants_in_expr(lhs, narrowed_ty, bindings)
                | rewrite_i32_compatible_constants_in_expr(rhs, narrowed_ty, bindings)
        }
        _ => false,
    }
}

/// Retype every unsigned constant in `expr` to `narrowed_ty` when it is in
/// `0..=i32::MAX`, where a signed and an unsigned reading agree. Casts,
/// selects and operators keep their types: only constant nodes change.
fn retype_domain_neutral_constants(expr: &mut PreHirExpr, narrowed_ty: &NirType) -> bool {
    match expr {
        PreHirExpr::Const(..) => retype_domain_neutral_constant(expr, narrowed_ty),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            retype_domain_neutral_constants(cond, narrowed_ty)
                | retype_domain_neutral_constants(then_expr, narrowed_ty)
                | retype_domain_neutral_constants(else_expr, narrowed_ty)
        }
        PreHirExpr::Cast { expr: inner, .. } | PreHirExpr::Unary { expr: inner, .. } => {
            retype_domain_neutral_constants(inner, narrowed_ty)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            retype_domain_neutral_constants(lhs, narrowed_ty)
                | retype_domain_neutral_constants(rhs, narrowed_ty)
        }
        _ => false,
    }
}

fn retype_domain_neutral_constant(expr: &mut PreHirExpr, narrowed_ty: &NirType) -> bool {
    let PreHirExpr::Const(value, ty) = expr else {
        return false;
    };
    let unsigned_source = matches!(
        ty,
        NirType::Int {
            bits: 64 | 32,
            signed: false
        }
    );
    let narrow_int = matches!(narrowed_ty, NirType::Int { bits: 32, .. });
    if !unsigned_source || !narrow_int || !(0..=i64::from(i32::MAX)).contains(value) {
        return false;
    }
    *ty = narrowed_ty.clone();
    true
}

pub(super) fn strip_zero_extended_casts_to_declared_return_width(
    func: &mut PreHirFunction,
) -> bool {
    if func.surface_return_type_name.is_some() {
        return false;
    }
    let NirType::Int {
        bits: return_bits, ..
    } = &func.return_type
    else {
        return false;
    };
    if *return_bits >= 64 {
        return false;
    }
    let return_type = func.return_type.clone();
    strip_zero_extended_return_casts(&mut func.body, &return_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_return_does_not_override_nonzero_integer_literals() {
        let mut return_type = NirType::Unknown;
        let ptr_ushort = NirType::Ptr(Box::new(NirType::Int {
            bits: 16,
            signed: false,
        }));
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let mut defs = HashMap::default();
        defs.insert("v9".to_string(), DefEntry::Known(ptr_ushort));
        let body = vec![
            PreHirStmt::Return(Some(PreHirExpr::Var("v9".to_string())), StmtOrigin::NONE),
            PreHirStmt::Return(Some(PreHirExpr::Const(1, u32_ty.clone())), StmtOrigin::NONE),
            PreHirStmt::Return(
                Some(PreHirExpr::Const(4_294_967_295, u32_ty)),
                StmtOrigin::NONE,
            ),
        ];

        rederive_return_type(
            &mut return_type,
            &None,
            &body,
            &[],
            &defs,
            &HashMap::default(),
        );
        assert_eq!(
            return_type,
            NirType::Int {
                bits: 32,
                signed: true,
            }
        );

        let mut ptr_return_type = NirType::Unknown;
        let ptr_char = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: true,
        }));
        let mut ptr_defs = HashMap::default();
        ptr_defs.insert("v2".to_string(), DefEntry::Known(ptr_char.clone()));
        let ptr_body = vec![
            PreHirStmt::Return(Some(PreHirExpr::Var("v2".to_string())), StmtOrigin::NONE),
            PreHirStmt::Return(
                Some(PreHirExpr::Const(
                    0x82d0,
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                )),
                StmtOrigin::NONE,
            ),
        ];
        rederive_return_type(
            &mut ptr_return_type,
            &None,
            &ptr_body,
            &[],
            &ptr_defs,
            &HashMap::default(),
        );
        assert_eq!(ptr_return_type, ptr_char);
    }
}

fn literal_consensus(
    every: Vec<NirType>,
    has_scalar_literal: bool,
    consensus: impl Fn(&[NirType]) -> NirType,
) -> NirType {
    let candidate = consensus(&every);
    if has_scalar_literal && matches!(candidate, NirType::Ptr(_)) {
        let scalar: Vec<_> = every
            .into_iter()
            .filter(|t| !matches!(t, NirType::Ptr(_)))
            .collect();
        if scalar.is_empty() {
            candidate
        } else {
            consensus(&scalar)
        }
    } else {
        candidate
    }
}
