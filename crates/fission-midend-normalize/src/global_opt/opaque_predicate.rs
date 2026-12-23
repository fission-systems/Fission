//! Removal of `if` statements whose condition is true (or false) for every
//! input, proven from the bits the straight-line code before it fixes.
//!
//! # Why
//!
//! Obfuscators guard junk code with predicates that are constant but not by
//! constant propagation: `((x | 1) * (x | 1)) % 8 != 1` is false for every `x`,
//! because an odd square is 1 mod 8, yet `x` is an unknown load.
//! [`super::sccp`] tracks exact constants only, so it keeps the guard and
//! the junk behind it. This pass tracks *known bits* of the variables assigned
//! in straight-line code and decides the condition from them.
//!
//! # Scope (what keeps it sound)
//!
//! Facts live only across a run of consecutive `var = pure_expr` assignments.
//! Any other statement -- a call, a store, a label, a loop, a nested body --
//! forgets everything, and nested bodies start with nothing known, so no fact
//! has to survive a join, a back edge or an alias write. An `if` is removed
//! only when its condition has no side effects and the facts decide it; the
//! branch that cannot run is dropped unless it defines a label some `goto`
//! still targets.

use super::super::cleanup::expr_has_side_effects;
use crate::prelude::*;
use crate::{HashMap, HashSet};

/// Bits of a value that are known: `mask` marks them, `val` holds their values
/// (`val & !mask == 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Bits {
    mask: u64,
    val: u64,
}

impl Bits {
    const UNKNOWN: Self = Self { mask: 0, val: 0 };

    fn exact(value: u64) -> Self {
        Self {
            mask: u64::MAX,
            val: value,
        }
    }

    fn within(self, width: u32) -> Self {
        let m = width_mask(width);
        Self {
            mask: self.mask & m,
            val: self.val & m,
        }
    }

    fn known_one(self) -> u64 {
        self.mask & self.val
    }

    fn known_zero(self) -> u64 {
        self.mask & !self.val
    }

    /// Number of low bits all known.
    fn known_low_bits(self) -> u32 {
        (!self.mask).trailing_zeros()
    }

    /// Number of low bits known to be zero.
    fn zero_low_bits(self) -> u32 {
        (!self.known_zero()).trailing_zeros()
    }
}

/// A value's known bits and, when its expression carries one, its bit width.
type Value = (Bits, Option<u32>);

fn width_mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn type_bits(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } if (1..=64).contains(bits) => Some(*bits),
        _ => None,
    }
}

fn is_unsigned(ty: &NirType) -> bool {
    matches!(ty, NirType::Int { signed: false, .. })
}

type Facts = HashMap<String, Value>;

fn mask_below(count: u32) -> u64 {
    width_mask(count.min(64))
}

fn eval(expr: &PreHirExpr, facts: &Facts) -> Value {
    match expr {
        PreHirExpr::Const(value, ty) => match type_bits(ty) {
            Some(width) => (Bits::exact(*value as u64).within(width), Some(width)),
            None => (Bits::UNKNOWN, None),
        },
        PreHirExpr::Var(name) => facts.get(name).copied().unwrap_or((Bits::UNKNOWN, None)),
        PreHirExpr::Cast { ty, expr: inner } => {
            let (bits, from) = eval(inner, facts);
            match type_bits(ty) {
                // A pointer or other non-integer view keeps the bits.
                None => (bits, from),
                Some(to) => match from {
                    Some(from) if from < to => {
                        let widened = bits.within(from);
                        let above = width_mask(to) & !width_mask(from);
                        let extended = match inner_signedness(inner) {
                            Some(false) => Bits {
                                mask: widened.mask | above,
                                val: widened.val,
                            },
                            // Signed or unknown: the new high bits copy the sign
                            // bit; they are known only if that bit is.
                            _ => {
                                let sign = 1u64 << (from - 1);
                                if widened.mask & sign == 0 {
                                    widened
                                } else if widened.val & sign == 0 {
                                    Bits {
                                        mask: widened.mask | above,
                                        val: widened.val,
                                    }
                                } else {
                                    Bits {
                                        mask: widened.mask | above,
                                        val: widened.val | above,
                                    }
                                }
                            }
                        };
                        (extended, Some(to))
                    }
                    _ => (bits.within(to), Some(to)),
                },
            }
        }
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            let Some(width) = type_bits(ty) else {
                return (Bits::UNKNOWN, None);
            };
            let (a, _) = eval(lhs, facts);
            let (b, _) = eval(rhs, facts);
            let same_operand = lhs == rhs && !expr_has_side_effects(lhs);
            let bits = match op {
                PreHirBinaryOp::And => {
                    let zero = a.known_zero() | b.known_zero();
                    let one = a.known_one() & b.known_one();
                    Bits {
                        mask: zero | one,
                        val: one,
                    }
                }
                PreHirBinaryOp::Or => {
                    let one = a.known_one() | b.known_one();
                    let zero = a.known_zero() & b.known_zero();
                    Bits {
                        mask: zero | one,
                        val: one,
                    }
                }
                PreHirBinaryOp::Xor => {
                    let mask = a.mask & b.mask;
                    Bits {
                        mask,
                        val: (a.val ^ b.val) & mask,
                    }
                }
                PreHirBinaryOp::Add | PreHirBinaryOp::Sub => {
                    // The low n bits of a sum depend on the low n bits of the
                    // operands only.
                    let n = a.known_low_bits().min(b.known_low_bits());
                    let m = mask_below(n);
                    let v = if *op == PreHirBinaryOp::Add {
                        a.val.wrapping_add(b.val)
                    } else {
                        a.val.wrapping_sub(b.val)
                    };
                    Bits {
                        mask: m,
                        val: v & m,
                    }
                }
                PreHirBinaryOp::Mul => {
                    let n = a.known_low_bits().min(b.known_low_bits());
                    let m = mask_below(n);
                    let mut bits = Bits {
                        mask: m,
                        val: a.val.wrapping_mul(b.val) & m,
                    };
                    // Trailing zeros add up.
                    let zeros = a.zero_low_bits() + b.zero_low_bits();
                    let zero_mask = mask_below(zeros);
                    bits.val &= !zero_mask;
                    bits.mask |= zero_mask;
                    // x * x for odd x is 1 mod 8: x = 2m + 1, x^2 = 4m(m + 1) + 1
                    // and m(m + 1) is even.
                    if same_operand && a.known_one() & 1 == 1 {
                        bits.mask |= 0b111;
                        bits.val = (bits.val & !0b111) | 0b001;
                    }
                    bits
                }
                PreHirBinaryOp::Shl => match const_shift(rhs, facts, width) {
                    Some(c) => Bits {
                        mask: (a.mask << c) | mask_below(c),
                        val: a.val << c,
                    },
                    None => Bits::UNKNOWN,
                },
                PreHirBinaryOp::Shr if is_unsigned(ty) => match const_shift(rhs, facts, width) {
                    Some(c) => {
                        let a = a.within(width);
                        let high = width_mask(width) & !(width_mask(width) >> c);
                        Bits {
                            mask: (a.mask >> c) | high,
                            val: a.val >> c,
                        }
                    }
                    None => Bits::UNKNOWN,
                },
                // `x % 2^k` on an unsigned value keeps the low k bits.
                PreHirBinaryOp::Mod if is_unsigned(ty) => match power_of_two(rhs) {
                    Some(k) => {
                        let keep = mask_below(k);
                        Bits {
                            mask: (a.mask & keep) | (width_mask(width) & !keep),
                            val: a.val & keep,
                        }
                    }
                    None => Bits::UNKNOWN,
                },
                PreHirBinaryOp::Eq | PreHirBinaryOp::Ne => {
                    return (compare_equal(*op, lhs, rhs, facts), Some(width));
                }
                _ => Bits::UNKNOWN,
            };
            (bits.within(width), Some(width))
        }
        _ => (Bits::UNKNOWN, None),
    }
}

/// Signedness of an expression's type, when it has one.
fn inner_signedness(expr: &PreHirExpr) -> Option<bool> {
    match expr {
        PreHirExpr::Const(_, NirType::Int { signed, .. })
        | PreHirExpr::Cast {
            ty: NirType::Int { signed, .. },
            ..
        }
        | PreHirExpr::Binary {
            ty: NirType::Int { signed, .. },
            ..
        } => Some(*signed),
        _ => None,
    }
}

fn const_shift(count: &PreHirExpr, facts: &Facts, width: u32) -> Option<u32> {
    let (bits, _) = eval(count, facts);
    (bits.mask == u64::MAX && bits.val < u64::from(width)).then_some(bits.val as u32)
}

/// `k` when `expr` is the constant `2^k`.
fn power_of_two(expr: &PreHirExpr) -> Option<u32> {
    match expr {
        PreHirExpr::Const(value, _) if *value > 0 && (*value as u64).is_power_of_two() => {
            Some((*value as u64).trailing_zeros())
        }
        _ => None,
    }
}

fn compare_equal(op: PreHirBinaryOp, lhs: &PreHirExpr, rhs: &PreHirExpr, facts: &Facts) -> Bits {
    let (a, wa) = eval(lhs, facts);
    let (b, wb) = eval(rhs, facts);
    // A literal compared with a wider value is converted to that value's type.
    let literal = |expr: &PreHirExpr| match expr {
        PreHirExpr::Const(value, _) => Some(Bits::exact(*value as u64)),
        _ => None,
    };
    let (a, b, wa, wb) = match (wa, wb) {
        (Some(x), Some(y)) if x < y => (literal(lhs).unwrap_or(a), b, Some(y), wb),
        (Some(x), Some(y)) if y < x => (a, literal(rhs).unwrap_or(b), wa, Some(x)),
        _ => (a, b, wa, wb),
    };
    let width = match (wa, wb) {
        (Some(x), Some(y)) if x == y => x,
        (Some(x), None) | (None, Some(x)) => x,
        _ => return Bits::UNKNOWN,
    };
    let (a, b) = (a.within(width), b.within(width));
    let both = a.mask & b.mask;
    let equal = if both & (a.val ^ b.val) != 0 {
        false
    } else if both == width_mask(width) {
        true
    } else {
        return Bits::UNKNOWN;
    };
    let result = u64::from(equal == (op == PreHirBinaryOp::Eq));
    Bits {
        mask: 1,
        val: result,
    }
}

/// Whether `cond` is nonzero (`Some(true)`) or zero (`Some(false)`) on every
/// execution that reaches it with these facts.
fn decide(cond: &PreHirExpr, facts: &Facts) -> Option<bool> {
    let (bits, width) = eval(cond, facts);
    if bits.known_one() != 0 {
        return Some(true);
    }
    let all = width.map_or(u64::MAX, width_mask);
    (bits.known_zero() & all == all).then_some(false)
}

pub fn apply_opaque_predicate_pass(func: &mut PreHirFunction) -> bool {
    let goto_targets = collect_goto_targets(&func.body);
    prune_list(&mut func.body, &goto_targets)
}

fn collect_goto_targets(stmts: &[PreHirStmt]) -> HashSet<String> {
    fn walk(stmts: &[PreHirStmt], out: &mut HashSet<String>) {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Goto(label) => {
                    out.insert(label.clone());
                }
                PreHirStmt::Block(body)
                | PreHirStmt::While { body, .. }
                | PreHirStmt::DoWhile { body, .. }
                | PreHirStmt::For { body, .. } => walk(body, out),
                PreHirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    walk(then_body, out);
                    walk(else_body, out);
                }
                PreHirStmt::Switch { cases, default, .. } => {
                    for case in cases {
                        walk(&case.body, out);
                    }
                    walk(default, out);
                }
                _ => {}
            }
        }
    }
    let mut out = HashSet::default();
    walk(stmts, &mut out);
    out
}

fn defines_goto_target(branch: &[PreHirStmt], goto_targets: &HashSet<String>) -> bool {
    super::super::cleanup::utils::collect_defined_labels(branch)
        .iter()
        .any(|label| goto_targets.contains(label))
}

fn prune_list(stmts: &mut Vec<PreHirStmt>, goto_targets: &HashSet<String>) -> bool {
    let mut changed = false;
    let mut facts = Facts::default();
    let mut index = 0;
    while index < stmts.len() {
        match &mut stmts[index] {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => {
                if expr_has_side_effects(rhs) {
                    facts.clear();
                } else {
                    // The right-hand side reads the values from before the
                    // assignment.
                    let value = eval(rhs, &facts);
                    facts.remove(name);
                    if value.0.mask != 0 {
                        facts.insert(name.clone(), value);
                    }
                }
                index += 1;
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let verdict = if expr_has_side_effects(cond) {
                    None
                } else {
                    decide(cond, &facts)
                };
                let droppable = match verdict {
                    Some(true) => !defines_goto_target(else_body, goto_targets),
                    Some(false) => !defines_goto_target(then_body, goto_targets),
                    None => false,
                };
                if droppable {
                    let kept = if verdict == Some(true) {
                        std::mem::take(then_body)
                    } else {
                        std::mem::take(else_body)
                    };
                    let kept: Vec<PreHirStmt> = kept.as_ref().clone();
                    stmts.splice(index..=index, kept);
                    changed = true;
                    // Re-read from the same position: the statements spliced
                    // in continue the straight-line run.
                    continue;
                }
                changed |= prune_list(std::rc::Rc::make_mut(then_body), goto_targets);
                changed |= prune_list(std::rc::Rc::make_mut(else_body), goto_targets);
                facts.clear();
                index += 1;
            }
            other => {
                changed |= prune_nested(other, goto_targets);
                facts.clear();
                index += 1;
            }
        }
    }
    changed
}

fn prune_nested(stmt: &mut PreHirStmt, goto_targets: &HashSet<String>) -> bool {
    use std::rc::Rc;
    match stmt {
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => prune_list(Rc::make_mut(body), goto_targets),
        PreHirStmt::Switch { cases, default, .. } => {
            let mut changed = false;
            for case in cases {
                changed |= prune_list(Rc::make_mut(&mut case.body), goto_targets);
            }
            changed | prune_list(Rc::make_mut(default), goto_targets)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
