//! The scalar semantic contract every DIR evaluator implements.
//!
//! The two evaluators read the same IR: the concrete interpreter
//! ([`crate::eval`]) and the symbolic lowering ([`crate::lower_sym`]). A symbolic `Unsat` is a
//! proof about the lowered formula; it says something about the IR only when
//! the lowering computes what the concrete interpreter computes. This module
//! is where the operations the two used to disagree on are defined once, and
//! where the rules every evaluator follows are written down.
//!
//! # Values
//!
//! A scalar is a bit pattern of its declared width `w` (`Bool` is 1 bit,
//! `Int { bits }` is `bits`, 1..=64). Signedness is not part of the pattern;
//! it decides only how the pattern is *extended* and how it is *compared*.
//!
//! # Conversions (casts, assignments, initializers, select arms, operands)
//!
//! Converting a `from`-bit value to `to` bits truncates to the low `to` bits
//! when narrowing and extends by the **source** type's signedness when
//! widening. A narrowing conversion of a multi-bit value **into `Bool`** is
//! ambiguous -- p-code truncates (`SUBPIECE`), the C the printer writes
//! (`(bool)x`) tests `x != 0` -- so the symbolic tier refuses it rather than
//! certify either reading. Widening from `Bool` is unambiguous.
//!
//! # Arithmetic and bitwise operators (`Add Sub Mul And Or Xor`, `Neg BitNot`)
//!
//! Each operand is converted to the result width, then the operation runs
//! modulo `2^result_bits`. (The low result bits of these operations depend
//! only on the low result bits of the operands, so this equals computing at
//! any wider width and truncating.)
//!
//! # Division and remainder (`Div`, `Mod`) -- by a literal only
//!
//! Both operands are brought to `W = max(left bits, right bits)`, each
//! extended by its own signedness, and the operation is **signed when the
//! result type is signed** (`Sdiv`/`Srem`, truncating toward zero, the
//! remainder following the dividend) and unsigned otherwise. The quotient or
//! remainder is then converted to the result type like any operand. The
//! concrete tier traps on a zero divisor and the solver's division is total,
//! and a signed `MIN / -1` overflows, so only a literal divisor that is
//! neither zero nor (for a signed operation) minus one is lowered: for it the
//! two evaluators agree on every input. The node must also be what the
//! printed C computes, so `W` and the signedness must be the ones C's usual
//! arithmetic conversions give the printed operands (a literal is typed by its
//! printed value, an 8- or 16-bit operand is promoted to `int`), and a
//! literal must print with the value the node holds; otherwise the lowering
//! refuses, as the concrete tier does.
//!
//! # Comparisons and logical operators
//!
//! Comparisons convert both operands to the wider of the two operand widths
//! (each extended by its own signedness) and compare there: `Lt..Ge`
//! unsigned, `SLt..SGe` two's-complement signed. `LogicalAnd`/`LogicalOr`/
//! `Not` and every condition (`If`, `Select`) test `value != 0` at the
//! value's own width. The 0/1 result is zero-extended to the result type.
//!
//! # Shifts (`Shl`, `Shr`, `Sar`) -- [`shift`] / [`shift_sym`]
//!
//! P-code's definition (`INT_LEFT`, `INT_RIGHT`, `INT_SRIGHT`), which a
//! machine's own count masking (x86 `& 63`) is already explicit in:
//!
//! - The **count** is the right operand's full value read as **unsigned at
//!   its own width** -- never masked, never truncated to the shifted width. A
//!   negative signed count is therefore a large count.
//! - The shift runs at `W = max(operand_bits, result_bits)`. The operand is
//!   brought to `W` first: `Shl` extends it by its declared signedness (as
//!   every other arithmetic operand), `Shr` zero-extends its own bits and
//!   `Sar` sign-extends its own bits (the operator decides, not the type).
//! - A count `>= W` yields 0 for `Shl`/`Shr` and the replicated sign bit for
//!   `Sar`.
//! - The `W`-bit result is then truncated to the result width.
//!
//! So 64-bit `1 << 64` and `1 << 65` are 0, and 16-bit `0x0100 >> 1` with an
//! 8-bit result is `0x80`.
//!
//! # Flag intrinsics (`__carry`, `__scarry`, `__sborrow`, `__popcount`) -- [`Intrinsic`]
//!
//! The p-code operations `INT_CARRY`, `INT_SCARRY`, `INT_SBORROW` and
//! `POPCOUNT`, which the decompiler prints as calls. They are pure: no
//! effect, nothing read but their operands. Both operands of a flag are taken
//! at the **first** operand's width `w`: the second is converted to `w` like
//! any operand (extended by its own signedness, truncated). Then:
//!
//! - `__carry(l, r)`: the unsigned sum `l + r` does not fit in `w` bits.
//! - `__scarry(l, r)`: the signed sum does not fit in `w` bits.
//! - `__sborrow(l, r)`: the signed difference `l - r` does not fit.
//! - `__popcount(v)`: the number of set bits in `v`'s `w` bits.
//!
//! The 0/1 flag, or the count, is then converted to the call's type (a count
//! wider than the type keeps its low bits).
//!
//! # Returns
//!
//! A `return e` yields `e`'s value at `e`'s own type. The symbolic tier
//! refuses a function whose returned expression width differs from its
//! declared return width instead of inventing a conversion.
//!
//! # Not modelled (refused explicitly at the symbolic tier)
//!
//! `Div`/`Mod` by anything but a literal (see above), floats, aggregates,
//! widths outside 1..=64, stores, calls other than the intrinsics above, and
//! loops. Pointers and memory
//! reads only with a pointer width (see `lower_sym::SharedMemory`).

use fission_solver::ast::SymExpr;

/// Which shift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShiftKind {
    Left,
    LogicalRight,
    ArithmeticRight,
}

/// All ones in the low `bits` bits (`bits` in 0..=64).
#[must_use]
pub(crate) fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// `value`'s low `bits` bits extended to 64 by the sign bit `bits - 1`.
#[must_use]
pub(crate) fn sign_extend(value: u64, bits: u32) -> u64 {
    if bits == 0 || bits >= 64 {
        return value;
    }
    let shift = 64 - bits;
    (((value << shift) as i64) >> shift) as u64
}

/// The shift contract on concrete bits: `value` is a `width`-bit pattern
/// already brought to the shift width (see the module docs), `count` is the
/// count's full unsigned value. Returns a `width`-bit pattern.
#[must_use]
pub(crate) fn shift(kind: ShiftKind, value: u64, width: u32, count: u64) -> u64 {
    debug_assert!((1..=64).contains(&width), "shift width {width}");
    let m = mask(width);
    let v = value & m;
    if count >= u64::from(width) {
        return match kind {
            ShiftKind::Left | ShiftKind::LogicalRight => 0,
            ShiftKind::ArithmeticRight => {
                if v >> (width - 1) & 1 == 1 {
                    m
                } else {
                    0
                }
            }
        };
    }
    let c = count as u32;
    let out = match kind {
        ShiftKind::Left => v << c,
        ShiftKind::LogicalRight => v >> c,
        ShiftKind::ArithmeticRight => ((sign_extend(v, width) as i64) >> c) as u64,
    };
    out & m
}

/// A pure p-code operation the decompiler prints as a call (see the module
/// docs), by the name it is printed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Intrinsic {
    Carry,
    SCarry,
    SBorrow,
    Popcount,
}

impl Intrinsic {
    /// The intrinsic a call target names, or `None` for a real call.
    #[must_use]
    pub(crate) fn from_target(target: &str) -> Option<Self> {
        match target {
            "__carry" => Some(Self::Carry),
            "__scarry" => Some(Self::SCarry),
            "__sborrow" => Some(Self::SBorrow),
            "__popcount" => Some(Self::Popcount),
            _ => None,
        }
    }

    /// How many operands it takes.
    #[must_use]
    pub(crate) fn arity(self) -> usize {
        match self {
            Self::Carry | Self::SCarry | Self::SBorrow => 2,
            Self::Popcount => 1,
        }
    }

    /// The intrinsic on concrete bits: `l` and `r` are `bits`-bit patterns
    /// (`r` ignored for `Popcount`). Returns the flag (0/1) or the count,
    /// before conversion to the call's type.
    #[must_use]
    pub(crate) fn apply(self, l: u64, r: u64, bits: u32) -> u64 {
        debug_assert!((1..=64).contains(&bits), "intrinsic width {bits}");
        let m = mask(bits);
        let (l, r) = (l & m, r & m);
        let msb = |v: u64| (v >> (bits - 1)) & 1;
        match self {
            Self::Carry => u64::from(l.wrapping_add(r) & m < l),
            Self::SCarry => {
                let sum = l.wrapping_add(r) & m;
                msb((l ^ sum) & (r ^ sum))
            }
            Self::SBorrow => {
                let diff = l.wrapping_sub(r) & m;
                msb((l ^ r) & (l ^ diff))
            }
            Self::Popcount => u64::from(l.count_ones()),
        }
    }

    /// [`Intrinsic::apply`] on bit-vectors: `l` and `r` are `bits` wide
    /// (`r` ignored for `Popcount`). A flag is 1 bit; a count is
    /// `count_bits` wide, the count modulo `2^count_bits`.
    #[must_use]
    pub(crate) fn apply_sym(self, l: SymExpr, r: SymExpr, bits: u32, count_bits: u32) -> SymExpr {
        let msb = |v: SymExpr| SymExpr::Extract {
            expr: Box::new(v),
            lsb: bits - 1,
            size: 1,
        };
        match self {
            // The sum wrapped iff it is below an operand.
            Self::Carry => SymExpr::new_ult(SymExpr::new_add(l.clone(), r), l),
            Self::SCarry => {
                let sum = SymExpr::new_add(l.clone(), r.clone());
                msb(SymExpr::new_and(
                    SymExpr::new_xor(l, sum.clone()),
                    SymExpr::new_xor(r, sum),
                ))
            }
            Self::SBorrow => {
                let diff = SymExpr::new_sub(l.clone(), r.clone());
                msb(SymExpr::new_and(
                    SymExpr::new_xor(l.clone(), r),
                    SymExpr::new_xor(l, diff),
                ))
            }
            Self::Popcount => {
                let bit = |i: u32| {
                    let b = SymExpr::Extract {
                        expr: Box::new(l.clone()),
                        lsb: i,
                        size: 1,
                    };
                    if count_bits == 1 {
                        b
                    } else {
                        SymExpr::Concat(
                            Box::new(SymExpr::new_const(0, count_bits - 1)),
                            Box::new(b),
                        )
                    }
                };
                (1..bits).fold(bit(0), |acc, i| SymExpr::new_add(acc, bit(i)))
            }
        }
    }
}

/// The shift contract on bit-vectors: `value` is `width` bits wide (already
/// brought to the shift width), `count` is `count_bits` wide and read as an
/// unsigned value. Built so every node has SMT-LIB sorts (the solver refuses
/// a shift whose amount and value widths differ) and the count is never
/// truncated: a count wider than `width` is compared at its own width first.
#[must_use]
pub(crate) fn shift_sym(
    kind: ShiftKind,
    value: SymExpr,
    width: u32,
    count: SymExpr,
    count_bits: u32,
) -> SymExpr {
    let build = |value: SymExpr, count: SymExpr| match kind {
        ShiftKind::Left => SymExpr::Shl(Box::new(value), Box::new(count)),
        ShiftKind::LogicalRight => SymExpr::Lshr(Box::new(value), Box::new(count)),
        ShiftKind::ArithmeticRight => SymExpr::Ashr(Box::new(value), Box::new(count)),
    };
    match count_bits.cmp(&width) {
        std::cmp::Ordering::Equal => build(value, count),
        // Zero-extending the count keeps its value.
        std::cmp::Ordering::Less => build(
            value,
            SymExpr::Concat(
                Box::new(SymExpr::new_const(0, width - count_bits)),
                Box::new(count),
            ),
        ),
        // `count < width` fits in `width` bits (width < 2^width), so the
        // low bits are the count itself; otherwise the shift saturates.
        std::cmp::Ordering::Greater => {
            let in_range = SymExpr::Ult(
                Box::new(count.clone()),
                Box::new(SymExpr::new_const(u64::from(width), count_bits)),
            );
            let saturated = match kind {
                ShiftKind::Left | ShiftKind::LogicalRight => SymExpr::new_const(0, width),
                ShiftKind::ArithmeticRight => SymExpr::Ashr(
                    Box::new(value.clone()),
                    Box::new(SymExpr::new_const(u64::from(width - 1), width)),
                ),
            };
            let narrowed = SymExpr::Extract {
                expr: Box::new(count),
                lsb: 0,
                size: width,
            };
            SymExpr::Ite {
                cond: Box::new(in_range),
                t: Box::new(build(value, narrowed)),
                f: Box::new(saturated),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Intrinsic, ShiftKind, mask, shift, shift_sym};
    use fission_solver::ast::{SymExpr, SymNodeId};
    use std::collections::HashMap;

    /// The definition, written independently: arbitrary precision, then
    /// truncate. `i128` holds every 64-bit value and every in-range shift.
    fn reference(kind: ShiftKind, value: u64, width: u32, count: u64) -> u64 {
        let v = value & mask(width);
        let signed = if width < 64 && v >> (width - 1) & 1 == 1 {
            i128::from(v) - (1i128 << width)
        } else if width == 64 {
            i128::from(v as i64)
        } else {
            i128::from(v)
        };
        let out: i128 = match kind {
            ShiftKind::Left => {
                if count >= 128 {
                    0
                } else {
                    i128::from(v) << count
                }
            }
            ShiftKind::LogicalRight => {
                if count >= 128 {
                    0
                } else {
                    i128::from(v) >> count
                }
            }
            ShiftKind::ArithmeticRight => signed >> count.min(127),
        };
        (out as u64) & mask(width)
    }

    #[test]
    fn concrete_shift_matches_the_arbitrary_precision_definition() {
        let widths = [1u32, 2, 4, 7, 8, 16, 31, 32, 63, 64];
        for kind in [
            ShiftKind::Left,
            ShiftKind::LogicalRight,
            ShiftKind::ArithmeticRight,
        ] {
            for &w in &widths {
                let m = mask(w);
                let values = [0, 1, m, m >> 1, (m >> 1) + 1, 0x5a5a_5a5a_5a5a_5a5a & m];
                let counts = [
                    0,
                    1,
                    u64::from(w) - 1,
                    u64::from(w),
                    u64::from(w) + 1,
                    63,
                    64,
                    65,
                    255,
                    u64::MAX,
                ];
                for &v in &values {
                    for &c in &counts {
                        assert_eq!(
                            shift(kind, v, w, c),
                            reference(kind, v, w, c),
                            "{kind:?} w={w} v=0x{v:x} c={c}"
                        );
                    }
                }
            }
        }
    }

    /// Exhaustive at small widths: every value, every count at a narrower,
    /// equal and wider count width, through the witness evaluator.
    #[test]
    fn symbolic_shift_matches_concrete_shift_exhaustively_at_small_widths() {
        for kind in [
            ShiftKind::Left,
            ShiftKind::LogicalRight,
            ShiftKind::ArithmeticRight,
        ] {
            for w in 1u32..=6 {
                for cw in 1u32..=8 {
                    let x = SymExpr::new_var("x", w);
                    let c = SymExpr::new_var("c", cw);
                    let (SymExpr::Var { id: xi, .. }, SymExpr::Var { id: ci, .. }) = (&x, &c)
                    else {
                        unreachable!()
                    };
                    let (xi, ci): (SymNodeId, SymNodeId) = (*xi, *ci);
                    let e = shift_sym(kind, x.clone(), w, c.clone(), cw);
                    assert_eq!(e.get_bit_width(), w);
                    for v in 0..=mask(w) {
                        for cv in 0..=mask(cw) {
                            let env = HashMap::from([(xi, v), (ci, cv)]);
                            let got = crate::symbolic::eval_sym_bv(&e, &env).expect("eval");
                            assert_eq!(
                                got,
                                shift(kind, v, w, cv),
                                "{kind:?} w={w} cw={cw} v={v} c={cv}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// The definitions, written independently: arbitrary precision against
    /// the representable range.
    fn intrinsic_reference(op: Intrinsic, l: u64, r: u64, bits: u32) -> u64 {
        let as_signed = |v: u64| {
            let v = v & mask(bits);
            if v >> (bits - 1) & 1 == 1 {
                i128::from(v) - (1i128 << bits)
            } else {
                i128::from(v)
            }
        };
        let (min, max) = (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1);
        let out = match op {
            Intrinsic::Carry => {
                u128::from(l & mask(bits)) + u128::from(r & mask(bits)) > u128::from(mask(bits))
            }
            Intrinsic::SCarry => !(min..=max).contains(&(as_signed(l) + as_signed(r))),
            Intrinsic::SBorrow => !(min..=max).contains(&(as_signed(l) - as_signed(r))),
            Intrinsic::Popcount => return u64::from((l & mask(bits)).count_ones()),
        };
        u64::from(out)
    }

    const INTRINSICS: [Intrinsic; 4] = [
        Intrinsic::Carry,
        Intrinsic::SCarry,
        Intrinsic::SBorrow,
        Intrinsic::Popcount,
    ];

    #[test]
    fn concrete_intrinsics_match_the_arbitrary_precision_definition() {
        for op in INTRINSICS {
            for bits in 1u32..=6 {
                for l in 0..=mask(bits) {
                    for r in 0..=mask(bits) {
                        assert_eq!(
                            op.apply(l, r, bits),
                            intrinsic_reference(op, l, r, bits),
                            "{op:?} bits={bits} l={l} r={r}"
                        );
                    }
                }
            }
            // The edges at 64 bits, where a u64 sum overflows.
            let edges = [0, 1, 2, i64::MAX as u64, 1 << 63, u64::MAX - 1, u64::MAX];
            for l in edges {
                for r in edges {
                    assert_eq!(
                        op.apply(l, r, 64),
                        intrinsic_reference(op, l, r, 64),
                        "{op:?} bits=64 l={l:#x} r={r:#x}"
                    );
                }
            }
        }
    }

    /// Exhaustive at small widths, every count width from 1 (the count
    /// wraps) to wider than any count, through the witness evaluator.
    #[test]
    fn symbolic_intrinsics_match_concrete_intrinsics_exhaustively_at_small_widths() {
        for op in INTRINSICS {
            for bits in 1u32..=6 {
                let count_widths: &[u32] = if op == Intrinsic::Popcount {
                    &[1, 2, 3, 8]
                } else {
                    &[1]
                };
                for &count_bits in count_widths {
                    let x = SymExpr::new_var("x", bits);
                    let y = SymExpr::new_var("y", bits);
                    let (SymExpr::Var { id: xi, .. }, SymExpr::Var { id: yi, .. }) = (&x, &y)
                    else {
                        unreachable!()
                    };
                    let (xi, yi): (SymNodeId, SymNodeId) = (*xi, *yi);
                    let e = op.apply_sym(x.clone(), y.clone(), bits, count_bits);
                    let out_bits = if op == Intrinsic::Popcount {
                        count_bits
                    } else {
                        1
                    };
                    assert_eq!(e.get_bit_width(), out_bits, "{op:?} bits={bits}");
                    for l in 0..=mask(bits) {
                        for r in 0..=mask(bits) {
                            let env = HashMap::from([(xi, l), (yi, r)]);
                            let got = crate::symbolic::eval_sym_bv(&e, &env).expect("eval");
                            assert_eq!(
                                got,
                                op.apply(l, r, bits) & mask(out_bits),
                                "{op:?} bits={bits} count_bits={count_bits} l={l} r={r}"
                            );
                        }
                    }
                }
            }
        }
    }
}
