//! Inverting operand expressions: fix token bits so that an expression takes a
//! wanted value.
//!
//! The decoder computes an operand from instruction bits; the encoder is given
//! the value and must find the bits. However they are found, the expression is
//! evaluated again afterwards, so a gap here is a missed encoding rather than
//! wrong bytes.

use std::collections::BTreeSet;

use crate::compiler::CompiledPatternExpression as Expr;
use crate::packed_context::ContextWords;

use super::super::walker::checks::{
    checked_pattern_add, checked_pattern_div, checked_pattern_left_shift, checked_pattern_negate,
    checked_pattern_right_shift, checked_pattern_sub, pattern_context_bits_i64,
    wrapping_pattern_mul,
};
use super::super::{i64_to_u64_bits, packed_context_bits, u64_to_i64_bits};
use super::bits::{Bits, Field};

/// The most free token bits for which every assignment is tried.
const MAX_ENUMERATED_BITS: usize = 16;
/// The most free bits one side of an operator may have for each of its values to
/// be tried while the other side is inverted.
const MAX_SPLIT_BITS: usize = 8;

/// What an expression reads besides the bits being written.
pub(super) struct Env<'a> {
    /// Address of the instruction, in words of the default space.
    pub(super) inst_start: i64,
    pub(super) inst_next: i64,
    pub(super) context: ContextWords,
    /// The expression behind `OperandValue { index }` and that operand's base,
    /// which is where the decoder evaluates it.
    pub(super) operand: &'a dyn Fn(usize) -> Option<(usize, &'a Expr)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SolveError {
    NotRepresentable,
    Unsupported(&'static str),
}

fn token_field(expr: &Expr) -> Option<Field> {
    let Expr::TokenField {
        big_endian,
        sign_bit,
        bit_start,
        bit_end,
        byte_start,
        byte_end,
        shift,
    } = *expr
    else {
        return None;
    };
    Some(Field {
        big_endian,
        signed: sign_bit,
        bit_start,
        bit_end,
        byte_start,
        byte_end,
        shift,
    })
}

/// The value of `expr` with free token bits read as zero, in the decoder's
/// arithmetic. `None` where the decoder would fail.
pub(super) fn evaluate(expr: &Expr, base: usize, bits: &Bits, env: &Env<'_>) -> Option<i64> {
    let value = |inner: &Expr| evaluate(inner, base, bits, env);
    match expr {
        Expr::Constant(constant) => Some(*constant),
        Expr::InstStart => Some(env.inst_start),
        Expr::InstNext => Some(env.inst_next),
        Expr::InstNext2 => None,
        Expr::TokenField { .. } => Some(token_field(expr)?.read(bits, base)),
        Expr::ContextField {
            sign_bit,
            bit_start,
            bit_end,
            ..
        } => {
            let width = bit_end.checked_sub(*bit_start)?.checked_add(1)?;
            let raw = packed_context_bits(env.context, *bit_start, width).ok()?;
            pattern_context_bits_i64(u64::from(raw), width, *sign_bit).ok()
        }
        Expr::OperandValue { index } => {
            let (base, inner) = (env.operand)(*index)?;
            evaluate(inner, base, bits, env)
        }
        Expr::Add(lhs, rhs) => checked_pattern_add(value(lhs)?, value(rhs)?).ok(),
        Expr::Sub(lhs, rhs) => checked_pattern_sub(value(lhs)?, value(rhs)?).ok(),
        Expr::Mul(lhs, rhs) => Some(wrapping_pattern_mul(value(lhs)?, value(rhs)?)),
        Expr::Div(lhs, rhs) => checked_pattern_div(value(lhs)?, value(rhs)?).ok(),
        Expr::LeftShift(lhs, rhs) => checked_pattern_left_shift(value(lhs)?, value(rhs)?).ok(),
        Expr::RightShift(lhs, rhs) => checked_pattern_right_shift(value(lhs)?, value(rhs)?).ok(),
        Expr::And(lhs, rhs) => Some(value(lhs)? & value(rhs)?),
        Expr::Or(lhs, rhs) => Some(value(lhs)? | value(rhs)?),
        Expr::Xor(lhs, rhs) => Some(value(lhs)? ^ value(rhs)?),
        Expr::Negate(inner) => checked_pattern_negate(value(inner)?).ok(),
        Expr::Not(inner) => Some(!value(inner)?),
    }
}

/// The token bits `expr` reads that nothing has fixed yet, as (byte, mask).
fn free_bits(expr: &Expr, base: usize, bits: &Bits, env: &Env<'_>) -> BTreeSet<(usize, u8)> {
    fn collect(
        expr: &Expr,
        base: usize,
        bits: &Bits,
        env: &Env<'_>,
        free: &mut BTreeSet<(usize, u8)>,
    ) {
        match expr {
            Expr::TokenField { .. } => {
                let Some(field) = token_field(expr) else {
                    return;
                };
                for bit in 0..field.width().min(64) {
                    if let Some((byte, mask)) = field.position(bit) {
                        if !bits.is_fixed(base + byte, mask) {
                            free.insert((base + byte, mask));
                        }
                    }
                }
            }
            Expr::OperandValue { index } => {
                if let Some((base, inner)) = (env.operand)(*index) {
                    collect(inner, base, bits, env, free);
                }
            }
            Expr::Add(lhs, rhs)
            | Expr::Sub(lhs, rhs)
            | Expr::Mul(lhs, rhs)
            | Expr::Div(lhs, rhs)
            | Expr::LeftShift(lhs, rhs)
            | Expr::RightShift(lhs, rhs)
            | Expr::And(lhs, rhs)
            | Expr::Or(lhs, rhs)
            | Expr::Xor(lhs, rhs) => {
                collect(lhs, base, bits, env, free);
                collect(rhs, base, bits, env, free);
            }
            Expr::Negate(inner) | Expr::Not(inner) => collect(inner, base, bits, env, free),
            Expr::Constant(_)
            | Expr::InstStart
            | Expr::InstNext
            | Expr::InstNext2
            | Expr::ContextField { .. } => {}
        }
    }
    let mut free = BTreeSet::new();
    collect(expr, base, bits, env, &mut free);
    free
}

/// The value of `expr` when no free bit can change it.
fn known(expr: &Expr, base: usize, bits: &Bits, env: &Env<'_>) -> Option<i64> {
    if !free_bits(expr, base, bits, env).is_empty() {
        return None;
    }
    evaluate(expr, base, bits, env)
}

/// A field placed `shift` bits up in a sum.
struct Term {
    field: Field,
    base: usize,
    shift: u32,
}

/// Read `expr << shift` as a constant plus fields. `None` for any other form.
fn layout(
    expr: &Expr,
    base: usize,
    shift: u32,
    bits: &Bits,
    env: &Env<'_>,
    terms: &mut Vec<Term>,
    constant: &mut i64,
) -> Option<()> {
    if let Expr::OperandValue { index } = expr {
        let (base, inner) = (env.operand)(*index)?;
        return layout(inner, base, shift, bits, env, terms, constant);
    }
    if let Some(field) = token_field(expr) {
        if shift >= 64 {
            return None;
        }
        terms.push(Term { field, base, shift });
        return Some(());
    }
    if let Some(value) = known(expr, base, bits, env) {
        *constant = constant.wrapping_add(value.checked_shl(shift)?);
        return Some(());
    }
    match expr {
        Expr::Add(lhs, rhs) => {
            layout(lhs, base, shift, bits, env, terms, constant)?;
            layout(rhs, base, shift, bits, env, terms, constant)
        }
        // An `or` is a sum only while no constant overlaps the fields.
        Expr::Or(lhs, rhs) => {
            let before = *constant;
            layout(lhs, base, shift, bits, env, terms, constant)?;
            layout(rhs, base, shift, bits, env, terms, constant)?;
            (*constant == before).then_some(())
        }
        Expr::LeftShift(lhs, rhs) => {
            let amount = u32::try_from(known(rhs, base, bits, env)?).ok()? & 63;
            layout(lhs, base, shift + amount, bits, env, terms, constant)
        }
        Expr::Mul(lhs, rhs) => {
            let (inner, factor) = match known(rhs, base, bits, env) {
                Some(factor) => (lhs, factor),
                None => (rhs, known(lhs, base, bits, env)?),
            };
            if factor <= 0 || factor & (factor - 1) != 0 {
                return None;
            }
            let shift = shift + factor.trailing_zeros();
            layout(inner, base, shift, bits, env, terms, constant)
        }
        _ => None,
    }
}

/// What a field shifted up by `amount` must hold to give `value`. The bits
/// shifted out above are free, so a signed field takes the arithmetic shift and
/// an unsigned one the logical.
fn shifted_down(value: i64, amount: u32, signed: bool) -> i64 {
    if signed {
        value >> amount
    } else {
        u64_to_i64_bits(i64_to_u64_bits(value) >> amount)
    }
}

/// Split `target` over fields that do not overlap, of which only the highest may
/// be signed: then there is exactly one assignment. `None` for other forms.
fn distribute(
    expr: &Expr,
    target: i64,
    base: usize,
    bits: &mut Bits,
    env: &Env<'_>,
) -> Option<Result<(), SolveError>> {
    let mut terms = Vec::new();
    let mut constant = 0;
    layout(expr, base, 0, bits, env, &mut terms, &mut constant)?;
    terms.sort_by_key(|term| term.shift);
    let overlapping = terms
        .windows(2)
        .any(|pair| pair[0].field.signed || pair[0].shift + pair[0].field.width() > pair[1].shift);
    if overlapping || terms.last()?.shift + terms.last()?.field.width() > 64 {
        return None;
    }
    let rest = target.wrapping_sub(constant);
    let top = terms.len() - 1;
    for (index, term) in terms.iter().enumerate() {
        let mut value = shifted_down(rest, term.shift, term.field.signed);
        if index != top {
            value &= u64_to_i64_bits((1u64 << term.field.width()) - 1);
        }
        let written = term
            .field
            .raw_of(value)
            .is_some_and(|raw| term.field.write(bits, term.base, raw));
        if !written {
            return Some(Err(SolveError::NotRepresentable));
        }
    }
    Some(Ok(()))
}

/// Undo one operator whose other side is already known.
fn invert(
    expr: &Expr,
    target: i64,
    base: usize,
    bits: &mut Bits,
    env: &Env<'_>,
) -> Option<Result<(), SolveError>> {
    let side = |expr: &Expr| known(expr, base, bits, env);
    let (inner, wanted) = match expr {
        Expr::Add(lhs, rhs) => match side(lhs) {
            Some(value) => (rhs, target.checked_sub(value)),
            None => (lhs, target.checked_sub(side(rhs)?)),
        },
        Expr::Sub(lhs, rhs) => match side(lhs) {
            Some(value) => (rhs, value.checked_sub(target)),
            None => (lhs, target.checked_add(side(rhs)?)),
        },
        Expr::Xor(lhs, rhs) => match side(lhs) {
            Some(value) => (rhs, Some(target ^ value)),
            None => (lhs, Some(target ^ side(rhs)?)),
        },
        Expr::Not(inner) => (inner, Some(!target)),
        Expr::Negate(inner) => (inner, target.checked_neg()),
        Expr::LeftShift(lhs, rhs) => {
            let amount = u32::try_from(side(rhs)?).ok()? & 63;
            let low = u64_to_i64_bits((1u64 << amount) - 1);
            if target & low != 0 {
                return Some(Err(SolveError::NotRepresentable));
            }
            // Whether the shifted side is signed shows only in what it takes.
            let [signed, unsigned] = [true, false].map(|s| shifted_down(target, amount, s));
            return Some(match solve(lhs, signed, base, bits, env) {
                Err(SolveError::NotRepresentable) => solve(lhs, unsigned, base, bits, env),
                result => result,
            });
        }
        Expr::Mul(lhs, rhs) => {
            let (inner, factor) = match side(rhs) {
                Some(factor) => (lhs, factor),
                None => (rhs, side(lhs)?),
            };
            if factor == 0 {
                return None;
            }
            let exact = target.checked_rem(factor) == Some(0);
            (inner, target.checked_div(factor).filter(|_| exact))
        }
        _ => return None,
    };
    Some(match wanted {
        Some(wanted) => solve(inner, wanted, base, bits, env),
        None => Err(SolveError::NotRepresentable),
    })
}

/// Write assignment `number` of the `free` bits.
fn assign(bits: &mut Bits, free: &[(usize, u8)], number: u32) -> bool {
    free.iter().enumerate().all(|(index, &(byte, mask))| {
        let value = if number >> index & 1 != 0 { mask } else { 0 };
        bits.require(byte, mask, value)
    })
}

/// Neither side of the operator is known and together they are too wide to
/// enumerate: try every value of a narrow side and invert for the other, as
/// `imm16 << (hw * 16)` needs.
fn split(
    expr: &Expr,
    target: i64,
    base: usize,
    bits: &mut Bits,
    env: &Env<'_>,
) -> Option<Result<(), SolveError>> {
    let sides = match expr {
        Expr::Add(lhs, rhs) | Expr::Sub(lhs, rhs) | Expr::Xor(lhs, rhs) | Expr::Mul(lhs, rhs) => {
            vec![rhs, lhs]
        }
        // Only the amount: a known value does not say how far it was shifted.
        Expr::LeftShift(_, rhs) => vec![rhs],
        _ => return None,
    };
    let free: Vec<_> = sides
        .into_iter()
        .map(|side| free_bits(side, base, bits, env))
        .min_by_key(BTreeSet::len)
        .filter(|free| (1..=MAX_SPLIT_BITS).contains(&free.len()))?
        .into_iter()
        .collect();
    let mut failure = SolveError::NotRepresentable;
    for number in 0..1u32 << free.len() {
        let mut trial = bits.clone();
        if !assign(&mut trial, &free, number) {
            continue;
        }
        match invert(expr, target, base, &mut trial, env) {
            Some(Ok(())) if evaluate(expr, base, &trial, env) == Some(target) => {
                *bits = trial;
                return Some(Ok(()));
            }
            Some(Ok(())) | Some(Err(SolveError::NotRepresentable)) => {}
            Some(Err(error)) => failure = error,
            None => failure = SolveError::Unsupported("expression has no inverse"),
        }
    }
    Some(Err(failure))
}

/// Try every assignment of a few free bits, smallest first.
fn enumerate(
    expr: &Expr,
    target: i64,
    base: usize,
    bits: &mut Bits,
    env: &Env<'_>,
    free: BTreeSet<(usize, u8)>,
) -> Result<(), SolveError> {
    if free.len() > MAX_ENUMERATED_BITS {
        return split(expr, target, base, bits, env)
            .unwrap_or(Err(SolveError::Unsupported("expression has no inverse")));
    }
    let free: Vec<_> = free.into_iter().collect();
    for number in 0..1u32 << free.len() {
        let mut trial = bits.clone();
        if assign(&mut trial, &free, number) && evaluate(expr, base, &trial, env) == Some(target) {
            *bits = trial;
            return Ok(());
        }
    }
    Err(SolveError::NotRepresentable)
}

/// Fix token bits at `base` so that `expr` evaluates to `target`. `bits` is
/// left as it was on error.
pub(super) fn solve(
    expr: &Expr,
    target: i64,
    base: usize,
    bits: &mut Bits,
    env: &Env<'_>,
) -> Result<(), SolveError> {
    if let Expr::OperandValue { index } = expr {
        let (base, inner) = (env.operand)(*index).ok_or(SolveError::Unsupported(
            "operand value without an expression",
        ))?;
        return solve(inner, target, base, bits, env);
    }
    let mut trial = bits.clone();
    let free = free_bits(expr, base, &trial, env);
    if !free.is_empty() {
        match distribute(expr, target, base, &mut trial, env)
            .or_else(|| invert(expr, target, base, &mut trial, env))
        {
            Some(result) => result?,
            None => enumerate(expr, target, base, &mut trial, env, free)?,
        }
    }
    if evaluate(expr, base, &trial, env) != Some(target) {
        return Err(SolveError::NotRepresentable);
    }
    *bits = trial;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::CompiledPatternExpression as E;

    fn tf(byte_start: u32, byte_end: u32, shift: i32, width: u32, signed: bool) -> E {
        E::TokenField {
            big_endian: false,
            sign_bit: signed,
            bit_start: 0,
            bit_end: width - 1,
            byte_start,
            byte_end,
            shift,
        }
    }

    fn c(value: i64) -> E {
        E::Constant(value)
    }

    fn add(a: E, b: E) -> E {
        E::Add(Box::new(a), Box::new(b))
    }

    fn sub(a: E, b: E) -> E {
        E::Sub(Box::new(a), Box::new(b))
    }

    fn mul(a: E, b: E) -> E {
        E::Mul(Box::new(a), Box::new(b))
    }

    fn or(a: E, b: E) -> E {
        E::Or(Box::new(a), Box::new(b))
    }

    fn xor(a: E, b: E) -> E {
        E::Xor(Box::new(a), Box::new(b))
    }

    fn shl(a: E, b: E) -> E {
        E::LeftShift(Box::new(a), Box::new(b))
    }

    fn env(inst_start: i64) -> Env<'static> {
        Env {
            inst_start,
            inst_next: inst_start + 4,
            context: ContextWords::ZERO,
            operand: &|_| None,
        }
    }

    // RISC-V S immediate: (imm[31:25] << 5) | imm[11:7].
    fn imm_s() -> E {
        or(shl(tf(3, 3, 1, 7, true), c(5)), tf(0, 1, 7, 5, false))
    }

    // RISC-V B immediate: inst_start + ((s31 << 12) | (b30_25 << 5) | (b11_8 << 1) | (b7 << 11)).
    fn imm_sb() -> E {
        add(
            E::InstStart,
            or(
                or(
                    or(
                        shl(tf(3, 3, 7, 1, true), c(12)),
                        shl(tf(3, 3, 1, 6, false), c(5)),
                    ),
                    shl(tf(1, 1, 0, 4, false), c(1)),
                ),
                shl(tf(0, 0, 7, 1, false), c(11)),
            ),
        )
    }

    #[test]
    fn a_split_immediate_is_distributed_over_its_fields() {
        let mut bits = Bits::default();
        solve(&imm_s(), -4, 0, &mut bits, &env(0)).unwrap();
        assert_eq!(evaluate(&imm_s(), 0, &bits, &env(0)), Some(-4));
        assert_eq!(bits.bytes(4), [0x00, 0x0e, 0x00, 0xfe]);
    }

    #[test]
    fn a_pc_relative_target_is_solved_and_bounded() {
        let env = env(0x1000);
        for target in [0x0ffc, 0x1ffe, 0x0000] {
            let mut bits = Bits::default();
            solve(&imm_sb(), target, 0, &mut bits, &env).unwrap();
            assert_eq!(evaluate(&imm_sb(), 0, &bits, &env), Some(target));
        }
        for target in [0x1001, 0x2000, -2] {
            assert_eq!(
                solve(&imm_sb(), target, 0, &mut Bits::default(), &env),
                Err(SolveError::NotRepresentable),
                "{target:#x}"
            );
        }
    }

    #[test]
    fn a_target_below_address_zero_is_a_backward_offset() {
        let mut bits = Bits::default();
        solve(&imm_sb(), -8, 0, &mut bits, &env(0)).unwrap();
        assert_eq!(evaluate(&imm_sb(), 0, &bits, &env(0)), Some(-8));
    }

    #[test]
    fn an_expression_with_no_inverse_is_enumerated_when_small() {
        // imm8 * imm8 has no operator inverse.
        let expr = mul(tf(0, 0, 0, 8, false), tf(0, 0, 0, 8, false));
        let mut bits = Bits::default();
        solve(&expr, 49, 0, &mut bits, &env(0)).unwrap();
        assert_eq!(bits.bytes(1), [7]);
        assert_eq!(
            solve(&expr, 50, 0, &mut Bits::default(), &env(0)),
            Err(SolveError::NotRepresentable)
        );
    }

    #[test]
    fn a_large_expression_with_no_inverse_is_unsupported() {
        let expr = mul(tf(0, 3, 0, 32, false), tf(0, 3, 0, 32, false));
        assert!(matches!(
            solve(&expr, 49, 0, &mut Bits::default(), &env(0)),
            Err(SolveError::Unsupported(_))
        ));
    }

    #[test]
    fn a_field_shifted_by_another_field_is_solved() {
        // AArch64 movz: imm16 << (hw * 16). 18 free bits, too many to enumerate.
        let expr = shl(tf(0, 1, 0, 16, false), mul(tf(2, 2, 0, 2, false), c(16)));
        for (target, bytes) in [
            (0x1234, [0x34, 0x12, 0]),
            (0x1234_0000, [0x34, 0x12, 1]),
            (0x1234_0000_0000_0000, [0x34, 0x12, 3]),
        ] {
            let mut bits = Bits::default();
            solve(&expr, target, 0, &mut bits, &env(0)).unwrap();
            assert_eq!(bits.bytes(3), bytes, "{target:#x}");
        }
        assert_eq!(
            solve(&expr, 0x1_2345, 0, &mut Bits::default(), &env(0)),
            Err(SolveError::NotRepresentable)
        );
    }

    #[test]
    fn an_unsigned_field_shifted_into_the_sign_bit_is_solved() {
        let imm16 = || tf(0, 1, 0, 16, false);
        // By a constant, and by another field as AArch64 movz does.
        let fixed = shl(imm16(), c(48));
        let chosen = shl(imm16(), mul(tf(2, 2, 0, 2, false), c(16)));
        for (halfword, low, high) in [(0x8000u64, 0x00, 0x80), (0xffff, 0xff, 0xff)] {
            let target = (halfword << 48) as i64;
            let mut bits = Bits::default();
            solve(&fixed, target, 0, &mut bits, &env(0)).unwrap();
            assert_eq!(bits.bytes(2), [low, high], "{target:#x}");
            let mut bits = Bits::default();
            solve(&chosen, target, 0, &mut bits, &env(0)).unwrap();
            assert_eq!(bits.bytes(3), [low, high, 3], "{target:#x}");
        }
    }

    #[test]
    fn constants_are_inverted_around_a_field() {
        let field = || tf(0, 0, 0, 8, false);
        for (expr, target, byte) in [
            (sub(c(100), field()), 90, 10),
            (xor(field(), c(0xff)), 0xf0, 0x0f),
            (add(mul(field(), c(3)), c(1)), 31, 10),
        ] {
            let mut bits = Bits::default();
            solve(&expr, target, 0, &mut bits, &env(0)).unwrap();
            assert_eq!(bits.bytes(1), [byte], "{expr:?}");
        }
        assert_eq!(
            solve(&mul(field(), c(3)), 31, 0, &mut Bits::default(), &env(0)),
            Err(SolveError::NotRepresentable)
        );
    }

    #[test]
    fn bits_the_pattern_fixed_are_kept() {
        let field = tf(0, 0, 0, 8, false);
        let mut bits = Bits::default();
        assert!(bits.require(0, 0x0f, 0x05));
        assert_eq!(
            solve(&field, 0x16, 0, &mut bits, &env(0)),
            Err(SolveError::NotRepresentable)
        );
        assert_eq!(bits.bytes(1), [0x05]);
        solve(&field, 0x15, 0, &mut bits, &env(0)).unwrap();
        assert_eq!(bits.bytes(1), [0x15]);
    }

    #[test]
    fn an_operand_value_is_solved_where_the_operand_is() {
        let operand = tf(0, 0, 0, 8, false);
        let lookup = |index: usize| (index == 3).then_some((2usize, &operand));
        let env = Env {
            inst_start: 0,
            inst_next: 4,
            context: ContextWords::ZERO,
            operand: &lookup,
        };
        let mut bits = Bits::default();
        let expr = add(E::OperandValue { index: 3 }, c(1));
        solve(&expr, 8, 0, &mut bits, &env).unwrap();
        assert_eq!(bits.bytes(3), [0, 0, 7]);
    }
}
