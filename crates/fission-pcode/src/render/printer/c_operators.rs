//! The casts that make each C integer operator compute what the IR operator
//! means: given what C reads each printed operand as ([`Scalar`]), an operand
//! is viewed through another type only where C would otherwise differ.

use super::*;

/// The signedness an arithmetic or bitwise node, or a `?:`, extends its result
/// by when C widens it unasked (an assignment, a store, a return). Its tag says unsigned
/// on purpose, and signed only when an operand does too: the builder leaves a
/// signed tag on a 32-bit operation whose zero extension it dropped, so that
/// tag alone does not change how C extends the value. A cast or a comparison
/// asks for the extension, and reads the tag ([`Printed::extended_by`]).
fn implicit_sign(ty: &NirType, operands: &[Scalar]) -> Option<bool> {
    match ty {
        NirType::Int { signed: false, .. } => Some(false),
        _ => (operands
            .iter()
            .any(|value| !value.literal && value.sign == Some(true))
            && operands
                .iter()
                .all(|value| value.literal || value.sign == Some(true)))
        .then_some(true),
    }
}

fn is_signed(ty: &NirType) -> bool {
    matches!(ty, NirType::Int { signed: true, .. })
}

/// The bits of a `ty` value that are read: a consumer that stores, returns or
/// casts to fewer than its width never sees the rest, so an operator whose low
/// bits depend only on its operands' low bits need not compute them.
fn demanded_width(ty: &NirType, demand: Option<u32>) -> Option<u32> {
    int_width(ty).map(|width| demand.map_or(width, |demand| width.min(demand)))
}

/// Widen an operand to the width the operator computes in.
pub(super) fn widen_operand(operand: Printed, width: u32) -> Printed {
    match operand.scalar {
        Some(value) if value.width < width => operand.for_widening(),
        _ => operand,
    }
}

/// The value of an operator that keeps a reading when both operands have it:
/// `& | ^`, and the arms of `?:`.
fn combined(c: CInt, width: u32, sign: Option<bool>, operands: [Scalar; 2]) -> Scalar {
    if c.bits == width {
        return Scalar::held(c, width, sign);
    }
    let dirty = Scalar::dirty(c, width, sign);
    if operands.iter().any(|value| value.width > width) {
        return dirty;
    }
    Scalar {
        as_signed: operands.iter().all(|value| value.as_signed) && c.signed == Some(true),
        as_unsigned: operands.iter().all(|value| value.as_unsigned),
        ..dirty
    }
}

/// `+ - * & | ^`: the low `N` bits of the result depend only on the low `N`
/// bits of the operands, so C has to compute in at least `N` bits, extend a
/// narrower operand as the IR does, and leave no one reading above `N`.
pub(super) fn arithmetic(
    op: HirBinaryOp,
    ty: &NirType,
    demand: Option<u32>,
    [lhs, rhs]: [Printed; 2],
) -> ([Printed; 2], Option<Scalar>) {
    let (Some(width), Some(_), Some(_)) = (demanded_width(ty, demand), lhs.scalar, rhs.scalar)
    else {
        return ([lhs, rhs], None);
    };
    let mut lhs = widen_operand(lhs, width);
    let rhs = widen_operand(rhs, width);
    let (Some(mut left), Some(right)) = (lhs.scalar, rhs.scalar) else {
        return ([lhs, rhs], None);
    };
    if left.c.common(right.c).bits < width {
        lhs = lhs.operand_view(width, is_signed(ty));
        let Some(viewed) = lhs.scalar else {
            return ([lhs, rhs], None);
        };
        left = viewed;
    }
    let value = arithmetic_value(op, ty, width, [left, right]);
    ([lhs, rhs], Some(value))
}

fn arithmetic_value(op: HirBinaryOp, ty: &NirType, width: u32, operands: [Scalar; 2]) -> Scalar {
    let [left, right] = operands;
    let c = left.c.common(right.c);
    let sign = implicit_sign(ty, &operands);
    let mut value = match op {
        HirBinaryOp::And | HirBinaryOp::Or | HirBinaryOp::Xor => combined(c, width, sign, operands),
        _ if c.bits == width => Scalar::held(c, width, sign),
        _ => Scalar::dirty(c, width, sign),
    };
    // A mask is no larger than a non-negative operand of it, so it keeps that
    // operand's readings whatever the other one is.
    if op == HirBinaryOp::And {
        let masks = operands
            .into_iter()
            .filter(|mask| mask.as_unsigned && mask.width <= width);
        for mask in masks {
            value.as_unsigned = true;
            value.as_signed |= mask.as_signed;
        }
    }
    value
}

/// `~` commutes with sign extension, so C extends the complement of a signed
/// operand just as the IR would extend the operand. `-` does not: the most
/// negative value does not fit.
fn complement_stays_signed(op: HirUnaryOp, value: Scalar, width: u32) -> bool {
    if op != HirUnaryOp::BitNot || value.width > width {
        return false;
    }
    value.as_signed && value.c.promoted().signed == Some(true)
}

/// Unary `-` and `~`.
pub(super) fn negation(
    op: HirUnaryOp,
    ty: &NirType,
    demand: Option<u32>,
    operand: Printed,
) -> (Printed, Option<Scalar>) {
    let (Some(width), Some(_)) = (demanded_width(ty, demand), operand.scalar) else {
        return (operand, None);
    };
    let mut operand = widen_operand(operand, width);
    let Some(mut value) = operand.scalar else {
        return (operand, None);
    };
    // A literal mask needs no wider type. A variable keeps its cast, since an
    // unprototyped call would be passed the narrower one.
    let mask = value.literal && complement_stays_signed(op, value, width);
    if value.c.promoted().bits < width && !mask {
        operand = operand.operand_view(width, is_signed(ty));
        let Some(viewed) = operand.scalar else {
            return (operand, None);
        };
        value = viewed;
    }
    let c = value.c.promoted();
    let sign = implicit_sign(ty, &[value]);
    let result = if c.bits == width {
        Scalar::held(c, width, sign)
    } else {
        Scalar {
            as_signed: complement_stays_signed(op, value, width),
            ..Scalar::dirty(c, width, sign)
        }
    };
    (operand, Some(result))
}

/// Whether the shift count is a literal no larger than `limit`.
pub(super) fn count_below(count: &HirExpr, limit: u32) -> bool {
    matches!(count, HirExpr::Const(value, _) if (0..i64::from(limit)).contains(value))
}

/// The left operand of `<<`: C shifts in its promoted type, which has to hold
/// both the operand and the result.
pub(super) fn left_shifted(ty: &NirType, demand: Option<u32>, operand: Printed) -> Printed {
    let (Some(width), Some(value)) = (demanded_width(ty, demand), operand.scalar) else {
        return operand;
    };
    let width = width.max(value.width);
    let operand = widen_operand(operand, width);
    match operand.scalar {
        Some(value) if value.c.promoted().bits < width => operand.operand_view(width, false),
        _ => operand,
    }
}

/// The value of `<<`, whose left operand is `operand`.
pub(super) fn left_shift_value(
    ty: &NirType,
    demand: Option<u32>,
    operand: Option<Scalar>,
) -> Option<Scalar> {
    let width = demanded_width(ty, demand)?;
    let c = operand?.c.promoted();
    let sign = match ty {
        NirType::Int { signed: false, .. } => Some(false),
        _ => None,
    };
    Some(Scalar::held(c, width, sign))
}

/// The left operand of `>>`: a logical shift reads it unsigned and an
/// arithmetic one signed, each at its own width, whatever it was declared as.
pub(super) fn right_shifted(
    op: HirBinaryOp,
    ty: &NirType,
    operand: Printed,
    count: &HirExpr,
) -> (Printed, Option<Scalar>) {
    let arithmetic = op == HirBinaryOp::Sar;
    let Some(value) = operand.scalar else {
        return (operand, None);
    };
    let own = value.width;
    let operand = if value.reads(arithmetic) {
        operand
    } else {
        operand.operand_view(own, arithmetic)
    };
    let (Some(width), Some(_)) = (int_width(ty), operand.scalar) else {
        return (operand, None);
    };
    let operand = with_shift_room(operand, arithmetic, width.max(own), count);
    let Some(value) = operand.scalar else {
        return (operand, None);
    };
    let sign = match ty {
        NirType::Int { signed, .. } if arithmetic => Some(*signed),
        NirType::Int { signed: false, .. } => Some(false),
        _ => None,
    };
    let mut result = Scalar::dirty(value.c.promoted(), width, sign);
    if own <= width {
        (result.as_signed, result.as_unsigned) =
            right_shift_readings(arithmetic, value, own < width, count);
    }
    (operand, Some(result))
}

/// A shift by 32 places or more, or by an unknown count, of a value wider than
/// its C type needs `at` bits to shift in.
fn with_shift_room(operand: Printed, arithmetic: bool, at: u32, count: &HirExpr) -> Printed {
    let short = operand
        .scalar
        .is_some_and(|value| at > 32 && value.c.promoted().bits < at);
    if short && !count_below(count, 32) {
        operand.operand_view(at, arithmetic)
    } else {
        operand
    }
}

/// The signed and unsigned readings of a `>>` result at least as wide as the
/// operand; `wider` when it is strictly wider.
fn right_shift_readings(
    arithmetic: bool,
    operand: Scalar,
    wider: bool,
    count: &HirExpr,
) -> (bool, bool) {
    if arithmetic {
        return (true, operand.non_negative());
    }
    // A zero enters at the top, so the result is non-negative once anything
    // has been shifted in, or if its type has a spare bit.
    let shifted = matches!(count, HirExpr::Const(by, _) if *by > 0);
    (wider || shifted, true)
}

/// Whether C converts both operands to the operator's own type, `at` bits of
/// `signed`, without changing their bits.
fn converts_to(left: Scalar, right: Scalar, at: u32, signed: bool) -> bool {
    let own = CInt {
        bits: at,
        signed: Some(signed),
    };
    if left.c.common(right.c) != own {
        return false;
    }
    left.faithful(at) && right.faithful(at)
}

/// `/` and `%`: C has to divide at the operands' width with the node's
/// signedness.
pub(super) fn division(
    ty: &NirType,
    lhs: Printed,
    rhs: Printed,
) -> (Printed, Printed, Option<Scalar>) {
    let (Some(width), Some(_), Some(_)) = (int_width(ty), lhs.scalar, rhs.scalar) else {
        return (lhs, rhs, None);
    };
    let signed = is_signed(ty);
    let at = lhs.width().max(rhs.width());
    let (lhs, rhs) = (read_at(lhs, at, true), read_at(rhs, at, true));
    if lhs.scalar.is_none() || rhs.scalar.is_none() {
        return (lhs, rhs, None);
    }
    let (lhs, rhs) = if at >= 32 {
        divide_in_type(lhs, rhs, at, signed)
    } else {
        // Both are promoted to `int`, so the values themselves must be right.
        (read_as(lhs, at, signed), read_as(rhs, at, signed))
    };
    let (Some(left), Some(right)) = (lhs.scalar, rhs.scalar) else {
        return (lhs, rhs, None);
    };
    let value = quotient(left.c.common(right.c), width, at, signed);
    (lhs, rhs, Some(value))
}

/// Operands of 32 bits or more divide in their own C type, so that type has to
/// be the node's.
fn divide_in_type(mut lhs: Printed, mut rhs: Printed, at: u32, signed: bool) -> (Printed, Printed) {
    let own = CInt {
        bits: at,
        signed: Some(signed),
    };
    let typed = |operand: &Printed| {
        operand
            .scalar
            .is_some_and(|value| value.width == at && value.c == own)
    };
    let done = |lhs: &Printed, rhs: &Printed| match (lhs.scalar, rhs.scalar) {
        (Some(left), Some(right)) => converts_to(left, right, at, signed),
        _ => true,
    };
    let (left_typed, right_typed) = (typed(&lhs), typed(&rhs));
    if !done(&lhs, &rhs) && !left_typed {
        lhs = lhs.operand_view(at, signed);
    }
    if !done(&lhs, &rhs) && !right_typed {
        rhs = rhs.operand_view(at, signed);
    }
    (lhs, rhs)
}

/// The operand viewed at `at` bits, unless C already reads its value there as
/// the IR does.
fn read_as(operand: Printed, at: u32, signed: bool) -> Printed {
    match operand.scalar {
        Some(value) if !value.reads_at(at, signed) => operand.operand_view(at, signed),
        _ => operand,
    }
}

/// The value of a division of `at`-bit operands, computed in `c`.
fn quotient(c: CInt, width: u32, at: u32, signed: bool) -> Scalar {
    if c.bits == width {
        return Scalar::held(c, width, Some(signed));
    }
    let dirty = Scalar::dirty(c, width, Some(signed));
    if width < at {
        return dirty;
    }
    Scalar {
        as_signed: signed,
        as_unsigned: !signed,
        ..dirty
    }
}

/// An operand before a comparison or a division reads it at `at` bits. A
/// narrower one is extended as the IR does. One of that width with stray bits
/// above it is truncated, unless `viewed`: the view the operator then adds
/// does that itself.
fn read_at(operand: Printed, at: u32, viewed: bool) -> Printed {
    match operand.scalar {
        Some(value) if value.width < at => operand.for_widening(),
        Some(value) if viewed && !value.exact() => operand,
        _ => operand.for_value(),
    }
}

/// A comparison of two integer operands read at `at` bits.
#[derive(Clone, Copy)]
struct Comparison {
    at: u32,
    /// `None` for `==` and `!=`, which either signedness decides.
    required: Option<bool>,
}

impl Comparison {
    fn reads(self, operand: &Printed, signed: bool) -> bool {
        operand
            .scalar
            .is_some_and(|value| value.reads_at(self.at, signed))
    }

    /// Whether C, comparing these two texts, answers what the IR does: the
    /// values are right, or C converts both to the comparison's own type
    /// without changing their bits.
    fn correct(self, lhs: &Printed, rhs: &Printed, signed: bool) -> bool {
        let (Some(left), Some(right)) = (lhs.scalar, rhs.scalar) else {
            return true;
        };
        if self.values_reach(left, right, signed) {
            return true;
        }
        self.at >= 32 && converts_to(left, right, self.at, signed)
    }

    /// The values are right, and C's conversion to the common type keeps them.
    fn values_reach(self, left: Scalar, right: Scalar, signed: bool) -> bool {
        if !(left.reads_at(self.at, signed) && right.reads_at(self.at, signed)) {
            return false;
        }
        // C converts both to `common` first, which can change a negative
        // value: harmless only for equality at no fewer than `at` bits.
        let common = left.c.common(right.c);
        if !signed || common.signed == Some(true) {
            return true;
        }
        if self.required.is_none() && common.bits >= self.at {
            return true;
        }
        left.non_negative() && right.non_negative()
    }

    /// An operand the IR holds unsigned is shown as signed, even where C's
    /// promotion would already compare it correctly.
    fn shown_signed(self, operand: Printed) -> Printed {
        let Some(value) = operand.scalar else {
            return operand;
        };
        let unsigned = value.sign == Some(false) && !value.literal;
        if unsigned || !value.reads_at(self.at, true) {
            operand.operand_view(self.at, true)
        } else {
            operand
        }
    }

    /// The signedness both operands have to be compared with, or `None` when
    /// `==` or `!=` already answers correctly.
    fn signedness(self, lhs: &Printed, rhs: &Printed) -> Option<bool> {
        if self.required.is_some() {
            return self.required;
        }
        if self.correct(lhs, rhs, false) || self.correct(lhs, rhs, true) {
            return None;
        }
        let casts =
            |signed| usize::from(!self.reads(lhs, signed)) + usize::from(!self.reads(rhs, signed));
        Some(casts(true) < casts(false))
    }

    /// Cast whichever operands C would otherwise compare wrongly.
    fn repair(self, mut lhs: Printed, mut rhs: Printed) -> (Printed, Printed) {
        let Some(signed) = self.signedness(&lhs, &rhs) else {
            return (lhs, rhs);
        };
        if !self.correct(&lhs, &rhs, signed) && !self.reads(&lhs, signed) {
            lhs = lhs.operand_view(self.at, signed);
        }
        if !self.correct(&lhs, &rhs, signed) && !self.reads(&rhs, signed) {
            rhs = rhs.operand_view(self.at, signed);
        }
        // Both values are right and C still converts one away: name the type.
        if !self.correct(&lhs, &rhs, signed) {
            lhs = lhs.operand_view(self.at, signed);
        }
        if !self.correct(&lhs, &rhs, signed) {
            rhs = rhs.operand_view(self.at, signed);
        }
        (lhs, rhs)
    }
}

fn required_signedness(op: HirBinaryOp) -> Option<bool> {
    match op {
        HirBinaryOp::Lt | HirBinaryOp::Le | HirBinaryOp::Gt | HirBinaryOp::Ge => Some(false),
        HirBinaryOp::SLt | HirBinaryOp::SLe | HirBinaryOp::SGt | HirBinaryOp::SGe => Some(true),
        _ => None,
    }
}

/// Comparisons: both operands are read at the wider of their widths, unsigned
/// for `Lt..Ge`, signed for `SLt..SGe`, and either way for `==` and `!=`.
pub(super) fn comparison(op: HirBinaryOp, lhs: Printed, rhs: Printed) -> (Printed, Printed) {
    if lhs.scalar.is_none() || rhs.scalar.is_none() {
        return (lhs, rhs);
    }
    let test = Comparison {
        at: lhs.width().max(rhs.width()),
        required: required_signedness(op),
    };
    let viewed = test.required.is_some();
    let (lhs, rhs) = (read_at(lhs, test.at, viewed), read_at(rhs, test.at, viewed));
    if lhs.scalar.is_none() || rhs.scalar.is_none() {
        return (lhs, rhs);
    }
    let (lhs, rhs) = match test.required {
        Some(true) => (test.shown_signed(lhs), test.shown_signed(rhs)),
        _ => (lhs, rhs),
    };
    test.repair(lhs, rhs)
}

/// Whether converting an arm to `common`, the type C gives `?:`, loses a
/// negative value.
fn wraps(value: Scalar, common: CInt, width: u32) -> bool {
    if common.bits >= width || common.signed == Some(true) {
        return false;
    }
    value.c.promoted().signed == Some(true) && !value.non_negative()
}

/// The arms of `?:`: C converts both to one type, so a narrower arm has to be
/// extended first.
pub(super) fn selection(
    ty: &NirType,
    then_expr: Printed,
    else_expr: Printed,
) -> (Printed, Printed, Option<Scalar>) {
    let (Some(width), Some(_), Some(_)) = (int_width(ty), then_expr.scalar, else_expr.scalar)
    else {
        return (then_expr, else_expr, None);
    };
    let mut then_expr = widen_operand(then_expr, width);
    let mut else_expr = widen_operand(else_expr, width);
    let (Some(left), Some(right)) = (then_expr.scalar, else_expr.scalar) else {
        return (then_expr, else_expr, None);
    };
    // Arms that meet in a narrower unsigned type wrap a negative one.
    let common = left.c.common(right.c);
    if wraps(left, common, width) {
        then_expr = then_expr.operand_view(width, is_signed(ty));
    } else if wraps(right, common, width) {
        else_expr = else_expr.operand_view(width, is_signed(ty));
    }
    let left = then_expr.scalar.unwrap_or(left);
    let right = else_expr.scalar.unwrap_or(right);
    let c = left.c.common(right.c);
    let value = combined(c, width, implicit_sign(ty, &[left, right]), [left, right]);
    (then_expr, else_expr, Some(value))
}
