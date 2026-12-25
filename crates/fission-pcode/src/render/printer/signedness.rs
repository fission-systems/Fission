//! Unsigned operand views the C print has to spell out.
//!
//! HIR `Shr` shifts zeros in and `Lt`/`Le`/`Gt`/`Ge` order integers as
//! unsigned values, whatever the operand types say. C takes both from the
//! operand types, so an operand that C would read as signed, and that can be
//! negative, is cast to the unsigned type of its width. Nothing else is cast:
//! an operand that is already unsigned or cannot be negative reads the same
//! either way, and so do the bits of a shift that the surrounding expression
//! keeps only below the shifted-in ones.
//!
//! A cast to unsigned also changes the C type of the shift, which the operator
//! around it would see. [`restores_signed`] says when the shift has to be
//! cast back so that the surrounding expression is evaluated as before.
//!
//! A widening conversion takes zero- or sign-extension from the operand's C
//! type as well, so [`extension_view`] states it where C would take the other
//! one, and [`respelled_operand`] keeps a constant from reading as a negative
//! `long long` where that changes what the operator computes.
//!
//! `/` and `%` are not handled here: HIR does not say which division they are,
//! so their operand views are stated by the stage that creates them.

use super::*;

/// A printed integer operand, before C's integer promotions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CInt {
    bits: u32,
    signed: bool,
    /// `Some(n)`: the value is known to lie in `0..2^n`.
    value_bits: Option<u32>,
}

/// What C makes of a printed operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CType {
    Int(CInt),
    /// A pointer, float or aggregate.
    Other,
    /// The print does not say.
    Unknown,
}

/// The declarations the printed names resolve to.
pub(super) trait PrintedTypes {
    fn var(&self, name: &str) -> CType;
    /// The type the tree gives `expr`, which says how it widens.
    fn tree_type(&self, expr: &HirExpr) -> NirType {
        expr_type(expr)
    }
    fn load(&self, ptr: &HirExpr, ty: &NirType) -> CType;
    fn index(&self, base: &HirExpr, elem_ty: &NirType) -> CType;
}

/// The context-free printer: it has no declarations.
pub(super) struct NoBindings;

impl PrintedTypes for NoBindings {
    fn var(&self, _name: &str) -> CType {
        CType::Unknown
    }

    fn load(&self, ptr: &HirExpr, ty: &NirType) -> CType {
        if peel_simple_deref_target(ptr).is_some() {
            CType::Unknown
        } else {
            type_of(ty)
        }
    }

    fn index(&self, base: &HirExpr, elem_ty: &NirType) -> CType {
        match base {
            HirExpr::Var(_) | HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) => {
                CType::Unknown
            }
            _ => type_of(elem_ty),
        }
    }
}

fn int(bits: u32, signed: bool) -> CType {
    CType::Int(CInt {
        bits,
        signed,
        value_bits: (!signed).then_some(bits),
    })
}

/// The `int` a comparison or `!` yields.
fn truth() -> CType {
    CType::Int(CInt {
        bits: 32,
        signed: true,
        value_bits: Some(1),
    })
}

/// The operand type a declaration or an access of `ty` spells.
pub(super) fn type_of(ty: &NirType) -> CType {
    match ty {
        NirType::Int { bits, signed } => int(*bits, *signed),
        NirType::Bool => CType::Int(CInt {
            bits: 8,
            signed: false,
            value_bits: Some(1),
        }),
        NirType::Unknown => CType::Unknown,
        _ => CType::Other,
    }
}

/// C's integer promotion.
fn promoted(value: CInt) -> CInt {
    if value.bits < 32 {
        CInt {
            bits: 32,
            signed: true,
            ..value
        }
    } else {
        value
    }
}

/// C's usual arithmetic conversions, as `(bits, signed)`.
fn usual(lhs: CInt, rhs: CInt) -> (u32, bool) {
    let (lhs, rhs) = (promoted(lhs), promoted(rhs));
    if lhs.signed == rhs.signed {
        return (lhs.bits.max(rhs.bits), lhs.signed);
    }
    let (signed, unsigned) = if lhs.signed { (lhs, rhs) } else { (rhs, lhs) };
    if unsigned.bits >= signed.bits {
        (unsigned.bits, false)
    } else {
        (signed.bits, true)
    }
}

/// A constant shift count.
fn constant_count(count: &HirExpr) -> Option<u32> {
    match count {
        HirExpr::Const(value, _) => u32::try_from(*value).ok(),
        HirExpr::Cast { expr, .. } => constant_count(expr),
        _ => None,
    }
}

/// The type of a literal as [`print_const`] spells it: a decimal one is `int`
/// or `long long` by its magnitude, so `-2147483648` is a `long long`.
fn literal_type(value: i64, ty: &NirType) -> CType {
    if !matches!(ty, NirType::Int { .. } | NirType::Bool | NirType::Unknown) {
        return CType::Other;
    }
    let printed = print_const(value, ty);
    if printed == SIGNED_INT64_MIN {
        return int(64, true);
    }
    let Ok(literal) = printed.parse::<i128>() else {
        return CType::Unknown;
    };
    CType::Int(CInt {
        bits: if literal.unsigned_abs() <= i32::MAX as u128 {
            32
        } else {
            64
        },
        signed: true,
        value_bits: u128::try_from(literal)
            .ok()
            .map(|magnitude| 128 - magnitude.leading_zeros()),
    })
}

/// The C type of printed `expr`. A logical shift keeps the type C gives its
/// left operand here, because [`restores_signed`] keeps it that way wherever an
/// operator could see the difference.
pub(super) fn c_type(expr: &HirExpr, env: &impl PrintedTypes) -> CType {
    c_type_at(expr, env, 0)
}

fn c_type_at(expr: &HirExpr, env: &impl PrintedTypes, depth: usize) -> CType {
    if depth > 64 {
        return CType::Unknown;
    }
    let of = |inner: &HirExpr| c_type_at(inner, env, depth + 1);
    match expr {
        HirExpr::Var(name) => env.var(name),
        HirExpr::Const(value, ty) => literal_type(*value, ty),
        HirExpr::Cast { ty, expr } => {
            // `(T)c` of a `T` constant prints as the bare literal.
            if matches!(expr.as_ref(), HirExpr::Const(_, inner) if inner == ty) {
                return of(expr);
            }
            let CType::Int(target) = type_of(ty) else {
                return type_of(ty);
            };
            let inner = match of(expr) {
                CType::Int(inner) => inner.value_bits,
                _ => None,
            };
            let value_bits = if target.signed {
                inner.filter(|bits| *bits < target.bits)
            } else {
                Some(inner.map_or(target.bits, |bits| bits.min(target.bits)))
            };
            CType::Int(CInt {
                value_bits,
                ..target
            })
        }
        HirExpr::Unary { op, expr, .. } => match (op, of(expr)) {
            (HirUnaryOp::Not, _) => truth(),
            (_, CType::Int(inner)) => {
                let inner = promoted(inner);
                int(inner.bits, inner.signed)
            }
            (_, other) => other,
        },
        HirExpr::Binary { op, lhs, rhs, .. } => binary_type(*op, of(lhs), of(rhs), rhs),
        HirExpr::Select {
            then_expr,
            else_expr,
            ..
        } => match (of(then_expr), of(else_expr)) {
            (CType::Int(a), CType::Int(b)) => {
                let (bits, signed) = usual(a, b);
                CType::Int(CInt {
                    bits,
                    signed,
                    value_bits: a.value_bits.zip(b.value_bits).map(|(a, b)| a.max(b)),
                })
            }
            (CType::Other, _) | (_, CType::Other) => CType::Other,
            _ => CType::Unknown,
        },
        HirExpr::Load { ptr, ty } => env.load(ptr, ty),
        HirExpr::Index { base, elem_ty, .. } => env.index(base, elem_ty),
        HirExpr::FieldAccess { ty, .. } | HirExpr::Call { ty, .. } => type_of(ty),
        HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::PtrOffset { .. }
        | HirExpr::AggregateCopy { .. } => CType::Other,
    }
}

fn binary_type(op: HirBinaryOp, lhs: CType, rhs: CType, count: &HirExpr) -> CType {
    use HirBinaryOp::*;
    match op {
        Eq | Ne | Lt | Le | Gt | Ge | SLt | SLe | SGt | SGe | LogicalAnd | LogicalOr => truth(),
        Shl | Shr | Sar => {
            let CType::Int(value) = lhs else {
                return lhs;
            };
            let result = promoted(value);
            let known = value.value_bits.map(|bits| bits.min(value.bits));
            let count = constant_count(count).filter(|count| *count > 0);
            let value_bits = match (op, count) {
                (Shr, Some(count)) => Some(known.unwrap_or(value.bits).saturating_sub(count)),
                (Sar, Some(count)) => known.map(|bits| bits.saturating_sub(count)),
                (Shr | Sar, None) => known.or((!result.signed).then_some(result.bits)),
                _ => (!result.signed).then_some(result.bits),
            };
            CType::Int(CInt {
                value_bits,
                ..result
            })
        }
        _ => {
            let (lhs, rhs) = match (lhs, rhs) {
                (CType::Int(lhs), CType::Int(rhs)) => (lhs, rhs),
                (CType::Other, _) | (_, CType::Other) => return CType::Other,
                _ => return CType::Unknown,
            };
            let (bits, signed) = usual(lhs, rhs);
            let both = lhs.value_bits.zip(rhs.value_bits);
            let known = match op {
                And => match (lhs.value_bits, rhs.value_bits) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                },
                Or | Xor => both.map(|(a, b)| a.max(b)),
                Add => both.map(|(a, b)| a.max(b) + 1),
                Div => both.map(|(a, _)| a),
                Mod => both.map(|(a, b)| a.min(b)),
                _ => None,
            }
            .filter(|known| *known < bits);
            CType::Int(CInt {
                bits,
                signed,
                value_bits: known.or((!signed).then_some(bits)),
            })
        }
    }
}

/// The spellings a view can be cast to.
fn int_type_name(bits: u32, signed: bool) -> Option<String> {
    matches!(bits, 8 | 16 | 32 | 64 | 128).then(|| print_type(&NirType::Int { bits, signed }))
}

/// `expr` under the cast `name`, which replaces a signed cast of the same
/// width: `(uint)(int)x` is `(uint)x`. Over a `float` or a pointer the signed
/// cast is a conversion of its own and stays: `(uint)f` of a negative `f` is
/// not `(uint)(int)f`.
pub(super) fn view_target<'a>(
    expr: &'a HirExpr,
    bits: u32,
    env: &impl PrintedTypes,
) -> &'a HirExpr {
    match expr {
        HirExpr::Cast {
            ty:
                NirType::Int {
                    bits: cast_bits,
                    signed: true,
                },
            expr,
        } if *cast_bits == bits && c_type(expr, env) != CType::Other => expr,
        other => other,
    }
}

/// The C type `expr` prints with on its own: a viewed shift is unsigned.
pub(super) fn printed_type(expr: &HirExpr, env: &impl PrintedTypes) -> CType {
    match shift_view_of(expr, env) {
        Some(view) => CType::Int(CInt {
            bits: view.bits,
            signed: false,
            value_bits: Some(view.bits - u32::from(view.clears_sign)),
        }),
        None => c_type(expr, env),
    }
}

/// Whether C reads `expr` as a non-negative value of at most `bits` bits.
pub(super) fn reads_within(expr: &HirExpr, bits: u32, env: &impl PrintedTypes) -> bool {
    matches!(
        printed_type(expr, env),
        CType::Int(value) if value.value_bits.is_some_and(|value| value <= bits)
    )
}

/// Whether C reads the declaration of `name` as the integer type `ty`: a
/// surface type can spell the other signedness than the recovered one.
pub(super) fn declared_as(name: &str, ty: &NirType, env: &impl PrintedTypes) -> bool {
    !matches!(ty, NirType::Int { .. }) || env.var(name) == type_of(ty)
}

/// The cast a widening conversion of `expr` to `to` needs first. C takes zero-
/// or sign-extension from the operand's C type; the tree takes it from the
/// operand's own type, which the target repeats. The two part when a
/// declaration spells the other signedness than the recovered one, or when C
/// types an operator otherwise than its node does: `a | 1` on `long long` is
/// `long long`, whatever the node says.
pub(super) fn extension_view(
    to: &NirType,
    expr: &HirExpr,
    env: &impl PrintedTypes,
) -> Option<String> {
    let NirType::Int {
        bits: to_bits,
        signed: to_signed,
    } = to
    else {
        return None;
    };
    if matches!(expr, HirExpr::Const(..)) {
        return None;
    }
    let NirType::Int { bits, signed } = env.tree_type(expr) else {
        return None;
    };
    if bits >= *to_bits || signed != *to_signed {
        return None;
    }
    let CType::Int(read) = printed_type(expr, env) else {
        return None;
    };
    // A value below the sign bit extends the same way either way.
    if read.bits != bits || read.signed == signed || read.value_bits.is_some_and(|v| v < bits) {
        return None;
    }
    int_type_name(bits, signed)
}

/// The unsigned spelling a constant `operand` of `op` needs beside `other`.
/// `-2147483648` is a `long long` to C, so beside an unsigned operand it
/// compares or divides in 64 signed bits instead, and beside a wider one it
/// sets the bits above its width.
///
/// The negative spelling also keeps the expression signed, and a consumer of a
/// signed tree node relies on that without a cast. So an arithmetic or bitwise
/// operator takes the unsigned spelling only when its C type stays as signed as
/// it was. A promoted `uchar` flag beside the constant is a signed `int`.
pub(super) fn respelled_operand(
    op: HirBinaryOp,
    operand: &HirExpr,
    other: &HirExpr,
    env: &impl PrintedTypes,
) -> Option<String> {
    use HirBinaryOp::*;
    if matches!(
        op,
        Shl | Shr | Sar | LogicalAnd | LogicalOr | SLt | SLe | SGt | SGe
    ) {
        return None;
    }
    let (bits, text) = unsigned_spelling(operand)?;
    let CType::Int(other) = printed_type(other, env) else {
        return None;
    };
    // A signed operand keeps the signed reading, except that 64 equal bits are
    // equal under either one.
    if other.value_bits.is_none() && !(matches!(op, Eq | Ne) && bits == 64 && other.bits == 64) {
        return None;
    }
    let CType::Int(mut literal) = c_type(operand, env) else {
        return None;
    };
    if bits == 64 {
        // `-9223372036854775808` is `__int128` to gcc.
        literal.bits = 128;
    }
    let read = usual(other, literal);
    if read == (bits, false) {
        return None;
    }
    let CType::Int(unsigned) = int(bits, false) else {
        return None;
    };
    let needed = match op {
        // The result is an `int` either way.
        Eq | Ne | Lt | Le | Gt | Ge => true,
        // The division is unsigned only when C reads the other operand so.
        Div | Mod => !promoted(other).signed,
        // A wider operand: the negative spelling sets bits the constant does
        // not have.
        _ => other.bits > bits && usual(other, unsigned).1 == read.1,
    };
    needed.then_some(text)
}

/// The unsigned view of a logical shift's left operand.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ShiftView {
    pub(super) bits: u32,
    /// The cast spelled on the left operand.
    pub(super) cast: String,
    /// The signed type the shift had, when the view changes it. A narrower
    /// operand promotes to `int` either way.
    signed: Option<String>,
    /// Whether the count is a nonzero constant, so the result is not negative
    /// in the signed type either.
    clears_sign: bool,
}

/// The view `lhs >> count` needs to be logical in C, or `None` when C already
/// reads it so. `read_bits` is how many low bits of the result the expression
/// around it keeps, when it keeps only some.
pub(super) fn shift_view(
    lhs: &HirExpr,
    count: &HirExpr,
    read_bits: Option<u32>,
    env: &impl PrintedTypes,
) -> Option<ShiftView> {
    let CType::Int(value) = c_type(lhs, env) else {
        return None;
    };
    if value.value_bits.is_some() {
        return None;
    }
    let count = constant_count(count);
    if count == Some(0) {
        return None;
    }
    // Bits `[count, count + read)` of the operand are the same for both shifts.
    if let Some((count, read)) = count.zip(read_bits)
        && count.saturating_add(read) <= value.bits
    {
        return None;
    }
    Some(ShiftView {
        bits: value.bits,
        cast: int_type_name(value.bits, false)?,
        signed: if value.bits >= 32 {
            int_type_name(value.bits, true)
        } else {
            None
        },
        clears_sign: count.is_some(),
    })
}

/// How many low bits a conversion to `ty` keeps, when it is a truncation.
pub(super) fn low_bits_of(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Int { bits, .. } => Some(*bits),
        _ => None,
    }
}

/// How many low bits `& mask` keeps, when `mask` is a non-negative constant.
pub(super) fn mask_bits(mask: &HirExpr) -> Option<u32> {
    match mask {
        HirExpr::Const(value, _) => u64::try_from(*value)
            .ok()
            .map(|mask| u64::BITS - mask.leading_zeros()),
        _ => None,
    }
}

/// The view of `expr`, when it is a logical shift that needs one.
pub(super) fn shift_view_of(expr: &HirExpr, env: &impl PrintedTypes) -> Option<ShiftView> {
    match expr {
        HirExpr::Binary {
            op: HirBinaryOp::Shr,
            lhs,
            rhs,
            ..
        } => shift_view(lhs, rhs, None, env),
        _ => None,
    }
}

/// How an operator reads an operand that is a viewed shift.
pub(super) enum Reader<'a> {
    /// The operand of a unary `-` or `~`.
    Unary,
    /// An operand of a binary operator, with the other one.
    Binary {
        op: HirBinaryOp,
        is_lhs: bool,
        other: &'a HirExpr,
    },
    /// One arm of a `?:`, with the other one.
    Arm(&'a HirExpr),
}

/// The signed type to cast `operand` back to, when it is a viewed shift and
/// `reader` would evaluate differently with its unsigned type.
pub(super) fn restores_signed(
    operand: &HirExpr,
    reader: Reader<'_>,
    env: &impl PrintedTypes,
) -> Option<String> {
    let view = shift_view_of(operand, env)?;
    let signed = view.signed?;
    let changes_common_type = |other: &HirExpr| match c_type(other, env) {
        CType::Int(other) => {
            let shift = |signed| CInt {
                bits: view.bits,
                signed,
                value_bits: None,
            };
            usual(shift(true), other) != usual(shift(false), other)
        }
        CType::Other => !view.clears_sign,
        CType::Unknown => true,
    };
    use HirBinaryOp::*;
    let needed = match reader {
        Reader::Unary => true,
        Reader::Arm(other) => changes_common_type(other),
        Reader::Binary { op, is_lhs, other } => match op {
            LogicalAnd | LogicalOr | Lt | Le | Gt | Ge => false,
            // Equal bit patterns compare equal under either type.
            Eq | Ne => !view.clears_sign,
            Shl | Shr | Sar => is_lhs,
            SLt | SLe | SGt | SGe | Add | Sub | Mul | Div | Mod | And | Or | Xor => {
                changes_common_type(other)
            }
        },
    };
    needed.then_some(signed)
}

/// The casts, `[lhs, rhs]`, that make `lhs op rhs` compare as the p-code
/// unsigned comparison (`INT_LESS` / `INT_LESSEQUAL`) does. Both operands are
/// read at the wider of their widths, so a narrower signed one is extended by
/// its sign, as C extends it already.
pub(super) fn unsigned_compare_casts(
    op: HirBinaryOp,
    lhs: &HirExpr,
    rhs: &HirExpr,
    env: &impl PrintedTypes,
) -> [Option<(u32, String)>; 2] {
    use HirBinaryOp::*;
    // `FLOAT_LESS` lowers to the same operators.
    let is_float = |expr: &HirExpr| matches!(expr_type(expr), NirType::Float { .. });
    if !matches!(op, Lt | Le | Gt | Ge) || is_float(lhs) || is_float(rhs) {
        return [None, None];
    }
    let types = [c_type(lhs, env), c_type(rhs, env)];
    match types {
        [CType::Other, _] | [_, CType::Other] => return [None, None],
        [CType::Int(a), CType::Int(b)] if !usual(a, b).1 => return [None, None],
        _ => {}
    }
    let may_be_negative = |ty: CType| matches!(ty, CType::Int(value) if value.value_bits.is_none());
    if !types.into_iter().any(may_be_negative) {
        return [None, None];
    }
    // The width the p-code read: a constant's own, and for a computed operand
    // the node's, which C may have promoted.
    let width = |expr: &HirExpr, ty: CType| {
        let CType::Int(value) = ty else {
            return 0;
        };
        match expr {
            HirExpr::Const(_, NirType::Int { bits, .. }) => *bits,
            HirExpr::Binary {
                ty: NirType::Int { bits, .. },
                ..
            } => value.bits.min(*bits),
            _ => value.bits,
        }
    };
    let bits = width(lhs, types[0]).max(width(rhs, types[1]));
    types.map(|ty| {
        may_be_negative(ty)
            .then(|| int_type_name(bits, false).map(|name| (bits, name)))
            .flatten()
    })
}
