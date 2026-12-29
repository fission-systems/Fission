//! What C reads a printed integer expression as, and the casts that make it
//! compute what the IR operator means.
//!
//! The IR's contract (`fission-dir`, `scalar_semantics`): a scalar is a bit
//! pattern of its width; signedness only decides how it is extended and
//! compared; a division takes the result's signedness and a right shift the
//! operator's. C takes all of these from the operand types, so wherever the
//! two disagree the printed text has to say so.
//!
//! Everything here is about integers. An expression the printer cannot type
//! (a pointer, a float, an aggregate, an unknown width) has no [`Scalar`] and
//! prints as the other rules spell it: no width is ever derived from one side
//! of an operator when the other side's is unknown.

use super::*;
use fission_core::CallingConvention;
use std::cmp::Ordering;

/// The facts about the target's C that the meaning of the printed types
/// depends on. The default knows none of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CTarget {
    /// `None` when the target is unknown: a plain `char` is then neither.
    pub(crate) char_signed: Option<bool>,
    pub(crate) long_bits: Option<u32>,
    pub(crate) pointer_bits: Option<u32>,
}

impl CTarget {
    pub(crate) fn from_options(options: &crate::midend::MlilPreviewOptions) -> Self {
        use CallingConvention as Cc;
        let format = options.format.to_ascii_uppercase();
        let windows = format.starts_with("PE") || format.contains("COFF");
        let convention = options.calling_convention;
        // Windows and Apple compilers keep `char` signed on every processor.
        let char_signed = if convention.is_x86() || windows || format.contains("MACH") {
            Some(true)
        } else {
            match convention {
                Cc::Mips32 | Cc::Mips64 | Cc::LoongArch32 | Cc::LoongArch64 => Some(true),
                Cc::AArch64
                | Cc::Arm32
                | Cc::PowerPc32
                | Cc::PowerPc64
                | Cc::RiscV32
                | Cc::RiscV64 => Some(false),
                _ => None,
            }
        };
        let pointer_bits = options.pointer_size.saturating_mul(8);
        let pointer_bits = matches!(pointer_bits, 32 | 64).then_some(pointer_bits);
        Self {
            char_signed,
            long_bits: if windows { Some(32) } else { pointer_bits },
            pointer_bits,
        }
    }

    /// The integer type a declaration's type text names, if it is one of C's
    /// own spellings or a standard alias of one.
    pub(super) fn declared_int(self, text: &str) -> Option<CInt> {
        let int = |bits, signed| {
            Some(CInt {
                bits,
                signed: Some(signed),
            })
        };
        let text = text.trim();
        let text = text
            .strip_prefix("const ")
            .or_else(|| text.strip_prefix("volatile "))
            .unwrap_or(text);
        match text {
            "char" => Some(CInt {
                bits: 8,
                signed: self.char_signed,
            }),
            "long" | "long int" | "signed long" => int(self.long_bits?, true),
            "unsigned long" | "unsigned long int" | "ulong" => int(self.long_bits?, false),
            "size_t" | "uintptr_t" => int(self.pointer_bits?, false),
            "ssize_t" | "intptr_t" | "ptrdiff_t" => int(self.pointer_bits?, true),
            _ => match parse_declared_c_int_type(text)? {
                NirType::Int { bits, signed } => int(bits, signed),
                _ => None,
            },
        }
    }
}

/// `INT64_MIN` as C can spell it: the digits alone are too large for any
/// signed type, so `-9223372036854775808` is unsigned.
pub(super) const INT64_MIN_TEXT: &str = "(-9223372036854775807LL - 1)";

/// A C integer type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CInt {
    pub(super) bits: u32,
    /// `None`: a plain `char` of an unknown target.
    pub(super) signed: Option<bool>,
}

impl CInt {
    pub(super) const INT: Self = Self {
        bits: 32,
        signed: Some(true),
    };

    /// The integer promotions.
    pub(super) fn promoted(self) -> Self {
        if self.bits < 32 { Self::INT } else { self }
    }

    /// The type both operands of a binary operator are converted to (the
    /// usual arithmetic conversions).
    pub(super) fn common(self, other: Self) -> Self {
        let (a, b) = (self.promoted(), other.promoted());
        match a.bits.cmp(&b.bits) {
            Ordering::Greater => a,
            Ordering::Less => b,
            Ordering::Equal => Self {
                bits: a.bits,
                signed: match (a.signed, b.signed) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                },
            },
        }
    }
}

/// How one printed integer expression relates to the IR value it stands for.
///
/// The invariant: the C value agrees with the IR value in the low `width`
/// bits, whatever `as_signed` and `as_unsigned` say about the bits above.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Scalar {
    /// The C type of the printed text.
    pub(super) c: CInt,
    /// The IR width.
    pub(super) width: u32,
    /// The signedness the IR extends this value by. `None` when the node's tag
    /// is only a default, which is no reason to change how C extends an exact
    /// value: the unsigned tag of a load through a declared pointer.
    pub(super) sign: Option<bool>,
    /// The C value is the IR bits read as signed.
    pub(super) as_signed: bool,
    /// The C value is the IR bits read as unsigned.
    pub(super) as_unsigned: bool,
    /// A literal, whose signedness is the reader's choice.
    pub(super) literal: bool,
}

impl Scalar {
    /// A value of C type `c` and IR width `width`. The C value is exact only
    /// when the two widths are the same.
    pub(super) fn held(c: CInt, width: u32, sign: Option<bool>) -> Self {
        let exact = c.bits == width;
        Self {
            c,
            width,
            sign,
            as_signed: exact && c.signed == Some(true),
            as_unsigned: exact && c.signed == Some(false),
            literal: false,
        }
    }

    /// A value whose C bits above `width` may be anything.
    pub(super) fn dirty(c: CInt, width: u32, sign: Option<bool>) -> Self {
        Self {
            c,
            width,
            sign,
            as_signed: false,
            as_unsigned: false,
            literal: false,
        }
    }

    /// The 0 or 1 of a comparison or a logical operator, at its node's width.
    pub(super) fn flag_of(ty: &NirType) -> Self {
        Self {
            width: int_width(ty).unwrap_or(1),
            ..Self::flag()
        }
    }

    /// The 0 or 1 of a `Bool`.
    pub(super) fn flag() -> Self {
        Self {
            c: CInt::INT,
            width: 1,
            sign: Some(false),
            as_signed: true,
            as_unsigned: true,
            literal: false,
        }
    }

    /// The integer literal printed as `text`, standing for the constant
    /// `value` of `width` bits. C types a literal by what it says, not by what
    /// it stands for.
    pub(super) fn literal(text: &str, value: i64, width: u32, signed: bool) -> Option<Self> {
        let printed = match text.strip_prefix("0x") {
            Some(hex) => i64::try_from(u64::from_str_radix(hex, 16).ok()?).ok()?,
            None if text == INT64_MIN_TEXT => i64::MIN,
            None => text.parse::<i64>().ok()?,
        };
        let (as_signed, as_unsigned) = if (1..=64).contains(&width) {
            let mask = u64::MAX >> (64 - width);
            let bits = value as u64 & mask;
            let sign_extended = ((bits << (64 - width)) as i64) >> (64 - width);
            (
                printed == sign_extended,
                printed >= 0 && printed as u64 == bits,
            )
        } else {
            (printed == value, printed == value && value >= 0)
        };
        let c = if printed.unsigned_abs() <= i32::MAX as u64 {
            CInt::INT
        } else {
            CInt {
                bits: 64,
                signed: Some(true),
            }
        };
        Some(Self {
            c,
            width,
            sign: Some(signed),
            as_signed,
            as_unsigned,
            literal: true,
        })
    }

    pub(super) fn reads(self, signed: bool) -> bool {
        if signed {
            self.as_signed
        } else {
            self.as_unsigned
        }
    }

    /// The C value is the IR value, read one way or the other.
    pub(super) fn exact(self) -> bool {
        self.as_signed || self.as_unsigned
    }

    /// The signedness this value is extended by when it is widened.
    fn own_sign(self) -> bool {
        self.sign.unwrap_or(self.as_signed)
    }

    /// Whether the C value is the IR value extended to `width` bits and then
    /// read as `signed`.
    pub(super) fn reads_at(self, width: u32, signed: bool) -> bool {
        match self.width.cmp(&width) {
            Ordering::Equal => self.reads(signed),
            Ordering::Greater => false,
            // Non-negative and in range: every reading at a wider width.
            Ordering::Less if self.as_signed && self.as_unsigned => true,
            Ordering::Less if self.own_sign() => signed && self.as_signed,
            Ordering::Less => self.as_unsigned,
        }
    }

    /// Whether converting the C value to a `width`-bit type gives the IR value
    /// extended to `width` bits.
    pub(super) fn faithful(self, width: u32) -> bool {
        if self.width >= width {
            self.exact() || self.c.bits == self.width
        } else {
            self.reads(self.own_sign())
        }
    }
}

/// One printed expression: its text, the precedence of its outermost operator,
/// and what C reads it as when that is an integer.
#[derive(Debug, Clone)]
pub(super) struct Printed {
    pub(super) text: String,
    pub(super) prec: u8,
    pub(super) scalar: Option<Scalar>,
}

impl Printed {
    pub(super) fn new(text: impl Into<String>, prec: u8) -> Self {
        Self {
            text: text.into(),
            prec,
            scalar: None,
        }
    }

    pub(super) fn with(mut self, scalar: Option<Scalar>) -> Self {
        self.scalar = scalar;
        self
    }

    /// The text as an operand of an operator of precedence `parent_prec`.
    pub(super) fn at(&self, parent_prec: u8) -> String {
        if self.prec < parent_prec {
            format!("({})", self.text)
        } else {
            self.text.clone()
        }
    }

    /// The IR width, or 0 when the text has no integer reading.
    fn width(&self) -> u32 {
        self.scalar.map_or(0, |value| value.width)
    }

    pub(super) fn into_at(self, parent_prec: u8) -> String {
        if self.prec < parent_prec {
            format!("({})", self.text)
        } else {
            self.text
        }
    }

    fn cast_as(self, name: &str, bits: u32, signed: bool) -> Self {
        let sign = self.scalar.and_then(|value| value.sign);
        let c = CInt {
            bits,
            signed: Some(signed),
        };
        Self {
            text: format!("({name}){}", self.at(110)),
            prec: 110,
            scalar: Some(Scalar::held(c, bits, sign)),
        }
    }

    /// An operand of an operator, read as a `bits`-wide integer of `signed`.
    pub(super) fn operand_view(self, bits: u32, signed: bool) -> Self {
        let name = if signed {
            signed_int_type_name(bits)
        } else {
            unsigned_int_type_name(bits)
        };
        match name {
            Some(name) => self.cast_as(name, bits, signed),
            None => self,
        }
    }

    /// The cast spelled `name`, one of [`operand_casts`]'s integer types.
    pub(super) fn named_cast(self, name: &str, target: CTarget) -> Self {
        match target.declared_int(name) {
            Some(CInt {
                bits,
                signed: Some(signed),
            }) => self.cast_as(name, bits, signed),
            _ => Printed::new(format!("({name}){}", self.at(110)), 110),
        }
    }

    /// The whole value converted to the integer type of its own width.
    fn converted(self, signed: bool) -> Self {
        let Some(value) = self.scalar else {
            return self;
        };
        let bits = value.width;
        if !matches!(bits, 8 | 16 | 32 | 64 | 128) {
            return self;
        }
        // `char` may be unsigned on the target.
        let name = if bits == 8 && signed {
            "signed char".to_string()
        } else {
            print_type(&NirType::Int { bits, signed })
        };
        let mut printed = self.cast_as(&name, bits, signed);
        if let Some(converted) = &mut printed.scalar {
            converted.sign = value.sign;
        }
        printed
    }

    /// For a cast or a comparison, which asks the IR to extend `node`: the
    /// signed tag of an arithmetic or bitwise node counts there.
    pub(super) fn extended_by(mut self, node: &HirExpr) -> Self {
        let signed = matches!(
            node,
            HirExpr::Binary {
                op: HirBinaryOp::Add
                    | HirBinaryOp::Sub
                    | HirBinaryOp::Mul
                    | HirBinaryOp::And
                    | HirBinaryOp::Or
                    | HirBinaryOp::Xor
                    | HirBinaryOp::Shl
                    | HirBinaryOp::Shr
                    | HirBinaryOp::Sar,
                ty: NirType::Int { signed: true, .. },
                ..
            } | HirExpr::Unary {
                op: HirUnaryOp::Neg | HirUnaryOp::BitNot,
                ty: NirType::Int { signed: true, .. },
                ..
            }
        );
        if signed && let Some(value) = &mut self.scalar {
            value.sign = Some(true);
        }
        self
    }

    /// For a consumer that reads more bits than the value has: C has to extend
    /// it the way the IR does.
    pub(super) fn for_widening(self) -> Self {
        match self.scalar {
            Some(value) => match value.sign {
                Some(signed) if !value.reads(signed) => self.converted(signed),
                // Bits C has and the value does not are cut off the way the
                // node's tag says; only a signed tag is ever left open.
                None if !value.exact() => self.converted(true),
                _ => self,
            },
            None => self,
        }
    }

    /// For a consumer that reads the value itself (a condition, an argument).
    pub(super) fn for_value(self) -> Self {
        match self.scalar {
            Some(value) if !value.exact() => self.converted(value.sign.unwrap_or(true)),
            _ => self,
        }
    }

    /// For an object of `bits` bits the value is stored in or returned as.
    pub(super) fn for_target(self, bits: u32) -> Self {
        match self.scalar {
            Some(value) if value.width > 1 && bits > value.width => self.for_widening(),
            _ => self,
        }
    }
}

/// The signedness an arithmetic or bitwise node extends its result by when C
/// widens it unasked (an assignment, a store, a return). Its tag says unsigned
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

fn int_width(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Int { bits, .. } if *bits > 1 => Some(*bits),
        _ => None,
    }
}

/// The bits of a `ty` value that are read: a consumer that stores, returns or
/// casts to fewer than its width never sees the rest, so an operator whose low
/// bits depend only on its operands' low bits need not compute them.
fn demanded_width(ty: &NirType, demand: Option<u32>) -> Option<u32> {
    int_width(ty).map(|width| demand.map_or(width, |demand| width.min(demand)))
}

/// Widen an operand to the width the operator computes in.
fn widen_operand(operand: Printed, width: u32) -> Printed {
    match operand.scalar {
        Some(value) if value.width < width => operand.for_widening(),
        _ => operand,
    }
}

/// `+ - * & | ^`: the low `N` bits of the result depend only on the low `N`
/// bits of the operands, so C has to compute in at least `N` bits, extend a
/// narrower operand as the IR does, and leave no one reading above `N`.
pub(super) fn arithmetic(
    op: HirBinaryOp,
    ty: &NirType,
    demand: Option<u32>,
    lhs: Printed,
    rhs: Printed,
) -> (Printed, Printed, Option<Scalar>) {
    let (Some(width), Some(_), Some(_)) = (demanded_width(ty, demand), lhs.scalar, rhs.scalar)
    else {
        return (lhs, rhs, None);
    };
    let mut lhs = widen_operand(lhs, width);
    let rhs = widen_operand(rhs, width);
    let (Some(mut left), Some(right)) = (lhs.scalar, rhs.scalar) else {
        return (lhs, rhs, None);
    };
    if left.c.common(right.c).bits < width {
        lhs = lhs.operand_view(width, matches!(ty, NirType::Int { signed: true, .. }));
        let Some(viewed) = lhs.scalar else {
            return (lhs, rhs, None);
        };
        left = viewed;
    }
    let c = left.c.common(right.c);
    let sign = implicit_sign(ty, &[left, right]);
    let bitwise = matches!(op, HirBinaryOp::And | HirBinaryOp::Or | HirBinaryOp::Xor);
    let mut value = if c.bits == width {
        Scalar::held(c, width, sign)
    } else if bitwise && left.width <= width && right.width <= width {
        Scalar {
            as_signed: left.as_signed && right.as_signed && c.signed == Some(true),
            as_unsigned: left.as_unsigned && right.as_unsigned,
            ..Scalar::dirty(c, width, sign)
        }
    } else {
        Scalar::dirty(c, width, sign)
    };
    // A mask is no larger than a non-negative operand of it, so it keeps that
    // operand's readings whatever the other one is.
    if op == HirBinaryOp::And {
        for mask in [left, right] {
            if mask.as_unsigned && mask.width <= width {
                value.as_unsigned = true;
                value.as_signed |= mask.as_signed;
            }
        }
    }
    (lhs, rhs, Some(value))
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
    // `~` commutes with sign extension, so C extends the complement of a
    // signed operand just as the IR would have extended the operand.
    let extends_after = op == HirUnaryOp::BitNot
        && value.as_signed
        && value.width <= width
        && value.c.promoted().signed == Some(true);
    if !extends_after && value.c.promoted().bits < width {
        operand = operand.operand_view(width, matches!(ty, NirType::Int { signed: true, .. }));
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
            // `~` commutes with sign extension; `-` of the most negative
            // value does not fit.
            as_signed: op == HirUnaryOp::BitNot
                && value.as_signed
                && value.width <= width
                && c.signed == Some(true),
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
    let mut operand = if value.reads(arithmetic) {
        operand
    } else {
        operand.operand_view(own, arithmetic)
    };
    let (Some(width), Some(mut value)) = (int_width(ty), operand.scalar) else {
        return (operand, None);
    };
    let at = width.max(own);
    if at > 32 && value.c.promoted().bits < at && !count_below(count, 32) {
        operand = operand.operand_view(at, arithmetic);
        let Some(viewed) = operand.scalar else {
            return (operand, None);
        };
        value = viewed;
    }
    let c = value.c.promoted();
    let sign = match ty {
        NirType::Int { signed, .. } if arithmetic => Some(*signed),
        NirType::Int { signed: false, .. } => Some(false),
        _ => None,
    };
    let mut result = Scalar::dirty(c, width, sign);
    if own <= width {
        if arithmetic {
            result.as_signed = true;
            result.as_unsigned = value.as_unsigned && value.as_signed;
        } else {
            result.as_unsigned = true;
            result.as_signed = own < width || matches!(count, HirExpr::Const(by, _) if *by > 0);
        }
    }
    (operand, Some(result))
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
    let signed = matches!(ty, NirType::Int { signed: true, .. });
    let at = lhs.width().max(rhs.width());
    let (mut lhs, mut rhs) = (read_at(lhs, at, true), read_at(rhs, at, true));
    let (Some(left), Some(right)) = (lhs.scalar, rhs.scalar) else {
        return (lhs, rhs, None);
    };
    if at >= 32 {
        let done = |lhs: &Printed, rhs: &Printed| {
            let (Some(left), Some(right)) = (lhs.scalar, rhs.scalar) else {
                return true;
            };
            left.c.common(right.c)
                == CInt {
                    bits: at,
                    signed: Some(signed),
                }
                && left.faithful(at)
                && right.faithful(at)
        };
        let typed = |value: Scalar| {
            value.width == at
                && value.c
                    == CInt {
                        bits: at,
                        signed: Some(signed),
                    }
        };
        if !done(&lhs, &rhs) && !typed(left) {
            lhs = lhs.operand_view(at, signed);
        }
        if !done(&lhs, &rhs) && !typed(right) {
            rhs = rhs.operand_view(at, signed);
        }
    } else {
        // Both are promoted to `int`, so the values themselves must be right.
        if !left.reads_at(at, signed) {
            lhs = lhs.operand_view(at, signed);
        }
        if !right.reads_at(at, signed) {
            rhs = rhs.operand_view(at, signed);
        }
    }
    let (Some(left), Some(right)) = (lhs.scalar, rhs.scalar) else {
        return (lhs, rhs, None);
    };
    let c = left.c.common(right.c);
    let value = if c.bits == width {
        Scalar::held(c, width, Some(signed))
    } else if width >= at {
        Scalar {
            as_signed: signed,
            as_unsigned: !signed,
            ..Scalar::dirty(c, width, Some(signed))
        }
    } else {
        Scalar::dirty(c, width, Some(signed))
    };
    (lhs, rhs, Some(value))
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

/// Comparisons: both operands are read at the wider of their widths, unsigned
/// for `Lt..Ge`, signed for `SLt..SGe`, and either way for `==` and `!=`.
pub(super) fn comparison(op: HirBinaryOp, lhs: Printed, rhs: Printed) -> (Printed, Printed) {
    if lhs.scalar.is_none() || rhs.scalar.is_none() {
        return (lhs, rhs);
    }
    let required = match op {
        HirBinaryOp::Lt | HirBinaryOp::Le | HirBinaryOp::Gt | HirBinaryOp::Ge => Some(false),
        HirBinaryOp::SLt | HirBinaryOp::SLe | HirBinaryOp::SGt | HirBinaryOp::SGe => Some(true),
        _ => None,
    };
    let at = lhs.width().max(rhs.width());
    let mut lhs = read_at(lhs, at, required.is_some());
    let mut rhs = read_at(rhs, at, required.is_some());
    let (Some(left), Some(right)) = (lhs.scalar, rhs.scalar) else {
        return (lhs, rhs);
    };
    if required == Some(true) {
        // An operand the IR holds unsigned is shown as signed, even where C's
        // promotion would already compare it correctly.
        let needs_view = |value: Scalar| {
            (value.sign == Some(false) && !value.literal) || !value.reads_at(at, true)
        };
        if needs_view(left) {
            lhs = lhs.operand_view(at, true);
        }
        if needs_view(right) {
            rhs = rhs.operand_view(at, true);
        }
    }
    let correct = |lhs: &Printed, rhs: &Printed, signed: bool| {
        let (Some(left), Some(right)) = (lhs.scalar, rhs.scalar) else {
            return true;
        };
        let common = left.c.common(right.c);
        // C converts both to `common` first, which can change a negative
        // value: harmless only for equality at no fewer than `at` bits.
        let non_negative = |value: Scalar| value.as_signed && value.as_unsigned;
        let preserved = !signed
            || common.signed == Some(true)
            || (required.is_none() && common.bits >= at)
            || (non_negative(left) && non_negative(right));
        // The values are right, or C converts both to the comparison's own
        // type without changing their bits.
        (preserved && left.reads_at(at, signed) && right.reads_at(at, signed))
            || (at >= 32
                && common
                    == CInt {
                        bits: at,
                        signed: Some(signed),
                    }
                && left.faithful(at)
                && right.faithful(at))
    };
    let reads = |operand: &Printed, signed: bool| {
        operand
            .scalar
            .is_some_and(|value| value.reads_at(at, signed))
    };
    let signed = match required {
        Some(signed) => signed,
        None => {
            if correct(&lhs, &rhs, false) || correct(&lhs, &rhs, true) {
                return (lhs, rhs);
            }
            let casts =
                |signed| usize::from(!reads(&lhs, signed)) + usize::from(!reads(&rhs, signed));
            casts(true) < casts(false)
        }
    };
    if !correct(&lhs, &rhs, signed) && !reads(&lhs, signed) {
        lhs = lhs.operand_view(at, signed);
    }
    if !correct(&lhs, &rhs, signed) && !reads(&rhs, signed) {
        rhs = rhs.operand_view(at, signed);
    }
    // Both values are right and C still converts one away: name the type.
    if !correct(&lhs, &rhs, signed) {
        lhs = lhs.operand_view(at, signed);
    }
    if !correct(&lhs, &rhs, signed) {
        rhs = rhs.operand_view(at, signed);
    }
    (lhs, rhs)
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
    let (Some(mut left), Some(mut right)) = (then_expr.scalar, else_expr.scalar) else {
        return (then_expr, else_expr, None);
    };
    // Arms that meet in a narrower unsigned type wrap a negative one.
    let common = left.c.common(right.c);
    let wraps = |value: Scalar| {
        common.bits < width
            && common.signed != Some(true)
            && value.c.promoted().signed == Some(true)
            && !(value.as_signed && value.as_unsigned)
    };
    let signed = matches!(ty, NirType::Int { signed: true, .. });
    if wraps(left) {
        then_expr = then_expr.operand_view(width, signed);
        left = then_expr.scalar.unwrap_or(left);
    } else if wraps(right) {
        else_expr = else_expr.operand_view(width, signed);
        right = else_expr.scalar.unwrap_or(right);
    }
    let c = left.c.common(right.c);
    let sign = match ty {
        NirType::Int { signed, .. } => Some(*signed),
        _ => None,
    };
    let value = if c.bits == width {
        Scalar::held(c, width, sign)
    } else if left.width <= width && right.width <= width {
        Scalar {
            as_signed: left.as_signed && right.as_signed && c.signed == Some(true),
            as_unsigned: left.as_unsigned && right.as_unsigned,
            ..Scalar::dirty(c, width, sign)
        }
    } else {
        Scalar::dirty(c, width, sign)
    };
    (then_expr, else_expr, Some(value))
}
