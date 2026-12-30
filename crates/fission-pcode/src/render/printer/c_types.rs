//! What C reads a printed integer expression as. The casts that make an
//! operator compute what the IR means are in `c_operators`.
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
        let format = options.format.to_ascii_uppercase();
        let windows = format.starts_with("PE") || format.contains("COFF");
        let vendor_signed = windows || format.contains("MACH");
        let char_signed = plain_char_signed(options.calling_convention, vendor_signed);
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

/// Whether a plain `char` is signed. `vendor_signed`: Windows and Apple
/// compilers keep it signed on every processor.
fn plain_char_signed(convention: CallingConvention, vendor_signed: bool) -> Option<bool> {
    use CallingConvention as Cc;
    if vendor_signed || convention.is_x86() {
        return Some(true);
    }
    match convention {
        Cc::Mips32 | Cc::Mips64 | Cc::LoongArch32 | Cc::LoongArch64 => Some(true),
        Cc::AArch64 | Cc::Arm32 | Cc::PowerPc32 | Cc::PowerPc64 | Cc::RiscV32 | Cc::RiscV64 => {
            Some(false)
        }
        _ => None,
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

    /// Both readings hold: a value whose sign bit is clear.
    pub(super) fn non_negative(self) -> bool {
        self.as_signed && self.as_unsigned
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
            Ordering::Less if self.non_negative() => true,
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
/// and what C reads it as.
#[derive(Debug, Clone)]
pub(super) struct Printed {
    pub(super) text: String,
    pub(super) prec: u8,
    /// The integer C reads, when the expression is one.
    pub(super) scalar: Option<Scalar>,
    /// The type C gives the text, when it is a pointer.
    pub(super) pointer: Option<CPointer>,
    /// What a result converted back to `pointer` was computed as in bytes.
    pub(super) bytes: Option<Box<Printed>>,
}

impl Printed {
    pub(super) fn new(text: impl Into<String>, prec: u8) -> Self {
        Self {
            text: text.into(),
            prec,
            scalar: None,
            pointer: None,
            bytes: None,
        }
    }

    pub(super) fn pointing(mut self, pointer: Option<CPointer>) -> Self {
        self.pointer = pointer;
        self
    }

    /// The byte form of a result that was converted back to a pointer, for a
    /// consumer that converts it again or steps it further.
    pub(super) fn unconverted(mut self) -> Self {
        match self.bytes.take() {
            Some(bytes) => *bytes,
            None => self,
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
    pub(super) fn width(&self) -> u32 {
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
            pointer: None,
            bytes: None,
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
    /// signed tag of an arithmetic or bitwise node, or a `?:`, counts there.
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
            } | HirExpr::Select {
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

    /// For a cast to `ty`, which an unsigned load has to fill with zeros. Up to
    /// a register's width the cast may be the lift's own (a 32-bit write clears
    /// the rest of a 64-bit register), and the declared pointee knows better;
    /// no write reaches past one, so a wider cast is there to do it.
    pub(super) fn zero_filled_for(mut self, ty: &NirType, node: &HirExpr) -> Self {
        let wide = matches!(ty, NirType::Int { bits, signed: false } if *bits > 64);
        let (HirExpr::Load { ty: tag, .. }
        | HirExpr::Index { elem_ty: tag, .. }
        | HirExpr::FieldAccess { ty: tag, .. }) = node
        else {
            return self;
        };
        if wide
            && matches!(tag, NirType::Int { signed: false, .. })
            && let Some(value) = &mut self.scalar
        {
            value.sign = Some(false);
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

    /// For a conversion to floating point, which reads the signedness of the
    /// operand. The builder converts from a signed operand (P-code
    /// `INT2FLOAT`), so an unsigned tag never adds an unsigned reading; a
    /// signed tag still replaces one.
    pub(super) fn for_float(self) -> Self {
        match self.scalar {
            Some(value) if !value.as_signed && (!value.as_unsigned || value.sign == Some(true)) => {
                self.converted(true)
            }
            _ => self,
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
            Some(value) if value.width > 1 && bits > value.width => match value.sign {
                // C computed wider than a 32-bit value that no operand signs:
                // cut it as a 32-bit register write does, not as its tag says
                // (see `implicit_sign`). Narrower writes extend nothing.
                None if value.width == 32 && !value.exact() => self.converted(false),
                _ => self.for_widening(),
            },
            _ => self,
        }
    }
}

/// The width of an integer type; a `Bool` or anything else has none.
pub(super) fn int_width(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Int { bits, .. } if *bits > 1 => Some(*bits),
        _ => None,
    }
}
