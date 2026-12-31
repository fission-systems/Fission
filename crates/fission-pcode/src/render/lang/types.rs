//! The value model the non-C emitters share: the type each expression has in
//! the C print, and what C's conversions do to it.
//!
//! The C print is the reference meaning of the tree: its operators take their
//! signedness and width from the operand types (the builder puts the p-code
//! signedness there, #1464), its pointer arithmetic scales by the pointee
//! size, and its integer operands are promoted to `int` first. Go and Rust do
//! none of that implicitly, so the emitters ask this model what C would have
//! done and spell it out. Where C leaves a result undefined (signed overflow,
//! an over-wide shift) the emitters pick the p-code result instead; nowhere do
//! they pick a different defined one.

use super::super::printer::node_counts_bytes;
use super::super::{HirBinaryOp, HirExpr, HirFunction, HirUnaryOp, NirType, type_byte_size};
use fission_midend_core::ir::string_literal_width;
use std::collections::HashMap;

/// A value's representation, as far as an emitter has to know it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Scalar {
    Bool,
    /// `bits` is 8, 16, 32, 64 or 128.
    Int {
        bits: u32,
        signed: bool,
    },
    /// `bits` is 32, 64 or 80 (x87 extended).
    Float {
        bits: u32,
    },
    /// Any data pointer. `stride` is what `p + 1` adds in the C print.
    Ptr {
        stride: u32,
    },
    /// An opaque aggregate of `size` bytes.
    Agg {
        size: u32,
    },
}

impl Scalar {
    pub(crate) const I32: Scalar = Scalar::Int {
        bits: 32,
        signed: true,
    };
    pub(crate) const I64: Scalar = Scalar::Int {
        bits: 64,
        signed: true,
    };
    pub(crate) const U64: Scalar = Scalar::Int {
        bits: 64,
        signed: false,
    };

    pub(crate) fn is_ptr(self) -> bool {
        matches!(self, Scalar::Ptr { .. })
    }

    pub(crate) fn is_int(self) -> bool {
        matches!(self, Scalar::Int { .. })
    }

    pub(crate) fn is_float(self) -> bool {
        matches!(self, Scalar::Float { .. })
    }

    /// The same width with the given signedness; non-integers are unchanged.
    pub(crate) fn with_signedness(self, signed: bool) -> Scalar {
        match self {
            Scalar::Int { bits, .. } => Scalar::Int { bits, signed },
            other => other,
        }
    }

    pub(crate) fn bits(self, pointer_bits: u32) -> u32 {
        match self {
            Scalar::Bool => 8,
            Scalar::Int { bits, .. } | Scalar::Float { bits } => bits,
            Scalar::Ptr { .. } => pointer_bits,
            Scalar::Agg { size } => size * 8,
        }
    }
}

/// C's integer promotion: everything narrower than `int` becomes `int`.
pub(crate) fn promote(value: Scalar) -> Scalar {
    match value {
        Scalar::Bool => Scalar::I32,
        Scalar::Int { bits, .. } if bits < 32 => Scalar::I32,
        Scalar::Ptr { .. } => Scalar::U64,
        other => other,
    }
}

/// C's usual arithmetic conversions of two operands.
pub(crate) fn usual(lhs: Scalar, rhs: Scalar) -> Scalar {
    match (lhs, rhs) {
        (Scalar::Float { bits: a }, Scalar::Float { bits: b }) => Scalar::Float { bits: a.max(b) },
        (float @ Scalar::Float { .. }, _) | (_, float @ Scalar::Float { .. }) => float,
        _ => {
            let (
                Scalar::Int {
                    bits: a,
                    signed: sa,
                },
                Scalar::Int {
                    bits: b,
                    signed: sb,
                },
            ) = (promote(lhs), promote(rhs))
            else {
                return Scalar::U64;
            };
            if sa == sb {
                return Scalar::Int {
                    bits: a.max(b),
                    signed: sa,
                };
            }
            let (signed_bits, unsigned_bits) = if sa { (a, b) } else { (b, a) };
            if unsigned_bits >= signed_bits {
                Scalar::Int {
                    bits: unsigned_bits,
                    signed: false,
                }
            } else {
                Scalar::Int {
                    bits: signed_bits,
                    signed: true,
                }
            }
        }
    }
}

/// The C type of every name a function body can read.
pub(crate) struct TypeEnv {
    vars: HashMap<String, NirType>,
    pub(crate) pointer_bits: u32,
}

impl TypeEnv {
    /// `globals` are the file-scope objects the C print declares for this
    /// function (name and recovered type).
    pub(crate) fn new<'a>(
        function: &HirFunction,
        globals: impl IntoIterator<Item = (&'a String, &'a NirType)>,
    ) -> Self {
        let mut vars = HashMap::new();
        for (name, ty) in globals {
            vars.insert(name.clone(), ty.clone());
        }
        for binding in function.params.iter().chain(&function.locals) {
            vars.insert(binding.name.clone(), binding.ty.clone());
        }
        Self {
            vars,
            pointer_bits: if function.is_64bit { 64 } else { 32 },
        }
    }

    pub(crate) fn var_type(&self, name: &str) -> Option<&NirType> {
        self.vars.get(name)
    }

    /// The machine word, which is what an untyped value is printed as.
    pub(crate) fn word(&self) -> Scalar {
        Scalar::Int {
            bits: self.pointer_bits,
            signed: false,
        }
    }

    /// The representation of a recovered type.
    pub(crate) fn scalar(&self, ty: &NirType) -> Scalar {
        match ty {
            NirType::Unknown => self.word(),
            NirType::Bool => Scalar::Bool,
            NirType::Int { bits, signed } => Scalar::Int {
                bits: round_int_bits(*bits),
                signed: *signed,
            },
            NirType::Float { bits } => Scalar::Float {
                bits: match *bits {
                    0..=32 => 32,
                    33..=64 => 64,
                    _ => 80,
                },
            },
            NirType::Ptr(pointee) => Scalar::Ptr {
                stride: self.size_of(pointee).unwrap_or(1).max(1),
            },
            NirType::Aggregate { size, .. } => Scalar::Agg { size: *size },
            // The final-language admission rejects vectors for non-C emitters.
            NirType::Vector(shape) => Scalar::Agg {
                size: shape.bytes() as u32,
            },
        }
    }

    /// Byte size of a value of `ty`; `None` when C would not know it either.
    pub(crate) fn size_of(&self, ty: &NirType) -> Option<u32> {
        match ty {
            NirType::Ptr(_) => Some(self.pointer_bits / 8),
            NirType::Unknown => None,
            other => type_byte_size(other),
        }
    }

    /// Byte size of a representation.
    pub(crate) fn scalar_size(&self, value: Scalar) -> u32 {
        match value {
            Scalar::Agg { size } => size,
            Scalar::Float { bits: 80 } => 10,
            other => other.bits(self.pointer_bits) / 8,
        }
    }

    /// The type an expression has in the C print.
    pub(crate) fn of(&self, expr: &HirExpr) -> Scalar {
        self.of_at(expr, 0)
    }

    fn of_at(&self, expr: &HirExpr, depth: usize) -> Scalar {
        if depth > 512 {
            return self.word();
        }
        let of = |inner: &HirExpr| self.of_at(inner, depth + 1);
        match expr {
            // A string literal the global recovery spelled as a name.
            HirExpr::Var(name) if let Some(width) = string_literal_width(name) => Scalar::Ptr {
                stride: width.unit_bits() / 8,
            },
            HirExpr::Var(name) => self
                .vars
                .get(name)
                .map(|ty| self.scalar(ty))
                .unwrap_or_else(|| self.word()),
            HirExpr::Const(value, ty) => match ty {
                NirType::Unknown => {
                    if i32::try_from(*value).is_ok() {
                        Scalar::I32
                    } else {
                        Scalar::I64
                    }
                }
                other => self.scalar(other),
            },
            HirExpr::AddressOfLocal(name) => Scalar::Ptr {
                stride: self
                    .vars
                    .get(name)
                    .and_then(|ty| self.size_of(ty))
                    .unwrap_or(1)
                    .max(1),
            },
            HirExpr::AddressOfGlobal(name) => Scalar::Ptr {
                stride: if let Some(width) = string_literal_width(name) {
                    width.unit_bits() / 8
                } else {
                    self.vars
                        .get(name)
                        .and_then(|ty| self.size_of(ty))
                        .unwrap_or(1)
                        .max(1)
                },
            },
            HirExpr::Cast { ty, .. } => self.scalar(ty),
            HirExpr::Unary { op, expr, .. } => match op {
                HirUnaryOp::Not => Scalar::Bool,
                HirUnaryOp::Neg | HirUnaryOp::BitNot => promote(of(expr)),
            },
            HirExpr::Binary { op, lhs, rhs, ty } => self.binary_type(*op, of(lhs), of(rhs), ty),
            HirExpr::Select {
                then_expr,
                else_expr,
                ..
            } => {
                let (a, b) = (of(then_expr), of(else_expr));
                match (a, b) {
                    (Scalar::Ptr { .. }, _) => a,
                    (_, Scalar::Ptr { .. }) => b,
                    (Scalar::Agg { .. }, _) => a,
                    _ => usual(a, b),
                }
            }
            HirExpr::Call { ty, .. } => match ty {
                NirType::Unknown => Scalar::U64,
                other => self.scalar(other),
            },
            HirExpr::Load { ty, .. } | HirExpr::FieldAccess { ty, .. } => self.scalar(ty),
            HirExpr::Index { elem_ty, .. } => self.scalar(elem_ty),
            HirExpr::PtrOffset { .. } => Scalar::Ptr { stride: 1 },
            HirExpr::AggregateCopy { size, .. } => Scalar::Agg { size: *size },
        }
    }

    /// The result type of `lhs op rhs` in the C print.
    pub(crate) fn binary_type(
        &self,
        op: HirBinaryOp,
        lhs: Scalar,
        rhs: Scalar,
        node: &NirType,
    ) -> Scalar {
        match arith(op, lhs, rhs, node) {
            Arith::Compare(_) | Arith::Logical => Scalar::Bool,
            Arith::PtrStep { ptr, .. } => ptr,
            Arith::Shift { value, .. } => value,
            Arith::Plain(ty) => ty,
        }
    }
}

/// How the C print evaluates one binary operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arith {
    /// `&&` / `||`: both sides are conditions, the result a condition.
    Logical,
    /// A comparison carried out on operands converted to this type.
    Compare(Scalar),
    /// `ptr ± n`: the pointer moves by `n * stride` bytes and stays `ptr`.
    /// The stride is one byte under a node that counts bytes, where the C print
    /// steps through `uint8_t *`, and the pointee's size under any other
    /// pointer node.
    /// `ptr_on_left` says which operand is the pointer (only `+` allows it on
    /// the right).
    PtrStep {
        ptr: Scalar,
        stride: u32,
        ptr_on_left: bool,
    },
    /// `value << n` / `value >> n`: the left operand is read as `view`, then
    /// widened to `value`, the type the shift is computed in.
    Shift { view: Scalar, value: Scalar },
    /// Ordinary arithmetic in this type.
    Plain(Scalar),
}

/// `ptr ± n` under `node`.
fn pointer_step(node: &NirType, ptr: Scalar, ptr_on_left: bool) -> Arith {
    let stride = match ptr {
        _ if node_counts_bytes(node) => 1,
        Scalar::Ptr { stride } => stride,
        _ => unreachable!("a pointer step steps a pointer"),
    };
    Arith::PtrStep {
        ptr,
        stride,
        ptr_on_left,
    }
}

/// The type both operands of the comparison `op` are converted to.
fn comparison_type(op: HirBinaryOp, lhs: Scalar, rhs: Scalar) -> Scalar {
    use HirBinaryOp::*;
    let common = if lhs.is_ptr() || rhs.is_ptr() {
        Scalar::U64
    } else {
        usual(lhs, rhs)
    };
    // The signed and unsigned orderings name the p-code comparison;
    // the C print gets the same result through the operand views the
    // builder inserted, so naming it here changes nothing it did not.
    match op {
        Lt | Le | Gt | Ge if common.is_int() => common.with_signedness(false),
        SLt | SLe | SGt | SGe if common.is_int() => common.with_signedness(true),
        _ => common,
    }
}

/// The shift `op` of `operand`, its left side already read as an integer.
fn shift(op: HirBinaryOp, operand: Scalar) -> Arith {
    use HirBinaryOp::*;
    // A logical shift reads the value unsigned, an arithmetic one
    // signed, at the operand's own width, whatever its declared type;
    // C then promotes that view.
    let view = match op {
        Shr => operand.with_signedness(false),
        Sar => operand.with_signedness(true),
        _ => operand,
    };
    let value = match op {
        Shr => promote(view).with_signedness(false),
        _ => promote(view),
    };
    Arith::Shift { view, value }
}

/// Classify `lhs op rhs` the way the C print evaluates it.
pub(crate) fn arith(op: HirBinaryOp, lhs: Scalar, rhs: Scalar, node: &NirType) -> Arith {
    use HirBinaryOp::*;
    // A signed node divides a pointer as a signed integer, as the C print does.
    let signed_division =
        matches!(op, Div | Mod) && matches!(node, NirType::Int { signed: true, .. });
    let bit_op = matches!(op, And | Or | Xor | Shl | Shr | Sar | Mod);
    let as_int = |value: Scalar| match value {
        Scalar::Ptr { .. } if signed_division => Scalar::I64,
        Scalar::Ptr { .. } => Scalar::U64,
        // A bitwise operator on a float or an aggregate is an operation on
        // its bits (C would not compile it; p-code means exactly that).
        other if bit_op => bits_view(other).unwrap_or(other),
        other => other,
    };
    match op {
        LogicalAnd | LogicalOr => Arith::Logical,
        Eq | Ne | Lt | Le | Gt | Ge | SLt | SLe | SGt | SGe => {
            Arith::Compare(comparison_type(op, lhs, rhs))
        }
        Add if lhs.is_ptr() => pointer_step(node, lhs, true),
        Add if rhs.is_ptr() => pointer_step(node, rhs, false),
        // `ptr - ptr` takes the right side as an integer: with a one-byte
        // stride the result holds the byte difference the C print computes.
        Sub if lhs.is_ptr() => pointer_step(node, lhs, true),
        Shl | Shr | Sar => shift(op, as_int(lhs)),
        _ => Arith::Plain(usual(as_int(lhs), as_int(rhs))),
    }
}

fn round_int_bits(bits: u32) -> u32 {
    match bits {
        0..=8 => 8,
        9..=16 => 16,
        17..=32 => 32,
        33..=64 => 64,
        _ => 128,
    }
}

/// `value` truncated to `bits` and read with the given signedness, as an
/// `i128` so every 64-bit pattern fits either way.
pub(crate) fn wrap_constant(value: i64, bits: u32, signed: bool) -> i128 {
    let bits = bits.min(64);
    let raw = if bits == 64 {
        value as u64
    } else {
        (value as u64) & ((1u64 << bits) - 1)
    };
    if signed && bits > 0 && raw & (1u64 << (bits - 1)) != 0 {
        if bits == 64 {
            raw as i64 as i128
        } else {
            raw as i128 - (1i128 << bits)
        }
    } else {
        raw as i128
    }
}

/// A float constant as IEEE bits: binary32 when `single`, else binary64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FloatBits {
    pub(crate) raw: u64,
    pub(crate) single: bool,
}

impl FloatBits {
    /// The constant `HirExpr::Const(value, Float { bits })` means. The HIR
    /// carries a 32- or 64-bit float constant as its IEEE bits. The C print
    /// does not decode a wider (x87) one: it prints the integer value, so
    /// that value is the constant here, as the nearest binary64.
    pub(crate) fn of_const(value: i64, bits: u32) -> Self {
        match bits {
            32 => Self {
                raw: u64::from(value as u32),
                single: true,
            },
            64 => Self {
                raw: value as u64,
                single: false,
            },
            _ => Self::double(value as f64),
        }
    }

    /// The integer `value` converted to a float of `bits`, rounded to
    /// nearest as C's conversion is.
    pub(crate) fn of_int(value: i128, bits: u32) -> Self {
        if bits == 32 {
            Self::single(value as f32)
        } else {
            Self::double(value as f64)
        }
    }

    pub(crate) fn single(value: f32) -> Self {
        Self {
            raw: u64::from(value.to_bits()),
            single: true,
        }
    }

    pub(crate) fn double(value: f64) -> Self {
        Self {
            raw: value.to_bits(),
            single: false,
        }
    }

    fn sign_bit(self) -> u64 {
        if self.single { 1 << 31 } else { 1 << 63 }
    }

    /// The value, exactly (a binary32 widens to binary64 without rounding;
    /// a NaN's payload is not kept).
    pub(crate) fn value(self) -> f64 {
        if self.single {
            f64::from(f32::from_bits(self.raw as u32))
        } else {
            f64::from_bits(self.raw)
        }
    }

    /// The sign bit is set (`-0.0` and negative NaNs included).
    pub(crate) fn is_negative(self) -> bool {
        self.raw & self.sign_bit() != 0
    }

    pub(crate) fn is_nan(self) -> bool {
        self.value().is_nan()
    }

    pub(crate) fn is_infinite(self) -> bool {
        self.value().is_infinite()
    }

    pub(crate) fn is_negative_zero(self) -> bool {
        self.raw == self.sign_bit()
    }

    /// `-self`: the sign bit flipped, as negation does even to zero and NaN.
    pub(crate) fn negated(self) -> Self {
        Self {
            raw: self.raw ^ self.sign_bit(),
            ..self
        }
    }

    /// Converted to a float of `bits`, rounded to nearest as C's conversion
    /// is; `None` for a NaN, whose payload the conversion leaves to the
    /// machine.
    pub(crate) fn to_width(self, bits: u32) -> Option<Self> {
        if self.is_nan() {
            return None;
        }
        Some(match (self.single, bits == 32) {
            (true, true) | (false, false) => self,
            (true, false) => Self::double(self.value()),
            (false, true) => Self::single(self.value() as f32),
        })
    }

    /// The shortest decimal that reads back as this value at its width,
    /// with a `.0` when it has no point or exponent (`1.0`, `-0.1`, `1e20`);
    /// `None` for an infinity or a NaN.
    pub(crate) fn decimal(self) -> Option<String> {
        let value = self.value();
        if !value.is_finite() {
            return None;
        }
        // `{:?}` is the shortest round-trip form and always has a `.` or
        // an exponent.
        Some(if self.single {
            format!("{:?}", value as f32)
        } else {
            format!("{value:?}")
        })
    }
}

/// The unsigned integer with the same bits as a float or a small aggregate,
/// which a bitwise operator on it reads.
pub(crate) fn bits_view(value: Scalar) -> Option<Scalar> {
    let bits = match value {
        Scalar::Float { bits: 32 } => 32,
        Scalar::Float { .. } => 64,
        Scalar::Agg { size } if matches!(size, 1 | 2 | 4 | 8 | 16) => size * 8,
        _ => return None,
    };
    Some(Scalar::Int {
        bits,
        signed: false,
    })
}
