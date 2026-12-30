//! Operator precedence and spelling, rotate-shift detection, unary-minus
//! separation and literal formatting.

use super::*;
use crate::render::lang::decode_string_literal;
use std::borrow::Cow;
use std::fmt::Write;

/// The literal of an unsigned 64-bit constant with bit 63 set under a cast to a
/// type wider than 64 bits. Spelled `-1`, C would widen it by its sign, which
/// is right only where the cast extends the sign: to a signed type.
pub(super) fn widened_constant_literal(to: &NirType, expr: &HirExpr) -> Option<String> {
    let HirExpr::Const(
        value,
        NirType::Int {
            bits: 64,
            signed: false,
        },
    ) = expr
    else {
        return None;
    };
    let wider = type_byte_size(to).is_some_and(|size| size > 8);
    (*value < 0 && wider).then(|| match to {
        NirType::Int { signed: true, .. } => {
            let signed = NirType::Int {
                bits: 64,
                signed: true,
            };
            print_const(*value, &signed)
        }
        _ => format!("0x{:x}ULL", *value as u64),
    })
}

/// The type a relational operand is read at: its own HIR type, or for a bare
/// variable its binding's (`binding_type`; the context-free printer has no
/// bindings, so a bare variable is `Unknown` there). Both printers ask this,
/// so they agree on every operand whose type they can both see.
pub(super) fn compare_operand_type<'a>(
    operand: &HirExpr,
    binding_type: impl FnOnce(&str) -> Option<&'a NirType>,
) -> NirType {
    match operand {
        HirExpr::Var(name) => binding_type(name.as_str())
            .cloned()
            .unwrap_or(NirType::Unknown),
        other => expr_type(other),
    }
}

/// The C type of a shift expression's left operand as C evaluates it.
///
/// In C, a shift expression (`a << n`, `a >> n`) takes the promoted type of its
/// own left operand rather than the HIR node's `ty`. Since
/// `pcode_output_type_from_size(IntLeft, _)` tags shifts unsigned even when the
/// variable being shifted is declared signed, callers checking the operand of
/// `HirBinaryOp::Shr` must follow nested shifts back to the operand C actually
/// types. When an inner `Shl` widens its operand to avoid shifting past the
/// operand's width (`operand_casts`), its C type is that widened unsigned type.
pub(super) fn shift_operand_type<'a>(
    operand: &HirExpr,
    binding_type: impl Fn(&str) -> Option<&'a NirType> + Copy,
) -> NirType {
    match operand {
        HirExpr::Var(name) => binding_type(name.as_str())
            .cloned()
            .unwrap_or(NirType::Unknown),
        HirExpr::Binary {
            op: HirBinaryOp::Shl,
            lhs,
            ty,
            ..
        } => {
            let inner = shift_operand_type(lhs, binding_type);
            if let (
                NirType::Int {
                    bits: target_bits, ..
                },
                NirType::Int { bits: lhs_bits, .. },
            ) = (ty, &inner)
                && *target_bits > (*lhs_bits).max(32)
            {
                return NirType::Int {
                    bits: *target_bits,
                    signed: false,
                };
            }
            inner
        }
        HirExpr::Binary {
            op: HirBinaryOp::Shr,
            lhs,
            ..
        } => match shift_operand_type(lhs, binding_type) {
            NirType::Int { bits, signed: true } => NirType::Int {
                bits,
                signed: false,
            },
            other => other,
        },
        HirExpr::Binary {
            op: HirBinaryOp::Sar,
            lhs,
            ..
        }
        | HirExpr::Unary {
            op: HirUnaryOp::Neg | HirUnaryOp::BitNot,
            expr: lhs,
            ..
        } => shift_operand_type(lhs, binding_type),
        other => expr_type(other),
    }
}

/// The casts, `[lhs, rhs]`, that make `lhs op rhs` printed as a C operator
/// preserve the p-code semantics:
/// - signed relational comparisons (`INT_SLESS` / `INT_SLESSEQUAL`) compare in
///   the operands' converted type, so unsigned operands are cast to signed;
/// - logical right shifts (`INT_RIGHT` / `HirBinaryOp::Shr`) evaluate as
///   arithmetic in C if the left operand is signed, so signed left operands
///   are cast to the matching unsigned type;
/// - left shifts (`INT_LEFT` / `HirBinaryOp::Shl`) whose left operand is
///   narrower than the shift's HIR width (past 32 bits, where C promotion
///   stops) are cast to the matching unsigned type so the shift does not
///   overflow the operand width.
///
/// The p-code reads both operands of a comparison at one width, the
/// comparison's. HIR keeps no width on a comparison, so it is the wider operand
/// width. A constant the builder left untyped (the zero of a sign test,
/// `x < 0`, takes its type from an operand that had none) has no width of its
/// own and takes the other operand's. Any other operand of unknown width (a
/// bare variable without a binding, a pointer) leaves the comparison width
/// unprovable, and then nothing is cast.
///
/// An unsigned operand of the comparison width is reinterpreted as the signed
/// type of that width. A narrower unsigned operand is a value the lowering
/// zero-extended to the comparison width, so it gets the signed type of the
/// comparison width as well: C then zero-extends it as the p-code did, where
/// the signed type of its own width would sign-extend it. A signed operand
/// already compares signed, and so does an unsigned or untyped constant in
/// the signed range of the comparison width: it prints as a decimal literal,
/// whose C type is signed, with the value the p-code reads.
///
/// `operands` are `(lhs, its type)` and `(rhs, its type)`, the types from
/// [`compare_operand_type`] (or [`shift_operand_type`] for shifts). The left
/// operand of a 128-bit shift, if it is a constant, is cast as well: a literal
/// has no 128-bit type.
pub(super) fn operand_casts(
    op: HirBinaryOp,
    result_ty: &NirType,
    operands: [(&HirExpr, &NirType); 2],
) -> [Option<&'static str>; 2] {
    match op {
        HirBinaryOp::Shl => left_shift_casts(result_ty, operands),
        HirBinaryOp::Shr => match operands[0].1 {
            NirType::Int { bits, signed: true } => [unsigned_int_type_name(*bits), None],
            _ => [None, None],
        },
        HirBinaryOp::SLt | HirBinaryOp::SLe | HirBinaryOp::SGt | HirBinaryOp::SGe => {
            signed_compare_casts(operands)
        }
        _ => [None, None],
    }
}

fn signed_compare_casts(operands: [(&HirExpr, &NirType); 2]) -> [Option<&'static str>; 2] {
    // `Some(Some(bits))` known width, `Some(None)` an untyped constant,
    // `None` unknown.
    let width = |(operand, ty): (&HirExpr, &NirType)| match ty {
        NirType::Int { bits, .. } => Some(Some(*bits)),
        _ if matches!(operand, HirExpr::Const(..)) => Some(None),
        _ => None,
    };
    let [Some(lhs_bits), Some(rhs_bits)] = operands.map(width) else {
        return [None, None];
    };
    let Some(bits) = lhs_bits.max(rhs_bits) else {
        return [None, None];
    };
    let Some(signed_view) = signed_int_type_name(bits) else {
        return [None, None];
    };
    operands.map(|(operand, ty)| {
        let needs_view = match operand {
            HirExpr::Const(value, _) if !matches!(ty, NirType::Int { signed: true, .. }) => {
                let half = 1i128 << (bits.min(64) - 1);
                !(-half..half).contains(&i128::from(*value))
            }
            _ => matches!(ty, NirType::Int { signed: false, .. }),
        };
        needs_view.then_some(signed_view)
    })
}

/// The C spelling of the signed integer type `bits` wide.
pub(super) fn signed_int_type_name(bits: u32) -> Option<&'static str> {
    match bits {
        8 => Some("signed char"),
        16 => Some("short"),
        32 => Some("int"),
        64 => Some("long long"),
        128 => Some("__int128"),
        _ => None,
    }
}

/// The C spelling of the unsigned integer type `bits` wide.
pub(super) fn unsigned_int_type_name(bits: u32) -> Option<&'static str> {
    match bits {
        8 => Some("unsigned char"),
        16 => Some("unsigned short"),
        32 => Some("unsigned int"),
        64 => Some("unsigned long long"),
        128 => Some("unsigned __int128"),
        _ => None,
    }
}

pub(super) fn binary_precedence(op: HirBinaryOp) -> u8 {
    match op {
        HirBinaryOp::LogicalOr => 10,
        HirBinaryOp::LogicalAnd => 20,
        HirBinaryOp::Or => 30,
        HirBinaryOp::Xor => 40,
        HirBinaryOp::And => 50,
        HirBinaryOp::Eq | HirBinaryOp::Ne => 60,
        HirBinaryOp::Lt
        | HirBinaryOp::Le
        | HirBinaryOp::Gt
        | HirBinaryOp::Ge
        | HirBinaryOp::SLt
        | HirBinaryOp::SLe
        | HirBinaryOp::SGt
        | HirBinaryOp::SGe => 70,
        HirBinaryOp::Shl | HirBinaryOp::Shr | HirBinaryOp::Sar => 80,
        HirBinaryOp::Add | HirBinaryOp::Sub => 90,
        HirBinaryOp::Mul | HirBinaryOp::Div | HirBinaryOp::Mod => 100,
    }
}

/// Return the shift count when an integer right shift uses the machine word
/// width minus that count. This is the canonical rotate lowering emitted by
/// x86 and several other targets: `value >> (width - count)`. At count zero
/// the machine operation shifts by exactly the word width and produces zero,
/// while C makes that shift undefined. The caller renders a short-circuiting
/// conditional so the undefined shift is never evaluated.
pub(super) fn width_minus_shift_count(rhs: &HirExpr) -> Option<&HirExpr> {
    let HirExpr::Binary {
        op: HirBinaryOp::Sub,
        lhs,
        rhs: count,
        ..
    } = rhs
    else {
        return None;
    };
    let HirExpr::Const(width, _) = lhs.as_ref() else {
        return None;
    };
    matches!(*width, 8 | 16 | 32 | 64).then_some(count.as_ref())
}

pub(super) fn binary_rhs_parent_precedence(
    parent_op: HirBinaryOp,
    rhs: &HirExpr,
    fallback: u8,
) -> u8 {
    let HirExpr::Binary { op: rhs_op, .. } = rhs else {
        return fallback;
    };
    if matches!(parent_op, HirBinaryOp::Eq | HirBinaryOp::Ne)
        && matches!(
            rhs_op,
            HirBinaryOp::Lt
                | HirBinaryOp::Le
                | HirBinaryOp::Gt
                | HirBinaryOp::Ge
                | HirBinaryOp::SLt
                | HirBinaryOp::SLe
                | HirBinaryOp::SGt
                | HirBinaryOp::SGe
        )
    {
        return binary_precedence(*rhs_op) + 1;
    }
    fallback
}

pub(super) fn print_binary_op(op: HirBinaryOp) -> &'static str {
    match op {
        HirBinaryOp::Add => "+",
        HirBinaryOp::Sub => "-",
        HirBinaryOp::Mul => "*",
        HirBinaryOp::Div => "/",
        HirBinaryOp::Mod => "%",
        HirBinaryOp::LogicalAnd => "&&",
        HirBinaryOp::LogicalOr => "||",
        HirBinaryOp::And => "&",
        HirBinaryOp::Or => "|",
        HirBinaryOp::Xor => "^",
        HirBinaryOp::Shl => "<<",
        HirBinaryOp::Shr => ">>",
        HirBinaryOp::Sar => ">>", // Handled specially in print_expr_prec with signed cast.
        HirBinaryOp::Eq => "==",
        HirBinaryOp::Ne => "!=",
        HirBinaryOp::Lt | HirBinaryOp::SLt => "<",
        HirBinaryOp::Le | HirBinaryOp::SLe => "<=",
        HirBinaryOp::Gt | HirBinaryOp::SGt => ">",
        HirBinaryOp::Ge | HirBinaryOp::SGe => ">=",
    }
}

/// `-` followed by an operand that itself starts with `-` must not print as
/// `--`, which C reads as the pre-decrement operator (maximal munch): `-(-x)`
/// would become `--x`, a store to `x`, and `-(-5)` would not compile.
pub(super) fn separate_unary_minus(symbol: &str, inner: String) -> String {
    if symbol == "-" && inner.starts_with('-') {
        format!("({inner})")
    } else {
        inner
    }
}

/// Truncate a narrow left shift (`0 < bits < 32`) back to its IR width so C
/// integer promotion does not leak shifted-out high bits into the result.
pub(super) fn wrap_narrow_shift_left(rendered: String, ty: &NirType, prec: u8) -> (String, u8) {
    if matches!(ty, NirType::Int { bits, .. } if *bits > 0 && *bits < 32) {
        (format!("({})({rendered})", print_type(ty)), 110)
    } else {
        (rendered, prec)
    }
}

/// Format an IEEE 754 `f32`/`f64` constant bit pattern as a round-tripping C
/// floating literal (using C99 hex-float or GCC/Clang `__builtin_*` forms for
/// non-decimal values such as infinities, `-0.0`, and NaN payloads).
fn format_hex_f64(bits: u64) -> String {
    let sign = if (bits >> 63) != 0 { "-" } else { "" };
    let exp_bits = (bits >> 52) & 0x7ff;
    let frac = bits & ((1u64 << 52) - 1);
    if exp_bits == 0 {
        format!("{sign}0x0.{frac:013x}p-1022")
    } else {
        let exp = (exp_bits as i32) - 1023;
        if frac == 0 {
            format!("{sign}0x1p{exp:+}")
        } else {
            format!("{sign}0x1.{frac:013x}p{exp:+}")
        }
    }
}

fn format_hex_f32(bits: u32) -> String {
    let sign = if (bits >> 31) != 0 { "-" } else { "" };
    let exp_bits = (bits >> 23) & 0xff;
    let frac = (bits & ((1u32 << 23) - 1)) << 1;
    if exp_bits == 0 {
        format!("{sign}0x0.{frac:06x}p-126f")
    } else {
        let exp = (exp_bits as i32) - 127;
        if frac == 0 {
            format!("{sign}0x1p{exp:+}f")
        } else {
            format!("{sign}0x1.{frac:06x}p{exp:+}f")
        }
    }
}

/// Shortest decimal for a finite value, given both ways Rust prints it: with
/// an exponent where the plain form would be mostly zeros.
fn shortest_decimal(magnitude: f64, plain: String, scientific: String) -> String {
    if magnitude != 0.0 && !(1e-5..1e16).contains(&magnitude) {
        scientific
    } else {
        format_decimal_with_point(plain)
    }
}

fn format_decimal_with_point(s: String) -> String {
    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
        format!("{s}.0")
    } else {
        s
    }
}

#[allow(clippy::too_many_arguments)]
fn format_ieee_float(
    is_neg: bool,
    is_zero: bool,
    is_inf: bool,
    is_nan: bool,
    is_quiet: bool,
    payload: u64,
    fn_suffix: &str,
    lit_suffix: &str,
    decimal_roundtrip: Option<String>,
    hex_fallback: impl FnOnce() -> String,
) -> String {
    let sign = if is_neg { "-" } else { "" };
    if is_zero {
        return format!("{sign}0.0{lit_suffix}");
    }
    if is_inf {
        return format!("{sign}__builtin_inf{fn_suffix}()");
    }
    if is_nan {
        return if is_quiet {
            if payload == 0 {
                format!("{sign}__builtin_nan{fn_suffix}(\"\")")
            } else {
                format!("{sign}__builtin_nan{fn_suffix}(\"0x{payload:x}\")")
            }
        } else {
            format!("{sign}__builtin_nans{fn_suffix}(\"0x{payload:x}\")")
        };
    }
    if let Some(dec) = decimal_roundtrip {
        return format!("{dec}{lit_suffix}");
    }
    hex_fallback()
}

fn print_float_const(value: i64, bits: u32) -> Option<String> {
    match bits {
        64 => {
            let raw = value as u64;
            let val = f64::from_bits(raw);
            let quiet_bit = 1u64 << 51;
            let dec = val
                .is_finite()
                .then(|| shortest_decimal(val.abs(), format!("{val}"), format!("{val:e}")))
                .filter(|s| s.parse::<f64>().is_ok_and(|parsed| parsed.to_bits() == raw));
            Some(format_ieee_float(
                (raw >> 63) != 0,
                (raw & 0x7fff_ffff_ffff_ffff) == 0,
                val.is_infinite(),
                val.is_nan(),
                (raw & quiet_bit) != 0,
                raw & (quiet_bit - 1),
                "",
                "",
                dec,
                || format_hex_f64(raw),
            ))
        }
        32 => {
            let raw = value as u32;
            let val = f32::from_bits(raw);
            let quiet_bit = 1u32 << 22;
            let dec = val
                .is_finite()
                .then(|| {
                    shortest_decimal(f64::from(val.abs()), format!("{val}"), format!("{val:e}"))
                })
                .filter(|s| s.parse::<f32>().is_ok_and(|parsed| parsed.to_bits() == raw));
            Some(format_ieee_float(
                (raw >> 31) != 0,
                (raw & 0x7fff_ffff) == 0,
                val.is_infinite(),
                val.is_nan(),
                (raw & quiet_bit) != 0,
                u64::from(raw & (quiet_bit - 1)),
                "f",
                "f",
                dec,
                || format_hex_f32(raw),
            ))
        }
        _ => None,
    }
}

/// Format a constant (`int`, `float`, `double`, or unresolved pointer) for C pseudocode.
///
/// SLEIGH immediates often arrive as unsigned bit patterns (`0x80000000` →
/// `2147483648` with `signed: false`). Prefer two's-complement decimal when the
/// high bit is set so `INT_MIN` reads as `-2147483648` rather than a value that
/// does not fit in signed `int`.
pub(super) fn print_const(value: i64, ty: &NirType) -> String {
    if let NirType::Float { bits } = ty
        && let Some(formatted) = print_float_const(value, *bits)
    {
        return formatted;
    }
    let NirType::Int { bits, signed } = ty else {
        if matches!(ty, NirType::Ptr(_)) {
            // The caller already tried `ctx.global_names` and fell through to
            // us, so this is an address with no known symbol -- a string
            // pointer whose target text was not captured, a global outside
            // any resolved section, and so on. Every *other* address this
            // tool prints (disasm operands, `xrefs`, `hex --json`) is hex; an
            // agent reading a lone unresolved pointer constant as plain
            // decimal (`5368878324`) has no way to tell it apart from an
            // ordinary integer value it should treat as data, not a location.
            return format!("({})0x{:x}", print_type(ty), value as u64);
        }
        return value.to_string();
    };
    if !(1..=64).contains(bits) {
        return value.to_string();
    }
    let bits = *bits as u32;
    let mask = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let raw = (value as u64) & mask;
    let sign_bit = 1u64 << (bits - 1);
    if (raw & sign_bit) != 0 {
        let signed_val = if bits == 64 {
            raw as i64
        } else {
            (raw as i64) - (1i64 << bits)
        };
        // Prefer signed form for true signed types, and for classic INT_MIN
        // immediates (`0x80000000`) even when the NIR type is still unsigned.
        // Do *not* rewrite other high-bit unsigned constants (e.g. carry masks
        // like 0xFFFFFFFC) — those must stay decimal-unsigned for semantics.
        if signed_val < 0 && (*signed || raw == sign_bit) {
            return negative_literal(signed_val);
        }
    }
    value.to_string()
}

fn negative_literal(value: i64) -> String {
    match value {
        i64::MIN => INT64_MIN_TEXT.to_string(),
        _ => value.to_string(),
    }
}

/// Convert the pipeline's literal spelling to C at the point of emission.
pub(super) fn print_literal_name(name: &str) -> Cow<'_, str> {
    let Some(bytes) = decode_string_literal(name) else {
        return Cow::Borrowed(name);
    };
    let mut literal = String::with_capacity(name.len());
    if name.starts_with('"') {
        literal.push('"');
        // The decoded bytes already include a terminator. C adds its own.
        for &byte in &bytes[..bytes.len() - 1] {
            push_c_string_byte(&mut literal, byte);
        }
    } else {
        // A prefixed literal holds UTF-16 code units, so recover the scalar
        // values before escaping. Octal escapes here emit whole code units.
        literal.push_str(&name[..2]);
        let units = bytes[..bytes.len() - 2]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        for ch in char::decode_utf16(units) {
            let value = ch.expect("literal decoder encoded valid UTF-16") as u32;
            match value {
                0..=0xff => push_c_string_byte(&mut literal, value as u8),
                0x100..=0xffff => write!(literal, "\\u{value:04x}").unwrap(),
                _ => write!(literal, "\\U{value:08x}").unwrap(),
            }
        }
    }
    literal.push('"');
    Cow::Owned(literal)
}

fn push_c_string_byte(literal: &mut String, byte: u8) {
    match byte {
        b'\n' => literal.push_str("\\n"),
        b'\t' => literal.push_str("\\t"),
        b'\r' => literal.push_str("\\r"),
        b'\\' => literal.push_str("\\\\"),
        b'"' => literal.push_str("\\\""),
        b' '..=b'~' => literal.push(char::from(byte)),
        // C consumes at most three octal digits, even before another digit.
        _ => write!(literal, "\\{byte:03o}").unwrap(),
    }
}

fn left_shift_casts(
    result_ty: &NirType,
    operands: [(&HirExpr, &NirType); 2],
) -> [Option<&'static str>; 2] {
    // `4294967295 << 64` would be a shift of a 64-bit literal.
    if matches!(
        operands[0].0,
        HirExpr::Const(_, NirType::Int { bits: 128, .. })
    ) {
        return [Some("unsigned __int128"), None];
    }
    if let (
        NirType::Int {
            bits: target_bits, ..
        },
        NirType::Int { bits: lhs_bits, .. },
    ) = (result_ty, operands[0].1)
        && *target_bits > (*lhs_bits).max(32)
    {
        return [unsigned_int_type_name(*target_bits), None];
    }
    // `1 << 32` would shift a 32-bit literal past its width (UB in C, 0 on x86-64).
    if let (HirExpr::Const(_, NirType::Int { bits, .. }), HirExpr::Const(shift, _)) =
        (operands[0].0, operands[1].0)
        && *bits <= 64
        && (32..64).contains(shift)
    {
        return [Some("unsigned long long"), None];
    }
    [None, None]
}
