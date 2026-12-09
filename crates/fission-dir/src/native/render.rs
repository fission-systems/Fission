//! Expression/pseudocode rendering and small bit helpers.

use super::*;

fn render_expression(expression: &PcodeNativeExpr, inputs: &[PcodeNativeInput]) -> String {
    match expression {
        PcodeNativeExpr::Input { index, .. } => inputs
            .get(*index)
            .map_or_else(|| format!("input_{index}"), |input| input.name.clone()),
        PcodeNativeExpr::Constant { value, .. } => format!("0x{value:x}"),
        PcodeNativeExpr::Unary { op, value, .. } => match op {
            PcodeNativeUnaryOp::PopCount => {
                format!("(popcount {})", render_expression(value, inputs))
            }
        },
        PcodeNativeExpr::Convert { op, value, bits } => {
            let inner = render_expression(value, inputs);
            match op {
                PcodeNativeConvertOp::ZeroExtend => format!("(zext{bits} {inner})"),
                PcodeNativeConvertOp::SignExtend => format!("(sext{bits} {inner})"),
                PcodeNativeConvertOp::Truncate { lsb_bits } => {
                    format!("(trunc{bits}@{lsb_bits} {inner})")
                }
            }
        }
        PcodeNativeExpr::Binary {
            op, left, right, ..
        } => {
            let operator = match op {
                PcodeNativeBinaryOp::Add => "+",
                PcodeNativeBinaryOp::Subtract => "-",
                PcodeNativeBinaryOp::BitAnd => "&",
                PcodeNativeBinaryOp::BitOr => "|",
                PcodeNativeBinaryOp::BitXor => "^",
                PcodeNativeBinaryOp::Equal => "==",
                PcodeNativeBinaryOp::NotEqual => "!=",
                PcodeNativeBinaryOp::UnsignedLess => "<u",
                PcodeNativeBinaryOp::UnsignedLessEqual => "<=u",
                PcodeNativeBinaryOp::SignedLess => "<s",
                PcodeNativeBinaryOp::SignedLessEqual => "<=s",
                PcodeNativeBinaryOp::Multiply => "*",
                PcodeNativeBinaryOp::ShiftLeft => "<<",
                PcodeNativeBinaryOp::ShiftRightLogical => ">>u",
            };
            format!(
                "({} {operator} {})",
                render_expression(left, inputs),
                render_expression(right, inputs)
            )
        }
    }
}

pub(super) fn render_region_pseudocode(region: &PcodeNativeRegion) -> String {
    format!(
        "{} = {};",
        render_location(region.selection.output),
        render_expression(&region.expression, &region.inputs)
    )
}

pub(super) fn input_name(location: ObservedLocation) -> String {
    format!(
        "in_s{}_o{:x}_n{}",
        location.space_id, location.offset, location.size
    )
}

pub(super) fn render_location(location: ObservedLocation) -> String {
    format!(
        "s{}[0x{:x}:{}]",
        location.space_id, location.offset, location.size
    )
}

pub(super) fn location_of(varnode: &Varnode) -> ObservedLocation {
    ObservedLocation {
        space_id: varnode.space_id,
        offset: varnode.offset,
        size: varnode.size,
    }
}

pub(super) const fn bits_for_size(size: u32) -> u32 {
    size * 8
}

pub(super) const fn mask_value(value: u64, bits: u32) -> u64 {
    if bits >= 64 {
        value
    } else {
        value & ((1_u64 << bits) - 1)
    }
}
