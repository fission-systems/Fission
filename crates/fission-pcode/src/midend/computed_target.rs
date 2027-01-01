//! Width-aware evaluation of constant control-flow targets.
use crate::{PcodeBasicBlock, PcodeOp, PcodeOpcode, Varnode, space::PcodeSpaceNumbering};

/// Resolve a computed, masked call address before callee summaries exist.
/// A link write after the mask must not replace an earlier input. Follow
/// each read to its nearest overlapping write, rejecting partial writes,
/// loads, calls and conditional definitions. No predecessor is consulted.
/// An address still needs a separately established function identity.
pub fn masked_call_address(
    block: &PcodeBasicBlock,
    call_idx: usize,
    spaces: PcodeSpaceNumbering,
) -> Option<u64> {
    let call = block.ops.get(call_idx)?;
    let target = call.inputs.first()?;
    if call.opcode != PcodeOpcode::CallInd || target.is_constant {
        return None;
    }
    let prefix = &block.ops[..call_idx];
    if prefix.iter().any(|op| op.opcode.is_branch()) {
        return None;
    }
    fold_constant_value(target, call_idx, 8, &|vn, at| {
        let (idx, op) = reaching_write(prefix, spaces, vn, at)?;
        (at != call_idx || op.opcode == PcodeOpcode::IntAnd).then_some((idx, op))
    })
}

/// The register holding the pointer when the call instruction clears
/// its mode bit. A nonzero displacement computes a different pointer.
/// A register overwritten before the call may now hold an argument.
pub(super) fn masked_call_carrier(
    block: &PcodeBasicBlock,
    call_idx: usize,
    spaces: PcodeSpaceNumbering,
    pointer_size: u32,
) -> Option<&Varnode> {
    let call = block.ops.get(call_idx)?;
    let target = call.inputs.first()?;
    if target.size != pointer_size || !spaces.is_temporary_space(target.space_id) {
        return None;
    }
    let prefix = &block.ops[..call_idx];
    let definition = |vn: &Varnode, at| {
        let (idx, op) = reaching_write(prefix, spaces, vn, at)?;
        (op.address == call.address && op.output.as_ref() == Some(vn)).then_some((idx, op))
    };
    if prefix.iter().any(|op| op.opcode.is_branch()) {
        return None;
    }
    let (at, carrier) = unmasked_source(target, call_idx, spaces, &definition)?;
    if !spaces.is_register_space(carrier.space_id) || carrier.is_constant {
        return None;
    }
    (!prefix[at..].iter().any(|op| stops_search(op, carrier))).then_some(carrier)
}

/// Peel the alignment mask and an optional add of zero inside one instruction.
fn unmasked_source<'a>(
    target: &Varnode,
    call_idx: usize,
    spaces: PcodeSpaceNumbering,
    definition: &impl Fn(&Varnode, usize) -> Option<(usize, &'a PcodeOp)>,
) -> Option<(usize, &'a Varnode)> {
    let (at, mask) = definition(target, call_idx)?;
    if mask.opcode != PcodeOpcode::IntAnd {
        return None;
    }
    let mode_mask = match target.size {
        4 => u32::MAX as u64 - 1,
        8 => u64::MAX - 1,
        _ => return None,
    };
    let carrier = other_operand(mask, at, mode_mask, definition)?;
    if !spaces.is_temporary_space(carrier.space_id) {
        return Some((at, carrier));
    }
    let (idx, add) = definition(carrier, at)?;
    if add.opcode != PcodeOpcode::IntAdd {
        return None;
    }
    Some((idx, other_operand(add, idx, 0, definition)?))
}

/// For a mask or zero displacement, return the other full-width operand.
fn other_operand<'a>(
    op: &'a PcodeOp,
    site: usize,
    value: u64,
    definition: &impl Fn(&Varnode, usize) -> Option<(usize, &'a PcodeOp)>,
) -> Option<&'a Varnode> {
    let [lhs, rhs] = op.inputs.as_slice() else {
        return None;
    };
    let width = op.output.as_ref()?.size;
    if lhs.size != width || rhs.size != width {
        return None;
    }
    [(lhs, rhs), (rhs, lhs)]
        .into_iter()
        .find_map(|(input, other)| {
            (fold_constant_value(input, site, 3, definition) == Some(value)).then_some(other)
        })
}

fn stops_search(op: &PcodeOp, vn: &Varnode) -> bool {
    op.opcode.is_control_flow() || op.output.as_ref().is_some_and(|out| out.overlaps(vn))
}

fn reaching_write<'a>(
    prefix: &'a [PcodeOp],
    spaces: PcodeSpaceNumbering,
    vn: &Varnode,
    at: usize,
) -> Option<(usize, &'a PcodeOp)> {
    if !spaces.is_register_space(vn.space_id) && !spaces.is_temporary_space(vn.space_id) {
        return None;
    }
    let (idx, op) = prefix[..at]
        .iter()
        .enumerate()
        .rev()
        .take(64)
        .find(|(_, op)| stops_search(op, vn))?;
    if op.opcode.is_control_flow() {
        return None;
    }
    if !std::iter::once(vn)
        .chain(&op.inputs)
        .all(|input| matches!(input.size, 1..=8))
    {
        return None;
    }
    Some((idx, op))
}

/// Shared arithmetic for jumps and calls. Each consumer supplies its own
/// reaching-definition proof at the point of the read.
pub(super) fn fold_constant_value<'a, Site: Copy>(
    vn: &Varnode,
    use_site: Site,
    depth: usize,
    definition: &impl Fn(&Varnode, Site) -> Option<(Site, &'a PcodeOp)>,
) -> Option<u64> {
    if let Some(value) = fission_pcode_ir::block_cfg::const_offset(vn) {
        return Some(value as u64 & width_mask(vn.size));
    }
    let depth = depth.checked_sub(1)?;
    let (site, op) = definition(vn, use_site)?;
    let output = op.output.as_ref()?;
    if (output.space_id, output.offset, output.size) != (vn.space_id, vn.offset, vn.size) {
        return None;
    }
    let input = |index: usize| {
        op.inputs
            .get(index)
            .and_then(|input| fold_constant_value(input, site, depth, definition))
    };
    let value = match op.opcode {
        PcodeOpcode::Copy | PcodeOpcode::IntZExt => input(0)?,
        PcodeOpcode::IntSExt => sign_extend(input(0)?, op.inputs.first()?.size),
        PcodeOpcode::IntNegate => !input(0)?,
        PcodeOpcode::Int2Comp => input(0)?.wrapping_neg(),
        opcode => fold_binary(opcode, input)?,
    };
    Some(value & width_mask(output.size))
}

fn width_mask(size: u32) -> u64 {
    match size.checked_mul(8) {
        Some(bits @ 1..=63) => (1_u64 << bits) - 1,
        _ => u64::MAX,
    }
}

fn sign_extend(value: u64, size: u32) -> u64 {
    let source = width_mask(size);
    if value & (source ^ (source >> 1)) == 0 {
        value
    } else {
        value | !source
    }
}

fn fold_binary(opcode: PcodeOpcode, input: impl Fn(usize) -> Option<u64>) -> Option<u64> {
    let shift = |value: u64, amount: u64, left: bool| match (amount < 64, left) {
        (false, _) => 0,
        (true, true) => value << amount,
        (true, false) => value >> amount,
    };
    let value = match opcode {
        PcodeOpcode::IntAdd => input(0)?.wrapping_add(input(1)?),
        PcodeOpcode::IntSub => input(0)?.wrapping_sub(input(1)?),
        PcodeOpcode::IntMult => input(0)?.wrapping_mul(input(1)?),
        PcodeOpcode::IntAnd => input(0)? & input(1)?,
        PcodeOpcode::IntOr => input(0)? | input(1)?,
        PcodeOpcode::IntXor => input(0)? ^ input(1)?,
        PcodeOpcode::IntLeft => shift(input(0)?, input(1)?, true),
        PcodeOpcode::IntRight => shift(input(0)?, input(1)?, false),
        _ => return None,
    };
    Some(value)
}
