//! Evidence that an ABI register parameter is wider than 32 bits.
//!
//! A 64-bit register read is not, by itself, a 64-bit parameter. `lea eax,
//! [rdi + 1]` reads all of `rdi` (the effective address is formed at the
//! address width) and then keeps the low 32 bits: it is the machine code of
//! `return x + 1` for an `int x`. Counting that read as width evidence retyped
//! genuine `int` parameters as `long long`.
//!
//! What does show a parameter is wider than 32 bits is a use that depends on
//! the bits above 32. This module answers that for one register read by
//! following the read's upper half forward through the scalar SSA until it is
//! either dropped or consumed.
//!
//! The upper half is *dropped* when it can no longer influence a result:
//! `SUBPIECE` keeps only low bytes, a constant `AND` mask clears it, a shift
//! pushes it out of the output, or the value is narrower than the taint
//! position. Bit `k` of `+ - * & | ^ ~ -`, `<<`, copies and extensions
//! depends only on input bits `<= k`, so those *carry* the taint to the same
//! position of their output. Any other consumer -- compare, right shift,
//! division, load/store address, call, branch, float -- reads the bits and
//! counts as *consumed*. A value *stored* to memory is dropped, not consumed:
//! the ABI leaves the upper half of an `int` argument undefined, so a 64-bit
//! spill of it is not a 64-bit use.
//!
//! A tainted value with no explicit use is neither: an implicit read (the
//! return register, an argument register a call forwards) is not an operand
//! of any p-code op, so it is not evidence. That direction is deliberate. A
//! missed `long` parameter keeps the width its other reads prove (the first
//! read's width if none does), as before this analysis existed; a wrongly
//! proved one retypes a correct `int`.
//!
//! ISA-agnostic ([ADR 0009]): the analysis sees register-space storage
//! partitions and p-code semantics only.
//!
//! [ADR 0009]: ../../../../../../../docs/adr/0009-isa-agnostic-semantic-rules.md

use super::*;
use fission_midend_core::ir::{NirScalarSsa, SsaOpSite, SsaUseSite, SsaValueId};
use std::collections::BTreeMap;

/// Bit position at which a 64-bit register's upper half starts.
const UPPER_HALF_START_BIT: u32 = 32;

/// Bound on SSA values and uses visited for one read. Exhausting it answers
/// "not consumed": no proof, no widening.
const VISIT_BUDGET: usize = 8192;

/// What one tainted operand does to the taint.
enum Transfer {
    /// The tainted bits cannot influence the result.
    Dropped,
    /// The op reads the tainted bits.
    Consumed,
    /// Bits `>=` the position of the output depend on the tainted bits.
    Carried(u32),
}

fn constant_input(op: &PcodeOp, index: usize) -> Option<u64> {
    let vn = op.inputs.get(index)?;
    vn.is_constant.then_some(vn.constant_val as u64)
}

fn transfer(op: &PcodeOp, input_index: usize, position: u32) -> Transfer {
    use PcodeOpcode as Op;
    let out_bits = op
        .output
        .as_ref()
        .map_or(0, |out| out.size.saturating_mul(8));
    match op.opcode {
        Op::Copy | Op::Cast | Op::IntZExt | Op::IntSExt => Transfer::Carried(position),
        Op::IntAdd
        | Op::IntSub
        | Op::IntMult
        | Op::IntXor
        | Op::IntOr
        | Op::Int2Comp
        | Op::IntNegate => Transfer::Carried(position),
        Op::IntAnd => {
            let other = 1usize.saturating_sub(input_index);
            match constant_input(op, other) {
                Some(mask) => {
                    let width = op
                        .inputs
                        .get(other)
                        .map_or(64, |vn| vn.size.saturating_mul(8));
                    let mask = if width >= 64 {
                        mask
                    } else {
                        mask & ((1u64 << width) - 1)
                    };
                    if position >= 64 || (mask >> position) == 0 {
                        Transfer::Dropped
                    } else {
                        Transfer::Carried(position)
                    }
                }
                None => Transfer::Carried(position),
            }
        }
        Op::IntLeft => {
            if input_index != 0 {
                return Transfer::Consumed;
            }
            match constant_input(op, 1) {
                Some(amount) if amount < u64::from(out_bits) => {
                    Transfer::Carried(position.saturating_add(amount as u32))
                }
                Some(_) => Transfer::Dropped,
                None => Transfer::Carried(position),
            }
        }
        Op::SubPiece => {
            if input_index != 0 {
                return Transfer::Consumed;
            }
            let Some(skipped_bytes) = constant_input(op, 1) else {
                return Transfer::Consumed;
            };
            let skipped_bits = skipped_bytes.saturating_mul(8).min(u64::from(u32::MAX)) as u32;
            let out_position = position.saturating_sub(skipped_bits);
            if out_position >= out_bits {
                Transfer::Dropped
            } else {
                Transfer::Carried(out_position)
            }
        }
        Op::Piece => {
            // `PIECE(high, low)`: the low operand occupies the low bytes.
            let low_bits = op.inputs.get(1).map_or(0, |vn| vn.size.saturating_mul(8));
            match input_index {
                0 => Transfer::Carried(position.saturating_add(low_bits)),
                1 => Transfer::Carried(position),
                _ => Transfer::Consumed,
            }
        }
        // `STORE(space, address, value)`. The stored value is not a use of
        // its bits: a full-width spill of an `int` argument (`mov [rsp],
        // rdi`) writes the undefined upper half and the reload reads only the
        // low half back. Following the value through the slot would need the
        // memory SSA; until then a stored value is no evidence. The address
        // is a pointer and is read in full.
        Op::Store if input_index == 2 => Transfer::Dropped,
        _ => Transfer::Consumed,
    }
}

/// Reverse def-use over the scalar SSA: where each value is read, and which
/// phi outputs it feeds. Built once per function and shared by every query.
#[derive(Debug, Default)]
pub(crate) struct SsaUseIndex {
    uses: BTreeMap<SsaValueId, Vec<(SsaUseSite, u32)>>,
    phi_outputs: BTreeMap<SsaValueId, Vec<SsaValueId>>,
}

impl SsaUseIndex {
    pub(in crate::midend::builder) fn build(ssa: &NirScalarSsa) -> Self {
        let mut index = Self::default();
        for (use_site, pieces) in &ssa.operation_inputs {
            for piece in pieces {
                index
                    .uses
                    .entry(piece.value)
                    .or_default()
                    .push((*use_site, piece.byte_offset));
            }
        }
        for phi in ssa.phis.values().flatten() {
            for operand in &phi.operands {
                index
                    .phi_outputs
                    .entry(operand.value)
                    .or_default()
                    .push(phi.output);
            }
        }
        index
    }
}

/// Whether bits `>= 32` of the register read `vn`, performed by the op at
/// `site`, are consumed.
///
/// `false` is "not proved": the read cannot be located at `site`, the value
/// only reaches implicit uses, or the search budget ran out.
pub(in crate::midend::builder) fn upper_half_of_read_is_consumed(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    index: &SsaUseIndex,
    site: LoweringSite,
    vn: &Varnode,
) -> bool {
    let Some(op) = pcode
        .blocks
        .get(site.block_idx)
        .and_then(|block| block.ops.get(site.op_idx))
    else {
        return false;
    };
    let (Ok(block), Ok(op_idx)) = (u32::try_from(site.block_idx), u32::try_from(site.op_idx))
    else {
        return false;
    };
    let reads_vn = |candidate: &Varnode| {
        !candidate.is_constant
            && candidate.space_id == vn.space_id
            && candidate.offset == vn.offset
            && candidate.size == vn.size
    };
    let mut pending: Vec<(SsaUseSite, u32)> = Vec::new();
    for (input, candidate) in op.inputs.iter().enumerate() {
        if reads_vn(candidate)
            && let Ok(input) = u32::try_from(input)
        {
            pending.push((
                SsaUseSite {
                    block,
                    op: op_idx,
                    input,
                },
                UPPER_HALF_START_BIT,
            ));
        }
    }
    if pending.is_empty() {
        return false;
    }

    // Lowest taint position already explored per value; a lower position
    // taints a superset, so only a strictly lower one is revisited.
    let mut explored: BTreeMap<SsaValueId, u32> = BTreeMap::new();
    let mut visited = 0usize;
    while let Some((use_site, position)) = pending.pop() {
        visited += 1;
        if visited > VISIT_BUDGET {
            return false;
        }
        let Some(user) = pcode
            .blocks
            .get(use_site.block as usize)
            .and_then(|block| block.ops.get(use_site.op as usize))
        else {
            continue;
        };
        let input_index = use_site.input as usize;
        let Some(input) = user.inputs.get(input_index) else {
            continue;
        };
        if position >= input.size.saturating_mul(8) {
            continue;
        }
        let out_position = match transfer(user, input_index, position) {
            Transfer::Dropped => continue,
            Transfer::Consumed => return true,
            Transfer::Carried(out_position) => out_position,
        };
        let Some(output) = &user.output else {
            continue;
        };
        if out_position >= output.size.saturating_mul(8) {
            continue;
        }
        let Some(pieces) = ssa.operation_outputs.get(&SsaOpSite {
            block: use_site.block,
            op: use_site.op,
        }) else {
            continue;
        };
        let mut values: Vec<(SsaValueId, u32)> = Vec::new();
        for piece in pieces {
            let Some(value) = ssa.value(piece.value) else {
                continue;
            };
            let piece_start = piece.byte_offset.saturating_mul(8);
            let piece_end = piece_start.saturating_add(value.storage.size.saturating_mul(8));
            if out_position < piece_end {
                values.push((piece.value, out_position.saturating_sub(piece_start)));
            }
        }
        while let Some((value, value_position)) = values.pop() {
            visited += 1;
            if visited > VISIT_BUDGET {
                return false;
            }
            if explored
                .get(&value)
                .is_some_and(|&seen| seen <= value_position)
            {
                continue;
            }
            explored.insert(value, value_position);
            for &(next_site, piece_offset) in index.uses.get(&value).into_iter().flatten() {
                pending.push((
                    next_site,
                    piece_offset
                        .saturating_mul(8)
                        .saturating_add(value_position),
                ));
            }
            for &phi_output in index.phi_outputs.get(&value).into_iter().flatten() {
                values.push((phi_output, value_position));
            }
        }
    }
    false
}
