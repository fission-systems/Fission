//! Hole-preserving live covers, call crossings and sub-register identity
//! transfers over the scalar SSA (research prototype, #1448).
//!
//! # What this is
//!
//! Three read-only facts the issue asks for, computed next to the existing
//! out-of-SSA machinery rather than inside it. It **changes no congruence
//! class and no emission decision**: no pass calls it. See "Status".
//!
//! Per-value live covers are not recomputed here; they come from the same
//! function the out-of-SSA facts use (`scalar_ssa_value_covers`), so there is
//! one definition of liveness. What this module adds is what is done with
//! them.
//!
//! * **Exact group covers.** The existing congruence classes keep one
//!   interval per block: the hull of their members' intervals. A class whose
//!   members are live at the top and at the bottom of a block therefore also
//!   covers the dead stretch between them, and anything living there looks
//!   like an interference. [`SsaLiveRanges::exact_group_cover`] keeps the
//!   union as it is, holes included, and [`covers_interfere`] is exact on it:
//!   two classes interfere iff some member of each is live at one position.
//! * **Barrier crossings.** [`SsaLiveRanges::crossed_barriers`] lists the
//!   calls and user ops inside a value's live range: defined before, still
//!   needed after. A value used only *by* the call, or defined by it, does
//!   not cross it.
//! * **Identity transfers.** [`IdentityTransfer`] pairs an output piece with
//!   the input piece it is a byte-for-byte copy of, for `COPY`, `CAST`,
//!   `INT_ZEXT`, `INT_SEXT` and `SUBPIECE`, whatever the piece counts on the
//!   two sides. Which physical bytes of a wider value are its low-order ones
//!   depends on byte order, so that is an input.
//!
//! # Positions
//!
//! As in the existing covers: within a block, operation `k` reads at `2k + 1`
//! and its outputs begin at `2k + 2`; phis and inputs begin at 0.
//!
//! # Status
//!
//! One consumer: SSA emission admission asks [`values_crossing_barriers`]
//! whether a call-clobbered register is live across a call, because the
//! scalar SSA does not model a call's clobbers. Everything else here is
//! analysis-only, with **no decompiler-quality claim**: nothing was measured
//! on a corpus row. The tests check the facts: liveness against a
//! brute-force path search, identity transfers and barrier-free values
//! against the concrete interpreter, and the existing hull covers and guard
//! crossings against the exact ones.

use fission_midend_core::ir::{
    NirScalarSsa, SsaCoverBlock, SsaHighVariableId, SsaOpSite, SsaUseSite, SsaValueId,
};
use fission_pcode_ir::pcode::optimizer::passes::ByteOrder;
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, UseropClass, clobbers_call_registers};
use std::collections::{BTreeSet, HashMap};

use super::scalar_ssa::{scalar_ssa_value_covers, scalar_ssa_value_covers_of};
use super::ssa_value_numbering::SsaAvailability;

#[cfg(test)]
mod tests;

/// An output piece that is a byte-for-byte copy of an input piece.
///
/// Immediately after the operation at `site` executes, the storage of
/// `output` holds the bytes the storage of `input` held immediately before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IdentityTransfer {
    pub site: SsaOpSite,
    pub output: SsaValueId,
    pub input: SsaValueId,
}

/// Position at which operation `op` reads its inputs.
pub(crate) fn read_position(op: u32) -> u32 {
    op.saturating_mul(2).saturating_add(1)
}

/// Position at which the outputs of operation `op` begin.
pub(crate) fn definition_position(op: u32) -> u32 {
    op.saturating_mul(2).saturating_add(2)
}

/// Do two covers share a position? Exact for covers normalised by
/// [`normalise_cover`]; correct, if slower to scan, for any cover.
pub(crate) fn covers_interfere(left: &[SsaCoverBlock], right: &[SsaCoverBlock]) -> bool {
    left.iter().any(|a| {
        right
            .iter()
            .any(|b| a.block == b.block && a.start < b.end_exclusive && b.start < a.end_exclusive)
    })
}

/// Sort a set of intervals and merge the ones that overlap or touch. Unlike
/// the per-class hull, intervals separated by a gap stay separate.
pub(crate) fn normalise_cover(mut cover: Vec<SsaCoverBlock>) -> Vec<SsaCoverBlock> {
    cover.retain(|interval| interval.start < interval.end_exclusive);
    cover.sort_unstable();
    let mut merged: Vec<SsaCoverBlock> = Vec::with_capacity(cover.len());
    for interval in cover {
        match merged.last_mut() {
            Some(last) if last.block == interval.block && interval.start <= last.end_exclusive => {
                last.end_exclusive = last.end_exclusive.max(interval.end_exclusive);
            }
            _ => merged.push(interval),
        }
    }
    merged
}

/// Published result of one run.
#[derive(Debug, Clone)]
pub(crate) struct SsaLiveRanges {
    /// Dense by `SsaValueId`: one interval per block the value is live in.
    value_covers: Vec<Vec<SsaCoverBlock>>,
    /// Dense by `SsaHighVariableId`: the union of the members' covers.
    group_covers: Vec<Vec<SsaCoverBlock>>,
    /// Dense by `SsaValueId`: barrier sites inside the live range, ascending.
    crossings: Vec<Vec<SsaOpSite>>,
    transfers: Vec<IdentityTransfer>,
}

impl SsaLiveRanges {
    /// The live cover of `value`.
    pub(crate) fn value_cover(&self, value: SsaValueId) -> &[SsaCoverBlock] {
        self.value_covers
            .get(value.0 as usize)
            .map_or(&[], Vec::as_slice)
    }

    /// The union of the live covers of a congruence class's members, with
    /// the gaps between them kept.
    pub(crate) fn exact_group_cover(&self, class: SsaHighVariableId) -> &[SsaCoverBlock] {
        self.group_covers
            .get(class.0 as usize)
            .map_or(&[], Vec::as_slice)
    }

    /// Is some member of `left` live at a position where some member of
    /// `right` is?
    pub(crate) fn groups_interfere(
        &self,
        left: SsaHighVariableId,
        right: SsaHighVariableId,
    ) -> bool {
        covers_interfere(self.exact_group_cover(left), self.exact_group_cover(right))
    }

    /// Are `left` and `right` live at a common position?
    pub(crate) fn values_interfere(&self, left: SsaValueId, right: SsaValueId) -> bool {
        covers_interfere(self.value_cover(left), self.value_cover(right))
    }

    /// The calls and user ops `value` is live across, in program order.
    pub(crate) fn crossed_barriers(&self, value: SsaValueId) -> &[SsaOpSite] {
        self.crossings
            .get(value.0 as usize)
            .map_or(&[], Vec::as_slice)
    }

    /// Byte-identical piece transfers, in program order.
    pub(crate) fn identity_transfers(&self) -> &[IdentityTransfer] {
        &self.transfers
    }
}

/// Would the existing per-class hull covers report an interference between
/// two congruence classes? The same test `build_out_of_ssa_facts` applies.
pub(crate) fn hull_groups_interfere(
    ssa: &NirScalarSsa,
    left: SsaHighVariableId,
    right: SsaHighVariableId,
) -> bool {
    match (
        ssa.high_variables.get(left.0 as usize),
        ssa.high_variables.get(right.0 as usize),
    ) {
        (Some(a), Some(b)) => covers_interfere(&a.cover, &b.cover),
        _ => false,
    }
}

/// Compute live-range facts for `ssa`, the scalar SSA of `pcode`, over the
/// CFG the SSA was built on.
///
/// Exact group covers, barrier crossings and identity transfers over `ssa`.
pub(crate) fn compute_ssa_live_ranges(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    byte_order: ByteOrder,
) -> Option<SsaLiveRanges> {
    let value_covers = scalar_ssa_value_covers(pcode, ssa, successors, predecessors);

    let group_covers = ssa
        .high_variables
        .iter()
        .map(|class| {
            normalise_cover(
                class
                    .members
                    .iter()
                    .flat_map(|member| value_covers[member.0 as usize].iter().copied())
                    .collect(),
            )
        })
        .collect();

    let barriers = barrier_sites(pcode, SsaAvailability::is_barrier);
    let crossings = value_covers
        .iter()
        .map(|cover| cover_crossings(cover, &barriers))
        .collect();

    let mut transfers = Vec::new();
    for (block_index, block) in pcode.blocks.iter().enumerate() {
        for (op_index, op) in block.ops.iter().enumerate() {
            let site = SsaOpSite {
                block: block_index as u32,
                op: op_index as u32,
            };
            identity_transfers_of(ssa, site, op, byte_order, &mut transfers);
        }
    }

    Some(SsaLiveRanges {
        value_covers,
        group_covers,
        crossings,
        transfers,
    })
}

/// The operations of each block that `is_barrier` picks, in program order.
fn barrier_sites(pcode: &PcodeFunction, is_barrier: impl Fn(&PcodeOp) -> bool) -> Vec<Vec<u32>> {
    pcode
        .blocks
        .iter()
        .map(|block| {
            block
                .ops
                .iter()
                .enumerate()
                .filter(|(_, op)| is_barrier(op))
                .map(|(index, _)| index as u32)
                .collect()
        })
        .collect()
}

/// The barriers inside `cover`, ascending: the value was defined before the
/// barrier reads and is still needed after it has run. A value used only
/// *by* the barrier, or defined by it, does not cross it.
fn cover_crossings(cover: &[SsaCoverBlock], barriers: &[Vec<u32>]) -> Vec<SsaOpSite> {
    let mut crossed = Vec::new();
    for interval in cover {
        for &op in barriers.get(interval.block as usize).into_iter().flatten() {
            if interval.start <= read_position(op)
                && interval.end_exclusive > definition_position(op)
            {
                crossed.push(SsaOpSite {
                    block: interval.block,
                    op,
                });
            }
        }
    }
    crossed.sort_unstable();
    crossed.dedup();
    crossed
}

/// The members of `values` that are live across a call or a user op that may
/// clobber registers (one `userop_classes` does not class), by the same covers
/// and the same crossing test as [`SsaLiveRanges::crossed_barriers`], computed
/// for these values only. A phi operand is a use only when
/// `phi_is_read(phi output)`: heritage places phis by dominance frontier, not
/// by use, and an operand of a phi nobody reads is not read after a call.
pub fn values_crossing_barriers(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    values: &BTreeSet<SsaValueId>,
    phi_is_read: &dyn Fn(SsaValueId) -> bool,
    userop_classes: &HashMap<u32, UseropClass>,
) -> BTreeSet<SsaValueId> {
    let barriers = barrier_sites(pcode, |op| clobbers_call_registers(op, userop_classes));
    if barriers.iter().all(Vec::is_empty) {
        return BTreeSet::new();
    }
    scalar_ssa_value_covers_of(pcode, ssa, successors, predecessors, values, phi_is_read)
        .into_iter()
        .filter(|(_, cover)| !cover_crossings(cover, &barriers).is_empty())
        .map(|(value, _)| value)
        .collect()
}

/// For the operations that move bytes unchanged: the input offset the byte
/// at output offset 0 corresponds to (negative when the output is wider at
/// the low-offset end). `None` for everything else.
///
/// No window is needed on top of this. An output piece is only paired with
/// an input piece of the same size at the corresponding offset, and input
/// pieces lie inside the input, so a piece outside the copied bytes finds no
/// partner.
fn identity_shift(op: &PcodeOp, byte_order: ByteOrder) -> Option<i64> {
    let output = op.output.as_ref()?;
    let input = op.inputs.first()?;
    if input.is_constant {
        return None;
    }
    let (out_size, in_size) = (output.size, input.size);
    match op.opcode {
        PcodeOpcode::Copy | PcodeOpcode::Cast if op.inputs.len() == 1 && out_size == in_size => {
            Some(0)
        }
        // The input is the low-order part of the output: its first bytes on
        // a little-endian machine, its last on a big-endian one.
        PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            if op.inputs.len() == 1 && in_size < out_size =>
        {
            Some(match byte_order {
                ByteOrder::Little => 0,
                ByteOrder::Big => -i64::from(out_size - in_size),
            })
        }
        // The output is `out_size` bytes of the input, starting `dropped`
        // bytes above its least significant one.
        PcodeOpcode::SubPiece if op.inputs.len() == 2 && op.inputs[1].is_constant => {
            let dropped = u32::try_from(op.inputs[1].constant_val).ok()?;
            if dropped.checked_add(out_size)? > in_size {
                return None;
            }
            Some(match byte_order {
                ByteOrder::Little => i64::from(dropped),
                ByteOrder::Big => i64::from(in_size - dropped - out_size),
            })
        }
        _ => None,
    }
}

fn identity_transfers_of(
    ssa: &NirScalarSsa,
    site: SsaOpSite,
    op: &PcodeOp,
    byte_order: ByteOrder,
    transfers: &mut Vec<IdentityTransfer>,
) {
    let Some(shift) = identity_shift(op, byte_order) else {
        return;
    };
    let (Some(outputs), Some(inputs)) = (
        ssa.operation_outputs.get(&site),
        ssa.operation_inputs.get(&SsaUseSite {
            block: site.block,
            op: site.op,
            input: 0,
        }),
    ) else {
        return;
    };
    for output in outputs {
        let size = ssa.values[output.value.0 as usize].storage.size;
        let wanted = i64::from(output.byte_offset) + shift;
        let source = inputs.iter().find(|input| {
            i64::from(input.byte_offset) == wanted
                && ssa.values[input.value.0 as usize].storage.size == size
        });
        if let Some(input) = source {
            transfers.push(IdentityTransfer {
                site,
                output: output.value,
                input: input.value,
            });
        }
    }
}
