//! Shared call-clobber detection and ABI argument filtering for `builder_v2`.
//!
//! Used identically by liveness seeding and op lowering so the two stages
//! agree on every call's effective arguments across all ISAs (ADR 0009).

use std::collections::{BTreeMap, BTreeSet};

use fission_cspec::RegisterNamer;
use fission_midend_core::ir::{
    MlilPreviewOptions, NirScalarSsa, PreviewTypeContext, SsaAccessPiece, SsaCallKind,
    SsaCallSiteEffect, SsaValueDefinition, SsaValueId,
};

use super::lower_op::value_is_written;

/// One effective argument selected for a call, supervisor call, or tail call.
#[derive(Debug, Clone, Copy)]
pub(super) enum EffectiveCallArg<'a> {
    Pieces(&'a [SsaAccessPiece]),
    Unrecovered(u32),
}

/// Returns `true` when `root` is a call clobber output or a phi merging any
/// call clobber output (and therefore holds no defined caller value).
pub(super) fn is_call_clobber_value(ssa: &NirScalarSsa, root: SsaValueId) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        let Some(value) = ssa.value(id) else {
            continue;
        };
        match value.definition {
            SsaValueDefinition::Operation(def_site) => {
                if ssa.call_effects.get(&def_site).is_some_and(|e| {
                    e.clobber_outputs.contains(&id)
                        || e.return_outputs
                            .iter()
                            .skip(1)
                            .any(|pieces| pieces.iter().any(|p| p.value == id))
                }) {
                    return true;
                }
            }
            SsaValueDefinition::Input => {}
            SsaValueDefinition::Phi { block } => {
                if let Some(phis) = ssa.phis.get(&block)
                    && let Some(phi) = phis.iter().find(|p| p.output == id)
                {
                    for operand in &phi.operands {
                        stack.push(operand.value);
                    }
                }
            }
        }
    }
    false
}

fn pieces_byte_range(ssa: &NirScalarSsa, pieces: &[SsaAccessPiece]) -> Option<(u64, u32)> {
    let mut min_off: Option<u64> = None;
    let mut max_end: u64 = 0;
    for piece in pieces {
        let storage = ssa.value(piece.value)?.storage;
        min_off = Some(min_off.map_or(storage.offset, |prev| prev.min(storage.offset)));
        max_end = max_end.max(storage.offset.saturating_add(u64::from(storage.size)));
    }
    let start = min_off?;
    let width = u32::try_from(max_end.saturating_sub(start))
        .unwrap_or(1)
        .max(1);
    Some((start, width))
}

fn pieces_are_clobbered(ssa: &NirScalarSsa, pieces: &[SsaAccessPiece]) -> bool {
    pieces.iter().any(|p| is_call_clobber_value(ssa, p.value))
}

fn match_slot_offset(base_off: u64, slot_offsets: &[u64]) -> Option<usize> {
    if let Some(idx) = slot_offsets.iter().position(|&off| off == base_off) {
        return Some(idx);
    }
    None
}

fn match_slot_overlapping(
    base_off: u64,
    width: u32,
    slot_offsets: &[u64],
    options: &MlilPreviewOptions,
) -> Option<usize> {
    if let Some(idx) = match_slot_offset(base_off, slot_offsets) {
        return Some(idx);
    }
    let ptr_w = u64::from(options.pointer_size.max(1));
    let end = base_off.saturating_add(u64::from(width.max(1)));
    slot_offsets.iter().position(|&slot_off| {
        let slot_end = slot_off.saturating_add(ptr_w);
        base_off < slot_end && slot_off < end
    })
}

fn filter_supervisor_args<'a>(
    ssa: &'a NirScalarSsa,
    effect: &'a SsaCallSiteEffect,
    userop: &str,
    register_namer: &RegisterNamer,
) -> Vec<EffectiveCallArg<'a>> {
    let sup_offsets: Vec<u64> = register_namer
        .supervisor_call_argument_registers(userop)
        .into_iter()
        .map(|vn| vn.offset)
        .collect();
    if sup_offsets.is_empty() {
        return Vec::new();
    }
    let mut by_slot: BTreeMap<usize, (&'a [SsaAccessPiece], u32)> = BTreeMap::new();
    for pieces in &effect.argument_inputs {
        let Some((base_off, width)) = pieces_byte_range(ssa, pieces) else {
            continue;
        };
        if let Some(slot_idx) = match_slot_offset(base_off, &sup_offsets) {
            by_slot
                .entry(slot_idx)
                .or_insert((pieces.as_slice(), width));
        }
    }
    let mut out = Vec::new();
    let Some(&(slot0_pieces, slot0_width)) = by_slot.get(&0) else {
        return out;
    };
    if pieces_are_clobbered(ssa, slot0_pieces) {
        out.push(EffectiveCallArg::Unrecovered(slot0_width));
    } else {
        out.push(EffectiveCallArg::Pieces(slot0_pieces));
    }
    let mut next_expected = 1usize;
    for (&slot_idx, &(pieces, _)) in by_slot.range(1..) {
        if slot_idx != next_expected || pieces_are_clobbered(ssa, pieces) {
            break;
        }
        out.push(EffectiveCallArg::Pieces(pieces));
        next_expected += 1;
    }
    out
}

fn trim_written_float_pieces<'a>(
    ssa: &NirScalarSsa,
    pieces: &'a [SsaAccessPiece],
    is_big_endian: bool,
) -> &'a [SsaAccessPiece] {
    if pieces.iter().all(|p| value_is_written(ssa, p.value)) {
        return pieces;
    }
    if is_big_endian {
        let start = pieces
            .iter()
            .rposition(|p| !value_is_written(ssa, p.value))
            .map_or(0, |idx| idx + 1);
        &pieces[start..]
    } else {
        let len = pieces
            .iter()
            .take_while(|p| value_is_written(ssa, p.value))
            .count();
        &pieces[..len]
    }
}

fn filter_abi_args<'a>(
    ssa: &'a NirScalarSsa,
    effect: &'a SsaCallSiteEffect,
    resolved_target: Option<&str>,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    register_namer: &RegisterNamer,
) -> Vec<EffectiveCallArg<'a>> {
    let target_name = resolved_target.or(effect.target.as_deref());
    let proto_summary =
        target_name.and_then(|name| type_context?.call_prototype_summaries.get(name));
    let locked = proto_summary.and_then(|p| p.locked_exact_arity);
    let proven_min = proto_summary.map_or(0, |p| {
        p.proven_min_arity
            .unwrap_or(0)
            .max(p.variadic_fixed_arity.unwrap_or(0))
    });
    let int_param_offsets: &[u64] =
        if let Some(proto) = proto_summary.filter(|p| !p.param_register_offsets.is_empty()) {
            &proto.param_register_offsets
        } else {
            options
                .cspec_param_offsets
                .as_deref()
                .unwrap_or(&register_namer.int_param_offsets)
        };
    let float_param_offsets: &[u64] = options.cspec_float_param_offsets.as_deref().unwrap_or(&[]);

    let mut int_slots: BTreeMap<usize, (&'a [SsaAccessPiece], u32)> = BTreeMap::new();
    let mut float_slots: BTreeMap<usize, (&'a [SsaAccessPiece], u32)> = BTreeMap::new();
    for pieces in &effect.argument_inputs {
        let Some((base_off, width)) = pieces_byte_range(ssa, pieces) else {
            continue;
        };
        if let Some(idx) = match_slot_overlapping(base_off, width, int_param_offsets, options)
            && !int_slots.contains_key(&idx)
        {
            int_slots.insert(idx, (pieces.as_slice(), width));
        } else if let Some(idx) =
            match_slot_overlapping(base_off, width, float_param_offsets, options)
            && !float_slots.contains_key(&idx)
        {
            float_slots.insert(idx, (pieces.as_slice(), width));
        }
    }

    let mut out = Vec::new();
    let mut next_int = 0usize;
    let mut int_stopped = false;
    for (slot_idx, (pieces, width)) in int_slots {
        if locked.is_some_and(|n| slot_idx >= n) {
            break;
        }
        let forced = locked.is_some_and(|n| slot_idx < n) || slot_idx < proven_min;
        let clobbered = pieces_are_clobbered(ssa, pieces);
        if forced {
            if clobbered {
                out.push(EffectiveCallArg::Unrecovered(width));
            } else {
                out.push(EffectiveCallArg::Pieces(pieces));
            }
            next_int = next_int.max(slot_idx + 1);
        } else if int_stopped || slot_idx != next_int || clobbered {
            int_stopped = true;
        } else {
            out.push(EffectiveCallArg::Pieces(pieces));
            next_int = slot_idx + 1;
        }
    }

    let max_written_float = float_slots
        .iter()
        .filter(|(_, (pieces, _))| {
            !pieces_are_clobbered(ssa, pieces)
                && !trim_written_float_pieces(ssa, pieces, options.is_big_endian).is_empty()
        })
        .map(|(&idx, _)| idx)
        .max();
    if let Some(max_fslot) = max_written_float {
        let mut next_float = 0usize;
        for (fslot_idx, (pieces, _)) in float_slots {
            if fslot_idx > max_fslot
                || (options.cspec_float_shares_int_slots && locked.is_some_and(|n| fslot_idx >= n))
            {
                break;
            }
            if fslot_idx != next_float || pieces_are_clobbered(ssa, pieces) {
                break;
            }
            let trimmed = trim_written_float_pieces(ssa, pieces, options.is_big_endian);
            let chosen = if trimmed.is_empty() { pieces } else { trimmed };
            out.push(EffectiveCallArg::Pieces(chosen));
            next_float = fslot_idx + 1;
        }
    }

    out
}

/// Filter `effect.argument_inputs` to exclude stale call-clobbered values and
/// unobserved ABI gaps past any forced prototype arity prefix.
pub(super) fn effective_call_args<'a>(
    ssa: &'a NirScalarSsa,
    effect: &'a SsaCallSiteEffect,
    resolved_target: Option<&str>,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    register_namer: &RegisterNamer,
) -> Vec<EffectiveCallArg<'a>> {
    match &effect.kind {
        SsaCallKind::Supervisor { userop } => {
            filter_supervisor_args(ssa, effect, userop, register_namer)
        }
        SsaCallKind::Direct | SsaCallKind::Indirect => filter_abi_args(
            ssa,
            effect,
            resolved_target,
            options,
            type_context,
            register_namer,
        ),
        SsaCallKind::UnknownUserop { .. } => Vec::new(),
    }
}
