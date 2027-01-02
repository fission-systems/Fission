//! Shared call-clobber detection and ABI argument filtering for `builder_v2`.
//!
//! Used identically by liveness seeding and op lowering so the two stages
//! agree on every call's effective arguments across all ISAs (ADR 0009).

use std::collections::{BTreeMap, BTreeSet};

use fission_cspec::RegisterNamer;
use fission_midend_core::ir::{
    MlilPreviewOptions, NirScalarSsa, PreviewTypeContext, SsaAccessPiece, SsaCallKind,
    SsaCallSiteEffect, SsaOpSite, SsaValueDefinition, SsaValueId,
};
use fission_pcode_ir::{PcodeFunction, PcodeOpcode};

use super::returns::{float_return_offset, value_is_written};
use super::storage::{is_float_producing_op, register_width_at};

/// Map from each non-void call site to its chosen (and optionally trimmed)
/// `return_outputs` pieces.
pub(super) type SelectedCallReturns = BTreeMap<SsaOpSite, Vec<SsaAccessPiece>>;

fn is_value_consumed_in_body(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    root: SsaValueId,
    consumers: &BTreeMap<SsaValueId, Vec<SsaOpSite>>,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        if let Some(sites) = consumers.get(&id) {
            for &site in sites {
                let Some(op) = pcode
                    .blocks
                    .get(site.block as usize)
                    .and_then(|b| b.ops.get(site.op as usize))
                else {
                    continue;
                };
                if matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast)
                    && let Some(outs) = ssa.operation_outputs.get(&site)
                {
                    for p in outs {
                        stack.push(p.value);
                    }
                    continue;
                }
                return true;
            }
        }
        for phis in ssa.phis.values() {
            for phi in phis {
                if phi.operands.iter().any(|op| op.value == id) {
                    stack.push(phi.output);
                }
            }
        }
    }
    false
}

fn is_value_consumed_by_float_op(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    root: SsaValueId,
    consumers: &BTreeMap<SsaValueId, Vec<SsaOpSite>>,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        if let Some(sites) = consumers.get(&id) {
            for &site in sites {
                let Some(op) = pcode
                    .blocks
                    .get(site.block as usize)
                    .and_then(|b| b.ops.get(site.op as usize))
                else {
                    continue;
                };
                if is_float_producing_op(op.opcode)
                    || matches!(
                        op.opcode,
                        PcodeOpcode::FloatEqual
                            | PcodeOpcode::FloatNotEqual
                            | PcodeOpcode::FloatLess
                            | PcodeOpcode::FloatLessEqual
                            | PcodeOpcode::FloatTrunc
                            | PcodeOpcode::FloatNan
                    )
                {
                    return true;
                }
                if matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast)
                    && let Some(outs) = ssa.operation_outputs.get(&site)
                {
                    for p in outs {
                        stack.push(p.value);
                    }
                }
            }
        }
        for phis in ssa.phis.values() {
            for phi in phis {
                if phi.operands.iter().any(|op| op.value == id) {
                    stack.push(phi.output);
                }
            }
        }
    }
    false
}

fn trim_float_return_pieces(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    pieces: &[SsaAccessPiece],
    is_big_endian: bool,
    consumers: &BTreeMap<SsaValueId, Vec<SsaOpSite>>,
) -> Vec<SsaAccessPiece> {
    let mut sorted: Vec<(u64, SsaAccessPiece)> = pieces
        .iter()
        .copied()
        .filter_map(|p| Some((ssa.value(p.value)?.storage.offset, p)))
        .collect();
    if sorted.is_empty() {
        return pieces.to_vec();
    }
    sorted.sort_by_key(|&(off, _)| off);
    let total_bytes: u32 = sorted
        .iter()
        .filter_map(|(_, p)| Some(ssa.value(p.value)?.storage.size))
        .sum();
    let ordered: Vec<SsaAccessPiece> = if is_big_endian {
        sorted.into_iter().rev().map(|(_, p)| p).collect()
    } else {
        sorted.into_iter().map(|(_, p)| p).collect()
    };
    let mut last_float_idx = None;
    let mut last_used_idx = None;
    for (idx, p) in ordered.iter().enumerate() {
        if is_value_consumed_by_float_op(pcode, ssa, p.value, consumers) {
            last_float_idx = Some(idx);
        }
        if is_value_consumed_in_body(pcode, ssa, p.value, consumers) {
            last_used_idx = Some(idx);
        }
    }
    if last_float_idx.is_none() && total_bytes <= 8 {
        return if is_big_endian {
            ordered.into_iter().rev().collect()
        } else {
            ordered
        };
    }
    let keep_until = last_float_idx.or(last_used_idx);
    let mut trimmed = if let Some(last) = keep_until {
        let mut out = Vec::new();
        let mut bytes = 0u32;
        for &p in &ordered[..=last] {
            let sz = ssa.value(p.value).map_or(0, |v| v.storage.size);
            if bytes + sz > 8 && last_float_idx.is_some() {
                break;
            }
            out.push(p);
            bytes = bytes.saturating_add(sz);
        }
        out
    } else {
        let mut out = Vec::new();
        let mut bytes = 0u32;
        for &p in &ordered {
            let sz = ssa.value(p.value).map_or(0, |v| v.storage.size);
            if bytes + sz > 8 {
                break;
            }
            out.push(p);
            bytes = bytes.saturating_add(sz);
        }
        out
    };
    if is_big_endian {
        trimmed.reverse();
    }
    if trimmed.is_empty() {
        pieces.to_vec()
    } else {
        trimmed
    }
}

/// Choose the active `return_outputs` slot (and width-trimmed pieces for wide
/// vector/FP return registers) for every non-void call site.
pub(super) fn select_call_return_slots(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
) -> SelectedCallReturns {
    let mut consumers: BTreeMap<SsaValueId, Vec<SsaOpSite>> = BTreeMap::new();
    for (&use_site, pieces) in &ssa.operation_inputs {
        let op_site = SsaOpSite {
            block: use_site.block,
            op: use_site.op,
        };
        for p in pieces {
            consumers.entry(p.value).or_default().push(op_site);
        }
    }
    let float_ret_off = float_return_offset(options, register_namer);
    let mut selected = BTreeMap::new();
    for (&site, effect) in &ssa.call_effects {
        if effect.return_outputs.is_empty() {
            continue;
        }
        let primary_used = effect.return_outputs[0]
            .iter()
            .any(|p| is_value_consumed_in_body(pcode, ssa, p.value, &consumers));
        let chosen_float_idx = if !primary_used && let Some(foff) = float_ret_off {
            let fend = foff.saturating_add(u64::from(register_width_at(foff, options)));
            effect
                .return_outputs
                .iter()
                .enumerate()
                .skip(1)
                .find(|(_, pieces)| {
                    let in_float_reg = pieces.iter().any(|p| {
                        ssa.value(p.value)
                            .is_some_and(|v| v.storage.offset >= foff && v.storage.offset < fend)
                    });
                    in_float_reg
                        && pieces
                            .iter()
                            .any(|p| is_value_consumed_in_body(pcode, ssa, p.value, &consumers))
                })
                .map(|(idx, _)| idx)
        } else {
            None
        };
        if let Some(fidx) = chosen_float_idx {
            let trimmed = trim_float_return_pieces(
                pcode,
                ssa,
                &effect.return_outputs[fidx],
                options.is_big_endian,
                &consumers,
            );
            selected.insert(site, trimmed);
        } else {
            selected.insert(site, effect.return_outputs[0].clone());
        }
    }
    selected
}

/// One effective argument selected for a call, supervisor call, or tail call.
#[derive(Debug, Clone, Copy)]
pub(super) enum EffectiveCallArg<'a> {
    Pieces(&'a [SsaAccessPiece]),
    Unrecovered(u32),
}

/// Returns `true` when `root` is a call clobber output or a phi merging any
/// call clobber output (and therefore holds no defined caller value).
pub(super) fn is_call_clobber_value(
    ssa: &NirScalarSsa,
    selected_call_returns: &SelectedCallReturns,
    root: SsaValueId,
) -> bool {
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
                    if e.clobber_outputs.contains(&id) {
                        return true;
                    }
                    let in_any_ret = e
                        .return_outputs
                        .iter()
                        .any(|pieces| pieces.iter().any(|p| p.value == id));
                    if !in_any_ret {
                        return false;
                    }
                    !selected_call_returns
                        .get(&def_site)
                        .is_some_and(|chosen| chosen.iter().any(|p| p.value == id))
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

fn pieces_are_clobbered(
    ssa: &NirScalarSsa,
    selected_call_returns: &SelectedCallReturns,
    pieces: &[SsaAccessPiece],
) -> bool {
    pieces
        .iter()
        .any(|p| is_call_clobber_value(ssa, selected_call_returns, p.value))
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
    selected_call_returns: &SelectedCallReturns,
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
    if pieces_are_clobbered(ssa, selected_call_returns, slot0_pieces) {
        out.push(EffectiveCallArg::Unrecovered(slot0_width));
    } else {
        out.push(EffectiveCallArg::Pieces(slot0_pieces));
    }
    let mut next_expected = 1usize;
    for (&slot_idx, &(pieces, _)) in by_slot.range(1..) {
        if slot_idx != next_expected || pieces_are_clobbered(ssa, selected_call_returns, pieces) {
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
    selected_call_returns: &SelectedCallReturns,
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
        let clobbered = pieces_are_clobbered(ssa, selected_call_returns, pieces);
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
            !pieces_are_clobbered(ssa, selected_call_returns, pieces)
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
            if fslot_idx != next_float || pieces_are_clobbered(ssa, selected_call_returns, pieces) {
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
    selected_call_returns: &SelectedCallReturns,
    effect: &'a SsaCallSiteEffect,
    resolved_target: Option<&str>,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    register_namer: &RegisterNamer,
) -> Vec<EffectiveCallArg<'a>> {
    match &effect.kind {
        SsaCallKind::Supervisor { userop } => {
            filter_supervisor_args(ssa, selected_call_returns, effect, userop, register_namer)
        }
        SsaCallKind::Direct | SsaCallKind::Indirect => filter_abi_args(
            ssa,
            selected_call_returns,
            effect,
            resolved_target,
            options,
            type_context,
            register_namer,
        ),
        SsaCallKind::UnknownUserop { .. } => Vec::new(),
    }
}
