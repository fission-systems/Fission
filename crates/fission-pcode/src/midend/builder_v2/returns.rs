//! Return-value reaching analysis and zero-extended upper-half narrowing.
//!
//! Strictly ISA-agnostic (ADR 0009): return offsets, register widths, and byte
//! order all come from `fission-cspec` and `MlilPreviewOptions`.

use std::collections::{BTreeMap, BTreeSet};

use fission_cspec::RegisterNamer;
use fission_midend_core::ir::{
    MlilPreviewOptions, NirScalarSsa, NirType, PreviewTypeContext, SsaOpSite, SsaStorageKey,
    SsaUseSite, SsaValueDefinition, SsaValueId,
};
use fission_pcode_ir::space::PcodeSpaceNumbering;
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

use super::calls::{SelectedCallReturns, is_call_clobber_value};
use super::cfg_split::SplitTermTarget;
use super::liveness::{
    eval_const_value, is_self_cancelling_int_op, is_terminal_callother_artifact,
};
use super::pieces::assemble_pieces;
use super::storage::{V2Tables, float_type, register_width_at, uint_type};
use super::switch::ResolvedBranchInd;
use fission_midend_prehir::PreHirExpr;

/// Resolve the primary ABI return register offset via explicit cspec override
/// or `fission-cspec::RegisterNamer::primary_return_registers()`.
pub(super) fn primary_return_offset(
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
) -> Option<u64> {
    options
        .cspec_return_offset
        .or(register_namer.return_offset)
        .or_else(|| {
            register_namer
                .primary_return_registers()
                .first()
                .map(|vn| vn.offset)
        })
}

/// Resolve the floating-point ABI return register offset via explicit cspec
/// override or `fission-cspec::RegisterNamer::float_return_registers()`.
pub(super) fn float_return_offset(
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
) -> Option<u64> {
    options.cspec_float_return_offset.or_else(|| {
        register_namer
            .float_return_registers()
            .first()
            .map(|vn| vn.offset)
    })
}

/// Returns `true` when `root` transitively reaches any entry `Input` value
/// through `Phi` nodes, indicating at least one path never wrote the value.
pub(super) fn value_reaches_entry_input(ssa: &NirScalarSsa, root: SsaValueId) -> bool {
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
            SsaValueDefinition::Input => return true,
            SsaValueDefinition::Operation(_) => {}
            SsaValueDefinition::Phi { block } => {
                if let Some(phi) = ssa
                    .phis
                    .get(&block)
                    .and_then(|phis| phis.iter().find(|p| p.output == id))
                {
                    stack.extend(phi.operands.iter().map(|operand| operand.value));
                }
            }
        }
    }
    false
}

/// Returns `true` when `value_id` transitively depends on at least one operation
/// definition rather than exclusively on entry `Input` values.
pub(super) fn value_is_written(ssa: &NirScalarSsa, root: SsaValueId) -> bool {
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
            SsaValueDefinition::Operation(_) => return true,
            SsaValueDefinition::Input => {}
            SsaValueDefinition::Phi { block } => {
                if let Some(phi) = ssa
                    .phis
                    .get(&block)
                    .and_then(|phis| phis.iter().find(|p| p.output == id))
                {
                    stack.extend(phi.operands.iter().map(|operand| operand.value));
                }
            }
        }
    }
    false
}

fn range_overlaps_any_offset(
    ret_off: u64,
    ret_width: u32,
    param_offsets: &[u64],
    options: &MlilPreviewOptions,
) -> bool {
    let ret_end = ret_off.saturating_add(u64::from(ret_width));
    param_offsets.iter().any(|&param_off| {
        let param_w = register_width_at(param_off, options);
        let param_end = param_off.saturating_add(u64::from(param_w));
        ret_off < param_end && param_off < ret_end
    })
}

fn storage_matches_span(
    storage: SsaStorageKey,
    active_reg_space: u64,
    span: Option<(u64, u64)>,
) -> bool {
    span.is_some_and(|(off, end)| {
        storage.space_id == active_reg_space
            && storage.offset < end
            && off < storage.offset.saturating_add(u64::from(storage.size))
    })
}

fn push_ret_value(
    ssa: &NirScalarSsa,
    vid: SsaValueId,
    active_reg_space: u64,
    primary_span: Option<(u64, u64)>,
    float_span: Option<(u64, u64)>,
    stacks: &mut BTreeMap<SsaStorageKey, Vec<SsaValueId>>,
    pushed: &mut Vec<SsaStorageKey>,
) {
    let Some(val) = ssa.value(vid) else {
        return;
    };
    let in_ret = storage_matches_span(val.storage, active_reg_space, primary_span)
        || storage_matches_span(val.storage, active_reg_space, float_span);
    if in_ret {
        stacks.entry(val.storage).or_default().push(vid);
        pushed.push(val.storage);
    }
}

fn snapshot_return_reaching(
    stacks: &BTreeMap<SsaStorageKey, Vec<SsaValueId>>,
    active_reg_space: u64,
    primary_span: Option<(u64, u64)>,
    float_span: Option<(u64, u64)>,
) -> ReturnReaching {
    let mut primary = Vec::new();
    let mut float = Vec::new();
    for (&storage, stack) in stacks {
        let Some(&vid) = stack.last() else { continue };
        if storage_matches_span(storage, active_reg_space, primary_span) {
            primary.push((storage, vid));
        } else if storage_matches_span(storage, active_reg_space, float_span) {
            float.push((storage, vid));
        }
    }
    ReturnReaching {
        primary,
        float,
        primary_run: None,
        float_run: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_op_return_defs(
    pcode: &PcodeFunction,
    term_targets: &[SplitTermTarget],
    resolved_branch_inds: &BTreeMap<usize, ResolvedBranchInd>,
    ssa: &NirScalarSsa,
    selected_call_returns: &SelectedCallReturns,
    block: usize,
    op_idx: usize,
    active_reg_space: u64,
    primary_span: Option<(u64, u64)>,
    float_span: Option<(u64, u64)>,
    stacks: &mut BTreeMap<SsaStorageKey, Vec<SsaValueId>>,
    pushed: &mut Vec<SsaStorageKey>,
) {
    let site = SsaOpSite {
        block: block as u32,
        op: op_idx as u32,
    };
    if let Some(outputs) = ssa.operation_outputs.get(&site) {
        for piece in outputs {
            push_ret_value(
                ssa,
                piece.value,
                active_reg_space,
                primary_span,
                float_span,
                stacks,
                pushed,
            );
        }
    }
    if is_terminal_callother_artifact(pcode, term_targets, resolved_branch_inds, block, op_idx) {
        return;
    }
    let Some(effect) = ssa.call_effects.get(&site) else {
        return;
    };
    if let Some(chosen) = selected_call_returns.get(&site) {
        for piece in chosen {
            push_ret_value(
                ssa,
                piece.value,
                active_reg_space,
                primary_span,
                float_span,
                stacks,
                pushed,
            );
        }
    }
    for piece in effect.return_outputs.iter().flatten() {
        let is_chosen = selected_call_returns
            .get(&site)
            .is_some_and(|c| c.iter().any(|cp| cp.value == piece.value));
        if !is_chosen {
            push_ret_value(
                ssa,
                piece.value,
                active_reg_space,
                primary_span,
                float_span,
                stacks,
                pushed,
            );
        }
    }
    for &clob_id in &effect.clobber_outputs {
        push_ret_value(
            ssa,
            clob_id,
            active_reg_space,
            primary_span,
            float_span,
            stacks,
            pushed,
        );
    }
}

fn phi_is_provably_zero(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    numbering: PcodeSpaceNumbering,
    block: u32,
    val_id: SsaValueId,
    is_big_endian: bool,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> bool {
    let Some(phi) = ssa
        .phis
        .get(&block)
        .and_then(|phis| phis.iter().find(|p| p.output == val_id))
    else {
        return false;
    };
    !phi.operands.is_empty()
        && phi.operands.iter().all(|op| {
            value_is_provably_zero(
                pcode,
                ssa,
                numbering,
                op.value,
                is_big_endian,
                depth + 1,
                visiting,
            )
        })
}

fn is_zext_upper_half_piece(op: &PcodeOp, storage: SsaStorageKey, is_big_endian: bool) -> bool {
    if op.opcode != PcodeOpcode::IntZExt {
        return false;
    }
    let (Some(out), Some(in_vn)) = (op.output.as_ref(), op.inputs.first()) else {
        return false;
    };
    if in_vn.size >= out.size {
        return false;
    }
    if is_big_endian {
        storage.offset.saturating_add(u64::from(storage.size))
            <= out.offset.saturating_add(u64::from(out.size - in_vn.size))
    } else {
        storage.offset >= out.offset.saturating_add(u64::from(in_vn.size))
    }
}

fn const_slice_is_zero(
    out: &Varnode,
    raw: u64,
    storage: SsaStorageKey,
    is_big_endian: bool,
) -> bool {
    if raw == 0 {
        return true;
    }
    if out.size > 8
        || storage.size == 0
        || storage.size > out.size
        || storage.offset < out.offset
        || storage.offset.saturating_add(u64::from(storage.size))
            > out.offset.saturating_add(u64::from(out.size))
    {
        return false;
    }
    let shift_bytes = super::pieces::piece_shift_bytes(
        out.offset,
        out.size,
        storage.offset,
        storage.size,
        is_big_endian,
    );
    let piece_bits = storage.size.saturating_mul(8);
    let mask = if piece_bits >= 64 {
        u64::MAX
    } else {
        (1u64 << piece_bits) - 1
    };
    shift_bytes < 8 && ((raw >> (shift_bytes * 8)) & mask) == 0
}

#[allow(clippy::too_many_arguments)]
fn copy_defines_zero_piece(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    numbering: PcodeSpaceNumbering,
    def_site: SsaOpSite,
    op: &PcodeOp,
    storage: SsaStorageKey,
    is_big_endian: bool,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> bool {
    if !matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast) {
        return false;
    }
    let Some(in_vn) = op.inputs.first() else {
        return false;
    };
    if in_vn.is_constant {
        let raw = super::pieces::const_u64(in_vn);
        return match op.output.as_ref() {
            Some(out) => const_slice_is_zero(out, raw, storage, is_big_endian),
            None => raw == 0,
        };
    }
    let use_site = SsaUseSite {
        block: def_site.block,
        op: def_site.op,
        input: 0,
    };
    let Some(pieces) = ssa.operation_inputs.get(&use_site) else {
        return false;
    };
    if pieces.is_empty() {
        return false;
    }
    if let Some(out) = op.output.as_ref()
        && out.size == in_vn.size
        && storage.size > 0
        && storage.size < out.size
        && storage.offset >= out.offset
        && storage.offset.saturating_add(u64::from(storage.size))
            <= out.offset.saturating_add(u64::from(out.size))
    {
        let slice_start = in_vn.offset.saturating_add(storage.offset - out.offset);
        let slice_end = slice_start.saturating_add(u64::from(storage.size));
        let mut overlapping = Vec::new();
        for p in pieces {
            let Some(val) = ssa.value(p.value) else {
                return false;
            };
            let p_start = in_vn.offset.saturating_add(u64::from(p.byte_offset));
            let p_end = p_start.saturating_add(u64::from(val.storage.size));
            if p_start < slice_end && p_end > slice_start {
                overlapping.push((p_start, p_end, p.value));
            }
        }
        overlapping.sort_by_key(|&(s, e, _)| (s, e));
        let mut cursor = slice_start;
        for &(p_start, p_end, _) in &overlapping {
            if p_start > cursor {
                return false;
            }
            cursor = cursor.max(p_end);
        }
        return cursor >= slice_end
            && overlapping.iter().all(|&(_, _, vid)| {
                value_is_provably_zero(
                    pcode,
                    ssa,
                    numbering,
                    vid,
                    is_big_endian,
                    depth + 1,
                    visiting,
                )
            });
    }
    pieces.iter().all(|p| {
        value_is_provably_zero(
            pcode,
            ssa,
            numbering,
            p.value,
            is_big_endian,
            depth + 1,
            visiting,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn op_defines_zero_piece(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    numbering: PcodeSpaceNumbering,
    def_site: SsaOpSite,
    val_id: SsaValueId,
    storage: SsaStorageKey,
    is_big_endian: bool,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> bool {
    let Some(op) = pcode
        .blocks
        .get(def_site.block as usize)
        .and_then(|b| b.ops.get(def_site.op as usize))
    else {
        return false;
    };
    if is_zext_upper_half_piece(op, storage, is_big_endian)
        || is_self_cancelling_int_op(ssa, numbering, def_site, op)
        || copy_defines_zero_piece(
            pcode,
            ssa,
            numbering,
            def_site,
            op,
            storage,
            is_big_endian,
            depth,
            visiting,
        )
    {
        return true;
    }
    ssa.operation_outputs
        .get(&def_site)
        .is_some_and(|p| p.len() == 1)
        && eval_const_value(pcode, ssa, val_id, 0, &mut BTreeSet::new()) == Some(0)
}

pub(super) fn value_is_provably_zero(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    numbering: PcodeSpaceNumbering,
    val_id: SsaValueId,
    is_big_endian: bool,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> bool {
    if depth >= 12 || !visiting.insert(val_id) {
        return false;
    }
    let zero = ssa.value(val_id).is_some_and(|val| match val.definition {
        SsaValueDefinition::Input => false,
        SsaValueDefinition::Phi { block } => phi_is_provably_zero(
            pcode,
            ssa,
            numbering,
            block,
            val_id,
            is_big_endian,
            depth,
            visiting,
        ),
        SsaValueDefinition::Operation(def_site) => op_defines_zero_piece(
            pcode,
            ssa,
            numbering,
            def_site,
            val_id,
            val.storage,
            is_big_endian,
            depth,
            visiting,
        ),
    });
    visiting.remove(&val_id);
    zero
}

fn hint_declares_wide_return(hint_ret: Option<&str>) -> bool {
    let Some(t) = hint_ret.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    t.contains('*')
        || t.contains("64")
        || t.contains("long long")
        || t.eq_ignore_ascii_case("long")
        || t.eq_ignore_ascii_case("unsigned long")
        || t.eq_ignore_ascii_case("size_t")
        || t.eq_ignore_ascii_case("ssize_t")
        || t.eq_ignore_ascii_case("intptr_t")
        || t.eq_ignore_ascii_case("uintptr_t")
        || t.eq_ignore_ascii_case("ptrdiff_t")
}

/// Snapshot of reaching primary and optional float ABI return register values
/// plus their resolved function-consistent return runs.
#[derive(Debug, Default, Clone)]
pub(super) struct ReturnReaching {
    pub primary: Vec<(SsaStorageKey, SsaValueId)>,
    pub float: Vec<(SsaStorageKey, SsaValueId)>,
    pub primary_run: Option<Vec<(SsaStorageKey, SsaValueId)>>,
    pub float_run: Option<Vec<(SsaStorageKey, SsaValueId)>>,
}

#[allow(clippy::too_many_arguments)]
fn walk_return_dominator_tree(
    block: usize,
    pcode: &PcodeFunction,
    term_targets: &[SplitTermTarget],
    resolved_branch_inds: &BTreeMap<usize, ResolvedBranchInd>,
    ssa: &NirScalarSsa,
    selected_call_returns: &SelectedCallReturns,
    children: &[Vec<usize>],
    primary_span: Option<(u64, u64)>,
    float_span: Option<(u64, u64)>,
    active_reg_space: u64,
    stacks: &mut BTreeMap<SsaStorageKey, Vec<SsaValueId>>,
    out: &mut BTreeMap<usize, ReturnReaching>,
) {
    let mut pushed = Vec::new();
    if let Some(phis) = ssa.phis.get(&(block as u32)) {
        for phi in phis {
            let in_ret = storage_matches_span(phi.storage, active_reg_space, primary_span)
                || storage_matches_span(phi.storage, active_reg_space, float_span);
            if in_ret {
                stacks.entry(phi.storage).or_default().push(phi.output);
                pushed.push(phi.storage);
            }
        }
    }
    if let Some(pcode_block) = pcode.blocks.get(block) {
        for (op_idx, op) in pcode_block.ops.iter().enumerate() {
            if op.opcode == PcodeOpcode::Return {
                out.insert(
                    block,
                    snapshot_return_reaching(stacks, active_reg_space, primary_span, float_span),
                );
            }
            push_op_return_defs(
                pcode,
                term_targets,
                resolved_branch_inds,
                ssa,
                selected_call_returns,
                block,
                op_idx,
                active_reg_space,
                primary_span,
                float_span,
                stacks,
                &mut pushed,
            );
        }
    }
    for &child in &children[block] {
        walk_return_dominator_tree(
            child,
            pcode,
            term_targets,
            resolved_branch_inds,
            ssa,
            selected_call_returns,
            children,
            primary_span,
            float_span,
            active_reg_space,
            stacks,
            out,
        );
    }
    for storage in pushed.into_iter().rev() {
        if let Some(st) = stacks.get_mut(&storage) {
            st.pop();
        }
    }
}

fn is_all_ones_for_size(raw: i64, size: u32) -> bool {
    size > 0
        && size <= 8
        && super::liveness::mask_to_bytes(raw as u64, size)
            == super::liveness::mask_to_bytes(u64::MAX, size)
}

fn phi_is_provably_all_ones(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    numbering: PcodeSpaceNumbering,
    block: u32,
    val_id: SsaValueId,
    is_big_endian: bool,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> bool {
    let Some(phi) = ssa
        .phis
        .get(&block)
        .and_then(|phis| phis.iter().find(|p| p.output == val_id))
    else {
        return false;
    };
    let mut non_self = phi
        .operands
        .iter()
        .filter(|op| op.value != val_id)
        .peekable();
    non_self.peek().is_some()
        && non_self.all(|op| {
            value_is_provably_all_ones(
                pcode,
                ssa,
                numbering,
                op.value,
                is_big_endian,
                depth + 1,
                visiting,
            )
        })
}

fn value_is_provably_all_ones(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    numbering: PcodeSpaceNumbering,
    val_id: SsaValueId,
    is_big_endian: bool,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> bool {
    if depth >= 12 || !visiting.insert(val_id) {
        return false;
    }
    let all_ones = ssa.value(val_id).is_some_and(|val| match val.definition {
        SsaValueDefinition::Input => false,
        SsaValueDefinition::Phi { block } => phi_is_provably_all_ones(
            pcode,
            ssa,
            numbering,
            block,
            val_id,
            is_big_endian,
            depth,
            visiting,
        ),
        SsaValueDefinition::Operation(def_site) => {
            let Some(op) = pcode
                .blocks
                .get(def_site.block as usize)
                .and_then(|b| b.ops.get(def_site.op as usize))
            else {
                return false;
            };
            if matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast)
                && let Some(pieces) = ssa.operation_inputs.get(&SsaUseSite {
                    block: def_site.block,
                    op: def_site.op,
                    input: 0,
                })
                && pieces.len() == 1
                && ssa
                    .value(pieces[0].value)
                    .is_some_and(|in_val| in_val.storage.size == val.storage.size)
            {
                return value_is_provably_all_ones(
                    pcode,
                    ssa,
                    numbering,
                    pieces[0].value,
                    is_big_endian,
                    depth + 1,
                    visiting,
                );
            }
            ssa.operation_outputs
                .get(&def_site)
                .is_some_and(|p| p.len() == 1)
                && eval_const_value(pcode, ssa, val_id, 0, &mut BTreeSet::new())
                    .is_some_and(|raw| is_all_ones_for_size(raw, val.storage.size))
        }
    });
    visiting.remove(&val_id);
    all_ones
}

fn trim_nan_boxed_float_return_msbs(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    is_big_endian: bool,
    out: &mut BTreeMap<usize, ReturnReaching>,
) {
    let numbering = PcodeSpaceNumbering::detect(pcode);
    loop {
        let mut saw_any = false;
        let can_trim = out
            .values()
            .filter_map(|e| e.float_run.as_ref())
            .all(|run| {
                saw_any = true;
                if run.len() < 2 {
                    return false;
                }
                let (msb, rest) = if is_big_endian {
                    (run.first(), &run[1..])
                } else {
                    (run.last(), &run[..run.len() - 1])
                };
                let remaining_bytes: u32 = rest.iter().map(|(s, _)| s.size).sum();
                remaining_bytes >= 2
                    && matches!(remaining_bytes, 2 | 4 | 8)
                    && msb.is_some_and(|&(_, vid)| {
                        value_is_provably_all_ones(
                            pcode,
                            ssa,
                            numbering,
                            vid,
                            is_big_endian,
                            0,
                            &mut BTreeSet::new(),
                        )
                    })
            });
        if !saw_any || !can_trim {
            break;
        }
        for entry in out.values_mut() {
            if let Some(run) = entry.float_run.as_mut() {
                if is_big_endian {
                    run.remove(0);
                } else {
                    run.pop();
                }
            }
        }
    }
}

fn trim_provably_zero_return_msbs(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    is_big_endian: bool,
    out: &mut BTreeMap<usize, ReturnReaching>,
) {
    let numbering = PcodeSpaceNumbering::detect(pcode);
    loop {
        let can_trim = out
            .values()
            .filter_map(|e| e.primary_run.as_ref())
            .all(|run| {
                if run.len() < 2 {
                    return false;
                }
                let msb = if is_big_endian {
                    run.first()
                } else {
                    run.last()
                };
                msb.is_some_and(|&(_, vid)| {
                    value_is_provably_zero(
                        pcode,
                        ssa,
                        numbering,
                        vid,
                        is_big_endian,
                        0,
                        &mut BTreeSet::new(),
                    )
                })
            });
        if !can_trim {
            break;
        }
        for entry in out.values_mut() {
            if let Some(run) = entry.primary_run.as_mut() {
                if is_big_endian {
                    run.remove(0);
                } else {
                    run.pop();
                }
            }
        }
    }
}

/// Walk the dominator tree once to snapshot reaching SSA values of the primary
/// (and optional float) ABI return register at every block ending in `Return`.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_return_reaching_values(
    pcode: &PcodeFunction,
    term_targets: &[SplitTermTarget],
    resolved_branch_inds: &BTreeMap<usize, ResolvedBranchInd>,
    ssa: &NirScalarSsa,
    selected_call_returns: &SelectedCallReturns,
    idom: &[Option<usize>],
    active_reg_space: u64,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    register_namer: &RegisterNamer,
) -> BTreeMap<usize, ReturnReaching> {
    let primary_range = primary_return_offset(options, register_namer).map(|off| {
        let w = register_width_at(off, options);
        (off, w, off.saturating_add(u64::from(w)))
    });
    let primary_off = primary_range.map(|(off, _, _)| off);
    let float_range = float_return_offset(options, register_namer)
        .filter(|&off| primary_off != Some(off))
        .map(|off| {
            let w = register_width_at(off, options);
            (off, w, off.saturating_add(u64::from(w)))
        });
    if primary_range.is_none() && float_range.is_none() {
        return BTreeMap::new();
    }
    let primary_span = primary_range.map(|(off, _, end)| (off, end));
    let float_span = float_range.map(|(off, _, end)| (off, end));

    let n = pcode.blocks.len();
    let mut roots = Vec::new();
    let mut children = vec![Vec::new(); n];
    for (b, parent) in idom.iter().copied().enumerate().take(n) {
        if let Some(p) = parent {
            if p < n {
                children[p].push(b);
            }
        } else {
            roots.push(b);
        }
    }

    let mut stacks: BTreeMap<SsaStorageKey, Vec<SsaValueId>> = ssa
        .inputs
        .iter()
        .filter(|(s, _)| {
            storage_matches_span(**s, active_reg_space, primary_span)
                || storage_matches_span(**s, active_reg_space, float_span)
        })
        .map(|(&s, &id)| (s, vec![id]))
        .collect();
    let mut out = BTreeMap::new();
    for root in roots {
        walk_return_dominator_tree(
            root,
            pcode,
            term_targets,
            resolved_branch_inds,
            ssa,
            selected_call_returns,
            &children,
            primary_span,
            float_span,
            active_reg_space,
            &mut stacks,
            &mut out,
        );
    }

    let hint_ret = type_context
        .and_then(|ctx| ctx.function_hints.as_ref())
        .and_then(|h| h.return_type_name.as_deref())
        .map(str::trim);
    if hint_ret.is_some_and(|t| t.eq_ignore_ascii_case("void")) {
        return out;
    }
    let explicit_non_void =
        hint_ret.is_some_and(|t| !t.is_empty() && !t.eq_ignore_ascii_case("void"));
    let int_param_offsets: &[u64] = options
        .cspec_param_offsets
        .as_deref()
        .unwrap_or(&register_namer.int_param_offsets);
    let float_param_offsets: &[u64] = options.cspec_float_param_offsets.as_deref().unwrap_or(&[]);
    let primary_is_param_reg = primary_range
        .is_some_and(|(off, w, _)| range_overlaps_any_offset(off, w, int_param_offsets, options));
    let float_is_param_reg = float_range
        .is_some_and(|(off, w, _)| range_overlaps_any_offset(off, w, float_param_offsets, options));
    let require_primary_all_paths = !primary_is_param_reg && !explicit_non_void;
    let require_float_all_paths = !float_is_param_reg && !explicit_non_void;

    let mut any_primary_missing = false;
    let mut any_float_missing = false;
    for entry in out.values_mut() {
        if let Some((off, w, _)) = primary_range {
            entry.primary_run = contiguous_written_run(
                &entry.primary,
                off,
                w,
                ssa,
                selected_call_returns,
                options.is_big_endian,
                require_primary_all_paths,
            );
            any_primary_missing |= entry.primary_run.is_none();
        }
        if let Some((off, w, _)) = float_range {
            entry.float_run = contiguous_written_run(
                &entry.float,
                off,
                w,
                ssa,
                selected_call_returns,
                options.is_big_endian,
                require_float_all_paths,
            );
            any_float_missing |= entry.float_run.is_none();
        }
    }
    if require_primary_all_paths && any_primary_missing {
        out.values_mut().for_each(|e| e.primary_run = None);
    }
    if require_float_all_paths && any_float_missing {
        out.values_mut().for_each(|e| e.float_run = None);
    }
    if !hint_declares_wide_return(hint_ret) && out.values().any(|e| e.primary_run.is_some()) {
        trim_provably_zero_return_msbs(pcode, ssa, options.is_big_endian, &mut out);
    }
    if !hint_ret
        .is_some_and(|t| t.eq_ignore_ascii_case("double") || t.eq_ignore_ascii_case("long double"))
        && out.values().any(|e| e.float_run.is_some())
    {
        trim_nan_boxed_float_return_msbs(pcode, ssa, options.is_big_endian, &mut out);
    }
    out
}

fn contiguous_written_run(
    snap: &[(SsaStorageKey, SsaValueId)],
    base_off: u64,
    width: u32,
    ssa: &NirScalarSsa,
    selected_call_returns: &SelectedCallReturns,
    is_big_endian: bool,
    require_all_paths_written: bool,
) -> Option<Vec<(SsaStorageKey, SsaValueId)>> {
    let end = base_off.saturating_add(u64::from(width));
    let mut written: Vec<(SsaStorageKey, SsaValueId)> = snap
        .iter()
        .copied()
        .filter(|(_, val_id)| {
            value_is_written(ssa, *val_id)
                && !is_call_clobber_value(ssa, selected_call_returns, *val_id)
                && (!require_all_paths_written || !value_reaches_entry_input(ssa, *val_id))
        })
        .collect();
    if written.is_empty() {
        return None;
    }
    written.sort_by_key(|(s, _)| s.offset);
    let mut run = Vec::new();
    let mut total_bytes = 0u32;
    if is_big_endian {
        let mut cursor = end;
        for &(storage, val_id) in written.iter().rev() {
            let s_end = storage.offset.saturating_add(u64::from(storage.size));
            if s_end == cursor && storage.offset >= base_off {
                run.push((storage, val_id));
                total_bytes = total_bytes.saturating_add(storage.size);
                cursor = storage.offset;
            }
        }
        run.reverse();
    } else {
        let mut cursor = base_off;
        for &(storage, val_id) in &written {
            if storage.offset == cursor
                && storage.offset.saturating_add(u64::from(storage.size)) <= end
            {
                run.push((storage, val_id));
                total_bytes = total_bytes.saturating_add(storage.size);
                cursor = storage.offset.saturating_add(u64::from(storage.size));
            }
        }
    }
    (!run.is_empty() && total_bytes > 0 && total_bytes <= 8).then_some(run)
}

/// Compute the contiguous written return-register pieces reaching `block_idx`'s
/// `Return` terminator, honoring target endianness and whole-function agreement.
pub(super) fn return_reaching_run(
    block_idx: usize,
    _ssa: &NirScalarSsa,
    reaching: &BTreeMap<usize, ReturnReaching>,
    _options: &MlilPreviewOptions,
    _register_namer: &RegisterNamer,
) -> Option<Vec<(SsaStorageKey, SsaValueId)>> {
    reaching.get(&block_idx)?.primary_run.clone()
}

/// Compute the contiguous written float return-register pieces reaching `block_idx`.
pub(super) fn float_return_reaching_run(
    block_idx: usize,
    _ssa: &NirScalarSsa,
    reaching: &BTreeMap<usize, ReturnReaching>,
    _options: &MlilPreviewOptions,
) -> Option<Vec<(SsaStorageKey, SsaValueId)>> {
    reaching.get(&block_idx)?.float_run.clone()
}

/// Recover the return expression and width for a block ending in `Return`.
///
/// Endianness-aware: on LE targets inspects the contiguous written prefix
/// starting at `ret_off`; on BE targets inspects the contiguous written suffix
/// ending at `ret_off + word_size` so 32-bit returns inside 64-bit registers
/// work uniformly across all architectures.
pub(super) fn recover_return_expr(
    block_idx: usize,
    ssa: &NirScalarSsa,
    tables: &V2Tables,
    reaching: &BTreeMap<usize, ReturnReaching>,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
) -> Option<(PreHirExpr, NirType)> {
    if let Some(run) = return_reaching_run(block_idx, ssa, reaching, options, register_namer) {
        let total_bytes: u32 = run.iter().map(|(s, _)| s.size).sum();
        let expr = assemble_pieces(&run, None, ssa, tables, options.is_big_endian, total_bytes)?;
        let ty = if run.iter().all(|&(_, vid)| tables.value_is_float(vid))
            && !matches!(float_type(total_bytes), NirType::Unknown)
        {
            float_type(total_bytes)
        } else {
            uint_type(total_bytes)
        };
        return Some((expr, ty));
    }
    if let Some(frun) = float_return_reaching_run(block_idx, ssa, reaching, options)
        && frun.iter().any(|&(_, vid)| tables.value_is_float(vid))
    {
        let total_bytes: u32 = frun.iter().map(|(s, _)| s.size).sum();
        let expr = assemble_pieces(&frun, None, ssa, tables, options.is_big_endian, total_bytes)?;
        let ty = if !matches!(float_type(total_bytes), NirType::Unknown) {
            float_type(total_bytes)
        } else {
            uint_type(total_bytes)
        };
        return Some((expr, ty));
    }
    None
}
