//! Demand-driven SSA liveness slice, universal prologue-spill filtering, and
//! instruction-artifact detection for `builder_v2`.
//!
//! Strictly ISA-agnostic (ADR 0009): relies only on `PcodeSpaceNumbering`,
//! `fission-cspec` register roles, `fission-midend-ssa` definitions/guards,
//! and constant arithmetic folding.

use std::collections::{BTreeMap, BTreeSet};

use fission_cspec::RegisterNamer;
use fission_midend_core::ir::{
    MlilPreviewOptions, NirScalarSsa, SsaDynamicGuardKind, SsaGuardRangePrecision, SsaMemoryRegion,
    SsaOpSite, SsaStorageKey, SsaUseSite, SsaValueDefinition, SsaValueId,
};
use fission_midend_ssa::dynamic_guards::PointerResolver;
use fission_pcode_ir::space::{PcodeSpaceNumbering, is_register_space_id};
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

use super::cfg_split::SplitTermTarget;
use super::lower_op::{const_u64, return_reaching_run};
use super::storage::{ControlRegs, register_width_at};

const MAX_STACK_WALK_DEPTH: usize = 16;

/// Demand-driven slice of observable SSA operations, values, and stack slots.
#[derive(Debug, Default)]
pub(super) struct LiveSlice {
    pub live_ops: BTreeSet<SsaOpSite>,
    pub live_values: BTreeSet<SsaValueId>,
    pub exact_stack_mem: BTreeMap<SsaOpSite, (i64, u32)>,
    pub escaped_stack_offsets: BTreeSet<i64>,
}

/// Returns `true` for a no-output `CallOther` emitted at the same instruction
/// address as a block's terminal `Return` (e.g. mode-switch bookkeeping on
/// return instructions across ARM/Thumb/MIPS).
pub(super) fn is_return_target_callother_artifact(
    pcode: &PcodeFunction,
    term_targets: &[SplitTermTarget],
    block_idx: usize,
    op_idx: usize,
) -> bool {
    if !matches!(term_targets.get(block_idx), Some(SplitTermTarget::Return)) {
        return false;
    }
    let Some(block) = pcode.blocks.get(block_idx) else {
        return false;
    };
    let Some(op) = block.ops.get(op_idx) else {
        return false;
    };
    let Some(last) = block.ops.last() else {
        return false;
    };
    op.opcode == PcodeOpcode::CallOther
        && op.output.is_none()
        && last.opcode == PcodeOpcode::Return
        && op.address == last.address
}

/// Returns `true` when a `Load` or `Store` targets a real memory address space
/// rather than a non-RAM internal space (such as register-window save spaces).
pub(super) fn is_ram_mem_op(numbering: PcodeSpaceNumbering, op: &PcodeOp) -> bool {
    match op.opcode {
        PcodeOpcode::Store if op.inputs.len() >= 3 => {
            numbering.is_address_space(const_u64(&op.inputs[0]))
        }
        PcodeOpcode::Load if op.inputs.len() >= 2 => {
            numbering.is_address_space(const_u64(&op.inputs[0]))
        }
        PcodeOpcode::Store | PcodeOpcode::Load => true,
        _ => false,
    }
}

fn mask_to_bytes(val: u64, size: u32) -> u64 {
    let bits = size.saturating_mul(8);
    if bits == 0 {
        0
    } else if bits >= 64 {
        val
    } else {
        val & ((1u64 << bits) - 1)
    }
}

fn sign_extend_bytes(val: u64, size: u32) -> i64 {
    let bits = size.saturating_mul(8);
    if bits == 0 {
        0
    } else if bits >= 64 {
        val as i64
    } else {
        let shift = 64 - bits;
        ((val << shift) as i64) >> shift
    }
}

fn is_stack_pointer_storage(
    storage: SsaStorageKey,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
) -> bool {
    if !is_register_space_id(storage.space_id) {
        return false;
    }
    let vn = Varnode {
        space_id: storage.space_id,
        offset: storage.offset,
        size: storage.size,
        is_constant: false,
        constant_val: 0,
    };
    register_namer.is_stack_pointer_varnode(&vn)
        || options.cspec_stack_pointer_offset == Some(storage.offset)
        || options
            .calling_convention
            .native_stack_pointer_register_offset(options.is_64bit)
            == Some(storage.offset)
}

fn eval_const_varnode(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    site: SsaOpSite,
    input_idx: usize,
    vn: &Varnode,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> Option<i64> {
    if vn.is_constant {
        return Some(sign_extend_bytes(const_u64(vn), vn.size));
    }
    if depth >= MAX_STACK_WALK_DEPTH {
        return None;
    }
    let use_site = SsaUseSite {
        block: site.block,
        op: site.op,
        input: input_idx as u32,
    };
    let pieces = ssa.operation_inputs.get(&use_site)?;
    if pieces.len() != 1 {
        return None;
    }
    eval_const_value(pcode, ssa, pieces[0].value, depth + 1, visiting)
}

fn eval_const_value(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    val_id: SsaValueId,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> Option<i64> {
    if depth >= MAX_STACK_WALK_DEPTH || !visiting.insert(val_id) {
        return None;
    }
    let res = (|| {
        let value = ssa.value(val_id)?;
        let SsaValueDefinition::Operation(def_site) = value.definition else {
            return None;
        };
        let op = pcode
            .blocks
            .get(def_site.block as usize)?
            .ops
            .get(def_site.op as usize)?;
        let out_size = op.output.as_ref()?.size;
        let eval_in = |idx: usize, visiting: &mut BTreeSet<SsaValueId>| {
            let vn = op.inputs.get(idx)?;
            eval_const_varnode(pcode, ssa, def_site, idx, vn, depth + 1, visiting)
        };
        let raw: u64 = match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast => eval_in(0, visiting)? as u64,
            PcodeOpcode::IntZExt => {
                let in_vn = op.inputs.first()?;
                mask_to_bytes(eval_in(0, visiting)? as u64, in_vn.size)
            }
            PcodeOpcode::IntSExt => {
                let in_vn = op.inputs.first()?;
                sign_extend_bytes(eval_in(0, visiting)? as u64, in_vn.size) as u64
            }
            PcodeOpcode::IntAdd if op.inputs.len() >= 2 => {
                let a = eval_in(0, visiting)? as u64;
                let b = eval_in(1, visiting)? as u64;
                a.wrapping_add(b)
            }
            PcodeOpcode::IntSub if op.inputs.len() >= 2 => {
                let a = eval_in(0, visiting)? as u64;
                let b = eval_in(1, visiting)? as u64;
                a.wrapping_sub(b)
            }
            PcodeOpcode::IntMult if op.inputs.len() >= 2 => {
                let a = eval_in(0, visiting)? as u64;
                let b = eval_in(1, visiting)? as u64;
                a.wrapping_mul(b)
            }
            PcodeOpcode::IntAnd if op.inputs.len() >= 2 => {
                let a = eval_in(0, visiting)? as u64;
                let b = eval_in(1, visiting)? as u64;
                a & b
            }
            PcodeOpcode::IntOr if op.inputs.len() >= 2 => {
                let a = eval_in(0, visiting)? as u64;
                let b = eval_in(1, visiting)? as u64;
                a | b
            }
            PcodeOpcode::IntXor if op.inputs.len() >= 2 => {
                let a = eval_in(0, visiting)? as u64;
                let b = eval_in(1, visiting)? as u64;
                a ^ b
            }
            PcodeOpcode::IntLeft if op.inputs.len() >= 2 => {
                let a = mask_to_bytes(eval_in(0, visiting)? as u64, op.inputs[0].size);
                let sh = mask_to_bytes(eval_in(1, visiting)? as u64, op.inputs[1].size);
                if sh >= 64 { 0 } else { a << sh }
            }
            PcodeOpcode::IntRight if op.inputs.len() >= 2 => {
                let a = mask_to_bytes(eval_in(0, visiting)? as u64, op.inputs[0].size);
                let sh = mask_to_bytes(eval_in(1, visiting)? as u64, op.inputs[1].size);
                if sh >= 64 { 0 } else { a >> sh }
            }
            _ => return None,
        };
        Some(sign_extend_bytes(mask_to_bytes(raw, out_size), out_size))
    })();
    visiting.remove(&val_id);
    res
}

fn resolve_stack_offset_value(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
    val_id: SsaValueId,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> Option<i64> {
    if depth >= MAX_STACK_WALK_DEPTH || !visiting.insert(val_id) {
        return None;
    }
    let res = (|| {
        let value = ssa.value(val_id)?;
        match value.definition {
            SsaValueDefinition::Input => {
                is_stack_pointer_storage(value.storage, options, register_namer).then_some(0)
            }
            SsaValueDefinition::Phi { .. } => None,
            SsaValueDefinition::Operation(def_site) => {
                let op = pcode
                    .blocks
                    .get(def_site.block as usize)?
                    .ops
                    .get(def_site.op as usize)?;
                let in_stack = |idx: usize, visiting: &mut BTreeSet<SsaValueId>| {
                    let use_site = SsaUseSite {
                        block: def_site.block,
                        op: def_site.op,
                        input: idx as u32,
                    };
                    let pieces = ssa.operation_inputs.get(&use_site)?;
                    if pieces.len() != 1 {
                        return None;
                    }
                    resolve_stack_offset_value(
                        pcode,
                        ssa,
                        options,
                        register_namer,
                        pieces[0].value,
                        depth + 1,
                        visiting,
                    )
                };
                match op.opcode {
                    PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt => {
                        in_stack(0, visiting)
                    }
                    PcodeOpcode::IntOr => {
                        let idx = op.identity_copy_input()?;
                        in_stack(idx, visiting)
                    }
                    PcodeOpcode::IntAdd if op.inputs.len() >= 2 => {
                        if let Some(base) = in_stack(0, visiting) {
                            let delta = eval_const_varnode(
                                pcode,
                                ssa,
                                def_site,
                                1,
                                &op.inputs[1],
                                depth + 1,
                                &mut BTreeSet::new(),
                            )?;
                            base.checked_add(delta)
                        } else if let Some(base) = in_stack(1, visiting) {
                            let delta = eval_const_varnode(
                                pcode,
                                ssa,
                                def_site,
                                0,
                                &op.inputs[0],
                                depth + 1,
                                &mut BTreeSet::new(),
                            )?;
                            base.checked_add(delta)
                        } else {
                            None
                        }
                    }
                    PcodeOpcode::IntSub if op.inputs.len() >= 2 => {
                        let base = in_stack(0, visiting)?;
                        let delta = eval_const_varnode(
                            pcode,
                            ssa,
                            def_site,
                            1,
                            &op.inputs[1],
                            depth + 1,
                            &mut BTreeSet::new(),
                        )?;
                        base.checked_sub(delta)
                    }
                    _ => None,
                }
            }
        }
    })();
    visiting.remove(&val_id);
    res
}

/// Resolve a `Load`/`Store` pointer operand to an exact signed stack offset,
/// using `ssa.dynamic_guards` first and falling back to bounded constant-folded
/// stack arithmetic (e.g. multi-register save-area offset formulas).
fn resolve_exact_stack_offset(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
    site: SsaOpSite,
    ptr_idx: usize,
) -> Option<i64> {
    if let Some(guard) = ssa.dynamic_guards.get(&site)
        && matches!(
            guard.kind,
            SsaDynamicGuardKind::Load | SsaDynamicGuardKind::Store
        )
        && guard.precision == SsaGuardRangePrecision::Exact
        && guard.region == Some(SsaMemoryRegion::Stack)
        && let Ok(offset) = i64::try_from(guard.minimum_offset)
    {
        return Some(offset);
    }
    let use_site = SsaUseSite {
        block: site.block,
        op: site.op,
        input: ptr_idx as u32,
    };
    let pieces = ssa.operation_inputs.get(&use_site)?;
    if pieces.len() != 1 {
        return None;
    }
    resolve_stack_offset_value(
        pcode,
        ssa,
        options,
        register_namer,
        pieces[0].value,
        0,
        &mut BTreeSet::new(),
    )
}

fn overlaps_any_offset(
    storage: SsaStorageKey,
    offsets: &[u64],
    options: &MlilPreviewOptions,
) -> bool {
    let s_end = storage
        .offset
        .saturating_add(u64::from(storage.size.max(1)));
    offsets.iter().any(|&off| {
        let w = register_width_at(off, options).max(1);
        let o_end = off.saturating_add(u64::from(w));
        storage.offset < o_end && off < s_end
    })
}

fn is_entry_spill_register(
    storage: SsaStorageKey,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
    control: &ControlRegs,
    int_param_offsets: &[u64],
) -> bool {
    if !is_register_space_id(storage.space_id) {
        return false;
    }
    if overlaps_any_offset(storage, int_param_offsets, options) {
        return false;
    }
    let vn = Varnode {
        space_id: storage.space_id,
        offset: storage.offset,
        size: storage.size,
        is_constant: false,
        constant_val: 0,
    };
    control.is_control_storage(storage, register_namer)
        || register_namer.is_frame_pointer_varnode(&vn)
        || overlaps_any_offset(storage, &options.cspec_unaffected_offsets, options)
}

fn value_is_entry_spill_source(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
    control: &ControlRegs,
    int_param_offsets: &[u64],
    val_id: SsaValueId,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> bool {
    if depth >= MAX_STACK_WALK_DEPTH || !visiting.insert(val_id) {
        return false;
    }
    let ok = (|| {
        let Some(value) = ssa.value(val_id) else {
            return false;
        };
        match value.definition {
            SsaValueDefinition::Input => is_entry_spill_register(
                value.storage,
                options,
                register_namer,
                control,
                int_param_offsets,
            ),
            SsaValueDefinition::Phi { .. } => false,
            SsaValueDefinition::Operation(def_site) => {
                let Some(op) = pcode
                    .blocks
                    .get(def_site.block as usize)
                    .and_then(|b| b.ops.get(def_site.op as usize))
                else {
                    return false;
                };
                if !matches!(
                    op.opcode,
                    PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt
                ) {
                    return false;
                }
                let use_site = SsaUseSite {
                    block: def_site.block,
                    op: def_site.op,
                    input: 0,
                };
                let Some(pieces) = ssa.operation_inputs.get(&use_site) else {
                    return false;
                };
                !pieces.is_empty()
                    && pieces.iter().all(|p| {
                        value_is_entry_spill_source(
                            pcode,
                            ssa,
                            options,
                            register_namer,
                            control,
                            int_param_offsets,
                            p.value,
                            depth + 1,
                            visiting,
                        )
                    })
            }
        }
    })();
    visiting.remove(&val_id);
    ok
}

fn ranges_overlap(a_off: i64, a_sz: u32, b_off: i64, b_sz: u32) -> bool {
    let a_end = i128::from(a_off) + i128::from(a_sz);
    let b_end = i128::from(b_off) + i128::from(b_sz);
    i128::from(a_off) < b_end && i128::from(b_off) < a_end
}

fn push_use_inputs(
    ssa: &NirScalarSsa,
    site: SsaOpSite,
    input_idx: usize,
    live_values: &mut BTreeSet<SsaValueId>,
    worklist: &mut Vec<SsaValueId>,
) {
    let use_site = SsaUseSite {
        block: site.block,
        op: site.op,
        input: input_idx as u32,
    };
    if let Some(pieces) = ssa.operation_inputs.get(&use_site) {
        for piece in pieces {
            if live_values.insert(piece.value) {
                worklist.push(piece.value);
            }
        }
    }
}

/// Compute the backward demand-driven slice of observable operations, SSA values,
/// exact stack memory accesses, and escaped stack addresses for one function.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_live_slice(
    pcode: &PcodeFunction,
    term_targets: &[SplitTermTarget],
    ssa: &NirScalarSsa,
    numbering: PcodeSpaceNumbering,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
    control: &ControlRegs,
    return_reaching: &BTreeMap<usize, Vec<(SsaStorageKey, SsaValueId)>>,
) -> LiveSlice {
    let int_param_offsets: &[u64] = options
        .cspec_param_offsets
        .as_deref()
        .unwrap_or(&register_namer.int_param_offsets);
    let word = options.pointer_size.max(1);

    let mut exact_stack_mem: BTreeMap<SsaOpSite, (i64, u32)> = BTreeMap::new();
    let mut candidate_spills: Vec<(SsaOpSite, i64, u32)> = Vec::new();
    let mut spill_sites: BTreeSet<SsaOpSite> = BTreeSet::new();

    for (block_idx, block) in pcode.blocks.iter().enumerate() {
        for (op_idx, op) in block.ops.iter().enumerate() {
            let site = SsaOpSite {
                block: block_idx as u32,
                op: op_idx as u32,
            };
            if !is_ram_mem_op(numbering, op) {
                continue;
            }
            match op.opcode {
                PcodeOpcode::Load => {
                    let Some(out) = op.output.as_ref() else {
                        continue;
                    };
                    let ptr_idx = if op.inputs.len() >= 2 { 1 } else { 0 };
                    if let Some(off) = resolve_exact_stack_offset(
                        pcode,
                        ssa,
                        options,
                        register_namer,
                        site,
                        ptr_idx,
                    ) {
                        exact_stack_mem.insert(site, (off, out.size));
                    }
                }
                PcodeOpcode::Store => {
                    let Some(val_vn) = op.inputs.last() else {
                        continue;
                    };
                    let ptr_idx = if op.inputs.len() >= 3 { 1 } else { 0 };
                    let val_idx = op.inputs.len() - 1;
                    if let Some(off) = resolve_exact_stack_offset(
                        pcode,
                        ssa,
                        options,
                        register_namer,
                        site,
                        ptr_idx,
                    ) {
                        exact_stack_mem.insert(site, (off, val_vn.size));
                        if ssa.dynamic_guards.contains_key(&site) {
                            let use_site = SsaUseSite {
                                block: site.block,
                                op: site.op,
                                input: val_idx as u32,
                            };
                            if let Some(pieces) = ssa.operation_inputs.get(&use_site)
                                && !pieces.is_empty()
                                && pieces.iter().all(|p| {
                                    value_is_entry_spill_source(
                                        pcode,
                                        ssa,
                                        options,
                                        register_namer,
                                        control,
                                        int_param_offsets,
                                        p.value,
                                        0,
                                        &mut BTreeSet::new(),
                                    )
                                })
                            {
                                candidate_spills.push((site, off, val_vn.size));
                                spill_sites.insert(site);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let escape_size_for = |off: i64| -> u32 {
        exact_stack_mem
            .iter()
            .filter(|(s, (o, _))| *o == off && !spill_sites.contains(*s))
            .map(|(_, &(_, sz))| sz)
            .max()
            .unwrap_or(1)
    };
    let mut live_ops = BTreeSet::new();
    let mut live_values = BTreeSet::new();
    let mut escaped_stack_offsets = BTreeSet::new();
    let mut worklist = Vec::new();
    let mut activated_spills = BTreeSet::new();
    let mut resolver = PointerResolver::new(pcode, ssa, options);

    let activate_spills_overlapping =
        |off: i64,
         sz: u32,
         live_ops: &mut BTreeSet<SsaOpSite>,
         live_values: &mut BTreeSet<SsaValueId>,
         worklist: &mut Vec<SsaValueId>,
         activated: &mut BTreeSet<SsaOpSite>| {
            for &(spill_site, s_off, s_sz) in &candidate_spills {
                if !ranges_overlap(off, sz, s_off, s_sz) || !activated.insert(spill_site) {
                    continue;
                }
                live_ops.insert(spill_site);
                if let Some(s_op) = pcode
                    .blocks
                    .get(spill_site.block as usize)
                    .and_then(|b| b.ops.get(spill_site.op as usize))
                {
                    let val_idx = s_op.inputs.len().saturating_sub(1);
                    push_use_inputs(ssa, spill_site, val_idx, live_values, worklist);
                }
            }
        };

    // Seed observable roots across all blocks.
    for (block_idx, block) in pcode.blocks.iter().enumerate() {
        // 1. Branch condition root.
        if matches!(
            term_targets.get(block_idx),
            Some(SplitTermTarget::Branch { .. })
        ) && let Some(op_idx) = block.ops.len().checked_sub(1)
        {
            let site = SsaOpSite {
                block: block_idx as u32,
                op: op_idx as u32,
            };
            push_use_inputs(ssa, site, 1, &mut live_values, &mut worklist);
        }

        // 2. Return value root (must agree identically with `recover_return_expr`).
        if matches!(term_targets.get(block_idx), Some(SplitTermTarget::Return))
            && let Some(run) =
                return_reaching_run(block_idx, ssa, return_reaching, options, register_namer)
        {
            for (_, val_id) in run {
                if live_values.insert(val_id) {
                    worklist.push(val_id);
                }
            }
        }

        for (op_idx, op) in block.ops.iter().enumerate() {
            let site = SsaOpSite {
                block: block_idx as u32,
                op: op_idx as u32,
            };

            // 3. Calls (`Call` / `CallInd`).
            if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                live_ops.insert(site);
                if let Some(effect) = ssa.call_effects.get(&site) {
                    for pieces in &effect.argument_inputs {
                        for piece in pieces {
                            if live_values.insert(piece.value) {
                                worklist.push(piece.value);
                            }
                            if let Some(range) = resolver.value(piece.value)
                                && range.exact
                                && range.region == SsaMemoryRegion::Stack
                                && let Ok(off) = i64::try_from(range.maximum)
                                && off != 0
                            {
                                escaped_stack_offsets.insert(off);
                                let escape_size = escape_size_for(off);
                                activate_spills_overlapping(
                                    off,
                                    escape_size,
                                    &mut live_ops,
                                    &mut live_values,
                                    &mut worklist,
                                    &mut activated_spills,
                                );
                            }
                        }
                    }
                }
                if op.opcode == PcodeOpcode::CallInd {
                    push_use_inputs(ssa, site, 0, &mut live_values, &mut worklist);
                }
                continue;
            }

            // 4. Observable `CallOther` (skip return-target mode bookkeeping artifacts).
            if op.opcode == PcodeOpcode::CallOther {
                if !is_return_target_callother_artifact(pcode, term_targets, block_idx, op_idx) {
                    live_ops.insert(site);
                    for in_idx in 1..op.inputs.len() {
                        push_use_inputs(ssa, site, in_idx, &mut live_values, &mut worklist);
                    }
                }
                continue;
            }

            // 5. Direct RAM address-space outputs.
            if let Some(out) = op.output.as_ref()
                && !out.is_constant
                && numbering.is_address_space(out.space_id)
            {
                live_ops.insert(site);
                for in_idx in 0..op.inputs.len() {
                    push_use_inputs(ssa, site, in_idx, &mut live_values, &mut worklist);
                }
                continue;
            }

            // 6. Observable RAM `Store` ops (excluding un-demanded candidate spills).
            if op.opcode == PcodeOpcode::Store
                && is_ram_mem_op(numbering, op)
                && ssa.dynamic_guards.contains_key(&site)
                && !spill_sites.contains(&site)
            {
                live_ops.insert(site);
                let val_idx = op.inputs.len().saturating_sub(1);
                push_use_inputs(ssa, site, val_idx, &mut live_values, &mut worklist);
                if !exact_stack_mem.contains_key(&site) {
                    let ptr_idx = if op.inputs.len() >= 3 { 1 } else { 0 };
                    push_use_inputs(ssa, site, ptr_idx, &mut live_values, &mut worklist);
                    // A stored value that is an exact non-zero stack address escapes.
                    let use_site = SsaUseSite {
                        block: site.block,
                        op: site.op,
                        input: val_idx as u32,
                    };
                    if let Some(pieces) = ssa.operation_inputs.get(&use_site) {
                        for piece in pieces {
                            if let Some(range) = resolver.value(piece.value)
                                && range.exact
                                && range.region == SsaMemoryRegion::Stack
                                && let Ok(off) = i64::try_from(range.maximum)
                                && off != 0
                            {
                                escaped_stack_offsets.insert(off);
                                let escape_size = escape_size_for(off);
                                activate_spills_overlapping(
                                    off,
                                    escape_size,
                                    &mut live_ops,
                                    &mut live_values,
                                    &mut worklist,
                                    &mut activated_spills,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // Backward SSA closure.
    while let Some(val_id) = worklist.pop() {
        let Some(value) = ssa.value(val_id) else {
            continue;
        };
        match value.definition {
            SsaValueDefinition::Input => {}
            SsaValueDefinition::Phi { block } => {
                if let Some(phis) = ssa.phis.get(&block)
                    && let Some(phi) = phis.iter().find(|p| p.output == val_id)
                {
                    for operand in &phi.operands {
                        if live_values.insert(operand.value) {
                            worklist.push(operand.value);
                        }
                    }
                }
            }
            SsaValueDefinition::Operation(def_site) => {
                if is_return_target_callother_artifact(
                    pcode,
                    term_targets,
                    def_site.block as usize,
                    def_site.op as usize,
                ) {
                    continue;
                }
                if !live_ops.insert(def_site) {
                    continue;
                }
                let Some(op) = pcode
                    .blocks
                    .get(def_site.block as usize)
                    .and_then(|b| b.ops.get(def_site.op as usize))
                else {
                    continue;
                };
                if op.opcode == PcodeOpcode::Load && is_ram_mem_op(numbering, op) {
                    if let Some(&(off, sz)) = exact_stack_mem.get(&def_site) {
                        activate_spills_overlapping(
                            off,
                            sz,
                            &mut live_ops,
                            &mut live_values,
                            &mut worklist,
                            &mut activated_spills,
                        );
                    } else {
                        let ptr_idx = if op.inputs.len() >= 2 { 1 } else { 0 };
                        push_use_inputs(ssa, def_site, ptr_idx, &mut live_values, &mut worklist);
                    }
                } else if !matches!(
                    op.opcode,
                    PcodeOpcode::Load
                        | PcodeOpcode::Store
                        | PcodeOpcode::Call
                        | PcodeOpcode::CallInd
                ) && let Some(range) = resolver.value(val_id)
                    && range.exact
                    && range.region == SsaMemoryRegion::Stack
                    && let Ok(off) = i64::try_from(range.maximum)
                    && off != 0
                {
                    escaped_stack_offsets.insert(off);
                    let escape_size = escape_size_for(off);
                    activate_spills_overlapping(
                        off,
                        escape_size,
                        &mut live_ops,
                        &mut live_values,
                        &mut worklist,
                        &mut activated_spills,
                    );
                } else if !matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                    for in_idx in 0..op.inputs.len() {
                        push_use_inputs(ssa, def_site, in_idx, &mut live_values, &mut worklist);
                    }
                }
            }
        }
    }

    LiveSlice {
        live_ops,
        live_values,
        exact_stack_mem,
        escaped_stack_offsets,
    }
}
