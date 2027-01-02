//! Demand-driven SSA liveness slice, universal prologue-spill filtering, and
//! instruction-artifact detection for `builder_v2`.
//!
//! Strictly ISA-agnostic (ADR 0009): relies only on `PcodeSpaceNumbering`,
//! `fission-cspec` register roles, `fission-midend-ssa` definitions/guards,
//! and constant arithmetic folding.

use std::collections::{BTreeMap, BTreeSet};

use fission_cspec::RegisterNamer;
use fission_midend_core::ir::{
    MlilPreviewOptions, NirScalarSsa, PreviewTypeContext, SsaCallKind, SsaDynamicGuardKind,
    SsaGuardRangePrecision, SsaMemoryRegion, SsaOpSite, SsaStorageKey, SsaUseSite,
    SsaValueDefinition, SsaValueId, sanitize_c_identifier,
};
use fission_midend_ssa::dynamic_guards::{PointerResolver, is_call_return_address_scaffold_sub};
use fission_pcode_ir::space::{PcodeSpaceNumbering, is_register_space_id};
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

use super::calls::{EffectiveCallArg, SelectedCallReturns, effective_call_args};
use super::cfg_split::SplitTermTarget;
use super::lower_op::{RecoveredTailCall, TailCallArg};
use super::pieces::const_u64;
use super::returns::{ReturnReaching, float_return_reaching_run, return_reaching_run};
use super::semantics::{UseropEffectKind, classify_userop_effect};
use super::storage::{
    ControlRegs, float_bank_abi, is_float_producing_op, register_width_at, stack_arg_base,
};
use super::switch::ResolvedBranchInd;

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
/// address as a block's terminal `Return` or resolved `BranchInd` (e.g.
/// mode-switch bookkeeping across ARM/Thumb/MIPS).
pub(super) fn is_terminal_callother_artifact(
    pcode: &PcodeFunction,
    term_targets: &[SplitTermTarget],
    resolved_branch_inds: &BTreeMap<usize, ResolvedBranchInd>,
    block_idx: usize,
    op_idx: usize,
) -> bool {
    let Some(block) = pcode.blocks.get(block_idx) else {
        return false;
    };
    let Some(op) = block.ops.get(op_idx) else {
        return false;
    };
    let Some(last) = block.ops.last() else {
        return false;
    };
    if op.opcode != PcodeOpcode::CallOther || op.output.is_some() || op.address != last.address {
        return false;
    }
    (matches!(term_targets.get(block_idx), Some(SplitTermTarget::Return))
        && last.opcode == PcodeOpcode::Return)
        || (resolved_branch_inds.contains_key(&block_idx) && last.opcode == PcodeOpcode::BranchInd)
}

/// Resolve a target address using `call_target_refs`, `iat_target_refs`, or
/// `call_targets`, honoring `ambiguous_call_targets` and sanitizing to a C identifier.
pub(super) fn resolve_target_name_by_addr(
    addr: u64,
    type_context: Option<&PreviewTypeContext>,
) -> Option<String> {
    let ctx = type_context?;
    if ctx.ambiguous_call_targets.contains(&addr) {
        return None;
    }
    ctx.call_target_refs
        .get(&addr)
        .or_else(|| ctx.iat_target_refs.get(&addr))
        .map(|target| sanitize_c_identifier(&target.symbol))
        .or_else(|| {
            ctx.call_targets
                .get(&addr)
                .map(|n| sanitize_c_identifier(n))
        })
}

fn resolve_iat_load_target(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    site: SsaOpSite,
    type_context: Option<&PreviewTypeContext>,
) -> Option<(u64, String)> {
    let ctx = type_context?;
    let mut visited = BTreeSet::new();
    let mut use_site = SsaUseSite {
        block: site.block,
        op: site.op,
        input: 0,
    };
    for _ in 0..8 {
        let pieces = ssa.operation_inputs.get(&use_site)?;
        if pieces.len() != 1 {
            return None;
        }
        let val_id = pieces[0].value;
        if !visited.insert(val_id) {
            return None;
        }
        let value = ssa.value(val_id)?;
        let SsaValueDefinition::Operation(def_site) = value.definition else {
            return None;
        };
        let def_op = pcode
            .blocks
            .get(def_site.block as usize)?
            .ops
            .get(def_site.op as usize)?;
        match def_op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt => {
                if def_op.opcode == PcodeOpcode::Copy
                    && let Some(in_vn) = def_op.inputs.first()
                    && !in_vn.is_constant
                    && !is_register_space_id(in_vn.space_id)
                    && !ctx.ambiguous_call_targets.contains(&in_vn.offset)
                    && let Some(target_ref) = ctx.iat_target_refs.get(&in_vn.offset)
                {
                    let copy_in = SsaUseSite {
                        block: def_site.block,
                        op: def_site.op,
                        input: 0,
                    };
                    let is_direct_entry_or_ram = match ssa.operation_inputs.get(&copy_in) {
                        None => true,
                        Some(in_pieces) => {
                            in_pieces.len() == 1
                                && ssa
                                    .value(in_pieces[0].value)
                                    .is_some_and(|v| v.definition == SsaValueDefinition::Input)
                        }
                    };
                    if is_direct_entry_or_ram {
                        return Some((in_vn.offset, sanitize_c_identifier(&target_ref.symbol)));
                    }
                }
                use_site = SsaUseSite {
                    block: def_site.block,
                    op: def_site.op,
                    input: 0,
                };
            }
            PcodeOpcode::Load => {
                let ptr_idx = if def_op.inputs.len() >= 2 { 1 } else { 0 };
                let ptr_vn = def_op.inputs.get(ptr_idx)?;
                let raw = eval_const_varnode(
                    pcode,
                    ssa,
                    def_site,
                    ptr_idx,
                    ptr_vn,
                    0,
                    &mut BTreeSet::new(),
                )?;
                let iat_addr = mask_to_bytes(raw as u64, ptr_vn.size);
                if ctx.ambiguous_call_targets.contains(&iat_addr) {
                    return None;
                }
                let target_ref = ctx.iat_target_refs.get(&iat_addr)?;
                return Some((iat_addr, sanitize_c_identifier(&target_ref.symbol)));
            }
            _ => return None,
        }
    }
    None
}

/// Resolve a `CallInd` whose target operand folds to a constant code address
/// (e.g. PC-relative `auipc + jalr` pairs) or loads from a known PE IAT slot.
pub(super) fn resolve_call_ind_target(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    site: SsaOpSite,
    op: &PcodeOp,
    type_context: Option<&PreviewTypeContext>,
) -> Option<(u64, String)> {
    if op.opcode != PcodeOpcode::CallInd {
        return None;
    }
    let vn = op.inputs.first()?;
    if let Some(raw) = eval_const_varnode(pcode, ssa, site, 0, vn, 0, &mut BTreeSet::new()) {
        let addr = mask_to_bytes(raw as u64, vn.size);
        if type_context.is_some_and(|ctx| ctx.ambiguous_call_targets.contains(&addr)) {
            return None;
        }
        let name = resolve_target_name_by_addr(addr, type_context)
            .unwrap_or_else(|| format!("sub_{addr:x}"));
        return Some((addr, name));
    }
    resolve_iat_load_target(pcode, ssa, site, type_context)
}

/// Returns `true` for integer zero-producing idioms (`x ^ x`, `x - x`) whose
/// operands are identical non-constant, non-RAM varnodes or identical SSA value
/// slices. Never applies to floating-point operations (NaN/Inf).
pub(super) fn is_self_cancelling_int_op(
    ssa: &NirScalarSsa,
    numbering: PcodeSpaceNumbering,
    site: SsaOpSite,
    op: &PcodeOp,
) -> bool {
    if !matches!(op.opcode, PcodeOpcode::IntXor | PcodeOpcode::IntSub) || op.inputs.len() < 2 {
        return false;
    }
    if !op.inputs[0].is_constant
        && !numbering.is_address_space(op.inputs[0].space_id)
        && op.inputs[0] == op.inputs[1]
    {
        return true;
    }
    let u0 = SsaUseSite {
        block: site.block,
        op: site.op,
        input: 0,
    };
    let u1 = SsaUseSite {
        block: site.block,
        op: site.op,
        input: 1,
    };
    matches!(
        (ssa.operation_inputs.get(&u0), ssa.operation_inputs.get(&u1)),
        (Some(p0), Some(p1))
            if !p0.is_empty()
                && p0.len() == p1.len()
                && p0.iter().zip(p1).all(|(a, b)| a.value == b.value)
    )
}

fn memory_reads_only_preserved_spills(
    ssa: &NirScalarSsa,
    load_site: SsaOpSite,
    preserved_spill_sites: &BTreeSet<SsaOpSite>,
) -> bool {
    let Some(mem_inputs) = ssa.memory_operation_inputs.get(&load_site) else {
        return false;
    };
    if mem_inputs.is_empty() {
        return false;
    }
    let mut visited = BTreeSet::new();
    let mut stack: Vec<_> = mem_inputs.iter().map(|p| p.value).collect();
    while let Some(mem_id) = stack.pop() {
        if !visited.insert(mem_id) {
            continue;
        }
        let Some(mem_val) = ssa.memory_value(mem_id) else {
            return false;
        };
        match mem_val.definition {
            SsaValueDefinition::Operation(st_site) => {
                if !preserved_spill_sites.contains(&st_site) {
                    return false;
                }
            }
            SsaValueDefinition::Input => return false,
            SsaValueDefinition::Phi { block } => {
                let Some(phis) = ssa.memory_phis.get(&block) else {
                    return false;
                };
                let Some(phi) = phis.iter().find(|p| p.output == mem_id) else {
                    return false;
                };
                if phi.operands.is_empty() {
                    return false;
                }
                for operand in &phi.operands {
                    stack.push(operand.value);
                }
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn value_is_preserved_spill_or_reload(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
    control: &ControlRegs,
    int_param_offsets: &[u64],
    float_param_offsets: &[u64],
    exact_stack_mem: &BTreeMap<SsaOpSite, (i64, u32)>,
    private_frame_limit: i64,
    preserved_spill_sites: &BTreeSet<SsaOpSite>,
    val_id: SsaValueId,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> bool {
    if depth >= 8 || !visiting.insert(val_id) {
        return false;
    }
    let ok = (|| {
        if classify_entry_spill_source(
            pcode,
            ssa,
            options,
            register_namer,
            control,
            int_param_offsets,
            float_param_offsets,
            true,
            val_id,
            0,
            &mut BTreeSet::new(),
        ) == Some(SpillKind::Preserved)
        {
            return true;
        }
        let Some(value) = ssa.value(val_id) else {
            return false;
        };
        let SsaValueDefinition::Operation(def_site) = value.definition else {
            return false;
        };
        let Some(op) = pcode
            .blocks
            .get(def_site.block as usize)
            .and_then(|b| b.ops.get(def_site.op as usize))
        else {
            return false;
        };
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt => {
                let use_site = SsaUseSite {
                    block: def_site.block,
                    op: def_site.op,
                    input: 0,
                };
                ssa.operation_inputs.get(&use_site).is_some_and(|pieces| {
                    !pieces.is_empty()
                        && pieces.iter().all(|p| {
                            value_is_preserved_spill_or_reload(
                                pcode,
                                ssa,
                                options,
                                register_namer,
                                control,
                                int_param_offsets,
                                float_param_offsets,
                                exact_stack_mem,
                                private_frame_limit,
                                preserved_spill_sites,
                                p.value,
                                depth + 1,
                                visiting,
                            )
                        })
                })
            }
            PcodeOpcode::Load => {
                exact_stack_mem
                    .get(&def_site)
                    .is_some_and(|&(load_off, _)| load_off < private_frame_limit)
                    && memory_reads_only_preserved_spills(ssa, def_site, preserved_spill_sites)
            }
            _ => false,
        }
    })();
    visiting.remove(&val_id);
    ok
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

pub(super) fn mask_to_bytes(val: u64, size: u32) -> u64 {
    let bits = size.saturating_mul(8);
    if bits == 0 {
        0
    } else if bits >= 64 {
        val
    } else {
        val & ((1u64 << bits) - 1)
    }
}

pub(super) fn sign_extend_bytes(val: u64, size: u32) -> i64 {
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

pub(super) fn eval_const_varnode(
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
    let val_id = if pieces.len() == 1 {
        pieces[0].value
    } else if !pieces.is_empty() {
        // Multi-lane constant (e.g. a 64-bit register split by a prior narrow read)
        // stays foldable when every piece comes from the same full-width defining op.
        let first_def = ssa.value(pieces[0].value)?.definition;
        let SsaValueDefinition::Operation(def_site) = first_def else {
            return None;
        };
        let def_out_size = pcode
            .blocks
            .get(def_site.block as usize)?
            .ops
            .get(def_site.op as usize)?
            .output
            .as_ref()?
            .size;
        if def_out_size != vn.size
            || !pieces.iter().all(|p| {
                ssa.value(p.value)
                    .is_some_and(|v| v.definition == first_def)
            })
        {
            return None;
        }
        pieces[0].value
    } else {
        return None;
    };
    eval_const_value(pcode, ssa, val_id, depth + 1, visiting)
}

pub(super) fn eval_const_value(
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
            PcodeOpcode::IntNegate if !op.inputs.is_empty() => {
                !mask_to_bytes(eval_in(0, visiting)? as u64, op.inputs[0].size)
            }
            PcodeOpcode::Int2Comp if !op.inputs.is_empty() => 0u64.wrapping_sub(mask_to_bytes(
                eval_in(0, visiting)? as u64,
                op.inputs[0].size,
            )),
            PcodeOpcode::SubPiece if op.inputs.len() >= 2 => {
                let a = mask_to_bytes(eval_in(0, visiting)? as u64, op.inputs[0].size);
                let drop_b = const_u64(&op.inputs[1]);
                if drop_b >= 8 { 0 } else { a >> (drop_b * 8) }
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
                        if is_call_return_address_scaffold_sub(pcode, options, def_site, op) {
                            in_stack(0, visiting)
                        } else {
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
                    }
                    _ => None,
                }
            }
        }
    })();
    visiting.remove(&val_id);
    res
}

fn exact_stack_offset_for_value(
    val_id: SsaValueId,
    exact_stack_offsets: &BTreeMap<SsaValueId, i64>,
    resolver: &mut PointerResolver<'_>,
) -> Option<i64> {
    if let Some(&off) = exact_stack_offsets.get(&val_id) {
        return Some(off);
    }
    let range = resolver.value(val_id)?;
    (range.exact && range.region == SsaMemoryRegion::Stack)
        .then(|| i64::try_from(range.maximum).ok())
        .flatten()
}

/// Resolve a `Load`/`Store` pointer operand to an exact signed stack offset,
/// using `ssa.dynamic_guards` first, then the loop-invariant fixed-point map
/// `exact_stack_offsets`, and falling back to bounded constant-folded stack
/// arithmetic (e.g. multi-register save-area offset formulas).
#[allow(clippy::too_many_arguments)]
fn resolve_exact_stack_offset(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    exact_stack_offsets: &BTreeMap<SsaValueId, i64>,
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
    if let Some(&off) = exact_stack_offsets.get(&pieces[0].value) {
        return Some(off);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpillKind {
    Preserved,
    Scratch,
}

fn classify_entry_spill_register(
    storage: SsaStorageKey,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
    control: &ControlRegs,
    int_param_offsets: &[u64],
    float_param_offsets: &[u64],
    in_private_frame: bool,
) -> Option<SpillKind> {
    if !is_register_space_id(storage.space_id) {
        return None;
    }
    if overlaps_any_offset(storage, int_param_offsets, options)
        || overlaps_any_offset(storage, float_param_offsets, options)
    {
        return None;
    }
    let vn = Varnode {
        space_id: storage.space_id,
        offset: storage.offset,
        size: storage.size,
        is_constant: false,
        constant_val: 0,
    };
    if control.is_control_storage(storage, register_namer)
        || register_namer.is_frame_pointer_varnode(&vn)
        || overlaps_any_offset(storage, &options.cspec_unaffected_offsets, options)
    {
        return Some(SpillKind::Preserved);
    }
    in_private_frame.then_some(SpillKind::Scratch)
}

#[allow(clippy::too_many_arguments)]
fn classify_entry_spill_source(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
    control: &ControlRegs,
    int_param_offsets: &[u64],
    float_param_offsets: &[u64],
    in_private_frame: bool,
    val_id: SsaValueId,
    depth: usize,
    visiting: &mut BTreeSet<SsaValueId>,
) -> Option<SpillKind> {
    if depth >= MAX_STACK_WALK_DEPTH || !visiting.insert(val_id) {
        return None;
    }
    let ok = (|| {
        let value = ssa.value(val_id)?;
        match value.definition {
            SsaValueDefinition::Input => classify_entry_spill_register(
                value.storage,
                options,
                register_namer,
                control,
                int_param_offsets,
                float_param_offsets,
                in_private_frame,
            ),
            SsaValueDefinition::Phi { .. } => None,
            SsaValueDefinition::Operation(def_site) => {
                let op = pcode
                    .blocks
                    .get(def_site.block as usize)?
                    .ops
                    .get(def_site.op as usize)?;
                if !matches!(
                    op.opcode,
                    PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt
                ) {
                    return None;
                }
                let use_site = SsaUseSite {
                    block: def_site.block,
                    op: def_site.op,
                    input: 0,
                };
                let pieces = ssa.operation_inputs.get(&use_site)?;
                if pieces.is_empty() {
                    return None;
                }
                let mut all_preserved = true;
                for piece in pieces {
                    let kind = classify_entry_spill_source(
                        pcode,
                        ssa,
                        options,
                        register_namer,
                        control,
                        int_param_offsets,
                        float_param_offsets,
                        in_private_frame,
                        piece.value,
                        depth + 1,
                        visiting,
                    )?;
                    if kind == SpillKind::Scratch {
                        all_preserved = false;
                    }
                }
                Some(if all_preserved {
                    SpillKind::Preserved
                } else {
                    SpillKind::Scratch
                })
            }
        }
    })();
    visiting.remove(&val_id);
    ok
}

fn value_is_float_def_chain(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
    root: SsaValueId,
) -> bool {
    let float_abi = float_bank_abi(options);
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
            SsaValueDefinition::Input => {
                if let Some(abi) = float_abi.as_ref()
                    && is_register_space_id(value.storage.space_id)
                    && matches!(value.storage.size, 2 | 4 | 8)
                    && let Some(hw) =
                        register_namer.hw_name_at(value.storage.offset, value.storage.size)
                    && abi.independent_float_param_carrier_for_name(&hw).is_some()
                {
                    return true;
                }
            }
            SsaValueDefinition::Phi { block } => {
                if let Some(phis) = ssa.phis.get(&block)
                    && let Some(phi) = phis.iter().find(|p| p.output == id)
                {
                    for operand in &phi.operands {
                        stack.push(operand.value);
                    }
                }
            }
            SsaValueDefinition::Operation(def_site) => {
                let Some(op) = pcode
                    .blocks
                    .get(def_site.block as usize)
                    .and_then(|b| b.ops.get(def_site.op as usize))
                else {
                    continue;
                };
                if is_float_producing_op(op.opcode) {
                    return true;
                }
                if matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast)
                    || (op.opcode == PcodeOpcode::SubPiece
                        && op
                            .inputs
                            .get(1)
                            .is_some_and(|v| v.is_constant && super::pieces::const_u64(v) == 0))
                {
                    let use_site = SsaUseSite {
                        block: def_site.block,
                        op: def_site.op,
                        input: 0,
                    };
                    if let Some(pieces) = ssa.operation_inputs.get(&use_site) {
                        for p in pieces {
                            stack.push(p.value);
                        }
                    }
                }
            }
        }
    }
    false
}

fn ranges_overlap(a_off: i64, a_sz: u32, b_off: i64, b_sz: u32) -> bool {
    let a_end = i128::from(a_off) + i128::from(a_sz);
    let b_end = i128::from(b_off) + i128::from(b_sz);
    i128::from(a_off) < b_end && i128::from(b_off) < a_end
}

fn push_transfer_target_inputs(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    control: &ControlRegs,
    register_namer: &RegisterNamer,
    site: SsaOpSite,
    live_values: &mut BTreeSet<SsaValueId>,
    worklist: &mut Vec<SsaValueId>,
) {
    let mut cur_site = site;
    let Some(mut cur_vn) = pcode
        .blocks
        .get(site.block as usize)
        .and_then(|b| b.ops.get(site.op as usize))
        .and_then(|op| op.inputs.first())
        .cloned()
    else {
        return;
    };
    if !control.is_non_sp_control_varnode(&cur_vn, register_namer) {
        push_use_inputs(ssa, site, 0, live_values, worklist);
        return;
    }
    for _ in 0..16 {
        let use_site = SsaUseSite {
            block: cur_site.block,
            op: cur_site.op,
            input: 0,
        };
        let Some(pieces) = ssa.operation_inputs.get(&use_site) else {
            break;
        };
        let Some(first) = pieces.first() else {
            break;
        };
        let Some(SsaValueDefinition::Operation(def_site)) =
            ssa.value(first.value).map(|v| v.definition)
        else {
            break;
        };
        let Some(def_op) = pcode
            .blocks
            .get(def_site.block as usize)
            .and_then(|b| b.ops.get(def_site.op as usize))
        else {
            break;
        };
        if !matches!(
            def_op.opcode,
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt
        ) {
            break;
        }
        let Some(src_vn) = def_op.inputs.first().cloned() else {
            break;
        };
        if src_vn.is_constant || !control.is_non_sp_control_varnode(&src_vn, register_namer) {
            push_use_inputs(ssa, def_site, 0, live_values, worklist);
            return;
        }
        cur_site = def_site;
        cur_vn = src_vn;
    }
    let _ = cur_vn;
    push_use_inputs(ssa, cur_site, 0, live_values, worklist);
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
    resolved_branch_inds: &BTreeMap<usize, ResolvedBranchInd>,
    tail_calls: &BTreeMap<usize, RecoveredTailCall>,
    ssa: &NirScalarSsa,
    selected_call_returns: &SelectedCallReturns,
    exact_stack_offsets: &BTreeMap<SsaValueId, i64>,
    numbering: PcodeSpaceNumbering,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    register_namer: &RegisterNamer,
    control: &ControlRegs,
    return_reaching: &BTreeMap<usize, ReturnReaching>,
) -> LiveSlice {
    let int_param_offsets: &[u64] = options
        .cspec_param_offsets
        .as_deref()
        .unwrap_or(&register_namer.int_param_offsets);
    let float_param_offsets: &[u64] = options.cspec_float_param_offsets.as_deref().unwrap_or(&[]);
    let private_frame_limit = stack_arg_base(options);
    let _word = options.pointer_size.max(1);

    let mut exact_stack_mem: BTreeMap<SsaOpSite, (i64, u32)> = BTreeMap::new();
    let mut candidate_spills: Vec<(SsaOpSite, i64, u32, bool)> = Vec::new();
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
                        exact_stack_offsets,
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
                        exact_stack_offsets,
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
                            let in_private_frame = off < private_frame_limit;
                            if let Some(pieces) = ssa.operation_inputs.get(&use_site)
                                && !pieces.is_empty()
                            {
                                let mut all_spill = true;
                                let mut is_preserved = true;
                                for p in pieces {
                                    match classify_entry_spill_source(
                                        pcode,
                                        ssa,
                                        options,
                                        register_namer,
                                        control,
                                        int_param_offsets,
                                        float_param_offsets,
                                        in_private_frame,
                                        p.value,
                                        0,
                                        &mut BTreeSet::new(),
                                    ) {
                                        Some(SpillKind::Preserved) => {}
                                        Some(SpillKind::Scratch) => is_preserved = false,
                                        None => {
                                            all_spill = false;
                                            break;
                                        }
                                    }
                                }
                                if all_spill {
                                    candidate_spills.push((site, off, val_vn.size, is_preserved));
                                    spill_sites.insert(site);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Monotone fixpoint: propagate preserved-register spills through
    // reload-to-re-spill pairs (e.g. tail-merged epilogue + prologue).
    let mut preserved_spill_sites: BTreeSet<SsaOpSite> = candidate_spills
        .iter()
        .filter_map(|&(site, _, _, is_preserved)| is_preserved.then_some(site))
        .collect();
    for _ in 0..4 {
        let mut added = Vec::new();
        for (&site, &(off, sz)) in &exact_stack_mem {
            if off >= private_frame_limit
                || !ssa.dynamic_guards.contains_key(&site)
                || spill_sites.contains(&site)
            {
                continue;
            }
            let Some(op) = pcode
                .blocks
                .get(site.block as usize)
                .and_then(|b| b.ops.get(site.op as usize))
            else {
                continue;
            };
            if op.opcode != PcodeOpcode::Store {
                continue;
            }
            let val_idx = op.inputs.len().saturating_sub(1);
            let use_site = SsaUseSite {
                block: site.block,
                op: site.op,
                input: val_idx as u32,
            };
            let Some(pieces) = ssa.operation_inputs.get(&use_site) else {
                continue;
            };
            if !pieces.is_empty()
                && pieces.iter().all(|p| {
                    value_is_preserved_spill_or_reload(
                        pcode,
                        ssa,
                        options,
                        register_namer,
                        control,
                        int_param_offsets,
                        float_param_offsets,
                        &exact_stack_mem,
                        private_frame_limit,
                        &preserved_spill_sites,
                        p.value,
                        0,
                        &mut BTreeSet::new(),
                    )
                })
            {
                added.push((site, off, sz));
            }
        }
        if added.is_empty() {
            break;
        }
        for (site, off, sz) in added {
            candidate_spills.push((site, off, sz, true));
            spill_sites.insert(site);
            preserved_spill_sites.insert(site);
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

    let is_scratch_covered_at_load =
        |spill_site: SsaOpSite, load_site: SsaOpSite, off: i64, sz: u32| -> bool {
            let end = i128::from(off) + i128::from(sz);
            exact_stack_mem.iter().any(|(&st_site, &(st_off, st_sz))| {
                if st_site.block != load_site.block
                    || st_site.op >= load_site.op
                    || (spill_site.block == load_site.block && st_site.op <= spill_site.op)
                    || spill_sites.contains(&st_site)
                {
                    return false;
                }
                let is_store = pcode
                    .blocks
                    .get(st_site.block as usize)
                    .and_then(|b| b.ops.get(st_site.op as usize))
                    .is_some_and(|op| op.opcode == PcodeOpcode::Store);
                is_store
                    && i128::from(st_off) <= i128::from(off)
                    && end <= i128::from(st_off) + i128::from(st_sz)
            })
        };

    let activate_spills_overlapping =
        |off: i64,
         sz: u32,
         load_site: Option<SsaOpSite>,
         live_ops: &mut BTreeSet<SsaOpSite>,
         live_values: &mut BTreeSet<SsaValueId>,
         worklist: &mut Vec<SsaValueId>,
         activated: &mut BTreeSet<SsaOpSite>| {
            for &(spill_site, s_off, s_sz, is_preserved) in &candidate_spills {
                if !ranges_overlap(off, sz, s_off, s_sz) {
                    continue;
                }
                if !is_preserved {
                    let Some(ls) = load_site else {
                        continue;
                    };
                    if is_scratch_covered_at_load(spill_site, ls, off, sz) {
                        continue;
                    }
                }
                if !activated.insert(spill_site) {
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
        if matches!(term_targets.get(block_idx), Some(SplitTermTarget::Return)) {
            if let Some(run) =
                return_reaching_run(block_idx, ssa, return_reaching, options, register_namer)
            {
                for (_, val_id) in run {
                    if live_values.insert(val_id) {
                        worklist.push(val_id);
                    }
                }
            } else if let Some(frun) =
                float_return_reaching_run(block_idx, ssa, return_reaching, options)
                && frun.iter().any(|&(_, vid)| {
                    value_is_float_def_chain(pcode, ssa, options, register_namer, vid)
                })
            {
                for (_, val_id) in frun {
                    if live_values.insert(val_id) {
                        worklist.push(val_id);
                    }
                }
            }
        }

        // 2b. Recovered switch selector root.
        if let Some(ResolvedBranchInd::Switch(sw)) = resolved_branch_inds.get(&block_idx)
            && live_values.insert(sw.selector_value)
        {
            worklist.push(sw.selector_value);
        }

        // 2c. Recovered tail-call argument roots (and escaped stack addresses).
        if let Some(tc) = tail_calls.get(&block_idx) {
            for arg in &tc.args {
                if let TailCallArg::Ssa(pieces) = arg {
                    for &(_, val_id) in pieces {
                        if live_values.insert(val_id) {
                            worklist.push(val_id);
                        }
                        if let Some(off) =
                            exact_stack_offset_for_value(val_id, exact_stack_offsets, &mut resolver)
                            && off != 0
                        {
                            escaped_stack_offsets.insert(off);
                            let escape_size = escape_size_for(off);
                            activate_spills_overlapping(
                                off,
                                escape_size,
                                None,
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

        // 2d. Unresolved indirect branch target (tail call or positional switch fallback).
        if matches!(
            term_targets.get(block_idx),
            Some(SplitTermTarget::IndirectBranch { .. })
        ) && !resolved_branch_inds.contains_key(&block_idx)
            && let Some(op_idx) = block.ops.len().checked_sub(1)
        {
            let last_site = SsaOpSite {
                block: block_idx as u32,
                op: op_idx as u32,
            };
            push_transfer_target_inputs(
                pcode,
                ssa,
                control,
                register_namer,
                last_site,
                &mut live_values,
                &mut worklist,
            );
        }

        for (op_idx, op) in block.ops.iter().enumerate() {
            let site = SsaOpSite {
                block: block_idx as u32,
                op: op_idx as u32,
            };

            // 3. Calls (`Call` / `CallInd`).
            if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                live_ops.insert(site);
                let effect = ssa.call_effects.get(&site);
                let has_effect_target = effect.is_some_and(|e| e.target.is_some());
                let resolved_ind_name = (op.opcode == PcodeOpcode::CallInd && !has_effect_target)
                    .then(|| {
                        resolve_call_ind_target(pcode, ssa, site, op, type_context)
                            .map(|(_, name)| name)
                    })
                    .flatten();
                if let Some(effect) = effect {
                    for arg in effective_call_args(
                        ssa,
                        selected_call_returns,
                        effect,
                        resolved_ind_name.as_deref(),
                        options,
                        type_context,
                        register_namer,
                    ) {
                        let EffectiveCallArg::Pieces(pieces) = arg else {
                            continue;
                        };
                        for piece in pieces {
                            if live_values.insert(piece.value) {
                                worklist.push(piece.value);
                            }
                            if let Some(off) = exact_stack_offset_for_value(
                                piece.value,
                                exact_stack_offsets,
                                &mut resolver,
                            ) && off != 0
                            {
                                escaped_stack_offsets.insert(off);
                                let escape_size = escape_size_for(off);
                                activate_spills_overlapping(
                                    off,
                                    escape_size,
                                    None,
                                    &mut live_ops,
                                    &mut live_values,
                                    &mut worklist,
                                    &mut activated_spills,
                                );
                            }
                        }
                    }
                }
                if op.opcode == PcodeOpcode::CallInd
                    && !has_effect_target
                    && resolved_ind_name.is_none()
                {
                    push_transfer_target_inputs(
                        pcode,
                        ssa,
                        control,
                        register_namer,
                        site,
                        &mut live_values,
                        &mut worklist,
                    );
                }
                continue;
            }

            // 4. Observable `CallOther` / `ValueUserOp` (pure values are demand-driven;
            // architectural-state writers stay observable without clobbering ABI regs).
            if matches!(op.opcode, PcodeOpcode::CallOther | PcodeOpcode::ValueUserOp) {
                let kind = classify_userop_effect(op, options);
                let is_observable = match kind {
                    UseropEffectKind::PureValue => false,
                    UseropEffectKind::ArchStateWrite => true,
                    UseropEffectKind::Ordered | UseropEffectKind::OpaqueCall => {
                        !is_terminal_callother_artifact(
                            pcode,
                            term_targets,
                            resolved_branch_inds,
                            block_idx,
                            op_idx,
                        )
                    }
                };
                if is_observable {
                    live_ops.insert(site);
                    for in_idx in 1..op.inputs.len() {
                        push_use_inputs(ssa, site, in_idx, &mut live_values, &mut worklist);
                    }
                    if let Some(effect) = ssa.call_effects.get(&site)
                        && matches!(effect.kind, SsaCallKind::Supervisor { .. })
                    {
                        for arg in effective_call_args(
                            ssa,
                            selected_call_returns,
                            effect,
                            None,
                            options,
                            type_context,
                            register_namer,
                        ) {
                            let EffectiveCallArg::Pieces(pieces) = arg else {
                                continue;
                            };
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
                                        None,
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
                            if let Some(off) = exact_stack_offset_for_value(
                                piece.value,
                                exact_stack_offsets,
                                &mut resolver,
                            ) && off != 0
                            {
                                escaped_stack_offsets.insert(off);
                                let escape_size = escape_size_for(off);
                                activate_spills_overlapping(
                                    off,
                                    escape_size,
                                    None,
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
                if is_terminal_callother_artifact(
                    pcode,
                    term_targets,
                    resolved_branch_inds,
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
                            Some(def_site),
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
                ) && let Some(off) =
                    exact_stack_offset_for_value(val_id, exact_stack_offsets, &mut resolver)
                    && off != 0
                {
                    escaped_stack_offsets.insert(off);
                    let escape_size = escape_size_for(off);
                    activate_spills_overlapping(
                        off,
                        escape_size,
                        None,
                        &mut live_ops,
                        &mut live_values,
                        &mut worklist,
                        &mut activated_spills,
                    );
                } else if matches!(op.opcode, PcodeOpcode::CallOther | PcodeOpcode::ValueUserOp) {
                    for in_idx in 1..op.inputs.len() {
                        push_use_inputs(ssa, def_site, in_idx, &mut live_values, &mut worklist);
                    }
                } else if !matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                    && !is_self_cancelling_int_op(ssa, numbering, def_site, op)
                {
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
