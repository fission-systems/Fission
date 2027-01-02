//! Pure SSA-driven P-code op, memory, call, and return lowering into flat PreHIR.
//!
//! Strictly ISA-agnostic (ADR 0009): endianness (`is_big_endian`), pointer width,
//! register spaces, calling-convention return offsets, and tracked constants all
//! come from `fission-cspec` and `MlilPreviewOptions`.

use std::collections::{BTreeMap, BTreeSet};

use fission_cspec::RegisterNamer;
use fission_midend_core::ir::{
    CallOrigin, MlilPreviewError, MlilPreviewOptions, NirScalarSsa, NirType, PreviewTypeContext,
    SsaAccessPiece, SsaCallKind, SsaCallSiteEffect, SsaDynamicGuardKind, SsaGuardRangePrecision,
    SsaMemoryRegion, SsaOpSite, SsaStorageKey, SsaUseSite, SsaValueDefinition, SsaValueId,
    StmtOrigin, sanitize_c_identifier,
};
use fission_midend_core::labels::{OPAQUE_INDIRECT_CALL, UNRECOVERED_ARGUMENT};
use fission_midend_prehir::{
    FlatTerm, PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp,
};
use fission_midend_ssa::dynamic_guards::{PointerResolver, is_call_return_address_scaffold_sub};
use fission_pcode_ir::block_cfg::signed_const_displacement;
use fission_pcode_ir::space::{PcodeSpaceNumbering, is_register_space_id};
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

use super::calls::{EffectiveCallArg, effective_call_args, is_call_clobber_value};
use super::cfg_split::SplitTermTarget;
use super::literals::LiteralResolver;
use super::liveness::{
    LiveSlice, eval_const_value, is_self_cancelling_int_op, is_terminal_callother_artifact,
    resolve_call_ind_target, resolve_target_name_by_addr,
};
use super::storage::{
    ControlRegs, V2Tables, float_type, is_entry_memory_load, register_width_at, sint_type,
    uint_type,
};
use super::switch::ResolvedBranchInd;

/// Extract the raw unsigned constant value of a constant varnode, masked to `vn.size` bytes.
pub(super) fn const_u64(vn: &Varnode) -> u64 {
    let raw = if vn.offset != 0 {
        vn.offset
    } else {
        vn.constant_val as u64
    };
    let bits = vn.size.saturating_mul(8);
    if bits == 0 {
        0
    } else if bits >= 64 {
        raw
    } else {
        raw & ((1u64 << bits) - 1)
    }
}

fn cast_expr(expr: PreHirExpr, ty: NirType) -> PreHirExpr {
    match &expr {
        PreHirExpr::Const(_, existing) if existing == &ty => expr,
        PreHirExpr::Cast { ty: existing, .. } if existing == &ty => expr,
        _ => PreHirExpr::Cast {
            ty,
            expr: Box::new(expr),
        },
    }
}

fn expr_type_width(expr: &PreHirExpr, tables: &V2Tables) -> Option<u32> {
    match expr {
        PreHirExpr::Var(name) => tables
            .bindings
            .iter()
            .find(|b| b.name == *name)
            .and_then(|b| match b.ty {
                NirType::Int { bits, .. } | NirType::Float { bits } => Some(bits.div_ceil(8)),
                NirType::Bool => Some(1),
                _ => None,
            }),
        PreHirExpr::Const(_, ty)
        | PreHirExpr::Cast { ty, .. }
        | PreHirExpr::Unary { ty, .. }
        | PreHirExpr::Binary { ty, .. }
        | PreHirExpr::Select { ty, .. }
        | PreHirExpr::Call { ty, .. }
        | PreHirExpr::Load { ty, .. }
        | PreHirExpr::FieldAccess { ty, .. } => match ty {
            NirType::Int { bits, .. } | NirType::Float { bits } => Some(bits.div_ceil(8)),
            NirType::Bool => Some(1),
            _ => None,
        },
        PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::PtrOffset { .. } => Some(8),
        PreHirExpr::Index { elem_ty, .. } => match elem_ty {
            NirType::Int { bits, .. } | NirType::Float { bits } => Some(bits.div_ceil(8)),
            NirType::Bool => Some(1),
            _ => None,
        },
        PreHirExpr::AggregateCopy { size, .. } => Some(*size),
    }
}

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
fn value_reaches_entry_input(ssa: &NirScalarSsa, root: SsaValueId) -> bool {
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

/// One argument recovered for a tail call terminator.
#[derive(Debug, Clone)]
pub(super) enum TailCallArg {
    Ssa(Vec<(SsaStorageKey, SsaValueId)>),
    EntryParamSlot(usize),
}

fn coerce_float_operand(expr: PreHirExpr, vn: &Varnode) -> PreHirExpr {
    let fty = float_type(vn.size);
    if !matches!(fty, NirType::Unknown)
        && let PreHirExpr::Const(bits, NirType::Int { .. } | NirType::Unknown) = expr
    {
        return PreHirExpr::Const(bits, fty);
    }
    expr
}

pub(super) fn is_pure_intrinsic_target(target: &str) -> bool {
    matches!(
        target,
        "__carry" | "__scarry" | "__sborrow" | "__popcount" | "__lzcnt" | "__isnan"
    )
}

fn expr_contains_call(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { target, args, .. } => {
            !is_pure_intrinsic_target(target) || args.iter().any(expr_contains_call)
        }
        PreHirExpr::Unary { expr, .. } | PreHirExpr::Cast { expr, .. } => expr_contains_call(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_contains_call(lhs) || expr_contains_call(rhs),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_contains_call(cond)
                || expr_contains_call(then_expr)
                || expr_contains_call(else_expr)
        }
        PreHirExpr::Load { ptr, .. } => expr_contains_call(ptr),
        _ => false,
    }
}

/// Complete recovered metadata for a block exiting through a tail call.
#[derive(Debug, Clone)]
pub(super) struct RecoveredTailCall {
    pub target_name: Option<String>,
    pub origin: Option<CallOrigin>,
    pub stmt_origin: StmtOrigin,
    pub args: Vec<TailCallArg>,
    pub returns_void: bool,
}

fn select_written_run(
    pieces: &[(SsaStorageKey, SsaValueId)],
    base_off: u64,
    width: u32,
    is_big_endian: bool,
) -> Vec<(SsaStorageKey, SsaValueId)> {
    let end = base_off.saturating_add(u64::from(width));
    let mut sorted = pieces.to_vec();
    sorted.sort_by_key(|(s, _)| s.offset);
    let mut run = Vec::new();
    let mut total_bytes = 0u32;
    if is_big_endian {
        let mut cursor = end;
        for &(storage, val_id) in sorted.iter().rev() {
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
        for &(storage, val_id) in &sorted {
            if storage.offset == cursor
                && storage.offset.saturating_add(u64::from(storage.size)) <= end
            {
                run.push((storage, val_id));
                total_bytes = total_bytes.saturating_add(storage.size);
                cursor = storage.offset.saturating_add(u64::from(storage.size));
            }
        }
    }
    if total_bytes == 0 || total_bytes > 8 {
        Vec::new()
    } else {
        run
    }
}

/// Walk the dominator tree once to snapshot reaching SSA values for all
/// integer argument registers at every direct or constant-indirect tail call.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_tail_call_reaching_values(
    pcode: &PcodeFunction,
    term_targets: &[SplitTermTarget],
    resolved_branch_inds: &BTreeMap<usize, ResolvedBranchInd>,
    ssa: &NirScalarSsa,
    idom: &[Option<usize>],
    active_reg_space: u64,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    register_namer: &RegisterNamer,
    func_returns_void: bool,
) -> BTreeMap<usize, RecoveredTailCall> {
    let mut tail_targets: BTreeMap<usize, Option<u64>> = BTreeMap::new();
    for (block_idx, term) in term_targets.iter().enumerate() {
        match term {
            SplitTermTarget::TailBranch { addr } => {
                tail_targets.insert(block_idx, Some(*addr));
            }
            SplitTermTarget::IndirectBranch { targets } => {
                match resolved_branch_inds.get(&block_idx) {
                    Some(ResolvedBranchInd::TailCall { addr }) => {
                        tail_targets.insert(block_idx, Some(*addr));
                    }
                    None if targets.is_empty() => {
                        tail_targets.insert(block_idx, None);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    if tail_targets.is_empty() {
        return BTreeMap::new();
    }

    let int_param_offsets: &[u64] = options
        .cspec_param_offsets
        .as_deref()
        .unwrap_or(&register_namer.int_param_offsets);
    let slot_ranges: Vec<(u64, u32, u64)> = int_param_offsets
        .iter()
        .map(|&off| {
            let w = register_width_at(off, options);
            (off, w, off.saturating_add(u64::from(w)))
        })
        .collect();
    let is_arg_storage = |s: SsaStorageKey| {
        s.space_id == active_reg_space
            && slot_ranges.iter().any(|&(off, _, end)| {
                s.offset < end && off < s.offset.saturating_add(u64::from(s.size))
            })
    };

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
        .filter(|(s, _)| is_arg_storage(**s))
        .map(|(&s, &id)| (s, vec![id]))
        .collect();
    let mut snaps: BTreeMap<usize, Vec<(SsaStorageKey, SsaValueId)>> = BTreeMap::new();

    #[allow(clippy::too_many_arguments)]
    fn walk(
        block: usize,
        pcode: &PcodeFunction,
        term_targets: &[SplitTermTarget],
        resolved_branch_inds: &BTreeMap<usize, ResolvedBranchInd>,
        tail_addrs: &BTreeMap<usize, Option<u64>>,
        ssa: &NirScalarSsa,
        children: &[Vec<usize>],
        is_arg_storage: &impl Fn(SsaStorageKey) -> bool,
        stacks: &mut BTreeMap<SsaStorageKey, Vec<SsaValueId>>,
        snaps: &mut BTreeMap<usize, Vec<(SsaStorageKey, SsaValueId)>>,
    ) {
        let mut pushed = Vec::new();
        if let Some(phis) = ssa.phis.get(&(block as u32)) {
            for phi in phis {
                if is_arg_storage(phi.storage) {
                    stacks.entry(phi.storage).or_default().push(phi.output);
                    pushed.push(phi.storage);
                }
            }
        }
        if let Some(pcode_block) = pcode.blocks.get(block) {
            let last_idx = pcode_block.ops.len().checked_sub(1);
            for (op_idx, op) in pcode_block.ops.iter().enumerate() {
                if tail_addrs.contains_key(&block)
                    && last_idx == Some(op_idx)
                    && matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::BranchInd)
                {
                    let snap = stacks
                        .iter()
                        .filter_map(|(&s, st)| Some((s, *st.last()?)))
                        .collect();
                    snaps.insert(block, snap);
                }
                let site = SsaOpSite {
                    block: block as u32,
                    op: op_idx as u32,
                };
                if let Some(outputs) = ssa.operation_outputs.get(&site) {
                    for piece in outputs {
                        if let Some(val) = ssa.value(piece.value)
                            && is_arg_storage(val.storage)
                        {
                            stacks.entry(val.storage).or_default().push(piece.value);
                            pushed.push(val.storage);
                        }
                    }
                }
                if !is_terminal_callother_artifact(
                    pcode,
                    term_targets,
                    resolved_branch_inds,
                    block,
                    op_idx,
                ) && let Some(effect) = ssa.call_effects.get(&site)
                {
                    for pieces in &effect.return_outputs {
                        for piece in pieces {
                            if let Some(val) = ssa.value(piece.value)
                                && is_arg_storage(val.storage)
                            {
                                stacks.entry(val.storage).or_default().push(piece.value);
                                pushed.push(val.storage);
                            }
                        }
                    }
                    for &clob_id in &effect.clobber_outputs {
                        if let Some(val) = ssa.value(clob_id)
                            && is_arg_storage(val.storage)
                        {
                            stacks.entry(val.storage).or_default().push(clob_id);
                            pushed.push(val.storage);
                        }
                    }
                }
            }
        }
        for &child in &children[block] {
            walk(
                child,
                pcode,
                term_targets,
                resolved_branch_inds,
                tail_addrs,
                ssa,
                children,
                is_arg_storage,
                stacks,
                snaps,
            );
        }
        for storage in pushed.into_iter().rev() {
            if let Some(st) = stacks.get_mut(&storage) {
                st.pop();
            }
        }
    }

    for root in roots {
        walk(
            root,
            pcode,
            term_targets,
            resolved_branch_inds,
            &tail_targets,
            ssa,
            &children,
            &is_arg_storage,
            &mut stacks,
            &mut snaps,
        );
    }

    let mut out = BTreeMap::new();
    for (block_idx, maybe_addr) in tail_targets {
        let last_op = pcode.blocks.get(block_idx).and_then(|b| b.ops.last());
        let origin = last_op.map(|op| CallOrigin {
            instruction_address: op.address,
            pcode_sequence: op.seq_num,
        });
        let stmt_origin = last_op.map_or(StmtOrigin::NONE, |op| StmtOrigin::at(op.address));

        // Indirect `BranchInd` directly consuming a same-block `CallOther`
        // (e.g. trap / `invalidInstructionException`) carries no ABI arguments.
        let is_callother_trap = maybe_addr.is_none()
            && pcode.blocks.get(block_idx).is_some_and(|b| {
                b.ops.len().checked_sub(1).is_some_and(|last_idx| {
                    let use_site = SsaUseSite {
                        block: block_idx as u32,
                        op: last_idx as u32,
                        input: 0,
                    };
                    ssa.operation_inputs.get(&use_site).is_some_and(|pieces| {
                        pieces.iter().any(|p| {
                            matches!(
                                ssa.value(p.value).map(|v| v.definition),
                                Some(SsaValueDefinition::Operation(def_site))
                                    if def_site.block == block_idx as u32
                                        && b.ops
                                            .get(def_site.op as usize)
                                            .is_some_and(|op| op.opcode == PcodeOpcode::CallOther)
                            )
                        })
                    })
                })
            });
        if is_callother_trap {
            out.insert(
                block_idx,
                RecoveredTailCall {
                    target_name: None,
                    origin,
                    stmt_origin,
                    args: Vec::new(),
                    returns_void: false,
                },
            );
            continue;
        }

        let target_name = maybe_addr.map(|addr| {
            resolve_target_name_by_addr(addr, type_context)
                .unwrap_or_else(|| format!("sub_{addr:x}"))
        });
        let proto_summary = target_name
            .as_deref()
            .and_then(|name| type_context?.call_prototype_summaries.get(name));
        let returns_void = func_returns_void
            || target_name.as_deref().is_some_and(|name| {
                proto_summary.is_some_and(|p| p.returns_void)
                    || type_context
                        .and_then(|ctx| ctx.call_result_is_source_value.get(name).copied())
                        == Some(false)
            });
        let locked = proto_summary.and_then(|p| p.locked_exact_arity);
        let proven_min = proto_summary.and_then(|p| p.proven_min_arity).unwrap_or(0);
        let snap = snaps.get(&block_idx).map(Vec::as_slice).unwrap_or(&[]);

        let mut written_arity = 0usize;
        for (slot_idx, &(off, _, end)) in slot_ranges.iter().enumerate() {
            let any_written = snap.iter().any(|&(s, val_id)| {
                s.offset < end
                    && off < s.offset.saturating_add(u64::from(s.size))
                    && value_is_written(ssa, val_id)
                    && !is_call_clobber_value(ssa, val_id)
            });
            if any_written {
                written_arity = slot_idx + 1;
            }
        }
        let arity = locked
            .unwrap_or_else(|| written_arity.max(proven_min))
            .min(slot_ranges.len());

        let mut args = Vec::with_capacity(arity);
        for (slot_idx, &(off, width, end)) in slot_ranges.iter().enumerate().take(arity) {
            let mut slot_written = Vec::new();
            let mut slot_inputs = Vec::new();
            for &(s, val_id) in snap {
                if s.offset < end
                    && off < s.offset.saturating_add(u64::from(s.size))
                    && !is_call_clobber_value(ssa, val_id)
                {
                    if value_is_written(ssa, val_id) {
                        slot_written.push((s, val_id));
                    } else {
                        slot_inputs.push((s, val_id));
                    }
                }
            }
            if !slot_written.is_empty() {
                let run = select_written_run(&slot_written, off, width, options.is_big_endian);
                if !run.is_empty() {
                    args.push(TailCallArg::Ssa(run));
                } else {
                    slot_written.sort_by_key(|(s, _)| s.offset);
                    args.push(TailCallArg::Ssa(slot_written));
                }
            } else if !slot_inputs.is_empty() {
                slot_inputs.sort_by_key(|(s, _)| s.offset);
                args.push(TailCallArg::Ssa(slot_inputs));
            } else if locked.is_some() || slot_idx < proven_min {
                args.push(TailCallArg::EntryParamSlot(slot_idx));
            } else {
                break;
            }
        }

        out.insert(
            block_idx,
            RecoveredTailCall {
                target_name,
                origin,
                stmt_origin,
                args,
                returns_void,
            },
        );
    }
    out
}

fn value_is_provably_zero(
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
    let zero = (|| {
        let val = ssa.value(val_id)?;
        let ok = match val.definition {
            SsaValueDefinition::Input => false,
            SsaValueDefinition::Phi { block } => ssa
                .phis
                .get(&block)
                .and_then(|phis| phis.iter().find(|p| p.output == val_id))
                .is_some_and(|phi| {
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
                }),
            SsaValueDefinition::Operation(def_site) => {
                let op = pcode
                    .blocks
                    .get(def_site.block as usize)?
                    .ops
                    .get(def_site.op as usize)?;
                if op.opcode == PcodeOpcode::IntZExt
                    && let Some(out) = op.output.as_ref()
                    && let Some(in_vn) = op.inputs.first()
                    && in_vn.size < out.size
                {
                    let upper_half = if is_big_endian {
                        val.storage
                            .offset
                            .saturating_add(u64::from(val.storage.size))
                            <= out.offset.saturating_add(u64::from(out.size - in_vn.size))
                    } else {
                        val.storage.offset >= out.offset.saturating_add(u64::from(in_vn.size))
                    };
                    if upper_half {
                        return Some(true);
                    }
                }
                if is_self_cancelling_int_op(ssa, numbering, def_site, op) {
                    return Some(true);
                }
                if matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast)
                    && let Some(in_vn) = op.inputs.first()
                {
                    if in_vn.is_constant && const_u64(in_vn) == 0 {
                        return Some(true);
                    }
                    let use_site = SsaUseSite {
                        block: def_site.block,
                        op: def_site.op,
                        input: 0,
                    };
                    if let Some(pieces) = ssa.operation_inputs.get(&use_site)
                        && !pieces.is_empty()
                        && pieces.iter().all(|p| {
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
                    {
                        return Some(true);
                    }
                }
                ssa.operation_outputs
                    .get(&def_site)
                    .is_some_and(|p| p.len() == 1)
                    && eval_const_value(pcode, ssa, val_id, 0, &mut BTreeSet::new()) == Some(0)
            }
        };
        Some(ok)
    })()
    .unwrap_or(false);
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

/// Walk the dominator tree once to snapshot reaching SSA values of the primary
/// (and optional float) ABI return register at every block ending in `Return`.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_return_reaching_values(
    pcode: &PcodeFunction,
    term_targets: &[SplitTermTarget],
    resolved_branch_inds: &BTreeMap<usize, ResolvedBranchInd>,
    ssa: &NirScalarSsa,
    idom: &[Option<usize>],
    active_reg_space: u64,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    register_namer: &RegisterNamer,
) -> BTreeMap<usize, ReturnReaching> {
    let primary_off = primary_return_offset(options, register_namer);
    let float_off =
        float_return_offset(options, register_namer).filter(|&off| primary_off != Some(off));
    let primary_range = primary_off.map(|off| {
        let w = register_width_at(off, options);
        (off, w, off.saturating_add(u64::from(w)))
    });
    let float_range = float_off.map(|off| {
        let w = register_width_at(off, options);
        (off, w, off.saturating_add(u64::from(w)))
    });
    if primary_range.is_none() && float_range.is_none() {
        return BTreeMap::new();
    }
    let primary_span = primary_range.map(|(off, _, end)| (off, end));
    let float_span = float_range.map(|(off, _, end)| (off, end));
    let matches_range = |s: SsaStorageKey, r: Option<(u64, u64)>| {
        r.is_some_and(|(off, end)| {
            s.space_id == active_reg_space
                && s.offset < end
                && off < s.offset.saturating_add(u64::from(s.size))
        })
    };
    let is_ret_storage =
        |s: SsaStorageKey| matches_range(s, primary_span) || matches_range(s, float_span);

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
        .filter(|(s, _)| is_ret_storage(**s))
        .map(|(&s, &id)| (s, vec![id]))
        .collect();
    let mut out = BTreeMap::new();

    #[allow(clippy::too_many_arguments)]
    fn walk(
        block: usize,
        pcode: &PcodeFunction,
        term_targets: &[SplitTermTarget],
        resolved_branch_inds: &BTreeMap<usize, ResolvedBranchInd>,
        ssa: &NirScalarSsa,
        children: &[Vec<usize>],
        primary_range: Option<(u64, u64)>,
        float_range: Option<(u64, u64)>,
        active_reg_space: u64,
        stacks: &mut BTreeMap<SsaStorageKey, Vec<SsaValueId>>,
        out: &mut BTreeMap<usize, ReturnReaching>,
    ) {
        let matches = |s: SsaStorageKey, r: Option<(u64, u64)>| {
            r.is_some_and(|(off, end)| {
                s.space_id == active_reg_space
                    && s.offset < end
                    && off < s.offset.saturating_add(u64::from(s.size))
            })
        };
        let is_ret = |s: SsaStorageKey| matches(s, primary_range) || matches(s, float_range);
        let mut pushed = Vec::new();
        if let Some(phis) = ssa.phis.get(&(block as u32)) {
            for phi in phis {
                if is_ret(phi.storage) {
                    stacks.entry(phi.storage).or_default().push(phi.output);
                    pushed.push(phi.storage);
                }
            }
        }
        if let Some(pcode_block) = pcode.blocks.get(block) {
            for (op_idx, op) in pcode_block.ops.iter().enumerate() {
                if op.opcode == PcodeOpcode::Return {
                    let mut primary = Vec::new();
                    let mut float = Vec::new();
                    for (&s, st) in stacks.iter() {
                        let Some(&vid) = st.last() else { continue };
                        if matches(s, primary_range) {
                            primary.push((s, vid));
                        } else if matches(s, float_range) {
                            float.push((s, vid));
                        }
                    }
                    out.insert(
                        block,
                        ReturnReaching {
                            primary,
                            float,
                            primary_run: None,
                            float_run: None,
                        },
                    );
                }
                let site = SsaOpSite {
                    block: block as u32,
                    op: op_idx as u32,
                };
                if let Some(outputs) = ssa.operation_outputs.get(&site) {
                    for piece in outputs {
                        if let Some(val) = ssa.value(piece.value)
                            && is_ret(val.storage)
                        {
                            stacks.entry(val.storage).or_default().push(piece.value);
                            pushed.push(val.storage);
                        }
                    }
                }
                if !is_terminal_callother_artifact(
                    pcode,
                    term_targets,
                    resolved_branch_inds,
                    block,
                    op_idx,
                ) && let Some(effect) = ssa.call_effects.get(&site)
                {
                    for pieces in &effect.return_outputs {
                        for piece in pieces {
                            if let Some(val) = ssa.value(piece.value)
                                && is_ret(val.storage)
                            {
                                stacks.entry(val.storage).or_default().push(piece.value);
                                pushed.push(val.storage);
                            }
                        }
                    }
                    for &clob_id in &effect.clobber_outputs {
                        if let Some(val) = ssa.value(clob_id)
                            && is_ret(val.storage)
                        {
                            stacks.entry(val.storage).or_default().push(clob_id);
                            pushed.push(val.storage);
                        }
                    }
                }
            }
        }
        for &child in &children[block] {
            walk(
                child,
                pcode,
                term_targets,
                resolved_branch_inds,
                ssa,
                children,
                primary_range,
                float_range,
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

    for root in roots {
        walk(
            root,
            pcode,
            term_targets,
            resolved_branch_inds,
            ssa,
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
    let explicit_void = hint_ret.is_some_and(|t| t.eq_ignore_ascii_case("void"));
    let explicit_non_void =
        hint_ret.is_some_and(|t| !t.is_empty() && !t.eq_ignore_ascii_case("void"));
    if explicit_void {
        return out;
    }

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
                options.is_big_endian,
                require_primary_all_paths,
            );
            if entry.primary_run.is_none() {
                any_primary_missing = true;
            }
        }
        if let Some((off, w, _)) = float_range {
            entry.float_run = contiguous_written_run(
                &entry.float,
                off,
                w,
                ssa,
                options.is_big_endian,
                require_float_all_paths,
            );
            if entry.float_run.is_none() {
                any_float_missing = true;
            }
        }
    }
    if require_primary_all_paths && any_primary_missing {
        for entry in out.values_mut() {
            entry.primary_run = None;
        }
    }
    if require_float_all_paths && any_float_missing {
        for entry in out.values_mut() {
            entry.float_run = None;
        }
    }
    if !hint_declares_wide_return(hint_ret) && out.values().any(|e| e.primary_run.is_some()) {
        let numbering = PcodeSpaceNumbering::detect(pcode);
        loop {
            let can_trim = out
                .values()
                .filter_map(|e| e.primary_run.as_ref())
                .all(|run| {
                    if run.len() < 2 {
                        return false;
                    }
                    let msb = if options.is_big_endian {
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
                            options.is_big_endian,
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
                    if options.is_big_endian {
                        run.remove(0);
                    } else {
                        run.pop();
                    }
                }
            }
        }
    }
    out
}

fn extract_subrange_expr(
    var_name: String,
    whole_base: u64,
    whole_bytes: u32,
    read_base: u64,
    read_bytes: u32,
    is_big_endian: bool,
) -> PreHirExpr {
    if read_base == whole_base && read_bytes == whole_bytes {
        return PreHirExpr::Var(var_name);
    }
    let rel_off = read_base.saturating_sub(whole_base);
    let shift_bytes = if is_big_endian {
        u64::from(whole_bytes)
            .saturating_sub(rel_off)
            .saturating_sub(u64::from(read_bytes))
    } else {
        rel_off
    };
    let mut expr = PreHirExpr::Var(var_name);
    if shift_bytes > 0 {
        let whole_ty = uint_type(whole_bytes);
        expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(cast_expr(expr, whole_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(
                (shift_bytes * 8) as i64,
                whole_ty.clone(),
            )),
            ty: whole_ty,
        };
    }
    cast_expr(expr, uint_type(read_bytes))
}

fn contiguous_single_space_span(
    pieces: &[(SsaStorageKey, SsaValueId)],
    base_offset: Option<u64>,
    total_bytes: u32,
) -> Option<(u64, u64)> {
    if pieces.is_empty() || total_bytes == 0 || total_bytes > 16 {
        return None;
    }
    let space_id = pieces[0].0.space_id;
    if pieces.iter().any(|(s, _)| s.space_id != space_id) {
        return None;
    }
    let mut sorted: Vec<SsaStorageKey> = pieces.iter().map(|(s, _)| *s).collect();
    sorted.sort_by_key(|s| s.offset);
    let read_base = base_offset.unwrap_or(sorted[0].offset);
    let mut cursor = read_base;
    let mut sum = 0u32;
    for s in sorted {
        if s.size == 0 || s.offset != cursor {
            return None;
        }
        cursor = cursor.saturating_add(u64::from(s.size));
        sum = sum.saturating_add(s.size);
    }
    (sum == total_bytes).then_some((space_id, read_base))
}

/// Assemble a multi-piece SSA expression honoring target byte order.
/// When every piece comes contiguously from the same formal parameter or the
/// same pre-allocated whole operation output, reads the whole binding directly.
fn assemble_pieces(
    pieces: &[(SsaStorageKey, SsaValueId)],
    base_offset: Option<u64>,
    ssa: &NirScalarSsa,
    tables: &V2Tables,
    is_big_endian: bool,
    total_bytes: u32,
) -> Option<PreHirExpr> {
    if pieces.is_empty() {
        return None;
    }
    if pieces.len() == 1 {
        let binding_id = tables.binding_for_value(pieces[0].1)?;
        return Some(PreHirExpr::Var(tables.binding_name(binding_id).to_string()));
    }
    if let Some((space_id, read_base)) =
        contiguous_single_space_span(pieces, base_offset, total_bytes)
    {
        let read_end = u128::from(read_base) + u128::from(total_bytes);
        if space_id == tables.active_reg_space
            && pieces.iter().all(|&(_, vid)| {
                ssa.value(vid)
                    .is_some_and(|v| v.definition == SsaValueDefinition::Input)
            })
            && let Some(&(_, param_off, param_width, param_bid)) =
                tables.reg_param_bindings.iter().find(|&&(_, off, sz, _)| {
                    u128::from(read_base) >= u128::from(off)
                        && read_end <= u128::from(off) + u128::from(sz)
                })
        {
            return Some(extract_subrange_expr(
                tables.binding_name(param_bid).to_string(),
                param_off,
                param_width,
                read_base,
                total_bytes,
                is_big_endian,
            ));
        }
        let first_def = ssa.value(pieces[0].1).map(|v| v.definition);
        if let Some(SsaValueDefinition::Operation(def_site)) = first_def
            && pieces.iter().all(|&(_, vid)| {
                ssa.value(vid)
                    .is_some_and(|v| v.definition == SsaValueDefinition::Operation(def_site))
            })
            && let Some(whole) = tables.lookup_whole_op_output(def_site)
            && whole.space_id == space_id
            && u128::from(read_base) >= u128::from(whole.base_offset)
            && read_end <= u128::from(whole.base_offset) + u128::from(whole.total_bytes)
            && pieces
                .iter()
                .all(|(_, vid)| whole.piece_values.contains(vid))
        {
            return Some(extract_subrange_expr(
                tables.binding_name(whole.binding).to_string(),
                whole.base_offset,
                whole.total_bytes,
                read_base,
                total_bytes,
                is_big_endian,
            ));
        }
    }
    let min_off = base_offset.or_else(|| pieces.iter().map(|(s, _)| s.offset).min())?;
    let target_ty = uint_type(total_bytes);
    let mut acc: Option<PreHirExpr> = None;
    for &(storage, val_id) in pieces {
        let binding_id = tables.binding_for_value(val_id)?;
        let rel_off = storage.offset.saturating_sub(min_off);
        let shift_bytes = if is_big_endian {
            u64::from(total_bytes)
                .saturating_sub(rel_off)
                .saturating_sub(u64::from(storage.size))
        } else {
            rel_off
        };
        let piece_var = PreHirExpr::Var(tables.binding_name(binding_id).to_string());
        let piece_unsigned = if storage.size < total_bytes {
            cast_expr(piece_var, uint_type(storage.size))
        } else {
            piece_var
        };
        let mut piece_expr = cast_expr(piece_unsigned, target_ty.clone());
        if shift_bytes > 0 {
            piece_expr = PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(piece_expr),
                rhs: Box::new(PreHirExpr::Const(
                    (shift_bytes * 8) as i64,
                    target_ty.clone(),
                )),
                ty: target_ty.clone(),
            };
        }
        acc = Some(match acc {
            None => piece_expr,
            Some(prev) => PreHirExpr::Binary {
                op: PreHirBinaryOp::Or,
                lhs: Box::new(prev),
                rhs: Box::new(piece_expr),
                ty: target_ty.clone(),
            },
        });
    }
    acc
}

fn contiguous_written_run(
    snap: &[(SsaStorageKey, SsaValueId)],
    base_off: u64,
    width: u32,
    ssa: &NirScalarSsa,
    is_big_endian: bool,
    require_all_paths_written: bool,
) -> Option<Vec<(SsaStorageKey, SsaValueId)>> {
    let end = base_off.saturating_add(u64::from(width));
    let mut written: Vec<(SsaStorageKey, SsaValueId)> = snap
        .iter()
        .copied()
        .filter(|(_, val_id)| {
            value_is_written(ssa, *val_id)
                && !is_call_clobber_value(ssa, *val_id)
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

/// Context for lowering one function's ops into flat PreHIR statements.
pub(super) struct OpLowerer<'a> {
    pub pcode: &'a PcodeFunction,
    pub ssa: &'a NirScalarSsa,
    pub numbering: PcodeSpaceNumbering,
    pub liveness: &'a LiveSlice,
    pub exact_stack_offsets: &'a BTreeMap<SsaValueId, i64>,
    pub options: &'a MlilPreviewOptions,
    pub type_context: Option<&'a PreviewTypeContext>,
    pub register_namer: &'a RegisterNamer,
    pub control: &'a ControlRegs,
    pub tables: &'a mut V2Tables,
    pub resolver: PointerResolver<'a>,
    pub literals: LiteralResolver<'a>,
}

impl<'a> OpLowerer<'a> {
    fn exact_stack_addr_for_values(&mut self, value_ids: &[SsaValueId]) -> Option<PreHirExpr> {
        if value_ids.is_empty() {
            return None;
        }
        let mut common_offset: Option<i64> = None;
        for &val_id in value_ids {
            let offset = if let Some(&off) = self.exact_stack_offsets.get(&val_id) {
                off
            } else {
                let range = self.resolver.value(val_id)?;
                if !range.exact || range.region != SsaMemoryRegion::Stack {
                    return None;
                }
                i64::try_from(range.maximum).ok()?
            };
            if offset == 0 {
                return None;
            }
            match common_offset {
                None => common_offset = Some(offset),
                Some(prev) if prev == offset => {}
                Some(_) => return None,
            }
        }
        let slot_id = self.tables.stack_slot_by_offset(common_offset?)?;
        Some(PreHirExpr::AddressOfLocal(
            self.tables.binding_name(slot_id).to_string(),
        ))
    }

    fn exact_stack_addr_for_pieces(&mut self, pieces: &[SsaAccessPiece]) -> Option<PreHirExpr> {
        let ids: Vec<SsaValueId> = pieces.iter().map(|p| p.value).collect();
        self.exact_stack_addr_for_values(&ids)
    }

    fn lower_tail_call_args(
        &mut self,
        tc: &RecoveredTailCall,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        let mut args = Vec::with_capacity(tc.args.len());
        for arg in &tc.args {
            match arg {
                TailCallArg::Ssa(pieces) => {
                    let ids: Vec<SsaValueId> = pieces.iter().map(|&(_, id)| id).collect();
                    if let Some(addr_expr) = self.exact_stack_addr_for_values(&ids) {
                        args.push(addr_expr);
                        continue;
                    }
                    let total_bytes: u32 = pieces.iter().map(|(s, _)| s.size).sum();
                    if pieces.len() == 1
                        && let Some(raw) = eval_const_value(
                            self.pcode,
                            self.ssa,
                            pieces[0].1,
                            0,
                            &mut BTreeSet::new(),
                        )
                        && let Some(lit_expr) =
                            self.literals.resolve_constant(raw as u64, total_bytes)
                    {
                        args.push(lit_expr);
                        continue;
                    }
                    let expr = assemble_pieces(
                        pieces,
                        None,
                        self.ssa,
                        self.tables,
                        self.options.is_big_endian,
                        total_bytes,
                    )
                    .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
                    args.push(expr);
                }
                TailCallArg::EntryParamSlot(slot_idx) => {
                    let bid = self
                        .tables
                        .param_binding_for_slot(*slot_idx)
                        .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
                    args.push(PreHirExpr::Var(self.tables.binding_name(bid).to_string()));
                }
            }
        }
        Ok(args)
    }

    pub(super) fn lower_tail_call(
        &mut self,
        tc: &RecoveredTailCall,
    ) -> Result<FlatTerm, MlilPreviewError> {
        let target_name = tc
            .target_name
            .clone()
            .ok_or(MlilPreviewError::UnsupportedPattern("builder_v2_tail_call"))?;
        let args = self.lower_tail_call_args(tc)?;
        let call_expr = PreHirExpr::Call {
            origin: tc.origin,
            target: target_name,
            args,
            ty: NirType::Unknown,
        };
        let stmt = if tc.returns_void {
            PreHirStmt::Expr(call_expr, tc.stmt_origin)
        } else {
            PreHirStmt::Return(Some(call_expr), tc.stmt_origin)
        };
        Ok(FlatTerm::Leave { stmt })
    }

    pub(super) fn lower_indirect_tail_call(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        tc: Option<&RecoveredTailCall>,
    ) -> Result<FlatTerm, MlilPreviewError> {
        let target_vn = op
            .inputs
            .first()
            .ok_or(MlilPreviewError::UnsupportedPattern(
                "builder_v2_branch_ind",
            ))?;
        let target_expr = self.read_transfer_target(site, 0, target_vn)?;
        let mut args = vec![target_expr];
        if let Some(tc) = tc {
            args.extend(self.lower_tail_call_args(tc)?);
        }
        let origin = Some(CallOrigin {
            instruction_address: op.address,
            pcode_sequence: op.seq_num,
        });
        let stmt_origin = StmtOrigin::at(op.address);
        let call_expr = PreHirExpr::Call {
            origin,
            target: OPAQUE_INDIRECT_CALL.to_string(),
            args,
            ty: NirType::Unknown,
        };
        let stmt = if tc.is_some_and(|t| t.returns_void) {
            PreHirStmt::Expr(call_expr, stmt_origin)
        } else {
            PreHirStmt::Return(Some(call_expr), stmt_origin)
        };
        Ok(FlatTerm::Leave { stmt })
    }

    fn read_transfer_target(
        &mut self,
        site: SsaOpSite,
        input_index: usize,
        vn: &Varnode,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if !self
            .control
            .is_non_sp_control_varnode(vn, self.register_namer)
        {
            return self.read_varnode(site, input_index, vn);
        }
        let mut cur_site = site;
        let mut cur_idx = input_index;
        let mut cur_vn = vn.clone();
        for _ in 0..16 {
            let use_site = SsaUseSite {
                block: cur_site.block,
                op: cur_site.op,
                input: cur_idx as u32,
            };
            let Some(pieces) = self.ssa.operation_inputs.get(&use_site).cloned() else {
                break;
            };
            if pieces.is_empty() {
                break;
            }
            let first_val = self.ssa.value(pieces[0].value);
            let Some(SsaValueDefinition::Operation(def_site)) = first_val.map(|v| v.definition)
            else {
                break;
            };
            let Some(def_op) = self
                .pcode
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
            if src_vn.is_constant
                || !self
                    .control
                    .is_non_sp_control_varnode(&src_vn, self.register_namer)
            {
                return self.read_varnode(def_site, 0, &src_vn);
            }
            cur_site = def_site;
            cur_idx = 0;
            cur_vn = src_vn;
        }
        self.read_varnode(cur_site, cur_idx, &cur_vn)
    }

    pub(super) fn read_varnode(
        &mut self,
        site: SsaOpSite,
        input_index: usize,
        vn: &Varnode,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if vn.is_constant {
            let raw = const_u64(vn);
            if let Some(lit) = self.literals.resolve_constant(raw, vn.size) {
                return Ok(lit);
            }
            return Ok(PreHirExpr::Const(raw as i64, uint_type(vn.size)));
        }
        if let Some(tracked) = self.control.tracked_constant_for(vn) {
            return Ok(PreHirExpr::Const(tracked as i64, uint_type(vn.size)));
        }
        if self.numbering.is_address_space(vn.space_id) {
            let ty = uint_type(vn.size);
            return Ok(PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::Const(
                    vn.offset as i64,
                    NirType::Ptr(Box::new(ty.clone())),
                )),
                ty,
            });
        }
        let use_site = SsaUseSite {
            block: site.block,
            op: site.op,
            input: input_index as u32,
        };
        let Some(pieces) = self.ssa.operation_inputs.get(&use_site).cloned() else {
            return Err(MlilPreviewError::UnsupportedExprVarnodeLowering);
        };
        if let Some(addr_expr) = self.exact_stack_addr_for_pieces(&pieces) {
            return Ok(addr_expr);
        }
        self.assemble_access_pieces(&pieces, Some(vn.offset), vn.size)
            .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)
    }

    fn assemble_access_pieces(
        &self,
        pieces: &[SsaAccessPiece],
        base_offset: Option<u64>,
        total_bytes: u32,
    ) -> Option<PreHirExpr> {
        let resolved: Vec<(SsaStorageKey, SsaValueId)> = pieces
            .iter()
            .filter_map(|p| Some((self.ssa.value(p.value)?.storage, p.value)))
            .collect();
        if resolved.len() != pieces.len() {
            return None;
        }
        assemble_pieces(
            &resolved,
            base_offset,
            self.ssa,
            self.tables,
            self.options.is_big_endian,
            total_bytes,
        )
    }

    fn varnode_is_bool(&self, site: SsaOpSite, input_index: usize, vn: &Varnode) -> bool {
        if vn.is_constant || vn.size != 1 {
            return false;
        }
        let use_site = SsaUseSite {
            block: site.block,
            op: site.op,
            input: input_index as u32,
        };
        self.ssa
            .operation_inputs
            .get(&use_site)
            .is_some_and(|pieces| pieces.len() == 1 && self.tables.value_is_bool(pieces[0].value))
    }

    fn write_access_pieces(
        &mut self,
        site: SsaOpSite,
        pieces: &[SsaAccessPiece],
        base_offset: u64,
        total_bytes: u32,
        rhs: PreHirExpr,
        zext_source_bytes: Option<u32>,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) {
        let active: Vec<(
            SsaStorageKey,
            SsaValueId,
            fission_midend_core::ir::BindingId,
        )> = pieces
            .iter()
            .filter_map(|p| {
                let storage = self.ssa.value(p.value)?.storage;
                let bid = self.tables.binding_for_value(p.value)?;
                Some((storage, p.value, bid))
            })
            .collect();
        if active.is_empty() {
            return;
        }
        if active.len() == 1 && active[0].0.size == total_bytes {
            let lhs_name = self.tables.binding_name(active[0].2).to_string();
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs_name),
                rhs,
                origin,
            });
            return;
        }
        let matched_whole = self
            .tables
            .lookup_whole_op_output(site)
            .filter(|w| w.base_offset == base_offset && w.total_bytes == total_bytes)
            .map(|w| w.binding);
        if let Some(src_bytes) = zext_source_bytes
            && src_bytes > 0
            && src_bytes < total_bytes
        {
            let mut low_pieces = Vec::new();
            let mut zero_pieces = Vec::new();
            for item in active {
                let rel_off = item.0.offset.saturating_sub(base_offset);
                let shift_bytes = if self.options.is_big_endian {
                    u64::from(total_bytes)
                        .saturating_sub(rel_off)
                        .saturating_sub(u64::from(item.0.size))
                } else {
                    rel_off
                };
                if shift_bytes >= u64::from(src_bytes) {
                    zero_pieces.push(item);
                } else {
                    low_pieces.push((item, shift_bytes));
                }
            }
            if matched_whole.is_none()
                && low_pieces.len() == 1
                && low_pieces[0].1 == 0
                && low_pieces[0].0.0.size == src_bytes
            {
                let lhs_name = self.tables.binding_name(low_pieces[0].0.2).to_string();
                stmts.push(PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(lhs_name),
                    rhs: cast_expr(rhs, uint_type(src_bytes)),
                    origin,
                });
                for (storage, _, bid) in zero_pieces {
                    let piece_name = self.tables.binding_name(bid).to_string();
                    stmts.push(PreHirStmt::Assign {
                        lhs: PreHirLValue::Var(piece_name),
                        rhs: PreHirExpr::Const(0, uint_type(storage.size)),
                        origin,
                    });
                }
                return;
            }
            let full_ty = uint_type(total_bytes);
            let tmp = matched_whole
                .unwrap_or_else(|| self.tables.alloc_temp(total_bytes, full_ty.clone()));
            let tmp_name = self.tables.binding_name(tmp).to_string();
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(tmp_name.clone()),
                rhs: cast_expr(rhs, full_ty.clone()),
                origin,
            });
            for ((storage, _, bid), shift_bytes) in low_pieces {
                let mut val = PreHirExpr::Var(tmp_name.clone());
                if shift_bytes > 0 {
                    val = PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shr,
                        lhs: Box::new(val),
                        rhs: Box::new(PreHirExpr::Const((shift_bytes * 8) as i64, full_ty.clone())),
                        ty: full_ty.clone(),
                    };
                }
                val = cast_expr(val, uint_type(storage.size));
                let piece_name = self.tables.binding_name(bid).to_string();
                if matched_whole.is_some() {
                    self.tables
                        .pure_piece_extract_vars
                        .insert(piece_name.clone());
                }
                stmts.push(PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(piece_name),
                    rhs: val,
                    origin,
                });
            }
            for (storage, _, bid) in zero_pieces {
                let piece_name = self.tables.binding_name(bid).to_string();
                stmts.push(PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(piece_name),
                    rhs: PreHirExpr::Const(0, uint_type(storage.size)),
                    origin,
                });
            }
            return;
        }
        let full_ty = uint_type(total_bytes);
        let tmp =
            matched_whole.unwrap_or_else(|| self.tables.alloc_temp(total_bytes, full_ty.clone()));
        let tmp_name = self.tables.binding_name(tmp).to_string();
        stmts.push(PreHirStmt::Assign {
            lhs: PreHirLValue::Var(tmp_name.clone()),
            rhs: cast_expr(rhs, full_ty.clone()),
            origin,
        });
        for (storage, _, bid) in active {
            let rel_off = storage.offset.saturating_sub(base_offset);
            let shift_bytes = if self.options.is_big_endian {
                u64::from(total_bytes)
                    .saturating_sub(rel_off)
                    .saturating_sub(u64::from(storage.size))
            } else {
                rel_off
            };
            let mut val = PreHirExpr::Var(tmp_name.clone());
            if shift_bytes > 0 {
                val = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shr,
                    lhs: Box::new(val),
                    rhs: Box::new(PreHirExpr::Const((shift_bytes * 8) as i64, full_ty.clone())),
                    ty: full_ty.clone(),
                };
            }
            val = cast_expr(val, uint_type(storage.size));
            let piece_name = self.tables.binding_name(bid).to_string();
            if matched_whole.is_some() {
                self.tables
                    .pure_piece_extract_vars
                    .insert(piece_name.clone());
            }
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(piece_name),
                rhs: val,
                origin,
            });
        }
    }

    fn write_op_output(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        rhs: PreHirExpr,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) {
        let Some(output) = op.output.as_ref() else {
            return;
        };
        if !output.is_constant && self.numbering.is_address_space(output.space_id) {
            let ty = uint_type(output.size);
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Const(
                        output.offset as i64,
                        NirType::Ptr(Box::new(ty.clone())),
                    )),
                    ty: ty.clone(),
                },
                rhs: cast_expr(rhs, ty),
                origin,
            });
            return;
        }
        if self.control.is_hard_control_varnode(output) {
            return;
        }
        let zext_source_bytes = (op.opcode == PcodeOpcode::IntZExt)
            .then(|| op.inputs.first().map(|v| v.size))
            .flatten();
        if let Some(pieces) = self.ssa.operation_outputs.get(&site).cloned() {
            self.write_access_pieces(
                site,
                &pieces,
                output.offset,
                output.size,
                rhs,
                zext_source_bytes,
                origin,
                stmts,
            );
        }
    }

    pub(super) fn lower_op(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        let origin = StmtOrigin::at(op.address);
        if matches!(
            op.opcode,
            PcodeOpcode::Branch
                | PcodeOpcode::CBranch
                | PcodeOpcode::Return
                | PcodeOpcode::BranchInd
        ) {
            return Ok(());
        }

        // Skip writes solely to hard machine-control registers (PC, hidden, tracked).
        if let Some(output) = op.output.as_ref()
            && self.control.is_hard_control_varnode(output)
            && !matches!(
                op.opcode,
                PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
            )
        {
            return Ok(());
        }

        // Materialize exact non-zero stack address calculations directly as `&local`
        // so functions passing `&buf` to a callee never depend on reading `SP`.
        if let Some(output) = op.output.as_ref()
            && !matches!(
                op.opcode,
                PcodeOpcode::Load | PcodeOpcode::Store | PcodeOpcode::Call | PcodeOpcode::CallInd
            )
            && let Some(pieces) = self.ssa.operation_outputs.get(&site).cloned()
            && let Some(addr_expr) = self.exact_stack_addr_for_pieces(&pieces)
        {
            self.write_op_output(site, op, addr_expr, origin, stmts);
            return Ok(());
        }

        // Materialize folded pointer-width global/string-literal constants directly
        // so PC-relative address pairs (LEA/ADRP+ADD/AUIPC+ADDI/LARL) record metadata.
        if let Some(output) = op.output.as_ref()
            && self.options.pointer_size > 0
            && output.size == self.options.pointer_size
            && matches!(
                op.opcode,
                PcodeOpcode::IntAdd
                    | PcodeOpcode::IntSub
                    | PcodeOpcode::IntOr
                    | PcodeOpcode::PtrAdd
                    | PcodeOpcode::PtrSub
                    | PcodeOpcode::Copy
                    | PcodeOpcode::Cast
            )
            && let Some(pieces) = self.ssa.operation_outputs.get(&site).cloned()
            && pieces.len() == 1
            && let Some(addr) = eval_const_value(
                self.pcode,
                self.ssa,
                pieces[0].value,
                0,
                &mut BTreeSet::new(),
            )
            && let Some(addr_expr) = self.literals.resolve_constant(addr as u64, output.size)
        {
            self.write_op_output(site, op, addr_expr, origin, stmts);
            return Ok(());
        }

        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::Indirect => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let input = op.inputs.first().ok_or(MlilPreviewError::LoweringFailed)?;
                let rhs = self.read_varnode(site, 0, input)?;
                let out_is_float = self.ssa.operation_outputs.get(&site).is_some_and(|pieces| {
                    pieces.len() == 1 && self.tables.value_is_float(pieces[0].value)
                });
                let rhs = if matches!(rhs, PreHirExpr::AddressOfGlobal(_))
                    && output.size == self.options.pointer_size
                {
                    rhs
                } else if out_is_float && !matches!(float_type(output.size), NirType::Unknown) {
                    let coerced = coerce_float_operand(rhs, input);
                    cast_expr(coerced, float_type(output.size))
                } else {
                    cast_expr(rhs, uint_type(output.size))
                };
                self.write_op_output(site, op, rhs, origin, stmts);
                Ok(())
            }
            PcodeOpcode::PopCount => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let input = op.inputs.first().ok_or(MlilPreviewError::LoweringFailed)?;
                let arg = cast_expr(self.read_varnode(site, 0, input)?, uint_type(input.size));
                let call = PreHirExpr::Call {
                    origin: None,
                    target: "__popcount".to_string(),
                    args: vec![arg],
                    ty: uint_type(output.size),
                };
                self.write_op_output(site, op, call, origin, stmts);
                Ok(())
            }
            PcodeOpcode::LzCount => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let input = op.inputs.first().ok_or(MlilPreviewError::LoweringFailed)?;
                let arg = cast_expr(self.read_varnode(site, 0, input)?, uint_type(input.size));
                let call = PreHirExpr::Call {
                    origin: None,
                    target: "__lzcnt".to_string(),
                    args: vec![arg],
                    ty: uint_type(output.size),
                };
                self.write_op_output(site, op, call, origin, stmts);
                Ok(())
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntLeft => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let ty = uint_type(output.size);
                // Self-cancelling integer zero idioms (`x ^ x`, `x - x`) produce 0
                // without reading entry state (never apply to floats: NaN/Inf).
                if is_self_cancelling_int_op(self.ssa, self.numbering, site, op) {
                    self.write_op_output(site, op, PreHirExpr::Const(0, ty), origin, stmts);
                    return Ok(());
                }
                // Call return-address push scaffolds (`sp -= word; store [sp], ret; call`)
                // are undone by the callee's return, so lower them as an identity copy
                // to keep dynamic-SP functions from drifting by `-word` per call.
                if op.opcode == PcodeOpcode::IntSub
                    && is_call_return_address_scaffold_sub(self.pcode, self.options, site, op)
                {
                    let lhs = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty);
                    self.write_op_output(site, op, lhs, origin, stmts);
                    return Ok(());
                }
                let lhs = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty.clone());
                let rhs = cast_expr(self.read_varnode(site, 1, &op.inputs[1])?, ty.clone());
                let bin_op = match op.opcode {
                    PcodeOpcode::IntAdd => PreHirBinaryOp::Add,
                    PcodeOpcode::IntSub => PreHirBinaryOp::Sub,
                    PcodeOpcode::IntMult => PreHirBinaryOp::Mul,
                    PcodeOpcode::IntAnd => PreHirBinaryOp::And,
                    PcodeOpcode::IntOr => PreHirBinaryOp::Or,
                    PcodeOpcode::IntXor => PreHirBinaryOp::Xor,
                    PcodeOpcode::IntLeft => PreHirBinaryOp::Shl,
                    _ => unreachable!(),
                };
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Binary {
                        op: bin_op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        ty,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::IntDiv | PcodeOpcode::IntRem => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let ty = uint_type(output.size);
                // Call return-address push scaffolds (`sp -= word; store [sp], ret; call`)
                // are undone by the callee's return, so lower them as an identity copy
                // to keep dynamic-SP functions from drifting by `-word` per call.
                if op.opcode == PcodeOpcode::IntSub
                    && is_call_return_address_scaffold_sub(self.pcode, self.options, site, op)
                {
                    let lhs = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty);
                    self.write_op_output(site, op, lhs, origin, stmts);
                    return Ok(());
                }
                let lhs = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty.clone());
                let rhs = cast_expr(self.read_varnode(site, 1, &op.inputs[1])?, ty.clone());
                let bin_op = if op.opcode == PcodeOpcode::IntDiv {
                    PreHirBinaryOp::Div
                } else {
                    PreHirBinaryOp::Mod
                };
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Binary {
                        op: bin_op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        ty,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::IntSDiv | PcodeOpcode::IntSRem => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let sty = sint_type(output.size);
                let uty = uint_type(output.size);
                let lhs = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, sty.clone());
                let rhs = cast_expr(self.read_varnode(site, 1, &op.inputs[1])?, sty.clone());
                let bin_op = if op.opcode == PcodeOpcode::IntSDiv {
                    PreHirBinaryOp::Div
                } else {
                    PreHirBinaryOp::Mod
                };
                let expr = cast_expr(
                    PreHirExpr::Binary {
                        op: bin_op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        ty: sty,
                    },
                    uty,
                );
                self.write_op_output(site, op, expr, origin, stmts);
                Ok(())
            }
            PcodeOpcode::IntRight => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let ty = uint_type(output.size);
                // Call return-address push scaffolds (`sp -= word; store [sp], ret; call`)
                // are undone by the callee's return, so lower them as an identity copy
                // to keep dynamic-SP functions from drifting by `-word` per call.
                if op.opcode == PcodeOpcode::IntSub
                    && is_call_return_address_scaffold_sub(self.pcode, self.options, site, op)
                {
                    let lhs = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty);
                    self.write_op_output(site, op, lhs, origin, stmts);
                    return Ok(());
                }
                let lhs = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty.clone());
                let rhs = self.read_varnode(site, 1, &op.inputs[1])?;
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shr,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        ty,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::IntSRight => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let sty = sint_type(output.size);
                let uty = uint_type(output.size);
                let lhs = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, sty.clone());
                let rhs = self.read_varnode(site, 1, &op.inputs[1])?;
                let expr = cast_expr(
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Sar,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        ty: sty,
                    },
                    uty,
                );
                self.write_op_output(site, op, expr, origin, stmts);
                Ok(())
            }
            PcodeOpcode::Int2Comp | PcodeOpcode::IntNegate => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let ty = uint_type(output.size);
                let arg = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty.clone());
                let unary_op = if op.opcode == PcodeOpcode::Int2Comp {
                    PreHirUnaryOp::Neg
                } else {
                    PreHirUnaryOp::BitNot
                };
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Unary {
                        op: unary_op,
                        expr: Box::new(arg),
                        ty,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::IntZExt => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let in_vn = &op.inputs[0];
                let arg = cast_expr(self.read_varnode(site, 0, in_vn)?, uint_type(in_vn.size));
                let expr = cast_expr(arg, uint_type(output.size));
                self.write_op_output(site, op, expr, origin, stmts);
                Ok(())
            }
            PcodeOpcode::IntSExt => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let in_vn = &op.inputs[0];
                let arg = cast_expr(self.read_varnode(site, 0, in_vn)?, sint_type(in_vn.size));
                let expr = cast_expr(
                    cast_expr(arg, sint_type(output.size)),
                    uint_type(output.size),
                );
                self.write_op_output(site, op, expr, origin, stmts);
                Ok(())
            }
            PcodeOpcode::SubPiece => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let in_vn = &op.inputs[0];
                let drop_bytes = const_u64(&op.inputs[1]);
                let in_ty = uint_type(in_vn.size);
                let arg = cast_expr(self.read_varnode(site, 0, in_vn)?, in_ty.clone());
                let shifted = if drop_bytes > 0 {
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shr,
                        lhs: Box::new(arg),
                        rhs: Box::new(PreHirExpr::Const((drop_bytes * 8) as i64, in_ty.clone())),
                        ty: in_ty,
                    }
                } else {
                    arg
                };
                self.write_op_output(
                    site,
                    op,
                    cast_expr(shifted, uint_type(output.size)),
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::Piece => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let out_ty = uint_type(output.size);
                let lo_bits = u64::from(op.inputs[1].size) * 8;
                let hi = cast_expr(
                    cast_expr(
                        self.read_varnode(site, 0, &op.inputs[0])?,
                        uint_type(op.inputs[0].size),
                    ),
                    out_ty.clone(),
                );
                let lo = cast_expr(
                    cast_expr(
                        self.read_varnode(site, 1, &op.inputs[1])?,
                        uint_type(op.inputs[1].size),
                    ),
                    out_ty.clone(),
                );
                let shifted = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shl,
                    lhs: Box::new(hi),
                    rhs: Box::new(PreHirExpr::Const(lo_bits as i64, out_ty.clone())),
                    ty: out_ty.clone(),
                };
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Or,
                        lhs: Box::new(shifted),
                        rhs: Box::new(lo),
                        ty: out_ty,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual => {
                if matches!(op.opcode, PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual)
                    && op.inputs[0].size == 1
                    && op.inputs[1].size == 1
                {
                    let b0 = self.varnode_is_bool(site, 0, &op.inputs[0]);
                    let b1 = self.varnode_is_bool(site, 1, &op.inputs[1]);
                    if b0 && b1 {
                        let lhs = self.read_varnode(site, 0, &op.inputs[0])?;
                        let rhs = self.read_varnode(site, 1, &op.inputs[1])?;
                        let cmp = if op.opcode == PcodeOpcode::IntEqual {
                            PreHirBinaryOp::Eq
                        } else {
                            PreHirBinaryOp::Ne
                        };
                        self.write_op_output(
                            site,
                            op,
                            PreHirExpr::Binary {
                                op: cmp,
                                lhs: Box::new(lhs),
                                rhs: Box::new(rhs),
                                ty: NirType::Bool,
                            },
                            origin,
                            stmts,
                        );
                        return Ok(());
                    }
                    let simplify_bool_const =
                        |b_expr: PreHirExpr, k: u64, is_eq: bool| -> Option<PreHirExpr> {
                            match (k, is_eq) {
                                (0, false) | (1, true) => Some(b_expr),
                                (0, true) | (1, false) => Some(PreHirExpr::Unary {
                                    op: PreHirUnaryOp::Not,
                                    expr: Box::new(b_expr),
                                    ty: NirType::Bool,
                                }),
                                _ => None,
                            }
                        };
                    let is_eq = op.opcode == PcodeOpcode::IntEqual;
                    if b0
                        && op.inputs[1].is_constant
                        && let Some(expr) = simplify_bool_const(
                            self.read_varnode(site, 0, &op.inputs[0])?,
                            const_u64(&op.inputs[1]),
                            is_eq,
                        )
                    {
                        self.write_op_output(site, op, expr, origin, stmts);
                        return Ok(());
                    }
                    if b1
                        && op.inputs[0].is_constant
                        && let Some(expr) = simplify_bool_const(
                            self.read_varnode(site, 1, &op.inputs[1])?,
                            const_u64(&op.inputs[0]),
                            is_eq,
                        )
                    {
                        self.write_op_output(site, op, expr, origin, stmts);
                        return Ok(());
                    }
                }
                let width = op.inputs[0].size.max(op.inputs[1].size);
                let ty = uint_type(width);
                let lhs = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty.clone());
                let rhs = cast_expr(self.read_varnode(site, 1, &op.inputs[1])?, ty);
                let cmp = match op.opcode {
                    PcodeOpcode::IntEqual => PreHirBinaryOp::Eq,
                    PcodeOpcode::IntNotEqual => PreHirBinaryOp::Ne,
                    PcodeOpcode::IntLess => PreHirBinaryOp::Lt,
                    PcodeOpcode::IntLessEqual => PreHirBinaryOp::Le,
                    _ => unreachable!(),
                };
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Binary {
                        op: cmp,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        ty: NirType::Bool,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::IntSLess | PcodeOpcode::IntSLessEqual => {
                let width = op.inputs[0].size.max(op.inputs[1].size);
                let ty = sint_type(width);
                let lhs = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty.clone());
                let rhs = cast_expr(self.read_varnode(site, 1, &op.inputs[1])?, ty);
                let cmp = if op.opcode == PcodeOpcode::IntSLess {
                    PreHirBinaryOp::SLt
                } else {
                    PreHirBinaryOp::SLe
                };
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Binary {
                        op: cmp,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        ty: NirType::Bool,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::IntCarry | PcodeOpcode::IntSCarry | PcodeOpcode::IntSBorrow => {
                let width = op.inputs[0].size.max(op.inputs[1].size);
                let ty = if op.opcode == PcodeOpcode::IntCarry {
                    uint_type(width)
                } else {
                    sint_type(width)
                };
                let a = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty.clone());
                let b = cast_expr(self.read_varnode(site, 1, &op.inputs[1])?, ty);
                let target = match op.opcode {
                    PcodeOpcode::IntCarry => "__carry",
                    PcodeOpcode::IntSCarry => "__scarry",
                    PcodeOpcode::IntSBorrow => "__sborrow",
                    _ => unreachable!(),
                };
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Call {
                        origin: None,
                        target: target.to_string(),
                        args: vec![a, b],
                        ty: NirType::Bool,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::BoolNegate => {
                let arg = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, NirType::Bool);
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Unary {
                        op: PreHirUnaryOp::Not,
                        expr: Box::new(arg),
                        ty: NirType::Bool,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::BoolAnd | PcodeOpcode::BoolOr | PcodeOpcode::BoolXor => {
                let lhs = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, NirType::Bool);
                let rhs = cast_expr(self.read_varnode(site, 1, &op.inputs[1])?, NirType::Bool);
                let bin_op = match op.opcode {
                    PcodeOpcode::BoolAnd => PreHirBinaryOp::LogicalAnd,
                    PcodeOpcode::BoolOr => PreHirBinaryOp::LogicalOr,
                    PcodeOpcode::BoolXor => PreHirBinaryOp::Ne,
                    _ => unreachable!(),
                };
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Binary {
                        op: bin_op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        ty: NirType::Bool,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::PtrAdd => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let ty = uint_type(output.size);
                let base = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty.clone());
                let idx = cast_expr(self.read_varnode(site, 1, &op.inputs[1])?, ty.clone());
                let scale = op
                    .inputs
                    .get(2)
                    .and_then(signed_const_displacement)
                    .unwrap_or(1);
                let offset = if scale == 1 {
                    idx
                } else {
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Mul,
                        lhs: Box::new(idx),
                        rhs: Box::new(PreHirExpr::Const(scale, ty.clone())),
                        ty: ty.clone(),
                    }
                };
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(base),
                        rhs: Box::new(offset),
                        ty,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::PtrSub => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let ty = uint_type(output.size);
                let base = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty.clone());
                let off = cast_expr(self.read_varnode(site, 1, &op.inputs[1])?, ty.clone());
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(base),
                        rhs: Box::new(off),
                        ty,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::Load => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                if self.control.is_hard_control_varnode(output) {
                    return Ok(());
                }
                let out_is_float = self.ssa.operation_outputs.get(&site).is_some_and(|pieces| {
                    pieces.len() == 1 && self.tables.value_is_float(pieces[0].value)
                });
                let slot_ty = self
                    .liveness
                    .exact_stack_mem
                    .get(&site)
                    .and_then(|&(offset, size)| {
                        if is_entry_memory_load(self.ssa, site)
                            && let Some((_, _, bid)) =
                                self.tables.mutated_entry_stack_param_for(offset, size)
                        {
                            return Some(bid);
                        }
                        self.tables.stack_slot_binding(offset, size)
                    })
                    .map(|bid| self.tables.binding_type(bid).clone());
                let ty = if (out_is_float || matches!(slot_ty, Some(NirType::Float { .. })))
                    && !matches!(float_type(output.size), NirType::Unknown)
                {
                    float_type(output.size)
                } else {
                    uint_type(output.size)
                };
                if let Some(&(offset, size)) = self.liveness.exact_stack_mem.get(&site) {
                    if is_entry_memory_load(self.ssa, site)
                        && let Some((s_off, s_sz, param_id)) =
                            self.tables.mutated_entry_stack_param_for(offset, size)
                    {
                        let param_name = self.tables.binding_name(param_id).to_string();
                        let val_expr = if s_off == offset && s_sz == size {
                            cast_expr(PreHirExpr::Var(param_name), ty)
                        } else {
                            let rel = offset.saturating_sub(s_off) as u64;
                            let shift_bytes = if self.options.is_big_endian {
                                u64::from(s_sz)
                                    .saturating_sub(rel)
                                    .saturating_sub(u64::from(size))
                            } else {
                                rel
                            };
                            let slot_ty = uint_type(s_sz);
                            let mut expr = cast_expr(PreHirExpr::Var(param_name), slot_ty.clone());
                            if shift_bytes > 0 {
                                expr = PreHirExpr::Binary {
                                    op: PreHirBinaryOp::Shr,
                                    lhs: Box::new(expr),
                                    rhs: Box::new(PreHirExpr::Const(
                                        (shift_bytes * 8) as i64,
                                        slot_ty,
                                    )),
                                    ty: uint_type(s_sz),
                                };
                            }
                            cast_expr(expr, ty)
                        };
                        self.write_op_output(site, op, val_expr, origin, stmts);
                        return Ok(());
                    }
                    if let Some(slot_id) = self.tables.stack_slot_binding(offset, size) {
                        let slot_name = self.tables.binding_name(slot_id).to_string();
                        let val_expr = if self.liveness.escaped_stack_offsets.contains(&offset) {
                            PreHirExpr::Load {
                                ptr: Box::new(PreHirExpr::AddressOfLocal(slot_name)),
                                ty: ty.clone(),
                            }
                        } else {
                            cast_expr(PreHirExpr::Var(slot_name), ty)
                        };
                        self.write_op_output(site, op, val_expr, origin, stmts);
                        return Ok(());
                    }
                    if let Some((s_off, s_sz, slot_id)) =
                        self.tables.containing_stack_slot(offset, size)
                    {
                        let rel = offset.saturating_sub(s_off) as u64;
                        let shift_bytes = if self.options.is_big_endian {
                            u64::from(s_sz)
                                .saturating_sub(rel)
                                .saturating_sub(u64::from(size))
                        } else {
                            rel
                        };
                        let slot_ty = uint_type(s_sz);
                        let mut expr = cast_expr(
                            PreHirExpr::Var(self.tables.binding_name(slot_id).to_string()),
                            slot_ty.clone(),
                        );
                        if shift_bytes > 0 {
                            expr = PreHirExpr::Binary {
                                op: PreHirBinaryOp::Shr,
                                lhs: Box::new(expr),
                                rhs: Box::new(PreHirExpr::Const((shift_bytes * 8) as i64, slot_ty)),
                                ty: uint_type(s_sz),
                            };
                        }
                        self.write_op_output(site, op, cast_expr(expr, ty), origin, stmts);
                        return Ok(());
                    }
                }
                let ptr_idx = if op.inputs.len() >= 2 { 1 } else { 0 };
                let ptr_expr = self.read_varnode(site, ptr_idx, &op.inputs[ptr_idx])?;
                let load_expr = PreHirExpr::Load {
                    ptr: Box::new(cast_expr(ptr_expr, NirType::Ptr(Box::new(ty.clone())))),
                    ty,
                };
                self.write_op_output(site, op, load_expr, origin, stmts);
                Ok(())
            }
            PcodeOpcode::Store => {
                // `dynamic_guards` skips call return-address push scaffolds.
                if !self.ssa.dynamic_guards.contains_key(&site) {
                    return Ok(());
                }
                let val_idx = op.inputs.len() - 1;
                let val_vn = &op.inputs[val_idx];
                let val_use = SsaUseSite {
                    block: site.block,
                    op: site.op,
                    input: val_idx as u32,
                };
                let val_is_float = self
                    .ssa
                    .operation_inputs
                    .get(&val_use)
                    .is_some_and(|pieces| {
                        pieces.len() == 1 && self.tables.value_is_float(pieces[0].value)
                    });
                let slot_ty = self
                    .liveness
                    .exact_stack_mem
                    .get(&site)
                    .and_then(|&(offset, size)| self.tables.stack_slot_binding(offset, size))
                    .map(|bid| self.tables.binding_type(bid).clone());
                let is_float = (val_is_float || matches!(slot_ty, Some(NirType::Float { .. })))
                    && !matches!(float_type(val_vn.size), NirType::Unknown);
                let ty = if is_float {
                    float_type(val_vn.size)
                } else {
                    uint_type(val_vn.size)
                };
                let raw_val = self.read_varnode(site, val_idx, val_vn)?;
                let val_expr = if is_float {
                    cast_expr(coerce_float_operand(raw_val, val_vn), ty.clone())
                } else {
                    cast_expr(raw_val, ty.clone())
                };
                if let Some(&(offset, size)) = self.liveness.exact_stack_mem.get(&site) {
                    if let Some(slot_id) = self.tables.stack_slot_binding(offset, size) {
                        let slot_name = self.tables.binding_name(slot_id).to_string();
                        let lhs = if self.liveness.escaped_stack_offsets.contains(&offset) {
                            PreHirLValue::Deref {
                                ptr: Box::new(PreHirExpr::AddressOfLocal(slot_name)),
                                ty,
                            }
                        } else {
                            PreHirLValue::Var(slot_name)
                        };
                        stmts.push(PreHirStmt::Assign {
                            lhs,
                            rhs: val_expr,
                            origin,
                        });
                        return Ok(());
                    }
                    if let Some((s_off, s_sz, slot_id)) =
                        self.tables.containing_stack_slot(offset, size)
                    {
                        let rel = offset.saturating_sub(s_off) as u64;
                        let shift_bytes = if self.options.is_big_endian {
                            u64::from(s_sz)
                                .saturating_sub(rel)
                                .saturating_sub(u64::from(size))
                        } else {
                            rel
                        };
                        let slot_name = self.tables.binding_name(slot_id).to_string();
                        let slot_ty = uint_type(s_sz);
                        let full_bits = u64::from(s_sz).saturating_mul(8);
                        let full_mask = if full_bits >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << full_bits) - 1
                        };
                        let val_bits = u64::from(size).saturating_mul(8);
                        let lo_mask = if val_bits >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << val_bits) - 1
                        };
                        let shift_bits = shift_bytes.saturating_mul(8);
                        let clear_mask = !(lo_mask << shift_bits) & full_mask;
                        let cleared = PreHirExpr::Binary {
                            op: PreHirBinaryOp::And,
                            lhs: Box::new(cast_expr(
                                PreHirExpr::Var(slot_name.clone()),
                                slot_ty.clone(),
                            )),
                            rhs: Box::new(PreHirExpr::Const(clear_mask as i64, slot_ty.clone())),
                            ty: slot_ty.clone(),
                        };
                        let masked_val = PreHirExpr::Binary {
                            op: PreHirBinaryOp::And,
                            lhs: Box::new(cast_expr(val_expr, slot_ty.clone())),
                            rhs: Box::new(PreHirExpr::Const(lo_mask as i64, slot_ty.clone())),
                            ty: slot_ty.clone(),
                        };
                        let inserted = if shift_bits > 0 {
                            PreHirExpr::Binary {
                                op: PreHirBinaryOp::Shl,
                                lhs: Box::new(masked_val),
                                rhs: Box::new(PreHirExpr::Const(
                                    shift_bits as i64,
                                    slot_ty.clone(),
                                )),
                                ty: slot_ty.clone(),
                            }
                        } else {
                            masked_val
                        };
                        let merged = PreHirExpr::Binary {
                            op: PreHirBinaryOp::Or,
                            lhs: Box::new(cleared),
                            rhs: Box::new(inserted),
                            ty: slot_ty,
                        };
                        stmts.push(PreHirStmt::Assign {
                            lhs: PreHirLValue::Var(slot_name),
                            rhs: merged,
                            origin,
                        });
                        return Ok(());
                    }
                }
                let ptr_idx = if op.inputs.len() >= 3 { 1 } else { 0 };
                let ptr_expr = self.read_varnode(site, ptr_idx, &op.inputs[ptr_idx])?;
                stmts.push(PreHirStmt::Assign {
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(cast_expr(ptr_expr, NirType::Ptr(Box::new(ty.clone())))),
                        ty,
                    },
                    rhs: val_expr,
                    origin,
                });
                Ok(())
            }
            PcodeOpcode::FloatAdd
            | PcodeOpcode::FloatSub
            | PcodeOpcode::FloatMult
            | PcodeOpcode::FloatDiv
            | PcodeOpcode::FloatEqual
            | PcodeOpcode::FloatNotEqual
            | PcodeOpcode::FloatLess
            | PcodeOpcode::FloatLessEqual
            | PcodeOpcode::FloatNeg
            | PcodeOpcode::FloatInt2Float
            | PcodeOpcode::FloatFloat2Float
            | PcodeOpcode::FloatTrunc
            | PcodeOpcode::FloatAbs
            | PcodeOpcode::FloatSqrt
            | PcodeOpcode::FloatCeil
            | PcodeOpcode::FloatFloor
            | PcodeOpcode::FloatRound
            | PcodeOpcode::FloatNan => self.lower_float_op(site, op, origin, stmts),
            PcodeOpcode::ValueUserOp | PcodeOpcode::CallOther => {
                self.lower_userop_or_supervisor(site, op, origin, stmts)
            }
            PcodeOpcode::Call | PcodeOpcode::CallInd => self.lower_call(site, op, origin, stmts),
            _ => Err(MlilPreviewError::UnsupportedPattern("builder_v2_opcode")),
        }
    }

    fn lower_effective_args(
        &mut self,
        effect: &SsaCallSiteEffect,
        resolved_target: Option<&str>,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        let mut out = Vec::new();
        for arg in effective_call_args(
            self.ssa,
            effect,
            resolved_target,
            self.options,
            self.type_context,
            self.register_namer,
        ) {
            match arg {
                EffectiveCallArg::Unrecovered(width) => {
                    out.push(PreHirExpr::Call {
                        origin: None,
                        target: UNRECOVERED_ARGUMENT.to_string(),
                        args: Vec::new(),
                        ty: uint_type(width),
                    });
                }
                EffectiveCallArg::Pieces(pieces) => {
                    if let Some(addr_expr) = self.exact_stack_addr_for_pieces(pieces) {
                        out.push(addr_expr);
                        continue;
                    }
                    let arg_bytes: u32 = pieces
                        .iter()
                        .filter_map(|p| Some(self.ssa.value(p.value)?.storage.size))
                        .sum();
                    if arg_bytes == 0 {
                        continue;
                    }
                    if pieces.len() == 1
                        && let Some(raw) = eval_const_value(
                            self.pcode,
                            self.ssa,
                            pieces[0].value,
                            0,
                            &mut BTreeSet::new(),
                        )
                        && let Some(lit_expr) =
                            self.literals.resolve_constant(raw as u64, arg_bytes)
                    {
                        out.push(lit_expr);
                        continue;
                    }
                    let arg_expr = self
                        .assemble_access_pieces(pieces, None, arg_bytes)
                        .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
                    out.push(arg_expr);
                }
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_call_return_or_stmt(
        &mut self,
        site: SsaOpSite,
        call_origin: Option<CallOrigin>,
        target: String,
        args: Vec<PreHirExpr>,
        ret_pieces: Option<&[SsaAccessPiece]>,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) {
        if let Some(pieces) = ret_pieces
            && !pieces.is_empty()
            && pieces
                .iter()
                .any(|p| self.tables.binding_for_value(p.value).is_some())
        {
            let ret_bytes: u32 = pieces
                .iter()
                .filter_map(|p| Some(self.ssa.value(p.value)?.storage.size))
                .sum();
            let ret_base = pieces
                .iter()
                .filter_map(|p| Some(self.ssa.value(p.value)?.storage.offset))
                .min()
                .unwrap_or(0);
            let all_float = pieces.iter().all(|p| self.tables.value_is_float(p.value));
            let ret_ty = if all_float && !matches!(float_type(ret_bytes), NirType::Unknown) {
                float_type(ret_bytes)
            } else {
                uint_type(ret_bytes)
            };
            let call_expr = PreHirExpr::Call {
                origin: call_origin,
                target,
                args,
                ty: ret_ty,
            };
            self.write_access_pieces(
                site, pieces, ret_base, ret_bytes, call_expr, None, origin, stmts,
            );
        } else {
            stmts.push(PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: call_origin,
                    target,
                    args,
                    ty: NirType::Unknown,
                },
                origin,
            ));
        }
    }

    fn lower_float_op(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        match op.opcode {
            PcodeOpcode::FloatAdd
            | PcodeOpcode::FloatSub
            | PcodeOpcode::FloatMult
            | PcodeOpcode::FloatDiv => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let fty = float_type(output.size);
                let lhs =
                    coerce_float_operand(self.read_varnode(site, 0, &op.inputs[0])?, &op.inputs[0]);
                let rhs =
                    coerce_float_operand(self.read_varnode(site, 1, &op.inputs[1])?, &op.inputs[1]);
                let bin_op = match op.opcode {
                    PcodeOpcode::FloatAdd => PreHirBinaryOp::Add,
                    PcodeOpcode::FloatSub => PreHirBinaryOp::Sub,
                    PcodeOpcode::FloatMult => PreHirBinaryOp::Mul,
                    PcodeOpcode::FloatDiv => PreHirBinaryOp::Div,
                    _ => unreachable!(),
                };
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Binary {
                        op: bin_op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        ty: fty,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::FloatEqual
            | PcodeOpcode::FloatNotEqual
            | PcodeOpcode::FloatLess
            | PcodeOpcode::FloatLessEqual => {
                let lhs =
                    coerce_float_operand(self.read_varnode(site, 0, &op.inputs[0])?, &op.inputs[0]);
                let rhs =
                    coerce_float_operand(self.read_varnode(site, 1, &op.inputs[1])?, &op.inputs[1]);
                let expr = if matches!(
                    op.opcode,
                    PcodeOpcode::FloatEqual | PcodeOpcode::FloatNotEqual
                ) && lhs == rhs
                    && !expr_contains_call(&lhs)
                {
                    let is_nan = PreHirExpr::Call {
                        origin: None,
                        target: "__isnan".to_string(),
                        args: vec![lhs],
                        ty: NirType::Bool,
                    };
                    if op.opcode == PcodeOpcode::FloatNotEqual {
                        is_nan
                    } else {
                        PreHirExpr::Unary {
                            op: PreHirUnaryOp::Not,
                            expr: Box::new(is_nan),
                            ty: NirType::Bool,
                        }
                    }
                } else {
                    let cmp = match op.opcode {
                        PcodeOpcode::FloatEqual => PreHirBinaryOp::Eq,
                        PcodeOpcode::FloatNotEqual => PreHirBinaryOp::Ne,
                        PcodeOpcode::FloatLess => PreHirBinaryOp::Lt,
                        PcodeOpcode::FloatLessEqual => PreHirBinaryOp::Le,
                        _ => unreachable!(),
                    };
                    PreHirExpr::Binary {
                        op: cmp,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        ty: NirType::Bool,
                    }
                };
                self.write_op_output(site, op, expr, origin, stmts);
                Ok(())
            }
            PcodeOpcode::FloatNeg => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let arg =
                    coerce_float_operand(self.read_varnode(site, 0, &op.inputs[0])?, &op.inputs[0]);
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Unary {
                        op: PreHirUnaryOp::Neg,
                        expr: Box::new(arg),
                        ty: float_type(output.size),
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::FloatInt2Float => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let in_vn = &op.inputs[0];
                let expr = self.read_varnode(site, 0, in_vn)?;
                let in_bits = in_vn.size.saturating_mul(8);
                let non_negative_literal = in_bits > 0
                    && in_bits <= 64
                    && matches!(
                        expr,
                        PreHirExpr::Const(v, _)
                            if v >= 0 && (v as u64) < (1u64 << (in_bits - 1))
                    );
                let signed_expr = if non_negative_literal || in_vn.size == 0 || in_vn.size > 16 {
                    expr
                } else {
                    cast_expr(expr, sint_type(in_vn.size))
                };
                let converted = PreHirExpr::Cast {
                    ty: float_type(output.size),
                    expr: Box::new(signed_expr),
                };
                self.write_op_output(site, op, converted, origin, stmts);
                Ok(())
            }
            PcodeOpcode::FloatFloat2Float => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let arg =
                    coerce_float_operand(self.read_varnode(site, 0, &op.inputs[0])?, &op.inputs[0]);
                let converted = PreHirExpr::Cast {
                    ty: float_type(output.size),
                    expr: Box::new(arg),
                };
                self.write_op_output(site, op, converted, origin, stmts);
                Ok(())
            }
            PcodeOpcode::FloatTrunc => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let arg =
                    coerce_float_operand(self.read_varnode(site, 0, &op.inputs[0])?, &op.inputs[0]);
                let signed = op.asm_mnemonic.as_deref()
                    != Some(crate::midend::cfg::UNSIGNED_FLOAT_TRUNC_LABEL);
                let int_ty = if signed {
                    sint_type(output.size)
                } else {
                    uint_type(output.size)
                };
                let converted = PreHirExpr::Cast {
                    ty: int_ty,
                    expr: Box::new(arg),
                };
                self.write_op_output(site, op, converted, origin, stmts);
                Ok(())
            }
            PcodeOpcode::FloatAbs
            | PcodeOpcode::FloatSqrt
            | PcodeOpcode::FloatCeil
            | PcodeOpcode::FloatFloor
            | PcodeOpcode::FloatRound => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let fty = float_type(output.size);
                let name = match (op.opcode, output.size) {
                    (PcodeOpcode::FloatAbs, ..=4) => "fabsf",
                    (PcodeOpcode::FloatAbs, 5..=8) => "fabs",
                    (PcodeOpcode::FloatAbs, _) => "fabsl",
                    (PcodeOpcode::FloatSqrt, ..=4) => "sqrtf",
                    (PcodeOpcode::FloatSqrt, 5..=8) => "sqrt",
                    (PcodeOpcode::FloatSqrt, _) => "sqrtl",
                    (PcodeOpcode::FloatCeil, ..=4) => "ceilf",
                    (PcodeOpcode::FloatCeil, 5..=8) => "ceil",
                    (PcodeOpcode::FloatCeil, _) => "ceill",
                    (PcodeOpcode::FloatFloor, ..=4) => "floorf",
                    (PcodeOpcode::FloatFloor, 5..=8) => "floor",
                    (PcodeOpcode::FloatFloor, _) => "floorl",
                    (PcodeOpcode::FloatRound, ..=4) => "roundf",
                    (PcodeOpcode::FloatRound, 5..=8) => "round",
                    (PcodeOpcode::FloatRound, _) => "roundl",
                    _ => unreachable!(),
                };
                let arg =
                    coerce_float_operand(self.read_varnode(site, 0, &op.inputs[0])?, &op.inputs[0]);
                let call_expr = PreHirExpr::Call {
                    origin: None,
                    target: name.to_string(),
                    args: vec![arg],
                    ty: fty,
                };
                self.write_op_output(site, op, call_expr, origin, stmts);
                Ok(())
            }
            PcodeOpcode::FloatNan => {
                let arg =
                    coerce_float_operand(self.read_varnode(site, 0, &op.inputs[0])?, &op.inputs[0]);
                let call_expr = PreHirExpr::Call {
                    origin: None,
                    target: "__isnan".to_string(),
                    args: vec![arg],
                    ty: NirType::Bool,
                };
                self.write_op_output(site, op, call_expr, origin, stmts);
                Ok(())
            }
            _ => unreachable!(),
        }
    }

    fn lower_userop_or_supervisor(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        let idx = op.inputs.first().map_or(0, const_u64);
        let fallback_target = self
            .options
            .userops
            .get(&(idx as u32))
            .cloned()
            .unwrap_or_else(|| format!("__userop_{idx}"));
        // `CallOther`/`ValueUserOp` are user p-code ops, not machine `call`
        // instructions; keep `origin: None` so downstream verifiers do not shift
        // machine call stubs.
        let call_origin: Option<CallOrigin> = None;
        let mut args = Vec::with_capacity(op.inputs.len().saturating_sub(1));
        for (in_idx, vn) in op.inputs.iter().enumerate().skip(1) {
            args.push(self.read_varnode(site, in_idx, vn)?);
        }

        let effect = (op.opcode == PcodeOpcode::CallOther)
            .then(|| self.ssa.call_effects.get(&site).cloned())
            .flatten();
        let (target, effect_ret) = match effect {
            Some(eff) => match &eff.kind {
                SsaCallKind::Supervisor { userop } => {
                    args.extend(self.lower_effective_args(&eff, None)?);
                    (userop.clone(), eff.return_outputs.first().cloned())
                }
                SsaCallKind::UnknownUserop { userop } => (
                    userop.clone().unwrap_or(fallback_target),
                    op.output
                        .is_none()
                        .then(|| eff.return_outputs.first().cloned())
                        .flatten(),
                ),
                SsaCallKind::Direct | SsaCallKind::Indirect => (fallback_target, None),
            },
            None => (fallback_target, None),
        };

        let has_live_output = op.output.as_ref().is_some_and(|out| {
            (!out.is_constant && self.numbering.is_address_space(out.space_id))
                || self.ssa.operation_outputs.get(&site).is_some_and(|pieces| {
                    pieces
                        .iter()
                        .any(|p| self.tables.binding_for_value(p.value).is_some())
                })
        });
        if has_live_output {
            let ret_ty = op
                .output
                .as_ref()
                .map_or(NirType::Unknown, |o| uint_type(o.size));
            let call_expr = PreHirExpr::Call {
                origin: call_origin,
                target,
                args,
                ty: ret_ty,
            };
            self.write_op_output(site, op, call_expr, origin, stmts);
        } else {
            self.write_call_return_or_stmt(
                site,
                call_origin,
                target,
                args,
                effect_ret.as_deref(),
                origin,
                stmts,
            );
        }
        Ok(())
    }

    fn lower_call(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        let Some(effect) = self.ssa.call_effects.get(&site).cloned() else {
            return Err(MlilPreviewError::UnsupportedPattern(
                "builder_v2_missing_call_effect",
            ));
        };
        let mut args = Vec::new();
        let (target, resolved_ind, resolved_target_name) = if let Some(name) = effect.target.clone()
        {
            (sanitize_c_identifier(&name), false, None)
        } else if op.opcode == PcodeOpcode::Call
            && let Some(first) = op.inputs.first()
        {
            let name = self
                .options
                .relocation_names
                .get(&op.address)
                .filter(|n| !n.is_empty())
                .map(|n| sanitize_c_identifier(n))
                .or_else(|| resolve_target_name_by_addr(first.offset, self.type_context))
                .unwrap_or_else(|| format!("sub_{:x}", first.offset));
            (name, false, None)
        } else if let Some((_, name)) =
            resolve_call_ind_target(self.pcode, self.ssa, site, op, self.type_context)
        {
            (name.clone(), true, Some(name))
        } else {
            let callee_vn = op
                .inputs
                .first()
                .ok_or(MlilPreviewError::UnsupportedPattern(
                    "builder_v2_indirect_call",
                ))?;
            args.push(self.read_transfer_target(site, 0, callee_vn)?);
            (OPAQUE_INDIRECT_CALL.to_string(), false, None)
        };
        let proto_summary = resolved_ind
            .then(|| self.type_context?.call_prototype_summaries.get(&target))
            .flatten();
        let returns_void = resolved_ind
            && (proto_summary.is_some_and(|p| p.returns_void)
                || self
                    .type_context
                    .and_then(|ctx| ctx.call_result_is_source_value.get(&target).copied())
                    == Some(false));
        args.extend(self.lower_effective_args(&effect, resolved_target_name.as_deref())?);
        let call_origin = Some(CallOrigin {
            instruction_address: op.address,
            pcode_sequence: op.seq_num,
        });
        let ret_pieces = (!returns_void)
            .then(|| effect.return_outputs.first().map(Vec::as_slice))
            .flatten();
        self.write_call_return_or_stmt(site, call_origin, target, args, ret_pieces, origin, stmts);
        Ok(())
    }

    pub(super) fn lower_branch_cond(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        let cond_vn = op
            .inputs
            .get(1)
            .ok_or(MlilPreviewError::UnsupportedCfgBranchTarget)?;
        let cond = self.read_varnode(site, 1, cond_vn)?;
        let is_bool = matches!(
            &cond,
            PreHirExpr::Cast {
                ty: NirType::Bool,
                ..
            } | PreHirExpr::Binary {
                ty: NirType::Bool,
                ..
            } | PreHirExpr::Unary {
                ty: NirType::Bool,
                ..
            }
        );
        if is_bool {
            Ok(cond)
        } else {
            let _ = expr_type_width(&cond, self.tables);
            Ok(cast_expr(cond, NirType::Bool))
        }
    }
}
