//! Pure SSA-driven P-code op, memory, call, and return lowering into flat PreHIR.
//!
//! Strictly ISA-agnostic (ADR 0009): endianness (`is_big_endian`), pointer width,
//! register spaces, calling-convention return offsets, and tracked constants all
//! come from `fission-cspec` and `MlilPreviewOptions`.

use std::collections::{BTreeMap, BTreeSet};

use fission_cspec::RegisterNamer;
use fission_midend_core::ir::{
    CallOrigin, MlilPreviewError, MlilPreviewOptions, NirScalarSsa, NirType, PreviewTypeContext,
    SsaAccessPiece, SsaDynamicGuardKind, SsaGuardRangePrecision, SsaMemoryRegion, SsaOpSite,
    SsaStorageKey, SsaUseSite, SsaValueDefinition, SsaValueId, StmtOrigin,
};
use fission_midend_prehir::{
    FlatTerm, PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp,
};
use fission_midend_ssa::dynamic_guards::PointerResolver;
use fission_pcode_ir::block_cfg::signed_const_displacement;
use fission_pcode_ir::space::{PcodeSpaceNumbering, is_register_space_id};
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

use super::cfg_split::SplitTermTarget;
use super::liveness::{LiveSlice, is_terminal_callother_artifact, resolve_call_ind_target};
use super::storage::{ControlRegs, V2Tables, register_width_at, sint_type, uint_type};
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

/// Returns `true` when `value_id` transitively depends on at least one operation
/// definition rather than exclusively on entry `Input` values.
fn value_is_written(ssa: &NirScalarSsa, root: SsaValueId) -> bool {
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

/// Complete recovered metadata for a block exiting through a tail call.
#[derive(Debug, Clone)]
pub(super) struct RecoveredTailCall {
    pub target_name: String,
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
) -> BTreeMap<usize, RecoveredTailCall> {
    let mut tail_addrs: BTreeMap<usize, u64> = BTreeMap::new();
    for (block_idx, term) in term_targets.iter().enumerate() {
        match term {
            SplitTermTarget::TailBranch { addr } => {
                tail_addrs.insert(block_idx, *addr);
            }
            SplitTermTarget::IndirectBranch { .. } => {
                if let Some(ResolvedBranchInd::TailCall { addr }) =
                    resolved_branch_inds.get(&block_idx)
                {
                    tail_addrs.insert(block_idx, *addr);
                }
            }
            _ => {}
        }
    }
    if tail_addrs.is_empty() {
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
        tail_addrs: &BTreeMap<usize, u64>,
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
            &tail_addrs,
            ssa,
            &children,
            &is_arg_storage,
            &mut stacks,
            &mut snaps,
        );
    }

    let mut out = BTreeMap::new();
    for (block_idx, addr) in tail_addrs {
        let target_name = type_context
            .and_then(|ctx| ctx.call_targets.get(&addr))
            .cloned()
            .unwrap_or_else(|| format!("sub_{addr:x}"));
        let proto_summary =
            type_context.and_then(|ctx| ctx.call_prototype_summaries.get(&target_name));
        let returns_void = proto_summary.is_some_and(|p| p.returns_void)
            || type_context
                .and_then(|ctx| ctx.call_result_is_source_value.get(&target_name).copied())
                == Some(false);
        let locked = proto_summary.and_then(|p| p.locked_exact_arity);
        let proven_min = proto_summary.and_then(|p| p.proven_min_arity).unwrap_or(0);
        let snap = snaps.get(&block_idx).map(Vec::as_slice).unwrap_or(&[]);

        let mut written_arity = 0usize;
        for (slot_idx, &(off, _, end)) in slot_ranges.iter().enumerate() {
            let any_written = snap.iter().any(|&(s, val_id)| {
                s.offset < end
                    && off < s.offset.saturating_add(u64::from(s.size))
                    && value_is_written(ssa, val_id)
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
                if s.offset < end && off < s.offset.saturating_add(u64::from(s.size)) {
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
            } else {
                args.push(TailCallArg::EntryParamSlot(slot_idx));
            }
        }

        let last_op = pcode.blocks.get(block_idx).and_then(|b| b.ops.last());
        let origin = last_op.map(|op| CallOrigin {
            instruction_address: op.address,
            pcode_sequence: op.seq_num,
        });
        let stmt_origin = last_op.map_or(StmtOrigin::NONE, |op| StmtOrigin::at(op.address));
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

/// Walk the dominator tree once to snapshot reaching SSA values of the primary
/// ABI return register at every block ending in `Return`.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_return_reaching_values(
    pcode: &PcodeFunction,
    term_targets: &[SplitTermTarget],
    resolved_branch_inds: &BTreeMap<usize, ResolvedBranchInd>,
    ssa: &NirScalarSsa,
    idom: &[Option<usize>],
    active_reg_space: u64,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
) -> BTreeMap<usize, Vec<(SsaStorageKey, SsaValueId)>> {
    let Some(ret_off) = options.cspec_return_offset.or(register_namer.return_offset) else {
        return BTreeMap::new();
    };
    let word = register_width_at(ret_off, options);
    let ret_end = ret_off.saturating_add(u64::from(word));
    let is_ret_storage = |s: SsaStorageKey| {
        s.space_id == active_reg_space
            && s.offset < ret_end
            && ret_off < s.offset.saturating_add(u64::from(s.size))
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
        is_ret_storage: &impl Fn(SsaStorageKey) -> bool,
        stacks: &mut BTreeMap<SsaStorageKey, Vec<SsaValueId>>,
        out: &mut BTreeMap<usize, Vec<(SsaStorageKey, SsaValueId)>>,
    ) {
        let mut pushed = Vec::new();
        if let Some(phis) = ssa.phis.get(&(block as u32)) {
            for phi in phis {
                if is_ret_storage(phi.storage) {
                    stacks.entry(phi.storage).or_default().push(phi.output);
                    pushed.push(phi.storage);
                }
            }
        }
        if let Some(pcode_block) = pcode.blocks.get(block) {
            for (op_idx, op) in pcode_block.ops.iter().enumerate() {
                if op.opcode == PcodeOpcode::Return {
                    let snap: Vec<(SsaStorageKey, SsaValueId)> = stacks
                        .iter()
                        .filter_map(|(&s, st)| Some((s, *st.last()?)))
                        .collect();
                    out.insert(block, snap);
                }
                let site = SsaOpSite {
                    block: block as u32,
                    op: op_idx as u32,
                };
                if let Some(outputs) = ssa.operation_outputs.get(&site) {
                    for piece in outputs {
                        if let Some(val) = ssa.value(piece.value)
                            && is_ret_storage(val.storage)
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
                                && is_ret_storage(val.storage)
                            {
                                stacks.entry(val.storage).or_default().push(piece.value);
                                pushed.push(val.storage);
                            }
                        }
                    }
                    for &clob_id in &effect.clobber_outputs {
                        if let Some(val) = ssa.value(clob_id)
                            && is_ret_storage(val.storage)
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
                is_ret_storage,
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
            &is_ret_storage,
            &mut stacks,
            &mut out,
        );
    }
    out
}

/// Assemble a multi-piece SSA expression honoring target byte order.
fn assemble_pieces(
    pieces: &[(SsaStorageKey, SsaValueId)],
    base_offset: Option<u64>,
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
        let mut piece_expr = cast_expr(
            PreHirExpr::Var(tables.binding_name(binding_id).to_string()),
            target_ty.clone(),
        );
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

/// Compute the contiguous written return-register pieces reaching `block_idx`'s
/// `Return` terminator, honoring target endianness.
pub(super) fn return_reaching_run(
    block_idx: usize,
    ssa: &NirScalarSsa,
    reaching: &BTreeMap<usize, Vec<(SsaStorageKey, SsaValueId)>>,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
) -> Option<Vec<(SsaStorageKey, SsaValueId)>> {
    let ret_off = options
        .cspec_return_offset
        .or(register_namer.return_offset)?;
    let word = register_width_at(ret_off, options);
    let ret_end = ret_off.saturating_add(u64::from(word));
    let snap = reaching.get(&block_idx)?;

    let mut written: Vec<(SsaStorageKey, SsaValueId)> = snap
        .iter()
        .copied()
        .filter(|(_, val_id)| value_is_written(ssa, *val_id))
        .collect();
    if written.is_empty() {
        return None;
    }
    written.sort_by_key(|(s, _)| s.offset);

    let mut run: Vec<(SsaStorageKey, SsaValueId)> = Vec::new();
    let mut total_bytes = 0u32;
    if options.is_big_endian {
        let mut cursor = ret_end;
        for &(storage, val_id) in written.iter().rev() {
            let s_end = storage.offset.saturating_add(u64::from(storage.size));
            if s_end == cursor && storage.offset >= ret_off {
                run.push((storage, val_id));
                total_bytes = total_bytes.saturating_add(storage.size);
                cursor = storage.offset;
            }
        }
        run.reverse();
    } else {
        let mut cursor = ret_off;
        for &(storage, val_id) in &written {
            if storage.offset == cursor
                && storage.offset.saturating_add(u64::from(storage.size)) <= ret_end
            {
                run.push((storage, val_id));
                total_bytes = total_bytes.saturating_add(storage.size);
                cursor = storage.offset.saturating_add(u64::from(storage.size));
            }
        }
    }
    if run.is_empty() || total_bytes == 0 || total_bytes > 8 {
        return None;
    }
    Some(run)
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
    reaching: &BTreeMap<usize, Vec<(SsaStorageKey, SsaValueId)>>,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
) -> Option<(PreHirExpr, NirType)> {
    let run = return_reaching_run(block_idx, ssa, reaching, options, register_namer)?;
    let total_bytes: u32 = run.iter().map(|(s, _)| s.size).sum();
    let expr = assemble_pieces(&run, None, tables, options.is_big_endian, total_bytes)?;
    Some((expr, uint_type(total_bytes)))
}

/// Context for lowering one function's ops into flat PreHIR statements.
pub(super) struct OpLowerer<'a> {
    pub pcode: &'a PcodeFunction,
    pub ssa: &'a NirScalarSsa,
    pub numbering: PcodeSpaceNumbering,
    pub liveness: &'a LiveSlice,
    pub options: &'a MlilPreviewOptions,
    pub type_context: Option<&'a PreviewTypeContext>,
    pub register_namer: &'a RegisterNamer,
    pub control: &'a ControlRegs,
    pub tables: &'a mut V2Tables,
    pub resolver: PointerResolver<'a>,
}

impl<'a> OpLowerer<'a> {
    fn exact_stack_addr_for_values(&mut self, value_ids: &[SsaValueId]) -> Option<PreHirExpr> {
        if value_ids.is_empty() {
            return None;
        }
        let mut common_offset: Option<i64> = None;
        for &val_id in value_ids {
            let range = self.resolver.value(val_id)?;
            if !range.exact || range.region != SsaMemoryRegion::Stack {
                return None;
            }
            let offset = i64::try_from(range.maximum).ok()?;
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

    pub(super) fn lower_tail_call(
        &mut self,
        tc: &RecoveredTailCall,
    ) -> Result<FlatTerm, MlilPreviewError> {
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
                    let expr = assemble_pieces(
                        pieces,
                        None,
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
        let call_expr = PreHirExpr::Call {
            origin: tc.origin,
            target: tc.target_name.clone(),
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

    pub(super) fn read_varnode(
        &mut self,
        site: SsaOpSite,
        input_index: usize,
        vn: &Varnode,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if vn.is_constant {
            return Ok(PreHirExpr::Const(const_u64(vn) as i64, uint_type(vn.size)));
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
            self.tables,
            self.options.is_big_endian,
            total_bytes,
        )
    }

    fn write_access_pieces(
        &mut self,
        pieces: &[SsaAccessPiece],
        base_offset: u64,
        total_bytes: u32,
        rhs: PreHirExpr,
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
        let full_ty = uint_type(total_bytes);
        let tmp = self.tables.alloc_temp(total_bytes, full_ty.clone());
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
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(self.tables.binding_name(bid).to_string()),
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
        if self.control.is_control_varnode(output, self.register_namer) {
            return;
        }
        if let Some(pieces) = self.ssa.operation_outputs.get(&site).cloned() {
            self.write_access_pieces(&pieces, output.offset, output.size, rhs, origin, stmts);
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

        // Skip writes solely to machine-control registers (PC, SP, LR, hidden, tracked).
        if let Some(output) = op.output.as_ref()
            && self.control.is_control_varnode(output, self.register_namer)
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
            self.write_access_pieces(
                &pieces,
                output.offset,
                output.size,
                addr_expr,
                origin,
                stmts,
            );
            return Ok(());
        }

        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::Indirect => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let input = op.inputs.first().ok_or(MlilPreviewError::LoweringFailed)?;
                let rhs = self.read_varnode(site, 0, input)?;
                let rhs = cast_expr(rhs, uint_type(output.size));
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
            PcodeOpcode::IntCarry => {
                let width = op.inputs[0].size.max(op.inputs[1].size);
                let ty = uint_type(width);
                let a = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty.clone());
                let b = cast_expr(self.read_varnode(site, 1, &op.inputs[1])?, ty.clone());
                let sum = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(a.clone()),
                    rhs: Box::new(b),
                    ty: ty.clone(),
                };
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Lt,
                        lhs: Box::new(sum),
                        rhs: Box::new(a),
                        ty: NirType::Bool,
                    },
                    origin,
                    stmts,
                );
                Ok(())
            }
            PcodeOpcode::IntSCarry | PcodeOpcode::IntSBorrow => {
                let width = op.inputs[0].size.max(op.inputs[1].size);
                if width == 0 || width > 8 {
                    return Err(MlilPreviewError::UnsupportedPattern("wide_signed_flag"));
                }
                let ty = uint_type(width);
                let msb_shift = (width * 8 - 1) as i64;
                let a = self.tables.alloc_temp(width, ty.clone());
                let b = self.tables.alloc_temp(width, ty.clone());
                let r = self.tables.alloc_temp(width, ty.clone());
                let a_name = self.tables.binding_name(a).to_string();
                let b_name = self.tables.binding_name(b).to_string();
                let r_name = self.tables.binding_name(r).to_string();
                let a_in = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, ty.clone());
                let b_in = cast_expr(self.read_varnode(site, 1, &op.inputs[1])?, ty.clone());
                stmts.push(PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(a_name.clone()),
                    rhs: a_in,
                    origin,
                });
                stmts.push(PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(b_name.clone()),
                    rhs: b_in,
                    origin,
                });
                let arith_op = if op.opcode == PcodeOpcode::IntSCarry {
                    PreHirBinaryOp::Add
                } else {
                    PreHirBinaryOp::Sub
                };
                stmts.push(PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(r_name.clone()),
                    rhs: PreHirExpr::Binary {
                        op: arith_op,
                        lhs: Box::new(PreHirExpr::Var(a_name.clone())),
                        rhs: Box::new(PreHirExpr::Var(b_name.clone())),
                        ty: ty.clone(),
                    },
                    origin,
                });
                let ab_xor = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Xor,
                    lhs: Box::new(PreHirExpr::Var(a_name.clone())),
                    rhs: Box::new(PreHirExpr::Var(b_name)),
                    ty: ty.clone(),
                };
                let left_term = if op.opcode == PcodeOpcode::IntSCarry {
                    PreHirExpr::Unary {
                        op: PreHirUnaryOp::BitNot,
                        expr: Box::new(ab_xor),
                        ty: ty.clone(),
                    }
                } else {
                    ab_xor
                };
                let ar_xor = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Xor,
                    lhs: Box::new(PreHirExpr::Var(a_name)),
                    rhs: Box::new(PreHirExpr::Var(r_name)),
                    ty: ty.clone(),
                };
                let sign_bits = PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: Box::new(left_term),
                    rhs: Box::new(ar_xor),
                    ty: ty.clone(),
                };
                let shifted = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shr,
                    lhs: Box::new(sign_bits),
                    rhs: Box::new(PreHirExpr::Const(msb_shift, ty.clone())),
                    ty: ty.clone(),
                };
                let masked = PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: Box::new(shifted),
                    rhs: Box::new(PreHirExpr::Const(1, ty.clone())),
                    ty: ty.clone(),
                };
                let flag = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Ne,
                    lhs: Box::new(masked),
                    rhs: Box::new(PreHirExpr::Const(0, ty)),
                    ty: NirType::Bool,
                };
                self.write_op_output(site, op, flag, origin, stmts);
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
                if self.control.is_control_varnode(output, self.register_namer) {
                    return Ok(());
                }
                let ty = uint_type(output.size);
                if let Some(&(offset, size)) = self.liveness.exact_stack_mem.get(&site)
                    && let Some(slot_id) = self.tables.stack_slot_binding(offset, size)
                {
                    let slot_expr = PreHirExpr::Var(self.tables.binding_name(slot_id).to_string());
                    self.write_op_output(site, op, cast_expr(slot_expr, ty), origin, stmts);
                    return Ok(());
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
                let ty = uint_type(val_vn.size);
                let val_expr = cast_expr(self.read_varnode(site, val_idx, val_vn)?, ty.clone());
                if let Some(&(offset, size)) = self.liveness.exact_stack_mem.get(&site)
                    && let Some(slot_id) = self.tables.stack_slot_binding(offset, size)
                {
                    stmts.push(PreHirStmt::Assign {
                        lhs: PreHirLValue::Var(self.tables.binding_name(slot_id).to_string()),
                        rhs: val_expr,
                        origin,
                    });
                    return Ok(());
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
            PcodeOpcode::ValueUserOp | PcodeOpcode::CallOther => {
                let idx = op.inputs.first().map_or(0, const_u64);
                let target = self
                    .options
                    .userops
                    .get(&(idx as u32))
                    .cloned()
                    .unwrap_or_else(|| format!("__userop_{idx}"));
                let mut args = Vec::with_capacity(op.inputs.len().saturating_sub(1));
                for (in_idx, vn) in op.inputs.iter().enumerate().skip(1) {
                    args.push(self.read_varnode(site, in_idx, vn)?);
                }
                let ret_ty = op
                    .output
                    .as_ref()
                    .map_or(NirType::Unknown, |o| uint_type(o.size));
                let call_expr = PreHirExpr::Call {
                    origin: Some(CallOrigin {
                        instruction_address: op.address,
                        pcode_sequence: op.seq_num,
                    }),
                    target,
                    args,
                    ty: ret_ty,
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
                    self.write_op_output(site, op, call_expr, origin, stmts);
                } else {
                    stmts.push(PreHirStmt::Expr(call_expr, origin));
                }
                Ok(())
            }
            PcodeOpcode::Call | PcodeOpcode::CallInd => {
                let Some(effect) = self.ssa.call_effects.get(&site).cloned() else {
                    return Err(MlilPreviewError::UnsupportedPattern(
                        "builder_v2_missing_call_effect",
                    ));
                };
                let (target, resolved_ind) = if let Some(name) = effect.target {
                    (name, false)
                } else if op.opcode == PcodeOpcode::Call
                    && let Some(first) = op.inputs.first()
                {
                    (format!("sub_{:x}", first.offset), false)
                } else if let Some((_, name)) =
                    resolve_call_ind_target(self.pcode, self.ssa, site, op, self.type_context)
                {
                    (name, true)
                } else {
                    return Err(MlilPreviewError::UnsupportedPattern(
                        "builder_v2_indirect_call",
                    ));
                };
                let proto_summary = resolved_ind
                    .then(|| self.type_context?.call_prototype_summaries.get(&target))
                    .flatten();
                let arg_limit = proto_summary
                    .and_then(|p| p.locked_exact_arity)
                    .unwrap_or(usize::MAX);
                let returns_void = resolved_ind
                    && (proto_summary.is_some_and(|p| p.returns_void)
                        || self
                            .type_context
                            .and_then(|ctx| ctx.call_result_is_source_value.get(&target).copied())
                            == Some(false));
                let mut args = Vec::with_capacity(effect.argument_inputs.len().min(arg_limit));
                for pieces in effect.argument_inputs.iter().take(arg_limit) {
                    if let Some(addr_expr) = self.exact_stack_addr_for_pieces(pieces) {
                        args.push(addr_expr);
                        continue;
                    }
                    let arg_bytes: u32 = pieces
                        .iter()
                        .filter_map(|p| Some(self.ssa.value(p.value)?.storage.size))
                        .sum();
                    if arg_bytes == 0 {
                        continue;
                    }
                    let arg_expr = self
                        .assemble_access_pieces(pieces, None, arg_bytes)
                        .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
                    args.push(arg_expr);
                }
                let call_origin = Some(CallOrigin {
                    instruction_address: op.address,
                    pcode_sequence: op.seq_num,
                });
                if !returns_void
                    && let Some(ret_pieces) = effect.return_outputs.first()
                    && !ret_pieces.is_empty()
                    && ret_pieces
                        .iter()
                        .any(|p| self.tables.binding_for_value(p.value).is_some())
                {
                    let ret_bytes: u32 = ret_pieces
                        .iter()
                        .filter_map(|p| Some(self.ssa.value(p.value)?.storage.size))
                        .sum();
                    let ret_base = ret_pieces
                        .iter()
                        .filter_map(|p| Some(self.ssa.value(p.value)?.storage.offset))
                        .min()
                        .unwrap_or(0);
                    let ret_ty = uint_type(ret_bytes);
                    let call_expr = PreHirExpr::Call {
                        origin: call_origin,
                        target,
                        args,
                        ty: ret_ty,
                    };
                    self.write_access_pieces(
                        ret_pieces, ret_base, ret_bytes, call_expr, origin, stmts,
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
                Ok(())
            }
            _ => Err(MlilPreviewError::UnsupportedPattern("builder_v2_opcode")),
        }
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
