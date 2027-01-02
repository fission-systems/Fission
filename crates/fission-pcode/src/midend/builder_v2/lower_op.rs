//! Pure SSA-driven P-code op, memory, call, and tail-call lowering into flat PreHIR.
//!
//! Strictly ISA-agnostic (ADR 0009): endianness (`is_big_endian`), pointer width,
//! register spaces, calling-convention return offsets, and tracked constants all
//! come from `fission-cspec`, `MlilPreviewOptions`, and [`super::semantics`].

use std::collections::{BTreeMap, BTreeSet};

use fission_cspec::RegisterNamer;
use fission_midend_core::ir::{
    CallOrigin, MlilPreviewError, MlilPreviewOptions, NirScalarSsa, NirType, PreviewTypeContext,
    SsaAccessPiece, SsaCallKind, SsaCallSiteEffect, SsaMemoryRegion, SsaOpSite, SsaStorageKey,
    SsaUseSite, SsaValueDefinition, SsaValueId, StmtOrigin, sanitize_c_identifier,
};
use fission_midend_core::labels::{OPAQUE_INDIRECT_CALL, UNRECOVERED_ARGUMENT};
use fission_midend_prehir::{
    FlatTerm, PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp,
};
use fission_midend_ssa::dynamic_guards::{PointerResolver, is_call_return_address_scaffold_sub};
use fission_pcode_ir::block_cfg::signed_const_displacement;
use fission_pcode_ir::space::PcodeSpaceNumbering;
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

use super::calls::{
    EffectiveCallArg, SelectedCallReturns, effective_call_args, is_call_clobber_value,
};
use super::cfg_split::SplitTermTarget;
use super::literals::LiteralResolver;
use super::liveness::{
    LiveSlice, eval_const_value, is_self_cancelling_int_op, is_terminal_callother_artifact,
    resolve_call_ind_target, resolve_target_name_by_addr,
};
use super::pieces::{assemble_pieces, cast_expr, coerce_float_operand, const_u64, expr_type_width};
use super::returns::value_is_written;
use super::semantics::{UseropLowerCtx, UseropOutcome, is_pure_call_target, lower_userop};
use super::storage::{
    ControlRegs, V2Tables, float_type, is_entry_memory_load, register_width_at, sint_type,
    uint_type,
};
use super::switch::ResolvedBranchInd;

/// One argument recovered for a tail call terminator.
#[derive(Debug, Clone)]
pub(super) enum TailCallArg {
    Ssa(Vec<(SsaStorageKey, SsaValueId)>),
    EntryParamSlot(usize),
}

fn expr_contains_call(expr: &PreHirExpr, options: &MlilPreviewOptions) -> bool {
    match expr {
        PreHirExpr::Call { target, args, .. } => {
            !is_pure_call_target(target, Some(options))
                || args.iter().any(|arg| expr_contains_call(arg, options))
        }
        PreHirExpr::Unary { expr, .. } | PreHirExpr::Cast { expr, .. } => {
            expr_contains_call(expr, options)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_contains_call(lhs, options) || expr_contains_call(rhs, options)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_contains_call(cond, options)
                || expr_contains_call(then_expr, options)
                || expr_contains_call(else_expr, options)
        }
        PreHirExpr::Load { ptr, .. } => expr_contains_call(ptr, options),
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

fn push_arg_value(
    ssa: &NirScalarSsa,
    vid: SsaValueId,
    is_arg_storage: &impl Fn(SsaStorageKey) -> bool,
    stacks: &mut BTreeMap<SsaStorageKey, Vec<SsaValueId>>,
    pushed: &mut Vec<SsaStorageKey>,
) {
    if let Some(val) = ssa.value(vid)
        && is_arg_storage(val.storage)
    {
        stacks.entry(val.storage).or_default().push(vid);
        pushed.push(val.storage);
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_tail_call_dominator_tree(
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
                    push_arg_value(ssa, piece.value, is_arg_storage, stacks, &mut pushed);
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
                for piece in effect.return_outputs.iter().flatten() {
                    push_arg_value(ssa, piece.value, is_arg_storage, stacks, &mut pushed);
                }
                for &clob_id in &effect.clobber_outputs {
                    push_arg_value(ssa, clob_id, is_arg_storage, stacks, &mut pushed);
                }
            }
        }
    }
    for &child in &children[block] {
        walk_tail_call_dominator_tree(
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

/// Walk the dominator tree once to snapshot reaching SSA values for all
/// integer argument registers at every direct or constant-indirect tail call.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_tail_call_reaching_values(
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

    for root in roots {
        walk_tail_call_dominator_tree(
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
                    && !is_call_clobber_value(ssa, selected_call_returns, val_id)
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
                    && !is_call_clobber_value(ssa, selected_call_returns, val_id)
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

fn bit_mask_const(nbits: u64, ty: NirType) -> PreHirExpr {
    let raw = if nbits >= 64 {
        u64::MAX
    } else if nbits == 0 {
        0
    } else {
        (1u64 << nbits) - 1
    };
    PreHirExpr::Const(raw as i64, ty)
}

fn shift_byte_expr(val: PreHirExpr, shift_bits: u64, ty: NirType, is_left: bool) -> PreHirExpr {
    if shift_bits == 0 {
        return val;
    }
    let op = if is_left {
        PreHirBinaryOp::Shl
    } else {
        PreHirBinaryOp::Shr
    };
    PreHirExpr::Binary {
        op,
        lhs: Box::new(val),
        rhs: Box::new(PreHirExpr::Const(shift_bits as i64, ty.clone())),
        ty,
    }
}

/// Context for lowering one function's ops into flat PreHIR statements.
pub(super) struct OpLowerer<'a> {
    pub pcode: &'a PcodeFunction,
    pub ssa: &'a NirScalarSsa,
    pub selected_call_returns: &'a SelectedCallReturns,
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
    pub(super) fn exact_stack_addr_for_values(
        &mut self,
        value_ids: &[SsaValueId],
    ) -> Option<PreHirExpr> {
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

    pub(super) fn exact_stack_addr_for_pieces(
        &mut self,
        pieces: &[SsaAccessPiece],
    ) -> Option<PreHirExpr> {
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

    fn try_special_materialization(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> bool {
        let Some(output) = op.output.as_ref() else {
            return false;
        };
        if !matches!(
            op.opcode,
            PcodeOpcode::Load | PcodeOpcode::Store | PcodeOpcode::Call | PcodeOpcode::CallInd
        ) && let Some(pieces) = self.ssa.operation_outputs.get(&site).cloned()
            && let Some(addr_expr) = self.exact_stack_addr_for_pieces(&pieces)
        {
            self.write_op_output(site, op, addr_expr, origin, stmts);
            return true;
        }
        if self.options.pointer_size > 0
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
            return true;
        }
        false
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
        if let Some(output) = op.output.as_ref()
            && self.control.is_hard_control_varnode(output)
            && !matches!(
                op.opcode,
                PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
            )
        {
            return Ok(());
        }
        if self.try_special_materialization(site, op, origin, stmts) {
            return Ok(());
        }
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::Indirect => {
                self.lower_copy_or_cast(site, op, origin, stmts)
            }
            PcodeOpcode::PopCount | PcodeOpcode::LzCount => {
                self.lower_bitcount_intrinsic(site, op, origin, stmts)
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntDiv
            | PcodeOpcode::IntRem
            | PcodeOpcode::IntSDiv
            | PcodeOpcode::IntSRem
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::Int2Comp
            | PcodeOpcode::IntNegate
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt
            | PcodeOpcode::PtrAdd
            | PcodeOpcode::PtrSub => self.lower_int_arith(site, op, origin, stmts),
            PcodeOpcode::SubPiece
            | PcodeOpcode::Piece
            | PcodeOpcode::Extract
            | PcodeOpcode::Insert => self.lower_bitfield_op(site, op, origin, stmts),
            PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual
            | PcodeOpcode::IntCarry
            | PcodeOpcode::IntSCarry
            | PcodeOpcode::IntSBorrow
            | PcodeOpcode::BoolNegate
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::BoolXor => self.lower_int_cmp_or_bool(site, op, origin, stmts),
            PcodeOpcode::Load | PcodeOpcode::Store => self.lower_memory_op(site, op, origin, stmts),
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
            PcodeOpcode::SegmentOp
            | PcodeOpcode::CPoolRef
            | PcodeOpcode::New
            | PcodeOpcode::MultiEqual => self.lower_managed_or_segment_op(site, op, origin, stmts),
            PcodeOpcode::ValueUserOp | PcodeOpcode::CallOther => {
                self.lower_userop_or_supervisor(site, op, origin, stmts)
            }
            PcodeOpcode::Call | PcodeOpcode::CallInd => self.lower_call(site, op, origin, stmts),
            PcodeOpcode::Branch
            | PcodeOpcode::CBranch
            | PcodeOpcode::BranchInd
            | PcodeOpcode::Return => Ok(()),
            PcodeOpcode::Unknown => Err(MlilPreviewError::UnsupportedPattern("builder_v2_opcode")),
        }
    }

    fn lower_copy_or_cast(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
        let input = op.inputs.first().ok_or(MlilPreviewError::LoweringFailed)?;
        let rhs = self.read_varnode(site, 0, input)?;
        let out_is_float =
            self.ssa.operation_outputs.get(&site).is_some_and(|pieces| {
                pieces.len() == 1 && self.tables.value_is_float(pieces[0].value)
            });
        let rhs = if matches!(rhs, PreHirExpr::AddressOfGlobal(_))
            && output.size == self.options.pointer_size
        {
            rhs
        } else if out_is_float && !matches!(float_type(output.size), NirType::Unknown) {
            cast_expr(coerce_float_operand(rhs, input), float_type(output.size))
        } else {
            cast_expr(rhs, uint_type(output.size))
        };
        self.write_op_output(site, op, rhs, origin, stmts);
        Ok(())
    }

    fn lower_bitcount_intrinsic(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
        let input = op.inputs.first().ok_or(MlilPreviewError::LoweringFailed)?;
        let arg = cast_expr(self.read_varnode(site, 0, input)?, uint_type(input.size));
        let target = if op.opcode == PcodeOpcode::PopCount {
            "__popcount"
        } else {
            "__lzcnt"
        };
        let call = PreHirExpr::Call {
            origin: None,
            target: target.to_string(),
            args: vec![arg],
            ty: uint_type(output.size),
        };
        self.write_op_output(site, op, call, origin, stmts);
        Ok(())
    }

    fn lower_int_arith(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
        match op.opcode {
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntDiv
            | PcodeOpcode::IntRem => {
                let ty = uint_type(output.size);
                if is_self_cancelling_int_op(self.ssa, self.numbering, site, op) {
                    self.write_op_output(site, op, PreHirExpr::Const(0, ty), origin, stmts);
                    return Ok(());
                }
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
                    PcodeOpcode::IntDiv => PreHirBinaryOp::Div,
                    PcodeOpcode::IntRem => PreHirBinaryOp::Mod,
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
            }
            PcodeOpcode::IntSDiv | PcodeOpcode::IntSRem => {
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
            }
            PcodeOpcode::IntRight => {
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
            }
            PcodeOpcode::IntSRight => {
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
            }
            PcodeOpcode::Int2Comp | PcodeOpcode::IntNegate => {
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
            }
            PcodeOpcode::IntZExt => {
                let in_vn = &op.inputs[0];
                let arg = cast_expr(self.read_varnode(site, 0, in_vn)?, uint_type(in_vn.size));
                self.write_op_output(
                    site,
                    op,
                    cast_expr(arg, uint_type(output.size)),
                    origin,
                    stmts,
                );
            }
            PcodeOpcode::IntSExt => {
                let in_vn = &op.inputs[0];
                let arg = cast_expr(self.read_varnode(site, 0, in_vn)?, sint_type(in_vn.size));
                let expr = cast_expr(
                    cast_expr(arg, sint_type(output.size)),
                    uint_type(output.size),
                );
                self.write_op_output(site, op, expr, origin, stmts);
            }
            PcodeOpcode::PtrAdd => {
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
            }
            PcodeOpcode::PtrSub => {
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
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn lower_bitfield_op(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
        match op.opcode {
            PcodeOpcode::SubPiece => {
                let in_vn = &op.inputs[0];
                let drop_bytes = const_u64(&op.inputs[1]);
                let raw_in = self.read_varnode(site, 0, in_vn)?;
                let out_is_float =
                    !matches!(float_type(output.size), NirType::Unknown)
                        && self.ssa.operation_outputs.get(&site).is_some_and(|p| {
                            p.len() == 1 && self.tables.value_is_float(p[0].value)
                        });
                let in_is_same_float = self
                    .ssa
                    .operation_inputs
                    .get(&SsaUseSite {
                        block: site.block,
                        op: site.op,
                        input: 0,
                    })
                    .is_some_and(|p| {
                        p.len() == 1
                            && self.tables.value_is_float(p[0].value)
                            && self
                                .ssa
                                .value(p[0].value)
                                .is_some_and(|v| v.storage.size == output.size)
                    });
                if drop_bytes == 0 && out_is_float && in_is_same_float {
                    self.write_op_output(site, op, raw_in, origin, stmts);
                } else {
                    let in_ty = uint_type(in_vn.size);
                    let arg = cast_expr(raw_in, in_ty.clone());
                    let shifted = shift_byte_expr(arg, drop_bytes * 8, in_ty, false);
                    self.write_op_output(
                        site,
                        op,
                        cast_expr(shifted, uint_type(output.size)),
                        origin,
                        stmts,
                    );
                }
            }
            PcodeOpcode::Piece => {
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
                let shifted = shift_byte_expr(hi, lo_bits, out_ty.clone(), true);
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
            }
            PcodeOpcode::Extract => {
                let in_vn = op.inputs.first().ok_or(MlilPreviewError::LoweringFailed)?;
                let in_ty = uint_type(in_vn.size);
                let out_ty = uint_type(output.size);
                let val = cast_expr(self.read_varnode(site, 0, in_vn)?, in_ty.clone());
                let shifted = match op.inputs.get(1) {
                    None => val,
                    Some(pos_vn) if pos_vn.is_constant => {
                        shift_byte_expr(val, const_u64(pos_vn), in_ty, false)
                    }
                    Some(pos_vn) => {
                        let pos = self.read_varnode(site, 1, pos_vn)?;
                        PreHirExpr::Binary {
                            op: PreHirBinaryOp::Shr,
                            lhs: Box::new(val),
                            rhs: Box::new(pos),
                            ty: in_ty,
                        }
                    }
                };
                let narrowed = cast_expr(shifted, out_ty.clone());
                let out_bits = u64::from(output.size).saturating_mul(8);
                let expr = match op.inputs.get(2) {
                    Some(nbits_vn) if nbits_vn.is_constant && const_u64(nbits_vn) < out_bits => {
                        PreHirExpr::Binary {
                            op: PreHirBinaryOp::And,
                            lhs: Box::new(narrowed),
                            rhs: Box::new(bit_mask_const(const_u64(nbits_vn), out_ty.clone())),
                            ty: out_ty,
                        }
                    }
                    _ => narrowed,
                };
                self.write_op_output(site, op, expr, origin, stmts);
            }
            PcodeOpcode::Insert => {
                let dest_ty = uint_type(output.size);
                let dest_bits = u64::from(output.size).saturating_mul(8);
                let dest = cast_expr(self.read_varnode(site, 0, &op.inputs[0])?, dest_ty.clone());
                let src = cast_expr(self.read_varnode(site, 1, &op.inputs[1])?, dest_ty.clone());
                let pos_vn = op.inputs.get(2);
                let nbits_vn = op.inputs.get(3);
                let nbits_const = match nbits_vn {
                    Some(vn) if vn.is_constant => Some(const_u64(vn)),
                    None => Some(u64::from(op.inputs[1].size).saturating_mul(8)),
                    Some(_) => None,
                };
                let pos_const = match pos_vn {
                    Some(vn) if vn.is_constant => Some(const_u64(vn)),
                    None => Some(0),
                    Some(_) => None,
                };
                let expr = if let (Some(pos), Some(nbits)) = (pos_const, nbits_const)
                    && dest_bits <= 64
                {
                    let full_mask = if dest_bits >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << dest_bits) - 1
                    };
                    let field_mask = if nbits >= 64 {
                        u64::MAX
                    } else if nbits == 0 {
                        0
                    } else {
                        (1u64 << nbits) - 1
                    };
                    let shifted_mask = if pos >= 64 { 0 } else { field_mask << pos };
                    let clear_mask = (!shifted_mask) & full_mask;
                    let cleared = PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(dest),
                        rhs: Box::new(PreHirExpr::Const(clear_mask as i64, dest_ty.clone())),
                        ty: dest_ty.clone(),
                    };
                    let masked_src = PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(src),
                        rhs: Box::new(PreHirExpr::Const(field_mask as i64, dest_ty.clone())),
                        ty: dest_ty.clone(),
                    };
                    let inserted = shift_byte_expr(masked_src, pos, dest_ty.clone(), true);
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Or,
                        lhs: Box::new(cleared),
                        rhs: Box::new(inserted),
                        ty: dest_ty,
                    }
                } else {
                    let field_mask = match nbits_const {
                        Some(nbits) => bit_mask_const(nbits, dest_ty.clone()),
                        None => {
                            let nb = self.read_varnode(site, 3, nbits_vn.unwrap())?;
                            let one_shl = PreHirExpr::Binary {
                                op: PreHirBinaryOp::Shl,
                                lhs: Box::new(PreHirExpr::Const(1, dest_ty.clone())),
                                rhs: Box::new(nb),
                                ty: dest_ty.clone(),
                            };
                            PreHirExpr::Binary {
                                op: PreHirBinaryOp::Sub,
                                lhs: Box::new(one_shl),
                                rhs: Box::new(PreHirExpr::Const(1, dest_ty.clone())),
                                ty: dest_ty.clone(),
                            }
                        }
                    };
                    let pos_expr = match pos_vn {
                        Some(vn) => self.read_varnode(site, 2, vn)?,
                        None => PreHirExpr::Const(0, dest_ty.clone()),
                    };
                    let shifted_mask = PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shl,
                        lhs: Box::new(field_mask.clone()),
                        rhs: Box::new(pos_expr.clone()),
                        ty: dest_ty.clone(),
                    };
                    let clear_mask = PreHirExpr::Unary {
                        op: PreHirUnaryOp::BitNot,
                        expr: Box::new(shifted_mask),
                        ty: dest_ty.clone(),
                    };
                    let cleared = PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(dest),
                        rhs: Box::new(clear_mask),
                        ty: dest_ty.clone(),
                    };
                    let masked_src = PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(src),
                        rhs: Box::new(field_mask),
                        ty: dest_ty.clone(),
                    };
                    let inserted = PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shl,
                        lhs: Box::new(masked_src),
                        rhs: Box::new(pos_expr),
                        ty: dest_ty.clone(),
                    };
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Or,
                        lhs: Box::new(cleared),
                        rhs: Box::new(inserted),
                        ty: dest_ty,
                    }
                };
                self.write_op_output(site, op, expr, origin, stmts);
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn try_simplify_bool_equality(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<bool, MlilPreviewError> {
        if !matches!(op.opcode, PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual)
            || op.inputs[0].size != 1
            || op.inputs[1].size != 1
        {
            return Ok(false);
        }
        let b0 = self.varnode_is_bool(site, 0, &op.inputs[0]);
        let b1 = self.varnode_is_bool(site, 1, &op.inputs[1]);
        let is_eq = op.opcode == PcodeOpcode::IntEqual;
        let lhs_raw = self.read_varnode(site, 0, &op.inputs[0])?;
        let rhs_raw = self.read_varnode(site, 1, &op.inputs[1])?;
        let expr_is_bool = |expr: &PreHirExpr| {
            matches!(
                expr,
                PreHirExpr::Const(_, NirType::Bool)
                    | PreHirExpr::Cast {
                        ty: NirType::Bool,
                        ..
                    }
                    | PreHirExpr::Binary {
                        ty: NirType::Bool,
                        ..
                    }
                    | PreHirExpr::Unary {
                        ty: NirType::Bool,
                        ..
                    }
                    | PreHirExpr::Call {
                        ty: NirType::Bool,
                        ..
                    }
                    | PreHirExpr::Select {
                        ty: NirType::Bool,
                        ..
                    }
            )
        };
        if (b0 || expr_is_bool(&lhs_raw)) && (b1 || expr_is_bool(&rhs_raw)) {
            let cmp = if is_eq {
                PreHirBinaryOp::Eq
            } else {
                PreHirBinaryOp::Ne
            };
            self.write_op_output(
                site,
                op,
                PreHirExpr::Binary {
                    op: cmp,
                    lhs: Box::new(lhs_raw),
                    rhs: Box::new(rhs_raw),
                    ty: NirType::Bool,
                },
                origin,
                stmts,
            );
            return Ok(true);
        }
        let simplify = |b_expr: PreHirExpr, k: u64| match (k, is_eq) {
            (0, false) | (1, true) => Some(b_expr),
            (0, true) | (1, false) => Some(PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(b_expr),
                ty: NirType::Bool,
            }),
            _ => None,
        };
        if b0
            && op.inputs[1].is_constant
            && let Some(expr) = simplify(
                self.read_varnode(site, 0, &op.inputs[0])?,
                const_u64(&op.inputs[1]),
            )
        {
            self.write_op_output(site, op, expr, origin, stmts);
            return Ok(true);
        }
        if b1
            && op.inputs[0].is_constant
            && let Some(expr) = simplify(
                self.read_varnode(site, 1, &op.inputs[1])?,
                const_u64(&op.inputs[0]),
            )
        {
            self.write_op_output(site, op, expr, origin, stmts);
            return Ok(true);
        }
        Ok(false)
    }

    fn lower_int_cmp_or_bool(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        match op.opcode {
            PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual => {
                if self.try_simplify_bool_equality(site, op, origin, stmts)? {
                    return Ok(());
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
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn lower_memory_op(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        if op.opcode == PcodeOpcode::Load {
            return self.lower_load(site, op, origin, stmts);
        }
        self.lower_store(site, op, origin, stmts)
    }

    fn lower_load(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
        if self.control.is_hard_control_varnode(output) {
            return Ok(());
        }
        let out_is_float =
            self.ssa.operation_outputs.get(&site).is_some_and(|pieces| {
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
                    return Some(self.tables.binding_type(bid).clone());
                }
                self.tables
                    .stack_slot_binding(offset, size)
                    .map(|bid| self.tables.binding_type(bid).clone())
            });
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
                    let expr = shift_byte_expr(
                        cast_expr(PreHirExpr::Var(param_name), slot_ty.clone()),
                        shift_bytes * 8,
                        slot_ty,
                        false,
                    );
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
                        ty,
                    }
                } else {
                    cast_expr(PreHirExpr::Var(slot_name), ty)
                };
                self.write_op_output(site, op, val_expr, origin, stmts);
                return Ok(());
            }
            if let Some((s_off, s_sz, slot_id)) = self.tables.containing_stack_slot(offset, size) {
                let rel = offset.saturating_sub(s_off) as u64;
                let shift_bytes = if self.options.is_big_endian {
                    u64::from(s_sz)
                        .saturating_sub(rel)
                        .saturating_sub(u64::from(size))
                } else {
                    rel
                };
                let slot_ty = uint_type(s_sz);
                let expr = shift_byte_expr(
                    cast_expr(
                        PreHirExpr::Var(self.tables.binding_name(slot_id).to_string()),
                        slot_ty.clone(),
                    ),
                    shift_bytes * 8,
                    slot_ty,
                    false,
                );
                self.write_op_output(site, op, cast_expr(expr, ty), origin, stmts);
                return Ok(());
            }
        }
        let ptr_idx = if op.inputs.len() >= 2 { 1 } else { 0 };
        let ptr_expr = self.read_varnode(site, ptr_idx, &op.inputs[ptr_idx])?;
        let load_expr = PreHirExpr::Load {
            ptr: Box::new(ptr_expr),
            ty,
        };
        self.write_op_output(site, op, load_expr, origin, stmts);
        Ok(())
    }

    fn lower_store(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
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
            .is_some_and(|pieces| pieces.len() == 1 && self.tables.value_is_float(pieces[0].value));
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
            if let Some((s_off, s_sz, slot_id)) = self.tables.containing_stack_slot(offset, size) {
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
                let inserted = shift_byte_expr(masked_val, shift_bits, slot_ty.clone(), true);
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
                ptr: Box::new(ptr_expr),
                ty,
            },
            rhs: val_expr,
            origin,
        });
        Ok(())
    }

    fn lower_managed_or_segment_op(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) -> Result<(), MlilPreviewError> {
        let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
        if op.opcode == PcodeOpcode::MultiEqual {
            let first = op.inputs.first().ok_or(MlilPreviewError::LoweringFailed)?;
            let rhs = cast_expr(self.read_varnode(site, 0, first)?, uint_type(output.size));
            self.write_op_output(site, op, rhs, origin, stmts);
            return Ok(());
        }
        let (target, start_idx) = match op.opcode {
            PcodeOpcode::SegmentOp => (
                "__segment",
                usize::from(op.inputs.len() >= 3 && op.inputs[0].is_constant),
            ),
            PcodeOpcode::CPoolRef => ("__cpoolref", 0),
            PcodeOpcode::New => ("__new", 0),
            _ => unreachable!(),
        };
        let mut args = Vec::with_capacity(op.inputs.len().saturating_sub(start_idx));
        for (in_idx, vn) in op.inputs.iter().enumerate().skip(start_idx) {
            args.push(self.read_varnode(site, in_idx, vn)?);
        }
        let call_expr = PreHirExpr::Call {
            origin: None,
            target: target.to_string(),
            args,
            ty: uint_type(output.size),
        };
        self.write_op_output(site, op, call_expr, origin, stmts);
        Ok(())
    }

    fn lower_effective_args(
        &mut self,
        effect: &SsaCallSiteEffect,
        resolved_target: Option<&str>,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        let mut out = Vec::new();
        for arg in effective_call_args(
            self.ssa,
            self.selected_call_returns,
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
                    && !expr_contains_call(&lhs, self.options)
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
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Cast {
                        ty: float_type(output.size),
                        expr: Box::new(signed_expr),
                    },
                    origin,
                    stmts,
                );
            }
            PcodeOpcode::FloatFloat2Float => {
                let output = op.output.as_ref().ok_or(MlilPreviewError::LoweringFailed)?;
                let arg =
                    coerce_float_operand(self.read_varnode(site, 0, &op.inputs[0])?, &op.inputs[0]);
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Cast {
                        ty: float_type(output.size),
                        expr: Box::new(arg),
                    },
                    origin,
                    stmts,
                );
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
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Cast {
                        ty: int_ty,
                        expr: Box::new(arg),
                    },
                    origin,
                    stmts,
                );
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
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Call {
                        origin: None,
                        target: name.to_string(),
                        args: vec![arg],
                        ty: fty,
                    },
                    origin,
                    stmts,
                );
            }
            PcodeOpcode::FloatNan => {
                let arg =
                    coerce_float_operand(self.read_varnode(site, 0, &op.inputs[0])?, &op.inputs[0]);
                self.write_op_output(
                    site,
                    op,
                    PreHirExpr::Call {
                        origin: None,
                        target: "__isnan".to_string(),
                        args: vec![arg],
                        ty: NirType::Bool,
                    },
                    origin,
                    stmts,
                );
            }
            _ => unreachable!(),
        }
        Ok(())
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
        let mut args = Vec::with_capacity(op.inputs.len().saturating_sub(1));
        for (in_idx, vn) in op.inputs.iter().enumerate().skip(1) {
            args.push(self.read_varnode(site, in_idx, vn)?);
        }

        let has_live_output = op.output.as_ref().is_some_and(|out| {
            (!out.is_constant && self.numbering.is_address_space(out.space_id))
                || self.ssa.operation_outputs.get(&site).is_some_and(|pieces| {
                    pieces
                        .iter()
                        .any(|p| self.tables.binding_for_value(p.value).is_some())
                })
        });

        let sem_ctx = UseropLowerCtx::new(self.options, &fallback_target, op, &args);
        match lower_userop(&sem_ctx) {
            UseropOutcome::Expr(expr) => {
                if has_live_output {
                    self.write_op_output(site, op, expr, origin, stmts);
                } else {
                    stmts.push(PreHirStmt::Expr(expr, origin));
                }
                return Ok(());
            }
            UseropOutcome::TypedCall { target, args, ty } => {
                let call_expr = PreHirExpr::Call {
                    origin: None,
                    target,
                    args,
                    ty,
                };
                if has_live_output {
                    self.write_op_output(site, op, call_expr, origin, stmts);
                } else {
                    stmts.push(PreHirStmt::Expr(call_expr, origin));
                }
                return Ok(());
            }
            UseropOutcome::Pass => {}
        }

        // `CallOther`/`ValueUserOp` are user p-code ops, not machine `call`
        // instructions; keep `origin: None` so downstream verifiers do not shift
        // machine call stubs.
        let call_origin: Option<CallOrigin> = None;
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
        let lookup_name = resolved_target_name
            .as_deref()
            .or(effect.target.as_deref())
            .map(str::to_owned)
            .or_else(|| {
                (op.opcode == PcodeOpcode::Call)
                    .then(|| op.inputs.first().map(|vn| format!("sub_{:x}", vn.offset)))
                    .flatten()
            });
        let proto_summary = lookup_name
            .as_deref()
            .and_then(|name| self.type_context?.call_prototype_summaries.get(name));
        let returns_void = proto_summary.is_some_and(|p| p.returns_void)
            || lookup_name.as_deref().and_then(|name| {
                self.type_context?
                    .call_result_is_source_value
                    .get(name)
                    .copied()
            }) == Some(false);
        args.extend(self.lower_effective_args(&effect, resolved_target_name.as_deref())?);
        let call_origin = Some(CallOrigin {
            instruction_address: op.address,
            pcode_sequence: op.seq_num,
        });
        let ret_pieces = (!returns_void)
            .then(|| self.selected_call_returns.get(&site).map(Vec::as_slice))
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
