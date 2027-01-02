//! SSA-native Flat-PreHIR emission pipeline (ADR 0046, NB-04).
//!
//! Consumes immutable `fission-midend-ssa` (with explicit call effects and
//! multi-entry roots) and `fission-cspec` analyses to produce a deterministic,
//! independently verifiable [`FlatPreHirFunction`] in one pass with zero
//! cloning, zero thread-local side channels, and zero per-ISA branches (ADR 0009).

mod calls;
mod cfg_split;
mod edge_copies;
mod fold;
mod literals;
mod liveness;
mod lower_op;
mod pieces;
mod returns;
mod semantics;
mod storage;
mod switch;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

use fission_cspec::RegisterNamer;
use fission_loader::loader::LoadedBinary;
use fission_midend_core::ir::{
    MlilPreviewError, MlilPreviewOptions, NirBuildStats, NirType, PreviewTypeContext, SsaOpSite,
    StmtOrigin, ValidationMode, sanitize_c_identifier,
};
use fission_midend_prehir::{
    BlockId, FlatBlock, FlatPreHirFunction, FlatSwitchCase, FlatTerm, PreHirExpr, PreHirStmt,
};
use fission_midend_ssa::call_effects::active_register_space;
use fission_midend_ssa::dynamic_guards::{PointerResolver, compute_exact_stack_offsets};
use fission_midend_ssa::scalar_ssa::{
    SsaBuildConfig, build_scalar_ssa_with_config, validate_scalar_ssa_with_config,
};
use fission_pcode_ir::space::PcodeSpaceNumbering;
use fission_pcode_ir::{PcodeFunction, PcodeOpcode};

use self::cfg_split::{SplitTermTarget, split_and_normalize_cfg};
use self::edge_copies::{
    compact_reachable_blocks, place_edge_copies, prune_unused_piece_extracts,
    thread_redundant_branch_jumps,
};
use self::literals::LiteralResolver;
use self::liveness::compute_live_slice;
use self::lower_op::{OpLowerer, TailCallArg, compute_tail_call_reaching_values};
use self::returns::{compute_return_reaching_values, recover_return_expr};
use self::semantics::{UseropEffectKind, classify_userop_effect};
use self::storage::{ControlRegs, V2Tables, build_abi_contract};
use self::switch::{ResolvedBranchInd, resolve_indirect_branches};

/// Returns `true` when `FISSION_BUILDER=v2` (ASCII case-insensitive) selects the
/// SSA-native Flat-PreHIR pipeline.
pub(crate) fn is_builder_v2_enabled() -> bool {
    std::env::var("FISSION_BUILDER")
        .ok()
        .is_some_and(|v| v.eq_ignore_ascii_case("v2"))
}

/// Build an immutable [`FlatPreHirFunction`] directly from lifted `pcode`
/// using `fission-midend-ssa` (explicit call effects + multi-entry roots) and
/// `fission-cspec`.
/// Resolve the canonical C-safe definition name from `call_target_refs` when
/// available, matching the legacy call-site/definition naming rule.
fn resolved_hir_function_name(
    name: &str,
    address: u64,
    type_context: Option<&PreviewTypeContext>,
) -> String {
    let raw_name = type_context
        .and_then(|context| context.call_target_refs.get(&address))
        .map(|target| target.symbol.as_str())
        .unwrap_or(name);
    sanitize_c_identifier(raw_name)
}

pub fn build_flat_prehir(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &MlilPreviewOptions,
    binary: Option<&LoadedBinary>,
    type_context: Option<&PreviewTypeContext>,
) -> Result<FlatPreHirFunction, MlilPreviewError> {
    if pcode.blocks.is_empty() {
        return Err(MlilPreviewError::UnsupportedPattern(
            "builder_v2_empty_pcode",
        ));
    }

    let split = split_and_normalize_cfg(pcode, options, binary, type_context);
    if split.pcode.blocks.is_empty() {
        return Err(MlilPreviewError::UnsupportedPattern("builder_v2_empty_cfg"));
    }
    fission_core::work_budget::charge(fission_core::work_budget::WorkStage::NirBuild, 1);
    MlilPreviewError::work_budget_checkpoint()?;

    let ssa_config =
        SsaBuildConfig::with_call_effects().with_extra_roots(split.landing_pads.iter().copied());
    let (ssa, idom) = build_scalar_ssa_with_config(
        &split.pcode,
        &split.successors,
        &split.predecessors,
        options,
        type_context,
        &ssa_config,
    );
    fission_core::work_budget::charge(fission_core::work_budget::WorkStage::NirBuild, 1);
    MlilPreviewError::work_budget_checkpoint()?;

    if cfg!(debug_assertions) || ValidationMode::from_env() != ValidationMode::Off {
        validate_scalar_ssa_with_config(
            &split.pcode,
            &split.successors,
            &split.predecessors,
            &ssa,
            options,
            type_context,
            &ssa_config,
        )
        .map_err(|_| MlilPreviewError::IrInvariantViolation)?;
    }

    let register_namer = RegisterNamer::from_options(options);
    let numbering = PcodeSpaceNumbering::detect(&split.pcode);
    let reachable: BTreeSet<usize> = (0..split.pcode.blocks.len()).collect();
    let active_reg_space = active_register_space(&split.pcode, &reachable);
    let control = ControlRegs::from_options(options, active_reg_space);
    let resolved_branch_inds = resolve_indirect_branches(
        &split,
        &ssa,
        numbering,
        options,
        binary,
        &register_namer,
        &control,
    );
    let selected_call_returns =
        calls::select_call_return_slots(&split.pcode, &ssa, options, &register_namer);
    let return_reaching = compute_return_reaching_values(
        &split.pcode,
        &split.term_targets,
        &resolved_branch_inds,
        &ssa,
        &selected_call_returns,
        &idom,
        active_reg_space,
        options,
        type_context,
        &register_namer,
    );
    let func_returns_void = !return_reaching.is_empty()
        && return_reaching
            .values()
            .all(|r| r.primary_run.is_none() && r.float_run.is_none());
    let tail_calls = compute_tail_call_reaching_values(
        &split.pcode,
        &split.term_targets,
        &resolved_branch_inds,
        &ssa,
        &selected_call_returns,
        &idom,
        active_reg_space,
        options,
        type_context,
        &register_namer,
        func_returns_void,
    );
    let exact_stack_offsets = compute_exact_stack_offsets(&split.pcode, &ssa, options);
    let liveness = compute_live_slice(
        &split.pcode,
        &split.term_targets,
        &resolved_branch_inds,
        &tail_calls,
        &ssa,
        &selected_call_returns,
        &exact_stack_offsets,
        numbering,
        options,
        type_context,
        &register_namer,
        &control,
        &return_reaching,
    );
    let int_param_offsets: &[u64] = options
        .cspec_param_offsets
        .as_deref()
        .unwrap_or(&register_namer.int_param_offsets);
    let min_reg_param_arity = tail_calls
        .values()
        .flat_map(|tc| tc.args.iter().enumerate())
        .filter_map(|(arg_idx, arg)| match arg {
            TailCallArg::EntryParamSlot(slot) => Some(slot + 1),
            TailCallArg::Ssa(pieces) if !pieces.is_empty() => {
                let &param_off = int_param_offsets.get(arg_idx)?;
                let param_end = param_off
                    .saturating_add(u64::from(storage::register_width_at(param_off, options)));
                let all_entry_in_slot = pieces.iter().all(|&(s, vid)| {
                    s.space_id == active_reg_space
                        && s.offset >= param_off
                        && s.offset.saturating_add(u64::from(s.size)) <= param_end
                        && ssa.value(vid).is_some_and(|v| {
                            v.definition == fission_midend_core::ir::SsaValueDefinition::Input
                        })
                });
                all_entry_in_slot.then_some(arg_idx + 1)
            }
            TailCallArg::Ssa(_) => None,
        })
        .max()
        .unwrap_or(0);
    let suppress_entry_register_params =
        storage::should_suppress_entry_register_params(name, address, options, binary);
    let mut tables = V2Tables::build(
        &split.pcode,
        &ssa,
        &selected_call_returns,
        &liveness,
        options,
        type_context,
        &register_namer,
        &control,
        min_reg_param_arity,
        suppress_entry_register_params,
    );
    let entry_inits = std::mem::take(&mut tables.entry_inits);

    let mut return_type = NirType::Unknown;
    let mut blocks = Vec::with_capacity(split.pcode.blocks.len());
    let mut lowerer = OpLowerer {
        pcode: &split.pcode,
        ssa: &ssa,
        selected_call_returns: &selected_call_returns,
        numbering,
        liveness: &liveness,
        exact_stack_offsets: &exact_stack_offsets,
        options,
        type_context,
        register_namer: &register_namer,
        control: &control,
        tables: &mut tables,
        resolver: PointerResolver::new(&split.pcode, &ssa, options),
        literals: LiteralResolver::new(options, binary),
    };

    for (block_idx, pcode_block) in split.pcode.blocks.iter().enumerate() {
        fission_core::work_budget::charge(fission_core::work_budget::WorkStage::NirBuild, 1);
        MlilPreviewError::work_budget_checkpoint()?;
        let mut stmts = Vec::new();
        let mut only_computes = true;
        for (op_idx, op) in pcode_block.ops.iter().enumerate() {
            let site = SsaOpSite {
                block: block_idx as u32,
                op: op_idx as u32,
            };
            if !liveness.live_ops.contains(&site) {
                continue;
            }
            fission_core::work_budget::charge(fission_core::work_budget::WorkStage::NirBuild, 1);
            MlilPreviewError::work_budget_checkpoint()?;
            let is_effectful_userop =
                matches!(op.opcode, PcodeOpcode::CallOther | PcodeOpcode::ValueUserOp)
                    && !matches!(
                        classify_userop_effect(op, options),
                        UseropEffectKind::PureValue
                    );
            if (matches!(
                op.opcode,
                PcodeOpcode::Store | PcodeOpcode::Call | PcodeOpcode::CallInd
            ) || is_effectful_userop)
                && !(op.opcode == PcodeOpcode::Store && !ssa.dynamic_guards.contains_key(&site))
            {
                only_computes = false;
            }
            lowerer.lower_op(site, op, &mut stmts)?;
        }

        let term = match &split.term_targets[block_idx] {
            SplitTermTarget::Jump(target) => FlatTerm::Jump {
                target: BlockId(*target as u32),
            },
            SplitTermTarget::Branch { taken, fallthrough } => {
                let op_idx = pcode_block
                    .ops
                    .len()
                    .checked_sub(1)
                    .ok_or(MlilPreviewError::UnsupportedCfgBranchTarget)?;
                let op = &pcode_block.ops[op_idx];
                let cond = lowerer.lower_branch_cond(
                    SsaOpSite {
                        block: block_idx as u32,
                        op: op_idx as u32,
                    },
                    op,
                )?;
                FlatTerm::Branch {
                    cond,
                    origin: StmtOrigin::at(op.address),
                    then_target: BlockId(*taken as u32),
                    else_target: BlockId(*fallthrough as u32),
                }
            }
            SplitTermTarget::Return => {
                let origin = pcode_block
                    .ops
                    .last()
                    .map_or(StmtOrigin::NONE, |op| StmtOrigin::at(op.address));
                let ret = recover_return_expr(
                    block_idx,
                    lowerer.ssa,
                    lowerer.tables,
                    &return_reaching,
                    options,
                    &register_namer,
                );
                let value = if let Some((expr, ty)) = ret {
                    if matches!(return_type, NirType::Unknown) {
                        return_type = ty;
                    }
                    Some(expr)
                } else {
                    None
                };
                FlatTerm::Return { value, origin }
            }
            SplitTermTarget::TailBranch { .. } => {
                let tc = tail_calls
                    .get(&block_idx)
                    .ok_or(MlilPreviewError::UnsupportedPattern("builder_v2_tail_call"))?;
                only_computes = false;
                lowerer.lower_tail_call(tc)?
            }
            SplitTermTarget::IndirectBranch { targets } => match resolved_branch_inds
                .get(&block_idx)
            {
                Some(ResolvedBranchInd::Jump(dst)) => FlatTerm::Jump {
                    target: BlockId(*dst as u32),
                },
                Some(ResolvedBranchInd::TailCall { .. }) => {
                    let tc = tail_calls
                        .get(&block_idx)
                        .ok_or(MlilPreviewError::UnsupportedPattern("builder_v2_tail_call"))?;
                    only_computes = false;
                    lowerer.lower_tail_call(tc)?
                }
                Some(ResolvedBranchInd::Switch(sw)) => {
                    let selector_bid = lowerer.tables.binding_for_value(sw.selector_value).ok_or(
                        MlilPreviewError::UnsupportedPattern("builder_v2_branch_ind"),
                    )?;
                    let selector =
                        PreHirExpr::Var(lowerer.tables.binding_name(selector_bid).to_string());
                    let cases = sw
                        .cases
                        .iter()
                        .map(|(values, target)| FlatSwitchCase {
                            values: values.clone(),
                            target: BlockId(*target as u32),
                        })
                        .collect();
                    let origin = pcode_block
                        .ops
                        .last()
                        .map_or(StmtOrigin::NONE, |op| StmtOrigin::at(op.address));
                    FlatTerm::Switch {
                        selector,
                        origin,
                        cases,
                        default: sw.default.map(|d| BlockId(d as u32)),
                        fallback_stmt: None,
                    }
                }
                None => {
                    if targets.is_empty()
                        && let Some(op_idx) = pcode_block.ops.len().checked_sub(1)
                    {
                        let op = &pcode_block.ops[op_idx];
                        let site = SsaOpSite {
                            block: block_idx as u32,
                            op: op_idx as u32,
                        };
                        only_computes = false;
                        lowerer.lower_indirect_tail_call(site, op, tail_calls.get(&block_idx))?
                    } else if let Some(op_idx) = pcode_block.ops.len().checked_sub(1)
                        && let Some(target_vn) = pcode_block.ops[op_idx].inputs.first()
                    {
                        let op = &pcode_block.ops[op_idx];
                        let site = SsaOpSite {
                            block: block_idx as u32,
                            op: op_idx as u32,
                        };
                        let selector = lowerer.read_transfer_target(site, 0, target_vn)?;
                        let cases = targets
                            .iter()
                            .enumerate()
                            .map(|(i, &t)| FlatSwitchCase {
                                values: vec![i as i64],
                                target: BlockId(t as u32),
                            })
                            .collect();
                        FlatTerm::Switch {
                            selector,
                            origin: StmtOrigin::at(op.address),
                            cases,
                            default: None,
                            fallback_stmt: None,
                        }
                    } else {
                        return Err(MlilPreviewError::UnsupportedPattern(
                            "builder_v2_branch_ind",
                        ));
                    }
                }
            },
            SplitTermTarget::Fallthrough(Some(next)) => FlatTerm::Jump {
                target: BlockId(*next as u32),
            },
            SplitTermTarget::Fallthrough(None) => FlatTerm::Trap { stmt: None },
        };

        blocks.push(FlatBlock {
            id: BlockId(block_idx as u32),
            target_key: split.target_keys[block_idx],
            start_address: pcode_block.start_address,
            stmts,
            term,
            only_computes,
            is_synthetic_edge_block: false,
        });
    }

    let metadata = lowerer.literals.into_metadata();
    let mut landing_pads: Vec<BlockId> = split
        .landing_pads
        .iter()
        .map(|&idx| BlockId(idx as u32))
        .collect();
    place_edge_copies(
        &ssa,
        &liveness.live_values,
        &mut tables,
        &mut blocks,
        &mut landing_pads,
        entry_inits,
    );
    MlilPreviewError::work_budget_checkpoint()?;
    prune_unused_piece_extracts(&mut tables, &mut blocks);
    MlilPreviewError::work_budget_checkpoint()?;
    fold::fold_single_use_temps(&mut tables, &mut blocks, options);
    MlilPreviewError::work_budget_checkpoint()?;
    if thread_redundant_branch_jumps(&mut blocks, &landing_pads) {
        compact_reachable_blocks(&mut blocks, &mut landing_pads);
        fold::fold_single_use_temps(&mut tables, &mut blocks, options);
        MlilPreviewError::work_budget_checkpoint()?;
    }

    let has_bare_return = blocks.iter().any(|b| {
        matches!(b.term, FlatTerm::Return { value: None, .. })
            || matches!(
                b.term,
                FlatTerm::Leave {
                    stmt: PreHirStmt::Return(None, _)
                }
            )
    });
    let has_value_return = blocks.iter().any(|b| {
        matches!(b.term, FlatTerm::Return { value: Some(_), .. })
            || matches!(
                b.term,
                FlatTerm::Leave {
                    stmt: PreHirStmt::Return(Some(_), _)
                }
            )
    });
    let surface_return_type_name =
        (has_bare_return && !has_value_return).then(|| "void".to_string());
    let abi = build_abi_contract(
        options,
        &register_namer,
        type_context,
        suppress_entry_register_params,
    );
    Ok(FlatPreHirFunction {
        name: resolved_hir_function_name(name, address, type_context),
        entry: BlockId(0),
        landing_pads,
        blocks,
        storages: tables.storages,
        bindings: tables.bindings,
        param_ids: tables.param_ids,
        return_type,
        surface_return_type_name,
        abi,
        metadata,
        stats: NirBuildStats::default(),
    })
}
