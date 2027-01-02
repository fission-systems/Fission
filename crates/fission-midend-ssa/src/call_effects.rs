//! Explicit ISA-agnostic per-call-site ABI and supervisor-call effect specs.
//!
//! Derives [`CallSiteSpec`] entries for `Call`, `CallInd`, and unclassed
//! `CallOther` operations directly from `fission-cspec` (`RegisterNamer`,
//! `return_output_registers`), `MlilPreviewOptions`, `PreviewTypeContext`, and
//! `fission_pcode_ir::clobbers_call_registers`. Zero per-ISA branches live here
//! (ADR 0009): every register offset, width, preserved set, and supervisor
//! table comes from the configured target model.

use crate::dynamic_guards::resolve_lifted_direct_call_target;
use fission_cspec::RegisterNamer;
use fission_cspec::apply::return_output_registers;
use fission_midend_core::ir::{
    MlilPreviewOptions, NirCallEffectSummary, PreviewTypeContext, SsaCallKind, SsaMemoryEffect,
    SsaOpSite, SsaStorageKey,
};
use fission_pcode_ir::space::{RUST_SLEIGH_REGISTER_SPACE_ID, is_register_space_id};
use fission_pcode_ir::{
    PcodeFunction, PcodeOp, PcodeOpcode, Varnode, clobbers_call_registers, userop_index,
};
use std::collections::{BTreeMap, BTreeSet};

/// Derived ABI/supervisor effect specification for one call-like P-code op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSiteSpec {
    pub site: SsaOpSite,
    pub kind: SsaCallKind,
    pub target: Option<String>,
    /// Implicit argument varnodes read before the call executes.
    pub arg_varnodes: Vec<Varnode>,
    /// Implicit return-value varnodes defined by the call (empty for proven `returns_void`).
    pub return_varnodes: Vec<Varnode>,
    /// Subset of arg/return varnodes that must exist in `StorageLayout` even when
    /// unobserved in explicit P-code operands (e.g., proven arity / primary return).
    pub forced_varnodes: Vec<Varnode>,
    /// When `Some`, ONLY register storages overlapping these varnodes are clobbered
    /// (used for modeled supervisor calls like `syscall`). When `None`, every observed
    /// register storage not proven preserved (and not in `return_varnodes`/`op.output`)
    /// is clobbered.
    pub explicit_clobbers: Option<Vec<Varnode>>,
    /// Preserved register byte ranges `(space_id, offset, size)` for this call site
    /// (callee-saved `unaffected`, stack pointer, plus per-callee IPRA-preserved arg slots).
    pub preserved_ranges: Vec<(u64, u64, u32)>,
    pub memory_effect: SsaMemoryEffect,
    pub noreturn: bool,
}

/// Register address-space id used by lifted varnodes in `reachable` blocks,
/// defaulting to [`RUST_SLEIGH_REGISTER_SPACE_ID`] when no register varnode appears.
pub fn active_register_space(pcode: &PcodeFunction, reachable: &BTreeSet<usize>) -> u64 {
    for &block in reachable {
        let Some(pcode_block) = pcode.blocks.get(block) else {
            continue;
        };
        for op in &pcode_block.ops {
            for vn in op.inputs.iter().chain(op.output.iter()) {
                if !vn.is_constant && is_register_space_id(vn.space_id) {
                    return vn.space_id;
                }
            }
        }
    }
    RUST_SLEIGH_REGISTER_SPACE_ID
}

fn normalize_reg_varnode(mut vn: Varnode, active_reg_space: u64) -> Varnode {
    if is_register_space_id(vn.space_id) {
        vn.space_id = active_reg_space;
    }
    vn
}

fn reg_vn(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

pub(crate) fn resolve_userop_name<'a>(
    op: &PcodeOp,
    options: &'a MlilPreviewOptions,
) -> Option<&'a str> {
    let idx = userop_index(op)?;
    options.userops.get(&idx).map(String::as_str)
}

fn is_call_other_noop_or_classed(op: &PcodeOp, options: &MlilPreviewOptions) -> bool {
    if !clobbers_call_registers(op, &options.userop_classes) {
        return true;
    }
    resolve_userop_name(op, options)
        .is_some_and(|name| options.cspec_callother_noops.contains(name))
}

/// Shared predicate keeping `call_effects` and opt-in `dynamic_guards` in sync
/// for `CallOther` operations that behave as calls.
pub fn should_include_callother_dynamic_guard(op: &PcodeOp, options: &MlilPreviewOptions) -> bool {
    op.opcode == PcodeOpcode::CallOther && !is_call_other_noop_or_classed(op, options)
}

fn ranges_overlap(
    space_a: u64,
    start_a: u64,
    size_a: u32,
    space_b: u64,
    start_b: u64,
    end_b: u64,
) -> bool {
    if space_a != space_b || size_a == 0 {
        return false;
    }
    let Some(end_a) = start_a.checked_add(u64::from(size_a)) else {
        return false;
    };
    start_a < end_b && start_b < end_a
}

fn varnode_overlaps_any(vn: &Varnode, others: &[Varnode]) -> bool {
    let Some(end) = vn.offset.checked_add(u64::from(vn.size)) else {
        return false;
    };
    others.iter().any(|other| {
        ranges_overlap(
            other.space_id,
            other.offset,
            other.size,
            vn.space_id,
            vn.offset,
            end,
        )
    })
}

fn varnode_exact_present(vn: &Varnode, list: &[Varnode]) -> bool {
    list.iter().any(|existing| {
        existing.space_id == vn.space_id && existing.offset == vn.offset && existing.size == vn.size
    })
}

fn register_width_at(offset: u64, options: &MlilPreviewOptions) -> u32 {
    let pointer_size = options.pointer_size;
    if let Some(map) = options.sla_register_map.as_ref() {
        if pointer_size > 0 && map.contains_key(&(offset, pointer_size)) {
            return pointer_size;
        }
        let mut best_le: Option<u32> = None;
        let mut smallest: Option<u32> = None;
        for &(reg_offset, reg_size) in map.keys() {
            if reg_offset != offset || reg_size == 0 {
                continue;
            }
            if reg_size <= pointer_size {
                best_le = Some(best_le.map_or(reg_size, |prev| prev.max(reg_size)));
            }
            smallest = Some(smallest.map_or(reg_size, |prev| prev.min(reg_size)));
        }
        if let Some(width) = best_le.or(smallest) {
            return width;
        }
    }
    pointer_size.max(1)
}

fn compute_base_preserved_ranges(
    active_reg_space: u64,
    options: &MlilPreviewOptions,
) -> Vec<(u64, u64, u32)> {
    let mut ranges = Vec::new();
    let mut covered_offsets = BTreeSet::new();

    if let Some(live_outs) = options.cspec_return_live_outs.as_ref() {
        for &(offset, size) in live_outs {
            if size == 0 {
                continue;
            }
            if options.cspec_unaffected_offsets.contains(&offset)
                || options.cspec_stack_pointer_offset == Some(offset)
            {
                ranges.push((active_reg_space, offset, size));
                covered_offsets.insert(offset);
            }
        }
    }

    for &offset in &options.cspec_unaffected_offsets {
        if !covered_offsets.contains(&offset) {
            ranges.push((active_reg_space, offset, register_width_at(offset, options)));
            covered_offsets.insert(offset);
        }
    }
    if let Some(sp_offset) = options.cspec_stack_pointer_offset
        && !covered_offsets.contains(&sp_offset)
    {
        ranges.push((
            active_reg_space,
            sp_offset,
            register_width_at(sp_offset, options),
        ));
    }

    if let Some(map) = options.sla_register_map.as_ref() {
        let mut ignored_names: BTreeSet<String> = options
            .pspec_hidden_registers
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        for (name, _) in &options.pspec_tracked_context {
            ignored_names.insert(name.to_ascii_lowercase());
        }
        if !ignored_names.is_empty() {
            for (&(offset, size), name) in map.iter() {
                if size > 0 && ignored_names.contains(&name.to_ascii_lowercase()) {
                    ranges.push((active_reg_space, offset, size));
                }
            }
        }
    }

    ranges.sort_unstable();
    ranges.dedup();
    ranges
}

fn call_memory_effect(summary: Option<&NirCallEffectSummary>) -> SsaMemoryEffect {
    if summary.is_some_and(|summary| summary.may_call_unknown == Some(false)) {
        let summary = summary.expect("closed summary was checked");
        match (
            summary.reads_memory.unwrap_or(true),
            summary.writes_memory.unwrap_or(true),
        ) {
            (false, false) => SsaMemoryEffect::None,
            (true, false) => SsaMemoryEffect::Read,
            (false, true) => SsaMemoryEffect::Write,
            (true, true) => SsaMemoryEffect::ReadWrite,
        }
    } else {
        SsaMemoryEffect::ReadWrite
    }
}

fn collect_observed_reg_ranges(
    pcode: &PcodeFunction,
    reachable: &BTreeSet<usize>,
) -> Vec<(u64, u64, u64)> {
    let mut ranges = Vec::new();
    for &block in reachable {
        let Some(pcode_block) = pcode.blocks.get(block) else {
            continue;
        };
        for op in &pcode_block.ops {
            for vn in op.inputs.iter().chain(op.output.iter()) {
                if vn.is_constant || vn.size == 0 || !is_register_space_id(vn.space_id) {
                    continue;
                }
                if let Some(end) = vn.offset.checked_add(u64::from(vn.size)) {
                    ranges.push((vn.space_id, vn.offset, end));
                }
            }
        }
    }
    ranges.sort_unstable();
    ranges.dedup();
    ranges
}

fn is_observed(vn: &Varnode, observed: &[(u64, u64, u64)]) -> bool {
    observed
        .iter()
        .any(|&(sp, start, end)| ranges_overlap(vn.space_id, vn.offset, vn.size, sp, start, end))
}

fn push_abi_arg_varnodes(
    int_param_offsets: &[u64],
    locked: Option<usize>,
    proven_min: usize,
    active_reg_space: u64,
    options: &MlilPreviewOptions,
    observed: &[(u64, u64, u64)],
    arg_varnodes: &mut Vec<Varnode>,
    forced_varnodes: &mut Vec<Varnode>,
) {
    for (idx, &offset) in int_param_offsets.iter().enumerate() {
        if locked.is_some_and(|n| idx >= n) {
            break;
        }
        let vn = reg_vn(active_reg_space, offset, register_width_at(offset, options));
        let forced = locked.is_some_and(|n| idx < n) || idx < proven_min;
        if forced || is_observed(&vn, observed) {
            if !varnode_exact_present(&vn, arg_varnodes) {
                arg_varnodes.push(vn.clone());
            }
            if forced && !varnode_exact_present(&vn, forced_varnodes) {
                forced_varnodes.push(vn);
            }
        }
    }

    if let Some(float_offsets) = options.cspec_float_param_offsets.as_deref() {
        for (idx, &offset) in float_offsets.iter().enumerate() {
            if options.cspec_float_shares_int_slots && locked.is_some_and(|n| idx >= n) {
                break;
            }
            let width = options
                .cspec_float_param_regs
                .as_ref()
                .and_then(|slots| slots.get(idx))
                .and_then(|regs| regs.iter().map(|r| r.bits / 8).max())
                .filter(|&bytes| bytes > 0)
                .unwrap_or_else(|| register_width_at(offset, options));
            let vn = reg_vn(active_reg_space, offset, width);
            if is_observed(&vn, observed) && !varnode_exact_present(&vn, arg_varnodes) {
                arg_varnodes.push(vn);
            }
        }
    }
}

fn push_abi_return_varnodes(
    active_reg_space: u64,
    options: &MlilPreviewOptions,
    register_namer: &RegisterNamer,
    observed: &[(u64, u64, u64)],
    force_primary: bool,
    return_varnodes: &mut Vec<Varnode>,
    forced_varnodes: &mut Vec<Varnode>,
) {
    if let Some(offset) = options.cspec_return_offset.or(register_namer.return_offset) {
        let vn = reg_vn(active_reg_space, offset, register_width_at(offset, options));
        if force_primary || is_observed(&vn, observed) {
            if !varnode_exact_present(&vn, return_varnodes) {
                return_varnodes.push(vn.clone());
            }
            if force_primary && !varnode_exact_present(&vn, forced_varnodes) {
                forced_varnodes.push(vn);
            }
        }
    }

    let mut candidates = Vec::new();
    if let Some(offset) = options.cspec_return_second_offset {
        candidates.push((offset, register_width_at(offset, options)));
    }
    if let Some(offset) = options.cspec_float_return_offset {
        candidates.push((offset, register_width_at(offset, options)));
    }
    if let Some(outputs) = return_output_registers(options) {
        candidates.extend(outputs);
    }

    for (offset, size) in candidates {
        if size == 0 {
            continue;
        }
        let vn = reg_vn(active_reg_space, offset, size);
        if is_observed(&vn, observed) && !varnode_overlaps_any(&vn, return_varnodes) {
            return_varnodes.push(vn);
        }
    }
}

/// Derive explicit [`CallSiteSpec`] entries for every reachable `Call`,
/// `CallInd`, and unclassed `CallOther` operation.
pub fn derive_call_site_specs(
    pcode: &PcodeFunction,
    reachable: &BTreeSet<usize>,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> BTreeMap<SsaOpSite, CallSiteSpec> {
    let active_reg_space = active_register_space(pcode, reachable);
    let register_namer = RegisterNamer::from_options(options);
    let observed = collect_observed_reg_ranges(pcode, reachable);
    let base_preserved_ranges = compute_base_preserved_ranges(active_reg_space, options);
    let mut specs = BTreeMap::new();

    for &block in reachable {
        let Some(pcode_block) = pcode.blocks.get(block) else {
            continue;
        };
        for (op_index, op) in pcode_block.ops.iter().enumerate() {
            let site = SsaOpSite {
                block: block as u32,
                op: op_index as u32,
            };
            let spec = match op.opcode {
                PcodeOpcode::Call | PcodeOpcode::CallInd => {
                    let kind = if op.opcode == PcodeOpcode::Call {
                        SsaCallKind::Direct
                    } else {
                        SsaCallKind::Indirect
                    };
                    let target = resolve_lifted_direct_call_target(op, options, type_context);
                    let effect_summary = target
                        .as_deref()
                        .and_then(|t| type_context?.call_effect_summaries.get(t));
                    let proto_summary = target
                        .as_deref()
                        .and_then(|t| type_context?.call_prototype_summaries.get(t));
                    let memory_effect = call_memory_effect(effect_summary);
                    let noreturn =
                        effect_summary.is_some_and(NirCallEffectSummary::proves_no_return);
                    let returns_void = proto_summary.is_some_and(|p| p.returns_void)
                        || target.as_deref().and_then(|t| {
                            type_context?.call_result_is_source_value.get(t).copied()
                        }) == Some(false);

                    let int_param_offsets: &[u64] = if let Some(proto) =
                        proto_summary.filter(|p| !p.param_register_offsets.is_empty())
                    {
                        &proto.param_register_offsets
                    } else {
                        options
                            .cspec_param_offsets
                            .as_deref()
                            .unwrap_or(&register_namer.int_param_offsets)
                    };

                    let locked = proto_summary.and_then(|p| p.locked_exact_arity);
                    let proven_min = proto_summary.map_or(0, |p| {
                        p.proven_min_arity
                            .unwrap_or(0)
                            .max(p.variadic_fixed_arity.unwrap_or(0))
                    });
                    let mut arg_varnodes = Vec::new();
                    let mut forced_varnodes = Vec::new();
                    push_abi_arg_varnodes(
                        int_param_offsets,
                        locked,
                        proven_min,
                        active_reg_space,
                        options,
                        &observed,
                        &mut arg_varnodes,
                        &mut forced_varnodes,
                    );

                    let mut return_varnodes = Vec::new();
                    if !returns_void {
                        push_abi_return_varnodes(
                            active_reg_space,
                            options,
                            &register_namer,
                            &observed,
                            true,
                            &mut return_varnodes,
                            &mut forced_varnodes,
                        );
                    }

                    let mut preserved_ranges = base_preserved_ranges.clone();
                    let modified_slots = op
                        .inputs
                        .first()
                        .filter(|vn| vn.is_constant)
                        .and_then(|vn| {
                            type_context?
                                .callee_argument_register_writes
                                .get(&vn.offset)
                        })
                        .map(Vec::as_slice)
                        .or_else(|| {
                            effect_summary
                                .and_then(|s| s.modified_argument_register_slots.as_deref())
                        });
                    if let Some(modified_slots) = modified_slots {
                        for (idx, &offset) in int_param_offsets.iter().enumerate() {
                            if !modified_slots.contains(&idx) {
                                preserved_ranges.push((
                                    active_reg_space,
                                    offset,
                                    register_width_at(offset, options),
                                ));
                            }
                        }
                        preserved_ranges.sort_unstable();
                        preserved_ranges.dedup();
                    }

                    CallSiteSpec {
                        site,
                        kind,
                        target,
                        arg_varnodes,
                        return_varnodes,
                        forced_varnodes,
                        explicit_clobbers: None,
                        preserved_ranges,
                        memory_effect,
                        noreturn,
                    }
                }
                PcodeOpcode::CallOther => {
                    if is_call_other_noop_or_classed(op, options) {
                        continue;
                    }
                    let userop_name = resolve_userop_name(op, options).map(str::to_owned);
                    let (sup_args, sup_clobbers) = if let Some(name) = userop_name.as_deref() {
                        (
                            register_namer.supervisor_call_argument_registers(name),
                            register_namer.supervisor_call_clobbered_registers(name),
                        )
                    } else {
                        (Vec::new(), Vec::new())
                    };
                    if !sup_args.is_empty() || !sup_clobbers.is_empty() {
                        let name = userop_name.expect("supervisor tables require userop name");
                        let mut arg_varnodes = Vec::new();
                        let mut forced_varnodes = Vec::new();
                        for (idx, raw_vn) in sup_args.into_iter().enumerate() {
                            let vn = normalize_reg_varnode(raw_vn, active_reg_space);
                            let forced = idx == 0;
                            if forced || is_observed(&vn, &observed) {
                                if !varnode_exact_present(&vn, &arg_varnodes) {
                                    arg_varnodes.push(vn.clone());
                                }
                                if forced && !varnode_exact_present(&vn, &forced_varnodes) {
                                    forced_varnodes.push(vn);
                                }
                            }
                        }
                        let mut return_varnodes = Vec::new();
                        let mut rest_clobbers = Vec::new();
                        for raw_vn in sup_clobbers {
                            let vn = normalize_reg_varnode(raw_vn, active_reg_space);
                            if register_namer.is_primary_return_register(&vn) {
                                if !varnode_exact_present(&vn, &return_varnodes) {
                                    return_varnodes.push(vn.clone());
                                }
                                if !varnode_exact_present(&vn, &forced_varnodes) {
                                    forced_varnodes.push(vn);
                                }
                            } else if !varnode_exact_present(&vn, &rest_clobbers) {
                                rest_clobbers.push(vn);
                            }
                        }
                        CallSiteSpec {
                            site,
                            kind: SsaCallKind::Supervisor { userop: name },
                            target: None,
                            arg_varnodes,
                            return_varnodes,
                            forced_varnodes,
                            explicit_clobbers: Some(rest_clobbers),
                            preserved_ranges: Vec::new(),
                            memory_effect: SsaMemoryEffect::ReadWrite,
                            noreturn: false,
                        }
                    } else {
                        let int_param_offsets = options
                            .cspec_param_offsets
                            .as_deref()
                            .unwrap_or(&register_namer.int_param_offsets);
                        let mut arg_varnodes = Vec::new();
                        let mut forced_varnodes = Vec::new();
                        push_abi_arg_varnodes(
                            int_param_offsets,
                            None,
                            0,
                            active_reg_space,
                            options,
                            &observed,
                            &mut arg_varnodes,
                            &mut forced_varnodes,
                        );
                        let mut return_varnodes = Vec::new();
                        if op.output.is_none() {
                            push_abi_return_varnodes(
                                active_reg_space,
                                options,
                                &register_namer,
                                &observed,
                                true,
                                &mut return_varnodes,
                                &mut forced_varnodes,
                            );
                        }
                        CallSiteSpec {
                            site,
                            kind: SsaCallKind::UnknownUserop {
                                userop: userop_name,
                            },
                            target: None,
                            arg_varnodes,
                            return_varnodes,
                            forced_varnodes,
                            explicit_clobbers: None,
                            preserved_ranges: base_preserved_ranges.clone(),
                            memory_effect: SsaMemoryEffect::ReadWrite,
                            noreturn: false,
                        }
                    }
                }
                _ => continue,
            };
            specs.insert(site, spec);
        }
    }

    specs
}

/// Whether `storage` keeps its value across the call described by `spec`.
///
/// Note: callers filter out `return_varnodes` and `operation_outputs[site]`
/// before consulting this helper for clobber selection.
pub fn is_storage_preserved_at_call(
    storage: SsaStorageKey,
    spec: &CallSiteSpec,
    register_namer: &RegisterNamer,
) -> bool {
    if let Some(explicit) = &spec.explicit_clobbers {
        let Some(end) = storage.offset.checked_add(u64::from(storage.size)) else {
            return true;
        };
        return !explicit.iter().any(|vn| {
            ranges_overlap(
                vn.space_id,
                vn.offset,
                vn.size,
                storage.space_id,
                storage.offset,
                end,
            )
        });
    }

    let Some(storage_end) = storage.offset.checked_add(u64::from(storage.size)) else {
        return false;
    };
    if spec.preserved_ranges.iter().any(|&(sp, off, sz)| {
        sp == storage.space_id
            && sz > 0
            && off
                .checked_add(u64::from(sz))
                .is_some_and(|range_end| off <= storage.offset && storage_end <= range_end)
    }) {
        return true;
    }

    let vn = reg_vn(storage.space_id, storage.offset, storage.size);
    register_namer.is_stack_pointer_varnode(&vn) || register_namer.is_windows_teb_base(&vn)
}
