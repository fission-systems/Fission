use super::*;
use crate::decode_rust_sleigh_pcode;
use crate::{
    CallEffectSummarySource, NirCallEffectSummary, NirCallPointerPointee, NirCallPrototypeSummary,
    NirFunctionHints, NirType, NirTypeContext, PcodeFunction, PcodeOpcode, RegisterNamer,
    infer_entry_register_param_use,
};
use fission_loader::loader::LoadedBinary;
use fission_midend_normalize::prelude::pre_hir_function_expr_nodes_fit_budget;
use fission_pcode::UseropClass;
use fission_pcode::ir::userop_class;
use fission_signatures::pointer_surface_type_name_is_specific;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

pub(super) struct ScopedCalleeTypeContext<'a> {
    ctx: &'a mut NirTypeContext,
    target_name: String,
    saved_proto: Option<NirCallPrototypeSummary>,
    saved_hints: Option<NirFunctionHints>,
}

impl<'a> ScopedCalleeTypeContext<'a> {
    pub(super) fn enter(
        ctx: &'a mut NirTypeContext,
        target_name: &str,
        new_hints: NirFunctionHints,
    ) -> Self {
        let saved_proto = ctx.call_prototype_summaries.remove(target_name);
        let saved_hints = ctx.function_hints.replace(new_hints);
        Self {
            ctx,
            target_name: target_name.to_string(),
            saved_proto,
            saved_hints,
        }
    }

    pub(super) fn context(&self) -> &NirTypeContext {
        self.ctx
    }
}

impl Drop for ScopedCalleeTypeContext<'_> {
    fn drop(&mut self) {
        self.ctx.function_hints = self.saved_hints.take();
        if let Some(proto) = self.saved_proto.take() {
            self.ctx
                .call_prototype_summaries
                .insert(std::mem::take(&mut self.target_name), proto);
        }
    }
}

pub(super) fn build_preview_callee_summaries(
    binary: &LoadedBinary,
    target_addr: u64,
    target_name: &str,
    type_context: &mut NirTypeContext,
    depth: usize,
    stack: &mut Vec<u64>,
) -> Option<PreviewCalleeFacts> {
    let (function, decode_addr) = match binary.function_at_exact(target_addr) {
        Some(function) => (function, target_addr),
        None => {
            // A PPC64 ELFv1 call branches to the `.opd` descriptor address;
            // decode and summarize the code symbol it names.
            let symbol = binary.global_symbols.get(&target_addr)?;
            let function = binary
                .functions
                .iter()
                .find(|candidate| !candidate.is_import && candidate.name == *symbol)?;
            (function, function.address)
        }
    };
    if function.is_import {
        return None;
    }
    let max_bytes = direct_callee_max_bytes(binary, decode_addr)?;
    let instruction_limit = direct_callee_instruction_limit(max_bytes);
    let next_function = binary.function_after(decode_addr).map(|func| func.address);
    let decoded = decode_direct_callee_cached(binary, decode_addr, target_name)?;
    // The callee's own callees' summaries, so its typed preview sees what it
    // hands its arguments to. They sit in the context only while this callee's
    // summary is built; `callee_context_key` hashes them, so the cache keeps
    // callees whose inner summaries differ apart.
    let mut inner_summaries = ContextRestore::default();
    if depth > 0
        && callee_fan_out_allows_transitive_summaries(
            collect_direct_internal_callee_targets(&decoded.pcode).len(),
        )
    {
        stack.push(target_addr);
        refine_callee_summaries(
            binary,
            &decoded.pcode,
            type_context,
            depth - 1,
            stack,
            Some(&mut inner_summaries),
        );
        stack.pop();
    }
    // The decode above is a pure function of the binary and the address, so it
    // is repeated work too -- but it is also what tells us which inner callees
    // the key needs, so it happens before the lookup rather than after it.
    let cache_key = (
        binary.hash.clone(),
        decode_addr,
        callee_context_key(&decoded.pcode, type_context),
    );
    let mode = if rayon::current_thread_index().is_some() {
        super::single_flight::ExecutionMode::NonBlockingPool
    } else {
        super::single_flight::ExecutionMode::SingleFlight
    };
    // The summary is shared through a process-wide cache, so whichever
    // function asks first pays for it. Charged to that caller's work meter,
    // a function's work would depend on which functions ran before it; it is
    // charged to a meter of its own instead, with the caller's limits. A
    // summary that runs out of that budget is no summary: its content then
    // depends on the callee alone, whoever computes it.
    let limits = fission_core::work_budget::current_work_meter()
        .map(|meter| meter.limits())
        .unwrap_or(fission_core::work_budget::StageWorkLimits::UNLIMITED);
    let mut build = || {
        let meter = fission_core::work_budget::WorkMeter::new(limits);
        let summary = fission_core::work_budget::with_work_scope(meter.clone(), || {
            build_preview_callee_summaries_uncached(
                binary,
                decode_addr,
                target_name,
                type_context,
                function,
                max_bytes,
                instruction_limit,
                next_function,
                &decoded.pcode,
                // A body every path of which reached its end was read whole
                // even when the symbol table gives it no size, as the
                // receiver walk above already takes it.
                decoded.complete_decode || decoded.lifted_every_path,
                decoded.single_pass_instructions,
            )
        });
        summary.filter(|_| meter.exhausted().is_none())
    };
    let stack_frame = decoded.stack_frame;
    let summaries =
        match CALLEE_SUMMARY_SINGLE_FLIGHT.get_or_try_compute(cache_key, mode, || Ok(build())) {
            Ok(summary) => summary,
            Err(err) => {
                // A panicking owner, a poisoned flight lock, or a cancelled waiter
                // used to drop the summary silently. Recompute on this thread so a
                // single failed flight does not degrade every later call site.
                tracing::warn!(
                    target: "fission::facts",
                    address = format_args!("0x{target_addr:x}"),
                    %err,
                    "callee summary single-flight degraded; recomputing locally"
                );
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(build))
                    .ok()
                    .flatten()
            }
        };
    inner_summaries.restore(type_context);
    Some(PreviewCalleeFacts {
        summaries,
        stack_frame,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_preview_callee_summaries_uncached(
    binary: &LoadedBinary,
    target_addr: u64,
    target_name: &str,
    type_context: &mut NirTypeContext,
    function: &fission_loader::loader::types::FunctionInfo,
    max_bytes: usize,
    instruction_limit: usize,
    next_function: Option<u64>,
    pcode: &PcodeFunction,
    complete_decode: bool,
    single_pass_instructions: Option<usize>,
) -> Option<(NirCallEffectSummary, Option<NirCallPrototypeSummary>)> {
    let (mut options, mut register_namer) = cached_preview_render_options_and_namer(binary);
    let mut param_register_offsets = Vec::new();
    if options.calling_convention == fission_pcode::CallingConvention::X86_32
        && register_namer.int_param_offsets.is_empty()
    {
        let inferred = fission_pcode::infer_x86_32_register_param_offsets(pcode, &register_namer);
        if !inferred.is_empty() {
            let mut owned = (*options).clone();
            owned.cspec_param_offsets = Some(inferred.clone());
            register_namer = std::sync::Arc::new(RegisterNamer::from_options(&owned));
            options = std::sync::Arc::new(owned);
            param_register_offsets = inferred;
        }
    }
    // Callee decodes leave the language's userop names out; the supervisor
    // calls among them are looked up once per binary.
    let userops = crate::pipeline::rust_sleigh::language_userops(binary);
    let classes = &options.userop_classes;
    let (mut summary, detail) = summarize_preview_callee_effects(pcode, classes);
    summary.modified_argument_register_slots =
        summarize_modified_argument_register_slots(pcode, &register_namer, complete_decode);
    trace_preview_callee_effect_detail(
        target_name,
        target_addr,
        function.size,
        max_bytes,
        instruction_limit,
        next_function,
        &pcode,
        &detail,
    );
    // Full raw-HIR construction and normalization is deliberately bounded by
    // the callee's decoded semantic size. Effect summarization above remains
    // linear and useful for larger callees, while typed previews beyond this
    // boundary have a sharply different downstream cost profile (large nested
    // regions, type fixed points, and cleanup), so they are not a safe fact
    // source for an interactive caller decompilation.
    const MAX_TYPED_PREVIEW_PCODE_OPS: usize = 2_000;
    const MAX_TYPED_PREVIEW_EXPR_NODES: usize = 20_000;
    let mut infer_prototype = |candidate_pcode: &PcodeFunction,
                               evidence: DirectCalleePrototypeEvidence|
     -> Option<NirCallPrototypeSummary> {
        let op_count = candidate_pcode
            .blocks
            .iter()
            .map(|block| block.ops.len())
            .sum::<usize>();
        if op_count > MAX_TYPED_PREVIEW_PCODE_OPS {
            return None;
        }
        // The body's own reads, plus every slot it hands on untouched to a
        // receiver that consumes it. A slot handed to a receiver whose count
        // is unknown leaves only a lower bound, which must not be locked:
        // a lock deletes a call's further arguments, and those may be the
        // ones the receiver reads.
        let body_use = infer_entry_register_param_use(
            candidate_pcode,
            &register_namer,
            &|op| callother_reads_argument_registers(op, &userops),
            options.cspec_stack_arg_base,
        );
        let (arity, proven_exact) = {
            let receivers = BinaryReceiverFacts {
                binary,
                call_target_refs: &type_context.call_target_refs,
                register_namer: &register_namer,
                incoming_stack_argument_base: options.cspec_stack_arg_base,
                userops: Arc::clone(&userops),
            };
            let mut resolver = ForwardedArityResolver {
                receivers: &receivers,
                stack: vec![target_addr],
            };
            match resolver.body_arity(&body_use).arity {
                ConsumedArgumentArity::Exact(arity) => (arity, true),
                ConsumedArgumentArity::AtLeast { min } => (min, false),
            }
        };
        (arity > 0)
            .then_some(arity)
            .map(|arity| {
                let variadic_fixed_arity = binary
                    .dwarf_functions
                    .get(&target_addr)
                    .filter(|debug| debug.variadic)
                    .filter(|_| !binary.user_signatures.contains_key(&target_addr))
                    .map(|debug| debug.params.len());
                let typed_arity = variadic_fixed_arity.unwrap_or(arity);
                let callee_hints = NirFunctionHints {
                    param_names: (1..=typed_arity)
                        .map(|index| format!("param_{index}"))
                        .collect(),
                    variadic_fixed_arity,
                    ..Default::default()
                };
                let scoped_context =
                    ScopedCalleeTypeContext::enter(type_context, target_name, callee_hints);

                let typed_params = fission_pcode::build_raw_hir(
                    candidate_pcode,
                    target_name,
                    target_addr,
                    &options,
                    Some(binary),
                    Some(scoped_context.context()),
                )
                .ok()
                .and_then(|mut callee| {
                    if !pre_hir_function_expr_nodes_fit_budget(&callee, MAX_TYPED_PREVIEW_EXPR_NODES)
                    {
                        if std::env::var_os("FISSION_PREVIEW_DIAG").is_some() {
                            eprintln!(
                                "[CALLEE-TYPE-DIAG] target={} evidence={} skipped=expr-budget limit={}",
                                target_name,
                                evidence.label(),
                                MAX_TYPED_PREVIEW_EXPR_NODES,
                            );
                        }
                        return None;
                    }
                    fission_midend_normalize::normalize_hir_function(&mut callee);
                    expose_preview_callsite_copy_sources(&mut callee);
                    Some(callee.params)
                })
                .unwrap_or_default();
                drop(scoped_context);

            let mut param_pointer_pointees = vec![None; typed_arity];
            let mut param_surface_type_names = vec![None; typed_arity];
            for (index, param) in typed_params.into_iter().take(typed_arity).enumerate() {
                let surface = param
                    .surface_type_name
                    .filter(|name| pointer_surface_type_name_is_specific(name));
                let pointee = match param.ty {
                    NirType::Ptr(inner) => match *inner {
                        NirType::Int { bits, signed } => {
                            Some(NirCallPointerPointee::Int { bits, signed })
                        }
                        _ if surface.is_some() => Some(NirCallPointerPointee::Unknown),
                        _ => None,
                    },
                    _ if surface.is_some() => Some(NirCallPointerPointee::Unknown),
                    _ => None,
                };
                if pointee.is_some() {
                    param_pointer_pointees[index] = pointee;
                    param_surface_type_names[index] = surface;
                }
            }

            if std::env::var_os("FISSION_PREVIEW_DIAG").is_some() {
                eprintln!(
                    "[CALLEE-TYPE-DIAG] target={} evidence={} arity={} exact={} pointer_pointees={:?} surface_types={:?}",
                    target_name,
                    evidence.label(),
                    arity,
                    proven_exact,
                    param_pointer_pointees,
                    param_surface_type_names
                );
            }

            NirCallPrototypeSummary {
                param_exceeds_stack_slot: Vec::new(),
                param_register_offsets: param_register_offsets.clone(),
                min_arity: variadic_fixed_arity.unwrap_or(arity),
                max_arity: arity.max(variadic_fixed_arity.unwrap_or(0)),
                // A lower bound is not locked: the lock deletes a call's
                // further arguments, and a receiver nobody could count may
                // read them. The slots it does prove are still read at every
                // call, wherever their values come from.
                locked_exact_arity: (proven_exact && variadic_fixed_arity.is_none())
                    .then_some(arity),
                proven_min_arity: (!proven_exact && variadic_fixed_arity.is_none())
                    .then_some(arity),
                variadic_fixed_arity,
                returns_void: false,
                param_pointer_pointees,
                param_surface_type_names,
            }
        })
    };

    let mut prototype = infer_prototype(&pcode, DirectCalleePrototypeEvidence::Complete);
    // The parameter count is read off the callee's own body, so it is a proof
    // of how many arguments the callee takes only when the whole body was
    // decoded. A truncated decode can miss a later read of a further argument
    // register: it is a lower bound, and a lower bound must not delete the
    // call's extra arguments.
    if !complete_decode && let Some(summary) = prototype.as_mut() {
        summary.locked_exact_arity = None;
        summary.proven_min_arity = None;
        summary.min_arity = 0;
    }
    let stable_prefix_limit = direct_callee_stable_prefix_instruction_limit(max_bytes);
    if stable_prefix_limit < instruction_limit
        && !single_pass_instructions.is_some_and(|count| count < stable_prefix_limit)
        && let Some(complete) = prototype.as_mut()
        && complete.param_pointer_pointees.iter().any(Option::is_none)
        && let Ok(stable_prefix_pcode) = decode_rust_sleigh_pcode(
            binary,
            target_name,
            target_addr,
            max_bytes,
            stable_prefix_limit,
            true,
            true,
        )
        .map(|prefix| with_value_userops(binary, prefix))
        // A callee shorter than the prefix limit decodes to the same body
        // either way, and the preview is a function of the p-code alone (the
        // evidence kind only labels diagnostics): it would reproduce the
        // complete preview, whose pointees `merge_preview_pointer_evidence`
        // already keeps. 14-59% of prefix previews on the full benchmark
        // dataset were such repeats, each a raw-HIR build plus a normalize.
        && stable_prefix_pcode != *pcode
        && let Some(stable_prefix) = infer_prototype(
            &stable_prefix_pcode,
            DirectCalleePrototypeEvidence::StablePrefix,
        )
    {
        merge_preview_pointer_evidence(complete, stable_prefix);
    }
    Some((summary, prototype))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectCalleePrototypeEvidence {
    Complete,
    StablePrefix,
}

impl DirectCalleePrototypeEvidence {
    fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::StablePrefix => "stable-prefix",
        }
    }
}

/// Options for a direct-callee prototype preview.
///
/// Every evidence source takes the same bounded linear path, so this does not
/// vary by `DirectCalleePrototypeEvidence`.
#[cfg(test)]
pub(super) fn direct_callee_preview_options(
    base: &crate::NirRenderOptions,
) -> crate::NirRenderOptions {
    let mut options = base.clone();
    options.force_linear_structuring = true;
    options
}

/// Match the ordinary render path's bounded post-layout type opportunity
/// without running structuring (or recursively previewing another callee).
/// The copy pass carries values only inside one effect-free statement run;
/// reapplying the existing call contract then lets an exact callee parameter
/// type reach the newly exposed source binding.
pub(super) fn expose_preview_callsite_copy_sources(
    callee: &mut fission_pcode::PreHirFunction,
) -> bool {
    if !fission_midend_normalize::propagate_copies_in_runs(callee) {
        return false;
    }
    let _ = fission_midend_normalize::apply_callsite_type_prop_pass(callee);
    true
}

pub(super) fn direct_callee_max_bytes(binary: &LoadedBinary, target_addr: u64) -> Option<usize> {
    let function = binary.function_at_exact(target_addr)?;
    const DEFAULT_BYTES: usize = 0x400;
    const MAX_BYTES_CAP: usize = 0x4000;

    if function.size > 0 {
        return Some((function.size as usize).min(MAX_BYTES_CAP).max(1));
    }

    if let Some(next) = binary.function_after(target_addr)
        && next.address > target_addr
    {
        let distance = (next.address - target_addr) as usize;
        return Some(distance.min(MAX_BYTES_CAP).max(1));
    }

    Some(DEFAULT_BYTES)
}

pub(super) fn direct_callee_instruction_limit(max_bytes: usize) -> usize {
    max_bytes.clamp(32, 512)
}

pub(super) fn direct_callee_stable_prefix_instruction_limit(max_bytes: usize) -> usize {
    (max_bytes / 4).clamp(32, 512)
}

pub(super) fn merge_preview_pointer_evidence(
    complete: &mut NirCallPrototypeSummary,
    supplemental: NirCallPrototypeSummary,
) {
    if complete.param_register_offsets.is_empty() && !supplemental.param_register_offsets.is_empty()
    {
        complete.param_register_offsets = supplemental.param_register_offsets;
    }
    for (index, pointee) in supplemental.param_pointer_pointees.into_iter().enumerate() {
        if pointee.is_none()
            || complete
                .param_pointer_pointees
                .get(index)
                .is_some_and(Option::is_some)
        {
            continue;
        }
        if index >= complete.param_pointer_pointees.len() {
            break;
        }
        complete.param_pointer_pointees[index] = pointee;
        if let Some(surface) = supplemental
            .param_surface_type_names
            .get(index)
            .cloned()
            .flatten()
        {
            complete.param_surface_type_names[index] = Some(surface);
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct PreviewCalleeEffectDetail {
    pub(super) store_count: usize,
    pub(super) call_count: usize,
    callind_count: usize,
    callother_count: usize,
    pub(super) return_count: usize,
    block_count: usize,
    op_count: usize,
    pub(super) first_store: Option<(u64, PcodeOpcode)>,
    pub(super) first_call: Option<(u64, Option<u64>, PcodeOpcode)>,
    first_callother: Option<(u64, PcodeOpcode)>,
    first_return: Option<(u64, PcodeOpcode)>,
    last_op_addr: Option<u64>,
    has_fallthrough_past_return: bool,
    is_single_call_return_wrapper: bool,
}

pub(super) fn summarize_preview_callee_effects(
    pcode: &PcodeFunction,
    userop_classes: &std::collections::HashMap<u32, UseropClass>,
) -> (NirCallEffectSummary, PreviewCalleeEffectDetail) {
    let mut reads_memory = Some(false);
    let mut writes_memory = Some(false);
    let mut may_call_unknown = Some(false);
    let mut may_exit = None;
    let mut saw_return = false;
    let mut detail = PreviewCalleeEffectDetail {
        block_count: pcode.blocks.len(),
        ..PreviewCalleeEffectDetail::default()
    };

    for block in &pcode.blocks {
        for op in &block.ops {
            detail.op_count += 1;
            detail.last_op_addr = Some(op.address);
            match op.opcode {
                PcodeOpcode::Load => {
                    reads_memory = Some(true);
                }
                PcodeOpcode::Store => {
                    reads_memory = Some(true);
                    writes_memory = Some(true);
                    detail.store_count += 1;
                    detail.first_store.get_or_insert((op.address, op.opcode));
                }
                PcodeOpcode::Call => {
                    may_call_unknown = Some(true);
                    detail.call_count += 1;
                    detail.first_call.get_or_insert((
                        op.address,
                        op.inputs
                            .first()
                            .and_then(|input| input.is_constant.then_some(input.offset)),
                        op.opcode,
                    ));
                }
                PcodeOpcode::CallInd => {
                    may_call_unknown = Some(true);
                    detail.callind_count += 1;
                    detail
                        .first_call
                        .get_or_insert((op.address, None, op.opcode));
                }
                PcodeOpcode::CallOther => {
                    match userop_class(op, userop_classes) {
                        // It neither calls on nor ends the function, but it
                        // may read or write memory.
                        Some(UseropClass::Ordered) => {
                            reads_memory = Some(true);
                            writes_memory = Some(true);
                        }
                        Some(UseropClass::Value) => {}
                        None => {
                            may_call_unknown = Some(true);
                            may_exit = Some(true);
                        }
                    }
                    detail.callother_count += 1;
                    detail
                        .first_callother
                        .get_or_insert((op.address, op.opcode));
                }
                PcodeOpcode::Return => {
                    saw_return = true;
                    detail.return_count += 1;
                    detail.first_return.get_or_insert((op.address, op.opcode));
                }
                _ => {}
            }
        }
    }

    if let (Some((return_addr, _)), Some(last_op_addr)) = (detail.first_return, detail.last_op_addr)
    {
        detail.has_fallthrough_past_return = last_op_addr > return_addr;
    }
    detail.is_single_call_return_wrapper = detail.store_count == 0
        && detail.callother_count == 0
        && detail.callind_count == 0
        && detail.call_count == 1
        && detail.return_count == 1
        && detail.op_count <= 3;

    if may_exit != Some(true) {
        may_exit = if saw_return && may_call_unknown == Some(false) {
            Some(false)
        } else {
            None
        };
    }

    (
        NirCallEffectSummary {
            reads_memory,
            writes_memory,
            escapes_args: None,
            may_call_unknown,
            may_exit,
            modified_argument_register_slots: None,
            source: Some(CallEffectSummarySource::PreviewCalleeAnalysis),
        },
        detail,
    )
}

pub(super) fn summarize_modified_argument_register_slots(
    pcode: &PcodeFunction,
    register_namer: &RegisterNamer,
    complete_decode: bool,
) -> Option<Vec<usize>> {
    if !complete_decode || pcode.blocks.is_empty() {
        return None;
    }

    let block_indices = pcode
        .blocks
        .iter()
        .map(|block| block.start_address)
        .enumerate()
        .map(|(index, address)| (address, index as u32))
        .collect::<HashMap<_, _>>();
    let instruction_addresses = pcode
        .blocks
        .iter()
        .flat_map(|block| block.ops.iter().map(|op| op.address))
        .collect::<HashSet<_>>();
    let mut instruction_op_seqs = HashSet::new();
    let mut op_seq_to_block = HashMap::new();
    for block in &pcode.blocks {
        for op in &block.ops {
            instruction_op_seqs.insert((op.address, op.seq_num));
            op_seq_to_block
                .entry((op.address, op.seq_num))
                .or_insert(block.index);
        }
    }
    let mut written_slots = BTreeSet::new();
    let mut saw_return = false;

    for (block_position, block) in pcode.blocks.iter().enumerate() {
        if block.index as usize != block_position || block.ops.is_empty() {
            return None;
        }
        if block
            .successors
            .iter()
            .any(|successor| *successor as usize >= pcode.blocks.len())
        {
            return None;
        }

        let last_op_index = block.ops.len() - 1;
        match block.ops[last_op_index].opcode {
            PcodeOpcode::Return => {
                if !block.successors.is_empty() {
                    return None;
                }
                saw_return = true;
            }
            PcodeOpcode::Branch | PcodeOpcode::CBranch => {}
            _ if has_linear_fallthrough_successor(pcode, block_position, block) => {}
            _ => {
                return None;
            }
        }

        for (op_index, op) in block.ops.iter().enumerate() {
            if op.opcode.is_call()
                || op.opcode == PcodeOpcode::BranchInd
                || (op.opcode == PcodeOpcode::Return && op_index != last_op_index)
            {
                return None;
            }
            if op.opcode.is_branch() {
                let target_vn = op.inputs.first()?;
                if target_vn.is_constant && target_vn.space_id == 0 {
                    let raw = if target_vn.offset != 0 {
                        target_vn.offset as u32
                    } else {
                        target_vn.constant_val as u32
                    };
                    let delta = i32::from_le_bytes(raw.to_le_bytes());
                    let target_seq = if delta > 0 {
                        op.seq_num.checked_add(delta as u32)
                    } else if delta < 0 {
                        op.seq_num.checked_sub(delta.unsigned_abs())
                    } else {
                        None
                    }?;
                    let within_same_block_forward = delta > 0
                        && block.ops[op_index + 1..]
                            .iter()
                            .any(|later| later.seq_num == target_seq);
                    let at_instruction = instruction_op_seqs.contains(&(op.address, target_seq));
                    if !at_instruction && !within_same_block_forward {
                        return None;
                    }
                    if op_index == last_op_index
                        && let Some(&target_index) = op_seq_to_block.get(&(op.address, target_seq))
                        && target_index != block.index
                        && !block.successors.contains(&target_index)
                    {
                        return None;
                    }
                } else {
                    let target = target_vn.offset;
                    if !instruction_addresses.contains(&target) {
                        return None;
                    }
                    if op_index == last_op_index
                        && let Some(&target_index) = block_indices.get(&target)
                        && !block.successors.contains(&target_index)
                    {
                        return None;
                    }
                }
            }
            let Some(output) = op.output.as_ref() else {
                continue;
            };
            if register_namer.is_architectural_register_varnode(output)
                && register_namer.hw_name(output).is_none()
            {
                // An unrecognized write in a register space could alias an
                // ABI argument register, so it cannot support an exact set.
                return None;
            }
            if let Some(slot) = register_namer.integer_param_slot_for_varnode(output) {
                written_slots.insert(slot);
            }
        }
    }

    saw_return.then(|| written_slots.into_iter().collect())
}

/// A non-control p-code block with one edge to the next address-ordered block
/// is an ordinary instruction fallthrough. Rust-Sleigh intentionally creates
/// leaders at nops and other instruction boundaries, so such a block need not
/// end with an explicit p-code Branch even though the decoded CFG has its
/// successor. Requiring that exact single forward edge keeps effect proofs
/// conservative for ambiguous or terminal blocks.
fn has_linear_fallthrough_successor(
    pcode: &PcodeFunction,
    block_position: usize,
    block: &crate::PcodeBasicBlock,
) -> bool {
    let Some(next_block) = pcode.blocks.get(block_position + 1) else {
        return false;
    };
    block.successors.as_slice() == [next_block.index]
        && next_block.index as usize == block_position + 1
        && next_block.start_address > block.start_address
}

pub(super) fn merge_preview_argument_register_writes(
    existing: &NirCallEffectSummary,
    mut incoming: NirCallEffectSummary,
) -> NirCallEffectSummary {
    incoming.modified_argument_register_slots = match (
        existing.modified_argument_register_slots.as_ref(),
        incoming.modified_argument_register_slots.as_ref(),
    ) {
        (Some(existing), Some(incoming)) => Some(
            existing
                .iter()
                .chain(incoming)
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        ),
        _ => None,
    };
    incoming
}

fn trace_preview_callee_effect_detail(
    target_name: &str,
    target_addr: u64,
    function_size: u64,
    max_bytes: usize,
    instruction_limit: usize,
    next_function: Option<u64>,
    pcode: &PcodeFunction,
    detail: &PreviewCalleeEffectDetail,
) {
    if std::env::var_os("FISSION_PREVIEW_DIAG").is_none() {
        return;
    }
    eprintln!(
        "[GT-TRACE] callee-lift-bounds target={} start=0x{:x} max_bytes={} instruction_limit={} function_size={} next_function={:?}",
        target_name,
        target_addr,
        max_bytes,
        instruction_limit,
        function_size,
        next_function.map(|addr| format!("0x{:x}", addr))
    );
    eprintln!(
        "[GT-TRACE] callee-effect-detail target={} target_addr=0x{:x} store_count={} call_count={} callind_count={} callother_count={} return_count={}",
        target_name,
        target_addr,
        detail.store_count,
        detail.call_count,
        detail.callind_count,
        detail.callother_count,
        detail.return_count
    );
    eprintln!(
        "[GT-TRACE] callee-shape target={} block_count={} op_count={} return_count={} has_fallthrough_past_return={} single_call_return_wrapper={}",
        target_name,
        detail.block_count,
        detail.op_count,
        detail.return_count,
        detail.has_fallthrough_past_return,
        detail.is_single_call_return_wrapper
    );
    if let Some((address, opcode)) = detail.first_store {
        let within_function =
            addr_within_function_bounds(address, target_addr, function_size, next_function);
        eprintln!(
            "[GT-TRACE] callee-effect-first-store target={} addr=0x{:x} op={:?}",
            target_name, address, opcode
        );
        eprintln!(
            "[GT-TRACE] callee-effect-first-op-detail target={} kind=Store addr=0x{:x} within_function={} block_count={} op_count={}",
            target_name,
            address,
            within_function,
            pcode.blocks.len(),
            detail.op_count
        );
    }
    if let Some((address, call_target, opcode)) = detail.first_call {
        let within_function =
            addr_within_function_bounds(address, target_addr, function_size, next_function);
        eprintln!(
            "[GT-TRACE] callee-effect-first-call target={} addr=0x{:x} call_target={:?} op={:?}",
            target_name, address, call_target, opcode
        );
        eprintln!(
            "[GT-TRACE] callee-effect-first-op-detail target={} kind={:?} addr=0x{:x} within_function={} block_count={} op_count={}",
            target_name,
            opcode,
            address,
            within_function,
            pcode.blocks.len(),
            detail.op_count
        );
    }
    if let Some((address, opcode)) = detail.first_callother {
        let within_function =
            addr_within_function_bounds(address, target_addr, function_size, next_function);
        eprintln!(
            "[GT-TRACE] callee-effect-first-callother target={} addr=0x{:x} op={:?}",
            target_name, address, opcode
        );
        eprintln!(
            "[GT-TRACE] callee-effect-first-op-detail target={} kind=CallOther addr=0x{:x} within_function={} block_count={} op_count={}",
            target_name,
            address,
            within_function,
            pcode.blocks.len(),
            detail.op_count
        );
    }
}

fn addr_within_function_bounds(
    address: u64,
    start_addr: u64,
    function_size: u64,
    next_function: Option<u64>,
) -> bool {
    if function_size > 0 {
        return address >= start_addr && address < start_addr.saturating_add(function_size);
    }
    if let Some(next_addr) = next_function {
        return address >= start_addr && address < next_addr;
    }
    address >= start_addr
}
