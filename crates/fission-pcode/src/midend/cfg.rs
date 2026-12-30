use super::*;
use fission_loader::loader::LoadedBinary;
use fission_midend_core::ir::CallEffectSummarySource;
pub use fission_pcode_ir::block_cfg::{
    allocate_virtual_block_target_key, block_label, block_terminator_op, branch_target_address,
    build_address_to_index_map, build_block_target_keys, build_layout_fallthrough_map,
    build_predecessor_index_map, build_successor_index_map, canonical_block_index_for_address,
    canonical_block_start_for_address, const_offset, duplicate_block_start_count,
    encode_duplicate_block_key, instruction_local_branch_target_seq, is_instruction_local_branch,
    is_instruction_local_forward_branch, resolve_branch_target_index,
    same_block_backward_branch_target_op_idx, same_block_forward_branch_target_op_idx,
    structuring_cfg_edges,
};
use fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID;

/// Extra `(from_block_idx, to_block_idx)` edges for C++ exception-handling
/// landing pads (see `fission_loader::loader::gcc_lsda`) that
/// `build_successor_index_map`'s terminator-op-based derivation can never
/// discover on its own: a landing pad is reachable only via the personality
/// routine unwinding into it at runtime, not any `Branch`/`CBranch`/
/// `BranchInd`/`Return`/fallthrough in the function's own p-code -- so
/// without this, it ends up with an empty predecessor list and gets treated
/// as dead code by structuring's orphan-block elimination.
///
/// Scoped strictly to `binary.eh_lsda`, keyed by this p-code's own function
/// entry address (the lowest-addressed block, which is always the decode
/// entry point -- see `build_cfg_blocks_with_hints`'s address-sorted block
/// ordering in `fission-sleigh`). A function with no LSDA entry -- which is
/// every function in every binary without C++ exception handling -- gets
/// zero edges here, so this can't change behavior for anything else.
pub(super) fn lsda_extra_edges(
    pcode: &PcodeFunction,
    address_to_index: &HashMap<u64, usize>,
    binary: Option<&LoadedBinary>,
) -> Vec<(usize, usize)> {
    let Some(binary) = binary else {
        return Vec::new();
    };
    let Some(entry_address) = pcode.blocks.first().map(|block| block.start_address) else {
        return Vec::new();
    };
    let Some(info) = binary.eh_lsda.get(&entry_address) else {
        return Vec::new();
    };
    info.call_sites
        .iter()
        .filter_map(|call_site| {
            let landing_pad = call_site.landing_pad?;
            let from = canonical_block_index_for_address(pcode, address_to_index, call_site.start)?;
            let to = canonical_block_index_for_address(pcode, address_to_index, landing_pad)?;
            Some((from, to))
        })
        .collect()
}

/// Userop indices for the values the unwinder hands a landing pad.
const EH_EXCEPTION_POINTER_USEROP: u32 = 0x7fff_ff01;
const EH_SELECTOR_USEROP: u32 = 0x7fff_ff02;

/// The name of the userop `op` calls, when it is a `CALLOTHER` of a known one.
fn userop_name<'a>(op: &PcodeOp, options: &'a MlilPreviewOptions) -> Option<&'a String> {
    if op.opcode != PcodeOpcode::CallOther {
        return None;
    }
    let index = op.inputs.first().filter(|index| index.is_constant)?;
    let raw = if index.offset != 0 {
        index.offset
    } else {
        u64::try_from(index.constant_val).ok()?
    };
    options.userops.get(&u32::try_from(raw).ok()?)
}

/// The RISC-V spec's userop for a truncation toward an unsigned integer
/// (`FCVT.{WU,LU}`), which `FLOAT_TRUNC` cannot say.
const FLOAT_TO_UNSIGNED_USEROP: &str = "float_to_unsigned";

/// The p-code label (`PcodeOp::asm_mnemonic`) of a `FLOAT_TRUNC` that was a
/// `float_to_unsigned`.
pub(super) const UNSIGNED_FLOAT_TRUNC_LABEL: &str = "FLOAT_TRUNC_UNSIGNED";

/// `pcode` with each `float_to_unsigned(x)` as a `FLOAT_TRUNC` of `x` labelled
/// [`UNSIGNED_FLOAT_TRUNC_LABEL`], which the builder reads as an unsigned
/// truncation; `None` when there is none.
///
/// Left a `CALLOTHER` it is an opaque call to the builder, which would end
/// argument and return-value recovery where C has only a cast. One op replaces
/// one, so relative branches keep their targets.
pub(super) fn with_unsigned_float_truncs(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
) -> Option<PcodeFunction> {
    let is_unsigned_trunc = |op: &PcodeOp| {
        op.inputs.len() == 2
            && userop_name(op, options).is_some_and(|name| name == FLOAT_TO_UNSIGNED_USEROP)
    };
    if !pcode
        .blocks
        .iter()
        .any(|block| block.ops.iter().any(is_unsigned_trunc))
    {
        return None;
    }
    let mut rewritten = pcode.clone();
    for op in rewritten.blocks.iter_mut().flat_map(|block| &mut block.ops) {
        if is_unsigned_trunc(op) {
            op.opcode = PcodeOpcode::FloatTrunc;
            op.inputs.remove(0);
            op.asm_mnemonic = Some(UNSIGNED_FLOAT_TRUNC_LABEL.to_string());
        }
    }
    Some(rewritten)
}

/// `pcode` without the CALLOTHERs whose `.cspec` `<callotherfixup>` body has
/// no modeled effect (`options.cspec_callother_noops`: empty, comments, or
/// identity register copies), or `None` when it has none.
///
/// Ghidra reads such a fixup as the decompiler's view of the userop: nothing.
/// Left in, the op is an opaque call to the builder, so it ends argument and
/// return-value recovery exactly as a real call would. Only an op with no
/// output is dropped; a no-effect body cannot define one.
pub(super) fn without_callother_noops(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
) -> Option<PcodeFunction> {
    if options.cspec_callother_noops.is_empty() {
        return None;
    }
    let is_noop = |op: &PcodeOp| {
        op.output.is_none()
            && userop_name(op, options)
                .is_some_and(|name| options.cspec_callother_noops.contains(name))
    };
    if !pcode
        .blocks
        .iter()
        .any(|block| block.ops.iter().any(|op| is_noop(op)))
    {
        return None;
    }
    let mut stripped = pcode.clone();
    for block in &mut stripped.blocks {
        let removed: HashSet<u32> = block
            .ops
            .iter()
            .filter(|op| is_noop(op))
            .map(|op| op.seq_num)
            .collect();
        if removed.is_empty() {
            continue;
        }
        block.ops.retain(|op| !is_noop(op));
        retarget_branches_past_removed_ops(block, &removed);
    }
    Some(stripped)
}

/// Point every forward relative branch of `block` whose target op was removed
/// (`removed` holds the removed ops' sequence numbers) at the first remaining
/// op after it in the block, which is where control went next anyway.
///
/// SLEIGH numbers p-code ops across a function, so a branch to the end of
/// one instruction targets the first op of the next. When that op is a
/// removed no-op, the target would otherwise name no op, and both the CFG
/// builder and the instruction-local analyses would lose the branch.
fn retarget_branches_past_removed_ops(
    block: &mut crate::pcode::PcodeBasicBlock,
    removed: &HashSet<u32>,
) {
    let kept: Vec<u32> = block.ops.iter().map(|op| op.seq_num).collect();
    for op in &mut block.ops {
        if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
            continue;
        }
        let Some(target) = op.inputs.first() else {
            continue;
        };
        let Some(target_seq) = instruction_local_branch_target_seq(op, target) else {
            continue;
        };
        if target_seq <= op.seq_num || !removed.contains(&target_seq) {
            continue;
        }
        let Some(&next) = kept.iter().find(|&&seq| seq > target_seq) else {
            // The rest of the block was removed; the branch ends the
            // instruction, which the end-of-instruction rules already handle.
            continue;
        };
        let delta = next - op.seq_num;
        let target = &mut op.inputs[0];
        target.offset = u64::from(delta);
        target.constant_val = i64::from(delta);
    }
}

/// `pcode` without the instruction-local branches that the calling
/// convention's register state proves constant, or `None` when nothing folds.
///
/// SLEIGH guards some faults inside an instruction (the x87 push checks that
/// its target register is empty). Whether the guard can fire depends on state
/// the ABI fixes, an empty x87 stack on entry and after a call, which the
/// `.cspec` states in `<fission_register_state>`. Left in, every guard is a
/// branch the builder structures into the output. `KnownBitsAnalysis` proves
/// which guards go one way on every execution allowed by those facts, and
/// only those, with the ops they make unreachable, are removed.
///
/// A function with C++ landing pads is left alone: the unwinder enters them by
/// edges the p-code does not show, so the analysis would miss executions.
pub(super) fn fold_abi_proven_local_branches(
    pcode: &PcodeFunction,
    binary: Option<&LoadedBinary>,
    options: &MlilPreviewOptions,
) -> Option<PcodeFunction> {
    use fission_pcode_ir::pcode::optimizer::passes::{
        BitFact, ByteOrder, KnownBitsAnalysis, KnownBitsConfig, StateFacts,
        fold_proven_local_branches,
    };
    if options.cspec_entry_register_bits.is_empty()
        && options.cspec_call_return_register_bits.is_empty()
    {
        return None;
    }
    let has_local_cbranch = pcode.blocks.iter().any(|block| {
        block.ops.iter().any(|op| {
            op.opcode == PcodeOpcode::CBranch
                && op
                    .inputs
                    .first()
                    .is_some_and(|target| instruction_local_branch_target_seq(op, target).is_some())
        })
    });
    if !has_local_cbranch {
        return None;
    }
    let entry_address = pcode.blocks.first()?.start_address;
    if binary.is_some_and(|binary| binary.eh_lsda.contains_key(&entry_address)) {
        return None;
    }
    let register_map = options.sla_register_map.as_ref()?;
    // The register space this function's p-code names each register in.
    let mut spaces: HashMap<(u64, u32), u64> = HashMap::default();
    for op in pcode.blocks.iter().flat_map(|block| &block.ops) {
        for vn in op.output.iter().chain(&op.inputs) {
            if !vn.is_constant && fission_pcode_ir::space::is_register_space_id(vn.space_id) {
                spaces.entry((vn.offset, vn.size)).or_insert(vn.space_id);
            }
        }
    }
    let facts = |bits: &[(String, u64, u64)]| -> StateFacts {
        bits.iter()
            .filter_map(|(name, mask, value)| {
                // The map holds lowercase hardware names; the cspec writes SLEIGH's.
                let (&(offset, size), _) = register_map
                    .iter()
                    .find(|(_, n)| n.eq_ignore_ascii_case(name))?;
                let space_id = *spaces.get(&(offset, size))?;
                Some(BitFact {
                    storage: Varnode {
                        space_id,
                        offset,
                        size,
                        is_constant: false,
                        constant_val: 0,
                    },
                    mask: *mask,
                    value: *value,
                })
            })
            .collect()
    };
    let config = KnownBitsConfig {
        byte_order: if options.is_big_endian {
            ByteOrder::Big
        } else {
            ByteOrder::Little
        },
        entry: facts(&options.cspec_entry_register_bits),
        call_return: options
            .cspec_call_return_register_bits
            .iter()
            .map(|state| facts(state))
            .collect(),
        ..KnownBitsConfig::default()
    };
    let analysis = KnownBitsAnalysis::new(config).analyze(pcode);
    fold_proven_local_branches(pcode, &analysis)
}

/// Drop complete instructions immediately preceding `RETURN` whose outputs are
/// not live-out under the active calling convention and are not read before the
/// return.
///
/// Epilogue zeroing (`-fzero-call-used-regs`: caller-saved GPR and vector
/// clears) writes registers that no caller reads after `RETURN`. A register
/// that can carry a result is live here for every function, `ST0` included: a
/// `long double` comes back in it, and nothing at this point says whether this
/// function returns one.
///
/// Runs before `split_complex_instruction_local_cfg`, when every instruction's
/// ops are still contiguous in one block. Only removes instructions with no
/// memory access, no calls/userops, no indirect/non-local branches, and only
/// strictly-forward internal branches (so no loop is ever deleted).
pub(super) fn prune_dead_return_tail_instructions(
    pcode: &PcodeFunction,
    binary: Option<&LoadedBinary>,
    options: &MlilPreviewOptions,
) -> Option<PcodeFunction> {
    if options.sla_register_map.is_none() {
        return None;
    }
    let entry_address = pcode.blocks.first()?.start_address;
    if binary.is_some_and(|binary| binary.eh_lsda.contains_key(&entry_address)) {
        return None;
    }
    let has_return_block = pcode
        .blocks
        .iter()
        .any(|block| block.ops.iter().any(|op| op.opcode == PcodeOpcode::Return));
    if !has_return_block {
        return None;
    }

    let abi_live = return_live_ranges(pcode, options)?;
    let numbering = fission_pcode_ir::space::PcodeSpaceNumbering::detect(pcode);
    // Any instruction address targeted by a Branch/CBranch from another block
    // (or from a non-adjacent op) must not be deleted.
    let external_targets: HashSet<u64> = pcode
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter_map(|op| {
            if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
                return None;
            }
            branch_target_address(op.inputs.first()?, numbering).filter(|addr| *addr != op.address)
        })
        .collect();

    let mut modified = false;
    let mut out = pcode.clone();
    for block in &mut out.blocks {
        if prune_return_block(block, &abi_live, &external_targets, numbering) {
            modified = true;
        }
    }
    modified.then_some(out)
}

fn return_live_ranges(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
) -> Option<Vec<(u64, u64, u64)>> {
    // Collect register spaces used in this function so ABI live-out ranges
    // match the exact numbering this lift uses.
    let reg_spaces = register_spaces(pcode);
    if reg_spaces.is_empty() {
        return None;
    }

    // Build conservative ABI live-out byte ranges: `(space_id, start, end)`.
    let namer = crate::midend::cspec::RegisterNamer::from_options(options);
    let mut abi_live: Vec<(u64, u64, u64)> = Vec::new();
    let push_reg_all_spaces = |live: &mut Vec<(u64, u64, u64)>, offset: u64, size: u32| {
        for &space_id in &reg_spaces {
            push_range(live, space_id, offset, size);
        }
    };

    // Every register a result can be in, whatever this function returns: its
    // type is not known yet. A spec that names none proves nothing dead.
    for (offset, size) in crate::midend::cspec::apply::return_output_registers(options)? {
        push_reg_all_spaces(&mut abi_live, offset, size);
    }
    let word = options.pointer_size.max(1);
    let max_reg_size = |offset: u64| {
        options
            .sla_register_map
            .as_ref()
            .and_then(|map| {
                map.keys()
                    .filter(|&&(off, _)| off == offset)
                    .map(|&(_, sz)| sz)
                    .max()
            })
            .unwrap_or(word)
    };
    for &offset in &options.cspec_unaffected_offsets {
        push_reg_all_spaces(&mut abi_live, offset, max_reg_size(offset));
    }
    if let Some(map) = options.sla_register_map.as_ref() {
        for (&(offset, size), name) in map {
            if namer
                .stack_pointer_names()
                .iter()
                .any(|sp| name.eq_ignore_ascii_case(sp))
            {
                push_reg_all_spaces(&mut abi_live, offset, size);
            }
        }
    }

    Some(abi_live)
}
fn push_range(live: &mut Vec<(u64, u64, u64)>, space_id: u64, offset: u64, size: u32) {
    let end = offset.saturating_add(u64::from(size.max(1)));
    let entry = (space_id, offset, end);
    if !live.contains(&entry) {
        live.push(entry);
    }
}
fn overlaps_live(live: &[(u64, u64, u64)], vn: &Varnode) -> bool {
    if vn.is_constant {
        return false;
    }
    let end = vn.offset.saturating_add(u64::from(vn.size.max(1)));
    live.iter()
        .any(|&(s, lo, hi)| s == vn.space_id && vn.offset < hi && end > lo)
}
fn add_inputs(live: &mut Vec<(u64, u64, u64)>, ops: &[PcodeOp]) {
    for input in ops
        .iter()
        .flat_map(|op| &op.inputs)
        .filter(|vn| !vn.is_constant)
    {
        push_range(live, input.space_id, input.offset, input.size);
    }
}

fn prune_return_block(
    block: &mut crate::pcode::PcodeBasicBlock,
    abi_live: &[(u64, u64, u64)],
    external_targets: &HashSet<u64>,
    numbering: fission_pcode_ir::space::PcodeSpaceNumbering,
) -> bool {
    let Some(cursor) = return_instruction_start(&block.ops) else {
        return false;
    };
    let mut live = abi_live.to_vec();
    add_inputs(&mut live, &block.ops[cursor..]);

    let mut remove_flags = vec![false; block.ops.len()];
    let mut removed_seqs: HashSet<u32> = HashSet::default();
    let mut end = cursor;
    for slice in block.ops[..cursor]
        .chunk_by(|a, b| a.address == b.address)
        .rev()
    {
        let instr_addr = slice[0].address;
        let start = end - slice.len();
        if instr_addr == block.start_address || external_targets.contains(&instr_addr) {
            break;
        }
        if !removable_tail_effects(slice, block.ops.get(end), numbering) {
            break;
        }
        if !slice
            .iter()
            .filter_map(|op| op.output.as_ref())
            .any(|vn| overlaps_live(&live, vn))
        {
            remove_flags[start..end].fill(true);
            removed_seqs.extend(slice.iter().map(|op| op.seq_num));
        } else if slice
            .iter()
            .any(|op| matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch))
        {
            break;
        } else {
            add_inputs(&mut live, slice);
        }
        end = start;
    }

    if !removed_seqs.is_empty() {
        let mut idx = 0;
        block.ops.retain(|_| {
            let keep = !remove_flags[idx];
            idx += 1;
            keep
        });
        retarget_branches_past_removed_ops(block, &removed_seqs);
    }
    !removed_seqs.is_empty()
}

fn return_instruction_start(ops: &[PcodeOp]) -> Option<usize> {
    let tail = ops.chunk_by(|a, b| a.address == b.address).next_back()?;
    tail.iter()
        .any(|op| op.opcode == PcodeOpcode::Return)
        .then_some(ops.len() - tail.len())
}

fn removable_tail_effects(
    slice: &[PcodeOp],
    next: Option<&PcodeOp>,
    numbering: fission_pcode_ir::space::PcodeSpaceNumbering,
) -> bool {
    let has_hard_effect = slice.iter().any(|op| {
        matches!(
            op.opcode,
            PcodeOpcode::Store
                | PcodeOpcode::Load
                | PcodeOpcode::Call
                | PcodeOpcode::CallInd
                | PcodeOpcode::CallOther
                | PcodeOpcode::ValueUserOp
                | PcodeOpcode::Return
                | PcodeOpcode::BranchInd
        ) || op.output.as_ref().is_some_and(|out| {
            !out.is_constant
                && !numbering.is_register_space(out.space_id)
                && !numbering.is_temporary_space(out.space_id)
        })
    });
    if has_hard_effect {
        return false;
    }
    let next_op_seq = next.map(|op| op.seq_num);
    let next_op_addr = next.map(|op| op.address);
    let last_seq = slice.last().map(|op| op.seq_num).unwrap_or(0);
    let branches_all_forward_local = slice.iter().all(|op| {
        if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
            return true;
        }
        let Some(target) = op.inputs.first() else {
            return false;
        };
        if let Some(target_seq) = instruction_local_branch_target_seq(op, target) {
            return target_seq > op.seq_num
                && (target_seq <= last_seq || next_op_seq == Some(target_seq));
        }
        if let Some(addr) = branch_target_address(target, numbering) {
            return next_op_addr == Some(addr);
        }
        false
    });
    branches_all_forward_local
}

/// Give each C++ landing pad of `pcode` its entry state.
///
/// A landing pad is entered by the personality routine unwinding into it, which
/// leaves the exception object pointer and the handler selector in two
/// registers (see `RegisterNamer::exception_data_registers`). Nothing in the
/// function's own p-code defines them, so a pad that reads one looks like it
/// reads a value passed in by the caller and the function grows a parameter
/// for it. Define them at the top of each pad, as the opaque values they are
/// (`CallOther` with an output), and the pad's reads have a definition.
///
/// Returns `None`, leaving `pcode` and `options` as they are, for every
/// function without landing pads and for ABIs with no exception-register data.
pub(super) fn with_landing_pad_entry_definitions(
    pcode: &PcodeFunction,
    binary: Option<&LoadedBinary>,
    options: &MlilPreviewOptions,
) -> Option<(PcodeFunction, MlilPreviewOptions)> {
    let binary = binary?;
    let entry_address = pcode.blocks.first()?.start_address;
    let info = binary.eh_lsda.get(&entry_address)?;
    let registers =
        crate::midend::cspec::RegisterNamer::from_options(options).exception_data_registers();
    if registers.len() != 2 {
        return None;
    }
    let address_to_index = build_address_to_index_map(pcode);
    let mut pads: Vec<usize> = info
        .call_sites
        .iter()
        .filter_map(|call_site| call_site.landing_pad)
        .filter_map(|pad| canonical_block_index_for_address(pcode, &address_to_index, pad))
        .collect();
    pads.sort_unstable();
    pads.dedup();
    if pads.is_empty() {
        return None;
    }

    let mut prepared = pcode.clone();
    for &pad in &pads {
        let block = &mut prepared.blocks[pad];
        let address = block.start_address;
        let definitions = registers
            .iter()
            .zip([EH_EXCEPTION_POINTER_USEROP, EH_SELECTOR_USEROP])
            .map(|(register, userop)| PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::CallOther,
                address,
                output: Some(register.clone()),
                inputs: vec![crate::pcode::Varnode::constant(i64::from(userop), 4)],
                asm_mnemonic: None,
            });
        block.ops.splice(0..0, definitions);
    }
    let mut options = options.clone();
    options.userops.insert(
        EH_EXCEPTION_POINTER_USEROP,
        "__fission_eh_exception_pointer".to_string(),
    );
    options
        .userops
        .insert(EH_SELECTOR_USEROP, "__fission_eh_selector".to_string());
    Some((prepared, options))
}

fn is_conditional_noreturn_symbol(name: &str) -> bool {
    matches!(name, "error" | "error_at_line")
}

/// Whether the address `call` goes to is the import named `target`.
///
/// Decided by that address alone. Another address in the same binary carrying
/// the import says nothing about this one: a program can link the library's
/// `error` and define a static `error` of its own.
fn is_import_locked_call_target(
    call: &crate::pcode::PcodeOp,
    target: &str,
    type_context: Option<&PreviewTypeContext>,
) -> bool {
    let (Some(ctx), Some(target_vn)) = (type_context, call.inputs.first()) else {
        return false;
    };
    let addr = if target_vn.is_constant {
        target_vn.constant_val as u64
    } else {
        target_vn.offset
    };
    ctx.call_target_refs
        .get(&addr)
        .or_else(|| ctx.iat_target_refs.get(&addr))
        .is_some_and(|target_ref| target_ref.symbol == target && target_ref.is_import_locked())
}

fn register_int_status_arg_constant_before_call(
    block: &crate::pcode::PcodeBasicBlock,
    call_idx: usize,
    options: &MlilPreviewOptions,
) -> Option<u32> {
    let slot0_offset = fission_midend_core::abi_param::AbiState::new_with_cspec(
        options.calling_convention,
        options.is_64bit,
        options.pointer_size,
        0,
        options.cspec_param_offsets.clone(),
        None,
        None,
    )
    .effective_param_offsets()
    .first()
    .copied()?;

    // Track exact intra-block register constants keyed by `(offset, size)`.
    let mut consts: HashMap<(u64, u32), u64> = HashMap::default();
    let clear_overlapping = |map: &mut HashMap<(u64, u32), u64>, offset: u64, size: u32| {
        let end = offset.saturating_add(u64::from(size));
        map.retain(|&(k_off, k_size), _| {
            let k_end = k_off.saturating_add(u64::from(k_size));
            k_end <= offset || k_off >= end
        });
    };
    // The instruction that has branched inside itself: what it writes from
    // there on is written on one path only (`cmovne edi, edx`, `movne r0, #1`).
    let mut branched_at = None;
    for op in &block.ops[..call_idx] {
        if op.opcode.is_call() || op.opcode == PcodeOpcode::CallOther {
            consts.clear();
            continue;
        }
        if matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
            branched_at = Some(op.address);
            continue;
        }
        let Some(output) = op.output.as_ref() else {
            continue;
        };
        if !crate::midend::is_register_space_id(output.space_id) {
            continue;
        }
        let value = if branched_at == Some(op.address) {
            None
        } else {
            status_constant(op, output, &consts)
        };
        clear_overlapping(&mut consts, output.offset, output.size);
        if let Some(val) = value {
            consts.insert((output.offset, output.size), val);
        }
    }

    consts
        .iter()
        .find_map(|(&(off, size), &val)| (off == slot0_offset && size >= 4).then_some(val as u32))
}

/// True when `block.ops[call_idx]` is a direct call to an imported glibc
/// conditional-noreturn function (`error`, `error_at_line`) whose `int status`
/// argument (ABI slot 0) is proven constant non-zero earlier in the same block.
pub(super) fn block_op_proven_conditional_noreturn_call(
    block: &crate::pcode::PcodeBasicBlock,
    call_idx: usize,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> bool {
    let Some(call) = block.ops.get(call_idx) else {
        return false;
    };
    if call.opcode != PcodeOpcode::Call {
        return false;
    }
    let Some(target) =
        super::builder::resolve_lifted_direct_call_target(call, options, type_context)
    else {
        return false;
    };
    if !is_conditional_noreturn_symbol(&target)
        || !is_import_locked_call_target(call, &target, type_context)
    {
        return false;
    }
    // A predicated call (`blne error`) leaves only when its condition holds.
    let predicated = block.ops[..call_idx]
        .iter()
        .rev()
        .take_while(|op| op.address == call.address)
        .any(|op| matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch));
    if predicated {
        return false;
    }
    register_int_status_arg_constant_before_call(block, call_idx, options)
        .is_some_and(|status| status != 0)
}

/// The instruction addresses of the calls that rule proves, for the layout
/// cleanup: it drops the `return` a lifter emits behind a call that leaves.
pub(super) fn proven_conditional_noreturn_call_sites(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> HashSet<u64> {
    let mut sites = HashSet::default();
    for block in &pcode.blocks {
        sites.extend((0..block.ops.len()).filter_map(|idx| {
            block_op_proven_conditional_noreturn_call(block, idx, options, type_context)
                .then(|| block.ops[idx].address)
        }));
    }
    sites
}

/// Truncate blocks at the first proven conditional-noreturn call (e.g.
/// `error(1, ...)`), removing dead fallthrough instructions and outgoing edges.
pub(super) fn truncate_blocks_at_proven_conditional_noreturn_calls(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> Option<PcodeFunction> {
    let mut out: Option<PcodeFunction> = None;
    for (block_idx, block) in pcode.blocks.iter().enumerate() {
        let Some(call_idx) = (0..block.ops.len()).find(|&idx| {
            block_op_proven_conditional_noreturn_call(block, idx, options, type_context)
        }) else {
            continue;
        };
        let call_addr = block.ops[call_idx].address;
        let mut keep_len = call_idx + 1;
        while keep_len < block.ops.len() && block.ops[keep_len].address == call_addr {
            keep_len += 1;
        }
        if keep_len < block.ops.len() || !block.successors.is_empty() {
            let target = out.get_or_insert_with(|| pcode.clone());
            target.blocks[block_idx].ops.truncate(keep_len);
            target.blocks[block_idx].successors.clear();
        }
    }
    out
}

pub(super) fn block_ends_in_proven_noreturn_call(
    block: &crate::pcode::PcodeBasicBlock,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> bool {
    // This repairs only the builder's synthetic lexical fallthrough. If the
    // lifted CFG itself carries an outgoing edge, preserve that stronger fact.
    if !block.successors.is_empty() {
        return false;
    }
    let Some(last_addr) = block.ops.last().map(|op| op.address) else {
        return false;
    };
    if block_terminator_op(block).is_some_and(|terminator| terminator.address == last_addr) {
        return false;
    }
    let Some((call_idx, call)) = block
        .ops
        .iter()
        .enumerate()
        .rev()
        .take_while(|(_, op)| op.address == last_addr)
        .find(|(_, op)| op.opcode == PcodeOpcode::Call)
    else {
        return false;
    };
    if block_op_proven_conditional_noreturn_call(block, call_idx, options, type_context) {
        return true;
    }
    let Some(target) =
        super::builder::resolve_lifted_direct_call_target(call, options, type_context)
    else {
        return false;
    };
    type_context
        .and_then(|context| context.call_effect_summaries.get(&target))
        .is_some_and(|summary| {
            summary.may_exit == Some(true)
                && summary.source == Some(CallEffectSummarySource::GhidraNoReturnData)
        })
}

pub(super) fn prune_proven_noreturn_successors(
    pcode: &PcodeFunction,
    successors: &mut [Vec<usize>],
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) {
    for (idx, block) in pcode.blocks.iter().enumerate() {
        if block_ends_in_proven_noreturn_call(block, options, type_context)
            && let Some(block_successors) = successors.get_mut(idx)
        {
            block_successors.clear();
        }
    }
}

pub(super) fn fold_logical_chain(mut exprs: Vec<PreHirExpr>, op: PreHirBinaryOp) -> PreHirExpr {
    debug_assert!(matches!(
        op,
        PreHirBinaryOp::LogicalAnd | PreHirBinaryOp::LogicalOr
    ));
    if exprs.is_empty() {
        return PreHirExpr::Const(
            if op == PreHirBinaryOp::LogicalAnd {
                1
            } else {
                0
            },
            NirType::Bool,
        );
    }
    let first = exprs.remove(0);
    exprs
        .into_iter()
        .fold(first, |lhs, rhs| PreHirExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: NirType::Bool,
        })
}

pub(super) fn negate_expr(expr: PreHirExpr) -> PreHirExpr {
    match expr {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => *expr,
        other => PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(other),
            ty: NirType::Bool,
        },
    }
}

pub(super) fn strip_casts(expr: &PreHirExpr) -> PreHirExpr {
    match expr {
        PreHirExpr::Cast { expr, .. } => strip_casts(expr),
        other => other.clone(),
    }
}

pub(super) fn simplify_logical_expr(expr: PreHirExpr) -> PreHirExpr {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs,
            rhs,
            ty,
        } => {
            let lhs = Box::new(simplify_logical_expr(*lhs));
            let rhs = Box::new(simplify_logical_expr(*rhs));

            if let (
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: inner_lhs,
                    ..
                },
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: inner_rhs,
                    ..
                },
            ) = (&*lhs, &*rhs)
            {
                return PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::LogicalOr,
                        lhs: inner_lhs.clone(),
                        rhs: inner_rhs.clone(),
                        ty,
                    }),
                    ty: NirType::Bool,
                };
            }

            PreHirExpr::Binary {
                op: PreHirBinaryOp::LogicalAnd,
                lhs,
                rhs,
                ty,
            }
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs,
            rhs,
            ty,
        } => {
            let lhs = Box::new(simplify_logical_expr(*lhs));
            let rhs = Box::new(simplify_logical_expr(*rhs));

            if let (
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: inner_lhs,
                    ..
                },
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: inner_rhs,
                    ..
                },
            ) = (&*lhs, &*rhs)
            {
                return PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::LogicalAnd,
                        lhs: inner_lhs.clone(),
                        rhs: inner_rhs.clone(),
                        ty,
                    }),
                    ty: NirType::Bool,
                };
            }

            PreHirExpr::Binary {
                op: PreHirBinaryOp::LogicalOr,
                lhs,
                rhs,
                ty,
            }
        }
        PreHirExpr::Unary { op, expr, ty } => PreHirExpr::Unary {
            op,
            expr: Box::new(simplify_logical_expr(*expr)),
            ty,
        },
        other => other,
    }
}

use std::collections::BTreeSet;

/// Resolve a forward relative p-code branch inside `block`, returning `Some(Some(idx))`
/// when it lands inside `block`, `Some(None)` when it targets past the end of `block`,
/// or `None` when the op is not a forward relative branch (e.g. a backward loop or
/// an ordinary inter-block address branch).
fn relative_forward_branch_in_block(
    block: &crate::pcode::PcodeBasicBlock,
    op_idx: usize,
    op: &crate::pcode::PcodeOp,
) -> Option<Option<usize>> {
    if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
        return None;
    }
    let target_vn = op.inputs.first()?;
    let target_seq = instruction_local_branch_target_seq(op, target_vn)?;
    if target_seq <= op.seq_num {
        return None;
    }
    let search = &block.ops[op_idx + 1..];
    if let Some(pos) = search
        .iter()
        .position(|candidate| candidate.address == op.address && candidate.seq_num == target_seq)
    {
        return Some(Some(op_idx + 1 + pos));
    }
    if let Some(pos) = search
        .iter()
        .position(|candidate| candidate.seq_num == target_seq)
    {
        return Some(Some(op_idx + 1 + pos));
    }
    Some(None)
}

/// Whether `op` is a relative branch to an op of `block` or past its end, either way.
fn is_relative_branch_in_block(
    block: &crate::pcode::PcodeBasicBlock,
    op_idx: usize,
    op: &crate::pcode::PcodeOp,
) -> bool {
    relative_forward_branch_in_block(block, op_idx, op).is_some()
        || backward_branch_target(block, op_idx).is_some()
}

/// The op the relative branch at `op_idx` goes back to inside its instruction.
fn backward_branch_target(block: &crate::pcode::PcodeBasicBlock, op_idx: usize) -> Option<usize> {
    let op = &block.ops[op_idx];
    if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
        return None;
    }
    same_block_backward_branch_target_op_idx(block, op_idx, op, op.inputs.first()?)
}

/// Whether the loop `head..=back` does only what the builder's instruction loops can
/// express: it is closed by an unconditional branch, writes nothing but temporaries, and
/// each branch in it goes forward, at the latest to the op after the loop (the bit
/// scans). Any other loop needs its back edge in the CFG: a storage instruction that
/// moves one byte at a time, or a compare whose two exits land at different ops.
pub(super) fn is_scan_of_temporaries(
    block: &crate::pcode::PcodeBasicBlock,
    head: usize,
    back: usize,
) -> bool {
    use fission_pcode_ir::space::is_unique_space_id;
    block.ops[back].opcode == PcodeOpcode::Branch
        && (head..back).all(|pos| {
            let op = &block.ops[pos];
            let expressible = match op.opcode {
                PcodeOpcode::CBranch => relative_forward_branch_in_block(block, pos, op)
                    .flatten()
                    .is_some_and(|target| target <= back + 1),
                PcodeOpcode::Branch
                | PcodeOpcode::BranchInd
                | PcodeOpcode::Return
                | PcodeOpcode::Store
                | PcodeOpcode::Call
                | PcodeOpcode::CallInd
                | PcodeOpcode::CallOther => false,
                _ => true,
            };
            expressible
                && op
                    .output
                    .as_ref()
                    .is_none_or(|output| is_unique_space_id(output.space_id))
        })
}

/// A forward branch inside one instruction, from the op `src_idx` to `dst_end`.
#[derive(Clone, Copy)]
struct RelForward {
    src_idx: usize,
    dst_end: usize,
    unconditional: bool,
}

/// Whether the forward branches of one instruction are more than separate skips: one is
/// unconditional, or two overlap.
fn forward_edges_need_blocks(edges: &[RelForward], op_count: usize) -> bool {
    let jumps_ahead = |edge: &RelForward| edge.unconditional && edge.src_idx + 1 < op_count;
    let overlap = |a: &RelForward, b: &RelForward| {
        let (first, second) = if a.src_idx <= b.src_idx {
            (a, b)
        } else {
            (b, a)
        };
        first.src_idx < second.src_idx && second.src_idx < first.dst_end
    };
    edges.iter().any(jumps_ahead)
        || edges
            .iter()
            .enumerate()
            .any(|(i, a)| edges[i + 1..].iter().any(|b| overlap(a, b)))
}

/// The branches of a block that stay inside their instruction, by its address.
#[derive(Default)]
struct LocalBranches {
    /// Loops that only scan temporaries.
    scans: HashSet<u64>,
    /// Every other loop.
    loops: HashSet<u64>,
    forward: HashMap<u64, Vec<RelForward>>,
}

impl LocalBranches {
    fn add(&mut self, block: &crate::pcode::PcodeBasicBlock, src_idx: usize) {
        let op = &block.ops[src_idx];
        if let Some(head) = backward_branch_target(block, src_idx) {
            let kind = if is_scan_of_temporaries(block, head, src_idx) {
                &mut self.scans
            } else {
                &mut self.loops
            };
            kind.insert(op.address);
        } else if let Some(target) = relative_forward_branch_in_block(block, src_idx, op) {
            self.forward
                .entry(op.address)
                .or_default()
                .push(RelForward {
                    src_idx,
                    dst_end: target.unwrap_or(block.ops.len()),
                    unconditional: op.opcode == PcodeOpcode::Branch,
                });
        }
    }
}

/// Instructions in `block` whose intra-instruction control flow cannot be lowered as
/// non-overlapping single-`CBranch` linear skips (for example AArch64 `fmax` / `FMADD`
/// `FPProcessNaNs3` NaN-select ladders with unconditional forward `Branch`es or
/// overlapping/crossing forward `CBranch`es), nor as a scan loop over temporaries.
fn split_qualifying_addresses(block: &crate::pcode::PcodeBasicBlock) -> HashSet<u64> {
    let mut branches = LocalBranches::default();
    for (op_idx, op) in block.ops.iter().enumerate() {
        if matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
            branches.add(block, op_idx);
        }
    }
    let LocalBranches {
        scans,
        mut loops,
        forward,
    } = branches;
    let ladders = forward
        .into_iter()
        .filter(|(addr, edges)| {
            !scans.contains(addr) && forward_edges_need_blocks(edges, block.ops.len())
        })
        .map(|(addr, _)| addr);
    loops.extend(ladders);
    loops
}

/// Split basic blocks that embed multi-arm / crossing intra-instruction branches, or a loop
/// that writes registers or memory, into explicit P-code basic blocks so CFG construction
/// and SSA materialization treat each arm and join faithfully instead of falling through
/// unconditional instruction-local `Branch`es or running the loop once.
///
/// Simple single-`CBranch` skips (`cmov`-style) and scan loops over temporaries
/// (`BSR`/`BSF`/`TZCNT`/`LZCNT`) are left untouched; functions without complex
/// intra-instruction control flow return `None` with zero allocation.
pub(super) fn split_complex_instruction_local_cfg(pcode: &PcodeFunction) -> Option<PcodeFunction> {
    // A rewritten cross-address target must live in an address space that
    // matches the function's own numbering. Legacy numbering uses 0 for
    // code/RAM and 3 for temporaries; Rust-Sleigh uses 3 for RAM.
    let space_numbering = fission_pcode_ir::space::PcodeSpaceNumbering::detect(pcode);
    let address_space_id = pcode
        .blocks
        .iter()
        .flat_map(|block| &block.ops)
        .flat_map(|op| op.output.iter().chain(op.inputs.iter()))
        .find_map(|vn| {
            (!vn.is_constant && space_numbering.is_address_space(vn.space_id))
                .then_some(vn.space_id)
        })
        .unwrap_or(match space_numbering {
            fission_pcode_ir::space::PcodeSpaceNumbering::Legacy => 0,
            _ => 3,
        });
    let mut qualifying_per_block: Vec<HashSet<u64>> = Vec::with_capacity(pcode.blocks.len());
    let mut any_qualifying = false;
    for block in &pcode.blocks {
        let qualifying = split_qualifying_addresses(block);
        if !qualifying.is_empty() {
            any_qualifying = true;
        }
        qualifying_per_block.push(qualifying);
    }
    if !any_qualifying {
        return None;
    }

    // Seq numbers are global, unique and increase with address, so a relative target
    // names exactly one op of the function. Resolve against that op, never against a
    // block (the block holding the branch would match itself) or the vector layout.
    let seq_location: HashMap<u32, (usize, usize)> = pcode
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(block_idx, block)| {
            block
                .ops
                .iter()
                .enumerate()
                .map(move |(op_idx, op)| (op.seq_num, (block_idx, op_idx)))
        })
        .collect();
    let op_at = |(block_idx, op_idx): (usize, usize)| &pcode.blocks[block_idx].ops[op_idx];
    // Where the taken edge of a qualifying relative branch lands: the target
    // op's location, plus the target instruction's address when the branch leaves its
    // own instruction (an end-of-instruction label is a jump to the next instruction).
    // `None` when no op carries the target seq, or the target is the middle of another
    // instruction, which no block edge can express.
    let exact_target = |op: &crate::pcode::PcodeOp| -> Option<((usize, usize), Option<u64>)> {
        let target_seq = instruction_local_branch_target_seq(op, op.inputs.first()?)?;
        let location = *seq_location.get(&target_seq)?;
        let target = op_at(location);
        if target.address == op.address {
            return Some((location, None));
        }
        let instruction_entry = target_seq
            .checked_sub(1)
            .and_then(|prev_seq| seq_location.get(&prev_seq))
            .is_none_or(|&prev| op_at(prev).address != target.address);
        instruction_entry.then_some((location, Some(target.address)))
    };

    // An instruction is split only if every one of its relative branches has
    // an exact target; otherwise it stays as lifted.
    for (block, qualifying) in pcode.blocks.iter().zip(qualifying_per_block.iter_mut()) {
        qualifying.retain(|&address| {
            block.ops.iter().enumerate().all(|(op_idx, op)| {
                op.address != address
                    || !is_relative_branch_in_block(block, op_idx, op)
                    || exact_target(op).is_some()
            })
        });
    }
    if qualifying_per_block.iter().all(HashSet::is_empty) {
        return None;
    }

    let mut leaders: Vec<BTreeSet<usize>> = vec![BTreeSet::from([0]); pcode.blocks.len()];
    // Branches that leave their instruction, rewritten to the target instruction's
    // address, keyed by (block, op) position in `pcode`.
    let mut cross_addr_rewrite: HashMap<(usize, usize), u64> = HashMap::default();
    for (block_idx, block) in pcode.blocks.iter().enumerate() {
        let qualifying = &qualifying_per_block[block_idx];
        for (op_idx, op) in block.ops.iter().enumerate() {
            if !qualifying.contains(&op.address) || !is_relative_branch_in_block(block, op_idx, op)
            {
                continue;
            }
            let Some(((target_block, target_op), exit_address)) = exact_target(op) else {
                continue;
            };
            if op_idx + 1 < block.ops.len() {
                leaders[block_idx].insert(op_idx + 1);
            }
            leaders[target_block].insert(target_op);
            if let Some(address) = exit_address {
                cross_addr_rewrite.insert((block_idx, op_idx), address);
            }
        }
    }

    let mut new_blocks: Vec<crate::pcode::PcodeBasicBlock> = Vec::with_capacity(pcode.blocks.len());
    let mut old_index_to_first_new: HashMap<u32, u32> = HashMap::default();
    let mut last_subblock_flags: Vec<(usize, Vec<u32>)> = Vec::new();

    for (block_idx, block) in pcode.blocks.iter().enumerate() {
        let first_new_index = new_blocks.len() as u32;
        old_index_to_first_new.insert(block.index, first_new_index);

        if leaders[block_idx].len() == 1 || block.ops.is_empty() {
            let new_idx = new_blocks.len();
            let orig_succs = block.successors.clone();
            let mut cloned = block.clone();
            cloned.index = new_idx as u32;
            new_blocks.push(cloned);
            if !orig_succs.is_empty() {
                last_subblock_flags.push((new_idx, orig_succs));
            }
            continue;
        }

        let leader_vec: Vec<usize> = leaders[block_idx].iter().copied().collect();
        for (slice_pos, &start) in leader_vec.iter().enumerate() {
            let end = leader_vec
                .get(slice_pos + 1)
                .copied()
                .unwrap_or(block.ops.len());
            let mut sub_ops = block.ops[start..end].to_vec();
            if let Some(target_addr) = end.checked_sub(1).and_then(|last_orig_idx| {
                cross_addr_rewrite.get(&(block_idx, last_orig_idx)).copied()
            }) && let Some(last_op) = sub_ops.last_mut()
                && !last_op.inputs.is_empty()
            {
                last_op.inputs[0] = crate::pcode::Varnode {
                    space_id: address_space_id,
                    offset: target_addr,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                };
            }
            let start_address = if slice_pos == 0 {
                block.start_address
            } else {
                sub_ops[0].address
            };
            let new_idx = new_blocks.len();
            let is_last_slice = slice_pos + 1 == leader_vec.len();
            if is_last_slice && !block.successors.is_empty() {
                last_subblock_flags.push((new_idx, block.successors.clone()));
            }
            new_blocks.push(crate::pcode::PcodeBasicBlock {
                index: new_idx as u32,
                start_address,
                successors: Vec::new(),
                ops: sub_ops,
            });
        }
    }

    for (new_idx, orig_succs) in last_subblock_flags {
        new_blocks[new_idx].successors = orig_succs
            .into_iter()
            .filter_map(|old_succ| old_index_to_first_new.get(&old_succ).copied())
            .collect();
    }

    Some(PcodeFunction { blocks: new_blocks })
}

/// Read a jump to one of the compiler's return thunks as the `ret` it stands
/// for, with the body the cspec `x86_return_thunk` callfixup gives it: load
/// the program counter from the stack and return through it. Left as a jump it
/// is a tail call, which drops the value the function computed.
pub(super) fn with_return_thunk_jumps(
    pcode: &PcodeFunction,
    entry: u64,
    binary: Option<&LoadedBinary>,
    type_context: Option<&PreviewTypeContext>,
    options: &MlilPreviewOptions,
) -> Option<PcodeFunction> {
    if options.cspec_return_thunk_targets.is_empty() {
        return None;
    }
    let jumps_to_thunk = |op: &PcodeOp| {
        if op.opcode != PcodeOpcode::Branch || op.inputs.len() != 1 {
            return false;
        }
        let address = op.inputs[0].offset;
        if address == entry
            || type_context.is_some_and(|ctx| ctx.ambiguous_call_targets.contains(&address))
        {
            return false;
        }
        // The cspec lists its fixup targets without leading underscores, and
        // the thunk is often a local symbol the call-target tables lack.
        let is_thunk = |name: &str| {
            let name = name.trim_start_matches('_');
            options.cspec_return_thunk_targets.iter().any(|t| t == name)
        };
        super::support::resolve_call_target_address(address, type_context)
            .is_some_and(|name| is_thunk(&name))
            || binary
                .and_then(|binary| binary.function_at_exact(address))
                .is_some_and(|function| is_thunk(&function.name))
    };
    let mut ops = pcode.blocks.iter().flat_map(|block| &block.ops);
    if !ops.any(jumps_to_thunk) {
        return None;
    }
    let register = |offset: u64, size: u32| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let (pc_offset, pc_size) = {
        let pc = options.pspec_programcounter.as_deref()?;
        options
            .sla_register_map
            .as_deref()?
            .iter()
            .filter(|(_, name)| name.eq_ignore_ascii_case(pc))
            .map(|(&storage, _)| storage)
            .max_by_key(|&(_, size)| size)?
    };
    let program_counter = register(pc_offset, pc_size);
    let stack_pointer = register(options.cspec_stack_pointer_offset?, pc_size);

    let mut rewritten = pcode.clone();
    for block in &mut rewritten.blocks {
        let Some(index) = block.ops.iter().position(|op| jumps_to_thunk(op)) else {
            continue;
        };
        let jump = &mut block.ops[index];
        jump.opcode = PcodeOpcode::Return;
        jump.inputs = vec![program_counter.clone()];
        let load = PcodeOp {
            seq_num: jump.seq_num,
            opcode: PcodeOpcode::Load,
            address: jump.address,
            output: Some(program_counter.clone()),
            inputs: vec![
                // The space id of `ram` in lifted p-code.
                Varnode::constant(3, 8),
                stack_pointer.clone(),
            ],
            asm_mnemonic: jump.asm_mnemonic.clone(),
        };
        block.ops.insert(index, load);
    }
    Some(rewritten)
}

/// Give a conditional jump to a function outside this one a block of its own.
///
/// `jcc callee` (the compiler's tail call guarded by a test, with the other
/// arm of the `if` reached by falling through) has no block to name as its
/// taken target, so the builder had nothing to make a two-way branch of and
/// lowered it as an unconditional transfer to the callee: the test was gone,
/// and the code after the jump read as if it ran after the call. The taken
/// edge is a transfer that leaves the function, which is a block that ends in
/// one. The block follows a non-falling block, with the jump's own address
/// on its op, and the `CBranch` is pointed at it; the builder then lowers the
/// `Branch` inside it exactly as it lowers an unconditional `jmp callee`.
///
/// A target counts when it leaves the function: it names no block here and
/// either lies outside the span of addresses this function's ops occupy (a
/// PLT stub, another function, the cold fragment a compiler split off) or is
/// an entry the loader or the call tables know. A target inside the span that
/// is no block start is left to the builder as before. Each stub block must
/// follow a block that does not fall through (preferring the last block, or
/// an earlier `Return`/`Branch`/`BranchInd` block when the tail ends in a
/// noreturn call or trap without a trailing `ret`) so no existing block gains a
/// synthetic fallthrough edge. Anything else returns `None` with no
/// allocation.
pub(super) fn split_external_conditional_branches(
    pcode: &PcodeFunction,
    binary: Option<&LoadedBinary>,
    type_context: Option<&PreviewTypeContext>,
) -> Option<PcodeFunction> {
    let address_to_index = build_address_to_index_map(pcode);
    // The addresses this function's own ops occupy: a jump target outside them
    // is not code of this function, whether or not anything names it.
    let (span_start, span_end) = pcode
        .blocks
        .iter()
        .flat_map(|block| {
            std::iter::once(block.start_address).chain(block.ops.iter().map(|op| op.address))
        })
        .fold((u64::MAX, 0), |(low, high), address| {
            (low.min(address), high.max(address))
        });
    let leaves_the_function = |address: u64| {
        address < span_start
            || address > span_end
            || super::support::resolve_call_target_address(address, type_context).is_some()
            || (!type_context.is_some_and(|ctx| ctx.ambiguous_call_targets.contains(&address))
                && binary.is_some_and(|binary| binary.function_at_exact(address).is_some()))
    };
    let mut sites: Vec<(usize, usize, u64)> = Vec::new();
    for (block_idx, block) in pcode.blocks.iter().enumerate() {
        let Some(op) = block_terminator_op(block) else {
            continue;
        };
        if op.opcode != PcodeOpcode::CBranch || op.inputs.len() < 2 {
            continue;
        }
        // The terminator must be the last op: the new block takes over from it.
        let Some(op_idx) = block
            .ops
            .iter()
            .rposition(|candidate| std::ptr::eq(candidate, op))
        else {
            continue;
        };
        if op_idx + 1 != block.ops.len() {
            continue;
        }
        let target = &op.inputs[0];
        if target.is_constant || target.offset == 0 {
            continue;
        }
        let address = target.offset;
        if address_to_index.contains_key(&address) || !leaves_the_function(address) {
            continue;
        }
        sites.push((block_idx, op_idx, address));
    }
    if sites.is_empty() {
        return None;
    }
    // Each stub block must follow a block that transfers control elsewhere so
    // it never becomes that block's layout fallthrough. Prefer the last block
    // when it ends cleanly; otherwise reuse the last earlier block that does
    // (for example, a fast-path `ret` when the cold tail ends in a noreturn
    // call with no trailing `ret`).
    let ends_without_fallthrough = |block: &crate::pcode::PcodeBasicBlock| {
        block_terminator_op(block).is_some_and(|op| {
            matches!(op.opcode, PcodeOpcode::Return | PcodeOpcode::BranchInd)
                || (op.opcode == PcodeOpcode::Branch && op.inputs.len() == 1)
        }) && block.ops.last().is_some_and(|op| {
            matches!(
                op.opcode,
                PcodeOpcode::Return | PcodeOpcode::BranchInd | PcodeOpcode::Branch
            )
        })
    };
    let insert_after = pcode.blocks.iter().rposition(ends_without_fallthrough)?;

    let mut used: std::collections::HashSet<u64, rustc_hash::FxBuildHasher> = pcode
        .blocks
        .iter()
        .map(|block| block.start_address)
        .collect();
    let mut next_index = pcode
        .blocks
        .iter()
        .map(|block| block.index)
        .max()
        .map_or(0, |max| max + 1);
    let mut blocks = pcode.blocks.clone();
    let mut appended = Vec::with_capacity(sites.len());
    for (block_idx, op_idx, external_address) in sites {
        let jump = &pcode.blocks[block_idx].ops[op_idx];
        // A key outside the range real blocks start in, never one a block has.
        let mut start_address = encode_duplicate_block_key(jump.address, 0x7fff);
        while !used.insert(start_address) {
            start_address = start_address.wrapping_add(1) | 0x8000_0000_0000_0000;
        }
        let mut exit = jump.clone();
        exit.opcode = PcodeOpcode::Branch;
        exit.output = None;
        exit.inputs = vec![jump.inputs[0].clone()];
        appended.push(crate::pcode::PcodeBasicBlock {
            index: next_index,
            start_address,
            successors: Vec::new(),
            ops: vec![exit],
        });
        next_index += 1;
        debug_assert!(blocks[block_idx].ops[op_idx].inputs[0].offset == external_address);
        blocks[block_idx].ops[op_idx].inputs[0] = crate::pcode::Varnode {
            space_id: jump.inputs[0].space_id,
            offset: start_address,
            size: jump.inputs[0].size,
            is_constant: false,
            constant_val: 0,
        };
    }
    let insert_at = insert_after + 1;
    blocks.splice(insert_at..insert_at, appended);
    Some(PcodeFunction { blocks })
}

#[cfg(test)]
mod external_conditional_branch_tests {
    use super::*;
    use crate::pcode::PcodeBasicBlock;

    const CALLEE: u64 = 0x2000;

    fn ram(offset: u64) -> Varnode {
        Varnode {
            space_id: 3,
            offset,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn flag() -> Varnode {
        Varnode {
            space_id: 2,
            offset: 0x200,
            size: 1,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn control(seq_num: u32, opcode: PcodeOpcode, address: u64, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address,
            output: None,
            inputs,
            asm_mnemonic: None,
        }
    }

    /// `0x1000: jcc CALLEE`, then `0x1006: ret`.
    fn guarded_exit() -> PcodeFunction {
        PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: Vec::new(),
                    ops: vec![control(
                        0,
                        PcodeOpcode::CBranch,
                        0x1000,
                        vec![ram(CALLEE), flag()],
                    )],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1006,
                    successors: Vec::new(),
                    ops: vec![control(1, PcodeOpcode::Return, 0x1006, vec![ram(0)])],
                },
            ],
        }
    }

    fn context_knowing_callee() -> PreviewTypeContext {
        let mut context = PreviewTypeContext::default();
        context.call_targets.insert(CALLEE, "callee".to_string());
        context
    }

    #[test]
    fn a_conditional_jump_to_a_function_entry_gets_a_block_that_leaves_the_function() {
        let pcode = guarded_exit();
        let context = context_knowing_callee();
        let split = split_external_conditional_branches(&pcode, None, Some(&context))
            .expect("the jump leaves the function");

        assert_eq!(split.blocks.len(), 3);
        let exit = &split.blocks[2];
        assert_eq!(exit.ops.len(), 1);
        assert_eq!(exit.ops[0].opcode, PcodeOpcode::Branch);
        assert_eq!(exit.ops[0].inputs, vec![ram(CALLEE)]);
        assert_eq!(exit.ops[0].address, 0x1000, "the jump's own instruction");

        let jump = &split.blocks[0].ops[0];
        assert_eq!(jump.opcode, PcodeOpcode::CBranch);
        assert_eq!(jump.inputs[0].offset, exit.start_address);
        assert_eq!(jump.inputs[1], flag(), "the condition is untouched");

        let address_to_index = build_address_to_index_map(&split);
        let layout = build_layout_fallthrough_map(&split);
        let successors = build_successor_index_map(&split, &address_to_index, &layout);
        assert_eq!(
            successors[0],
            vec![1, 2],
            "taken edge to the exit block, fallthrough to the next"
        );
        assert!(successors[2].is_empty());
    }

    #[test]
    fn a_target_outside_the_function_is_split_even_when_nothing_names_it() {
        let pcode = guarded_exit();
        let split = split_external_conditional_branches(&pcode, None, None)
            .expect("the target is far outside this function's addresses");
        assert_eq!(split.blocks.len(), 3);
        let other = PreviewTypeContext::default();
        assert!(split_external_conditional_branches(&pcode, None, Some(&other)).is_some());
    }

    #[test]
    fn a_target_inside_the_function_that_starts_no_block_is_left_alone() {
        let mut pcode = guarded_exit();
        // Between the two blocks' ops, naming neither.
        pcode.blocks[0].ops[0].inputs[0] = ram(0x1003);
        assert!(split_external_conditional_branches(&pcode, None, None).is_none());
        let context = context_knowing_callee();
        assert!(split_external_conditional_branches(&pcode, None, Some(&context)).is_none());
    }

    /// A target between the function's own addresses, starting no block, is
    /// still another function when a table names it: the span test alone
    /// would leave it as an inside jump.
    #[test]
    fn a_known_entry_inside_the_address_span_that_starts_no_block_is_split() {
        let mut pcode = guarded_exit();
        pcode.blocks[0].ops[0].inputs[0] = ram(0x1003);
        assert!(
            split_external_conditional_branches(&pcode, None, None).is_none(),
            "precondition: unnamed, the same target is an inside jump"
        );

        let mut context = PreviewTypeContext::default();
        context
            .call_targets
            .insert(0x1003, "inner_entry".to_string());
        let split = split_external_conditional_branches(&pcode, None, Some(&context))
            .expect("a named entry inside the span is another function");
        assert_eq!(split.blocks.len(), 3);
        assert_eq!(split.blocks[2].ops[0].inputs, vec![ram(0x1003)]);
    }

    #[test]
    fn a_target_that_starts_a_block_of_this_function_is_left_alone() {
        let mut pcode = guarded_exit();
        pcode.blocks[0].ops[0].inputs[0] = ram(0x1006);
        let context = context_knowing_callee();
        assert!(split_external_conditional_branches(&pcode, None, Some(&context)).is_none());
    }

    #[test]
    fn a_function_whose_last_block_falls_through_is_left_alone() {
        let mut pcode = guarded_exit();
        pcode.blocks[1].ops.clear();
        let context = context_knowing_callee();
        assert!(split_external_conditional_branches(&pcode, None, Some(&context)).is_none());
    }

    #[test]
    fn an_earlier_non_falling_block_hosts_the_exit_stub_when_the_last_block_ends_in_a_call() {
        // Entry branches to the cold tail (2) or falls through to fast-path ret (1).
        // The cold tail checks the stack limit against external CALLEE and falls
        // through to a tail call (3) with no trailing ret.
        let pcode = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: Vec::new(),
                    ops: vec![control(
                        0,
                        PcodeOpcode::CBranch,
                        0x1000,
                        vec![ram(0x1010), flag()],
                    )],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1004,
                    successors: Vec::new(),
                    ops: vec![control(1, PcodeOpcode::Return, 0x1004, vec![ram(0)])],
                },
                PcodeBasicBlock {
                    index: 2,
                    start_address: 0x1010,
                    successors: Vec::new(),
                    ops: vec![control(
                        2,
                        PcodeOpcode::CBranch,
                        0x1010,
                        vec![ram(CALLEE), flag()],
                    )],
                },
                PcodeBasicBlock {
                    index: 3,
                    start_address: 0x1016,
                    successors: Vec::new(),
                    ops: vec![control(3, PcodeOpcode::Call, 0x1016, vec![ram(0x3000)])],
                },
            ],
        };
        let context = context_knowing_callee();
        let split = split_external_conditional_branches(&pcode, None, Some(&context))
            .expect("fast-path ret at block 1 hosts the external exit stub");
        assert_eq!(split.blocks.len(), 5);

        let address_to_index = build_address_to_index_map(&split);
        let layout = build_layout_fallthrough_map(&split);
        let successors = build_successor_index_map(&split, &address_to_index, &layout);
        // Stub sits at index 2 (after ret at index 1); original blocks 2 and 3
        // move to 3 and 4 with all edges preserved.
        assert_eq!(successors[0], vec![1, 3], "entry branches to ret or cold");
        assert!(successors[1].is_empty(), "ret must not fall into stub");
        assert!(successors[2].is_empty(), "stub must not fall into cold");
        assert_eq!(successors[3], vec![2, 4], "cold branches to stub or tail");
        assert!(successors[4].is_empty(), "tail call stays last");
    }

    #[test]
    fn two_jumps_to_the_same_function_get_blocks_of_their_own() {
        let mut pcode = guarded_exit();
        pcode.blocks.insert(
            1,
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1004,
                successors: Vec::new(),
                ops: vec![control(
                    2,
                    PcodeOpcode::CBranch,
                    0x1004,
                    vec![ram(CALLEE), flag()],
                )],
            },
        );
        let context = context_knowing_callee();
        let split = split_external_conditional_branches(&pcode, None, Some(&context))
            .expect("both jumps leave the function");
        assert_eq!(split.blocks.len(), 5);
        let keys = build_block_target_keys(&split);
        let distinct: HashSet<u64> = keys.iter().copied().collect();
        assert_eq!(distinct.len(), keys.len());
        assert_ne!(
            split.blocks[0].ops[0].inputs[0].offset,
            split.blocks[1].ops[0].inputs[0].offset
        );
    }
}

#[cfg(test)]
mod lsda_extra_edges_tests {
    use super::*;
    use crate::pcode::PcodeBasicBlock;
    use fission_loader::loader::gcc_lsda::{LsdaCallSite, LsdaInfo};
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};
    use fission_midend_core::ir::NirCallEffectSummary;

    fn empty_block(start_address: u64) -> PcodeBasicBlock {
        PcodeBasicBlock {
            index: 0,
            start_address,
            successors: vec![],
            ops: vec![],
        }
    }

    fn direct_call_block(start_address: u64, target: u64) -> PcodeBasicBlock {
        PcodeBasicBlock {
            index: 0,
            start_address,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Call,
                address: start_address,
                output: None,
                inputs: vec![Varnode {
                    space_id: 3,
                    offset: target,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                }],
                asm_mnemonic: None,
            }],
        }
    }

    fn noreturn_context(
        target_addr: u64,
        target: &str,
        source: CallEffectSummarySource,
    ) -> PreviewTypeContext {
        let mut context = PreviewTypeContext::default();
        context.call_targets.insert(target_addr, target.to_string());
        context.call_effect_summaries.insert(
            target.to_string(),
            NirCallEffectSummary {
                may_exit: Some(true),
                source: Some(source),
                ..NirCallEffectSummary::default()
            },
        );
        context
    }

    fn test_binary() -> fission_loader::loader::LoadedBinary {
        LoadedBinaryBuilder::new("lsda_test".to_string(), DataBuffer::Heap(vec![]))
            .format("ELF64")
            .arch_spec("x86:LE:64:default")
            .is_64bit(true)
            .build()
            .expect("build test LoadedBinary")
    }

    /// The scenario that motivated this function: a call-site block (index
    /// 0) whose only edge to the landing-pad block (index 2) comes from
    /// `binary.eh_lsda`, not from any p-code branch/call/fallthrough
    /// `build_successor_index_map` could derive on its own -- see
    /// `crates/fission-loader/src/loader/gcc_lsda.rs` and the real
    /// `guarded()`/`x64_dyn_lsda_test.elf` case this mirrors.
    #[test]
    fn resolves_landing_pad_edge_from_binary_eh_lsda() {
        let pcode = PcodeFunction {
            blocks: vec![
                empty_block(0x1000),
                empty_block(0x1010),
                empty_block(0x1020),
            ],
        };
        let address_to_index = build_address_to_index_map(&pcode);

        let mut binary = test_binary();
        std::sync::Arc::make_mut(&mut binary.eh_lsda).insert(
            0x1000,
            LsdaInfo {
                lp_start: 0x1000,
                call_sites: vec![
                    LsdaCallSite {
                        start: 0x1000,
                        end: 0x1010,
                        landing_pad: Some(0x1020),
                        action_chain: vec![1],
                    },
                    LsdaCallSite {
                        start: 0x1010,
                        end: 0x1020,
                        landing_pad: None, // no edge: must be skipped, not (idx, None)
                        action_chain: vec![],
                    },
                ],
                type_table: vec![],
            },
        );

        let edges = lsda_extra_edges(&pcode, &address_to_index, Some(&binary));
        assert_eq!(edges, vec![(0, 2)]);
    }

    #[test]
    fn returns_empty_without_a_binary() {
        let pcode = PcodeFunction {
            blocks: vec![empty_block(0x1000)],
        };
        let address_to_index = build_address_to_index_map(&pcode);
        assert!(lsda_extra_edges(&pcode, &address_to_index, None).is_empty());
    }

    #[test]
    fn returns_empty_when_function_has_no_lsda_entry() {
        let pcode = PcodeFunction {
            blocks: vec![empty_block(0x1000)],
        };
        let address_to_index = build_address_to_index_map(&pcode);
        let binary = test_binary(); // eh_lsda left empty
        assert!(lsda_extra_edges(&pcode, &address_to_index, Some(&binary)).is_empty());
    }

    /// `build_successor_index_map`'s own instruction-derived edges must
    /// stay untouched when there's no LSDA data for the function -- the
    /// merge in `builder/init.rs` only ever *adds* edges, on top of
    /// whatever this already computes.
    #[test]
    fn build_successor_index_map_unaffected_by_absent_lsda_data() {
        let pcode = PcodeFunction {
            blocks: vec![empty_block(0x1000), empty_block(0x1010)],
        };
        let address_to_index = build_address_to_index_map(&pcode);
        let layout_fallthrough = build_layout_fallthrough_map(&pcode);
        let successors = build_successor_index_map(&pcode, &address_to_index, &layout_fallthrough);
        assert_eq!(successors, vec![vec![1], vec![]]);
    }

    #[test]
    fn proven_noreturn_call_prunes_lexical_fallthrough() {
        let call_addr = 0x1000;
        let target_addr = 0x5000;
        let pcode = PcodeFunction {
            blocks: vec![
                direct_call_block(call_addr, target_addr),
                empty_block(0x1010),
            ],
        };
        let options = MlilPreviewOptions::default();
        let context = noreturn_context(
            target_addr,
            "fatal",
            CallEffectSummarySource::GhidraNoReturnData,
        );
        let mut successors = vec![vec![1], vec![]];

        assert!(block_ends_in_proven_noreturn_call(
            &pcode.blocks[0],
            &options,
            Some(&context),
        ));
        prune_proven_noreturn_successors(&pcode, &mut successors, &options, Some(&context));

        assert_eq!(successors, vec![Vec::<usize>::new(), Vec::<usize>::new()]);
    }

    #[test]
    fn possible_exit_without_noreturn_provenance_keeps_fallthrough() {
        let call_addr = 0x1000;
        let pcode = PcodeFunction {
            blocks: vec![direct_call_block(call_addr, 0x5000), empty_block(0x1010)],
        };
        let options = MlilPreviewOptions::default();
        let context = noreturn_context(
            0x5000,
            "maybe_fatal",
            CallEffectSummarySource::CallTargetRef,
        );
        let mut successors = vec![vec![1], vec![]];

        assert!(!block_ends_in_proven_noreturn_call(
            &pcode.blocks[0],
            &options,
            Some(&context),
        ));
        prune_proven_noreturn_successors(&pcode, &mut successors, &options, Some(&context));

        assert_eq!(successors, vec![vec![1], vec![]]);
    }

    #[test]
    fn lifted_successor_outweighs_noreturn_summary() {
        let call_addr = 0x1000;
        let target_addr = 0x5000;
        let mut call_block = direct_call_block(call_addr, target_addr);
        call_block.successors.push(0x1010);
        let pcode = PcodeFunction {
            blocks: vec![call_block, empty_block(0x1010)],
        };
        let options = MlilPreviewOptions::default();
        let context = noreturn_context(
            target_addr,
            "fatal",
            CallEffectSummarySource::GhidraNoReturnData,
        );
        let mut successors = vec![vec![1], vec![]];

        assert!(!block_ends_in_proven_noreturn_call(
            &pcode.blocks[0],
            &options,
            Some(&context),
        ));
        prune_proven_noreturn_successors(&pcode, &mut successors, &options, Some(&context));

        assert_eq!(successors, vec![vec![1], vec![]]);
    }

    #[test]
    fn conditional_noreturn_error_truncates_only_for_nonzero_constant_status() {
        let call_addr = 0x1010;
        let target_addr = 0x5000;
        let edi = Varnode {
            space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x38,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let rdi = Varnode {
            space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x38,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let make_fn = |status_val: Option<i64>| {
            let mut ops = Vec::new();
            if let Some(status) = status_val {
                ops.push(PcodeOp {
                    asm_mnemonic: None,
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1008,
                    output: Some(edi.clone()),
                    inputs: vec![Varnode {
                        space_id: 0,
                        offset: 0,
                        size: 4,
                        is_constant: true,
                        constant_val: status,
                    }],
                });
                ops.push(PcodeOp {
                    asm_mnemonic: None,
                    seq_num: 2,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x1008,
                    output: Some(rdi.clone()),
                    inputs: vec![edi.clone()],
                });
            }
            ops.push(PcodeOp {
                asm_mnemonic: None,
                seq_num: 3,
                opcode: PcodeOpcode::Call,
                address: call_addr,
                output: None,
                inputs: vec![Varnode {
                    space_id: 0,
                    offset: target_addr,
                    size: 8,
                    is_constant: true,
                    constant_val: target_addr as i64,
                }],
            });
            // Trailing dead instruction after `error(...)`.
            ops.push(PcodeOp {
                asm_mnemonic: None,
                seq_num: 4,
                opcode: PcodeOpcode::Copy,
                address: 0x1018,
                output: Some(edi.clone()),
                inputs: vec![Varnode {
                    space_id: 0,
                    offset: 0,
                    size: 4,
                    is_constant: true,
                    constant_val: 99,
                }],
            });
            PcodeFunction {
                blocks: vec![
                    crate::pcode::PcodeBasicBlock {
                        index: 0,
                        start_address: 0x1008,
                        ops,
                        successors: vec![0x1020],
                    },
                    empty_block(0x1020),
                ],
            }
        };
        let mut options = MlilPreviewOptions {
            is_64bit: true,
            pointer_size: 8,
            calling_convention: crate::midend::support::CallingConvention::SystemVAmd64,
            ..Default::default()
        };
        options.cspec_param_offsets = Some(vec![0x38, 0x30, 0x10, 0x08, 0x80, 0x88]);
        let mut import_ctx = PreviewTypeContext::default();
        import_ctx
            .call_targets
            .insert(target_addr, "error".to_string());
        import_ctx.call_target_refs.insert(
            target_addr,
            fission_midend_core::ir::CallTargetRef {
                address: Some(target_addr),
                symbol: "error".to_string(),
                provenance: fission_midend_core::ir::CallTargetProvenance::Import,
                edge_kind: fission_midend_core::ir::CallEdgeKind::Import,
                confidence: 100,
            },
        );

        let nonzero = make_fn(Some(1));
        let truncated = truncate_blocks_at_proven_conditional_noreturn_calls(
            &nonzero,
            &options,
            Some(&import_ctx),
        )
        .expect("error(1, ...) must truncate dead fallthrough");
        assert!(truncated.blocks[0].successors.is_empty());
        assert_eq!(
            truncated.blocks[0].ops.last().unwrap().opcode,
            PcodeOpcode::Call
        );
        assert!(block_ends_in_proven_noreturn_call(
            &truncated.blocks[0],
            &options,
            Some(&import_ctx),
        ));

        let zero = make_fn(Some(0));
        assert!(
            truncate_blocks_at_proven_conditional_noreturn_calls(
                &zero,
                &options,
                Some(&import_ctx)
            )
            .is_none(),
            "error(0, ...) returns normally and must not be truncated"
        );

        let dynamic = make_fn(None);
        assert!(
            truncate_blocks_at_proven_conditional_noreturn_calls(
                &dynamic,
                &options,
                Some(&import_ctx)
            )
            .is_none(),
            "error(status, ...) with unknown status must not be truncated"
        );

        let mut local_ctx = import_ctx.clone();
        local_ctx
            .call_target_refs
            .get_mut(&target_addr)
            .unwrap()
            .provenance = fission_midend_core::ir::CallTargetProvenance::Direct;
        assert!(
            truncate_blocks_at_proven_conditional_noreturn_calls(
                &nonzero,
                &options,
                Some(&local_ctx)
            )
            .is_none(),
            "non-import function named error must not be treated as glibc error()"
        );

        // The program links the library's `error` too, at another address.
        // This call goes to its own, known here by name only.
        let mut both_ctx = import_ctx.clone();
        let mut elsewhere = both_ctx.call_target_refs.remove(&target_addr).unwrap();
        elsewhere.address = Some(0x6000);
        both_ctx.call_target_refs.insert(0x6000, elsewhere);
        assert!(
            truncate_blocks_at_proven_conditional_noreturn_calls(
                &nonzero,
                &options,
                Some(&both_ctx)
            )
            .is_none(),
            "an import at another address says nothing about this call"
        );

        let skip = |address: u64, seq_num: u32| PcodeOp {
            asm_mnemonic: None,
            seq_num,
            opcode: PcodeOpcode::CBranch,
            address,
            output: None,
            inputs: vec![
                Varnode::constant(1, 8),
                Varnode {
                    space_id: 1,
                    offset: 0x80,
                    size: 1,
                    is_constant: false,
                    constant_val: 0,
                },
            ],
        };
        // `mov edi, 0; cmovne edi, <1>`: the status is 1 on one path only.
        let mut selected = make_fn(Some(1));
        let mut cleared = selected.blocks[0].ops[0].clone();
        cleared.address = 0x1000;
        cleared.inputs[0].constant_val = 0;
        let ops = &mut selected.blocks[0].ops;
        ops.splice(0..0, [cleared, skip(0x1008, 1)]);
        assert!(
            truncate_blocks_at_proven_conditional_noreturn_calls(
                &selected,
                &options,
                Some(&import_ctx)
            )
            .is_none(),
            "a status written under a condition is not a constant"
        );

        // `blne error`: the call itself happens on one path only.
        let mut predicated = make_fn(Some(1));
        let call_idx = predicated.blocks[0]
            .ops
            .iter()
            .position(|op| op.opcode == PcodeOpcode::Call)
            .unwrap();
        predicated.blocks[0]
            .ops
            .insert(call_idx, skip(call_addr, 2));
        assert!(
            truncate_blocks_at_proven_conditional_noreturn_calls(
                &predicated,
                &options,
                Some(&import_ctx)
            )
            .is_none(),
            "a predicated call falls through when its condition is false"
        );
    }

    fn eh_options() -> MlilPreviewOptions {
        let mut options = MlilPreviewOptions {
            is_64bit: true,
            pointer_size: 8,
            calling_convention: crate::midend::support::CallingConvention::SystemVAmd64,
            ..Default::default()
        };
        options.sla_register_map = Some(
            [((0x0, 8), "RAX"), ((0x10, 8), "RDX"), ((0x8, 8), "RCX")]
                .into_iter()
                .map(|(key, name)| (key, name.to_string()))
                .collect(),
        );
        options
    }

    fn function_with_landing_pad() -> (PcodeFunction, fission_loader::loader::LoadedBinary) {
        let pcode = PcodeFunction {
            blocks: vec![
                empty_block(0x1000),
                empty_block(0x1010),
                empty_block(0x1020),
            ],
        };
        let mut binary = test_binary();
        std::sync::Arc::make_mut(&mut binary.eh_lsda).insert(
            0x1000,
            LsdaInfo {
                lp_start: 0x1000,
                call_sites: vec![LsdaCallSite {
                    start: 0x1000,
                    end: 0x1010,
                    landing_pad: Some(0x1020),
                    action_chain: vec![1],
                }],
                type_table: vec![],
            },
        );
        (pcode, binary)
    }

    /// The unwinder defines the exception pointer and selector registers on
    /// entering a pad; without that a pad's read of one looks like a caller
    /// input and the function grows a parameter for it.
    #[test]
    fn a_landing_pad_starts_by_defining_the_exception_registers() {
        let (pcode, binary) = function_with_landing_pad();
        let (prepared, options) =
            with_landing_pad_entry_definitions(&pcode, Some(&binary), &eh_options())
                .expect("a function with a landing pad is prepared");

        let pad = &prepared.blocks[2];
        assert_eq!(pad.ops.len(), 2);
        let defined: Vec<u64> = pad
            .ops
            .iter()
            .map(|op| {
                assert_eq!(op.opcode, PcodeOpcode::CallOther);
                op.output.as_ref().expect("defines a register").offset
            })
            .collect();
        assert_eq!(defined, vec![0x0, 0x10], "rax then rdx");
        // The other blocks are untouched, and the userops have names.
        assert!(prepared.blocks[0].ops.is_empty() && prepared.blocks[1].ops.is_empty());
        assert!(
            options
                .userops
                .values()
                .any(|name| name == "__fission_eh_selector")
        );
    }

    #[test]
    fn a_function_without_a_landing_pad_is_left_alone() {
        let (pcode, binary) = function_with_landing_pad();
        assert!(with_landing_pad_entry_definitions(&pcode, None, &eh_options()).is_none());
        let mut no_lsda = binary.clone();
        std::sync::Arc::make_mut(&mut no_lsda.eh_lsda).clear();
        assert!(
            with_landing_pad_entry_definitions(&pcode, Some(&no_lsda), &eh_options()).is_none()
        );
    }

    /// An ABI or register map that cannot name the registers gets no
    /// definitions rather than guessed ones.
    #[test]
    fn without_register_data_nothing_is_defined() {
        let (pcode, binary) = function_with_landing_pad();
        let mut options = eh_options();
        options.sla_register_map = None;
        assert!(with_landing_pad_entry_definitions(&pcode, Some(&binary), &options).is_none());
    }

    #[test]
    fn split_preserves_relative_edges_to_existing_nonadjacent_block() {
        use crate::pcode::{PcodeOp, Varnode};

        let op = |address, seq_num, opcode, inputs| PcodeOp {
            address,
            seq_num,
            opcode,
            inputs,
            output: None,
            asm_mnemonic: None,
        };
        let block = |index, start_address, ops| PcodeBasicBlock {
            index,
            start_address,
            ops,
            successors: vec![],
        };
        let pcode = PcodeFunction {
            blocks: vec![
                block(
                    0,
                    0x1000,
                    vec![
                        op(
                            0x1000,
                            0,
                            PcodeOpcode::CBranch,
                            vec![Varnode::constant(3, 8), Varnode::constant(1, 1)],
                        ),
                        op(
                            0x1000,
                            1,
                            PcodeOpcode::Branch,
                            vec![Varnode::constant(2, 8)],
                        ),
                    ],
                ),
                block(
                    1,
                    0x2000,
                    vec![op(
                        0x2000,
                        2,
                        PcodeOpcode::Return,
                        vec![Varnode::constant(0, 8)],
                    )],
                ),
                block(
                    2,
                    0x1000,
                    vec![op(
                        0x1000,
                        3,
                        PcodeOpcode::Return,
                        vec![Varnode::constant(0, 8)],
                    )],
                ),
            ],
        };
        let target = |function: &PcodeFunction, block_idx, op: &PcodeOp| {
            let addresses = build_address_to_index_map(function);
            let idx =
                resolve_branch_target_index(function, &addresses, block_idx, op, &op.inputs[0])?;
            let first = function.blocks[idx].ops.first()?;
            Some((first.address, first.seq_num))
        };
        for branch in &pcode.blocks[0].ops {
            assert_eq!(target(&pcode, 0, branch), Some((0x1000, 3)));
        }

        let split = split_complex_instruction_local_cfg(&pcode).expect("crossing forward branches");
        assert_eq!(split.blocks.len(), 4);
        for block_idx in 0..2 {
            let branch = &split.blocks[block_idx].ops[0];
            assert_eq!(target(&split, block_idx, branch), Some((0x1000, 3)));
        }
    }

    #[test]
    fn simple_single_cbranch_and_backward_loop_are_not_split() {
        use crate::pcode::Varnode;

        let op = |seq_num: u32, opcode, output: Option<Varnode>, inputs: Vec<Varnode>| {
            crate::pcode::PcodeOp {
                seq_num,
                opcode,
                address: 0x1000,
                output,
                inputs,
                asm_mnemonic: None,
            }
        };
        let cond = Varnode {
            space_id: 2,
            offset: 0x10,
            size: 1,
            is_constant: false,
            constant_val: 0,
        };
        let reg = Varnode {
            space_id: 4,
            offset: 0,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };

        // Simple single-CBranch forward skip (cmov-style) returns None.
        let cmov_only = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::CBranch,
                        None,
                        vec![Varnode::constant(2, 4), cond.clone()],
                    ),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        Some(reg.clone()),
                        vec![Varnode::constant(1, 4)],
                    ),
                    op(2, PcodeOpcode::Return, None, vec![Varnode::constant(0, 8)]),
                ],
            }],
        };
        assert!(split_complex_instruction_local_cfg(&cmov_only).is_none());

        // Instruction with a backward loop (BSR/TZCNT shape) is left untouched.
        let backward_loop = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::CBranch,
                        None,
                        vec![Varnode::constant(3, 4), cond.clone()],
                    ),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        Some(cond.clone()),
                        vec![Varnode::constant(1, 4)],
                    ),
                    op(
                        2,
                        PcodeOpcode::Branch,
                        None,
                        vec![Varnode::constant(-2i64, 4)],
                    ),
                    op(3, PcodeOpcode::Return, None, vec![Varnode::constant(0, 8)]),
                ],
            }],
        };
        assert!(split_complex_instruction_local_cfg(&backward_loop).is_none());

        // The same loop writing a register needs its back edge in the CFG.
        let mut register_loop = backward_loop;
        register_loop.blocks[0].ops[1].output = Some(reg);
        let split = split_complex_instruction_local_cfg(&register_loop).expect("a register loop");
        let successors = build_successor_index_map(
            &split,
            &build_address_to_index_map(&split),
            &build_layout_fallthrough_map(&split),
        );
        assert_eq!(successors, vec![vec![1, 2], vec![0], vec![]]);
    }
}

#[cfg(test)]
mod abi_register_state_fold_tests {
    use super::*;
    use crate::pcode::PcodeBasicBlock;

    const FTW: u64 = 0x10a4;
    const FSW: u64 = 0x10a2;

    fn reg(offset: u64) -> Varnode {
        Varnode {
            space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size: 2,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn tmp(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: fission_pcode_ir::space::RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn op(
        seq: u32,
        address: u64,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num: seq,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    /// One push-like instruction: fault unless the tag field of slot 7 is
    /// empty, else fill it; then return.
    fn checked_push() -> PcodeFunction {
        let i = 0x1000;
        let ops = vec![
            op(
                0,
                i,
                PcodeOpcode::IntRight,
                Some(tmp(0x10, 2)),
                vec![reg(FTW), Varnode::constant(14, 4)],
            ),
            op(
                1,
                i,
                PcodeOpcode::IntAnd,
                Some(tmp(0x20, 2)),
                vec![tmp(0x10, 2), Varnode::constant(3, 2)],
            ),
            op(
                2,
                i,
                PcodeOpcode::IntNotEqual,
                Some(tmp(0x30, 1)),
                vec![tmp(0x20, 2), Varnode::constant(3, 2)],
            ),
            // -> the fault at seq 6
            op(
                3,
                i,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(3, 4), tmp(0x30, 1)],
            ),
            op(
                4,
                i,
                PcodeOpcode::Copy,
                Some(reg(FTW)),
                vec![Varnode::constant(0x3fff, 2)],
            ),
            // -> the end of the instruction
            op(
                5,
                i,
                PcodeOpcode::Branch,
                None,
                vec![Varnode::constant(2, 4)],
            ),
            op(
                6,
                i,
                PcodeOpcode::Copy,
                Some(reg(FSW)),
                vec![Varnode::constant(0x41, 2)],
            ),
            op(
                7,
                0x1010,
                PcodeOpcode::Return,
                None,
                vec![Varnode::constant(0, 8)],
            ),
        ];
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: i,
                successors: vec![],
                ops,
            }],
        }
    }

    fn options(entry: bool) -> MlilPreviewOptions {
        let mut options = MlilPreviewOptions::default();
        options.sla_register_map = Some(
            [((FTW, 2), "fputagword"), ((FSW, 2), "fpustatusword")]
                .into_iter()
                .map(|(key, name)| (key, name.to_string()))
                .collect(),
        );
        if entry {
            options.cspec_entry_register_bits = vec![("FPUTagWord".to_string(), 0xffff, 0xffff)];
        }
        options
    }

    #[test]
    fn an_abi_empty_stack_removes_the_push_fault_path() {
        let folded = fold_abi_proven_local_branches(&checked_push(), None, &options(true))
            .expect("the check is proven");
        let ops = &folded.blocks[0].ops;
        assert!(ops.iter().all(|o| o.opcode != PcodeOpcode::CBranch));
        assert!(
            ops.iter().all(|o| o.output.as_ref() != Some(&reg(FSW))),
            "the fault write is unreachable and gone"
        );
        assert!(ops.iter().any(|o| o.output.as_ref() == Some(&reg(FTW))));
    }

    #[test]
    fn without_cspec_register_state_nothing_folds() {
        assert!(fold_abi_proven_local_branches(&checked_push(), None, &options(false)).is_none());
    }

    /// Two instructions in one block; the second starts with a no-op userop
    /// that the first one's end-of-instruction branch targets.
    fn branch_to_a_removed_noop() -> (PcodeFunction, MlilPreviewOptions) {
        let (a, b) = (0x1000, 0x1002);
        let ops = vec![
            // -> seq 3, the first op of the next instruction
            op(
                0,
                a,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(3, 4), tmp(0x30, 1)],
            ),
            op(
                1,
                a,
                PcodeOpcode::Copy,
                Some(reg(FSW)),
                vec![Varnode::constant(0x41, 2)],
            ),
            op(
                2,
                a,
                PcodeOpcode::Copy,
                Some(reg(FTW)),
                vec![Varnode::constant(0, 2)],
            ),
            op(
                3,
                b,
                PcodeOpcode::CallOther,
                None,
                vec![Varnode::constant(7, 4)],
            ),
            op(
                4,
                b,
                PcodeOpcode::Copy,
                Some(reg(FTW)),
                vec![Varnode::constant(1, 2)],
            ),
            op(
                5,
                0x1004,
                PcodeOpcode::Return,
                None,
                vec![Varnode::constant(0, 8)],
            ),
        ];
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: a,
                successors: vec![],
                ops,
            }],
        };
        let mut options = MlilPreviewOptions::default();
        options.userops.insert(7, "x87CheckPending".to_string());
        options
            .cspec_callother_noops
            .insert("x87CheckPending".to_string());
        (func, options)
    }

    #[test]
    fn a_branch_to_a_removed_noop_goes_to_the_op_after_it() {
        let (func, options) = branch_to_a_removed_noop();
        let stripped = without_callother_noops(&func, &options).expect("the userop is a no-op");
        let block = &stripped.blocks[0];
        assert!(block.ops.iter().all(|o| o.opcode != PcodeOpcode::CallOther));
        let branch = &block.ops[0];
        let target = same_block_forward_branch_target_op_idx(
            block,
            0,
            block.ops.len(),
            branch,
            &branch.inputs[0],
        )
        .expect("the branch still names an op of this block");
        assert_eq!(
            block.ops[target].seq_num, 4,
            "the op after the removed userop"
        );
    }

    #[test]
    fn dead_return_tail_instruction_with_forward_local_branch_is_pruned() {
        let reg = |offset, size| Varnode {
            space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let cst = |value: u64, size| Varnode {
            space_id: 0,
            offset: value,
            size,
            is_constant: true,
            constant_val: value as i64,
        };
        let rax = reg(0x00, 8);
        let fpu_status = reg(0x1002, 2);
        let fpu_tag = reg(0x1004, 2);
        let mk_op = |seq_num, address, opcode, output, inputs| PcodeOp {
            seq_num,
            address,
            opcode,
            output,
            inputs,
            asm_mnemonic: None,
        };
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    // Entry instruction writes the live return register RAX.
                    mk_op(
                        0,
                        0x1000,
                        PcodeOpcode::Copy,
                        Some(rax.clone()),
                        vec![cst(7, 8)],
                    ),
                    // Dead x87-like epilogue instruction with a strictly forward
                    // instruction-local branch writing only non-live-out regs.
                    mk_op(
                        1,
                        0x1004,
                        PcodeOpcode::CBranch,
                        None,
                        vec![cst(2, 4), cst(1, 1)],
                    ),
                    mk_op(
                        2,
                        0x1004,
                        PcodeOpcode::Copy,
                        Some(fpu_status.clone()),
                        vec![cst(0x41, 2)],
                    ),
                    mk_op(
                        3,
                        0x1004,
                        PcodeOpcode::Copy,
                        Some(fpu_tag),
                        vec![cst(0xffff, 2)],
                    ),
                    // Return instruction.
                    mk_op(4, 0x1008, PcodeOpcode::Return, None, vec![cst(0, 8)]),
                ],
            }],
        };

        let mut options = MlilPreviewOptions::default();
        options.sla_register_map = Some(
            [
                ((0x00, 8), "RAX".to_string()),
                ((0x1002, 2), "FPUStatusWord".to_string()),
                ((0x1004, 2), "FPUTagWord".to_string()),
            ]
            .into_iter()
            .collect(),
        );
        options.cspec_return_offset = Some(0x00);
        options.cspec_return_live_outs = Some(vec![(0x00, 8)]);

        let pruned = prune_dead_return_tail_instructions(&func, None, &options)
            .expect("dead return-tail instruction should be pruned");
        let ops = &pruned.blocks[0].ops;
        assert!(ops.iter().any(|op| op.output.as_ref() == Some(&rax)));
        assert!(ops.iter().all(|op| op.output.as_ref() != Some(&fpu_status)));
        assert_eq!(ops.last().unwrap().opcode, PcodeOpcode::Return);
    }

    #[test]
    fn return_tail_instruction_writing_live_return_register_is_kept() {
        let reg = |offset, size| Varnode {
            space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let cst = |value: u64, size| Varnode {
            space_id: 0,
            offset: value,
            size,
            is_constant: true,
            constant_val: value as i64,
        };
        let rax = reg(0x00, 8);
        let mk_op = |seq_num, address, opcode, output, inputs| PcodeOp {
            seq_num,
            address,
            opcode,
            output,
            inputs,
            asm_mnemonic: None,
        };
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    mk_op(
                        0,
                        0x1000,
                        PcodeOpcode::Copy,
                        Some(rax.clone()),
                        vec![cst(1, 8)],
                    ),
                    mk_op(1, 0x1004, PcodeOpcode::Copy, Some(rax), vec![cst(42, 8)]),
                    mk_op(2, 0x1008, PcodeOpcode::Return, None, vec![cst(0, 8)]),
                ],
            }],
        };

        let mut options = MlilPreviewOptions::default();
        options.sla_register_map = Some([((0x00, 8), "RAX".to_string())].into_iter().collect());
        options.cspec_return_offset = Some(0x00);
        options.cspec_return_live_outs = Some(vec![(0x00, 8)]);

        assert!(prune_dead_return_tail_instructions(&func, None, &options).is_none());
    }

    /// `fldt 8(%rsp); fabs; ret` returns through `ST0`, which the x86-64 spec's
    /// output list does not name; `%xmm1` carries the second half of a
    /// `struct { double, double }` and only its upper lane may be written.
    #[test]
    fn return_tail_keeps_every_register_that_can_carry_a_result() {
        let reg = |offset, size| Varnode {
            space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let cst = |value: u64, size| Varnode {
            space_id: 0,
            offset: value,
            size,
            is_constant: true,
            constant_val: value as i64,
        };
        let rax = reg(0x00, 8);
        let rdx = reg(0x10, 8);
        let st0 = reg(0x1100, 10);
        let xmm1_high = reg(0x1248, 8);
        let rcx = reg(0x08, 8);
        let mk_op = |seq_num, address, opcode, output, inputs| PcodeOp {
            seq_num,
            address,
            opcode,
            output,
            inputs,
            asm_mnemonic: None,
        };
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    mk_op(0, 0x1000, PcodeOpcode::Copy, Some(rax), vec![cst(1, 8)]),
                    mk_op(
                        1,
                        0x1004,
                        PcodeOpcode::Copy,
                        Some(rdx.clone()),
                        vec![cst(2, 8)],
                    ),
                    mk_op(
                        2,
                        0x1008,
                        PcodeOpcode::Copy,
                        Some(st0.clone()),
                        vec![cst(0, 10)],
                    ),
                    mk_op(
                        3,
                        0x100c,
                        PcodeOpcode::Copy,
                        Some(xmm1_high.clone()),
                        vec![cst(0, 8)],
                    ),
                    mk_op(
                        4,
                        0x1010,
                        PcodeOpcode::Copy,
                        Some(rcx.clone()),
                        vec![cst(0, 8)],
                    ),
                    mk_op(5, 0x1014, PcodeOpcode::Return, None, vec![cst(0, 8)]),
                ],
            }],
        };

        let mut options = MlilPreviewOptions::default();
        options.calling_convention = crate::midend::support::CallingConvention::SystemVAmd64;
        options.sla_register_map = Some(
            [
                ((0x00, 8), "RAX".to_string()),
                ((0x10, 8), "RDX".to_string()),
                ((0x1100, 10), "ST0".to_string()),
                ((0x1240, 16), "XMM1".to_string()),
                ((0x08, 8), "RCX".to_string()),
            ]
            .into_iter()
            .collect(),
        );
        options.cspec_return_offset = Some(0x00);
        options.cspec_return_live_outs = Some(vec![(0x00, 8), (0x10, 8), (0x1240, 8)]);

        let pruned = prune_dead_return_tail_instructions(&func, None, &options)
            .expect("RCX carries no result and is not read before the return");
        let writes = |vn: &Varnode| {
            pruned.blocks[0]
                .ops
                .iter()
                .any(|op| op.output.as_ref() == Some(vn))
        };
        assert!(writes(&rdx));
        assert!(writes(&st0));
        assert!(writes(&xmm1_high));
        assert!(!writes(&rcx));

        // A spec that does not say where results go proves nothing dead.
        options.cspec_return_live_outs = None;
        assert!(prune_dead_return_tail_instructions(&func, None, &options).is_none());
    }

    #[test]
    fn return_tail_keeps_direct_ram_write_and_value_userop() {
        let reg = |offset, size| Varnode {
            space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let ram = |offset, size| Varnode {
            // Space 3 is RAM in Rust-Sleigh numbering (collides with legacy UNIQUE_SPACE_ID).
            space_id: 3,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let cst = |value: u64, size| Varnode {
            space_id: 0,
            offset: value,
            size,
            is_constant: true,
            constant_val: value as i64,
        };
        let mk_op = |seq_num, address, opcode, output, inputs| PcodeOp {
            seq_num,
            address,
            opcode,
            output,
            inputs,
            asm_mnemonic: None,
        };
        let ram_func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    mk_op(
                        0,
                        0x1000,
                        PcodeOpcode::Copy,
                        Some(reg(0x00, 8)),
                        vec![cst(1, 8)],
                    ),
                    // Direct RAM-space write (x86 RIP-relative `mov [rip+disp], 5`).
                    mk_op(
                        1,
                        0x1004,
                        PcodeOpcode::Copy,
                        Some(ram(0x202458, 4)),
                        vec![cst(5, 4)],
                    ),
                    mk_op(2, 0x1008, PcodeOpcode::Return, None, vec![cst(0, 8)]),
                ],
            }],
        };
        let userop_func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    mk_op(
                        0,
                        0x1000,
                        PcodeOpcode::Copy,
                        Some(reg(0x00, 8)),
                        vec![cst(1, 8)],
                    ),
                    // Pure userop (`vsetvl`) that sets stateful side registers.
                    mk_op(
                        1,
                        0x1004,
                        PcodeOpcode::ValueUserOp,
                        Some(reg(0x400, 8)),
                        vec![cst(1, 4), reg(0x08, 8)],
                    ),
                    mk_op(2, 0x1008, PcodeOpcode::Return, None, vec![cst(0, 8)]),
                ],
            }],
        };

        let mut options = MlilPreviewOptions::default();
        options.sla_register_map = Some([((0x00, 8), "RAX".to_string())].into_iter().collect());
        options.cspec_return_offset = Some(0x00);
        options.cspec_return_live_outs = Some(vec![(0x00, 8)]);

        assert!(prune_dead_return_tail_instructions(&ram_func, None, &options).is_none());
        assert!(prune_dead_return_tail_instructions(&userop_func, None, &options).is_none());
    }
}

#[cfg(test)]
mod return_thunk_tests {
    use super::*;
    use crate::pcode::PcodeBasicBlock;

    const ENTRY: u64 = 0x1000;
    const THUNK: u64 = 0x2000;

    fn jump_to(target: u64) -> PcodeFunction {
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: ENTRY,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: ENTRY,
                    output: None,
                    inputs: vec![Varnode {
                        space_id: 3,
                        offset: target,
                        size: 8,
                        is_constant: false,
                        constant_val: 0,
                    }],
                    asm_mnemonic: None,
                }],
            }],
        }
    }

    fn context_naming(name: &str) -> PreviewTypeContext {
        let mut context = PreviewTypeContext::default();
        context.call_targets.insert(THUNK, name.to_string());
        context
    }

    fn x86_64_options() -> MlilPreviewOptions {
        let mut options = MlilPreviewOptions::default();
        options.cspec_return_thunk_targets = vec!["x86_return_thunk".to_string()];
        options.cspec_stack_pointer_offset = Some(0x20);
        options.pspec_programcounter = Some("RIP".to_string());
        options.sla_register_map =
            Some(std::collections::HashMap::from([((0x288, 8), "RIP".to_string())]).into());
        options
    }

    #[test]
    fn a_jump_to_a_return_thunk_returns_through_the_stack() {
        let context = context_naming("__x86_return_thunk");
        let rewritten = with_return_thunk_jumps(
            &jump_to(THUNK),
            ENTRY,
            None,
            Some(&context),
            &x86_64_options(),
        )
        .expect("the jump is rewritten");
        let ops = &rewritten.blocks[0].ops;
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].opcode, PcodeOpcode::Load);
        assert_eq!(ops[1].opcode, PcodeOpcode::Return);
        assert_eq!(ops[0].output.as_ref(), ops[1].inputs.first());
        assert_eq!(ops[0].inputs[1].offset, 0x20);
    }

    #[test]
    fn a_jump_to_another_function_stays_a_jump() {
        let context = context_naming("helper");
        assert!(
            with_return_thunk_jumps(
                &jump_to(THUNK),
                ENTRY,
                None,
                Some(&context),
                &x86_64_options(),
            )
            .is_none()
        );
    }
}

fn register_spaces(pcode: &PcodeFunction) -> Vec<u64> {
    let mut reg_spaces: Vec<u64> = Vec::new();
    let registers = pcode
        .blocks
        .iter()
        .flat_map(|block| &block.ops)
        .flat_map(|op| op.output.iter().chain(&op.inputs))
        .filter(|vn| !vn.is_constant && fission_pcode_ir::space::is_register_space_id(vn.space_id));
    for vn in registers {
        if !reg_spaces.contains(&vn.space_id) {
            reg_spaces.push(vn.space_id);
        }
    }
    reg_spaces
}
fn status_constant(
    op: &PcodeOp,
    output: &Varnode,
    consts: &HashMap<(u64, u32), u64>,
) -> Option<u64> {
    let value = |vn: &Varnode| status_operand(vn, consts);
    match (op.opcode, op.inputs.as_slice()) {
        (PcodeOpcode::Copy | PcodeOpcode::IntZExt, [src]) => {
            Some(status_width(value(src)?, output.size))
        }
        (PcodeOpcode::IntSExt, [src]) => {
            let raw = value(src)?;
            let signed = match src.size {
                1..=7 => {
                    let shift = 64 - src.size * 8;
                    (((raw << shift) as i64) >> shift) as u64
                }
                _ => raw,
            };
            Some(status_width(signed, output.size))
        }
        (PcodeOpcode::IntXor, [lhs, rhs])
            if !lhs.is_constant
                && lhs.space_id == rhs.space_id
                && lhs.offset == rhs.offset
                && lhs.size == rhs.size =>
        {
            Some(0)
        }
        (PcodeOpcode::IntXor, [lhs, rhs]) => Some(value(lhs)? ^ value(rhs)?),
        _ => None,
    }
}

fn status_operand(vn: &Varnode, consts: &HashMap<(u64, u32), u64>) -> Option<u64> {
    if vn.is_constant {
        return Some(vn.constant_val as u64);
    }
    if !crate::midend::is_register_space_id(vn.space_id) {
        return None;
    }
    consts.get(&(vn.offset, vn.size)).copied()
}
fn status_width(value: u64, size: u32) -> u64 {
    if size < 8 {
        value & ((1u64 << (size * 8)) - 1)
    } else {
        value
    }
}
