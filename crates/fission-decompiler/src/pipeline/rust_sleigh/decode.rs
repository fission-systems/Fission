use super::incomplete::{IncompleteLift, LiftFailure};
use crate::{PcodeBasicBlock, PcodeFunction, PcodeOpcode, Varnode};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::{
    DecodeContract, DecodeMemoryContext, DecodeStopReason, DecodedPcodeFunction, FunctionLiftError,
    RuntimeSleighFrontend,
};
use fission_static::analysis::control_flow_facts::decode_memory_context_for;
use fission_static::analysis::function_discovery::{
    decided_low_bit_mode, decode_context_for_address,
};

#[derive(Debug, Clone)]
pub(crate) struct DecodeDiag {
    pub attempts: usize,
    pub stop_reason: String,
    pub template_source_counts: std::collections::BTreeMap<String, usize>,
    /// Exact lifted instruction count when a single-pass decode finished
    /// without indirect-edge fixpoint iterations or error retries.
    pub single_pass_instructions: Option<usize>,
    /// What the returned p-code leaves out of the function, when anything.
    pub incomplete: Option<IncompleteLift>,
    /// Whether the lifted flow goes on past the end of the window, somewhere
    /// no function is known to start.
    pub runs_past_window: bool,
    /// How the lift ended, when the result is one lift as is; `None` where
    /// the result was put together from a lift that failed.
    pub lift_end: Option<LiftEnd>,
}

/// How a lift that is used as is ended.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LiftEnd {
    /// Whether every path the lift followed reached its end, or the
    /// instruction limit or an indirect branch cut it short.
    pub stop: fission_sleigh::runtime::DecodeStopReason,
    /// An instruction reaches the end of the byte window, or a branch goes
    /// past it. The lift drops such a path without a word, so where the
    /// window ends before the function does, part of the body may not have
    /// been read. An indirect branch is not looked at, whether or not its
    /// targets are known.
    pub leaves_window: bool,
    /// An indirect branch has no known targets: a table that was not read, whose
    /// cases the lift then dropped without a word, or a tail call.
    pub unread_dispatch: bool,
}

impl LiftEnd {
    /// `resolved` holds the targets of indirect branches found besides those the
    /// lift inferred itself.
    fn of(
        lifted: &fission_sleigh::runtime::DecodedPcodeFunction,
        resolved: &std::collections::BTreeMap<u64, Vec<u64>>,
        window_end: u64,
    ) -> Self {
        let ops = lifted.function.blocks.iter().flat_map(|block| &block.ops);
        let leaves_window = lifted
            .instruction_lengths
            .iter()
            .any(|(address, length)| address.saturating_add(*length) >= window_end)
            || ops
                .filter(|op| matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch))
                .filter_map(|op| op.inputs.first())
                .any(|target| !target.is_constant && target.offset >= window_end);
        let unread_dispatch =
            fission_sleigh::runtime::unresolved_indirect_branches(&lifted.function, resolved)
                .iter()
                .any(|site| !lifted.inferred_indirect_edges.contains_key(site));
        Self {
            stop: lifted.stop_reason,
            leaves_window,
            unread_dispatch,
        }
    }
}

#[derive(Debug)]
pub(crate) struct DecodeFailure {
    pub message: String,
    pub diag: DecodeDiag,
}

fn check_decode_cancellation(attempts: usize) -> Result<(), DecodeFailure> {
    match fission_core::cancellation::check_current_cancellation() {
        Ok(()) => Ok(()),
        Err(fission_core::cancellation::CancellationReason::TimedOut) => Err(DecodeFailure {
            message: "nir_timeout: Fission NIR decode timed out".to_string(),
            diag: DecodeDiag {
                attempts,
                stop_reason: "timed_out".into(),
                template_source_counts: Default::default(),
                single_pass_instructions: None,
                lift_end: None,
                incomplete: None,
                runs_past_window: false,
            },
        }),
        Err(fission_core::cancellation::CancellationReason::Cancelled) => Err(DecodeFailure {
            message: "nir_cancelled: Fission NIR decode cancelled".to_string(),
            diag: DecodeDiag {
                attempts,
                stop_reason: "cancelled".into(),
                template_source_counts: Default::default(),
                single_pass_instructions: None,
                lift_end: None,
                incomplete: None,
                runs_past_window: false,
            },
        }),
    }
}

fn try_record_direct_call_targets(
    binary_hash: &str,
    caller_was_thumb: bool,
    instructions: &[fission_sleigh::runtime::DecodedInstruction],
    attempts: usize,
) -> Result<(), DecodeFailure> {
    check_decode_cancellation(attempts)?;
    super::arm_thumb_heuristic::record_direct_call_targets(
        binary_hash,
        caller_was_thumb,
        instructions,
    );
    Ok(())
}

/// How many bytes from the entry come before the instruction that failed to
/// lift, when a shorter window could be lifted at all.
fn prefix_before_failure(failure: &LiftFailure, entry_address: u64, len: usize) -> Option<usize> {
    let prefix = usize::try_from(failure.address?.checked_sub(entry_address)?).ok()?;
    (prefix > 0 && prefix < len).then_some(prefix)
}

/// Whether `lifted` flows past the `len` bytes decoded from `entry_address`.
/// A branch or fall-through into a known function is a tail call.
fn runs_past_window(
    binary: &LoadedBinary,
    lifted: &DecodedPcodeFunction,
    entry_address: u64,
    len: usize,
    memory_context: &DecodeMemoryContext,
) -> bool {
    lifted
        .flow_past(entry_address.saturating_add(len as u64), memory_context)
        .into_iter()
        .any(|to| binary.function_at_exact(to).is_none())
}

/// Record when straight-line flow falls off the decoded window directly into
/// another known function (so `set_and_add` falling into `add2` is not silently
/// lifted as an empty body and certified `Equivalent`).
fn fallthrough_into_function_targets(
    binary: &LoadedBinary,
    lifted: &DecodedPcodeFunction,
    entry_address: u64,
    len: usize,
    memory_context: &DecodeMemoryContext,
) -> Vec<u64> {
    lifted
        .fallthrough_past(entry_address.saturating_add(len as u64), memory_context)
        .into_iter()
        .filter(|&to| binary.function_at_exact(to).is_some())
        .collect()
}

/// The last instruction of `block`, and the one of `targets` it falls through
/// into.
fn block_falls_into(
    block: &PcodeBasicBlock,
    instruction_lengths: &std::collections::BTreeMap<u64, u64>,
    targets: &[u64],
) -> Option<(u64, u64)> {
    let last = block.ops.last().filter(|last| {
        !matches!(
            last.opcode,
            PcodeOpcode::Return | PcodeOpcode::Branch | PcodeOpcode::BranchInd
        )
    })?;
    let fallthrough = last
        .address
        .checked_add(*instruction_lengths.get(&last.address)?)?;
    targets
        .contains(&fallthrough)
        .then_some((last.address, fallthrough))
}

/// Make the transfer explicit where the lifted flow falls into one of
/// `targets`, so prior setup ops (e.g. `mov rsi, 100`) are not deleted as dead
/// and it reads as a tail call rather than vanishing into an empty body. Call
/// after `LiftEnd::of` so window-coverage diagnostics stay intact.
///
/// The `Branch` ends the block that falls through. An instruction that itself
/// jumps to an address keeps its block and every edge of it -- `jne`'s taken
/// one, or a conditional move's skip to the next instruction: only the
/// fall-through edge leaves the function, so the `Branch` gets a block of its
/// own there. That edge runs to the next block in layout order, which can be
/// the new one only behind the last block; elsewhere the body stays as lifted,
/// and the incomplete-lift warning alone tells of the transfer.
///
/// The same holds for a block only reached by going on behind a call: if the
/// call does not return, the block is no code at all but, say, the literal
/// pool behind it, and a tail call would make up a path the function lacks.
fn append_fallthrough_tail_branches(
    binary: &LoadedBinary,
    lifted: &mut DecodedPcodeFunction,
    targets: &[u64],
) {
    const RUNTIME_RAM_SPACE_ID: u64 = 3;
    if targets.is_empty() {
        return;
    }
    let known_to_run = lifted.block_ends_reached_without_a_call();
    let blocks = &mut lifted.function.blocks;
    let Some(last_block) = blocks.len().checked_sub(1) else {
        return;
    };
    let ops = blocks.iter().flat_map(|block| &block.ops);
    let mut next_seq = ops.map(|op| op.seq_num).max().map_or(0, |max| max + 1);
    let exit_index = blocks.iter().map(|block| block.index).max().unwrap_or(0) + 1;
    let mut exit_block = None;
    for (position, block) in blocks.iter_mut().enumerate() {
        let Some((address, target)) = block_falls_into(block, &lifted.instruction_lengths, targets)
            .filter(|(address, _)| known_to_run.contains(address))
        else {
            continue;
        };
        let transfer = crate::PcodeOp {
            seq_num: next_seq,
            opcode: PcodeOpcode::Branch,
            address,
            output: None,
            inputs: vec![Varnode {
                space_id: RUNTIME_RAM_SPACE_ID,
                offset: target,
                size: if binary.is_64bit { 8 } else { 4 },
                is_constant: false,
                constant_val: 0,
            }],
            asm_mnemonic: None,
        };
        // A skip relative to its own op (MIPS `movz`) lands on the op after the
        // instruction, which `transfer` is.
        let mut last_instruction = block
            .ops
            .iter()
            .rev()
            .take_while(|op| op.address == address);
        let jumps_to_an_address = last_instruction.any(|op| {
            matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
                && op.inputs.first().is_some_and(|to| !to.is_constant)
        });
        if !jumps_to_an_address {
            block.ops.push(transfer);
        } else if position == last_block {
            block.successors.push(exit_index);
            exit_block = Some(PcodeBasicBlock {
                index: exit_index,
                start_address: address,
                successors: Vec::new(),
                ops: vec![transfer],
            });
        }
        next_seq += 1;
    }
    blocks.extend(exit_block);
}

/// Whether the instruction at `address` decodes, but is longer than what is
/// left of the window ending at `window_end`: the window cut it, so nothing is
/// wrong with it.
pub(crate) fn window_cuts_instruction(
    binary: &LoadedBinary,
    entry_address: u64,
    address: u64,
    window_end: u64,
) -> bool {
    // Longer than any instruction of the languages Fission lifts.
    const LOOKAHEAD: usize = 32;
    let Some(available) = binary.available_execution_bytes(address) else {
        return false;
    };
    let Some(bytes) = binary.view_bytes(address, available.min(LOOKAHEAD)) else {
        return false;
    };
    let Some(lifter) = binary
        .load_spec()
        .and_then(|spec| RuntimeSleighFrontend::new_for_load_spec(spec).ok())
    else {
        return false;
    };
    lifter
        .decode_instruction_and_lift_with_context_override(
            bytes,
            address,
            entry_context_override(binary, entry_address),
        )
        .is_ok_and(|(instruction, ..)| {
            address
                .checked_add(instruction.length as u64)
                .is_some_and(|end| end > window_end)
        })
}

/// A lift that stopped at its instruction limit left the rest of the function
/// out.
fn limit_record(lifted: &DecodedPcodeFunction) -> Option<IncompleteLift> {
    (lifted.stop_reason == DecodeStopReason::InstructionLimit)
        .then(|| IncompleteLift::instruction_limit(lifted.decoded_instructions))
}

fn dropped_dispatch_record(failure: &LiftFailure) -> IncompleteLift {
    IncompleteLift::recovered(
        failure,
        "the cases of the jump table that reaches it are not lifted",
    )
}

/// The decoder context a lift at `entry_address` starts in.
pub(crate) fn entry_context_override(
    binary: &LoadedBinary,
    entry_address: u64,
) -> Option<fission_sleigh::runtime::PackedContextOverride> {
    let load_spec = binary.load_spec()?;
    let lifter = RuntimeSleighFrontend::new_for_load_spec(load_spec).ok()?;
    let address_state = lifter.normalize_low_bit_code_address(entry_address);
    decode_context_for_address(
        binary,
        &lifter,
        entry_address,
        address_state.context_override,
    )
}

/// The `CALLOTHER` names of the language a binary lifts with, computed once
/// per binary. A callee decode leaves them out because copying the table per
/// decode costs more than the decode on small functions; the few readers that
/// need a name ask here instead.
pub(crate) fn language_userops(
    binary: &LoadedBinary,
) -> std::sync::Arc<std::collections::HashMap<u32, String>> {
    type Table = std::sync::Arc<std::collections::HashMap<u32, String>>;
    static CACHE: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, Table>>> =
        std::sync::LazyLock::new(Default::default);
    if let Some(table) = CACHE
        .lock()
        .ok()
        .and_then(|cache| cache.get(&binary.hash).cloned())
    {
        return table;
    }
    let table: Table = std::sync::Arc::new(
        binary
            .load_spec()
            .and_then(|spec| RuntimeSleighFrontend::new_for_load_spec(spec).ok())
            .and_then(|lifter| {
                lifter.compiled_frontend().map(|c| {
                    c.userops
                        .iter()
                        .map(|(&k, v)| (k, v.clone()))
                        .collect::<std::collections::HashMap<u32, String>>()
                })
            })
            .unwrap_or_default(),
    );
    if let Ok(mut cache) = CACHE.lock() {
        cache.insert(binary.hash.clone(), table.clone());
    }
    table
}

/// Give render options the userop table of their language, classed.
pub(crate) fn set_userops(
    options: &mut fission_pcode::NirRenderOptions,
    userops: std::collections::HashMap<u32, String>,
) {
    options.userop_classes = options
        .language_id
        .as_deref()
        .map(|language| fission_sleigh::runtime::userop_classes(language, &userops))
        .unwrap_or_default()
        .into();
    options.userops = userops.into();
}

pub(crate) fn pcode_op_count(pcode: &PcodeFunction) -> usize {
    pcode.blocks.iter().map(|b| b.ops.len()).sum()
}

fn decode_memory_context(
    binary: &LoadedBinary,
    entry_address: u64,
    max_bytes: usize,
) -> DecodeMemoryContext {
    decode_memory_context_for(binary, entry_address, max_bytes)
}

pub(crate) fn decode_rust_sleigh_pcode(
    binary: &LoadedBinary,
    name: &str,
    entry_address: u64,
    max_bytes: usize,
    instruction_limit: usize,
    continue_past_indirect_branch: bool,
    retry_on_decode_error: bool,
    cached_decoded: Option<std::sync::Arc<fission_sleigh::runtime::DecodedPcodeFunction>>,
) -> Result<
    (
        PcodeFunction,
        DecodeDiag,
        std::collections::HashMap<u32, String>,
    ),
    DecodeFailure,
> {
    decode_rust_sleigh_pcode_with_userops_flag(
        binary,
        name,
        entry_address,
        max_bytes,
        instruction_limit,
        continue_past_indirect_branch,
        retry_on_decode_error,
        cached_decoded,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_rust_sleigh_pcode_without_userops(
    binary: &LoadedBinary,
    name: &str,
    entry_address: u64,
    max_bytes: usize,
    instruction_limit: usize,
    continue_past_indirect_branch: bool,
    retry_on_decode_error: bool,
    cached_decoded: Option<std::sync::Arc<fission_sleigh::runtime::DecodedPcodeFunction>>,
) -> Result<(PcodeFunction, DecodeDiag), DecodeFailure> {
    let (pcode, diag, _) = decode_rust_sleigh_pcode_with_userops_flag(
        binary,
        name,
        entry_address,
        max_bytes,
        instruction_limit,
        continue_past_indirect_branch,
        retry_on_decode_error,
        cached_decoded,
        false,
    )?;
    Ok((pcode, diag))
}

#[allow(clippy::too_many_arguments)]
fn decode_rust_sleigh_pcode_with_userops_flag(
    binary: &LoadedBinary,
    name: &str,
    entry_address: u64,
    max_bytes: usize,
    instruction_limit: usize,
    continue_past_indirect_branch: bool,
    retry_on_decode_error: bool,
    cached_decoded: Option<std::sync::Arc<fission_sleigh::runtime::DecodedPcodeFunction>>,
    collect_userops: bool,
) -> Result<
    (
        PcodeFunction,
        DecodeDiag,
        std::collections::HashMap<u32, String>,
    ),
    DecodeFailure,
> {
    check_decode_cancellation(0)?;
    let load_spec = binary.load_spec().ok_or_else(|| DecodeFailure {
        message: format!(
            "rust_sleigh: missing Ghidra load spec for '{}'",
            binary.path
        ),
        diag: DecodeDiag {
            attempts: 0,
            stop_reason: "missing_load_spec".into(),
            template_source_counts: Default::default(),
            single_pass_instructions: None,
            lift_end: None,
            incomplete: None,
            runs_past_window: false,
        },
    })?;

    // Load only the primary frontend up front; sibling candidate frontends
    // (each ~39 MB on AArch64) are loaded lazily only if the primary lift fails.
    let primary_lifter =
        RuntimeSleighFrontend::new_for_load_spec(load_spec).map_err(|e| DecodeFailure {
            message: format!("rust_sleigh: {e:#}"),
            diag: DecodeDiag {
                attempts: 0,
                stop_reason: "lifter_init_failed".into(),
                template_source_counts: Default::default(),
                single_pass_instructions: None,
                lift_end: None,
                incomplete: None,
                runs_past_window: false,
            },
        })?;
    let lifter = &primary_lifter;
    let build_userops = || {
        if !collect_userops {
            return std::collections::HashMap::new();
        }
        lifter
            .compiled_frontend()
            .map(|c| {
                c.userops
                    .iter()
                    .map(|(&k, v)| (k, v.clone()))
                    .collect::<std::collections::HashMap<u32, String>>()
            })
            .unwrap_or_default()
    };
    let address_state = lifter.normalize_low_bit_code_address(entry_address);
    let decode_entry_address = address_state.address;
    // A Thumb-only image (Cortex-M/ARMv7-M) is a *fact*, not a guess: it has
    // no ARM-mode execution at all, so every address in it decodes as Thumb
    // whatever its bit 0 says. `decode_context_for_address` is the one
    // primitive that owns that -- `raw-pcode`, `disasm`, `similar` and
    // function discovery all consult it, and this path did not, so it alone
    // fell through to the per-address heuristic below and lifted ARM over
    // Thumb bytes on exactly the functions the heuristic has no pattern for
    // (crazyflie `cf2.elf`'s leaf `invSqrt` opens `sub sp,#0x18`, no `push`,
    // and read as `stc p0,cr11,[sp,#536]`). The heuristic still owns genuine
    // interworking images, where this returns `None`.
    let initial_context_override = decode_context_for_address(
        binary,
        lifter,
        entry_address,
        address_state.context_override,
    );
    // The mode a fact pins this address to, which no guess or retry below may
    // change. `Some(false)` -- an aligned address in an image with no Thumb
    // evidence -- is the case that matters: a failed ARM lift used to be
    // "rescued" by a sibling language whose default mode is Thumb, or by
    // forcing Thumb, and printed a clean Thumb decode of code that does not
    // exist while `disasm` showed the real ARM function.
    let decided_mode = decided_low_bit_mode(
        binary,
        lifter,
        entry_address,
        address_state.context_override,
    );
    let window_end = decode_entry_address.saturating_add(max_bytes as u64);
    let bytes = binary
        .view_bytes(decode_entry_address, max_bytes)
        .ok_or_else(|| DecodeFailure {
            message: format!(
                "rust_sleigh: unable to read bytes at 0x{decode_entry_address:x} for {name}"
            ),
            diag: DecodeDiag {
                attempts: 0,
                stop_reason: "view_bytes_unavailable".into(),
                template_source_counts: Default::default(),
                single_pass_instructions: None,
                lift_end: None,
                incomplete: None,
                runs_past_window: false,
            },
        })?;

    let lift_contract = if continue_past_indirect_branch {
        DecodeContract::decomp_function(instruction_limit)
    } else {
        DecodeContract::strict_function(instruction_limit)
    };
    let memory_context = decode_memory_context(binary, decode_entry_address, max_bytes);
    // A cache hit is only offered by the caller when its own contract kind
    // matches (`decomp_function`, i.e. `continue_past_indirect_branch`) --
    // see `FactStore::get_cached_decoded_function`'s doc comment for why
    // that's required, not just a budget check. Skips the (expensive) lift
    // call entirely; everything downstream reads the same `DecodedPcodeFunction`
    // shape either way.
    // A cached decode is reused only when there is nothing left to resolve in
    // it. The fact store fills the cache under the same contract, so its
    // decodes stop at the same computed jumps -- taking one unconditionally
    // handed the decompiler a function that had already given
    // up on every `switch`, and the fixed point below never got to run.
    // Kept even when the bypass below rejects it: bypassing means "there is
    // something left to resolve here", not "this decode is unusable". If the
    // fresh lift then fails outright, the cached decode is still a real decode
    // of the function -- 14 functions lost their decompilation on a corpus
    // sweep because the bypass threw it away and nothing caught the fall.
    let cached_fallback = cached_decoded.clone();
    let cached_decoded = cached_decoded.filter(|cached| {
        !continue_past_indirect_branch
            || fission_sleigh::runtime::resolve_indirect_branch_targets(
                &cached.function,
                decode_entry_address,
                bytes,
                &memory_context,
                binary.is_little_endian(),
            )
            .is_empty()
    });
    if let Some(cached) = cached_decoded.filter(|_| continue_past_indirect_branch) {
        let template_source_counts = cached.template_source_counts.clone();
        return Ok((
            cached.function.clone(),
            DecodeDiag {
                attempts: 0,
                stop_reason: "success_cached_decode".into(),
                template_source_counts,
                single_pass_instructions: None,
                lift_end: Some(LiftEnd::of(&cached, &Default::default(), window_end)),
                incomplete: limit_record(&cached),
                runs_past_window: runs_past_window(
                    binary,
                    &cached,
                    decode_entry_address,
                    bytes.len(),
                    &memory_context,
                ),
            },
            build_userops(),
        ));
    }
    // Thumb-only targets (Cortex-M/ARMv7-M) can NEVER execute ARM-mode
    // instructions, but a bare even address (as benchmark eval kits and
    // other external callers report, having normalized away the ABI's
    // Thumb-bit marker -- see `low_bit_code_mode_override`'s doc comment)
    // is indistinguishable from a genuine ARM-mode target at this point.
    // The retry cascade below only reaches the Thumb-forced fallback
    // *after* the default-mode attempt visibly fails -- but misreading
    // Thumb bytes as ARM rarely fails outright (ARM's 32-bit encoding
    // space is dense enough that almost any bit pattern decodes to
    // *something*), it just silently produces wrong code (e.g. a
    // plausible-looking `b <address>` whose target is actually garbage).
    // Resolve the ambiguity per-*address*, not per-binary: a whole-binary
    // "odd entry point" signal misses genuinely-Thumb functions living in a
    // binary whose entry point happens to be even (observed on crazyflie's
    // cf2.elf). `should_prefer_thumb_decode` mirrors angr/archinfo's
    // no-cross-reference-needed heuristic (4-byte-alignment fact, then
    // known Thumb prologue byte patterns, then the entry-point parity as a
    // last-resort weak prior) -- see its doc comment for why this fits
    // Fission's single-address decode model better than Ghidra's
    // full-binary constant-propagation approach.
    let base_memory_context = memory_context.clone();
    let mut memory_context = memory_context;
    let thumb_preferred = super::arm_thumb_heuristic::should_prefer_thumb_decode(
        decode_entry_address,
        bytes,
        binary.entry_point,
        &binary.hash,
    );
    let mut active_context_override = initial_context_override;
    let mut first_lift_stop_reason = "success_first_lift";
    let mut initial_override_lifted = None;
    if thumb_preferred
        && initial_context_override.is_none()
        && decided_mode.is_none()
        && let Some(forced_override) = lifter.low_bit_code_mode_override()
        && let Ok(thumb_first) = lifter.lift_raw_pcode_function_with_context_and_memory_context(
            bytes,
            decode_entry_address,
            lift_contract,
            &memory_context,
            Some(forced_override),
        )
    {
        active_context_override = Some(forced_override);
        first_lift_stop_reason = "success_thumb_preferred_entry_hint";
        initial_override_lifted = Some(thumb_first);
    }

    let callee_saved_ranges = callee_saved_ranges_for_load_spec(load_spec);
    let (result, last_good, discovered_edges, skipped) = run_indirect_branch_fixpoint(
        lifter,
        binary.is_little_endian(),
        bytes,
        decode_entry_address,
        lift_contract,
        continue_past_indirect_branch,
        active_context_override,
        &mut memory_context,
        initial_override_lifted,
        &callee_saved_ranges,
    );
    check_decode_cancellation(1)?;

    match result {
        Ok(mut lifted) => {
            let incomplete = skipped
                .map(|failure| dropped_dispatch_record(&failure))
                .or_else(|| limit_record(&lifted));
            let template_source_counts = lifted.template_source_counts.clone();
            let single_pass_instructions = discovered_edges
                .is_empty()
                .then_some(lifted.instructions.len());
            try_record_direct_call_targets(
                &binary.hash,
                active_context_override.is_some(),
                &lifted.instructions,
                1,
            )?;
            let runs_past_window = runs_past_window(
                binary,
                &lifted,
                decode_entry_address,
                bytes.len(),
                &memory_context,
            );
            let fallthrough_targets = fallthrough_into_function_targets(
                binary,
                &lifted,
                decode_entry_address,
                bytes.len(),
                &memory_context,
            );
            let incomplete = incomplete.or_else(|| {
                fallthrough_targets
                    .first()
                    .copied()
                    .map(IncompleteLift::fallthrough_into_function)
            });
            let lift_end = Some(LiftEnd::of(&lifted, &discovered_edges, window_end));
            append_fallthrough_tail_branches(binary, &mut lifted, &fallthrough_targets);
            Ok((
                lifted.function,
                DecodeDiag {
                    attempts: 1,
                    stop_reason: first_lift_stop_reason.into(),
                    template_source_counts,
                    single_pass_instructions,
                    lift_end,
                    incomplete,
                    runs_past_window,
                },
                build_userops(),
            ))
        }
        Err(first_err) => {
            let mut truncated_retry_failed = false;
            // Lift only the bytes below a failing instruction.
            let lift_below = |len: usize| {
                lifter.lift_raw_pcode_function_with_context_and_memory_context(
                    &bytes[..len],
                    decode_entry_address,
                    lift_contract,
                    &memory_context,
                    active_context_override,
                )
            };
            let cut_result = |mut retry: DecodedPcodeFunction,
                              failure: &LiftFailure,
                              len: usize|
             -> Result<_, DecodeFailure> {
                if !discovered_edges.is_empty() {
                    fission_sleigh::runtime::attach_inferred_indirect_edges(
                        &mut retry.function,
                        &discovered_edges,
                    );
                }
                try_record_direct_call_targets(
                    &binary.hash,
                    active_context_override.is_some(),
                    &retry.instructions,
                    2,
                )?;
                let missing = format!(
                    "only the code below 0x{:x} is lifted",
                    decode_entry_address.saturating_add(len as u64)
                );
                let template_source_counts = retry.template_source_counts.clone();
                Ok((
                    retry.function,
                    DecodeDiag {
                        attempts: 2,
                        stop_reason: "success_after_truncated_retry".into(),
                        template_source_counts,
                        single_pass_instructions: None,
                        lift_end: None,
                        incomplete: Some(IncompleteLift::recovered(failure, &missing)),
                        runs_past_window: false,
                    },
                    build_userops(),
                ))
            };
            // The shorter window can meet an earlier failure the worklist had
            // not reached yet. Where to cut again if nothing else answers.
            let mut recut: Option<(usize, LiftFailure)> = None;
            if retry_on_decode_error {
                // An `unimpl` instruction decoded correctly and has no
                // p-code; another language or mode could only misread it.
                let decoded_but_unimplemented = first_err.unimplemented.is_some();
                if last_good.is_none()
                    && !decoded_but_unimplemented
                    && let Ok(sibling_lifters) =
                        RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(load_spec)
                {
                    for variant_lifter in sibling_lifters.iter().skip(1) {
                        check_decode_cancellation(1)?;
                        let variant_address_state =
                            variant_lifter.normalize_low_bit_code_address(entry_address);
                        let variant_decode_entry_address = variant_address_state.address;
                        let Some(variant_bytes) =
                            binary.view_bytes(variant_decode_entry_address, max_bytes)
                        else {
                            continue;
                        };
                        let variant_memory_context =
                            decode_memory_context(binary, variant_decode_entry_address, max_bytes);
                        // A sibling may default to the other mode (`v8T`,
                        // the Thumb-only `v8-m`): pin the decided one, so the
                        // retry changes the language and not the mode.
                        let variant_context =
                            variant_address_state.context_override.or_else(|| {
                                decided_mode
                                    .and_then(|low_bit| variant_lifter.isa_mode_override(low_bit))
                            });
                        if let Ok(mut retry) = variant_lifter
                            .lift_raw_pcode_function_with_context_and_memory_context(
                                variant_bytes,
                                variant_decode_entry_address,
                                lift_contract,
                                &variant_memory_context,
                                variant_context,
                            )
                        {
                            if !discovered_edges.is_empty() {
                                fission_sleigh::runtime::attach_inferred_indirect_edges(
                                    &mut retry.function,
                                    &discovered_edges,
                                );
                            }
                            let fallthrough_targets = fallthrough_into_function_targets(
                                binary,
                                &retry,
                                variant_decode_entry_address,
                                variant_bytes.len(),
                                &variant_memory_context,
                            );
                            let incomplete = limit_record(&retry).or_else(|| {
                                fallthrough_targets
                                    .first()
                                    .copied()
                                    .map(IncompleteLift::fallthrough_into_function)
                            });
                            let runs_past_window = runs_past_window(
                                binary,
                                &retry,
                                variant_decode_entry_address,
                                variant_bytes.len(),
                                &variant_memory_context,
                            );
                            let template_source_counts = retry.template_source_counts.clone();
                            let lift_end = Some(LiftEnd::of(
                                &retry,
                                &discovered_edges,
                                variant_decode_entry_address.saturating_add(max_bytes as u64),
                            ));
                            append_fallthrough_tail_branches(
                                binary,
                                &mut retry,
                                &fallthrough_targets,
                            );
                            return Ok((
                                retry.function,
                                DecodeDiag {
                                    attempts: 2,
                                    stop_reason: format!(
                                        "success_after_sibling_language_retry:{}",
                                        variant_lifter.entry().entry_id
                                    ),
                                    template_source_counts,
                                    single_pass_instructions: None,
                                    lift_end,
                                    incomplete,
                                    runs_past_window,
                                },
                                build_userops(),
                            ));
                        }
                    }

                    if continue_past_indirect_branch {
                        if let Ok(mut retry) = lifter
                            .lift_raw_pcode_function_with_context_and_memory_context(
                                bytes,
                                decode_entry_address,
                                DecodeContract::strict_function(instruction_limit),
                                &base_memory_context,
                                active_context_override,
                            )
                        {
                            if !discovered_edges.is_empty() {
                                fission_sleigh::runtime::attach_inferred_indirect_edges(
                                    &mut retry.function,
                                    &discovered_edges,
                                );
                            }
                            let template_source_counts = retry.template_source_counts.clone();
                            return Ok((
                                retry.function,
                                DecodeDiag {
                                    attempts: 2,
                                    stop_reason: "success_after_strict_indirect_retry".into(),
                                    template_source_counts,
                                    single_pass_instructions: None,
                                    lift_end: None,
                                    incomplete: Some(IncompleteLift::recovered(
                                        &first_err,
                                        "the code reached only through indirect branches is not \
                                         lifted",
                                    )),
                                    runs_past_window: false,
                                },
                                build_userops(),
                            ));
                        }
                    }
                }

                if let Some(len) =
                    prefix_before_failure(&first_err, decode_entry_address, bytes.len())
                {
                    check_decode_cancellation(1)?;
                    match lift_below(len) {
                        Ok(retry) => return cut_result(retry, &first_err, len),
                        Err(err) => {
                            truncated_retry_failed = true;
                            let failure =
                                LiftFailure::new(format!("{err:#}"), FunctionLiftError::of(&err));
                            recut = prefix_before_failure(&failure, decode_entry_address, len)
                                .map(|len| (len, failure));
                        }
                    }
                }

                if let Some(mut fallback) = last_good {
                    try_record_direct_call_targets(
                        &binary.hash,
                        active_context_override.is_some(),
                        &fallback.instructions,
                        2,
                    )?;
                    if !discovered_edges.is_empty() {
                        fission_sleigh::runtime::attach_inferred_indirect_edges(
                            &mut fallback.function,
                            &discovered_edges,
                        );
                    }
                    let template_source_counts = fallback.template_source_counts.clone();
                    return Ok((
                        fallback.function,
                        DecodeDiag {
                            attempts: 2,
                            stop_reason: "success_from_decode_fixpoint_fallback".into(),
                            template_source_counts,
                            single_pass_instructions: None,
                            lift_end: None,
                            incomplete: Some(IncompleteLift::recovered(
                                &first_err,
                                "some code reached only through indirect branches is not \
                                 lifted",
                            )),
                            runs_past_window: false,
                        },
                        build_userops(),
                    ));
                }

                // `entry_address` was even, so `normalize_low_bit_code_address`
                // trusted its bit 0 and assumed the CPU's default (non-Thumb)
                // code mode -- correct for a real ARM/Thumb-interworking
                // function pointer, but wrong for a Thumb-only target
                // (Cortex-M/ARMv7-M) given a bare address with the ABI's
                // Thumb marker already normalized away (e.g. by an external
                // caller reporting addresses in stripped form). Only try this
                // once every other retry has failed, and only when we didn't
                // already decode in forced low-bit-code mode.
                if active_context_override.is_none()
                    && decided_mode.is_none()
                    && !decoded_but_unimplemented
                    && let Some(forced_override) = lifter.low_bit_code_mode_override()
                {
                    let mut forced_memory_context = base_memory_context.clone();
                    let (forced_result, forced_last_good, forced_edges, forced_skipped) =
                        run_indirect_branch_fixpoint(
                            lifter,
                            binary.is_little_endian(),
                            bytes,
                            decode_entry_address,
                            lift_contract,
                            continue_past_indirect_branch,
                            Some(forced_override),
                            &mut forced_memory_context,
                            None,
                            &callee_saved_ranges,
                        );
                    let forced = match forced_result {
                        Ok(retry) => {
                            let incomplete = forced_skipped
                                .map(|failure| dropped_dispatch_record(&failure))
                                .or_else(|| limit_record(&retry));
                            Some((retry, incomplete))
                        }
                        Err(failure) => forced_last_good.map(|retry| {
                            let incomplete = IncompleteLift::recovered(
                                &failure,
                                "only part of the function is lifted",
                            );
                            (retry, Some(incomplete))
                        }),
                    };
                    if let Some((mut retry, incomplete)) = forced {
                        try_record_direct_call_targets(&binary.hash, true, &retry.instructions, 2)?;
                        let runs_past_window = runs_past_window(
                            binary,
                            &retry,
                            decode_entry_address,
                            bytes.len(),
                            &forced_memory_context,
                        );
                        let fallthrough_targets = fallthrough_into_function_targets(
                            binary,
                            &retry,
                            decode_entry_address,
                            bytes.len(),
                            &forced_memory_context,
                        );
                        let incomplete = incomplete.or_else(|| {
                            fallthrough_targets
                                .first()
                                .copied()
                                .map(IncompleteLift::fallthrough_into_function)
                        });
                        let template_source_counts = retry.template_source_counts.clone();
                        let lift_end = Some(LiftEnd::of(&retry, &forced_edges, window_end));
                        append_fallthrough_tail_branches(binary, &mut retry, &fallthrough_targets);
                        return Ok((
                            retry.function,
                            DecodeDiag {
                                attempts: 2,
                                stop_reason: "success_after_forced_low_bit_code_mode_retry".into(),
                                template_source_counts,
                                single_pass_instructions: None,
                                lift_end,
                                incomplete,
                                runs_past_window,
                            },
                            build_userops(),
                        ));
                    }
                }
            } else if let Some(mut fallback) = last_good {
                try_record_direct_call_targets(
                    &binary.hash,
                    active_context_override.is_some(),
                    &fallback.instructions,
                    2,
                )?;
                if !discovered_edges.is_empty() {
                    fission_sleigh::runtime::attach_inferred_indirect_edges(
                        &mut fallback.function,
                        &discovered_edges,
                    );
                }
                let template_source_counts = fallback.template_source_counts.clone();
                return Ok((
                    fallback.function,
                    DecodeDiag {
                        attempts: 2,
                        stop_reason: "success_from_decode_fixpoint_fallback".into(),
                        template_source_counts,
                        single_pass_instructions: None,
                        lift_end: None,
                        incomplete: Some(IncompleteLift::recovered(
                            &first_err,
                            "some code reached only through indirect branches is not \
                                 lifted",
                        )),
                        runs_past_window: false,
                    },
                    build_userops(),
                ));
            }
            // Every retry failed. If the decode fixed point had a round that
            // lifted before a later one failed, that round is a real decode of
            // this function; returning it beats returning an error, and it is
            // exactly the function this call would have produced had the loop
            // stopped one round earlier.
            if let Some(mut fallback) = cached_fallback.map(|cached| (*cached).clone()) {
                if !discovered_edges.is_empty() {
                    fission_sleigh::runtime::attach_inferred_indirect_edges(
                        &mut fallback.function,
                        &discovered_edges,
                    );
                }
                let template_source_counts = fallback.template_source_counts.clone();
                return Ok((
                    fallback.function,
                    DecodeDiag {
                        attempts: 2,
                        stop_reason: "success_from_decode_fixpoint_fallback".into(),
                        template_source_counts,
                        single_pass_instructions: None,
                        lift_end: None,
                        incomplete: Some(IncompleteLift::recovered(
                            &first_err,
                            "the result is an earlier, partial lift",
                        )),
                        runs_past_window: false,
                    },
                    build_userops(),
                ));
            }
            // Nothing else answers: cut again at each earlier failure rather
            // than fail a function whose head lifts.
            while let Some((len, failure)) = recut.take() {
                check_decode_cancellation(1)?;
                match lift_below(len) {
                    Ok(retry) => return cut_result(retry, &failure, len),
                    Err(err) => {
                        let failure =
                            LiftFailure::new(format!("{err:#}"), FunctionLiftError::of(&err));
                        recut = prefix_before_failure(&failure, decode_entry_address, len)
                            .map(|len| (len, failure));
                    }
                }
            }
            Err(DecodeFailure {
                message: format!(
                    "rust_sleigh: function lift failed for {name} at 0x{entry_address:x}: {}",
                    first_err.message
                ),
                diag: DecodeDiag {
                    attempts: if truncated_retry_failed { 2 } else { 1 },
                    stop_reason: if truncated_retry_failed {
                        "lift_failed_after_truncated_retry"
                    } else {
                        "lift_failed"
                    }
                    .into(),
                    template_source_counts: Default::default(),
                    single_pass_instructions: None,
                    lift_end: None,
                    incomplete: None,
                    runs_past_window: false,
                },
            })
        }
    }
}

fn callee_saved_ranges_for_load_spec(
    load_spec: &fission_core::architecture::BinaryLoadSpec,
) -> Vec<(u64, u64, u32)> {
    let language_id = load_spec.pair.language_id.as_str();
    let compiler_spec_id = load_spec.pair.compiler_spec_id.as_str();
    let Some(model) = fission_pcode::midend::cspec::register_model_for_language(language_id) else {
        return Vec::new();
    };
    let reg_map = model.to_sla_register_map();
    let languages_root = fission_sleigh::compiler::sleigh_languages_root();
    let Some(resolved) = fission_pcode::midend::cspec::loader::load_cspec_for_pair(
        &languages_root,
        language_id,
        compiler_spec_id,
        &reg_map,
    ) else {
        return Vec::new();
    };
    let Some(proto) = resolved.default_proto else {
        return Vec::new();
    };
    let mut ranges = Vec::new();
    for offset in proto.unaffected_offsets {
        let size = reg_map
            .iter()
            .filter(|&(_, &(off, _))| off == offset)
            .map(|(_, &(_, sz))| sz)
            .max()
            .unwrap_or(8);
        ranges.push((
            fission_pcode::space::RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size,
        ));
        ranges.push((
            fission_pcode::space::RUST_SLEIGH_ALT_REGISTER_SPACE_ID,
            offset,
            size,
        ));
    }
    ranges
}

#[allow(clippy::too_many_arguments)]
fn run_indirect_branch_fixpoint(
    lifter: &RuntimeSleighFrontend,
    little_endian: bool,
    bytes: &[u8],
    decode_entry_address: u64,
    lift_contract: DecodeContract,
    continue_past_indirect_branch: bool,
    context_override: Option<fission_sleigh::runtime::PackedContextOverride>,
    memory_context: &mut DecodeMemoryContext,
    initial_override_lifted: Option<fission_sleigh::runtime::DecodedPcodeFunction>,
    callee_saved_ranges: &[(u64, u64, u32)],
) -> (
    Result<DecodedPcodeFunction, LiftFailure>,
    Option<fission_sleigh::runtime::DecodedPcodeFunction>,
    std::collections::BTreeMap<u64, Vec<u64>>,
    // The failure of a round that the final lift went around by dropping the
    // dispatch it came from: that dispatch's cases are not in the result.
    Option<LiftFailure>,
) {
    // ── Decode/analyse fixed point ────────────────────────────────────────
    // Recursive descent cannot enumerate the successors of a computed jump, so
    // a `switch` dispatch leaves every case unreachable and the function is
    // decoded only as far as its dispatcher. `bzip2`'s `BZ2_decompress`
    // reached 232 of ~6,000 instructions that way and rendered as
    // straight-line C; the same shape accounts for a third of our whole
    // distance to `kuna` on a benchmark corpus sweep, across 769 functions.
    //
    // Only an analysis over *decoded* code can name those successors, and that
    // analysis needs the decode that needs its answer. So run them alternately:
    // lift what is reachable, resolve the indirect branches in the result, feed
    // the new targets back as decode entries, and lift again until nothing new
    // appears. `additional_decode_entries` already seeds both the decode
    // worklist and the reachability pass, which is what makes the feedback a
    // few lines rather than a new pipeline.
    let mut last_good: Option<fission_sleigh::runtime::DecodedPcodeFunction> = None;
    let mut discovered_edges: std::collections::BTreeMap<u64, Vec<u64>> = Default::default();
    // Dispatches whose table was read with facts from outside the dispatch
    // block (`ResolvedDispatch::depends_on_cfg`). Those facts were computed on
    // a CFG still missing every edge the loop had not found yet -- a case body
    // that rewrites the hoisted table register and loops back is invisible
    // until its own dispatch is wired -- so each is checked again below on
    // the complete CFG, and dropped if the answer does not hold there.
    let mut cfg_dependent: std::collections::BTreeSet<u64> = Default::default();
    // Decode entries this loop added, so a dropped dispatch can take back the
    // ones only it claimed.
    let mut added_entries: std::collections::BTreeSet<u64> = Default::default();
    let mut result = match initial_override_lifted {
        Some(lifted) => Ok(lifted),
        None => lifter
            .lift_raw_pcode_function_with_context_and_memory_context(
                bytes,
                decode_entry_address,
                lift_contract,
                memory_context,
                context_override,
            )
            .map_err(|err| LiftFailure::new(format!("{err:#}"), FunctionLiftError::of(&err))),
    };
    if continue_past_indirect_branch {
        last_good = result.as_ref().ok().cloned();
        // Each round can only add entries, and a round that adds none stops
        // the loop, so this bound is a guard against a pathological input
        // rather than the usual exit: a `switch` inside a `switch` converges
        // in three.
        const MAX_DECODE_ROUNDS: usize = 8;
        for _ in 0..MAX_DECODE_ROUNDS {
            if fission_core::cancellation::is_current_cancelled() {
                break;
            }
            let Ok(lifted) = result.as_ref() else {
                break;
            };
            let discovered =
                fission_sleigh::runtime::resolve_indirect_branch_dispatches_with_callee_saved(
                    &lifted.function,
                    decode_entry_address,
                    bytes,
                    memory_context,
                    little_endian,
                    callee_saved_ranges,
                );
            cfg_dependent.extend(
                discovered
                    .iter()
                    .filter(|(_, dispatch)| dispatch.depends_on_cfg)
                    .map(|(source, _)| *source),
            );
            let discovered: std::collections::BTreeMap<u64, Vec<u64>> = discovered
                .into_iter()
                .map(|(source, dispatch)| (source, dispatch.targets))
                .collect();
            if fission_core::cancellation::is_current_cancelled() {
                break;
            }
            if std::env::var_os("FISSION_JT_TRACE").is_some() {
                eprintln!(
                    "[JT] entry=0x{decode_entry_address:x} round_blocks={} dispatches={} targets={}",
                    lifted.function.blocks.len(),
                    discovered.len(),
                    discovered.values().map(Vec::len).sum::<usize>()
                );
            }
            let fresh: Vec<u64> = discovered
                .values()
                .flatten()
                .copied()
                .filter(|target| !memory_context.additional_decode_entries.contains(target))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            for (source, targets) in discovered {
                discovered_edges.entry(source).or_default().extend(targets);
            }
            if fresh.is_empty() {
                break;
            }
            added_entries.extend(fresh.iter().copied());
            memory_context.additional_decode_entries.extend(fresh);
            let next = lifter
                .lift_raw_pcode_function_with_context_and_memory_context(
                    bytes,
                    decode_entry_address,
                    lift_contract,
                    memory_context,
                    context_override,
                )
                .map_err(|err| LiftFailure::new(format!("{err:#}"), FunctionLiftError::of(&err)));
            if let Ok(better) = &next {
                last_good = Some(better.clone());
            }
            result = next;
        }
    }
    let mut skipped = None;
    let mut dropped = std::collections::BTreeSet::new();
    if !cfg_dependent.is_empty() {
        dropped = fission_sleigh::runtime::confirm_cfg_dependent_dispatches_with_callee_saved(
            result.as_ref().ok().map(|lifted| &lifted.function),
            &mut discovered_edges,
            &cfg_dependent,
            decode_entry_address,
            bytes,
            memory_context,
            little_endian,
            callee_saved_ranges,
        );
    }
    if !dropped.is_empty() {
        if std::env::var_os("FISSION_JT_TRACE").is_some() {
            for source in &dropped {
                eprintln!(
                    "[JT] entry=0x{decode_entry_address:x} dropped unconfirmed dispatch 0x{source:x}"
                );
            }
        }
        // A dropped table's targets are decode entries the CFG builder wires
        // every `BranchInd` to. Take back the ones no confirmed dispatch
        // claims and decode again, so the function is what it would have been
        // had the table never been read.
        let claimed: std::collections::BTreeSet<u64> =
            discovered_edges.values().flatten().copied().collect();
        let before = memory_context.additional_decode_entries.len();
        memory_context
            .additional_decode_entries
            .retain(|target| claimed.contains(target) || !added_entries.contains(target));
        if memory_context.additional_decode_entries.len() != before {
            let next = lifter
                .lift_raw_pcode_function_with_context_and_memory_context(
                    bytes,
                    decode_entry_address,
                    lift_contract,
                    memory_context,
                    context_override,
                )
                .map_err(|err| LiftFailure::new(format!("{err:#}"), FunctionLiftError::of(&err)));
            if let Ok(better) = &next {
                last_good = Some(better.clone());
                skipped = result.err();
            }
            result = next;
        }
    }
    if !discovered_edges.is_empty() || !dropped.is_empty() {
        if let Ok(lifted) = &mut result {
            fission_sleigh::runtime::attach_inferred_indirect_edges(
                &mut lifted.function,
                &discovered_edges,
            );
            fission_sleigh::runtime::detach_indirect_edges(&mut lifted.function, &dropped);
        }
        if let Some(good) = &mut last_good {
            fission_sleigh::runtime::attach_inferred_indirect_edges(
                &mut good.function,
                &discovered_edges,
            );
            fission_sleigh::runtime::detach_indirect_edges(&mut good.function, &dropped);
        }
    }
    (result, last_good, discovered_edges, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::LoadedBinary;
    use fission_pcode::PcodeOpcode;
    use std::path::Path;

    /// `fixtures/arm_switch.c`, whose header has the build lines. These two
    /// tests read a `benchmark/binary/...` tree that no checkout has, and
    /// returned without decoding anything.
    fn arm_switch_fixture(name: &str) -> LoadedBinary {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(name);
        LoadedBinary::from_file(&path)
            .unwrap_or_else(|e| panic!("load committed fixture {}: {e}", path.display()))
    }

    /// Callee decodes leave the userop names out, so the decompiler's
    /// supervisor-call check reads them from here: they must be the
    /// language's real table, not an empty one.
    #[test]
    fn language_userops_name_the_supervisor_call_and_the_lock_prefix() {
        let binary = arm_switch_fixture("static_program_stripped.elf");
        let userops = language_userops(&binary);
        let names: std::collections::BTreeSet<&str> =
            userops.values().map(String::as_str).collect();
        assert!(names.contains("syscall"), "{names:?}");
        assert!(names.contains("LOCK"), "{names:?}");
        assert!(
            std::sync::Arc::ptr_eq(&userops, &language_userops(&binary)),
            "cached per binary"
        );
    }

    /// The inline table words at 0x100024..0x100034 follow `ldr pc, [...]`.
    const INLINE_TABLE: std::ops::Range<u64> = 0x100024..0x100034;
    /// What those four words point at once their R_ARM_ABS32s are applied.
    const CASES: [u64; 4] = [0x100034, 0x100044, 0x100054, 0x100060];

    #[test]
    fn decomp_lift_does_not_fallthrough_into_jump_table_data() {
        let binary = arm_switch_fixture("armv4_be_switch.o");
        let (pcode, diag, _userops) = decode_rust_sleigh_pcode(
            &binary,
            "test_switch",
            0x100000,
            0x74,
            512,
            true,
            true,
            None,
        )
        .expect("indirect branch should not fall through into inline jump-table data");

        assert_eq!(diag.attempts, 1);
        assert_eq!(diag.stop_reason, "success_first_lift");
        assert!(!pcode.blocks.is_empty());
        assert!(
            !pcode
                .blocks
                .iter()
                .any(|block| INLINE_TABLE.contains(&block.start_address)),
            "{:?}",
            pcode
                .blocks
                .iter()
                .map(|block| block.start_address)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn conditional_return_keeps_fallthrough_without_decoding_jump_table_data() {
        let binary = arm_switch_fixture("armv5_be_switch.o");
        let (pcode, diag, _userops) = decode_rust_sleigh_pcode(
            &binary,
            "test_switch",
            0x100000,
            0x74,
            512,
            true,
            true,
            None,
        )
        .expect("conditional bx return should not end the function early");

        assert_eq!(diag.attempts, 1);
        // Both `bxmi lr` and `bxhi lr` fall through to the next range check.
        for fallthrough in [0x10000c, 0x100018] {
            assert!(
                pcode
                    .blocks
                    .iter()
                    .any(|block| block.start_address == fallthrough),
                "missing the fall-through block 0x{fallthrough:x} after a conditional return"
            );
        }
        for expected_case in CASES {
            assert!(
                pcode
                    .blocks
                    .iter()
                    .any(|block| block.start_address == expected_case),
                "missing decoded switch case 0x{expected_case:x}: {:?}",
                pcode
                    .blocks
                    .iter()
                    .map(|block| block.start_address)
                    .collect::<Vec<_>>()
            );
        }
        let successor_starts = branchind_successors(&pcode);
        assert!(
            !successor_starts.is_empty()
                && successor_starts.iter().all(|start| CASES.contains(start)),
            "the indirect branch's successors must be table targets: {successor_starts:?}"
        );
        assert!(
            !pcode
                .blocks
                .iter()
                .any(|block| INLINE_TABLE.contains(&block.start_address)),
            "{:?}",
            pcode
                .blocks
                .iter()
                .map(|block| block.start_address)
                .collect::<Vec<_>>()
        );
    }

    /// `fixtures/hoisted_switch.c`'s `route` at -O2: a 16-case switch in a
    /// loop, whose jump table's address the compiler loads once before the
    /// loop. The dispatch block reads it from a register, so nothing in the
    /// block alone names the table; the targets come from the constant the
    /// register holds on every path into the block.
    fn hoisted_switch_successors(
        fixture: &str,
        entry: u64,
        size: usize,
    ) -> std::collections::BTreeSet<u64> {
        let binary = arm_switch_fixture(fixture);
        let (pcode, _diag, _userops) =
            decode_rust_sleigh_pcode(&binary, "route", entry, size, 4096, true, true, None)
                .expect("route decodes");
        branchind_successors(&pcode)
    }

    /// x86-64 PIC: `lea r, [rip+TABLE]` before the loop; `movsxd rax,
    /// [r + i*4]; add rax, r; jmp rax` inside it.
    #[test]
    fn a_relative_table_hoisted_out_of_the_loop_wires_every_case() {
        let expected: std::collections::BTreeSet<u64> = [
            0x2011c2, 0x2011f2, 0x2011df, 0x2011e8, 0x2011ce, 0x2011f6, 0x201202, 0x2011ed,
            0x20121b, 0x2011da, 0x201209, 0x2011c7, 0x2011d5, 0x2011fb, 0x201184, 0x2011e3,
        ]
        .into_iter()
        .collect();
        assert_eq!(
            hoisted_switch_successors("hoisted_switch_x86_64.elf", 0x201160, 0xe0),
            expected
        );
    }

    /// AArch64: the table address is hoisted too, and its entries are bytes
    /// -- `ldrb w, [xT, i]; add x, BASE, w, lsl #2; br x` -- so only the
    /// guard's `cmp; b.hi` says how many there are.
    #[test]
    fn a_byte_table_hoisted_out_of_the_loop_wires_every_case() {
        let expected: std::collections::BTreeSet<u64> = [
            0x210194, 0x2101dc, 0x2101bc, 0x2101cc, 0x2101a4, 0x2101e4, 0x2101f8, 0x2101d4,
            0x210208, 0x2101b4, 0x210200, 0x21019c, 0x2101ac, 0x2101ec, 0x21015c, 0x2101c4,
        ]
        .into_iter()
        .collect();
        assert_eq!(
            hoisted_switch_successors("hoisted_switch_aarch64.elf", 0x210130, 0xf4),
            expected
        );
    }

    /// The decompiled `route`: a switch whose every case reads the table
    /// entry the source gave it. `default` takes `s[i] - 'a' == 0`, the one
    /// index the guard admits that shares the default's body (`acc += 0x11`).
    fn hoisted_switch_code(fixture: &str, entry: u64) -> String {
        let binary = arm_switch_fixture(fixture);
        let config = crate::pipeline::rust_sleigh::RustSleighDecompileConfig::cli_defaults();
        crate::pipeline::rust_sleigh::decompile_with_rust_sleigh(
            &binary, entry, "route", &config, None, None,
        )
        .expect("route decompiles")
        .code
    }

    fn assert_route_switch(code: &str) {
        assert!(!code.contains("__fission_branchind"), "{code}");
        assert!(
            !code.contains("(*)())"),
            "no table read left as a call: {code}"
        );
        // The switch is on the selector. A switch on the address read from
        // the table (0x200120) numbers its cases by position, whatever the
        // source's values were.
        assert!(!code.contains("2097440"), "the table is still read: {code}");
        for case in 1..=15 {
            assert!(
                code.contains(&format!("case {case}:")),
                "case {case} missing: {code}"
            );
        }
        // Two bodies the source pins to a value: `case 11: acc += 0x2000`,
        // `case 15: acc -= 0x33`.
        let body = |case: u32| {
            let at = code.find(&format!("case {case}:")).expect("case present");
            code[at..]
                .lines()
                .skip(1)
                .take(3)
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert!(body(11).contains("8192"), "case 11: {}", body(11));
        assert!(body(15).contains("51"), "case 15: {}", body(15));
    }

    #[test]
    fn a_hoisted_relative_table_decompiles_to_its_switch() {
        assert_route_switch(&hoisted_switch_code("hoisted_switch_x86_64.elf", 0x201160));
    }

    #[test]
    fn a_hoisted_byte_table_decompiles_to_its_switch() {
        assert_route_switch(&hoisted_switch_code("hoisted_switch_aarch64.elf", 0x210130));
    }

    /// `refuted_switch.s`: `route` at 0x201150, 0x69 bytes. The loop's
    /// dispatch (`jmp r9`) reads its table through rdx, set before the loop;
    /// case 0 repoints rdx before it loops back. The second dispatch (`jmp
    /// r11`) loads its own table.
    const REFUTED_ROUTE: u64 = 0x201150;
    const REFUTED_ROUTE_LEN: usize = 0x69;
    const REFUTED_DISPATCH: u64 = 0x201174;
    const REFUTED_CASES: [u64; 3] = [0x201179, 0x201182, 0x201187];
    const LOCAL_DISPATCH: u64 = 0x2011a1;
    const LOCAL_CASES: [u64; 3] = [0x2011a6, 0x2011ac, 0x2011b2];

    fn successors_of(pcode: &PcodeFunction, source: u64) -> std::collections::BTreeSet<u64> {
        let block = pcode
            .blocks
            .iter()
            .find(|block| {
                block
                    .ops
                    .iter()
                    .rev()
                    .find(|op| op.opcode == PcodeOpcode::BranchInd)
                    .is_some_and(|op| op.address == source)
            })
            .unwrap_or_else(|| panic!("no indirect branch at 0x{source:x}"));
        block
            .successors
            .iter()
            .filter_map(|succ| pcode.blocks.get(*succ as usize))
            .map(|block| block.start_address)
            .collect()
    }

    /// The decode loop reads the first table with rdx's entry constant while
    /// the cases are unwired; once case 0 is, rdx is two values at the
    /// dispatch and the table is refuted. The decoder takes back the case
    /// bodies only that table claimed, and the dispatch keeps no successor --
    /// not the second switch's cases, which the CFG builder hands every
    /// indirect branch whose own targets it does not know.
    #[test]
    fn a_refuted_table_leaves_neither_its_cases_nor_the_union_behind() {
        let binary = arm_switch_fixture("refuted_switch_x86_64.elf");
        let (pcode, _diag, _userops) = decode_rust_sleigh_pcode(
            &binary,
            "route",
            REFUTED_ROUTE,
            REFUTED_ROUTE_LEN,
            512,
            true,
            true,
            None,
        )
        .expect("route decodes");
        assert_eq!(
            successors_of(&pcode, LOCAL_DISPATCH),
            LOCAL_CASES.into_iter().collect(),
            "the second switch keeps its own cases"
        );
        assert!(
            successors_of(&pcode, REFUTED_DISPATCH).is_empty(),
            "a refuted dispatch keeps no successor: {:x?}",
            successors_of(&pcode, REFUTED_DISPATCH)
        );
        let starts: std::collections::BTreeSet<u64> = pcode
            .blocks
            .iter()
            .map(|block| block.start_address)
            .collect();
        for case in REFUTED_CASES {
            assert!(
                !starts.contains(&case),
                "case 0x{case:x} of the refuted table is still decoded"
            );
        }
    }

    /// The hoisted x86-64 `route` as decoded, plus an indirect branch at
    /// 0x201300 whose successors `wire` picks from the dispatch's own.
    fn hoisted_route_with_another_branch(wire: impl Fn(&[u32]) -> Vec<u32>) -> String {
        let binary = arm_switch_fixture("hoisted_switch_x86_64.elf");
        let (mut pcode, _diag, userops) =
            decode_rust_sleigh_pcode(&binary, "route", 0x201160, 0xe0, 4096, true, true, None)
                .expect("route decodes");
        let dispatch = pcode
            .blocks
            .iter()
            .find(|block| {
                block
                    .ops
                    .last()
                    .is_some_and(|op| op.opcode == PcodeOpcode::BranchInd)
            })
            .expect("route has its dispatch");
        let mut branch = dispatch.ops.last().cloned().expect("dispatch op");
        branch.address = 0x201300;
        let successors = wire(&dispatch.successors);
        let index = u32::try_from(pcode.blocks.len()).expect("block count");
        pcode.blocks.push(fission_pcode::PcodeBasicBlock {
            index,
            start_address: 0x201300,
            successors,
            ops: vec![branch],
        });
        let config = crate::pipeline::rust_sleigh::RustSleighDecompileConfig::cli_defaults();
        super::super::render_finish::finish_rust_sleigh_render(
            &binary,
            &fission_static::analysis::decomp::facts::FactStore::default(),
            0x201160,
            "route",
            &config,
            &pcode,
            userops,
            &mut Default::default(),
        )
        .expect("route renders")
        .code
    }

    /// The builder reads the hoisted table through the constant every path
    /// into the dispatch agrees on, and that is only every path when no other
    /// indirect branch hides some. One wired to the union of indirect targets
    /// (the dispatch's cases among them) is one the decoder never resolved, so
    /// the table is not read through the constant: the switch stays on the
    /// address loaded from the table (0x200120 is the table), its cases
    /// numbered by position.
    #[test]
    fn the_builder_reads_no_entry_constant_past_an_unresolved_branch() {
        let code = hoisted_route_with_another_branch(<[u32]>::to_vec);
        assert!(
            code.contains("2097440"),
            "the table was read through rdx's entry constant: {code}"
        );
    }

    /// The control: the same extra branch with successors of its own (as a
    /// resolved one has) leaves the switch standing.
    #[test]
    fn the_builder_reads_the_entry_constant_when_every_branch_is_resolved() {
        let code = hoisted_route_with_another_branch(|_| vec![0]);
        assert_route_switch(&code);
    }

    fn branchind_successors(pcode: &PcodeFunction) -> std::collections::BTreeSet<u64> {
        let branchind_block = pcode
            .blocks
            .iter()
            .find(|block| {
                block
                    .ops
                    .last()
                    .is_some_and(|op| op.opcode == PcodeOpcode::BranchInd)
            })
            .expect("decoded p-code should retain branch-indirect block");
        branchind_block
            .successors
            .iter()
            .filter_map(|succ_idx| pcode.blocks.get(*succ_idx as usize))
            .map(|block| block.start_address)
            .collect()
    }

    /// Every table entry is a successor of the indirect branch. Entry 0 here
    /// targets 0x100060, the join block the other cases branch to; dropping it
    /// left only the other three successors and made `decomp` lose the switch.
    #[test]
    fn the_jump_table_resolves_an_entry_that_targets_a_join_block() {
        let binary = arm_switch_fixture("armv5_be_switch.o");
        let (pcode, _diag, _userops) = decode_rust_sleigh_pcode(
            &binary,
            "test_switch",
            0x100000,
            0x74,
            512,
            true,
            true,
            None,
        )
        .expect("decode");
        assert_eq!(
            branchind_successors(&pcode),
            CASES.into_iter().collect::<std::collections::BTreeSet<_>>()
        );
    }
}

fn format_varnode_for_pcode(vn: &Varnode) -> String {
    if vn.is_constant {
        format!("const(0x{:x}:{})", vn.constant_val as u64, vn.size)
    } else {
        format!(
            "v(space={},off=0x{:x},size={})",
            vn.space_id, vn.offset, vn.size
        )
    }
}

pub(crate) fn render_pcode_text(name: &str, pcode: &PcodeFunction) -> String {
    let mut out = String::new();
    out.push_str(&format!("// rust_sleigh direct pcode output: {name}\n"));
    for block in &pcode.blocks {
        out.push_str(&format!(
            "block_{} @ 0x{:x}\n",
            block.index, block.start_address
        ));
        for op in &block.ops {
            let out_vn = op
                .output
                .as_ref()
                .map(format_varnode_for_pcode)
                .unwrap_or_else(|| "-".to_string());
            let in_vn = op
                .inputs
                .iter()
                .map(format_varnode_for_pcode)
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!(
                "  [{:04}] 0x{:x} {:?}  {} <- {}\n",
                op.seq_num, op.address, op.opcode, out_vn, in_vn
            ));
        }
    }
    out
}

#[cfg(test)]
mod thumb_only_image_tests {
    use super::*;
    use std::path::PathBuf;

    /// `fixtures/armv7m_thumb_leaf.elf`: a Cortex-M image (vector table with
    /// an SRAM stack pointer and Thumb-marked handlers) whose entry is even,
    /// holding one leaf function that opens `sub sp,#0x18` -- no `push`, so
    /// no Thumb prologue pattern matches it, and 4-byte-aligned, so the
    /// alignment rule says nothing either. Read as ARM the same 12 bytes are
    /// three perfectly valid instructions (`andcs`, `ldrmi`, `bx lr`), so the
    /// misread raises no error at all; it just decompiles the wrong program.
    fn fixture() -> LoadedBinary {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-static/fixtures/armv7m_thumb_leaf.elf");
        LoadedBinary::from_file(&path).expect("load ARMv7-M fixture")
    }

    #[test]
    fn a_thumb_only_image_decodes_thumb_at_an_even_address() {
        let binary = fixture();
        let (pcode, diag, _) =
            decode_rust_sleigh_pcode(&binary, "leaf", 0x0800_0020, 0x40, 64, true, true, None)
                .expect("decode");

        // Thumb decodes these 12 bytes as four 2-byte instructions at
        // 0x20/0x22/0x24/0x26 and stops at `bx lr`; ARM as three 4-byte ones
        // at 0x20/0x24/0x28. The instruction *grid* is the discriminator --
        // and both readings terminate cleanly, which is exactly why nothing
        // downstream can catch the wrong one.
        let mut addresses: Vec<u64> = pcode
            .blocks
            .iter()
            .flat_map(|b| b.ops.iter())
            .map(|op| op.address)
            .collect();
        addresses.dedup();
        assert_eq!(
            addresses,
            vec![0x0800_0020, 0x0800_0022, 0x0800_0024, 0x0800_0026],
            "expected a Thumb instruction grid (stop={})",
            diag.stop_reason
        );
    }

    /// An ARM-mode image with no Thumb evidence: even entry, no vector table,
    /// no Thumb-marked symbol or discovered Thumb start.
    ///
    /// `.text` (0x1000) holds one ARM function that calls out and then runs
    /// into a literal-pool word the decoder cannot read, the shape every
    /// stack-protected function takes when the call to the protector's
    /// failure handler is not known not to return:
    ///
    /// ```text
    /// 0x1000  e92d000e  stmdb sp!,{r1,r2,r3}
    /// 0x1004  e59f306c  ldr r3,[pc,#0x6c]
    /// 0x1008  e3500000  cmp r0,#0
    /// 0x100c  0a000001  beq 0x1018
    /// 0x1010  e28dd00c  add sp,sp,#0xc
    /// 0x1014  e12fff1e  bx lr
    /// 0x1018  eb00003a  bl 0x1108
    /// 0x101c  000006d8  (no ARM encoding: DecodeNoMatch in addrmode3)
    /// ```
    ///
    /// The same bytes read as Thumb are `movs r6,r1`, `stmdb sp!,{...}` and a
    /// branch out -- a clean, terminating, wrong program.
    fn arm_only_image() -> LoadedBinary {
        const WORDS: [u32; 8] = [
            0xe92d_000e,
            0xe59f_306c,
            0xe350_0000,
            0x0a00_0001,
            0xe28d_d00c,
            0xe12f_ff1e,
            0xeb00_003a,
            0x0000_06d8,
        ];
        let mut data = vec![0u8; 0x80];
        for (slot, word) in data.chunks_exact_mut(4).zip(WORDS) {
            slot.copy_from_slice(&word.to_le_bytes());
        }
        let load_spec = fission_core::architecture::BinaryLoadSpec {
            format: "ELF".to_string(),
            image_base: 0x1000,
            pair: fission_core::architecture::LanguageCompilerSpecPair {
                language_id: fission_core::architecture::GhidraLanguageId(
                    "ARM:LE:32:v8".to_string(),
                ),
                compiler_spec_id: fission_core::architecture::CompilerSpecId("default".to_string()),
            },
            preferred: true,
            source: "test".to_string(),
        };
        fission_loader::loader::LoadedBinaryBuilder::new(
            "arm_only_stack_protected.elf".to_string(),
            fission_loader::loader::DataBuffer::Heap(data),
        )
        .format("ELF")
        .entry_point(0x1000)
        .load_spec(load_spec)
        .architecture(fission_core::architecture::ArchitectureDescriptor {
            processor: "ARM".to_string(),
            endian: "little".to_string(),
            bitness: 32,
            variant: "v8".to_string(),
            abi: None,
            raw_machine: "EM_ARM".to_string(),
        })
        .add_section(fission_loader::loader::SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x80,
            file_offset: 0,
            file_size: 0x80,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("build ARM-only fixture")
    }

    /// Without Thumb evidence, a failed ARM lift must not be "rescued" by
    /// decoding Thumb: neither by forcing the Thumb context nor by retrying
    /// with a sibling language whose default mode is Thumb (`ARM:LE:32:v8T`).
    /// Either way the decomp printed code that does not exist while `disasm`
    /// of the same address showed the real ARM function.
    #[test]
    fn an_arm_only_image_never_falls_back_to_thumb() {
        let binary = arm_only_image();
        assert!(!binary.executes_thumb());
        assert!(binary.low_bit_mode_starts.is_empty());

        // Preconditions, so the test cannot pass without reaching the path:
        // the whole-window ARM lift fails, and the same bytes lift cleanly as
        // Thumb -- which is the wrong answer the fallback used to return.
        let lifter = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().expect("spec"))
            .expect("lifter");
        let bytes = binary.view_bytes(0x1000, 0x20).expect("bytes");
        let memory_context = decode_memory_context(&binary, 0x1000, 0x20);
        assert!(
            lifter
                .lift_raw_pcode_function_with_context_and_memory_context(
                    bytes,
                    0x1000,
                    DecodeContract::decomp_function(64),
                    &memory_context,
                    None,
                )
                .is_err(),
            "the ARM lift must fail on the literal-pool word"
        );
        assert!(
            lifter
                .lift_raw_pcode_function_with_context_and_memory_context(
                    bytes,
                    0x1000,
                    DecodeContract::decomp_function(64),
                    &memory_context,
                    lifter.low_bit_code_mode_override(),
                )
                .is_ok(),
            "the Thumb reading must lift, or the fallback has nothing to return"
        );

        let (pcode, diag, _) =
            decode_rust_sleigh_pcode(&binary, "protected", 0x1000, 0x20, 64, true, true, None)
                .expect("the ARM function decodes up to the undecodable word");

        let mut addresses: Vec<u64> = pcode
            .blocks
            .iter()
            .flat_map(|b| b.ops.iter())
            .map(|op| op.address)
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        assert_eq!(
            addresses,
            (0x1000..0x101c).step_by(4).collect::<Vec<u64>>(),
            "expected the ARM instruction grid up to the bad word (stop={})",
            diag.stop_reason
        );
        assert!(
            pcode
                .blocks
                .iter()
                .flat_map(|b| b.ops.iter())
                .any(|op| op.address == 0x1018 && op.opcode == fission_pcode::PcodeOpcode::Call),
            "the `bl` at 0x1018 is the function's call (stop={})",
            diag.stop_reason
        );
    }

    /// A jump table whose second entry lands on bytes that do not decode.
    ///
    /// `.text` (0x1000):  `jmp [rdi*8 + 0x2000]`, `nop`, `ret` at 0x1008, and
    /// an invalid-in-64-bit opcode (`06`) at 0x1009.
    /// `.rodata` (0x2000): the table `{0x1008, 0x1009}`.
    ///
    /// The table lives in a read-only data section, so the in-lift reader
    /// (function bytes only) does not see it and round 0 lifts cleanly up to
    /// the dispatch. The post-decode resolver then finds both entries, round 1
    /// seeds them, and decoding 0x1009 fails. That is the error path after a
    /// good fixpoint round: the decode must not throw away what the fixed
    /// point learned by re-lifting under the strict contract with the base
    /// memory context (which knows neither the entries nor the edges), but
    /// keep the seeded case at 0x1008 wired as the dispatch's successor.
    /// x86-64 ELF: 0x10 bytes of `.text` at 0x1000 and a two-entry jump
    /// table at 0x2000.
    fn jump_table_binary(text: &[u8], targets: [u64; 2]) -> fission_loader::loader::LoadedBinary {
        let load_spec = fission_core::architecture::BinaryLoadSpec {
            format: "ELF".to_string(),
            image_base: 0x1000,
            pair: fission_core::architecture::LanguageCompilerSpecPair {
                language_id: fission_core::architecture::GhidraLanguageId(
                    "x86:LE:64:default".to_string(),
                ),
                compiler_spec_id: fission_core::architecture::CompilerSpecId("gcc".to_string()),
            },
            preferred: true,
            source: "test".to_string(),
        };
        let mut data = vec![0x90u8; 0x30];
        data[..text.len()].copy_from_slice(text);
        data[0x20..0x28].copy_from_slice(&targets[0].to_le_bytes());
        data[0x28..0x30].copy_from_slice(&targets[1].to_le_bytes());
        fission_loader::loader::LoadedBinaryBuilder::new(
            "jt_decode_error_after_good_round.elf".to_string(),
            fission_loader::loader::DataBuffer::Heap(data),
        )
        .format("ELF")
        .is_64bit(true)
        .load_spec(load_spec)
        .add_section(fission_loader::loader::SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x10,
            file_offset: 0,
            file_size: 0x10,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_section(fission_loader::loader::SectionInfo {
            name: ".rodata".to_string(),
            virtual_address: 0x2000,
            virtual_size: 0x10,
            file_offset: 0x20,
            file_size: 0x10,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("build jump-table fixture")
    }

    #[test]
    fn decode_error_after_good_fixpoint_round_keeps_discovered_edges() {
        // jmp qword ptr [rdi*8 + 0x2000]
        let mut text = [0x90u8; 0x10];
        text[..7].copy_from_slice(&[0xff, 0x24, 0xfd, 0x00, 0x20, 0x00, 0x00]);
        text[8] = 0xc3; // 0x1008: ret
        text[9] = 0x06; // 0x1009: invalid in 64-bit mode
        let binary = jump_table_binary(&text, [0x1008, 0x1009]);

        // Preconditions, so the test cannot pass by never reaching the path:
        // round 0 lifts, and the resolver finds both table entries in it.
        let lifter = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().expect("spec"))
            .expect("lifter");
        let bytes = binary.view_bytes(0x1000, 0x10).expect("bytes");
        let memory_context = decode_memory_context(&binary, 0x1000, 0x10);
        let round_zero = lifter
            .lift_raw_pcode_function_with_context_and_memory_context(
                bytes,
                0x1000,
                DecodeContract::decomp_function(64),
                &memory_context,
                None,
            )
            .expect("round 0 lifts up to the dispatch");
        let discovered = fission_sleigh::runtime::resolve_indirect_branch_targets(
            &round_zero.function,
            0x1000,
            bytes,
            &memory_context,
            true,
        );
        assert_eq!(
            discovered,
            std::collections::BTreeMap::from([(0x1000, vec![0x1008, 0x1009])])
        );
        let mut seeded = memory_context.clone();
        seeded.additional_decode_entries.extend([0x1008, 0x1009]);
        assert!(
            lifter
                .lift_raw_pcode_function_with_context_and_memory_context(
                    bytes,
                    0x1000,
                    DecodeContract::decomp_function(64),
                    &seeded,
                    None,
                )
                .is_err(),
            "round 1 must fail on the invalid table entry"
        );

        let (pcode, diag, _) =
            decode_rust_sleigh_pcode(&binary, "dispatch", 0x1000, 0x10, 64, true, true, None)
                .expect("a decode error after a good round still yields a function");

        assert_ne!(
            diag.stop_reason, "success_after_strict_indirect_retry",
            "the strict re-lift discards the fixed point's entries and edges"
        );
        let dispatch = pcode
            .blocks
            .iter()
            .find(|block| {
                block
                    .ops
                    .last()
                    .is_some_and(|op| op.opcode == fission_pcode::PcodeOpcode::BranchInd)
            })
            .expect("dispatch block");
        let successor_starts = dispatch
            .successors
            .iter()
            .filter_map(|index| pcode.blocks.iter().find(|block| block.index == *index))
            .map(|block| block.start_address)
            .collect::<Vec<_>>();
        assert!(
            successor_starts.contains(&0x1008),
            "the resolved case must stay wired to the dispatch (stop={}, successors={successor_starts:x?})",
            diag.stop_reason
        );
    }

    /// The first cut can meet an earlier failure. A round the fixed point
    /// already lifted is then the answer: cutting again would drop the code
    /// that direct flow reaches above the failing address.
    #[test]
    fn an_earlier_complete_round_is_preferred_over_cutting_again() {
        let mut text = [0x90u8; 0x10];
        text[..2].copy_from_slice(&[0x74, 0x0c]); // je 0x100e
        // 0x1002: jmp qword ptr [rdi*8 + 0x2000]
        text[2..9].copy_from_slice(&[0xff, 0x24, 0xfd, 0x00, 0x20, 0x00, 0x00]);
        text[10] = 0x06; // 0x100a: invalid, after the `nop` case at 0x1009
        text[12] = 0x06; // 0x100c: invalid case
        text[14] = 0xc3; // 0x100e: ret
        let binary = jump_table_binary(&text, [0x1009, 0x100c]);

        // Preconditions: the table resolves, the first failure is the higher
        // one, and the window below it fails again at the lower one.
        let lifter = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().expect("spec"))
            .expect("lifter");
        let bytes = binary.view_bytes(0x1000, 0x10).expect("bytes");
        let mut seeded = decode_memory_context(&binary, 0x1000, 0x10);
        seeded.additional_decode_entries.extend([0x1009, 0x100c]);
        let failing_address = |len: usize| {
            let error = lifter
                .lift_raw_pcode_function_with_context_and_memory_context(
                    &bytes[..len],
                    0x1000,
                    DecodeContract::decomp_function(64),
                    &seeded,
                    None,
                )
                .err()
                .expect("an invalid case is reached");
            FunctionLiftError::of(&error).map(|typed| typed.address)
        };
        assert_eq!(failing_address(0x10), Some(0x100c));
        assert_eq!(failing_address(0x0c), Some(0x100a));

        let (pcode, diag, _) =
            decode_rust_sleigh_pcode(&binary, "dispatch", 0x1000, 0x10, 64, true, true, None)
                .expect("the earlier round still answers");

        assert_eq!(diag.stop_reason, "success_from_decode_fixpoint_fallback");
        assert!(diag.incomplete.is_some(), "the result is still partial");
        assert!(
            pcode
                .blocks
                .iter()
                .any(|block| block.start_address == 0x100e),
            "the direct branch target must survive"
        );
    }
}
