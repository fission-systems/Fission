//! The call instructions one function executes, read from its machine code.
//!
//! The ground-truth tier stops the emulator at each of these instead of
//! running the callee. They come from decoding the function itself, not from
//! the decompiled body: a call the decompiler dropped is exactly what the
//! comparison has to be able to see, so the list cannot be taken from the
//! thing being checked.

use anyhow::{Context, Result, bail};
use fission_loader::loader::LoadedBinary;
use fission_pcode_ir::{PcodeFunction, PcodeOpcode};
use fission_sleigh::runtime::{
    DecodeContract, DecodeStopReason, DecodedFlowKind, RuntimeSleighFrontend,
};
use std::collections::{BTreeMap, BTreeSet};

/// Decoding stops after this many instructions. A function longer than this
/// has no complete list of its calls, so it gets none (see [`call_sites`]).
const INSTRUCTION_LIMIT: usize = 20_000;

/// Bytes read for the decode.
const MAX_BYTES: usize = 1 << 20;

/// How control can leave one function's own code, read from its machine code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MachineFlow {
    /// Every call instruction, mapped to the address execution continues at
    /// once it returns -- or `None` for a call proven never to return (a
    /// callee the static no-return analysis proves, or a site the decoder
    /// itself was told does not return).
    pub calls: BTreeMap<u64, Option<u64>>,
    /// The subset of [`Self::calls`] that goes to glibc's `error` or
    /// `error_at_line`. Such a call exits when its first argument, an `int`,
    /// is not zero and returns otherwise, so each run decides.
    pub status_exits: BTreeSet<u64>,
    /// Direct jumps to an address outside the function: tail calls. The
    /// callee's return is this function's return.
    pub tail_jumps: BTreeSet<u64>,
    /// Jumps to a return thunk. Each is the function's `ret`: not a call, and
    /// the thunk's code is not run.
    pub return_jumps: BTreeSet<u64>,
    /// Calls to a thunk that only loads its own return address into a register
    /// (i386's `__x86.get_pc_thunk.*`). The decompiler prints each as that
    /// constant, so none is a call the tree must make. The machine runs the
    /// thunk itself, whose instructions are part of [`Self::instructions`]: a
    /// callee that did anything more would leave them, and a wrong constant in
    /// the tree disagrees with what the thunk loaded.
    pub return_address_calls: BTreeSet<u64>,
    /// The subset of [`Self::tail_jumps`] that is a *conditional* jump, with the
    /// address it jumps to. Such a site is a tail call only on the runs where
    /// the jump is taken; on the others execution goes on in this function.
    pub conditional_exits: BTreeMap<u64, u64>,
    /// The start of each other function the code falls through into, with the
    /// last instruction before it. That is a tail call without a jump: the
    /// machine makes it on arriving there, and the tree has it at the
    /// instruction. Behind a call, a trap or padding the decompiler does not
    /// take the code to run on, and neither does this list.
    pub fallthrough_exits: BTreeMap<u64, u64>,
    /// Call sites whose p-code has non-flow work before its `CALL` op
    /// (parallel packet siblings, named flow sections): a stub must let the
    /// instruction run up to the call op instead of stopping before it.
    pub prefix_calls: BTreeSet<u64>,
    /// The start of every instruction the decode reached. Execution anywhere
    /// else -- a switch case the single decode did not resolve, an indirect
    /// tail jump -- is code the stubs know nothing about.
    pub instructions: BTreeSet<u64>,
    /// Delay-slot byte range `(start, end)` for each stubbed call or tail jump
    /// whose instruction carries one (MIPS/SPARC/SH/...). A stub intercepts
    /// the call before its p-code runs, so the driver executes the delay-slot
    /// instruction first: arguments and side effects placed in the slot are
    /// part of the call, not skipped with the link/return setup.
    pub delay_slots: BTreeMap<u64, (u64, u64)>,
    /// The first machine operation that moves FP/vector state across the
    /// function boundary under the binary's ABI: a read of an FP/vector
    /// argument register before the function writes it, or a write of an
    /// FP/vector return register that reaches a return unread. Such state is
    /// an argument or a result the integer-only verifier cannot observe, so
    /// the comparison must not pass on it, whatever the tree declares.
    /// Registers used only as scratch inside the function (`pxor` zeroing,
    /// an inlined `memcpy` through `xmm0`) do not count.
    pub fp_boundary_site: Option<u64>,
}

impl MachineFlow {
    /// Whether the call at `site`, made with `first_arg`, ends the run instead
    /// of returning to it.
    ///
    /// Both sides of a comparison ask this about their own call, so a tree
    /// that passes another status ends somewhere else than the machine does.
    pub(crate) fn call_ends_run(&self, site: u64, first_arg: Option<u64>) -> bool {
        self.calls.get(&site).is_some_and(Option::is_none)
            || (self.status_exits.contains(&site)
                && first_arg.is_some_and(|status| status as u32 != 0))
    }
}

/// The calls, tail jumps and instructions of the function at `address`.
///
/// An error, not a partial answer, when the list cannot be complete: a decode
/// cut off at [`INSTRUCTION_LIMIT`], a call whose continuation was not decoded
/// although nothing proves it does not return, or a callee-cleanup ABI whose
/// stack adjustment a stub cannot know. A call missing from the list runs its
/// real callee on one side only, and a call wrongly taken for no-return ends
/// the run early and hides everything after it -- either can pass a wrong tree.
/// The decoded instruction that resumes after a call at `next`: `next`
/// itself normally, or the instruction after a delay slot (MIPS/SPARC) when
/// the call's delay-slot instruction is folded into the call's p-code and not
/// listed as its own decoded instruction.
fn call_continuation(next: u64, instructions: &BTreeSet<u64>) -> Option<u64> {
    if instructions.contains(&next) {
        return Some(next);
    }
    instructions
        .range(next.saturating_add(1)..next.saturating_add(9))
        .next()
        .copied()
}

pub fn call_sites(binary: &LoadedBinary, address: u64) -> Result<MachineFlow> {
    if !binary.is_64bit && binary.format.to_ascii_uppercase().contains("PE") {
        bail!("32-bit PE: a stubbed __stdcall callee would leave its arguments on the stack");
    }
    let load_spec = binary
        .load_spec()
        .context("binary lacks a load spec (can't select a Sleigh frontend)")?;
    let frontend = RuntimeSleighFrontend::new_for_load_spec(load_spec)?;
    let address_state = frontend.normalize_low_bit_code_address(address);
    let decode_addr = address_state.address;
    let context_override = fission_static::analysis::decode_context_for_address(
        binary,
        &frontend,
        address,
        address_state.context_override,
    );
    // The decompiler's window: the function's own size, or the distance to
    // the next function. A wider one decodes on through a tail `jmp` into the
    // callee, whose calls then stop the machine where the tree has none.
    let window = binary
        .function_at(address)
        .map(|f| usize::try_from(f.size).unwrap_or(0))
        .filter(|size| *size > 0)
        .or_else(|| {
            fission_decompiler::pipeline::rust_sleigh::bounds::next_function_distance(
                binary, address,
            )
        })
        .unwrap_or(MAX_BYTES);
    let max_bytes = binary
        .available_execution_bytes(decode_addr)
        .map(|available| available.min(window).min(MAX_BYTES).max(1))
        .unwrap_or_else(|| window.min(MAX_BYTES).max(1));
    let bytes = binary
        .view_bytes(decode_addr, max_bytes)
        .with_context(|| format!("unable to read bytes at {decode_addr:#x}"))?;
    let mut memory_context =
        fission_static::analysis::control_flow_facts::decode_memory_context_for(
            binary,
            decode_addr,
            max_bytes,
        );
    // The decompiler follows a `switch`'s jump table, so this list has to as
    // well: an arm it lacks is code the harness refuses to run.
    let decoded = fission_decompiler::disasm::lift_reaching_dispatches(
        &frontend,
        bytes,
        decode_addr,
        DecodeContract::decomp_function(INSTRUCTION_LIMIT),
        &mut memory_context,
        context_override,
        binary.is_little_endian(),
    )
    .map_err(anyhow::Error::msg)?;
    if decoded.stop_reason == DecodeStopReason::InstructionLimit {
        bail!("decode stopped at the {INSTRUCTION_LIMIT}-instruction limit");
    }
    let no_return = fission_static::analysis::noreturn::no_return_functions_for(binary);
    let noreturn_sites: BTreeSet<u64> = memory_context.noreturn_callsites.iter().copied().collect();
    let mut instructions: BTreeSet<u64> = decoded
        .instructions
        .iter()
        .map(|insn| insn.address)
        .collect();
    let mut calls = BTreeMap::new();
    let mut status_exits = BTreeSet::new();
    let status_in_register = first_argument_is_in_a_register(binary);
    let mut prefix_calls = BTreeSet::new();
    let mut tail_jumps = BTreeSet::new();
    let mut return_jumps = BTreeSet::new();
    let mut conditional_exits = BTreeMap::new();
    let mut fallthrough_exits = BTreeMap::new();
    let mut delay_slots = BTreeMap::new();
    // A jump to a return thunk is the function's `ret`, as the decompiler reads
    // it: the machine runs the thunk and returns, with no call to stub.
    let thunks = fission_decompiler::pipeline::rust_sleigh::return_thunk_targets(binary);
    let folded =
        fission_decompiler::pipeline::rust_sleigh::return_address_calls(binary, &decoded.function);
    let mut return_address_calls = BTreeSet::new();
    let is_return_thunk = |target: u64| {
        binary.function_at_exact(target).is_some_and(|function| {
            let name = function.name.trim_start_matches('_');
            thunks.iter().any(|thunk| thunk == name)
        })
    };
    // Where the decompiler reads a fall-through as a tail call: a block behind
    // a call may be a literal pool, which no run enters.
    let known_to_run = decoded.block_ends_reached_without_a_call();
    for insn in &decoded.instructions {
        let flow_len = decoded
            .instruction_lengths
            .get(&insn.address)
            .copied()
            .unwrap_or(insn.length as u64);
        let delay_slot = (flow_len > insn.length as u64).then(|| {
            (
                insn.address.wrapping_add(insn.length as u64),
                insn.address.wrapping_add(flow_len),
            )
        });
        match insn.flow_kind {
            DecodedFlowKind::Call => {
                let proven_no_return = noreturn_sites.contains(&insn.address)
                    || insn
                        .direct_target
                        .is_some_and(|target| no_return.contains(&target));
                let next = insn.address.wrapping_add(insn.length as u64);
                let continuation = if proven_no_return {
                    None
                } else if let Some(continuation) = call_continuation(next, &instructions) {
                    Some(continuation)
                } else {
                    bail!(
                        "call at {:#x}: its continuation was not decoded, and nothing proves \
                         the callee does not return",
                        insn.address
                    );
                };
                if continuation.is_some()
                    && folded
                        .as_ref()
                        .is_some_and(|folded| folded.calls.contains_key(&insn.address))
                {
                    return_address_calls.insert(insn.address);
                    continue;
                }
                calls.insert(insn.address, continuation);
                let exits_on_status = insn
                    .direct_target
                    .and_then(|target| binary.function_at_exact(target))
                    .filter(|callee| callee.is_import)
                    .is_some_and(|callee| {
                        let name = callee.name.split('@').next().unwrap_or(&callee.name);
                        binary.import_exits_on_nonzero_status(name)
                    });
                if exits_on_status && status_in_register {
                    status_exits.insert(insn.address);
                }
                if insn.deferred_call_prefix {
                    prefix_calls.insert(insn.address);
                }
                if let Some(slot) = delay_slot {
                    delay_slots.insert(insn.address, slot);
                }
            }
            DecodedFlowKind::Jump => {
                if let Some(target) = insn
                    .direct_target
                    .filter(|target| !instructions.contains(target))
                {
                    if is_return_thunk(target) {
                        return_jumps.insert(insn.address);
                    } else {
                        tail_jumps.insert(insn.address);
                    }
                    if let Some(slot) = delay_slot {
                        delay_slots.insert(insn.address, slot);
                    }
                }
            }
            DecodedFlowKind::ConditionalJump => {
                if let Some(target) = insn
                    .direct_target
                    .filter(|target| !instructions.contains(target))
                {
                    tail_jumps.insert(insn.address);
                    conditional_exits.insert(insn.address, target);
                }
            }
            _ => {}
        }
        let next = insn.address.wrapping_add(flow_len);
        if !matches!(
            insn.flow_kind,
            DecodedFlowKind::Call | DecodedFlowKind::Jump | DecodedFlowKind::Return
        ) && known_to_run.contains(&insn.address)
            && !instructions.contains(&next)
            && binary.function_at_exact(next).is_some()
        {
            fallthrough_exits.insert(next, insn.address);
        }
    }
    if let Some(folded) = &folded {
        for site in &return_address_calls {
            instructions.extend(&folded.calls[site]);
        }
    }
    // Unlike a call, a thunk that only loads its return address leaves the
    // FP registers as they were.
    let body = folded
        .as_ref()
        .map_or(&decoded.function, |folded| &folded.function);
    let fp_boundary_site =
        fp_abi_registers(binary)?.and_then(|abi| fp_boundary_operation(body, &abi));
    Ok(MachineFlow {
        calls,
        status_exits,
        prefix_calls,
        tail_jumps,
        return_jumps,
        return_address_calls,
        conditional_exits,
        fallthrough_exits,
        instructions,
        delay_slots,
        fp_boundary_site,
    })
}

/// One register as `(space, offset, size)` in the SLEIGH register table.
type RegisterRange = (u64, u64, u32);

/// The binary's FP/vector argument and return registers, from the
/// emulator's typed ABI. `None` for an ABI that has no typed model.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FpAbiRegisters {
    arguments: Vec<RegisterRange>,
    returns: Vec<RegisterRange>,
}

fn fp_abi_registers(binary: &LoadedBinary) -> Result<Option<FpAbiRegisters>> {
    let Some(load_spec) = binary.load_spec() else {
        return Ok(None);
    };
    let language = load_spec.pair.language_id.as_str();
    let Ok(arch) = fission_emulator::arch::ArchInfo::from_language_id(language, Some(binary))
    else {
        return Ok(None);
    };
    let Some(abi) = arch.cc.typed_abi() else {
        return Ok(None);
    };
    let registers = fission_sleigh::runtime::try_register_map_for_load_spec(load_spec)?
        .context("no register table for the FP/vector ABI registers")?;
    let lookup = |names: &[&str]| -> Result<Vec<RegisterRange>> {
        names
            .iter()
            .map(|name| {
                registers
                    .iter()
                    .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
                    .map(|(_, range)| *range)
                    .with_context(|| format!("register table has no {name}"))
            })
            .collect()
    };
    Ok(Some(FpAbiRegisters {
        arguments: lookup(abi.fp_argument_registers())?,
        returns: lookup(abi.fp_return_registers())?,
    }))
}

/// Whether the ABI passes an `int` first argument in a register, where a stub
/// reads it. On the stack (i386) the machine side never sees the status.
fn first_argument_is_in_a_register(binary: &LoadedBinary) -> bool {
    binary.load_spec().is_some_and(|load_spec| {
        let language = load_spec.pair.language_id.as_str();
        fission_emulator::arch::ArchInfo::from_language_id(language, Some(binary))
            .is_ok_and(|arch| !arch.cc.arg_regs().is_empty())
    })
}

fn overlaps(vn: &fission_pcode_ir::Varnode, &(space, offset, size): &RegisterRange) -> bool {
    !vn.is_constant
        && vn.size != 0
        && size != 0
        && vn.space_id == space
        && vn.offset < offset.saturating_add(u64::from(size))
        && offset < vn.offset.saturating_add(u64::from(vn.size))
}

/// The bytes of `vn` that lie inside `range`, as `(space, address)`.
fn overlap_bytes(
    vn: &fission_pcode_ir::Varnode,
    range: &RegisterRange,
) -> impl Iterator<Item = (u64, u64)> {
    let (space, offset, size) = *range;
    let lo = vn.offset.max(offset);
    let hi = vn
        .offset
        .saturating_add(u64::from(vn.size))
        .min(offset.saturating_add(u64::from(size)));
    let live = overlaps(vn, range);
    (lo..hi)
        .filter(move |_| live)
        .map(move |byte| (space, byte))
}

/// `x ^ x`, `x - x`: the result does not depend on `x`, so the operation
/// writes its output without reading anything (x86 `pxor xmm0,xmm0`,
/// AArch64 `eor v0.16b,v0.16b,v0.16b`).
fn is_zero_idiom(op: &fission_pcode_ir::PcodeOp) -> bool {
    matches!(
        op.opcode,
        PcodeOpcode::IntXor | PcodeOpcode::IntSub | PcodeOpcode::BoolXor
    ) && op.inputs.len() == 2
        && !op.inputs[0].is_constant
        && op.inputs[0] == op.inputs[1]
}

fn is_call(op: &fission_pcode_ir::PcodeOp) -> bool {
    matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
}

/// See [`MachineFlow::fp_boundary_site`]. The earliest site found, from
/// either direction.
fn fp_boundary_operation(function: &PcodeFunction, abi: &FpAbiRegisters) -> Option<u64> {
    [
        fp_argument_read_before_write(function, &abi.arguments),
        fp_return_written_unread(function, &abi.returns),
    ]
    .into_iter()
    .flatten()
    .min()
}

/// A read of an argument-register byte that no path from the entry has
/// written yet. Must-written bytes are intersected at joins; a call defines
/// every argument register (the callee clobbers them), and a zero idiom
/// writes without reading.
fn fp_argument_read_before_write(
    function: &PcodeFunction,
    arguments: &[RegisterRange],
) -> Option<u64> {
    use std::collections::{BTreeSet, HashMap, VecDeque};

    let entry = function.blocks.first()?;
    let all_bytes: BTreeSet<(u64, u64)> = arguments
        .iter()
        .flat_map(|&(space, offset, size)| {
            (offset..offset.saturating_add(u64::from(size))).map(move |byte| (space, byte))
        })
        .collect();
    let by_index: HashMap<u32, &fission_pcode_ir::PcodeBasicBlock> =
        function.blocks.iter().map(|b| (b.index, b)).collect();
    // `None`: not reached yet (top of the must-lattice).
    let mut written_in: HashMap<u32, BTreeSet<(u64, u64)>> = HashMap::new();
    written_in.insert(entry.index, BTreeSet::new());
    let mut queue = VecDeque::from([entry.index]);
    let mut first_site: Option<u64> = None;
    while let Some(index) = queue.pop_front() {
        let Some(block) = by_index.get(&index) else {
            continue;
        };
        let mut written = written_in.get(&index).cloned().unwrap_or_default();
        for op in &block.ops {
            if !is_zero_idiom(op) {
                let reads_unwritten = op.inputs.iter().any(|input| {
                    arguments.iter().any(|range| {
                        overlap_bytes(input, range).any(|byte| !written.contains(&byte))
                    })
                });
                if reads_unwritten {
                    first_site = Some(first_site.map_or(op.address, |s| s.min(op.address)));
                }
            }
            if is_call(op) {
                written.extend(all_bytes.iter().copied());
            }
            if let Some(output) = &op.output {
                for range in arguments {
                    written.extend(overlap_bytes(output, range));
                }
            }
        }
        for successor in &block.successors {
            let changed = match written_in.get_mut(successor) {
                None => {
                    written_in.insert(*successor, written.clone());
                    true
                }
                Some(existing) => {
                    let meet: BTreeSet<_> = existing.intersection(&written).copied().collect();
                    let changed = meet.len() != existing.len();
                    *existing = meet;
                    changed
                }
            };
            if changed {
                queue.push_back(*successor);
            }
        }
    }
    first_site
}

/// A write of a return register whose value reaches a `Return` with no read
/// in between: nothing inside the function consumes it, so it is the
/// function's result. Walks backward from each return; a read ends a path
/// (the register was scratch), and so does a call (the callee may or may not
/// leave a value there, which this does not guess).
fn fp_return_written_unread(function: &PcodeFunction, returns: &[RegisterRange]) -> Option<u64> {
    use std::collections::{HashMap, HashSet};

    let by_index: HashMap<u32, &fission_pcode_ir::PcodeBasicBlock> =
        function.blocks.iter().map(|b| (b.index, b)).collect();
    let mut predecessors: HashMap<u32, Vec<u32>> = HashMap::new();
    for block in &function.blocks {
        for successor in &block.successors {
            predecessors
                .entry(*successor)
                .or_default()
                .push(block.index);
        }
    }
    let mut first_site: Option<u64> = None;
    for range in returns {
        for block in &function.blocks {
            let Some(return_at) = block
                .ops
                .iter()
                .rposition(|op| op.opcode == PcodeOpcode::Return)
            else {
                continue;
            };
            // (block, ops to scan from the end, exclusive)
            let mut work = vec![(block.index, return_at)];
            let mut seen: HashSet<u32> = HashSet::from([block.index]);
            while let Some((index, end)) = work.pop() {
                let Some(current) = by_index.get(&index) else {
                    continue;
                };
                let mut resolved = false;
                for (op_idx, op) in current.ops[..end].iter().enumerate().rev() {
                    if is_call(op) {
                        resolved = true;
                        break;
                    }
                    let reads = !is_zero_idiom(op)
                        && op.inputs.iter().any(|input| overlaps(input, range))
                        && !written_earlier_by_same_instruction(&current.ops[..op_idx], op, range);
                    let writes = op
                        .output
                        .as_ref()
                        .is_some_and(|output| overlaps(output, range));
                    if writes && !reads {
                        first_site = Some(first_site.map_or(op.address, |s| s.min(op.address)));
                        resolved = true;
                        break;
                    }
                    if reads {
                        resolved = true;
                        break;
                    }
                }
                if !resolved {
                    for &pred in predecessors.get(&index).map(Vec::as_slice).unwrap_or(&[]) {
                        if seen.insert(pred)
                            && let Some(pred_block) = by_index.get(&pred)
                        {
                            work.push((pred, pred_block.ops.len()));
                        }
                    }
                }
            }
        }
    }
    first_site
}

/// Whether the instruction `op` belongs to wrote `range` in an op before it.
///
/// A read of a value the same instruction has just written is that
/// instruction's own bookkeeping, not the function consuming the value: the
/// x87 physical-stack model's push writes `ST0` and then reads it back to
/// classify the tag-word entry. Only a later instruction's read makes the
/// register scratch. Ops of one instruction share its address and sit
/// together in one block.
fn written_earlier_by_same_instruction(
    before: &[fission_pcode_ir::PcodeOp],
    op: &fission_pcode_ir::PcodeOp,
    range: &RegisterRange,
) -> bool {
    before
        .iter()
        .rev()
        .take_while(|earlier| earlier.address == op.address)
        .any(|earlier| {
            earlier
                .output
                .as_ref()
                .is_some_and(|output| overlaps(output, range))
        })
}

#[cfg(test)]
mod fp_boundary_tests {
    use super::*;
    use fission_pcode_ir::{PcodeBasicBlock, PcodeOp, Varnode};

    const REG: u64 = 4;
    const XMM0: RegisterRange = (REG, 0x1200, 16);
    const XMM1: RegisterRange = (REG, 0x1220, 16);

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: REG,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn ram() -> Varnode {
        Varnode {
            space_id: 3,
            offset: 0x5000,
            size: 16,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn op(
        address: u64,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            address,
            opcode,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    fn ret(address: u64) -> PcodeOp {
        op(address, PcodeOpcode::Return, None, vec![reg(0x288, 8)])
    }

    fn one_block(ops: Vec<PcodeOp>) -> PcodeFunction {
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x4000,
                successors: vec![],
                ops,
            }],
        }
    }

    fn abi() -> FpAbiRegisters {
        FpAbiRegisters {
            arguments: vec![XMM0, XMM1],
            returns: vec![XMM0],
        }
    }

    fn xmm0() -> Varnode {
        reg(XMM0.1, 16)
    }

    fn xmm1() -> Varnode {
        reg(XMM1.1, 16)
    }

    /// `pxor xmm0,xmm1; ret`: both arguments are read before any write, and
    /// the result is left in the return register.
    #[test]
    fn a_vector_function_crosses_the_boundary() {
        let function = one_block(vec![
            op(
                0x4000,
                PcodeOpcode::IntXor,
                Some(xmm0()),
                vec![xmm0(), xmm1()],
            ),
            ret(0x4004),
        ]);
        assert_eq!(fp_boundary_operation(&function, &abi()), Some(0x4000));
    }

    /// `pextrd eax,xmm0,2`: a lane read of an argument register is an
    /// argument even when the result is an integer.
    #[test]
    fn a_lane_read_of_an_argument_register_is_an_argument() {
        let function = one_block(vec![
            op(
                0x4000,
                PcodeOpcode::Copy,
                Some(reg(0, 4)),
                vec![reg(XMM0.1 + 8, 4)],
            ),
            ret(0x4006),
        ]);
        assert_eq!(fp_boundary_operation(&function, &abi()), Some(0x4000));
    }

    /// An inlined `memcpy` through `xmm0` and a `pxor xmm1,xmm1` zeroing
    /// store: every FP register is written before it is read, and the last
    /// value of `xmm0` is consumed by the store. Nothing crosses.
    #[test]
    fn scratch_vector_registers_do_not_cross_the_boundary() {
        let function = one_block(vec![
            op(0x4000, PcodeOpcode::Load, Some(xmm0()), vec![ram()]),
            op(0x4004, PcodeOpcode::Store, None, vec![ram(), xmm0()]),
            op(
                0x4008,
                PcodeOpcode::IntXor,
                Some(xmm1()),
                vec![xmm1(), xmm1()],
            ),
            op(0x400c, PcodeOpcode::Store, None, vec![ram(), xmm1()]),
            ret(0x4010),
        ]);
        assert_eq!(fp_boundary_operation(&function, &abi()), None);
    }

    /// `pxor xmm0,xmm0; ret` returns 0.0: a zero idiom that reaches the
    /// return unread is a result.
    #[test]
    fn a_zeroed_return_register_left_unread_is_a_result() {
        let function = one_block(vec![
            op(
                0x4000,
                PcodeOpcode::IntXor,
                Some(xmm0()),
                vec![xmm0(), xmm0()],
            ),
            ret(0x4004),
        ]);
        assert_eq!(fp_boundary_operation(&function, &abi()), Some(0x4000));
    }

    /// The x87 physical-stack push `ST0 = pushed; fsettag(0, ST0)` reads the
    /// value back inside the same instruction to classify its tag. That is
    /// not the function consuming it: the loaded value is still the result.
    /// A read by a later instruction still makes the register scratch.
    #[test]
    fn a_read_inside_the_writing_instruction_does_not_consume_the_result() {
        const ST0: RegisterRange = (REG, 0x1106, 10);
        let st0 = || reg(ST0.1, 10);
        let tag_value = reg(0x9000, 2);
        let pushed_then_classified = one_block(vec![
            op(0x4000, PcodeOpcode::Load, Some(st0()), vec![ram()]),
            op(
                0x4000,
                PcodeOpcode::SubPiece,
                Some(tag_value.clone()),
                vec![st0(), reg(0, 4)],
            ),
            ret(0x4006),
        ]);
        assert_eq!(
            fp_return_written_unread(&pushed_then_classified, &[ST0]),
            Some(0x4000)
        );

        let mut stored_later = pushed_then_classified.clone();
        stored_later.blocks[0]
            .ops
            .insert(2, op(0x4002, PcodeOpcode::Store, None, vec![ram(), st0()]));
        assert_eq!(fp_return_written_unread(&stored_later, &[ST0]), None);
    }

    /// A read after a call reads what the callee left, not an argument; and
    /// a call before the return hides whether a value is returned, which is
    /// not guessed either way.
    #[test]
    fn a_call_defines_the_argument_registers_and_ends_the_return_walk() {
        let function = one_block(vec![
            op(0x4000, PcodeOpcode::Call, None, vec![reg(0x9000, 8)]),
            op(0x4005, PcodeOpcode::Store, None, vec![ram(), xmm0()]),
            op(0x4009, PcodeOpcode::Call, None, vec![reg(0x9000, 8)]),
            ret(0x400e),
        ]);
        assert_eq!(fp_boundary_operation(&function, &abi()), None);
    }

    /// The return walk follows predecessors: a write in one block reaching a
    /// return in its successor is still a result, and an argument written
    /// on only one path into a join is still read before written on the
    /// other.
    #[test]
    fn the_analysis_follows_the_cfg() {
        let function = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x4000,
                    successors: vec![1, 2],
                    ops: vec![op(0x4000, PcodeOpcode::CBranch, None, vec![reg(0x206, 1)])],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x4010,
                    successors: vec![2],
                    ops: vec![op(0x4010, PcodeOpcode::Load, Some(xmm1()), vec![ram()])],
                },
                PcodeBasicBlock {
                    index: 2,
                    start_address: 0x4020,
                    successors: vec![3],
                    ops: vec![op(0x4020, PcodeOpcode::Store, None, vec![ram(), xmm1()])],
                },
                PcodeBasicBlock {
                    index: 3,
                    start_address: 0x4030,
                    successors: vec![],
                    ops: vec![ret(0x4030)],
                },
            ],
        };
        assert_eq!(
            fp_argument_read_before_write(&function, &[XMM1]),
            Some(0x4020)
        );

        let mut written_then_returned = function.clone();
        written_then_returned.blocks[2].ops =
            vec![op(0x4020, PcodeOpcode::Load, Some(xmm0()), vec![ram()])];
        assert_eq!(
            fp_return_written_unread(&written_then_returned, &[XMM0]),
            Some(0x4020)
        );
    }
}

#[cfg(test)]
mod call_continuation_tests {
    use super::*;

    #[test]
    fn delay_slot_call_continuation_resumes_after_the_slot() {
        let instructions: BTreeSet<u64> = [0x2026c, 0x20274, 0x20278].into_iter().collect();
        assert_eq!(call_continuation(0x20270, &instructions), Some(0x20274));
        assert_eq!(call_continuation(0x20274, &instructions), Some(0x20274));
        let no_continuation: BTreeSet<u64> = [0x2026c].into_iter().collect();
        assert_eq!(call_continuation(0x20270, &no_continuation), None);
    }
}

#[cfg(test)]
mod jump_table_tests {
    use super::*;
    use fission_core::architecture::{
        BinaryLoadSpec, CompilerSpecId, GhidraLanguageId, LanguageCompilerSpecPair,
    };
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

    /// `jmp qword ptr [rdi*8 + 0x2000]` over a table of the two `ret`s at
    /// 0x1008 and 0x1009.
    fn jump_table_binary() -> LoadedBinary {
        let mut data = vec![0x90u8; 0x30];
        data[..7].copy_from_slice(&[0xff, 0x24, 0xfd, 0x00, 0x20, 0x00, 0x00]);
        data[8] = 0xc3;
        data[9] = 0xc3;
        data[0x20..0x28].copy_from_slice(&0x1008u64.to_le_bytes());
        data[0x28..0x30].copy_from_slice(&0x1009u64.to_le_bytes());
        let section = |name: &str, address, offset, executable| SectionInfo {
            name: name.to_string(),
            virtual_address: address,
            virtual_size: 0x10,
            file_offset: offset,
            file_size: 0x10,
            is_executable: executable,
            is_readable: true,
            is_writable: false,
        };
        LoadedBinaryBuilder::new("jump_table.elf".to_string(), DataBuffer::Heap(data))
            .format("ELF")
            .is_64bit(true)
            .load_spec(BinaryLoadSpec {
                format: "ELF".to_string(),
                image_base: 0x1000,
                pair: LanguageCompilerSpecPair {
                    language_id: GhidraLanguageId("x86:LE:64:default".to_string()),
                    compiler_spec_id: CompilerSpecId("gcc".to_string()),
                },
                preferred: true,
                source: "test".to_string(),
            })
            .add_section(section(".text", 0x1000, 0, true))
            .add_section(section(".rodata", 0x2000, 0x20, false))
            .build()
            .expect("build jump-table fixture")
    }

    #[test]
    fn switch_arms_behind_a_jump_table_are_part_of_the_function() {
        let flow = call_sites(&jump_table_binary(), 0x1000).expect("decode");
        assert_eq!(
            flow.instructions,
            BTreeSet::from([0x1000, 0x1008, 0x1009]),
            "the machine may run either arm"
        );
    }
}
