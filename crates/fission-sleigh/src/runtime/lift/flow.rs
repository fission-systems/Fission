//! Where control goes from a lifted instruction, and which of the addresses a
//! lift failed at are not code.
//!
//! The decode worklist follows every fall-through, so it walks off a call
//! that never returns into whatever follows: a literal pool, padding, the
//! next function. A failure there is no missing instruction. Anywhere else it
//! is one, and each exception below is kept narrow: a wrong one drops code
//! and says nothing.

use super::jump_table::{const_value, eval_const_expr};
use super::*;
use fission_pcode_ir::space::{is_register_space_id, RUST_SLEIGH_UNIQUE_SPACE_ID};
use std::collections::{BTreeMap, HashMap, VecDeque};

/// The fall-through and the direct branch target of the instruction whose
/// p-code is `ops` and whose fall-through address is `fallthrough`. Indirect
/// targets are the caller's to add.
pub(super) fn instruction_successors(
    ops: &[PcodeOp],
    fallthrough: u64,
) -> (Option<u64>, Option<u64>) {
    let last = ops.last();
    let target = last.and_then(direct_pcode_branch_target);
    let exits = || instruction_cbranch_exits_to_fallthrough(ops, fallthrough);
    match last.map(|op| op.opcode) {
        Some(PcodeOpcode::Branch) => (exits().then_some(fallthrough), target),
        Some(PcodeOpcode::CBranch) => (Some(fallthrough), target),
        Some(PcodeOpcode::Return | PcodeOpcode::BranchInd) => {
            (exits().then_some(fallthrough), None)
        }
        _ => (Some(fallthrough), None),
    }
}

/// Whether `ins_ops` at `address` executes a supervisor call whose syscall
/// number is statically proven (along straight-line predecessors with no
/// intervening branch target or call) to be listed in `spec.numbers`.
///
/// The walk checks at most 16 instructions backwards and stops conservatively
/// at any branch target, entry point, control-flow op, call, or non-constant
/// write to the syscall-number register.
pub(super) fn is_noreturn_syscall_site(
    address: u64,
    ins_ops: &[PcodeOp],
    decoded: &BTreeMap<u64, Vec<PcodeOp>>,
    instruction_lengths: &BTreeMap<u64, u64>,
    known_branch_targets: &BTreeSet<u64>,
    syscall_userop_ids: &BTreeSet<u32>,
    spec: &NoreturnSyscallSpec,
) -> Option<Vec<u64>> {
    if syscall_userop_ids.is_empty() || spec.numbers.is_empty() {
        return None;
    }
    let syscall_pos = ins_ops.iter().position(|op| {
        if op.opcode != PcodeOpcode::CallOther {
            return false;
        }
        op.inputs
            .first()
            .and_then(|input| const_value(input))
            .and_then(|id| u32::try_from(id).ok())
            .is_some_and(|id| syscall_userop_ids.contains(&id))
    })?;
    // Refuse if the same instruction contains any branch/return/call before or
    // after the syscall.
    if ins_ops.iter().enumerate().any(|(i, op)| {
        i != syscall_pos
            && matches!(
                op.opcode,
                PcodeOpcode::Branch
                    | PcodeOpcode::CBranch
                    | PcodeOpcode::BranchInd
                    | PcodeOpcode::Return
                    | PcodeOpcode::Call
                    | PcodeOpcode::CallInd
                    | PcodeOpcode::CallOther
            )
    }) {
        return None;
    }

    let check_slice = |ops: &[PcodeOp]| -> Option<Option<u64>> {
        let mut consts = HashMap::<Varnode, u64>::new();
        let mut nr_value: Option<Option<u64>> = None;
        let spec_start = spec.nr_reg_offset;
        let spec_end = spec
            .nr_reg_offset
            .saturating_add(u64::from(spec.nr_reg_size));
        for op in ops {
            if let Some(out) = op.output.as_ref() {
                let resolved = match op.opcode {
                    PcodeOpcode::Copy | PcodeOpcode::IntZExt => op
                        .inputs
                        .first()
                        .and_then(|vn| const_value(vn).or_else(|| consts.get(vn).copied())),
                    _ => None,
                };
                if let Some(val) = resolved {
                    consts.insert(out.clone(), val);
                } else {
                    consts.remove(out);
                }
                if is_register_space_id(out.space_id) {
                    let out_start = out.offset;
                    let out_end = out.offset.saturating_add(u64::from(out.size));
                    if out_start < spec_end && spec_start < out_end {
                        if out_start == spec_start && out_end == spec_end {
                            nr_value = Some(resolved);
                        } else {
                            // Partial overlap with the syscall number register.
                            nr_value = Some(None);
                        }
                    }
                }
            }
        }
        nr_value
    };

    if let Some(val_opt) = check_slice(&ins_ops[..syscall_pos]) {
        let val = val_opt?;
        return (spec.numbers.binary_search(&val).is_ok()).then_some(Vec::new());
    }

    // Walk backwards along unique straight-line predecessors.
    let mut cur = address;
    let mut chain = Vec::new();
    for _ in 0..16 {
        if known_branch_targets.contains(&cur) {
            return None;
        }
        // Find a decoded instruction whose fallthrough lands exactly on `cur`.
        let mut unique_pred: Option<(u64, &Vec<PcodeOp>)> = None;
        for (&pred_addr, pred_ops) in decoded.range(..cur).rev() {
            let Some(&len) = instruction_lengths.get(&pred_addr) else {
                continue;
            };
            let end = pred_addr.saturating_add(len);
            if end < cur {
                if cur.saturating_sub(pred_addr) > 32 {
                    break;
                }
                continue;
            }
            if end == cur {
                if unique_pred.is_some() {
                    return None;
                }
                unique_pred = Some((pred_addr, pred_ops));
            }
        }
        let (pred_addr, pred_ops) = unique_pred?;
        if pred_ops.iter().any(|op| {
            matches!(
                op.opcode,
                PcodeOpcode::Branch
                    | PcodeOpcode::CBranch
                    | PcodeOpcode::BranchInd
                    | PcodeOpcode::Return
                    | PcodeOpcode::Call
                    | PcodeOpcode::CallInd
                    | PcodeOpcode::CallOther
            )
        }) {
            return None;
        }
        chain.push(cur);
        if let Some(val_opt) = check_slice(pred_ops) {
            let val = val_opt?;
            return (spec.numbers.binary_search(&val).is_ok()).then_some(chain);
        }
        cur = pred_addr;
    }
    None
}

/// Whether the instruction whose p-code is `ops` calls, whatever its
/// condition codes say.
fn is_unconditional_call(ops: &[PcodeOp]) -> bool {
    ops.last()
        .is_some_and(|last| matches!(last.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd))
        && !ops.iter().any(|op| op.opcode == PcodeOpcode::CBranch)
}

/// Whether `op`, the last one of its instruction, hands control to code that
/// may not give it back.
fn is_call_or_trap(op: &PcodeOp) -> bool {
    matches!(
        op.opcode,
        PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
    )
}

/// Whether `ops`, the p-code of a basic block, hold an instruction that is a
/// call or a trap whatever its condition codes say.
fn always_calls_or_traps(ops: &[PcodeOp]) -> bool {
    ops.chunk_by(|a, b| a.address == b.address)
        .any(|instruction| {
            instruction.last().is_some_and(is_call_or_trap)
                && !instruction
                    .iter()
                    .any(|op| op.opcode == PcodeOpcode::CBranch)
        })
}

/// Whether the instruction at `address` is an unconditional call that never
/// returns, so that nothing falls through it.
fn call_never_returns(address: u64, ops: &[PcodeOp], memory_context: &DecodeMemoryContext) -> bool {
    if !is_unconditional_call(ops) {
        return false;
    }
    memory_context.noreturn_callsites.contains(&address)
        || ops.last().is_some_and(|last| {
            last.opcode == PcodeOpcode::Call
                && last.inputs.first().is_some_and(|target| {
                    !target.is_constant
                        && target.space_id != 0
                        && memory_context
                            .noreturn_targets
                            .binary_search(&target.offset)
                            .is_ok()
                })
        })
}

/// The decoded instructions of one function, and the flow between them.
pub(super) struct FlowGraph<'a> {
    pub decoded: &'a BTreeMap<u64, Vec<PcodeOp>>,
    pub instruction_lengths: &'a BTreeMap<u64, u64>,
    /// The jump-table edges to follow; `None` when indirect branches are not
    /// followed.
    pub indirect_edges: Option<&'a BTreeMap<u64, Vec<u64>>>,
    pub entry_address: u64,
    /// How many bytes from the entry were decoded.
    pub window_len: usize,
    /// Where decoding starts.
    pub seeds: Vec<u64>,
}

/// What the flow reaches from the seeds of a [`FlowGraph`].
#[derive(Default)]
pub(super) struct Reach {
    pub reachable: BTreeSet<u64>,
    /// Addresses the flow goes to that have no instruction.
    unlifted: BTreeSet<u64>,
    /// Where branches go.
    branch_targets: BTreeSet<u64>,
    /// The reached instructions that fall through to each address.
    falls_from: HashMap<u64, Vec<u64>>,
}

impl FlowGraph<'_> {
    fn fallthrough(&self, address: u64) -> Result<u64> {
        let length = *self
            .instruction_lengths
            .get(&address)
            .ok_or_else(|| anyhow!("missing instruction length for 0x{:x}", address))?;
        checked_instruction_fallthrough(address, length)
    }

    fn holds(&self, address: u64) -> bool {
        internal_byte_offset(self.entry_address, self.window_len, address).is_some()
    }

    /// Whether what a call would return to, at `at`, is no code: running
    /// straight on from there, with no branch, call or return, reaches data,
    /// or only padding lies before a word that does not decode. Code never
    /// runs into its own data, so such a stretch is the pool behind a call
    /// that never returns, however its words decode.
    fn no_code_follows(
        &self,
        mut at: u64,
        is_data: impl Fn(u64) -> bool,
        failed: impl Fn(u64, bool) -> bool,
    ) -> Result<bool> {
        let mut only_padding = true;
        loop {
            if failed(at, true) {
                return Ok(false);
            }
            if is_data(at) {
                return Ok(true);
            }
            if failed(at, false) {
                return Ok(only_padding);
            }
            let Some(ops) = self.decoded.get(&at) else {
                return Ok(false);
            };
            let next = self.fallthrough(at)?;
            let (falls, branch) = instruction_successors(ops, next);
            let calls = ops
                .iter()
                .any(|op| matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd));
            if falls.is_none() || branch.is_some() || calls {
                return Ok(false);
            }
            // Padding is an instruction that does nothing, such as `nop`.
            only_padding &= ops.is_empty();
            at = next;
        }
    }

    /// Follow the flow, falling through none of the calls in `cut`.
    pub(super) fn reach(&self, cut: &BTreeSet<u64>) -> Result<Reach> {
        let mut reach = Reach::default();
        let mut queue: VecDeque<u64> = self.seeds.iter().copied().collect();
        while let Some(address) = queue.pop_front() {
            if reach.reachable.contains(&address) {
                continue;
            }
            let Some(ops) = self.decoded.get(&address) else {
                reach.unlifted.insert(address);
                continue;
            };
            reach.reachable.insert(address);
            let (falls, branches) = instruction_successors(ops, self.fallthrough(address)?);
            let inferred = self
                .indirect_edges
                .filter(|_| {
                    ops.last()
                        .is_some_and(|op| op.opcode == PcodeOpcode::BranchInd)
                })
                .and_then(|edges| edges.get(&address));
            for target in branches
                .into_iter()
                .chain(inferred.into_iter().flatten().copied())
            {
                if self.holds(target) {
                    reach.branch_targets.insert(target);
                    queue.push_back(target);
                }
            }
            if let Some(next) = falls.filter(|_| !cut.contains(&address)) {
                if self.holds(next) {
                    reach.falls_from.entry(next).or_default().push(address);
                    queue.push_back(next);
                }
            }
        }
        Ok(reach)
    }

    /// Judge the addresses in `failures`: the calls whose fall-through to cut,
    /// what the flow then reaches, and the first failure that lost an
    /// instruction.
    pub(super) fn judge(
        &self,
        failures: &[FunctionLiftError],
        memory_context: &DecodeMemoryContext,
    ) -> Result<(BTreeSet<u64>, Reach, Option<usize>)> {
        let everything = self.reach(&BTreeSet::new())?;
        let literals: Vec<(u64, u64)> = everything
            .reachable
            .iter()
            .filter_map(|address| self.decoded.get(address))
            .flat_map(|ops| fixed_address_reads(ops))
            .collect();
        // A word the code loads or the object file marks as data.
        let is_data = |at: u64| {
            literals
                .iter()
                .any(|&(start, len)| at.wrapping_sub(start) < len)
                || memory_context
                    .mapped_data
                    .iter()
                    .any(|&(start, end)| (start..end).contains(&at))
        };
        let failed = |at: u64, unimplemented: bool| {
            failures.iter().any(|failure| {
                failure.address == at && failure.unimplemented_mnemonic().is_some() == unimplemented
            })
        };

        // Nothing follows a call that never returns. That fact can be wrong --
        // a function merely named `panic` -- so the flow is cut only where
        // what follows shows itself to be no code. An `unimpl` instruction did
        // decode.
        let mut cut = BTreeSet::new();
        for &address in &everything.reachable {
            let Some(ops) = self.decoded.get(&address) else {
                continue;
            };
            if call_never_returns(address, ops, memory_context)
                && self.no_code_follows(self.fallthrough(address)?, is_data, failed)?
            {
                cut.insert(address);
            }
        }
        let reach = self.reach(&cut)?;

        // Data that control only falls into past a call, which may be one
        // that never returns. Straight-line code running into a word runs it:
        // an instruction written with `.word` is not data.
        let fallen_into_past_a_call = |at: u64| {
            let mut words = vec![at];
            let mut seen = BTreeSet::new();
            while let Some(word) = words.pop() {
                if !seen.insert(word) {
                    continue;
                }
                for &from in reach.falls_from.get(&word).into_iter().flatten() {
                    if is_data(from) && !reach.branch_targets.contains(&from) {
                        words.push(from);
                    } else if !self
                        .decoded
                        .get(&from)
                        .is_some_and(|ops| is_unconditional_call(ops))
                    {
                        return false;
                    }
                }
            }
            true
        };
        let lost = failures.iter().position(|failure| {
            let at = failure.address;
            if at == self.entry_address {
                return true;
            }
            if !reach.reachable.contains(&at) && !reach.unlifted.contains(&at) {
                return false;
            }
            // An `unimpl` instruction decoded, so it is not judged as data.
            let data = failure.unimplemented_mnemonic().is_none()
                && is_data(at)
                && !reach.branch_targets.contains(&at)
                && fallen_into_past_a_call(at);
            !data
        });
        Ok((cut, reach, lost))
    }
}

/// The `(address, length)` ranges one instruction reads at fixed addresses:
/// a literal pool entry, a table, a pointer slot.
pub(super) fn fixed_address_reads(ops: &[PcodeOp]) -> Vec<(u64, u64)> {
    let mut defs = HashMap::<Varnode, &PcodeOp>::new();
    let mut reads = Vec::new();
    for op in ops {
        // The first input of a direct transfer names code, not data.
        let skip = usize::from(matches!(
            op.opcode,
            PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::Call
        ));
        for input in op.inputs.iter().skip(skip) {
            if !input.is_constant
                && input.space_id != 0
                && input.space_id != RUST_SLEIGH_UNIQUE_SPACE_ID
                && !is_register_space_id(input.space_id)
            {
                reads.push((input.offset, u64::from(input.size)));
            }
        }
        if op.opcode == PcodeOpcode::Load {
            let pointer = op.inputs.get(1);
            let at =
                pointer.and_then(|vn| const_value(vn).or_else(|| eval_const_expr(vn, &defs, 0)));
            if let (Some(at), Some(output)) = (at, &op.output) {
                reads.push((at, u64::from(output.size)));
            }
        }
        if let Some(output) = &op.output {
            defs.insert(output.clone(), op);
        }
    }
    reads
}

impl DecodedPcodeFunction {
    /// The addresses at or past `end` that the lifted flow goes to and that
    /// were not lifted: a fall-through or a direct branch leaving a window
    /// that ends at `end`.
    pub fn flow_past(&self, end: u64, memory_context: &DecodeMemoryContext) -> Vec<u64> {
        self.flow_past_filtered(end, memory_context, true, false)
    }

    /// Fall-through targets past `end` from non-call, non-trap instructions.
    /// Unlike [`Self::flow_past`], this excludes direct/indirect tail-call
    /// branches as well as `Call`, `CallInd`, and `CallOther` so callers can
    /// report a function that silently runs off its byte boundary into the
    /// next symbol without flagging tail calls or unrecognized traps.
    pub fn fallthrough_past(&self, end: u64, memory_context: &DecodeMemoryContext) -> Vec<u64> {
        self.flow_past_filtered(end, memory_context, false, true)
    }

    /// The addresses of the instructions that end a block control reaches from
    /// the entry without going on behind a call or a trap.
    ///
    /// Either may never return, and the bytes do not tell: what lies behind
    /// one can be the literal pool of a function that ended there, and the
    /// words of a pool often decode. Where a fall-through out of the function
    /// is to be read as code that runs, it has to come from one of these. A
    /// conditional call does not stop the path that skips it.
    pub fn block_ends_reached_without_a_call(&self) -> BTreeSet<u64> {
        let blocks = &self.function.blocks;
        let position: HashMap<u32, usize> = blocks
            .iter()
            .enumerate()
            .map(|(position, block)| (block.index, position))
            .collect();
        let mut ends = BTreeSet::new();
        let mut seen = BTreeSet::new();
        // The entry block comes first.
        let mut queue: Vec<usize> = (0..blocks.len().min(1)).collect();
        while let Some(at) = queue.pop() {
            if !seen.insert(at) || always_calls_or_traps(&blocks[at].ops) {
                continue;
            }
            ends.extend(
                blocks[at]
                    .ops
                    .last()
                    .filter(|op| !is_call_or_trap(op))
                    .map(|op| op.address),
            );
            queue.extend(
                blocks[at]
                    .successors
                    .iter()
                    .filter_map(|index| position.get(index)),
            );
        }
        ends
    }

    fn flow_past_filtered(
        &self,
        end: u64,
        memory_context: &DecodeMemoryContext,
        include_branches: bool,
        exclude_calls_and_traps: bool,
    ) -> Vec<u64> {
        let mut by_instruction = BTreeMap::<u64, Vec<PcodeOp>>::new();
        for op in self.function.blocks.iter().flat_map(|block| &block.ops) {
            by_instruction
                .entry(op.address)
                .or_default()
                .push(op.clone());
        }
        let lifted = &self.reachable_instruction_addresses;
        let mut past = BTreeSet::new();
        for &address in lifted {
            let Some(&length) = self.instruction_lengths.get(&address) else {
                continue;
            };
            let Some(fallthrough) = address.checked_add(length) else {
                continue;
            };
            let ops = by_instruction.entry(address).or_default();
            ops.sort_by_key(|op| op.seq_num);
            let (falls, branches) = instruction_successors(ops, fallthrough);
            let blocked_by_call_or_trap =
                exclude_calls_and_traps && ops.last().is_some_and(is_call_or_trap);
            let falls = falls
                .filter(|_| !blocked_by_call_or_trap)
                .filter(|_| !call_never_returns(address, ops, memory_context));
            let branches = branches.filter(|_| include_branches);
            past.extend(
                [falls, branches]
                    .into_iter()
                    .flatten()
                    .filter(|&to| to >= end && lifted.binary_search(&to).is_err()),
            );
        }
        past.into_iter().collect()
    }
}

#[cfg(test)]
mod noreturn_syscall_tests {
    use super::*;

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 4,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn cst(val: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 0,
            offset: val,
            size,
            is_constant: true,
            constant_val: val as i64,
        }
    }

    fn op(
        addr: u64,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode,
            address: addr,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    fn linux_x64_spec() -> NoreturnSyscallSpec {
        NoreturnSyscallSpec {
            nr_reg_offset: 0,
            nr_reg_size: 8,
            numbers: vec![60, 231],
        }
    }

    #[test]
    fn exit_and_exit_group_prove_noreturn_while_write_and_join_do_not() {
        let spec = linux_x64_spec();
        let ids: BTreeSet<u32> = [5u32].into_iter().collect();
        let syscall_ops = vec![
            op(
                0x1005,
                PcodeOpcode::Copy,
                Some(reg(0x8, 8)),
                vec![cst(0x1007, 8)],
            ),
            op(0x1005, PcodeOpcode::CallOther, None, vec![cst(5, 4)]),
        ];

        // Positive: mov eax, 231; syscall
        let mut decoded = BTreeMap::new();
        let mut lengths = BTreeMap::new();
        decoded.insert(
            0x1000,
            vec![op(
                0x1000,
                PcodeOpcode::Copy,
                Some(reg(0, 8)),
                vec![cst(231, 8)],
            )],
        );
        lengths.insert(0x1000, 5);
        let targets = BTreeSet::from([0x1000]);
        assert!(is_noreturn_syscall_site(
            0x1005,
            &syscall_ops,
            &decoded,
            &lengths,
            &targets,
            &ids,
            &spec,
        )
        .is_some());

        // Positive: mov eax, 60; xor edi, edi; syscall
        let mut decoded_exit = BTreeMap::new();
        let mut lengths_exit = BTreeMap::new();
        decoded_exit.insert(
            0x1000,
            vec![op(
                0x1000,
                PcodeOpcode::Copy,
                Some(reg(0, 8)),
                vec![cst(60, 8)],
            )],
        );
        lengths_exit.insert(0x1000, 5);
        decoded_exit.insert(
            0x1005,
            vec![op(
                0x1005,
                PcodeOpcode::Copy,
                Some(reg(0x38, 8)),
                vec![cst(0, 8)],
            )],
        );
        lengths_exit.insert(0x1005, 2);
        let syscall_at_1007 = vec![op(0x1007, PcodeOpcode::CallOther, None, vec![cst(5, 4)])];
        let chain = is_noreturn_syscall_site(
            0x1007,
            &syscall_at_1007,
            &decoded_exit,
            &lengths_exit,
            &targets,
            &ids,
            &spec,
        )
        .expect("mov eax, 60; xor edi, edi; syscall must prove noreturn");
        assert!(chain.contains(&0x1005));

        // Negative: write (syscall 1)
        let mut decoded_write = BTreeMap::new();
        decoded_write.insert(
            0x1000,
            vec![op(
                0x1000,
                PcodeOpcode::Copy,
                Some(reg(0, 8)),
                vec![cst(1, 8)],
            )],
        );
        assert!(is_noreturn_syscall_site(
            0x1005,
            &syscall_ops,
            &decoded_write,
            &lengths,
            &targets,
            &ids,
            &spec,
        )
        .is_none());

        // Negative: branch target lands directly at syscall (bypassing mov eax, 231)
        let join_targets = BTreeSet::from([0x1000, 0x1005]);
        assert!(is_noreturn_syscall_site(
            0x1005,
            &syscall_ops,
            &decoded,
            &lengths,
            &join_targets,
            &ids,
            &spec,
        )
        .is_none());
    }
}
