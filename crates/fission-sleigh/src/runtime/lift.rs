mod dispatch_match;
mod dispatch_resolve;
mod flow;
mod jump_table;

use super::*;
#[cfg(test)]
use dispatch_match::{dispatch_at_branch, dispatch_at_branch_with};
pub use dispatch_resolve::{
    attach_inferred_indirect_edges, confirm_cfg_dependent_dispatches,
    confirm_cfg_dependent_dispatches_with_callee_saved, detach_indirect_edges,
    resolve_indirect_branch_dispatches, resolve_indirect_branch_dispatches_with_callee_saved,
    resolve_indirect_branch_targets, unresolved_indirect_branches, ResolvedDispatch,
};
#[cfg(test)]
use jump_table::{
    branchind_scaled_offset_table, eval_const_expr, scaled_offset_table_targets, ScaledOffsetTable,
};
use jump_table::{infer_branchind_jump_table_targets, resolve_straight_line_const_target};
use std::collections::{BTreeMap, VecDeque};

fn template_source_evidence_key(source: crate::compiler::CompiledTemplateSource) -> &'static str {
    match source {
        crate::compiler::CompiledTemplateSource::SpecDerived => "sla_construct_tpl",
        crate::compiler::CompiledTemplateSource::Unimplemented => "sla_unimpl",
    }
}

/// Why a function lift stopped: the instruction at `address` could not be
/// decoded, or has no p-code semantics. `cause` keeps the typed
/// [`RuntimeSleighError`] for callers that treat the reasons differently.
#[derive(Debug)]
pub struct FunctionLiftError {
    pub address: u64,
    pub cause: anyhow::Error,
}

impl FunctionLiftError {
    /// The function lift error behind `error`, when a lift stopped at an
    /// instruction.
    pub fn of(error: &anyhow::Error) -> Option<&Self> {
        error.downcast_ref()
    }

    /// The mnemonic, when the instruction decodes but its constructor is
    /// `unimpl`.
    pub fn unimplemented_mnemonic(&self) -> Option<&str> {
        match self.cause.downcast_ref::<RuntimeSleighError>() {
            Some(RuntimeSleighError::UnimplementedPcode { mnemonic, .. }) => Some(mnemonic),
            _ => None,
        }
    }
}

impl std::fmt::Display for FunctionLiftError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "decode failed at 0x{:x}: {:#}", self.address, self.cause)
    }
}

impl std::error::Error for FunctionLiftError {}

fn internal_byte_offset(entry_address: u64, bytes_len: usize, address: u64) -> Option<usize> {
    let rel = address.checked_sub(entry_address)?;
    let offset = usize_from_u64(rel)?;
    (offset < bytes_len).then_some(offset)
}

fn usize_from_u64(value: u64) -> Option<usize> {
    match usize::try_from(value) {
        Ok(value) => Some(value),
        Err(_) => None,
    }
}

fn u64_from_usize(value: usize) -> Option<u64> {
    match u64::try_from(value) {
        Ok(value) => Some(value),
        Err(_) => None,
    }
}

fn checked_shift_amount(value: u64) -> Option<u32> {
    match u32::try_from(value) {
        Ok(value) => Some(value),
        Err(_) => None,
    }
}

fn checked_slice_end(offset: usize, width: usize, len: usize) -> Option<usize> {
    let end = offset.checked_add(width)?;
    (end <= len).then_some(end)
}

fn direct_pcode_branch_target(op: &PcodeOp) -> Option<u64> {
    match op.opcode {
        PcodeOpcode::Branch | PcodeOpcode::CBranch => {
            let target = op.inputs.first()?;
            if target.is_constant || target.space_id == 0 || target.offset == 0 {
                None
            } else {
                Some(target.offset)
            }
        }
        _ => None,
    }
}

fn relative_pcode_target_seq(op: &PcodeOp, vn: &Varnode) -> Option<u32> {
    if vn.space_id != 0 || !vn.is_constant {
        return None;
    }
    let raw = if vn.offset != 0 {
        vn.offset as u32
    } else {
        vn.constant_val as u32
    };
    let delta = i32::from_le_bytes(raw.to_le_bytes());
    if delta == 0 {
        return None;
    }
    if delta > 0 {
        op.seq_num.checked_add(delta as u32)
    } else {
        op.seq_num.checked_sub(delta.unsigned_abs())
    }
}

fn instruction_cbranch_exits_to_fallthrough(ops: &[PcodeOp], fallthrough: u64) -> bool {
    let Some(last) = ops.last() else {
        return false;
    };
    if !matches!(
        last.opcode,
        PcodeOpcode::Return | PcodeOpcode::BranchInd | PcodeOpcode::Branch
    ) {
        return false;
    }
    ops[..ops.len() - 1]
        .iter()
        .filter(|op| op.opcode == PcodeOpcode::CBranch)
        .any(|op| {
            if direct_pcode_branch_target(op) == Some(fallthrough) {
                return true;
            }
            let Some(target) = op.inputs.first() else {
                return false;
            };
            let Some(target_seq) = relative_pcode_target_seq(op, target) else {
                return false;
            };
            !ops.iter().any(|candidate| candidate.seq_num == target_seq)
        })
}

fn enqueue_internal_target(
    queue: &mut VecDeque<u64>,
    entry_address: u64,
    bytes_len: usize,
    target: u64,
) {
    if internal_byte_offset(entry_address, bytes_len, target).is_some() && !queue.contains(&target)
    {
        queue.push_back(target);
    }
}

impl RuntimeSleighFrontend {
    pub fn lift_raw_pcode_function(
        &self,
        bytes: &[u8],
        entry_address: u64,
    ) -> Result<PcodeFunction> {
        Ok(self
            .lift_raw_pcode_function_with_contract(
                bytes,
                entry_address,
                DEFAULT_FUNCTION_INSTRUCTION_LIMIT,
            )?
            .function)
    }

    pub fn lift_raw_pcode_function_with_contract(
        &self,
        bytes: &[u8],
        entry_address: u64,
        instruction_limit: usize,
    ) -> Result<DecodedPcodeFunction> {
        self.lift_raw_pcode_function_with_decode_contract(
            bytes,
            entry_address,
            DecodeContract::strict_function(instruction_limit),
        )
    }

    pub fn lift_raw_pcode_function_with_decode_contract(
        &self,
        bytes: &[u8],
        entry_address: u64,
        contract: DecodeContract,
    ) -> Result<DecodedPcodeFunction> {
        self.lift_raw_pcode_function_with_decode_contract_and_memory_context(
            bytes,
            entry_address,
            contract,
            &DecodeMemoryContext::default(),
        )
    }

    pub fn lift_raw_pcode_function_with_decode_contract_and_memory_context(
        &self,
        bytes: &[u8],
        entry_address: u64,
        contract: DecodeContract,
        memory_context: &DecodeMemoryContext,
    ) -> Result<DecodedPcodeFunction> {
        self.lift_raw_pcode_function_with_context_and_memory_context(
            bytes,
            entry_address,
            contract,
            memory_context,
            None,
        )
    }

    pub fn lift_raw_pcode_function_with_context_and_memory_context(
        &self,
        bytes: &[u8],
        entry_address: u64,
        contract: DecodeContract,
        memory_context: &DecodeMemoryContext,
        initial_context_override: Option<PackedContextOverride>,
    ) -> Result<DecodedPcodeFunction> {
        self.lift_raw_pcode_function_impl(
            bytes,
            entry_address,
            contract,
            memory_context,
            initial_context_override,
            None,
        )
    }

    /// Lift as [`Self::lift_raw_pcode_function_with_context_and_memory_context`]
    /// and also return the instructions this lift decoded itself, with the bytes each read,
    /// for an [`InstructionReuse`].
    pub fn lift_raw_pcode_function_recording(
        &self,
        bytes: &[u8],
        entry_address: u64,
        contract: DecodeContract,
        memory_context: &DecodeMemoryContext,
        initial_context_override: Option<PackedContextOverride>,
    ) -> Result<(DecodedPcodeFunction, InstructionRecords)> {
        let mut records = InstructionRecords::default();
        let decoded = self.lift_raw_pcode_function_impl(
            bytes,
            entry_address,
            contract,
            memory_context,
            initial_context_override,
            Some(&mut records),
        )?;
        Ok((decoded, records))
    }

    fn lift_raw_pcode_function_impl(
        &self,
        bytes: &[u8],
        entry_address: u64,
        contract: DecodeContract,
        memory_context: &DecodeMemoryContext,
        initial_context_override: Option<PackedContextOverride>,
        mut records: Option<&mut InstructionRecords>,
    ) -> Result<DecodedPcodeFunction> {
        if bytes.is_empty() {
            bail!("No function bytes available at 0x{:x}", entry_address);
        }
        if contract.instruction_limit == 0 {
            bail!("instruction_limit must be > 0");
        }

        let little_endian = !matches!(
            registry::runtime_variant_for_entry_ref(&self.entry)
                .ok()
                .map(|variant| variant.endian),
            Some(RuntimeEndian::Big)
        );

        let mut decoded = BTreeMap::<u64, Vec<PcodeOp>>::new();
        let mut decoded_instruction_records = BTreeMap::<u64, DecodedInstruction>::new();
        let mut decoded_contexts = BTreeMap::<u64, PackedContextOverride>::new();
        let mut instruction_lengths = BTreeMap::<u64, u64>::new();
        let mut template_sources = BTreeMap::<u64, String>::new();
        let mut decode_counts = HashMap::<u64, usize>::new();
        let mut inferred_indirect_edges = BTreeMap::<u64, Vec<u64>>::new();
        let mut template_source_counts = BTreeMap::<String, usize>::new();
        let syscall_userop_ids: BTreeSet<u32> = memory_context
            .noreturn_syscall
            .as_ref()
            .and_then(|_| self.compiled_frontend())
            .map(|compiled| {
                compiled
                    .userops
                    .iter()
                    .filter(|(_, name)| is_supervisor_call_userop(name))
                    .map(|(&id, _)| id)
                    .collect()
            })
            .unwrap_or_default();
        let mut known_branch_targets = BTreeSet::<u64>::new();
        known_branch_targets.insert(entry_address);
        known_branch_targets.extend(memory_context.additional_decode_entries.iter().copied());
        known_branch_targets.extend(memory_context.jump_table_targets.iter().copied());
        known_branch_targets.extend(memory_context.flow_leaders.iter().copied());
        known_branch_targets.extend(memory_context.block_entry_hints.iter().copied());
        // Maps syscall instruction address -> interior addresses that must not
        // become branch targets for the straight-line constant proof to hold.
        let mut proven_noreturn_syscalls = BTreeMap::<u64, (u64, Vec<u64>)>::new();
        let base_context_override = initial_context_override;
        let flow_masks = self.flowing_context_masks();
        let mut context_overrides = BTreeMap::<u64, PackedContextOverride>::new();
        if let Some(override_bits) = initial_context_override {
            context_overrides.insert(entry_address, override_bits);
        }
        let mut queue = VecDeque::from([entry_address]);
        queue.extend(memory_context.additional_decode_entries.iter().copied());
        let mut stop_reason = DecodeStopReason::InputExhausted;
        // Judged once the flow is known: see `flow`.
        let mut failures = Vec::<FunctionLiftError>::new();

        while let Some(current) = queue.pop_front() {
            let pending_at_current = context_overrides.get(&current).copied();
            let context_override = match (base_context_override, pending_at_current) {
                (Some(base), Some(pending)) => Some(base.merge_override(pending)),
                (Some(base), None) => Some(base),
                (None, Some(pending)) => Some(pending),
                (None, None) => None,
            };

            let current_override_val = context_override.unwrap_or_default();
            if decoded.contains_key(&current) {
                if decoded_contexts.get(&current).copied().unwrap_or_default()
                    == current_override_val
                {
                    continue;
                }
            }

            let count = decode_counts.entry(current).or_insert(0);
            if *count >= 16 {
                continue;
            }
            *count += 1;

            if !decoded.contains_key(&current) && decoded.len() >= contract.instruction_limit {
                stop_reason = DecodeStopReason::InstructionLimit;
                break;
            }

            let Some(offset) = internal_byte_offset(entry_address, bytes.len(), current) else {
                continue;
            };
            let remaining = &bytes[offset..];

            decoded_contexts.insert(current, current_override_val);
            let reads = spine::compiled_table::LiftReads::default();
            let raw = match self
                .decode_instruction_and_lift_reading_in_window(
                    remaining,
                    current,
                    bytes,
                    entry_address,
                    context_override,
                    records.is_some().then_some(&reads),
                    Some(&decoded_contexts),
                )
                .and_then(|raw| {
                    self.require_semantics(current, &raw.3)?;
                    Ok(raw)
                }) {
                Ok(raw) => raw,
                Err(cause) => {
                    if !decoded.contains_key(&current) {
                        decoded_contexts.remove(&current);
                    }
                    failures.push(FunctionLiftError {
                        address: current,
                        cause,
                    });
                    continue;
                }
            };
            if let Some(records) = records.as_deref_mut() {
                if let Some(prefix) = reads.reproducible_prefix(raw.0.length, remaining.len()) {
                    records.push(
                        current,
                        context_override,
                        &remaining[..prefix],
                        raw.0.clone(),
                    );
                }
            }
            let (instruction, ins_ops, decoded_len, details) = raw;

            if decoded_len == 0 {
                bail!("decoder returned zero length at 0x{:x}", current);
            }
            let step = usize::try_from(decoded_len)?;
            if step > remaining.len() {
                bail!(
                    "decoded length {} exceeds available bytes {} at 0x{:x}",
                    step,
                    remaining.len(),
                    current
                );
            }

            // Remove old template source from counts if re-decoding
            if let Some(old_source) = template_sources.remove(&current) {
                if let Some(c) = template_source_counts.get_mut(&old_source) {
                    *c = c.saturating_sub(1);
                }
            }
            if let Some(source) = details.template_source {
                let src_key = template_source_evidence_key(source).to_string();
                *template_source_counts.entry(src_key.clone()).or_insert(0) += 1;
                template_sources.insert(current, src_key);
            }

            decoded_instruction_records.insert(current, instruction);
            // The flow length is the instruction plus the delay-slot instructions
            // its p-code already contains (`RuntimeExecutionDetails::delay_slot_bytes`,
            // the one fact the emulator's fall-through reads too): the fall-through
            // is past the slot, so the slot never runs a second time on its own.
            let flow_len = decoded_len
                .checked_add(u64::from(details.delay_slot_bytes))
                .ok_or_else(|| anyhow!("delay-slot flow length overflows at 0x{:x}", current))?;
            instruction_lengths.insert(current, flow_len);

            let terminal = ins_ops
                .last()
                .is_some_and(|op| contract.is_terminal_control_flow(op.opcode));
            let last_opcode = ins_ops.last().map(|op| op.opcode);
            let direct_target = ins_ops.last().and_then(direct_pcode_branch_target);
            let fallthrough = checked_instruction_fallthrough(current, flow_len)?;

            let cbranch_exits_to_fallthrough =
                instruction_cbranch_exits_to_fallthrough(&ins_ops, fallthrough);

            let mut next_flowing = pending_at_current.and_then(|p| p.retain_flow_mask(flow_masks));
            for &(target_addr, word_index, mask, value) in &details.pending_context_commits {
                if target_addr == current {
                    let flow_word = flow_masks.get(word_index as usize).copied().unwrap_or(0);
                    let flow_mask = mask & flow_word;
                    if flow_mask != 0 {
                        let entry = next_flowing.get_or_insert_with(PackedContextOverride::default);
                        entry.merge_commit_word(word_index, flow_mask, value)?;
                    }
                }
            }

            // Flowing context at a join. One address decodes under one
            // context, so predecessors that flow different values for the same
            // bit cannot all be honoured. The rule: each predecessor's flowed
            // bits are merged into the target's override as that predecessor
            // is processed (queue order from the entry, so deterministic); a
            // bit two predecessors disagree on takes the value of the one
            // processed last, and a change re-queues the target so it is
            // decoded again under the merged context (at most 16 decodes per
            // address). A predecessor that flows nothing leaves the target's
            // flowed bits as they are. Pinned by
            // `flowing_context_conflict_at_a_join_takes_the_last_predecessor`.
            let mut propagate_edge = |target: u64, queue: &mut VecDeque<u64>| {
                if let Some(flow) = next_flowing {
                    let entry = context_overrides.entry(target).or_default();
                    let old_entry = *entry;
                    *entry = entry.merge_override(flow);
                    if *entry != old_entry && !queue.contains(&target) {
                        queue.push_back(target);
                    }
                }
                enqueue_internal_target(queue, entry_address, bytes.len(), target);
            };

            let noreturn_syscall_chain =
                memory_context.noreturn_syscall.as_ref().and_then(|spec| {
                    flow::is_noreturn_syscall_site(
                        current,
                        &ins_ops,
                        &decoded,
                        &instruction_lengths,
                        &known_branch_targets,
                        &syscall_userop_ids,
                        spec,
                    )
                });

            let mut record_branch_target =
                |target: u64,
                 known_branch_targets: &mut BTreeSet<u64>,
                 proven_noreturn_syscalls: &mut BTreeMap<u64, (u64, Vec<u64>)>,
                 queue: &mut VecDeque<u64>| {
                    known_branch_targets.insert(target);
                    // If a newly discovered branch lands inside a previously
                    // assumed straight-line syscall-number sequence, drop that
                    // proof and resume decoding past the syscall.
                    let invalidated: Vec<u64> = proven_noreturn_syscalls
                        .iter()
                        .filter(|(_, (_, chain))| chain.contains(&target))
                        .map(|(&site, _)| site)
                        .collect();
                    for site in invalidated {
                        if let Some((site_fallthrough, _)) = proven_noreturn_syscalls.remove(&site)
                        {
                            enqueue_internal_target(
                                queue,
                                entry_address,
                                bytes.len(),
                                site_fallthrough,
                            );
                        }
                    }
                };

            match last_opcode {
                Some(PcodeOpcode::Branch) => {
                    if let Some(target) = direct_target {
                        record_branch_target(
                            target,
                            &mut known_branch_targets,
                            &mut proven_noreturn_syscalls,
                            &mut queue,
                        );
                        propagate_edge(target, &mut queue);
                    }
                    if cbranch_exits_to_fallthrough {
                        propagate_edge(fallthrough, &mut queue);
                    }
                }
                Some(PcodeOpcode::CBranch) => {
                    if let Some(target) = direct_target {
                        record_branch_target(
                            target,
                            &mut known_branch_targets,
                            &mut proven_noreturn_syscalls,
                            &mut queue,
                        );
                        propagate_edge(target, &mut queue);
                    }
                    propagate_edge(fallthrough, &mut queue);
                }
                Some(PcodeOpcode::Return) => {
                    if cbranch_exits_to_fallthrough {
                        propagate_edge(fallthrough, &mut queue);
                    } else if !contract.stop_at_indirect_branch {
                        let resolved = ins_ops.last().and_then(|op| op.inputs.first()).and_then(
                            |ret_target| {
                                resolve_straight_line_const_target(
                                    ret_target,
                                    &decoded,
                                    &instruction_lengths,
                                    &ins_ops,
                                    current,
                                    entry_address,
                                    bytes,
                                )
                            },
                        );
                        if let Some(target) = resolved {
                            // A later predecessor may enter after the defining write.
                            // Follow the candidate without replacing the return.
                            inferred_indirect_edges.insert(current, vec![target]);
                            record_branch_target(
                                target,
                                &mut known_branch_targets,
                                &mut proven_noreturn_syscalls,
                                &mut queue,
                            );
                            propagate_edge(target, &mut queue);
                        } else if stop_reason != DecodeStopReason::IndirectBranchHalt {
                            stop_reason = DecodeStopReason::TerminalControlFlow;
                        }
                    } else if stop_reason != DecodeStopReason::IndirectBranchHalt {
                        stop_reason = DecodeStopReason::TerminalControlFlow;
                    }
                }
                Some(PcodeOpcode::BranchInd) => {
                    if cbranch_exits_to_fallthrough {
                        propagate_edge(fallthrough, &mut queue);
                    }
                    if contract.stop_at_indirect_branch {
                        if !cbranch_exits_to_fallthrough {
                            stop_reason = DecodeStopReason::IndirectBranchHalt;
                        }
                    } else if let Some(branch_target) =
                        ins_ops.last().and_then(|op| op.inputs.first())
                    {
                        let inferred_targets = infer_branchind_jump_table_targets(
                            branch_target,
                            &decoded,
                            &instruction_lengths,
                            &ins_ops,
                            current,
                            entry_address,
                            bytes,
                            memory_context,
                            little_endian,
                        );
                        if !inferred_targets.is_empty() {
                            inferred_indirect_edges.insert(current, inferred_targets.clone());
                        }
                        for target in inferred_targets {
                            record_branch_target(
                                target,
                                &mut known_branch_targets,
                                &mut proven_noreturn_syscalls,
                                &mut queue,
                            );
                            propagate_edge(target, &mut queue);
                        }
                    }
                }
                _ if !terminal => {
                    if let Some(chain) = noreturn_syscall_chain {
                        proven_noreturn_syscalls.insert(current, (fallthrough, chain));
                        if stop_reason != DecodeStopReason::IndirectBranchHalt {
                            stop_reason = DecodeStopReason::TerminalControlFlow;
                        }
                    } else {
                        propagate_edge(fallthrough, &mut queue);
                    }
                }
                _ => {}
            }

            // Apply explicit target commits after flowing edge propagation so a
            // commit directly targeting `fallthrough` (e.g. `globalset(inst_next, ...)`)
            // or a jump target overrides any previously flowed bits.
            for (target_addr, word_index, mask, value) in &details.pending_context_commits {
                if *target_addr == current {
                    continue;
                }
                let entry = context_overrides.entry(*target_addr).or_default();
                let old_entry = *entry;
                entry.merge_commit_word(*word_index, *mask, *value)?;
                if *entry != old_entry
                    && (decoded.contains_key(target_addr) || queue.contains(target_addr))
                    && !queue.contains(target_addr)
                {
                    // Re-decode only a target control flow already reaches.
                    // A context commit from an instruction with no fall-through
                    // (`blink`, `bx lr`, `ret`) names inst_next textually but
                    // does not make the following bytes reachable.
                    queue.push_back(*target_addr);
                }
            }

            decoded.insert(current, ins_ops);
        }

        let graph = flow::FlowGraph {
            decoded: &decoded,
            instruction_lengths: &instruction_lengths,
            indirect_edges: (!contract.stop_at_indirect_branch).then_some(&inferred_indirect_edges),
            entry_address,
            window_len: bytes.len(),
            seeds: std::iter::once(entry_address)
                .chain(memory_context.additional_decode_entries.iter().copied())
                .collect(),
        };
        // A lift that met no failure keeps every fall-through except proven
        // noreturn syscalls.
        let mut noreturn_sites: BTreeSet<u64> = proven_noreturn_syscalls.keys().copied().collect();
        let reachable = if failures.is_empty() {
            graph.reach(&noreturn_sites)?.reachable
        } else {
            let (cut, reach, lost) = graph.judge(&failures, memory_context)?;
            if let Some(index) = lost {
                return Err(failures.swap_remove(index).into());
            }
            noreturn_sites.extend(cut);
            reach.reachable
        };

        decoded.retain(|addr, _| reachable.contains(addr));
        decoded_instruction_records.retain(|addr, _| reachable.contains(addr));
        inferred_indirect_edges.retain(|addr, _| reachable.contains(addr));
        template_sources.retain(|addr, _| reachable.contains(addr));
        instruction_lengths.retain(|addr, _| reachable.contains(addr));
        template_source_counts.clear();
        for src in template_sources.values() {
            *template_source_counts.entry(src.clone()).or_insert(0) += 1;
        }

        let mut reachable_instruction_addresses: Vec<u64> = reachable.iter().copied().collect();
        reachable_instruction_addresses.sort_unstable();
        let reachable_instruction_lengths = instruction_lengths.clone();
        let retained_inferred_indirect_edges = inferred_indirect_edges.clone();

        let instruction_count = decoded.len();
        let mut ops = Vec::new();
        let mut op_hosts = Vec::new();
        let mut global_seq: u32 = 0;
        for (host_addr, mut ins_ops) in decoded {
            for op in &mut ins_ops {
                op.seq_num = global_seq;
                global_seq = global_seq
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("p-code seq_num overflowed"))?;
                op_hosts.push(host_addr);
            }
            ops.extend(ins_ops);
        }

        if ops.is_empty() {
            bail!("failed to decode any instruction at 0x{:x}", entry_address);
        }

        let mut indirect_targets: BTreeSet<u64> = inferred_indirect_edges
            .values()
            .flatten()
            .copied()
            .collect();
        indirect_targets.extend(memory_context.jump_table_targets.iter().copied());
        // `additional_decode_entries`' own doc comment already promises this:
        // seeding it is supposed to be "required for a block to survive into
        // the final PcodeFunction", but surviving decode and reachability
        // pruning is not surviving into a block of its *own* -- without also
        // being a block leader here, a seeded address that decode reaches by
        // falling straight through from the previous one merges into that
        // block's linear instruction run instead of starting a new block.
        // That is exactly what a jump-table's case bodies do: dense,
        // contiguous, no gaps between them -- so a fixed point that resolved
        // a 12-case dispatch correctly (`resolve_indirect_branch_targets`,
        // `attach_inferred_indirect_edges`) still rendered one straight-line
        // block concatenating every case, because none of the 12 targets
        // were ever block leaders to begin with; there was nothing for the
        // attached successor edges to point at. Applies uniformly to the
        // other current use of `additional_decode_entries` too (LSDA landing
        // pads), which are exactly as much "a distinct entry point, not a
        // fallthrough continuation" as a switch case is.
        indirect_targets.extend(memory_context.additional_decode_entries.iter().copied());
        let indirect_targets_for_snapshot = indirect_targets.clone();

        let mut cfg_hints = InstructionCfgHints::from_memory_context(memory_context);
        cfg_hints.noreturn_callsites.extend(noreturn_sites);

        let mut function = PcodeFunction {
            blocks: build_cfg_blocks_with_hosts(
                entry_address,
                &reachable_instruction_addresses,
                &reachable_instruction_lengths,
                ops,
                &op_hosts,
                &indirect_targets,
                &retained_inferred_indirect_edges,
                &cfg_hints,
            ),
        };
        attach_inferred_indirect_edges(&mut function, &inferred_indirect_edges);
        function
            .validate()
            .map_err(|err| RuntimeSleighError::InvalidPcodeShape {
                language: self.entry.entry_id.clone(),
                reason: err.to_string(),
            })?;

        Ok(DecodedPcodeFunction {
            function,
            instructions: decoded_instruction_records.into_values().collect(),
            decoded_instructions: instruction_count,
            stop_reason,
            template_source_counts,
            reachable_instruction_addresses,
            instruction_lengths: reachable_instruction_lengths,
            inferred_indirect_edges: retained_inferred_indirect_edges,
            indirect_targets: indirect_targets_for_snapshot,
        })
    }
}

#[cfg(test)]
pub(super) mod tests;

#[cfg(test)]
mod scaled_offset_table_tests;

#[cfg(test)]
#[path = "lift_dispatch_cfg_tests.rs"]
mod dispatch_cfg_tests;

#[cfg(test)]
mod dispatch_tests;

#[cfg(test)]
mod label_branch_tests;
