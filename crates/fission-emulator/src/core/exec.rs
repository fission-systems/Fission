use super::Emulator;
use super::init::effective_decode_context;
use super::types::{
    GuestFault, GuestTrap, IS_INTERRUPTED, MAX_TB_INSNS, RunOutcome, TtdSeekRefused,
};
use crate::os::env::HleResult;
use crate::pcode::page_map::AccessKind;
use crate::snapshot::EmulatorSnapshot;
use crate::trace::TraceEntry;
use anyhow::Result;

/// A decoded translation block plus the flowing context after each
/// instruction, in the same order as `insns`. The interpreter publishes the
/// entry for the instruction it actually finishes on, so a page boundary,
/// breakpoint, watchpoint, budget slice, or single step carries the same bits
/// as an uninterrupted block.
pub(crate) struct CollectedTranslationBlock {
    pub(crate) insns: Vec<crate::block::GuestInsn>,
    pub(crate) flowing_after: Vec<Option<fission_sleigh::runtime::PackedContextOverride>>,
    pub(crate) entry_context: Option<fission_sleigh::runtime::PackedContextOverride>,
}

/// Whether `bytes` start with an opcode packers use to raise `#UD`: `ud2`, or
/// the reserved `0F 3F`.
fn is_x86_ud_opcode(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x0F, 0x3F]) || bytes.starts_with(&[0x0F, 0x0B])
}

impl Emulator {
    // ── Execution ─────────────────────────────────────────────────────────────

    /// Collect a multi-instruction TB starting at `self.pc`.
    ///
    /// `pub(crate)`: the single-step and budget-tail paths run slices of the
    /// same `GuestInsn` sequence rather than deciding where a block ends.
    pub(crate) fn collect_translation_block(&mut self) -> Result<CollectedTranslationBlock> {
        use crate::block::GuestInsn;
        use fission_pcode_ir::ir::PcodeOpcode;

        let mut out = Vec::new();
        let mut flowing_after = Vec::new();
        let mut crossbuild_contexts: std::collections::BTreeMap<
            u64,
            fission_sleigh::runtime::PackedContextOverride,
        > = std::collections::BTreeMap::new();
        let mut cur = self.pc;
        let page = cur & !0xFFF;
        let ram = self.state.ram_space();
        let flow_masks = self.sleigh.flowing_context_masks().to_vec();
        let entry_context = self.decode_context_at(self.pc);
        let mut flowing_override: Option<fission_sleigh::runtime::PackedContextOverride> =
            self.flowing_context;

        // Slots of a parallel packet run as one instruction (`crate::packet`).
        let packet_rule = crate::packet::PacketRule::for_language(self.arch.name);
        let mut slots: Vec<crate::packet::Slot> = Vec::new();
        let mut packet_start = cur;
        let mut packet_accesses_memory = false;

        // A packet, once begun, is collected whole.
        while !slots.is_empty() || out.len() < MAX_TB_INSNS {
            if slots.is_empty() && (cur & !0xFFF) != page {
                break;
            }
            // Stop before an already-cached block rather than decode its
            // instructions a second time into this one.
            if slots.is_empty() && !out.is_empty() && self.block_cache.lookup(cur).is_some() {
                break;
            }
            // And before a breakpoint, so the program counter lands exactly on
            // it at a block boundary where the run loop can see it. Not for the
            // first instruction: resuming from a breakpoint has to be able to
            // execute the instruction it stopped at.
            if slots.is_empty() && !out.is_empty() && self.is_breakpoint(cur) {
                break;
            }
            // User-mode HLE trampolines live at/above `0xFFFFFFF0_0000_0000`
            // (`os::windows::imports::MAGIC_BASE`, `os::linux::MAGIC_BASE`).
            // In full-system mode (`system_ram.is_some()`), higher-half kernel
            // text legitimately executes there (e.g. Linux x86-64 `-2 GiB` map).
            if self.state.system_ram.is_none() && cur >= 0xFFFFFFF0_00000000 {
                break;
            }

            let bytes_vec = self
                .state
                .read_space(ram, cur, 16)
                .map_err(|_| anyhow::anyhow!("Failed to fetch instruction bytes at 0x{:X}", cur))?;

            let pending = self.context_commit_overrides.get(&cur).copied();
            let decode_context = effective_decode_context(
                self.decode_context,
                &mut flowing_override,
                pending,
                &flow_masks,
            );
            let decode_error = |error: anyhow::Error| {
                anyhow::anyhow!("Decode/lift failed at 0x{:X}: {:#}", cur, error)
            };
            crossbuild_contexts.insert(cur, decode_context.unwrap_or_default());
            let (mut pcode_ops, inst_len, details) = match self
                .sleigh
                .decode_and_lift_with_context_override(&bytes_vec, cur, decode_context)
            {
                Ok(decoded) => decoded,
                Err(first_error) => {
                    // A CROSSBUILD decode may read words earlier in the same
                    // instruction packet (Hexagon). Retry with a window that
                    // includes the preceding bytes; if that cannot help, keep
                    // the original decode error. A packet may start on the
                    // previous page, which the window enters only when that
                    // page is executable too.
                    let page_base = cur & !0xFFF;
                    let floor = match page_base.checked_sub(1) {
                        Some(previous)
                            if self
                                .state
                                .page_map
                                .check_access(previous, AccessKind::Execute)
                                .is_ok() =>
                        {
                            page_base - 0x1000
                        }
                        _ => page_base,
                    };
                    if cur == floor {
                        return Err(decode_error(first_error));
                    }
                    let window_base = cur.saturating_sub(16).max(floor);
                    let retry = (|| -> Result<_> {
                        let window_len = usize::try_from(cur - window_base + 16)
                            .map_err(|_| anyhow::anyhow!("decode window length overflow"))?;
                        let window = self.state.read_space(ram, window_base, window_len)?;
                        let instruction_offset = usize::try_from(cur - window_base)
                            .map_err(|_| anyhow::anyhow!("decode instruction offset overflow"))?;
                        self.sleigh.decode_and_lift_in_window_with_context_history(
                            &window[instruction_offset..],
                            cur,
                            &window,
                            window_base,
                            decode_context,
                            &crossbuild_contexts,
                        )
                    })();
                    match retry {
                        Ok(decoded) => decoded,
                        Err(_) => {
                            // Stop the block before an architectural `#UD` opcode so
                            // earlier instructions (e.g. installing an SEH frame) run
                            // before the illegal-instruction trap is delivered.
                            if !out.is_empty()
                                && self.arch.name.starts_with("x86:")
                                && is_x86_ud_opcode(&bytes_vec)
                            {
                                break;
                            }
                            return Err(decode_error(first_error));
                        }
                    }
                }
            };

            let mut queued_commit = false;
            for &(target_addr, word_index, mask, value) in &details.pending_context_commits {
                let flow_word = flow_masks.get(word_index as usize).copied().unwrap_or(0);
                let flow_mask = mask & flow_word;
                if target_addr == cur && flow_mask != 0 {
                    let entry = flowing_override.get_or_insert_with(
                        fission_sleigh::runtime::PackedContextOverride::default,
                    );
                    entry.merge_commit_word(word_index, flow_mask, value)?;
                } else {
                    let entry = self
                        .context_commit_overrides
                        .entry(target_addr)
                        .or_default();
                    let old_entry = *entry;
                    entry.merge_commit_word(word_index, mask, value)?;
                    if *entry != old_entry {
                        queued_commit = true;
                    }
                }
            }
            if queued_commit {
                // A block decoded earlier at the target lacks this context.
                self.block_cache.flush_all();
            }

            let table = std::sync::Arc::as_ptr(&details.userops) as usize;
            if table != self.registered_userops {
                self.registered_userops = table;
                for (id, name) in details.userops.iter() {
                    self.userop_map.entry(*id).or_insert_with(|| name.clone());
                }
            }
            crate::masked_store::expand(
                &mut pcode_ops,
                &details.userops,
                self.state.unique_space(),
                ram,
            )?;

            // A delay-slot branch's p-code includes its slot instruction's
            // (MIPS/SPARC/SH/MicroBlaze), so falling through must step past
            // the slot too, or the slot runs a second time. The lifter reports
            // how many slot bytes it emitted; `inst_len` covers the branch alone.
            let total_len = inst_len.saturating_add(u64::from(details.delay_slot_bytes));
            let mut insn_pc = cur;
            let mut len = total_len;
            if let Some(rule) = packet_rule {
                let continues = rule.continues(cur, &bytes_vec, total_len, slots.len());
                if continues || !slots.is_empty() {
                    if slots.is_empty() {
                        packet_start = cur;
                    }
                    slots.push(crate::packet::Slot {
                        next_pc: cur.wrapping_add(total_len),
                        skips_rest: rule.skips_rest(&bytes_vec),
                        merges_into_packet: rule.merges_into_packet(&bytes_vec),
                        ops: std::mem::take(&mut pcode_ops),
                    });
                    if continues {
                        cur = cur.wrapping_add(total_len);
                        continue;
                    }
                    insn_pc = packet_start;
                    len = cur.wrapping_add(total_len).wrapping_sub(packet_start);
                    pcode_ops = crate::packet::combine(
                        packet_start,
                        std::mem::take(&mut slots),
                        self.state.register_space(),
                        self.state.unique_space(),
                    );
                }
            }
            packet_accesses_memory |= pcode_ops
                .iter()
                .any(|op| matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::Store));

            let terminates = pcode_ops.iter().any(|op| {
                matches!(
                    op.opcode,
                    PcodeOpcode::Call
                        | PcodeOpcode::CallInd
                        | PcodeOpcode::Return
                        | PcodeOpcode::BranchInd
                        | PcodeOpcode::Branch
                        | PcodeOpcode::CBranch
                ) && {
                    // Relative branches stay inside the insn; absolute exit the TB.
                    match op.opcode {
                        PcodeOpcode::Branch | PcodeOpcode::CBranch => {
                            let dest = &op.inputs[0];
                            !(dest.space_id == 0 || dest.is_constant)
                        }
                        _ => true,
                    }
                }
            });

            // With a watchpoint armed, end the block after any instruction
            // that touches memory. A block runs to its end before the loop
            // looks, so the stop would otherwise land wherever the block
            // happened to end: measured over 300 hits on the fixture, 209 of
            // them stopped between one and seven instructions past the
            // access. Ending here makes the block boundary *be* the
            // instruction boundary, so the machine stops exactly after the
            // access that tripped the watch.
            //
            // Only the memory instructions end a block, not every one, and
            // only while something is watching -- arming and disarming both
            // flush the block cache, so no block outlives the decision.
            let touches_memory = !self.watchpoints.is_empty() && packet_accesses_memory;
            packet_accesses_memory = false;

            out.push(GuestInsn {
                pc: insn_pc,
                len: len as u32,
                ops: pcode_ops,
            });
            flowing_after.push(flowing_override);
            cur = cur.wrapping_add(total_len);
            if terminates || touches_memory {
                break;
            }
        }

        if out.is_empty() {
            anyhow::bail!("TB collection produced no instructions at 0x{:X}", self.pc);
        }
        debug_assert_eq!(out.len(), flowing_after.len());
        Ok(CollectedTranslationBlock {
            insns: out,
            flowing_after,
            entry_context,
        })
    }

    /// Offer the `#UD` raised at `pc` to the OS (a 32-bit Windows guest
    /// dispatches it to its SEH chain). `true` when a handler has control.
    fn deliver_illegal_instruction(&mut self, pc: u64) -> bool {
        let os = std::sync::Arc::clone(&self.os);
        match os.dispatch_illegal_instruction(self, pc) {
            Ok(Some(handler_pc)) => {
                self.pc = handler_pc;
                true
            }
            Ok(None) => false,
            Err(error) => {
                tracing::warn!("cannot deliver #UD at 0x{pc:X}: {error:#}");
                false
            }
        }
    }

    /// [`Self::collect_translation_block`] for the run loop: an undecodable
    /// `#UD` opcode goes to the OS, and `None` means a handler has control.
    fn collect_block_or_raise(&mut self) -> Result<Option<CollectedTranslationBlock>> {
        let error = match self.collect_translation_block() {
            Ok(collected) => return Ok(Some(collected)),
            Err(error) => error,
        };
        if self.arch.name.starts_with("x86:") {
            let ram = self.state.ram_space();
            let undefined = self
                .state
                .read_space_readonly(ram, self.pc, 2)
                .is_ok_and(|bytes| is_x86_ud_opcode(&bytes));
            if undefined && self.deliver_illegal_instruction(self.pc) {
                // The raising instruction counts, as a decoded `ud2` does:
                // a handler that raises again must still reach the budget.
                self.inst_count = self.inst_count.saturating_add(1);
                return Ok(None);
            }
        }
        self.metrics.decode_errors += 1;
        self.trace.push(TraceEntry::DecodeError {
            pc: self.pc,
            reason: error.to_string(),
        });
        Err(error)
    }

    pub fn run_instruction(&mut self) -> Result<bool> {
        if self.halt_requested {
            return Ok(false);
        }
        if self.unpack_block_entry_stop() {
            return Ok(false);
        }

        if self.snapshot_triggers.contains(&self.pc) {
            tracing::info!("Triggering snapshot at PC=0x{:X}", self.pc);
            let snapshot = EmulatorSnapshot::capture(self, self.pc);
            self.snapshots.push(snapshot);
            self.snapshot_triggers.retain(|&addr| addr != self.pc);
        }

        // A debugger's step is one instruction. Both paths below run a whole
        // translation block -- that is the point of them -- so a step takes
        // the collected block and interprets only its first instruction.
        // Decoding a block to run one of it is wasteful and is the right
        // trade: stepping happens at human speed.
        if self.single_step {
            if let Some(fault) = self.fetch_fault() {
                return self.deliver_fetch_fault(fault);
            }
            let Some(block) = self.collect_block_or_raise()? else {
                return Ok(!self.halt_requested);
            };
            return self.run_block_interpreted(
                &block.insns[..1],
                &block.flowing_after[..1],
                block.entry_context,
            );
        }

        // An instruction budget means exactly that many instructions. A block
        // holds up to `MAX_TB_INSNS` and runs whole -- the p-code fuse that can
        // end one early is compiled only into blocks with a backward branch or
        // a checked memory access -- so with fewer left than a block holds,
        // run only what is left. It is the last few instructions of a budgeted
        // run, and the interpreter runs a slice of a block as the debugger's
        // step already does.
        if let Some(limit) = self.max_inst {
            let remaining = limit.saturating_sub(self.inst_count);
            if remaining < MAX_TB_INSNS as u64 {
                if let Some(fault) = self.fetch_fault() {
                    return self.deliver_fetch_fault(fault);
                }
                let Some(block) = self.collect_block_or_raise()? else {
                    return Ok(!self.halt_requested);
                };
                let take = (remaining as usize).clamp(1, block.insns.len());
                return self.run_block_interpreted(
                    &block.insns[..take],
                    &block.flowing_after[..take],
                    block.entry_context,
                );
            }
        }

        // ─── Translation block path ───────────────────────────────────────────
        //
        //   1. Cache hit  → interpret the decoded block.
        //   2. Cache miss → decode the block, cache it, interpret it.

        let entry_context = self.decode_context_at(self.pc);
        if let Some(block) = self
            .block_cache
            .lookup(self.pc)
            .filter(|block| block.entry_context() == entry_context)
        {
            if block.self_loop && self.skip_self_loop() {
                return Ok(!self.halt_requested);
            }
            self.metrics.tbs_cache_hits += 1;
            // The cached block's revision is the one this execution reports;
            // `notify_block` takes it from here. Not written back into
            // `latest_block_revisions` on every hit: that insert cost 7% of an
            // emulation-bound run, and the map only answers for blocks run
            // without a cached revision.
            self.active_block_revision = self.block_cache.block_revision(self.pc);
            return self.run_prepared_interpreted(&block);
        }

        // Checked on a cache miss only: a cached block's page was executable
        // when it was decoded, and unmapping or reprotecting it drops the
        // block.
        if let Some(fault) = self.fetch_fault() {
            return self.deliver_fetch_fault(fault);
        }
        let Some(collected) = self.collect_block_or_raise()? else {
            return Ok(!self.halt_requested);
        };
        let CollectedTranslationBlock {
            insns,
            flowing_after,
            entry_context,
        } = collected;
        let start_pc = insns[0].pc;
        let code_revision = if !self.observers.is_empty() {
            let shape: Vec<(u64, u32)> = insns.iter().map(|i| (i.pc, i.len)).collect();
            let rev = self.resolve_code_revision(start_pc, &insns);
            self.notify_translate_revision(rev, &shape);
            Some(rev)
        } else {
            None
        };

        self.active_block_revision = code_revision;
        let block = std::sync::Arc::new(crate::interp::PreparedBlock::new_with_flow(
            insns,
            flowing_after,
            entry_context,
            self.state.register_space(),
            self.state.unique_space(),
        )?);
        self.block_cache.insert(start_pc, block.clone());
        if let Some(rev) = code_revision {
            self.block_cache.set_block_revision(start_pc, rev);
        }
        self.run_prepared_interpreted(&block)
    }

    /// Spend the instruction budget on a block that branches to itself and
    /// does nothing else, at once instead of one iteration per pass of the
    /// run loop.
    ///
    /// Each iteration leaves the machine as it found it except for the
    /// instruction, p-code-op and block-cache-hit counts, so adding those up
    /// front is the same run. It stops short of the budget by what the run
    /// loop's budget tail takes (`MAX_TB_INSNS - 1` instructions), which
    /// then runs as it always did. Declined whenever anything could see or
    /// end an iteration in between: no budget, a deadline, a breakpoint at
    /// the block, block or instruction observers, a TTD recording, or a
    /// pending signal. Returns whether it skipped anything.
    fn skip_self_loop(&mut self) -> bool {
        let Some(limit) = self.max_inst else {
            return false;
        };
        let tail = MAX_TB_INSNS as u64 - 1;
        let remaining = limit.saturating_sub(self.inst_count);
        if remaining <= tail
            || self.deadline.is_some()
            || self.observe.block
            || self.observe.insn
            || self.is_breakpoint(self.pc)
            || (self.ttd_snapshot_interval > 0 && self.ttd.is_recording())
            || self.signals.pending_mask() != 0
            || self.pc_override.is_some()
            || self.sym_stop_requested
        {
            return false;
        }
        let skipped = remaining - tail;
        self.inst_count += skipped;
        self.pcode_ops = self.pcode_ops.saturating_add(skipped);
        self.metrics.tbs_cache_hits = self.metrics.tbs_cache_hits.saturating_add(skipped);
        true
    }

    /// A block stopped on a memory fault a callback recorded.
    fn memory_fault_after_block(&mut self, message: String) -> Result<bool> {
        match self.memory_fault_guest.take() {
            Some(fault) => self.deliver_memory_fault(fault, message),
            None => {
                self.metrics.exit_reason = Some("memory_fault".into());
                Err(anyhow::anyhow!(message))
            }
        }
    }

    /// Interpret one block and settle `pc`, matching `run_instruction`'s
    /// contract: `Ok(false)` means the run should stop.
    fn run_block_interpreted(
        &mut self,
        insns: &[crate::block::GuestInsn],
        flowing_after: &[Option<fission_sleigh::runtime::PackedContextOverride>],
        entry_context: Option<fission_sleigh::runtime::PackedContextOverride>,
    ) -> Result<bool> {
        let block = crate::interp::PreparedBlock::new_with_flow(
            insns.to_vec(),
            flowing_after.to_vec(),
            entry_context,
            self.state.register_space(),
            self.state.unique_space(),
        )?;
        self.run_prepared_interpreted(&block)
    }

    fn run_prepared_interpreted(&mut self, block: &crate::interp::PreparedBlock) -> Result<bool> {
        use crate::interp::InterpExit;
        let insns = &block.insns[..];
        if !self.observers.is_empty() && !insns.is_empty() {
            let entry_pc = insns[0].pc;
            if self
                .active_block_revision
                .is_none_or(|rev| rev.entry_pc != entry_pc)
            {
                let rev = self.resolve_code_revision(entry_pc, insns);
                let shape: Vec<(u64, u32)> = insns.iter().map(|i| (i.pc, i.len)).collect();
                self.notify_translate_revision(rev, &shape);
                self.active_block_revision = Some(rev);
            }
        }
        self.isa_mode_committed = false;
        let exit_result = self.interpret_prepared_block(block);
        if let Some(flowing) = block.flowing_after_pc(self.current_instruction_pc()) {
            self.flowing_context = flowing;
            // `flowing_after` was recorded at decode time, before a mode the
            // block committed while running.
            if self.isa_mode_committed {
                self.drop_flowing_isa_mode();
            }
        }
        let exit = match exit_result {
            Ok(exit) => exit,
            Err(error) => {
                self.finish_block_observation(true);
                // The evaluator's own access failed. Name the instruction.
                let pc = self.current_instruction_pc();
                if matches!(
                    error.downcast_ref::<GuestTrap>(),
                    Some(GuestTrap::InvalidInstruction { .. })
                ) && self.deliver_illegal_instruction(pc)
                {
                    self.unpack_note_block_exit(block.entry_pc(), false, false);
                    return Ok(!self.halt_requested);
                }
                if self.memory_fault.is_none() {
                    if let Some(fault) = GuestFault::from_error(pc, &error) {
                        self.metrics.memory_faults = self.metrics.memory_faults.saturating_add(1);
                        let message =
                            format!("memory access failed at guest PC 0x{pc:X}: {error:#}");
                        return self.deliver_memory_fault(fault, message);
                    }
                }
                return Err(error.context(format!("at guest PC 0x{pc:X}")));
            }
        };
        let faulted = self.memory_fault.is_some();
        self.finish_block_observation(faulted);
        if let Some(error) = self.memory_fault.take() {
            return self.memory_fault_after_block(error);
        }
        let pc_override = self.pc_override.take();
        let had_pc_override = pc_override.is_some();
        let was_fallthrough = matches!(&exit, InterpExit::FallThrough(_));
        let exited_via_call = std::mem::take(&mut self.last_branch_was_call);
        match exit {
            InterpExit::Branch(pc) | InterpExit::FallThrough(pc) => {
                self.pc = pc_override.unwrap_or(pc);
                self.unpack_note_block_exit(
                    block.entry_pc(),
                    was_fallthrough && !had_pc_override,
                    exited_via_call && !was_fallthrough,
                );
                Ok(!self.halt_requested)
            }
            InterpExit::PrefixCall(site) => {
                self.pc = site;
                self.pending_prefix_call_stop = Some(site);
                self.unpack_note_block_exit(block.entry_pc(), false, false);
                Ok(false)
            }
            InterpExit::Halt => {
                // Leave `pc` just past the instruction that halted. It used to
                // be past the last instruction of the slice that ran, which
                // is the halting instruction only when it ends the slice: a
                // whole block, an instruction-budget tail and a debugger's
                // single step then left three different program counters for
                // one halted machine, and a seek to the halted step answered
                // with whichever run reached it. The halting instruction is
                // the same instruction however the run was cut.
                self.pc = self.current_instruction_fallthrough();
                self.unpack_note_block_exit(block.entry_pc(), false, false);
                Ok(false)
            }
        }
    }

    /// Run until something stops the machine, and say what did.
    ///
    /// [`Self::run`] discards the outcome, which is fine for a sandbox run
    /// that only wants the final state and not fine for a debugger front
    /// end, which has to tell a breakpoint from a finished program.
    pub fn resume(&mut self) -> Result<RunOutcome> {
        self.run_on_timeline(None)
    }

    pub fn run(&mut self) -> Result<()> {
        self.resume()?;
        Ok(())
    }

    /// Like [`Self::run`], but also stops the moment `self.pc == stop_pc` --
    /// e.g. the sentinel return address a caller wrote to the link
    /// register/stack before jumping into a function, to drive "call just
    /// this one function" without reimplementing `run`'s HLE-trap/signal/TTD
    /// handling in a parallel loop (a called function may legitimately
    /// trigger the HLE-trap path itself, e.g. an internal `memcpy`/`malloc`
    /// call).
    pub fn run_until_pc(&mut self, stop_pc: u64) -> Result<RunOutcome> {
        self.run_on_timeline(Some(stop_pc))
    }

    /// [`Self::run_inner`], and what it means for the recording: a run that
    /// went over a recorded change without it is the timeline from there on,
    /// also when it ended in an error. A replay of the recording is not.
    pub(super) fn run_on_timeline(&mut self, stop_pc: Option<u64>) -> Result<RunOutcome> {
        let result = self.run_inner(stop_pc);
        if self.ttd_replaying || self.replay_quiet {
            return result;
        }
        if let Some(step) = self.ttd_missed_change() {
            self.ttd_drop_from(step);
        }
        result
    }

    pub(super) fn run_inner(&mut self, stop_pc: Option<u64>) -> Result<RunOutcome> {
        tracing::info!("Sandbox execution started at PC=0x{:X}", self.pc);
        self.halt_requested = false;
        self.memory_fault = None;
        self.memory_fault_guest = None;
        self.pcode_budget_pc = None;
        self.watch_hit = None;
        let mut started = false;
        let mut seek_settle_dispatches = 0u64;
        let outcome = loop {
            if IS_INTERRUPTED.load(std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!("Execution interrupted by Ctrl+C (SIGINT). Halting safely.");
                break RunOutcome::Interrupted;
            }
            if let Some(deadline) = self.deadline {
                if std::time::Instant::now() >= deadline {
                    tracing::warn!("Execution deadline exceeded. Halting safely.");
                    // `Interrupted` is also Ctrl+C; the report says which.
                    if self.metrics.exit_reason.is_none() {
                        self.metrics.exit_reason = Some("deadline".into());
                    }
                    break RunOutcome::Interrupted;
                }
            }
            // A signal made deliverable by something that retired no
            // instruction (a zero-instruction HLE call, a task switch) or by
            // the host before the run: delivered before the next instruction,
            // as on return to user mode.
            let frames_before = self.signals.frames.len();
            if self.signals.pending_mask() != 0
                && !self.halt_requested
                && !self.deliver_pending_signals()?
            {
                break if self.exit_signal.is_some() {
                    RunOutcome::ProcessExited
                } else {
                    RunOutcome::LoopExit
                };
            }
            // A delivery that entered a handler arrived at its entry: that is
            // a new address, not the one a `continue` from a breakpoint is
            // leaving, so a breakpoint on the handler entry is honoured even
            // on this run's first iteration.
            if self.signals.frames.len() > frames_before {
                started = true;
            }
            if let Some(target) = stop_pc {
                if self.pc == target {
                    break RunOutcome::Returned;
                }
            }
            if let Some(allowed) = &self.allowed_code_pcs
                && !allowed.contains(&self.pc)
            {
                self.halt_requested = true;
                break RunOutcome::Halted;
            }
            if self.halt_requested {
                break RunOutcome::Halted;
            }
            // Not on the way in: `continue` from a breakpoint has to be able
            // to leave the address it stopped at. Armed after the first check
            // rather than after the first executed instruction, so an
            // iteration that only rewrites the PC (an HLE `JumpTo`) still
            // arms it.
            // A seek's replay of recorded history: a breakpoint it passes is
            // not a stop. Breakpoints stay set for the next run.
            if started
                && !self.ttd_replaying
                && !self.seek_is_settling()
                && self.is_breakpoint(self.pc)
                && !self.prefix_call_sites.contains(&self.pc)
            {
                break RunOutcome::HitBreakpoint(self.pc);
            }
            started = true;
            if self.sym_stop_requested && !self.seek_is_settling() {
                tracing::debug!(
                    "Symbolic gate stop at PC=0x{:X} ({} events)",
                    self.pc,
                    self.sym_events.len()
                );
                break RunOutcome::SymGate;
            }

            if let Some(limit) = self.max_inst {
                if self.inst_count >= limit && !(self.ttd_seek_run && self.pc_is_hle_stub()) {
                    tracing::warn!("Instruction limit ({}) reached. Halting.", limit);
                    break RunOutcome::HitBudget;
                }
                // The p-code fuse (`pcode_budget`) only ends the *block* it
                // fires in, and every later block then exits at its own first
                // op and returns its fall-through -- so the run walks forward
                // through memory until it decodes something that is not code
                // and blames that address. A real one put 21 KB between the
                // symptom and the cause.
                //
                // Ending the run is not enough on its own: ending it *quietly*
                // turns a loud wrong answer into no answer, and this fuse only
                // trips on a defect. `max_inst` is a bound the caller asked
                // for; spending 2048 p-code ops per instruction of it is a
                // lifter or emulator bug -- so it is an error, and it names the
                // block, which is the thing worth knowing.
                if let Some(at) = self.pcode_budget_pc {
                    if self.metrics.exit_reason.is_none() {
                        self.metrics.exit_reason = Some("pcode_budget".into());
                    }
                    self.metrics.stop_pc = at;
                    anyhow::bail!(
                        "p-code budget ({}) exhausted in the block at 0x{:X} after \
                         {} guest instructions -- one instruction is looping",
                        crate::interp::pcode_budget(limit),
                        at,
                        self.inst_count
                    );
                }
            }

            if !self.blocked_syscall_events.is_empty() {
                self.flush_resumed_blocked_syscall();
            }

            // ── HLE Trap Check (before fetch/compile — magic is not code) ────
            let gateway = crate::os::linux::parisc::is_gateway_entry(self);
            if gateway || (self.pc >= self.magic_range.0 && self.pc < self.magic_range.1) {
                // A seek whose budget is spent keeps dispatching the stubs it
                // stands on (see the budget check above); bound the chain.
                if self.ttd_seek_run && self.max_inst.is_some_and(|l| self.inst_count >= l) {
                    seek_settle_dispatches += 1;
                    if seek_settle_dispatches > self.seek_settle_dispatch_limit {
                        return Err(TtdSeekRefused::HleSettleUnbounded {
                            step: self.inst_count,
                            pc: self.pc,
                            dispatches: seek_settle_dispatches - 1,
                        }
                        .into());
                    }
                }
                let magic = self.pc;
                let func_name = if gateway {
                    "gateway".to_string()
                } else {
                    let opt = self.os.resolve_stub(&self.binary, magic);
                    opt.unwrap_or_else(|| format!("Unknown@0x{:X}", magic))
                };

                self.trace.push(crate::trace::TraceEntry::HleDispatch {
                    pc: magic,
                    func_name: func_name.clone(),
                });
                // A seek settling on this stub ends at its step whatever the
                // stub touches, as a block's hit does not end it either.
                let settling = self.seek_is_settling();
                // The gateway page is the kernel, not an import: what it leaves
                // unanswered is not varied, so the run stays unproven.
                let dispatched = if gateway { None } else { self.before_import() };
                let result = if gateway {
                    crate::os::linux::parisc::enter_gateway(self)?
                } else {
                    self.dispatch_hle_observed(magic, &func_name)?
                };
                self.vary_import(dispatched, &result)?;

                match result {
                    HleResult::Deadlock => {
                        self.metrics.exit_reason = Some("guest_deadlock".into());
                        self.halt_requested = true;
                        break RunOutcome::Halted;
                    }
                    HleResult::Schedule => {
                        self.pc = self.pc_override.take().unwrap_or(self.pc);
                        self.task_switch_requested = false;
                    }
                    HleResult::Halt(code) => {
                        // The OS layer has always reported the guest's exit
                        // code here and this dropped it on the floor, so
                        // "the program exited" could not be followed by
                        // "with what".
                        self.exit_code = Some(code);
                        self.halt_requested = true;
                        break RunOutcome::ProcessExited;
                    }
                    HleResult::Continue => {
                        self.simulate_return_for(&func_name)?;
                        self.note_transfer(self.pc);
                    }
                    HleResult::JumpTo(pc) => {
                        self.pc = pc;
                    }
                    HleResult::Unimplemented(name) => {
                        // The PC stays on the import, so a resume dispatches
                        // it again. The call site is the guest instruction
                        // that entered it: the call, or the PLT jump the
                        // call went through.
                        self.metrics.stop_pc = magic;
                        break RunOutcome::Unimplemented {
                            name,
                            call_site: self.current_instruction_pc(),
                        };
                    }
                }
                // A stub that leaves a signal deliverable (a raise, a task
                // switch to a task with one pending) delivers it before any
                // stop, as the loop-top delivery would for a run that went
                // on: a debugger step onto a stub must not stop with a
                // signal undelivered, or the machine it stops at is one no
                // unbounded run has.
                if self.signals.pending_mask() != 0
                    && !self.halt_requested
                    && !self.deliver_pending_signals()?
                {
                    break if self.exit_signal.is_some() {
                        RunOutcome::ProcessExited
                    } else {
                        RunOutcome::LoopExit
                    };
                }
                // A stub's write to a watched range stops here, after the
                // stub has returned, as a store stops after its instruction.
                // Outside a settling seek a hit still pending is the stub's:
                // one from the block before would have stopped that block.
                if let Some(hit) = &self.watch_hit
                    && !settling
                {
                    if self.ttd_replaying {
                        // A seek re-executes recorded history: a watched
                        // write it passes is not a new event to stop for.
                        self.watch_hit = None;
                    } else {
                        break RunOutcome::HitWatchpoint(hit.clone());
                    }
                }
                if self.single_step {
                    break RunOutcome::Stepped;
                }
                continue;
            }

            if !self.run_instruction()? {
                if let Some(site) = self.pending_prefix_call_stop.take() {
                    break RunOutcome::HitBreakpoint(site);
                }
                // `run_instruction` returns `Ok(!self.halt_requested)`
                // (see its doc), so `Ok(false)` means EITHER a genuine
                // execution failure OR a clean halt set *during* this call --
                // a `syscall(exit_group)` inline in the block reaches
                // `halt_requested` through `call_other`,
                // which this same iteration never otherwise checks before
                // breaking. Misreading that as `LoopExit` (the pre-existing
                // behaviour) mislabels every statically linked binary's
                // ordinary exit as a failure: `smoke_ci_fixture_hello_sys`'s
                // own `exit=Some("loop_exit")` was this, on a binary that
                // halted perfectly cleanly. `exit_code` (set alongside
                // `halt_requested` on the same `HleResult::Halt` arm) is the
                // signal that this was a real process exit rather than some
                // other halt_requested trigger with no captured code.
                break if self.halt_requested {
                    if self.exit_code.is_some() || self.exit_signal.is_some() {
                        RunOutcome::ProcessExited
                    } else {
                        RunOutcome::Halted
                    }
                } else {
                    RunOutcome::LoopExit
                };
            }

            // ── Pending Linux signals: the instruction boundary the block
            // ended at (the interpreter ends a block right after an
            // instruction that left a signal deliverable) ────────────────────
            if !self.deliver_pending_signals()? {
                break if self.exit_signal.is_some() {
                    RunOutcome::ProcessExited
                } else {
                    RunOutcome::LoopExit
                };
            }
            if self.halt_requested {
                break RunOutcome::Halted;
            }
            if let Some(hit) = &self.watch_hit
                && !self.seek_is_settling()
            {
                if self.ttd_replaying {
                    // Replayed history, as above.
                    self.watch_hit = None;
                } else {
                    break RunOutcome::HitWatchpoint(hit.clone());
                }
            }
            if self.single_step {
                break RunOutcome::Stepped;
            }

            // TTD: record a snapshot every N instructions.
            if self.ttd_snapshot_interval > 0
                && self.ttd.is_recording()
                && self.inst_count > 0
                // `inst_count` advances per instruction inside a block
                // but this runs between blocks, so ask whether a boundary was
                // crossed since the last snapshot, not whether the count sits
                // exactly on one.
                && self.inst_count / self.ttd_snapshot_interval
                    > self.ttd_last_snapshot_inst / self.ttd_snapshot_interval
            {
                self.record_ttd_snapshot();
            }
        };
        // The machine a run halts at is a step too: a seek to it restores
        // the halted machine instead of replaying (a replay would run on
        // past the exit). Recorded whenever the run halts, even where an
        // interval snapshot already sits at this step: a halt that retires no
        // instruction (an HLE exit) leaves the step and the program counter
        // as they were, so the earlier snapshot is the machine *before* the
        // exit. Recording over it merges (`record_ttd_snapshot` keeps its
        // memory writes) and replaces the registers and runtime state with
        // the halted ones, so the answer does not depend on where the
        // interval fell.
        if self.ttd_snapshot_interval > 0
            && self.ttd.is_recording()
            && matches!(outcome, RunOutcome::Halted | RunOutcome::ProcessExited)
            && self.halt_requested
        {
            self.record_ttd_snapshot();
        }
        if self.ttd.is_recording() {
            let stats = self.ttd.stats();
            tracing::info!(
                "TTD recording stopped: {} snapshots, ~{} bytes",
                stats.count,
                stats.memory_bytes
            );
        }
        if !self.ttd_replaying {
            self.ttd_furthest_step = self.ttd_furthest_step.max(self.inst_count);
        }
        self.metrics.instructions = self.inst_count;
        self.metrics.stop_pc = self.pc;
        self.metrics.reg_cache_hits = self.state.reg_cache_hits;
        self.metrics.reg_cache_misses = self.state.reg_cache_misses;
        if self.metrics.exit_reason.is_none() {
            self.metrics.exit_reason = Some(match &outcome {
                RunOutcome::Halted | RunOutcome::ProcessExited => "halt".into(),
                RunOutcome::SymGate => "sym_gate".into(),
                RunOutcome::HitBudget => "max_inst".into(),
                RunOutcome::Returned => "returned".into(),
                RunOutcome::Interrupted => "interrupted".into(),
                RunOutcome::LoopExit => "loop_exit".into(),
                RunOutcome::HitBreakpoint(pc) => format!("breakpoint:0x{pc:x}"),
                RunOutcome::Stepped => "stepped".into(),
                RunOutcome::HitWatchpoint(hit) => format!("watchpoint:0x{:x}", hit.address),
                RunOutcome::Unimplemented { name, .. } => format!("unimplemented:{name}"),
            });
        }
        tracing::info!(
            "Sandbox execution finished at PC=0x{:X} ({} instructions)",
            self.pc,
            self.inst_count
        );
        tracing::info!("Emulator metrics: {}", self.metrics.summary_line());
        Ok(outcome)
    }
}
