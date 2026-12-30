use super::Emulator;
use super::types::{InstructionShape, RunOutcome, WatchHit, Watchpoint};
use anyhow::Result;
use fission_ttd::RegisterState;

impl Emulator {
    /// Drop any compiled code covering `[address, address + len)`.
    ///
    /// Writing to memory that has been translated -- self-modifying code, or a
    /// debugger patching an instruction -- leaves the block cache holding a
    /// compilation of bytes that are no longer there. The syscall and HLE
    /// paths that map or protect memory already do this; a front end writing
    /// through the debug backend needs the same.
    pub fn invalidate_translations(&mut self, address: u64, len: usize) {
        self.block_cache
            .invalidate_range(address, len.max(1) as u64);
    }

    // ── Stepping ────────────────────────────────────────────────────────────

    /// Execute exactly one guest instruction, or dispatch one HLE stub.
    ///
    /// `run_instruction` is named for what it once did; both of its paths run
    /// a whole translation block, so the debug backend's "single step" was
    /// advancing between one and eight instructions at a time depending on
    /// where the block boundaries fell.
    pub fn step_instruction(&mut self) -> Result<RunOutcome> {
        let saved = std::mem::replace(&mut self.single_step, true);
        let outcome = self.run_on_timeline(None);
        self.single_step = saved;
        outcome
    }

    /// Execute at most one guest instruction, for a caller with a run loop of
    /// its own, and return whether execution can continue.
    pub(crate) fn step_single_instruction(&mut self) -> Result<bool> {
        let saved = std::mem::replace(&mut self.single_step, true);
        let keep_going = self.run_instruction();
        self.single_step = saved;
        keep_going
    }

    /// Whether something other than the interpreter may run instructions in
    /// its place: nothing stops at, counts, watches or shadows them, and
    /// decoding does not depend on the ones before.
    #[cfg(feature = "jit")]
    pub(crate) fn runs_unobserved(&self) -> bool {
        !self.halt_requested
            && self.max_inst.is_none()
            && self.pc_override.is_none()
            && self.observers.is_empty()
            && self.snapshot_triggers.is_empty()
            && self.unpack_tracker.is_none()
            && matches!(self.shadow_mode, crate::observe::ShadowMode::Off)
            && !self.state.register_shadowed
            && !self.state.unique_shadowed
            && self.context_commit_overrides.is_empty()
            && self.flowing_context.is_none()
    }

    /// The instruction at the program counter: how long it is, and whether it
    /// is a call.
    ///
    /// "Is a call" is read off the lifted p-code rather than a mnemonic, so it
    /// is the same answer on every architecture -- and it is what "step over"
    /// needs in order to know whether there is anything to step over.
    pub fn instruction_at_pc(&mut self) -> Result<InstructionShape> {
        let collected = self.collect_translation_block()?;
        let first = collected
            .insns
            .first()
            .ok_or_else(|| anyhow::anyhow!("no instruction at 0x{:X}", self.pc))?;
        let is_call = first.ops.iter().any(|op| {
            matches!(
                op.opcode,
                fission_pcode_ir::ir::PcodeOpcode::Call
                    | fission_pcode_ir::ir::PcodeOpcode::CallInd
            )
        });
        let is_return = first
            .ops
            .iter()
            .any(|op| op.opcode == fission_pcode_ir::ir::PcodeOpcode::Return);
        Ok(InstructionShape {
            address: first.pc,
            length: first.len,
            is_call,
            is_return,
        })
    }

    // ── Watchpoints ─────────────────────────────────────────────────────────

    /// Stop when the guest reads or writes `[start, start + len)`.
    ///
    /// Costs nothing when none are set: whether compiled code carries memory
    /// callbacks at all is decided when a block is compiled, so setting the
    /// first one flushes the block cache the same way registering an observer
    /// does.
    ///
    /// The stop is *after* the access, at the end of the translation block
    /// containing it. While a watchpoint is armed, blocks are cut after each
    /// LOAD or STORE, so for those that is the access's own instruction; an
    /// access through a varnode naming memory directly (a folded RIP-relative
    /// COPY) can stop up to the end of its block. The
    /// reported [`WatchHit`] carries the exact address, size, value and the
    /// program counter of the instruction that did it, which is the part that
    /// answers "who wrote this".
    pub fn set_watchpoint(&mut self, start: u64, len: u64, on_read: bool, on_write: bool) {
        self.watchpoints.push(Watchpoint {
            start,
            len: len.max(1),
            on_read,
            on_write,
        });
        self.recompute_observe_mask();
    }

    /// Remove every watchpoint starting at `start`. Returns how many went.
    pub fn clear_watchpoint(&mut self, start: u64) -> usize {
        let before = self.watchpoints.len();
        self.watchpoints.retain(|w| w.start != start);
        let removed = before - self.watchpoints.len();
        if removed > 0 {
            self.recompute_observe_mask();
        }
        removed
    }

    pub fn clear_all_watchpoints(&mut self) {
        if !self.watchpoints.is_empty() {
            self.watchpoints.clear();
            self.recompute_observe_mask();
        }
    }

    pub fn watchpoints(&self) -> &[Watchpoint] {
        &self.watchpoints
    }

    /// The access that stopped the last run, if a watchpoint stopped it.
    pub fn last_watch_hit(&self) -> Option<&WatchHit> {
        self.watch_hit.as_ref()
    }

    /// Whether a watchpoint has tripped and the run loop has yet to stop.
    ///
    /// The run loop reads it after every block.
    #[inline]
    pub fn watch_pending(&self) -> bool {
        self.watch_hit.is_some()
    }

    /// Replace the recorded watch hit ([`Self::last_watch_hit`]), returning
    /// the one it held. For [`Self::reverse_continue`], which runs the machine
    /// and then puts back the hit the user's last stop reported, or names the
    /// write it landed on.
    pub(crate) fn replace_watch_hit(&mut self, hit: Option<WatchHit>) -> Option<WatchHit> {
        std::mem::replace(&mut self.watch_hit, hit)
    }

    /// Replace the armed watchpoints, returning the old list, without
    /// touching the observe mask or the block cache. For a caller that puts
    /// the list back before anything else runs and swaps in a list that
    /// needs the same instrumentation ([`Self::reverse_continue`]'s
    /// write-only copy: with at least one watch armed the mask is the same).
    pub(crate) fn swap_watchpoints(&mut self, watchpoints: Vec<Watchpoint>) -> Vec<Watchpoint> {
        std::mem::replace(&mut self.watchpoints, watchpoints)
    }

    /// Run from here to step `end`, the way the recording ran, and collect
    /// every write to a watched range that `keep` accepts into `hits`, in
    /// order. Watch and breakpoint stops are resumed, not reported; no
    /// snapshot is recorded. Stops short of `end` (an exit, an unimplemented
    /// call, an interrupt) are an error: the replay did not cover the window.
    ///
    /// An HLE stub the program counter stands on at `end` is not dispatched:
    /// its write belongs to step `end`, which [`Self::reverse_continue`]
    /// collects from the seek that starts the next window.
    pub(crate) fn replay_collecting_writes(
        &mut self,
        end: u64,
        keep: impl Fn(&WatchHit) -> bool,
        hits: &mut Vec<WatchHit>,
    ) -> Result<()> {
        let saved_max = self.max_inst;
        let saved_interval = self.ttd_snapshot_interval;
        self.max_inst = Some(end);
        self.ttd_snapshot_interval = 0;
        let result = loop {
            if self.inst_count >= end {
                break Ok(());
            }
            let outcome = match self.resume() {
                Ok(outcome) => outcome,
                Err(error) => break Err(error),
            };
            if let Some(hit) = self.watch_hit.take()
                && hit.write
                && keep(&hit)
            {
                hits.push(hit);
            }
            match outcome {
                // Resuming leaves the breakpoint's address without stopping
                // there again (`run_inner`'s first iteration).
                RunOutcome::HitWatchpoint(_) | RunOutcome::HitBreakpoint(_) => {}
                _ if self.inst_count >= end => break Ok(()),
                other => {
                    break Err(anyhow::anyhow!(
                        "replaying the recording toward step {end} stopped at step {} \
                         (pc 0x{:X}) with {other:?}; the recording does not replay",
                        self.inst_count,
                        self.pc
                    ));
                }
            }
        };
        self.max_inst = saved_max;
        self.ttd_snapshot_interval = saved_interval;
        result
    }

    // ── Breakpoints ─────────────────────────────────────────────────────────

    /// Stop the run loop whenever the program counter reaches `address`.
    ///
    /// Flushes the block cache, because a block decoded before the breakpoint
    /// existed contains the instruction at `address` in its middle and runs
    /// straight through it. QEMU does the same thing for the same reason.
    pub fn set_breakpoint(&mut self, address: u64) {
        if self.breakpoints.insert(address) {
            self.block_cache.flush_all();
        }
    }

    /// Stop stopping at `address`. Returns whether there was a breakpoint
    /// there, so a front end can say "no breakpoint at ..." rather than
    /// silently succeeding.
    pub fn clear_breakpoint(&mut self, address: u64) -> bool {
        let had = self.breakpoints.remove(&address);
        if had {
            self.block_cache.flush_all();
        }
        had
    }

    /// Whether the run loop stops at `address`.
    pub fn has_breakpoint(&self, address: u64) -> bool {
        self.breakpoints.contains(&address)
    }

    pub fn clear_all_breakpoints(&mut self) {
        if !self.breakpoints.is_empty() {
            self.breakpoints.clear();
            self.block_cache.flush_all();
        }
    }

    /// Every breakpoint, in address order.
    pub fn breakpoints(&self) -> impl Iterator<Item = u64> + '_ {
        self.breakpoints.iter().copied()
    }

    /// Whether the run loop would stop at `address`.
    ///
    /// `pub` and `&self` so a debugger front end can ask too.
    #[inline]
    pub fn is_breakpoint(&self, address: u64) -> bool {
        !self.breakpoints.is_empty() && self.breakpoints.contains(&address)
    }

    /// Read the current registers into a [`RegisterState`].
    ///
    /// The one place registers are turned into a snapshot, so the TTD
    /// recorder and a debugger front end cannot disagree about which
    /// registers a machine has.
    pub fn register_state(&mut self) -> RegisterState {
        let names = self
            .snapshot_registers
            .take()
            .unwrap_or_else(|| Self::snapshot_register_names(&self.register_map));
        let mut state = RegisterState::from_register_storage(self.pc);
        for name in &names {
            let Ok((space, offset, size)) = self.register_location(name) else {
                continue;
            };
            let Ok(bytes) = self.state.read_space(space, offset, size as usize) else {
                continue;
            };
            if size <= 8 {
                let mut value = 0u64;
                for (i, &b) in bytes.iter().enumerate() {
                    value |= u64::from(b) << (i * 8);
                }
                state.set(name, value);
            } else {
                state.set_bytes(name, &bytes);
            }
        }
        self.snapshot_registers = Some(names);
        // Deliberately *not* overwriting the architecture's program-counter
        // register with `self.pc`. The program counter lives in `self.pc` and
        // not in the register space, so the space's own `RIP`/`PC` is stale --
        // but a snapshot records what the machine holds and restores exactly
        // that, and injecting a value the register space never had made a
        // restored machine disagree with the one it was restored from. The
        // `pc` field carries the real one. `debug_register_state` shows it,
        // because a register *view* wants the truth rather than the artifact.
        state
    }

    /// Capture all CPU registers with an explicit resume PC. Linux guest
    /// tasks share RAM, so the scheduler saves this CPU-local context while
    /// each task is runnable or waiting on a futex.
    pub(crate) fn register_state_at(&mut self, pc: u64) -> RegisterState {
        let mut state = self.register_state();
        state.pc = pc;
        state
    }

    /// The registers a debugger's register view shows.
    ///
    /// [`Self::register_state`] records every register the language defines,
    /// because a TTD snapshot has to restore all of them. That is around five
    /// hundred entries on x86-64 -- the control registers, the debug
    /// registers, the x87 status word, each condition flag on its own -- and
    /// printing them buries the sixteen anyone asked for.
    pub fn debug_register_state(&mut self) -> RegisterState {
        let mut state = RegisterState::at(self.pc);
        let mut names: Vec<&'static str> = self.arch.gp_regs.to_vec();
        names.push(self.arch.sp_reg);
        names.push(self.arch.pc_reg);
        for name in names {
            if let Ok(value) = self.read_register_u64(name) {
                state.set(name, value);
            }
        }
        state.set(self.arch.pc_reg, self.pc);
        state
    }

    /// The machine as a report: the debugger's register view (see
    /// [`Self::debug_register_state`]) and the requested `(address, size)`
    /// memory ranges, each read on its own so one unmapped range does not
    /// hide the others.
    pub fn machine_state_report(
        &mut self,
        reads: &[(u64, usize)],
    ) -> crate::metrics::MachineStateReport {
        let registers = self
            .debug_register_state()
            .iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect();
        let ram = self.state.ram_space();
        let memory = reads
            .iter()
            .map(
                |&(address, size)| match self.state.read_space(ram, address, size) {
                    Ok(bytes) => crate::metrics::MemoryReadReport {
                        address,
                        size,
                        bytes: Some(bytes.iter().map(|b| format!("{b:02x}")).collect()),
                        error: None,
                    },
                    Err(err) => crate::metrics::MemoryReadReport {
                        address,
                        size,
                        bytes: None,
                        error: Some(err.to_string()),
                    },
                },
            )
            .collect();
        crate::metrics::MachineStateReport {
            step: self.inst_count,
            pc: self.pc,
            registers,
            memory,
        }
    }

    /// Where the register called `name` lives (space, offset, size), ignoring
    /// ASCII case: an exact hit first, the linear scan only for a name spelled
    /// in another case.
    pub(super) fn lookup_register(&self, name: &str) -> Option<(u64, u64, u32)> {
        self.register_map.get(name).copied().or_else(|| {
            self.register_map
                .iter()
                .find(|(known, _)| known.eq_ignore_ascii_case(name))
                .map(|(_, slot)| *slot)
        })
    }

    /// Write one register from a snapshot, whatever its width.
    ///
    /// `write_register_u64` refuses anything wider than eight bytes, which is
    /// why a seek used to leave vector registers holding whatever the run had
    /// left in them.
    fn restore_register(&mut self, name: &str, value: &fission_ttd::RegisterValue) -> Result<()> {
        let (space, offset, size) = self
            .lookup_register(name)
            .ok_or_else(|| anyhow::anyhow!("Register {} not found in register_map", name))?;
        let mut bytes = value.to_bytes();
        bytes.resize(size as usize, 0);
        self.state.write_space(space, offset, &bytes)
    }

    /// Restore a context captured by [`Self::register_state_at`].
    pub(crate) fn restore_thread_register_state(
        &mut self,
        registers: &RegisterState,
    ) -> Result<()> {
        for (name, value) in registers.iter_all() {
            self.restore_register(name, value)?;
        }
        self.pc = registers.pc;
        Ok(())
    }
}
