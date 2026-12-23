use super::Emulator;
use super::types::WatchHit;
use crate::os::env::HleResult;
#[cfg(doc)]
use crate::pcode::state::MachineState;
use anyhow::Result;
use std::sync::Arc;

impl Emulator {
    /// Register a dynamic-analysis watcher.
    ///
    /// Flushes the block cache whenever this widens what needs instrumenting:
    /// blocks compiled before now were compiled against the older mask and
    /// carry none of the newly-wanted callbacks. QEMU does the same on plugin
    /// load, and for the same reason.
    pub fn add_observer(&mut self, observer: Box<dyn crate::observe::Observer>) {
        self.observers.push(observer);
        self.recompute_observe_mask();
    }

    /// What needs instrumenting: the union of every observer's interest and
    /// whatever the debugger surface needs.
    ///
    /// One place, because there are now two sources. Setting the mask from
    /// `add_observer` alone meant `take_observers` reset it to `NONE` and
    /// silently disarmed any watchpoint.
    pub(crate) fn recompute_observe_mask(&mut self) {
        let mut mask = crate::observe::ObserveMask::NONE;
        for observer in &self.observers {
            mask = mask.union(observer.interest());
        }
        if !self.watchpoints.is_empty() {
            mask.mem = true;
            // For the instruction address in the hit: without it a watchpoint
            // can say what was written and not by what.
            mask.insn = true;
        }
        if self.unpack_tracker.is_some() {
            mask.mem = true;
        }
        if mask != self.observe {
            // The compare hook is read by the interpreter as it runs, not
            // when a block is decoded, so turning it on or off leaves every
            // decoded block valid. A fuzzer turns it on for one run in many.
            let decoded_with =
                |m: crate::observe::ObserveMask| crate::observe::ObserveMask { cmp: false, ..m };
            let flush = decoded_with(mask) != decoded_with(self.observe);
            self.observe = mask;
            if flush {
                self.block_cache.flush_all();
            }
        }
    }

    /// Remove the observers `remove` picks and hand them back, in
    /// registration order; the rest stay registered.
    pub fn remove_observers(
        &mut self,
        mut remove: impl FnMut(&dyn crate::observe::Observer) -> bool,
    ) -> Vec<Box<dyn crate::observe::Observer>> {
        let (removed, kept) = std::mem::take(&mut self.observers)
            .into_iter()
            .partition(|o| remove(o.as_ref()));
        self.observers = kept;
        self.recompute_observe_mask();
        removed
    }

    /// Hand back everything registered, in registration order.
    ///
    /// Observers are owned by the emulator while it runs, so a caller reads
    /// its results out afterwards rather than keeping a handle across the
    /// run.
    pub fn take_observers(&mut self) -> Vec<Box<dyn crate::observe::Observer>> {
        let taken = std::mem::take(&mut self.observers);
        self.recompute_observe_mask();
        taken
    }

    /// The registered observers, in registration order, without removing them.
    pub fn observers(&self) -> &[Box<dyn crate::observe::Observer>] {
        &self.observers
    }

    /// The registered observers, mutably: for an owner that keeps state in
    /// its observer rather than behind a lock it shares with it. What each
    /// observer is interested in was read when it was added
    /// ([`Self::add_observer`]); changing that here has no effect.
    pub fn observers_mut(&mut self) -> &mut [Box<dyn crate::observe::Observer>] {
        &mut self.observers
    }

    pub fn observe_mask(&self) -> crate::observe::ObserveMask {
        self.observe
    }

    /// Turn the per-byte shadow layer on or off.
    ///
    /// Flushes the block cache: whether a block carries shadow callbacks is
    /// decided when it is compiled, so blocks compiled under the old mode
    /// carry the old decision.
    pub fn set_shadow_mode(&mut self, mode: crate::observe::ShadowMode) {
        if mode != self.shadow_mode {
            self.shadow_mode = mode;
            self.block_cache.flush_all();
        }
    }

    pub fn shadow_mode(&self) -> crate::observe::ShadowMode {
        self.shadow_mode
    }

    pub(crate) fn resolve_code_revision(
        &mut self,
        entry_pc: u64,
        insns: &[crate::block::GuestInsn],
    ) -> crate::observe::CodeRevisionId {
        let mapping_epoch = self.block_cache.epoch();
        let code_hash = self.hash_block_bytes(insns);
        let key = (entry_pc, mapping_epoch, code_hash);
        let rev = if let Some(&existing) = self.known_code_revisions.get(&key) {
            existing
        } else {
            let translation_revision = self.next_translation_revision;
            self.next_translation_revision = self.next_translation_revision.saturating_add(1);
            let created = crate::observe::CodeRevisionId {
                entry_pc,
                mapping_epoch,
                translation_revision,
                code_hash,
            };
            self.known_code_revisions.insert(key, created);
            created
        };
        self.latest_block_revisions.insert(entry_pc, rev);
        rev
    }

    fn hash_block_bytes(&mut self, insns: &[crate::block::GuestInsn]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let ram = self.state.ram_space();
        for insn in insns {
            for b in insn.pc.to_le_bytes() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            for b in insn.len.to_le_bytes() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            let len = usize::from(u16::try_from(insn.len).unwrap_or(16)).min(16);
            if let Ok(bytes) = self.state.read_space(ram, insn.pc, len) {
                for b in bytes {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
            }
        }
        h
    }

    pub(crate) fn notify_translate_revision(
        &mut self,
        revision: crate::observe::CodeRevisionId,
        insns: &[(u64, u32)],
    ) {
        self.latest_block_revisions
            .insert(revision.entry_pc, revision);
        for o in &mut self.observers {
            o.on_translate_revision(revision, insns);
        }
    }

    /// Set or clear the optional allowlist of guest code addresses permitted during a run.
    /// Call sites whose stub breakpoint is deferred until the instruction's
    /// p-code reaches its `CALL` op (parallel packet prefix work runs first).
    pub fn set_prefix_call_sites(&mut self, sites: std::collections::BTreeSet<u64>) {
        self.prefix_call_sites = sites;
    }

    pub fn set_allowed_code_pcs(&mut self, allowed: Option<Arc<std::collections::BTreeSet<u64>>>) {
        self.allowed_code_pcs = allowed
            .filter(|allowed| !allowed.is_empty())
            .map(|allowed| allowed.iter().copied().collect());
    }

    pub(crate) fn notify_block(&mut self, pc: u64) {
        if self.pending_attempted_insn.is_some() {
            let faulted = self.memory_fault.is_some();
            self.settle_pending_instruction(faulted);
        }
        let rev = self
            .active_block_revision
            .filter(|rev| rev.entry_pc == pc)
            .or_else(|| self.latest_block_revisions.get(&pc).copied())
            .or_else(|| self.block_cache.block_revision(pc))
            .unwrap_or_else(|| {
                crate::observe::CodeRevisionId::untracked(pc, self.block_cache.epoch())
            });
        self.active_block_revision = Some(rev);
        for o in &mut self.observers {
            o.on_block_revision(rev);
        }
        if let Some(allowed) = &self.allowed_code_pcs
            && !allowed.contains(&pc)
        {
            self.halt_requested = true;
        }
    }

    pub(crate) fn notify_insn(&mut self, pc: u64) {
        if self.memory_fault.is_some() {
            self.settle_pending_instruction(true);
            return;
        }
        self.settle_pending_instruction(false);
        self.current_insn_pc = pc;
        let len = self.current_insn_len;
        let rev = self
            .active_block_revision
            .or_else(|| self.latest_block_revisions.get(&pc).copied())
            .unwrap_or_else(|| {
                crate::observe::CodeRevisionId::untracked(pc, self.block_cache.epoch())
            });
        self.pending_attempted_insn = Some((rev, pc, len));
        for o in &mut self.observers {
            o.on_insn_attempt(rev, pc, len);
        }
    }

    pub(crate) fn settle_pending_instruction(&mut self, faulted: bool) {
        let Some((rev, pc, len)) = self.pending_attempted_insn.take() else {
            return;
        };
        if faulted {
            for o in &mut self.observers {
                o.on_insn_fault(rev, pc, len);
            }
        } else {
            for o in &mut self.observers {
                o.on_insn_retire(rev, pc, len);
            }
        }
    }

    pub(crate) fn finish_block_observation(&mut self, faulted: bool) {
        self.settle_pending_instruction(faulted);
        self.active_block_revision = None;
    }

    /// An indirect call or jump at `site` is about to go to `target`.
    pub(crate) fn notify_indirect(
        &mut self,
        site: u64,
        site_len: u32,
        target: u64,
        kind: crate::observe::IndirectKind,
    ) {
        if self.observers.is_empty() {
            return;
        }
        let ram = self.state.ram_space();
        let site_bytes = self
            .state
            .read_space(ram, site, site_len as usize)
            .unwrap_or_default();
        // The target's instruction length is unknown here, and the window may
        // run into an unmapped page: keep the readable prefix.
        let readable = self
            .state
            .page_map
            .readable_extent(target, crate::observe::INDIRECT_TARGET_WINDOW);
        let target_bytes = if readable == 0 {
            Vec::new()
        } else {
            self.state
                .read_space(ram, target, readable)
                .unwrap_or_default()
        };
        let transfer = crate::observe::IndirectTransfer {
            kind,
            thread: self.current_tid,
            site,
            site_bytes,
            target,
            target_bytes,
            decode_context: self.decode_context,
        };
        for o in &mut self.observers {
            o.on_indirect_transfer(&transfer);
        }
    }

    /// A guest read or write of RAM.
    ///
    /// Only RAM: a register access is not what an observer asking about
    /// "memory" means, and every p-code op touches registers.
    pub(crate) fn notify_mem(&mut self, addr: u64, size: u32, write: bool, value: u64) {
        self.notify_mem_from(addr, size, write, value, false);
    }

    /// [`Self::notify_mem`], for an access the guest's code made
    /// (`from_hle == false`) or an HLE stub made on its behalf.
    fn notify_mem_from(&mut self, addr: u64, size: u32, write: bool, value: u64, from_hle: bool) {
        if write {
            self.unpack_note_mem_write(addr, size, value);
        }
        if !self.watchpoints.is_empty() && self.watch_hit.is_none() {
            let end = addr.saturating_add(u64::from(size));
            if let Some(watch) = self.watchpoints.iter().find(|w| {
                (if write { w.on_write } else { w.on_read })
                    && addr < w.start.saturating_add(w.len)
                    && w.start < end
            }) {
                let watch = *watch;
                // A stub has no instruction of its own: the call that entered
                // it is what a person reads as "who wrote this".
                let call = from_hle
                    .then(|| self.hle_call_frame)
                    .flatten()
                    .and_then(|index| self.call_stack.frames().get(index))
                    .map(|frame| (frame.call_site, frame.procedure.clone()));
                let (pc, procedure) = call.unwrap_or((self.current_insn_pc, None));
                self.watch_hit = Some(WatchHit {
                    address: addr,
                    size,
                    write,
                    value,
                    pc,
                    procedure,
                    step: self.inst_count,
                    watch,
                });
            }
        }
        for o in &mut self.observers {
            o.on_mem(addr, size, write, value);
        }
    }

    /// Write `bytes` to guest RAM at `addr` on the guest's behalf, as an HLE
    /// stub or syscall does (`strcpy`'s destination, `read`'s buffer,
    /// `errno`), and report it like a store the guest made: a watchpoint the
    /// range overlaps trips, attributed to the guest call that entered the
    /// stub, and memory observers see it. The reported value is the first
    /// eight (or fewer) bytes, little-endian.
    ///
    /// Every guest-visible write in `os/` goes through here. Memory the
    /// loader or the emulator itself fills, outside anything the program
    /// asked for, uses [`MachineState::write_ram_unwatched`] instead.
    pub fn hle_write(&mut self, addr: u64, bytes: &[u8]) -> Result<()> {
        let ram = self.state.ram_space();
        self.state.write_space(ram, addr, bytes)?;
        if self.observe.mem && !bytes.is_empty() {
            let mut first = [0u8; 8];
            let n = bytes.len().min(8);
            first[..n].copy_from_slice(&bytes[..n]);
            let size = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            self.notify_mem_from(addr, size, true, u64::from_le_bytes(first), true);
        }
        Ok(())
    }

    pub(crate) fn next_behavior_event_id(&mut self) -> u64 {
        let id = self.next_behavior_event_id.max(1);
        self.next_behavior_event_id = id.wrapping_add(1).max(1);
        id
    }

    pub(crate) fn track_blocked_syscall(&mut self, task_id: u64, event_id: u64) {
        if event_id != 0 {
            self.blocked_syscall_events.insert(task_id, event_id);
        }
    }

    /// Decode whether the guest's current syscall return state represents an
    /// error under its ABI's [`crate::os::linux::syscall_conv::SyscallErrorConvention`].
    pub(crate) fn read_syscall_errno(&mut self) -> Option<i64> {
        use crate::os::linux::syscall_conv::{SyscallAbi, SyscallErrorConvention};
        let abi = SyscallAbi::try_for_arch(&self.arch)?;
        let ret = self.read_register_u64(abi.result).ok()?;
        match abi.error_convention {
            SyscallErrorConvention::NegativeErrno => {
                crate::os::linux::decode_linux_syscall_errno(ret, self.arch.pointer_size)
            }
            SyscallErrorConvention::MipsA3Flag => {
                (self.read_register_u64("a3").unwrap_or(0) != 0).then(|| abi.errno_from_guest(ret))
            }
            SyscallErrorConvention::PowerPcCr0So => {
                (self.read_register_u64("cr0").unwrap_or(0) & 0x01 != 0)
                    .then(|| abi.errno_from_guest(ret))
            }
            SyscallErrorConvention::SparcCarryFlag => (self.read_register_u64("i_cf").unwrap_or(0)
                != 0)
                .then(|| abi.errno_from_guest(ret)),
        }
    }

    pub(crate) fn flush_resumed_blocked_syscall(&mut self) {
        let task_id = self.current_tid;
        let Some(event_id) = self.blocked_syscall_events.remove(&task_id) else {
            return;
        };
        if self.observers.is_empty() {
            return;
        }
        let Some(abi) = crate::os::linux::syscall_conv::SyscallAbi::try_for_arch(&self.arch) else {
            return;
        };
        let ret = self.read_register_u64(abi.result).ok();
        let errno = self.read_syscall_errno();
        let outcome = match errno {
            Some(err) => crate::observe::CallOutcome::error(
                ret,
                Some(err),
                Some("interrupted or failed after blocking".into()),
            ),
            None => crate::observe::CallOutcome::resumed_guest(ret),
        };
        self.notify_syscall_complete(event_id, task_id, &outcome);
    }

    pub(crate) fn notify_syscall_attempt(&mut self, attempt: &crate::observe::SyscallAttempt) {
        for o in &mut self.observers {
            o.on_syscall_attempt(attempt);
        }
    }

    pub(crate) fn notify_syscall_complete(
        &mut self,
        event_id: u64,
        task_id: u64,
        outcome: &crate::observe::CallOutcome,
    ) {
        for o in &mut self.observers {
            o.on_syscall_complete(event_id, task_id, outcome);
        }
    }

    pub(crate) fn notify_hle_attempt(&mut self, attempt: &crate::observe::HleAttempt) {
        for o in &mut self.observers {
            o.on_hle_attempt(attempt);
        }
    }

    pub(crate) fn notify_hle_complete(
        &mut self,
        event_id: u64,
        task_id: u64,
        outcome: &crate::observe::CallOutcome,
    ) {
        for o in &mut self.observers {
            o.on_hle_complete(event_id, task_id, outcome);
        }
    }

    /// Best-effort side-effect-free snapshot of up to 6 ABI entry arguments
    /// for HLE dispatch observation (reads registers and readonly RAM slots).
    pub(crate) fn read_hle_entry_args(&mut self) -> [u64; 6] {
        let mut out = [0u64; 6];
        let regs: Vec<&'static str> = self.arch.cc.arg_regs().to_vec();
        let ptr_size = usize::from(self.arch.pointer_size).min(8);
        let sp = self.read_register_u64(self.arch.sp_reg).unwrap_or(0);
        let ram = self.state.ram_space();
        for (idx, slot) in out.iter_mut().enumerate() {
            if let Some(&reg) = regs.get(idx) {
                *slot = self.read_register_u64(reg).unwrap_or(0);
            } else if sp != 0 {
                let offset = self.arch.cc.stack_arg_offset(idx - regs.len());
                if let Ok(bytes) =
                    self.state
                        .read_space_readonly(ram, sp.wrapping_add(offset), ptr_size)
                {
                    *slot = crate::arch::calling_convention::le_bytes_to_u64(&bytes);
                }
            }
        }
        out
    }

    pub(crate) fn read_return_val_best_effort(&mut self) -> Option<u64> {
        let reg = self.arch.cc.return_reg();
        self.read_register_u64(reg).ok()
    }

    /// Dispatch one HLE stub while capturing entry attempt metadata and
    /// correlating its completion outcome (`Succeeded` vs `HleMiss` vs `Error`
    /// vs `Halted`/`Blocked`/`Deadlocked`).
    pub(crate) fn dispatch_hle_observed(
        &mut self,
        magic_pc: u64,
        func_name: &str,
    ) -> Result<HleResult> {
        let observe_hle = !self.observers.is_empty() && func_name != "syscall";
        let task_id = self.current_tid;
        let event_id = if observe_hle {
            let id = self.next_behavior_event_id();
            let args = self.read_hle_entry_args();
            let attempt = crate::observe::HleAttempt {
                event_id: id,
                task_id,
                pc: magic_pc,
                name: func_name.to_string(),
                args,
            };
            self.notify_hle_attempt(&attempt);
            id
        } else {
            0
        };

        // The call that reached this stub (directly or through a PLT jump)
        // left the stack pointer where it still is: that frame is the stub's.
        let stub_frame = if func_name == "syscall" {
            None
        } else {
            let sp = self.read_stack_pointer();
            self.call_stack.enter_stub(sp, func_name)
        };

        let hle_misses_before = self.metrics.hle_miss_count(func_name);
        let os_ref = Arc::clone(&self.os);
        let outer_call_frame = std::mem::replace(&mut self.hle_call_frame, stub_frame);
        let result = os_ref.dispatch_hle(self, func_name);
        self.hle_call_frame = outer_call_frame;
        if let Ok(HleResult::JumpTo(target)) = &result {
            self.note_stub_jump(stub_frame, *target);
        }

        if observe_hle && event_id != 0 {
            let hle_missed = self.metrics.hle_miss_count(func_name) > hle_misses_before;
            let ret = self.read_return_val_best_effort();
            let outcome = match &result {
                Err(err) => crate::observe::CallOutcome::error(
                    ret,
                    None,
                    Some(format!("HLE dispatch failed: {err}")),
                ),
                Ok(_) if hle_missed => crate::observe::CallOutcome::hle_miss(
                    ret,
                    format!("unimplemented HLE stub `{func_name}` returned synthetic fallback"),
                ),
                Ok(HleResult::Continue | HleResult::JumpTo(_)) => {
                    crate::observe::CallOutcome::succeeded_guest(ret)
                }
                Ok(HleResult::Halt(code)) => crate::observe::CallOutcome::halted(*code),
                Ok(HleResult::Schedule) => crate::observe::CallOutcome::blocked(None),
                Ok(HleResult::Deadlock) => crate::observe::CallOutcome::deadlocked(None),
                Ok(HleResult::Unimplemented(_)) => crate::observe::CallOutcome::unsupported(
                    None,
                    None,
                    format!("no stub for `{func_name}`; the run stopped before the call"),
                ),
            };
            self.notify_hle_complete(event_id, task_id, &outcome);
        }

        result
    }
}
