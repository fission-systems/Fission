use super::Emulator;
use super::types::GuestFault;
use anyhow::Result;

impl Emulator {
    /// Queue a Linux signal for later delivery between TBs.
    pub fn raise_signal(&mut self, signo: i32) {
        if self.signals.queue(signo) {
            tracing::info!(
                "Signal {} queued (pending=0x{:X})",
                signo,
                self.signals.pending
            );
        }
    }

    /// Deliver every deliverable pending signal, in Linux's order
    /// ([`crate::os::linux::signal::SignalState::peek_deliverable`]:
    /// synchronous signals first, then the lowest number), the way Linux does
    /// on the way back to user mode: a handler frame is built for
    /// one, and a second one that is still deliverable is delivered before the
    /// first handler's first instruction (its frame returns to the handler's
    /// entry). Returns `Ok(false)` when delivery halted the process.
    ///
    /// This is the one place the run loop delivers, and it does so at every
    /// instruction boundary a signal can have become deliverable at: the
    /// interpreter ends a block right after an instruction that left one
    /// deliverable, so where a signal is delivered is a property of the guest
    /// and not of where translation blocks, breakpoints, single steps or
    /// instruction budgets happen to end.
    pub fn deliver_pending_signals(&mut self) -> Result<bool> {
        while self.signals.peek_deliverable().is_some() {
            if !self.process_pending_signals()? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Deliver at most one pending unblocked signal. May rewrite PC or halt.
    pub fn process_pending_signals(&mut self) -> Result<bool> {
        use crate::os::linux::signal::DeliverResult;
        // Checked between every two blocks; nearly always nothing is pending.
        if self.signals.pending_mask() == 0 {
            return Ok(true);
        }
        match self.signals.take_delivery(self.pc) {
            DeliverResult::None => Ok(true),
            DeliverResult::Ignored { signo } => {
                tracing::debug!("Signal {} ignored", signo);
                Ok(true)
            }
            DeliverResult::Stop { signo } => {
                tracing::info!("Signal {} stop (single-thread: resume)", signo);
                Ok(true)
            }
            DeliverResult::Terminate { signo } => {
                tracing::warn!("Signal {} → process terminate", signo);
                self.exit_signal = Some(signo);
                self.metrics.exit_reason = Some("signal".into());
                self.halt_requested = true;
                Ok(false)
            }
            DeliverResult::Handler {
                signo,
                handler,
                old_pc,
            } => {
                tracing::info!(
                    "Deliver signal {} to handler 0x{:X} (return PC 0x{:X})",
                    signo,
                    handler,
                    old_pc
                );
                let saved_regs = self.register_state_at(old_pc);
                self.signals.set_current_frame_registers(saved_regs);

                // Honor the 128-byte System V AMD64 red zone and 16-byte stack alignment
                // before pushing the return address for the handler frame.
                let sp_reg = self.arch.sp_reg;
                let ptr_size = self.arch.pointer_size as u64;
                if let Ok(sp) = self.read_register_u64(sp_reg) {
                    let red_zone = if ptr_size == 8 { 128 } else { 0 };
                    let aligned_sp = sp.saturating_sub(red_zone) & !0xF;
                    let new_sp = aligned_sp.saturating_sub(ptr_size);
                    let _ = self.write_register_u64(sp_reg, new_sp);
                    let ram = self.state.ram_space();
                    let size = usize::from(self.arch.pointer_size).min(8);
                    let encoded = crate::pcode::state::encode_u64(
                        old_pc,
                        size,
                        self.state.spaces_layout.big_endian,
                    );
                    let _ = self.state.write_space(ram, new_sp, &encoded[..size]);
                }
                // First argument: signo in the first integer arg register when possible.
                let _ = self.write_arg0_signo(signo as u64);
                self.pc = handler;
                Ok(true)
            }
        }
    }

    fn write_arg0_signo(&mut self, signo: u64) -> Result<()> {
        // Best-effort: use arch calling convention first integer arg register,
        // or the stack slot above the pushed return address for cdecl
        // (x86-32), where the handler reads its signo argument from the stack.
        let regs = self.arch.cc.arg_regs();
        if let Some(reg) = regs.first() {
            self.write_register_u64(reg, signo)?;
            return Ok(());
        }
        let sp = self.read_stack_pointer();
        let slot = sp.wrapping_add(self.arch.cc.stack_arg_offset(0));
        let width = usize::from(self.arch.pointer_size).min(8);
        let bytes =
            crate::pcode::state::encode_u64(signo, width, self.state.spaces_layout.big_endian);
        let ram = self.state.ram_space();
        self.state.write_space(ram, slot, &bytes[..width])
    }

    pub(crate) fn note_guest_instruction(&mut self, pc: u64, len: u32) {
        self.current_insn_pc = pc;
        self.current_insn_len = len;
        if !matches!(self.shadow_mode, crate::observe::ShadowMode::Taint) {
            return;
        }
        self.taint.expire_control_scopes_at(pc);
    }

    pub(crate) fn record_memory_fault(
        &mut self,
        operation: &str,
        space_id: u64,
        offset: u64,
        size: usize,
        error: anyhow::Error,
    ) {
        if self.memory_fault.is_none() {
            self.metrics.memory_faults = self.metrics.memory_faults.saturating_add(1);
            let guest_pc = self.current_instruction_pc();
            self.memory_fault_guest = GuestFault::from_error(guest_pc, &error);
            self.memory_fault = Some(format!(
                "memory {operation} failed at guest PC 0x{guest_pc:X}, space {space_id} offset 0x{offset:X} size {size}: {error}"
            ));
        }
    }

    /// Note the pre-instruction value of every register in `writes`, so a
    /// fault inside the instruction can put them back.
    pub(crate) fn checkpoint_instruction(&mut self, writes: &[(u64, u32)]) {
        self.insn_checkpoint.clear();
        self.extend_instruction_checkpoint(writes);
    }

    /// Save interpreter-side register effects not present in lifted p-code.
    pub(crate) fn extend_instruction_checkpoint(&mut self, writes: &[(u64, u32)]) {
        let reg = self.state.register_space();
        for &(offset, size) in writes {
            let size = size.min(8);
            let mut bytes = [0u8; 8];
            if self
                .state
                .read_into(reg, offset, &mut bytes[..size as usize])
                .is_err()
            {
                continue;
            }
            // Until a shadow has been put on register space there is none
            // to save (see `register_shadowed`), and looking each byte up
            // was a page-map walk per byte of every register written by
            // every instruction that touches memory.
            let mut shadow = [None; 8];
            if self.state.register_shadowed {
                for (i, slot) in shadow.iter_mut().enumerate().take(size as usize) {
                    *slot = self.state.get_shadow_memory(reg, offset + i as u64);
                }
            }
            self.insn_checkpoint.push((offset, size, bytes, shadow));
        }
    }

    /// Undo the register writes of the instruction that faulted. Latest
    /// first, so where two entries overlap the older value wins.
    fn restore_instruction_checkpoint(&mut self) {
        let reg = self.state.register_space();
        for (offset, size, bytes, shadow) in
            std::mem::take(&mut self.insn_checkpoint).into_iter().rev()
        {
            let _ = self.state.write_space(reg, offset, &bytes[..size as usize]);
            for (i, set) in shadow.iter().enumerate().take(size as usize) {
                match set {
                    Some(set) => self.state.set_shadow_memory(reg, offset + i as u64, *set),
                    None => self.state.clear_shadow_memory(reg, offset + i as u64),
                }
            }
        }
    }

    /// A guest memory access faulted in the instruction at `fault.pc`.
    ///
    /// The instruction does not retire: its register writes are undone, the
    /// count drops it again and the PC is left on it, which is what a CPU
    /// reports for a synchronous fault. A guest whose OS delivers fault
    /// signals (Linux) then gets `SIGSEGV` -- its handler if it installed
    /// one, otherwise the default action, which terminates the process
    /// (`exit_signal`). Elsewhere it is an error naming the instruction.
    ///
    /// Stores the instruction made before the faulting one are not undone;
    /// re-running it after a handler returns writes them again from the same
    /// registers.
    ///
    /// Returns what `run_instruction` returns: `Ok(false)` when the run must
    /// stop.
    pub(crate) fn deliver_memory_fault(
        &mut self,
        fault: GuestFault,
        message: String,
    ) -> Result<bool> {
        self.restore_instruction_checkpoint();
        self.inst_count = self.inst_count.saturating_sub(1);
        self.pc = fault.pc;
        self.metrics.stop_pc = fault.pc;
        // A load or store at an HLE import stub. A stub is a code trampoline
        // the emulator dispatches calls on, never memory, so the program was
        // reaching an imported *data* object (`optind`, `stdout`,
        // `program_invocation_name`) whose GOT/IAT slot the HLE filled with a
        // stub. That is a gap in the model, not a fault in the program: stop
        // and name it, and deliver no signal the program would never get.
        if fault.access != crate::pcode::page_map::AccessKind::Execute
            && let Some(import) = self.os.resolve_stub(&self.binary, fault.addr)
        {
            self.metrics.exit_reason = Some("unmodelled_import_data".into());
            self.last_fault = None;
            return Err(anyhow::anyhow!(
                "{message}: 0x{:x} is the HLE stub for the import `{import}`; the program \
                 accessed it as data, and imported data objects are not modelled",
                fault.addr
            ));
        }
        self.deliver_fault_signal(fault, message)
    }

    /// The fault an instruction fetch at the PC takes: the page there is not
    /// mapped, or not executable. Only for a guest whose OS delivers fault
    /// signals, with page faults enforced; elsewhere a fetch from an unmapped
    /// address stays the decode error it was.
    pub(super) fn fetch_fault(&self) -> Option<GuestFault> {
        use crate::pcode::page_map::{AccessKind, PageFault};
        if !self.state.enforce_page_faults || !self.os.delivers_fault_signals() {
            return None;
        }
        match self
            .state
            .page_map
            .check_access(self.pc, AccessKind::Execute)
            .err()?
        {
            PageFault::NotMapped { .. } => Some(GuestFault {
                pc: self.pc,
                addr: self.pc,
                access: AccessKind::Execute,
                mapped: false,
            }),
            PageFault::Prot { .. } => Some(GuestFault {
                pc: self.pc,
                addr: self.pc,
                access: AccessKind::Execute,
                mapped: true,
            }),
        }
    }

    /// Deliver a [`Self::fetch_fault`]: `SIGSEGV`, as for a data access. The
    /// instruction that branched there retired; nothing at the target did,
    /// so there is nothing to undo and the PC stays on the target, which is
    /// also `si_addr`.
    pub(super) fn deliver_fetch_fault(&mut self, fault: GuestFault) -> Result<bool> {
        self.metrics.memory_faults = self.metrics.memory_faults.saturating_add(1);
        self.metrics.stop_pc = fault.pc;
        let message = format!(
            "instruction fetch failed at guest PC 0x{:X}: the page is {}",
            fault.pc,
            if fault.mapped {
                "not executable"
            } else {
                "not mapped"
            }
        );
        self.deliver_fault_signal(fault, message)
    }

    /// Give the guest the `SIGSEGV` for `fault` (or, where its OS delivers
    /// no fault signals, return the fault as an error). The machine is
    /// already where the fault leaves it.
    fn deliver_fault_signal(&mut self, fault: GuestFault, message: String) -> Result<bool> {
        self.last_fault = Some(fault);
        if !self.os.delivers_fault_signals() {
            self.metrics.exit_reason = Some("memory_fault".into());
            return Err(anyhow::anyhow!(message));
        }
        use crate::os::linux::signal::{SA_SIGINFO, SigAction, sig};
        let signo = sig::SIGSEGV;
        // Linux `force_sig_fault`: a synchronous fault cannot be blocked or
        // ignored away -- either resets the signal to its default action.
        let blocked = self.signals.blocked_mask() & (1u64 << (signo - 1)) != 0;
        if blocked || self.signals.action(signo) == SigAction::Ignore {
            self.signals.set_action(signo, SigAction::Default, 0);
            let mask = self.signals.blocked_mask() & !(1u64 << (signo - 1));
            self.signals.set_blocked_mask(mask);
        }
        match self.signals.action(signo) {
            SigAction::Handler(_) => {
                let siginfo = self.signals.flags[signo as usize] & SA_SIGINFO != 0;
                self.raise_signal(signo);
                // Delivered now, not between blocks: the handler runs before
                // anything else does, as it would on hardware.
                self.process_pending_signals()?;
                if siginfo && self.write_fault_siginfo(signo, &fault).is_err() {
                    // No room for the frame: the kernel kills the process.
                    self.signals.pop_frame();
                    return Ok(self.terminate_by_fault(signo, &message));
                }
                Ok(!self.halt_requested)
            }
            _ => Ok(self.terminate_by_fault(signo, &message)),
        }
    }

    fn terminate_by_fault(&mut self, signo: i32, message: &str) -> bool {
        tracing::info!("{message}: signal {signo}, default action terminates the process");
        self.metrics.exit_reason = Some("memory_fault".into());
        self.exit_signal = Some(signo);
        self.halt_requested = true;
        false
    }

    /// Give an `SA_SIGINFO` handler the fault's `siginfo_t`: below the frame
    /// delivery built, second argument. The third (`ucontext_t *`) is null:
    /// the signal frame does not model one.
    fn write_fault_siginfo(&mut self, signo: i32, fault: &GuestFault) -> Result<()> {
        const SIGINFO_SIZE: u64 = 128;
        let ptr_size = u64::from(self.arch.pointer_size);
        let sp = self.read_register_u64(self.arch.sp_reg)?;
        // Above it the frame `process_pending_signals` pushed; keep the
        // handler's stack aligned the way it set it up.
        let info = sp.wrapping_sub(SIGINFO_SIZE) & !0xF;
        let mut bytes = vec![0u8; SIGINFO_SIZE as usize];
        bytes[0..4].copy_from_slice(&signo.to_le_bytes());
        bytes[8..12].copy_from_slice(&fault.si_code().to_le_bytes());
        // `si_addr` follows three ints, aligned to a pointer.
        let addr_at = if ptr_size == 8 { 16 } else { 12 };
        bytes[addr_at..addr_at + ptr_size as usize]
            .copy_from_slice(&fault.addr.to_le_bytes()[..ptr_size as usize]);
        // The return address `process_pending_signals` put at `sp` moves
        // down with the stack, so a handler that returns still finds it.
        let ram = self.state.ram_space();
        let ret = self.state.read_space(ram, sp, ptr_size as usize)?;
        self.state.write_space(ram, info, &bytes)?;
        let frame = info.wrapping_sub(ptr_size);
        self.state.write_space(ram, frame, &ret)?;
        self.write_register_u64(self.arch.sp_reg, frame)?;
        let regs: Vec<_> = self.arch.cc.arg_regs().iter().take(3).copied().collect();
        if let Some(reg) = regs.get(1) {
            self.write_register_u64(reg, info)?;
        }
        if let Some(reg) = regs.get(2) {
            self.write_register_u64(reg, 0)?;
        }
        Ok(())
    }

    pub(crate) fn current_instruction_pc(&self) -> u64 {
        self.current_insn_pc
    }

    pub(crate) fn current_instruction_fallthrough(&self) -> u64 {
        self.current_insn_pc
            .wrapping_add(u64::from(self.current_insn_len))
    }
}
