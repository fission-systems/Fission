use super::*;
use fission_core::{FissionError, Result as FissionResult};

impl WindowsDebugger {
    /// Move a thread's instruction pointer, keeping the named register and the
    /// state's program counter in step.
    pub(super) fn set_thread_pc(&mut self, thread_id: u32, pc: u64) -> FissionResult<()> {
        let mut registers = self.fetch_registers(thread_id)?;
        registers.pc = pc;
        for name in ["RIP", "EIP"] {
            if registers.get(name).is_some() {
                registers.set(name, pc);
            }
        }
        self.set_registers(thread_id, &registers)
    }

    /// Update the trap flag so the thread stops after one instruction (`enabled = true`)
    /// or clears a pending single-step trap (`enabled = false`).
    fn set_trap_flag_state(&mut self, thread_id: u32, enabled: bool) -> FissionResult<()> {
        let mut registers = self.fetch_registers(thread_id)?;
        let name = if registers.get("RFLAGS").is_some() {
            "RFLAGS"
        } else {
            "EFLAGS"
        };
        let current = registers.get(name).unwrap_or(0x202);
        let flags = if enabled {
            current | TRAP_FLAG
        } else {
            current & !TRAP_FLAG
        };
        registers.set(name, flags);
        self.set_registers(thread_id, &registers)
    }

    /// Arm the trap flag so the thread stops after one instruction.
    fn set_trap_flag(&mut self, thread_id: u32) -> FissionResult<()> {
        self.set_trap_flag_state(thread_id, true)
    }

    /// Clear the trap flag during rollback.
    pub(super) fn clear_trap_flag(&mut self, thread_id: u32) -> FissionResult<()> {
        self.set_trap_flag_state(thread_id, false)
    }

    /// The address and original byte of one of our persistent breakpoints the
    /// thread's instruction pointer stands on, if any.
    fn armed_breakpoint_under(&self, thread_id: u32) -> Option<(u64, u8)> {
        let address = self.fetch_registers(thread_id).ok()?.pc;
        self.state
            .breakpoints
            .get(&address)
            .filter(|bp| {
                bp.enabled
                    && !bp.temporary
                    && bp.kind == fission_dynamic::debug::types::BreakpointKind::Software
            })
            .map(|bp| (address, bp.original_byte))
    }

    /// If the event thread stands on one of our persistent breakpoints, run
    /// its instruction with the original byte back in place and resume.
    ///
    /// Returns whether it did; the single-step exception that ends the step
    /// re-arms the breakpoint (see `process_debug_event`). Without this a
    /// thread resumed on a breakpoint executes the `INT3` again and stops
    /// where it stood, for ever. Only the event thread can be standing on a
    /// breakpoint it hit, whichever thread is selected.
    fn step_off_breakpoint(&mut self, report: bool) -> FissionResult<bool> {
        let Some(thread_id) = self.event_thread_id() else {
            return Ok(false);
        };
        // An exception passed back to the target does not resume the thread
        // where it stands: it goes to the target's exception handlers. One
        // raised by the instruction under a breakpoint leaves the thread on
        // the breakpoint, but a step off it here would never end, and would
        // leave the breakpoint lifted. If a handler resumes the instruction,
        // the breakpoint is hit again and stepped off then.
        if self.pending_continue_status == Some(super::DBG_EXCEPTION_NOT_HANDLED) {
            return Ok(false);
        }
        let Some((address, original_byte)) = self.armed_breakpoint_under(thread_id) else {
            return Ok(false);
        };
        let step = super::StepOffBreakpoint {
            thread_id,
            address,
            report,
        };
        // Two threads can hit breakpoints at once: the second hit is
        // reported while the first thread's step off is running. Stepping
        // this one now would overwrite that step, whose single-step
        // exception was then reported as a step nobody asked for. Hold
        // this thread instead; it steps off in turn (see `end_step_off`).
        if self.step_off.is_some() {
            self.hold_thread(thread_id);
            self.queued_step_offs.push_back(step);
            if let Err(error) = self.continue_pending_debug_event() {
                self.queued_step_offs.pop_back();
                return Err(error);
            }
            self.state.status = DebugStatus::Running;
            return Ok(true);
        }
        self.write_memory(address, &[original_byte])?;
        if let Err(error) = self.set_trap_flag(thread_id) {
            let _ = self.write_memory(address, &[BREAKPOINT_BYTE]);
            return Err(error);
        }
        // While the breakpoint is lifted, any thread that reaches it runs
        // straight through, and that hit is lost: keep the other threads
        // still until the step is over. `ContinueDebugEvent` resumes them
        // all otherwise, and they run for as long as the stepping thread
        // takes to raise its single-step exception.
        self.hold_other_threads(thread_id);
        self.step_off = Some(step);
        if let Err(error) = self.continue_pending_debug_event() {
            self.step_off = None;
            self.release_threads_held_for_step_off();
            let _ = self.clear_trap_flag(thread_id);
            let _ = self.write_memory(address, &[BREAKPOINT_BYTE]);
            return Err(error);
        }
        self.state.status = DebugStatus::Running;
        Ok(true)
    }

    /// Suspend every known thread but `thread_id` for a step off a
    /// breakpoint. A thread that cannot be suspended (it is exiting) is
    /// skipped: it cannot reach the breakpoint either.
    fn hold_other_threads(&mut self, thread_id: u32) {
        let others: Vec<u32> = self
            .state
            .threads
            .keys()
            .copied()
            .filter(|&tid| tid != thread_id)
            .collect();
        for tid in others {
            self.hold_thread(tid);
        }
    }

    /// Suspend one thread for the step off a breakpoint, once.
    pub(super) fn hold_thread(&mut self, thread_id: u32) {
        if self.held_for_step_off.contains(&thread_id) {
            return;
        }
        // SAFETY: OpenThread takes only an id and flags. A failure, for instance a thread that is
        // exiting, makes this return without a handle.
        let Ok(handle) = (unsafe { OpenThread(THREAD_ALL_ACCESS, false, thread_id) }) else {
            return;
        };
        let handle = super::super::OwnedHandle(handle);
        // SAFETY: `handle` is an `OwnedHandle`, open until the end of this function; the call takes
        // no pointers. A `u32::MAX` return means the suspend failed and is checked.
        if unsafe { SuspendThread(handle.0) } != u32::MAX {
            self.held_for_step_off.push(thread_id);
        }
    }

    /// Resume one thread held for the step off a breakpoint.
    fn release_thread(&mut self, thread_id: u32) {
        let Some(index) = self
            .held_for_step_off
            .iter()
            .position(|&held| held == thread_id)
        else {
            return;
        };
        self.held_for_step_off.swap_remove(index);
        // SAFETY: OpenThread takes only an id and flags; a failure leaves nothing to resume.
        if let Ok(handle) = unsafe { OpenThread(THREAD_ALL_ACCESS, false, thread_id) } {
            let handle = super::super::OwnedHandle(handle);
            // SAFETY: `handle` is an `OwnedHandle`, open until the end of this block; the call
            // takes no pointers. The previous suspend count it returns is deliberately unused.
            unsafe { ResumeThread(handle.0) };
        }
    }

    /// Resume the threads a step off a breakpoint suspended. Each was
    /// suspended once, so it is resumed once: a thread the user suspended
    /// stays suspended.
    pub(super) fn release_threads_held_for_step_off(&mut self) {
        for tid in std::mem::take(&mut self.held_for_step_off) {
            // SAFETY: OpenThread takes only an id and flags; a failure leaves nothing to resume.
            if let Ok(handle) = unsafe { OpenThread(THREAD_ALL_ACCESS, false, tid) } {
                let handle = super::super::OwnedHandle(handle);
                // SAFETY: `handle` is an `OwnedHandle`, open until the end of this block; the call
                // takes no pointers. The previous suspend count it returns is deliberately unused.
                unsafe { ResumeThread(handle.0) };
            }
        }
    }

    /// Start the step off a breakpoint that `next` queued for, now that
    /// `ended`'s step is over: `ended` is held in its turn, `next` runs one
    /// instruction with its breakpoint lifted, and everyone else stays held.
    pub(super) fn start_queued_step_off(&mut self, ended: u32, next: super::StepOffBreakpoint) {
        self.hold_thread(ended);
        if let Some(original) = self
            .state
            .breakpoints
            .get(&next.address)
            .filter(|bp| {
                bp.enabled && bp.kind == fission_dynamic::debug::types::BreakpointKind::Software
            })
            .map(|bp| bp.original_byte)
        {
            let _ = self.write_memory(next.address, &[original]);
        }
        if let Err(error) = self.set_trap_flag(next.thread_id) {
            // Without the trap the step would never end and every held
            // thread would stay held: give up the queue instead. Its threads
            // stand on breakpoints that are back in place, and report each
            // hit once more.
            self.state.last_event = Some(format!(
                "Could not step thread {} off the breakpoint at 0x{:x}: {error}",
                next.thread_id, next.address
            ));
            for step in std::iter::once(next).chain(std::mem::take(&mut self.queued_step_offs)) {
                if self.software_breakpoint_set_at(step.address) {
                    let _ = self.write_memory(step.address, &[BREAKPOINT_BYTE]);
                }
            }
            self.release_threads_held_for_step_off();
            return;
        }
        self.step_off = Some(next);
        self.release_thread(next.thread_id);
    }

    pub(super) fn continue_execution(&mut self) -> FissionResult<()> {
        if self.step_off_breakpoint(false)? {
            return Ok(());
        }
        self.continue_pending_debug_event()?;
        if self.state.status != DebugStatus::Terminated {
            self.state.status = DebugStatus::Running;
        }
        Ok(())
    }

    /// Step the selected thread one instruction.
    ///
    /// It used to step the event thread whatever was selected, so
    /// `switch-thread` followed by `step` moved a thread nobody asked about.
    /// A selected thread other than the event thread is stepped by its trap
    /// flag while the event is continued -- unless the event thread stands on
    /// one of our breakpoints: resuming it would execute that `INT3` again and
    /// report a hit that never happened, so that case is refused.
    pub(super) fn single_step(&mut self) -> FissionResult<()> {
        let event_thread = self.event_thread_id();
        let tid = self
            .state
            .selected_thread_id()
            .ok_or_else(|| FissionError::debug("No thread id"))?;
        if Some(tid) == event_thread {
            if self.step_off_breakpoint(true)? {
                return Ok(());
            }
        } else if let Some(event_thread) = event_thread {
            if self.pending_continue_status.is_some() {
                if let Some((address, _)) = self.armed_breakpoint_under(event_thread) {
                    return Err(FissionError::debug(format!(
                        "thread {event_thread} is stopped on the breakpoint at 0x{address:x}; \
                         continue or step that thread before stepping thread {tid}, \
                         or it would hit the breakpoint again"
                    )));
                }
            }
        }
        // SAFETY: `h_thread` is an `OwnedHandle`, so it is closed once on every path including the
        // `?` returns. `CONTEXT` and `WOW64_CONTEXT` are plain C structs for which all-zero is
        // valid, `ContextFlags` is set before the call, and `&mut ctx` is a live local of the type
        // the API expects (`CONTEXT`'s 16-byte alignment is part of its Rust type).
        unsafe {
            let h_thread = super::super::OwnedHandle(
                OpenThread(THREAD_ALL_ACCESS, false, tid)
                    .map_err(|e| FissionError::debug(format!("OpenThread failed: {:?}", e)))?,
            );

            let registers: fission_dynamic::debug::types::RegisterState;

            if self.is_wow64 == Some(true) {
                let mut ctx: WOW64_CONTEXT = std::mem::zeroed();
                ctx.ContextFlags = WOW64_CONTEXT_ALL;
                Wow64GetThreadContext(h_thread.0, &mut ctx).map_err(|e| {
                    FissionError::debug(format!("Wow64GetThreadContext failed: {:?}", e))
                })?;
                registers = fission_dynamic::debug::types::RegisterState::at(ctx.Eip as u64)
                    .with("EAX", ctx.Eax as u64)
                    .with("EBX", ctx.Ebx as u64)
                    .with("ECX", ctx.Ecx as u64)
                    .with("EDX", ctx.Edx as u64)
                    .with("ESI", ctx.Esi as u64)
                    .with("EDI", ctx.Edi as u64)
                    .with("EBP", ctx.Ebp as u64)
                    .with("ESP", ctx.Esp as u64)
                    .with("EIP", ctx.Eip as u64)
                    .with("EFLAGS", ctx.EFlags as u64);
                self.record_ttd_snapshot(tid, &registers);
                ctx.EFlags |= TRAP_FLAG as u32;
                Wow64SetThreadContext(h_thread.0, &ctx).map_err(|e| {
                    FissionError::debug(format!("Wow64SetThreadContext failed: {:?}", e))
                })?;
            } else {
                let mut ctx: CONTEXT = std::mem::zeroed();
                ctx.ContextFlags = CONTEXT_FLAGS(CONTEXT_ALL);
                GetThreadContext(h_thread.0, &mut ctx).map_err(|e| {
                    FissionError::debug(format!("GetThreadContext failed: {:?}", e))
                })?;

                registers = fission_dynamic::debug::types::RegisterState::at(ctx.Rip)
                    .with("RAX", ctx.Rax)
                    .with("RBX", ctx.Rbx)
                    .with("RCX", ctx.Rcx)
                    .with("RDX", ctx.Rdx)
                    .with("RSI", ctx.Rsi)
                    .with("RDI", ctx.Rdi)
                    .with("RBP", ctx.Rbp)
                    .with("RSP", ctx.Rsp)
                    .with("R8", ctx.R8)
                    .with("R9", ctx.R9)
                    .with("R10", ctx.R10)
                    .with("R11", ctx.R11)
                    .with("R12", ctx.R12)
                    .with("R13", ctx.R13)
                    .with("R14", ctx.R14)
                    .with("R15", ctx.R15)
                    .with("RIP", ctx.Rip)
                    .with("RFLAGS", ctx.EFlags as u64);
                self.record_ttd_snapshot(tid, &registers);

                ctx.EFlags |= TRAP_FLAG as u32;

                SetThreadContext(h_thread.0, &ctx).map_err(|e| {
                    FissionError::debug(format!("SetThreadContext failed: {:?}", e))
                })?;
            }
        }

        // Continue to let the CPU execute one instruction and hit the trap.
        self.continue_pending_debug_event()?;
        self.state.status = DebugStatus::Running;
        Ok(())
    }
}
