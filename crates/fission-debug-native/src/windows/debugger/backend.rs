//! The `ExecutionBackend` implementation for `WindowsDebugger`.

use super::*;

impl ExecutionBackend for WindowsDebugger {
    fn capabilities(&self) -> fission_dynamic::debug::capabilities::DebugBackendCapabilities {
        use fission_dynamic::debug::capabilities::{
            BackendAvailability, DebugBackendCapabilities, DebugBackendKind, DebugOperation,
            RuntimeRequirement,
        };

        DebugBackendCapabilities::new(
            DebugBackendKind::WindowsNative,
            BackendAvailability::Available,
            &[
                DebugOperation::ProcessEnumeration,
                DebugOperation::Launch,
                DebugOperation::Attach,
                DebugOperation::Detach,
                DebugOperation::ContinueExecution,
                DebugOperation::PollEvent,
                DebugOperation::SingleStep,
                DebugOperation::StepOver,
                DebugOperation::StepOut,
                DebugOperation::Pause,
                DebugOperation::Terminate,
                DebugOperation::SkipInstruction,
                DebugOperation::SoftwareBreakpoints,
                DebugOperation::BreakpointEnableDisable,
                DebugOperation::BreakpointList,
                DebugOperation::RegisterRead,
                DebugOperation::RegisterWrite,
                DebugOperation::MemoryRead,
                DebugOperation::MemoryWrite,
                DebugOperation::RemoteMemoryAllocate,
                DebugOperation::RemoteMemoryFree,
                DebugOperation::PageProtectionRead,
                DebugOperation::PageProtectionWrite,
                DebugOperation::StackPeek,
                DebugOperation::StackPop,
                DebugOperation::StackPush,
                DebugOperation::ModuleList,
                DebugOperation::ThreadList,
                DebugOperation::ThreadSwitch,
                DebugOperation::ModuleExports,
                DebugOperation::ModuleImports,
            ],
        )
        .conditionally_supporting(
            DebugOperation::Launch,
            &[RuntimeRequirement::TargetProcessAllowsDebugging],
        )
        .conditionally_supporting(
            DebugOperation::Attach,
            &[RuntimeRequirement::TargetProcessAllowsDebugging],
        )
    }

    fn set_timeline(&mut self, timeline: Arc<Mutex<Timeline>>) {
        self.set_ttd_timeline(timeline);
    }

    fn enumerate_processes() -> Vec<ProcessInfo> {
        process::enumerate_processes()
    }

    fn attach(&mut self, pid: u32) -> FissionResult<()> {
        WindowsDebugger::attach(self, pid)
    }

    fn detach(&mut self) -> FissionResult<()> {
        WindowsDebugger::detach(self)
    }

    fn is_attached(&self) -> bool {
        WindowsDebugger::is_attached(self)
    }

    fn attached_pid(&self) -> Option<u32> {
        WindowsDebugger::attached_pid(self)
    }

    fn continue_execution(&mut self) -> FissionResult<()> {
        WindowsDebugger::continue_execution(self)
    }

    fn single_step(&mut self) -> FissionResult<()> {
        WindowsDebugger::single_step(self)
    }

    fn poll_event(
        &mut self,
        timeout_ms: u32,
    ) -> FissionResult<Option<fission_dynamic::debug::types::DebugEvent>> {
        self.wait_for_debug_event(timeout_ms)
    }

    fn set_sw_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        WindowsDebugger::set_sw_breakpoint(self, address)
    }

    fn remove_sw_breakpoint(&mut self, address: u64) -> FissionResult<()> {
        WindowsDebugger::remove_sw_breakpoint(self, address)
    }

    fn read_memory(&self, address: u64, size: usize) -> FissionResult<Vec<u8>> {
        WindowsDebugger::read_memory(self, address, size)
    }

    fn write_memory(&mut self, address: u64, data: &[u8]) -> FissionResult<()> {
        WindowsDebugger::write_memory(self, address, data)
    }

    fn fetch_registers(&mut self, thread_id: u32) -> FissionResult<RegisterState> {
        WindowsDebugger::fetch_registers(self, thread_id)
    }

    fn set_registers(&mut self, thread_id: u32, regs: &RegisterState) -> FissionResult<()> {
        WindowsDebugger::set_registers(self, thread_id, regs)
    }

    fn launch(&mut self, path: &str, args: &[String]) -> FissionResult<u32> {
        WindowsDebugger::launch(self, path, args)
    }

    fn step_over(&mut self) -> FissionResult<()> {
        WindowsDebugger::step_over(self)
    }

    fn step_out(&mut self) -> FissionResult<()> {
        WindowsDebugger::step_out(self)
    }

    fn pause(&mut self) -> FissionResult<()> {
        WindowsDebugger::pause(self)
    }

    fn terminate(&mut self) -> FissionResult<()> {
        WindowsDebugger::terminate(self)
    }

    fn set_current_thread(&mut self, thread_id: u32) -> FissionResult<()> {
        WindowsDebugger::set_current_thread(self, thread_id)
    }

    fn suspend_thread(&mut self, thread_id: u32) -> FissionResult<u32> {
        WindowsDebugger::suspend_thread(self, thread_id)
    }

    fn resume_thread(&mut self, thread_id: u32) -> FissionResult<u32> {
        WindowsDebugger::resume_thread(self, thread_id)
    }

    fn skip_instruction(&mut self) -> FissionResult<()> {
        WindowsDebugger::skip_instruction(self)
    }

    fn enable_breakpoint(&mut self, address: u64) -> FissionResult<bool> {
        WindowsDebugger::enable_breakpoint(self, address)
    }

    fn disable_breakpoint(&mut self, address: u64) -> FissionResult<bool> {
        WindowsDebugger::disable_breakpoint(self, address)
    }

    fn list_breakpoints(&self) -> Vec<Breakpoint> {
        WindowsDebugger::list_breakpoints(self)
    }

    fn remote_alloc(&mut self, address: u64, size: usize) -> FissionResult<u64> {
        WindowsDebugger::remote_alloc(self, address, size)
    }

    fn remote_free(&mut self, address: u64) -> FissionResult<()> {
        WindowsDebugger::remote_free(self, address)
    }

    fn get_page_rights(&self, address: u64) -> FissionResult<u32> {
        WindowsDebugger::get_page_rights(self, address)
    }

    fn set_page_rights(&mut self, address: u64, size: usize, protect: u32) -> FissionResult<()> {
        WindowsDebugger::set_page_rights(self, address, size, protect)
    }

    fn stack_peek(&self, offset: isize) -> FissionResult<u64> {
        WindowsDebugger::stack_peek(self, offset)
    }

    fn stack_pop(&mut self) -> FissionResult<u64> {
        WindowsDebugger::stack_pop(self)
    }

    fn stack_push(&mut self, value: u64) -> FissionResult<()> {
        WindowsDebugger::stack_push(self, value)
    }

    fn get_module_exports(
        &self,
        base: u64,
    ) -> FissionResult<Vec<fission_dynamic::debug::types::ExportInfo>> {
        WindowsDebugger::get_module_exports(self, base)
    }

    fn get_module_imports(
        &self,
        base: u64,
    ) -> FissionResult<Vec<fission_dynamic::debug::types::ImportInfo>> {
        WindowsDebugger::get_module_imports(self, base)
    }

    fn get_state(&self) -> fission_dynamic::debug::types::DebugState {
        self.state.clone()
    }

    /// The target's own exception the next resume or detach passes back to
    /// it unhandled, by its code. Breakpoint and single-step traps are the
    /// debugger's and are never owed (see `process_debug_event`).
    fn pending_signal(&self) -> Option<u32> {
        if self.pending_continue_status == Some(DBG_EXCEPTION_NOT_HANDLED) {
            self.last_target_exception
        } else {
            None
        }
    }

    /// Resume the pending exception as handled (`DBG_CONTINUE`) instead of
    /// passing it to the target's handlers. The thread then resumes at its
    /// context: a fault's instruction runs again unless the caller moved the
    /// program counter or fixed its cause first, and at second chance the
    /// process no longer ends with the exception.
    fn discard_pending_signal(&mut self) -> FissionResult<Option<u32>> {
        if self.state.attached_pid.is_none() {
            return Err(FissionError::debug("Not attached"));
        }
        let pending = self.pending_signal();
        if pending.is_some() {
            self.pending_continue_status = Some(DBG_CONTINUE);
        }
        Ok(pending)
    }

    /// The last reported event's label while the target is stopped on it.
    fn stop_reason(&self) -> Option<String> {
        match self.state.status {
            DebugStatus::Running | DebugStatus::Detached => None,
            _ => self.last_stop.clone(),
        }
    }
}
