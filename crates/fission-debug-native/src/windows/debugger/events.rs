//! Debug-event wait/continue plumbing and `process_debug_event` for `WindowsDebugger`.

use super::*;

impl WindowsDebugger {
    /// Ensure process handle is available
    pub(super) fn ensure_process_handle(&mut self) -> FissionResult<HANDLE> {
        if let Some(h) = self.process_handle {
            return Ok(h);
        }
        let pid = self
            .state
            .attached_pid
            .ok_or_else(|| FissionError::debug("Not attached"))?;
        // SAFETY: OpenProcess takes no pointers. On success the handle is stored in
        // `self.process_handle`, which owns it (closed only where the field is taken out or
        // replaced: `detach`, `launch`, `forget_exited_process` and `Drop`).
        unsafe {
            let h = OpenProcess(PROCESS_ALL_ACCESS, false, pid)
                .map_err(|e| FissionError::debug(format!("OpenProcess failed: {:?}", e)))?;
            self.process_handle = Some(h);
            Ok(h)
        }
    }

    pub(super) fn wait_for_debug_event(
        &mut self,
        timeout_ms: u32,
    ) -> FissionResult<Option<fission_dynamic::debug::types::DebugEvent>> {
        // A reported event leaves the whole process frozen until it is
        // continued, so no further event can arrive: report none rather than
        // fail. A session drains events after every command and may already
        // have taken the one an `event` command is waiting for; that event was
        // returned to the caller, and the target is `Suspended` on it.
        if self.pending_continue_status.is_some() {
            return Ok(None);
        }

        let mut raw = DEBUG_EVENT::default();
        // SAFETY: `raw` is a live, zero-initialised `DEBUG_EVENT`; WaitForDebugEvent writes at most
        // one event into it, and it is read only on `Ok`.
        match unsafe { WaitForDebugEvent(&mut raw, timeout_ms) } {
            Ok(()) => {
                let (event, status) = self.process_debug_event(&raw);
                self.pending_continue_status = Some(status);

                // The common event enum intentionally omits raw Win32 events
                // that carry no user-visible state. They still must be
                // continued here or the target would remain suspended with
                // no event for the caller to acknowledge.
                if event.is_none() {
                    self.continue_pending_debug_event()?;
                }
                if matches!(
                    event.as_ref(),
                    Some(fission_dynamic::debug::types::DebugEvent::ProcessExited { .. })
                ) {
                    self.continue_pending_debug_event()?;
                    self.forget_exited_process();
                } else if event.is_some() && self.state.status == DebugStatus::Running {
                    // Every thread is stopped until `ContinueDebugEvent`, a DLL
                    // load or a new thread no less than a breakpoint. Saying
                    // `Running` here told the caller it could wait for more.
                    self.state.status = DebugStatus::Suspended;
                }

                // The cached registers belong to the selected thread, which a
                // reported event has just made the event thread.
                if self.state.status == DebugStatus::Suspended {
                    self.refresh_selected_registers();
                }

                Ok(event)
            }
            Err(error) if error.code().0 as u32 == 0x8007_0079 => Ok(None),
            Err(error) => Err(FissionError::debug(format!(
                "WaitForDebugEvent failed: {error:?}"
            ))),
        }
    }

    /// The process has exited and its exit event is continued: nothing is
    /// attached any more, as on the other backends. `is_attached` used to stay
    /// true after the exit, and the process handle stayed open.
    pub(super) fn forget_exited_process(&mut self) {
        self.state.attached_pid = None;
        self.state.status = DebugStatus::Terminated;
        if let Some(handle) = self.process_handle.take() {
            // SAFETY: `handle` was taken out of `self.process_handle`, so this is its only close
            // and the field no longer holds it.
            unsafe {
                let _ = CloseHandle(handle);
            }
        }
        self.is_wow64 = None;
        self.wow64_loader_breakpoint_pending = false;
        self.pending_continue_status = None;
        self.stop_ttd_recording();
    }

    pub(super) fn continue_pending_debug_event(&mut self) -> FissionResult<()> {
        let pid = self
            .state
            .attached_pid
            .ok_or_else(|| FissionError::debug("Not attached"))?;
        // The event thread, never the selected one: Windows refuses to
        // continue an event on any other thread.
        let tid = self
            .event_thread_id()
            .ok_or_else(|| FissionError::debug("No thread id"))?;
        let status = self.pending_continue_status.unwrap_or(DBG_CONTINUE);

        // SAFETY: takes plain ids and a status, no pointers. `pid` is `attached_pid` and `tid` is
        // the event thread, the one ContinueDebugEvent requires. A failure is returned and leaves
        // `pending_continue_status` set.
        unsafe {
            ContinueDebugEvent(pid, tid, status)
                .map_err(|e| FissionError::debug(format!("Continue failed: {e:?}")))?;
        }
        self.pending_continue_status = None;
        Ok(())
    }

    /// Record a TTD snapshot if recording is active
    pub(super) fn record_ttd_snapshot(
        &self,
        thread_id: u32,
        registers: &fission_dynamic::debug::types::RegisterState,
    ) {
        if let Some(timeline_arc) = &self.ttd_timeline {
            if let Ok(mut timeline) = timeline_arc.lock() {
                if timeline.is_recording() {
                    timeline.record_event(registers.clone(), thread_id);
                }
            }
        }
    }

    // ========================================================================
    // Integrated Debug Event Processing
    // ========================================================================

    /// Process a raw Win32 `DEBUG_EVENT` and update internal `DebugState`.
    ///
    /// Returns the translated [`DebugEvent`] (if any) and the `NTSTATUS`
    /// that should be passed to `ContinueDebugEvent`.
    pub fn process_debug_event(
        &mut self,
        debug_event: &DEBUG_EVENT,
    ) -> (Option<fission_dynamic::debug::types::DebugEvent>, NTSTATUS) {
        let code = debug_event.dwDebugEventCode;
        let _proc_id = debug_event.dwProcessId;
        let thread_id = debug_event.dwThreadId;

        self.state.last_thread_id = Some(thread_id);
        self.state.event_count += 1;

        let (evt, status) = match code {
            CREATE_PROCESS_DEBUG_EVENT => {
                // SAFETY: `dwDebugEventCode` selects `u.CreateProcessInfo` (this arm matches on
                // it), and every field of the variants is plain integer or pointer data, so the
                // read yields a valid value. The event is one WaitForDebugEvent filled, or one a
                // test built for that code; this is a `pub fn`, so that is a contract on the
                // caller. The copy is by value.
                let info = unsafe { debug_event.u.CreateProcessInfo };
                // Register main thread
                self.state.threads.insert(
                    thread_id,
                    fission_dynamic::debug::types::ThreadInfo {
                        thread_id,
                        start_address: info.lpStartAddress.map(|p| p as usize as u64).unwrap_or(0),
                        suspended: false,
                        is_main: true,
                    },
                );
                // Register main module
                let base = info.lpBaseOfImage as u64;
                let mut module_name =
                    self.read_image_name_safe(info.lpImageName as usize as u64, info.fUnicode != 0);
                // `lpImageName` is optional and, for the process image, is
                // in practice never readable this early (launch or attach):
                // the image was listed as `<unknown>`. The process knows its
                // own image path.
                if module_name == "<unknown>" {
                    if let Some(path) = file_handle_path(info.hFile)
                        .or_else(|| process::process_image_path(info.hProcess))
                        .or_else(|| self.process_handle.and_then(process::process_image_path))
                    {
                        module_name = path;
                    }
                }
                // The image's file handle is the debugger's to close; it was
                // leaked, once per process.
                if !info.hFile.is_invalid() {
                    // SAFETY: `info.hFile` is the image-file handle that a debug event hands to the
                    // debugger to close. It was checked valid just above, `file_handle_path` is
                    // finished with it, it is not used after this close, and nothing else closes
                    // it. For a hand-built event the caller must supply null, invalid or a handle
                    // it gives up.
                    unsafe {
                        let _ = CloseHandle(info.hFile);
                    }
                }
                let short = module_short_name(&module_name);
                let mod_size = self.get_module_size(base) as u64;
                self.state.modules.insert(
                    base,
                    fission_dynamic::debug::types::ModuleInfo {
                        base_address: base,
                        size: mod_size,
                        path: module_name.clone(),
                        name: short,
                    },
                );
                (
                    Some(fission_dynamic::debug::types::DebugEvent::ProcessCreated {
                        pid: _proc_id,
                        main_thread_id: thread_id,
                    }),
                    DBG_CONTINUE,
                )
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                // SAFETY: `dwDebugEventCode` selects `u.ExitProcess` (this arm matches on it), and
                // every field of the variants is plain integer or pointer data, so the read yields
                // a valid value. The event is one WaitForDebugEvent filled, or one a test built for
                // that code; this is a `pub fn`, so that is a contract on the caller.
                let exit_code = unsafe { debug_event.u.ExitProcess.dwExitCode };
                self.state.status = DebugStatus::Terminated;
                // The process's threads are gone; their ids may be reused.
                self.step_off = None;
                self.held_for_step_off.clear();
                self.queued_step_offs.clear();
                (
                    Some(fission_dynamic::debug::types::DebugEvent::ProcessExited { exit_code }),
                    DBG_CONTINUE,
                )
            }
            CREATE_THREAD_DEBUG_EVENT => {
                // SAFETY: `dwDebugEventCode` selects `u.CreateThread` (this arm matches on it), and
                // every field of the variants is plain integer or pointer data, so the read yields
                // a valid value. The event is one WaitForDebugEvent filled, or one a test built for
                // that code; this is a `pub fn`, so that is a contract on the caller. The copy is
                // by value.
                let info = unsafe { debug_event.u.CreateThread };
                // A thread started while a step off a breakpoint runs could
                // reach the lifted breakpoint as well as any other.
                if self.step_off.is_some() {
                    self.hold_thread(thread_id);
                }
                self.state.threads.insert(
                    thread_id,
                    fission_dynamic::debug::types::ThreadInfo {
                        thread_id,
                        start_address: info.lpStartAddress.map(|p| p as usize as u64).unwrap_or(0),
                        suspended: false,
                        is_main: false,
                    },
                );
                (
                    Some(fission_dynamic::debug::types::DebugEvent::ThreadCreated { thread_id }),
                    DBG_CONTINUE,
                )
            }
            EXIT_THREAD_DEBUG_EVENT => {
                // Removing the thread and moving the selection off it is the
                // shared rule, applied below. A step off a breakpoint the
                // thread never finished must not leave the breakpoint lifted.
                self.end_step_off(thread_id);
                self.held_for_step_off.retain(|&held| held != thread_id);
                self.queued_step_offs
                    .retain(|step| step.thread_id != thread_id);
                (
                    Some(fission_dynamic::debug::types::DebugEvent::ThreadExited { thread_id }),
                    DBG_CONTINUE,
                )
            }
            LOAD_DLL_DEBUG_EVENT => {
                // SAFETY: `dwDebugEventCode` selects `u.LoadDll` (this arm matches on it), and
                // every field of the variants is plain integer or pointer data, so the read yields
                // a valid value. The event is one WaitForDebugEvent filled, or one a test built for
                // that code; this is a `pub fn`, so that is a contract on the caller. The copy is
                // by value.
                let info = unsafe { debug_event.u.LoadDll };
                let base = info.lpBaseOfDll as u64;
                let mut name =
                    self.read_image_name_safe(info.lpImageName as usize as u64, info.fUnicode != 0);
                // `lpImageName` is optional. In a WOW64 process some 64-bit
                // DLLs arrive without one and were listed as `<unknown>`;
                // the event's file handle names the file mapped.
                if name == "<unknown>" {
                    if let Some(path) = file_handle_path(info.hFile) {
                        name = path;
                    }
                }
                let short = module_short_name(&name);
                let mod_size = self.get_module_size(base) as u64;
                self.state.modules.insert(
                    base,
                    fission_dynamic::debug::types::ModuleInfo {
                        base_address: base,
                        size: mod_size,
                        path: name.clone(),
                        name: short.clone(),
                    },
                );
                // Close the DLL file handle if provided
                if !info.hFile.is_invalid() {
                    // SAFETY: `info.hFile` is the image-file handle that a debug event hands to the
                    // debugger to close. It was checked valid just above, `file_handle_path` is
                    // finished with it, it is not used after this close, and nothing else closes
                    // it. For a hand-built event the caller must supply null, invalid or a handle
                    // it gives up.
                    unsafe {
                        let _ = CloseHandle(info.hFile);
                    }
                }
                (
                    Some(fission_dynamic::debug::types::DebugEvent::DllLoaded {
                        base_address: base,
                        name: short,
                    }),
                    DBG_CONTINUE,
                )
            }
            UNLOAD_DLL_DEBUG_EVENT => {
                // SAFETY: `dwDebugEventCode` selects `u.UnloadDll` (this arm matches on it), and
                // every field of the variants is plain integer or pointer data, so the read yields
                // a valid value. The event is one WaitForDebugEvent filled, or one a test built for
                // that code; this is a `pub fn`, so that is a contract on the caller.
                let base = unsafe { debug_event.u.UnloadDll.lpBaseOfDll } as u64;
                self.state.modules.remove(&base);
                (
                    Some(fission_dynamic::debug::types::DebugEvent::DllUnloaded {
                        base_address: base,
                    }),
                    DBG_CONTINUE,
                )
            }
            // SAFETY: `dwDebugEventCode` selects `u.Exception` (this arm matches on it), and every
            // field of the variants is plain integer or pointer data, so the read yields a valid
            // value. The event is one WaitForDebugEvent filled, or one a test built for that code;
            // this is a `pub fn`, so that is a contract on the caller. Only the `debug_event.u`
            // read needs `unsafe`; the rest of this arm is safe code inside the same block.
            EXCEPTION_DEBUG_EVENT => unsafe {
                let info = debug_event.u.Exception;
                let record = info.ExceptionRecord;
                let is_first = info.dwFirstChance != 0;
                let address = record.ExceptionAddress as u64;
                let code_raw: u32 = record.ExceptionCode.0 as u32;

                if code_raw == STATUS_WX86_BREAKPOINT
                    && self.wow64_loader_breakpoint_pending
                    && self.state.system_breakpoint_consumed
                    && !self.software_breakpoint_set_at(address)
                {
                    // The 32-bit loader's breakpoint in a launched WOW64
                    // process. The launch already stopped at the 64-bit one;
                    // this was reported as a second `BreakpointHit`, at an
                    // address nobody set (#1812). Absorbed: continued as the
                    // loader expects, with nothing reported.
                    self.wow64_loader_breakpoint_pending = false;
                    self.state.last_event = Some(format!(
                        "WOW64 loader breakpoint at 0x{address:x} (absorbed)"
                    ));
                    (None, DBG_CONTINUE)
                } else if is_breakpoint_exception(code_raw) {
                    // System breakpoint (first ntdll break): consume silently
                    if !self.state.system_breakpoint_consumed {
                        self.state.system_breakpoint_consumed = true;
                        self.state.status = DebugStatus::Suspended;
                        self.state.last_event =
                            Some("System breakpoint (initial attach)".to_string());
                        (
                            Some(fission_dynamic::debug::types::DebugEvent::BreakpointHit {
                                address,
                                thread_id,
                            }),
                            DBG_CONTINUE,
                        )
                    } else {
                        // User breakpoint or step-over temp BP
                        self.state.status = DebugStatus::Suspended;
                        let ours = self
                            .state
                            .breakpoints
                            .get(&address)
                            .filter(|bp| {
                                bp.enabled
                                    && bp.kind
                                        == fission_dynamic::debug::types::BreakpointKind::Software
                            })
                            .cloned();
                        if let Some(bp) = ours {
                            // `ExceptionAddress` is the INT3; the thread's
                            // instruction pointer is already one byte past it.
                            // Resuming from there runs the replaced
                            // instruction from its second byte.
                            if let Err(error) = self.set_thread_pc(thread_id, address) {
                                self.state.last_event = Some(format!(
                                    "Could not move thread {thread_id} back onto the breakpoint at 0x{address:x}: {error}"
                                ));
                            }
                            if bp.temporary {
                                let _ = self.write_memory(address, &[bp.original_byte]);
                                self.state.breakpoints.remove(&address);
                            } else if let Some(bp) = self.state.breakpoints.get_mut(&address) {
                                bp.hits = bp.hits.saturating_add(1);
                            }
                        }
                        self.state.last_event =
                            Some(format!("Breakpoint hit at 0x{:016x}", address));
                        (
                            Some(fission_dynamic::debug::types::DebugEvent::BreakpointHit {
                                address,
                                thread_id,
                            }),
                            DBG_CONTINUE,
                        )
                    }
                } else if is_single_step_exception(code_raw) {
                    // The step off a breakpoint ended: the breakpoint goes back.
                    let stepped_off = self.end_step_off(thread_id);
                    // Hardware breakpoints also raise STATUS_SINGLE_STEP; inspect Dr6.
                    if let Some(hw_addr) = self.check_hw_breakpoint_hit(thread_id) {
                        self.state.status = DebugStatus::Suspended;
                        self.state.last_event =
                            Some(format!("Hardware breakpoint hit at 0x{:016x}", hw_addr));
                        (
                            Some(fission_dynamic::debug::types::DebugEvent::BreakpointHit {
                                address: hw_addr,
                                thread_id,
                            }),
                            DBG_CONTINUE,
                        )
                    } else if stepped_off.is_some_and(|step| !step.report) {
                        // Only the way past a breakpoint for a `continue`:
                        // nothing to report, and the target runs on.
                        self.state.status = DebugStatus::Running;
                        (None, DBG_CONTINUE)
                    } else {
                        self.state.status = DebugStatus::Suspended;
                        self.state.last_event =
                            Some(format!("Single step at thread {}", thread_id));
                        (
                            Some(fission_dynamic::debug::types::DebugEvent::SingleStep {
                                thread_id,
                            }),
                            DBG_CONTINUE,
                        )
                    }
                } else {
                    // The instruction a step off a breakpoint ran raised an
                    // exception of its own instead of finishing: the step is
                    // over, and its single-step exception will not come. The
                    // target's handler may resume anywhere -- an `__except`
                    // block does, with the trap flag clear -- so put the
                    // breakpoint back now, or it stays lifted for good and
                    // the next arrival at it runs straight through. And
                    // clear the trap flag, so a handler that resumes this
                    // context does not stop one instruction later for a
                    // step nobody asked for.
                    if self.end_step_off(thread_id).is_some() {
                        let _ = self.clear_trap_flag(thread_id);
                    }
                    // The target's own exception, reported and then passed on
                    // unhandled whichever chance it is. At first chance the
                    // target's handlers get it. At second chance none did, and
                    // the process ends with the exception's code, as it would
                    // with no debugger: `DBG_CONTINUE` there resumed the
                    // faulting instruction, which faulted again, for ever.
                    if !is_first {
                        self.state.status = DebugStatus::Suspended;
                    }
                    let status = DBG_EXCEPTION_NOT_HANDLED;
                    self.last_target_exception = Some(code_raw);
                    self.state.last_event = Some(format!(
                        "Exception 0x{:08x} at 0x{:016x} ({})",
                        code_raw,
                        address,
                        if is_first { "first" } else { "second" }
                    ));
                    (
                        Some(fission_dynamic::debug::types::DebugEvent::Exception {
                            code: code_raw,
                            address,
                            first_chance: Some(is_first),
                        }),
                        status,
                    )
                }
            },
            OUTPUT_DEBUG_STRING_EVENT => {
                // SAFETY: `dwDebugEventCode` selects `u.DebugString` (this arm matches on it), and
                // every field of the variants is plain integer or pointer data, so the read yields
                // a valid value. The event is one WaitForDebugEvent filled, or one a test built for
                // that code; this is a `pub fn`, so that is a contract on the caller. The copy is
                // by value.
                let info = unsafe { debug_event.u.DebugString };
                let message = self.read_debug_string(&info);
                self.state.last_event = Some(format!("OutputDebugString: {}", message));
                (
                    Some(fission_dynamic::debug::types::DebugEvent::OutputString { message }),
                    DBG_CONTINUE,
                )
            }
            _ => (None, DBG_CONTINUE),
        };

        // A reported event selects its thread; an absorbed one moves only the
        // thread the event must be continued on. See `DebugState`'s
        // thread-selection contract.
        self.state.observe_event_thread(thread_id, evt.as_ref());
        if let Some(event) = evt.as_ref() {
            self.last_stop = Some(fission_dynamic::debug::types::stop_reason_for_event(event));
        }

        (evt, status)
    }

    /// Cache the selected thread's registers in the state, or clear the cache
    /// when they cannot be read, so it never shows another thread's.
    /// End the step off a breakpoint that `thread_id` was making, if any,
    /// and put the breakpoint back if it is still set. Every way a step can
    /// end comes here: its single-step exception, an exception the stepped
    /// instruction raised instead, or the thread's exit.
    ///
    /// A thread queued behind this step (see `step_off_breakpoint`) starts
    /// its own now, and the breakpoint stays lifted if it is the same one;
    /// otherwise the held threads are let go.
    pub(super) fn end_step_off(&mut self, thread_id: u32) -> Option<StepOffBreakpoint> {
        let step = self.step_off.filter(|step| step.thread_id == thread_id)?;
        self.step_off = None;
        let next = self.queued_step_offs.pop_front();
        if next.map(|next| next.address) != Some(step.address)
            && self.software_breakpoint_set_at(step.address)
        {
            let _ = self.write_memory(step.address, &[BREAKPOINT_BYTE]);
        }
        match next {
            Some(next) => self.start_queued_step_off(step.thread_id, next),
            None => self.release_threads_held_for_step_off(),
        }
        Some(step)
    }

    /// Whether one of our enabled software breakpoints is set at `address`.
    pub(crate) fn software_breakpoint_set_at(&self, address: u64) -> bool {
        self.state.breakpoints.get(&address).is_some_and(|bp| {
            bp.enabled && bp.kind == fission_dynamic::debug::types::BreakpointKind::Software
        })
    }

    pub(super) fn refresh_selected_registers(&mut self) {
        self.state.registers = self
            .state
            .selected_thread_id()
            .and_then(|thread_id| self.fetch_registers(thread_id).ok());
    }

    /// The thread a debug event is pending on: `ContinueDebugEvent` must name
    /// it, and only it can be standing on a breakpoint it just hit.
    pub(crate) fn event_thread_id(&self) -> Option<u32> {
        self.state.last_thread_id.or(self.state.main_thread_id)
    }
}
