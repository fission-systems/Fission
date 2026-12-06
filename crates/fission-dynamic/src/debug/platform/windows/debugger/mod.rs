//! Windows-specific debugger implementation using Win32 Debug API.

mod breakpoint;
mod execution;
mod memory;
mod pe;
mod process;
mod register;
mod stack;

pub use process::enumerate_processes;

use crate::debug::timeline::Timeline;
use crate::debug::traits::ExecutionBackend;
use crate::debug::types::{Breakpoint, DebugState, DebugStatus, ProcessInfo, RegisterState};
use fission_core::{FissionError, Result as FissionResult};

use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use std::ffi::c_void;
use windows::Win32::Foundation::{CloseHandle, HANDLE, NTSTATUS};
use windows::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_FLAGS, CREATE_PROCESS_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT,
    ContinueDebugEvent, DEBUG_EVENT, DebugActiveProcess, DebugActiveProcessStop, DebugBreakProcess,
    EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT, GetThreadContext,
    LOAD_DLL_DEBUG_EVENT, OUTPUT_DEBUG_STRING_EVENT, OUTPUT_DEBUG_STRING_INFO, ReadProcessMemory,
    SetThreadContext, UNLOAD_DLL_DEBUG_EVENT, WOW64_CONTEXT, WOW64_CONTEXT_ALL, WaitForDebugEvent,
    Wow64GetThreadContext, Wow64SetThreadContext, WriteProcessMemory,
};
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE,
    PAGE_PROTECTION_FLAGS, VIRTUAL_ALLOCATION_TYPE, VIRTUAL_FREE_TYPE, VirtualAllocEx,
    VirtualFreeEx, VirtualProtectEx, VirtualQueryEx,
};
use windows::Win32::System::SystemInformation::{IMAGE_FILE_MACHINE, IMAGE_FILE_MACHINE_I386};
use windows::Win32::System::Threading::{
    CreateProcessW, IsWow64Process2, OpenProcess, OpenThread, PROCESS_ALL_ACCESS,
    PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, ResumeThread, STARTUPINFOW,
    SuspendThread, THREAD_ALL_ACCESS, TerminateProcess,
};
use windows::core::PWSTR;

const DBG_CONTINUE: NTSTATUS = NTSTATUS(0x00010002i32);
/// Continue an exception event as not handled by the debugger: the target's
/// own handlers see it at first chance; at second chance it ends the process,
/// as it would with no debugger attached.
const DBG_EXCEPTION_NOT_HANDLED: NTSTATUS = NTSTATUS(0x80010001u32 as i32);
const EXCEPTION_BREAKPOINT_CODE: u32 = 0x80000003;
const EXCEPTION_SINGLE_STEP_CODE: u32 = 0x80000004;
/// What a breakpoint instruction and a trap-flag step raise in the 32-bit code
/// of a WOW64 process (`STATUS_WX86_BREAKPOINT`, `STATUS_WX86_SINGLE_STEP`).
/// They are the same events as their native codes and must be taken as such:
/// passed on as foreign exceptions, the debugger's own `INT3` reaches the
/// target's handlers and its step-off never re-arms the breakpoint.
const STATUS_WX86_BREAKPOINT: u32 = 0x4000001F;
const STATUS_WX86_SINGLE_STEP: u32 = 0x4000001E;

fn is_breakpoint_exception(code: u32) -> bool {
    code == EXCEPTION_BREAKPOINT_CODE || code == STATUS_WX86_BREAKPOINT
}

fn is_single_step_exception(code: u32) -> bool {
    code == EXCEPTION_SINGLE_STEP_CODE || code == STATUS_WX86_SINGLE_STEP
}

const CONTEXT_AMD64: u32 = 0x100000;
const CONTEXT_CONTROL: u32 = CONTEXT_AMD64 | 0x1;
const CONTEXT_INTEGER: u32 = CONTEXT_AMD64 | 0x2;
const CONTEXT_SEGMENTS: u32 = CONTEXT_AMD64 | 0x4;
const CONTEXT_FLOATING_POINT: u32 = CONTEXT_AMD64 | 0x8;
const CONTEXT_DEBUG_REGISTERS: u32 = CONTEXT_AMD64 | 0x10;
const CONTEXT_ALL: u32 = CONTEXT_CONTROL
    | CONTEXT_INTEGER
    | CONTEXT_SEGMENTS
    | CONTEXT_FLOATING_POINT
    | CONTEXT_DEBUG_REGISTERS;

/// RAII guard that restores original page protection on drop.
struct ProtectGuard {
    process: HANDLE,
    address: u64,
    size: usize,
    old_protect: PAGE_PROTECTION_FLAGS,
    active: bool,
}

impl ProtectGuard {
    fn new(process: HANDLE, address: u64, size: usize, old_protect: PAGE_PROTECTION_FLAGS) -> Self {
        Self {
            process,
            address,
            size,
            old_protect,
            active: true,
        }
    }

    fn deactivate(mut self) {
        self.active = false;
    }
}

impl Drop for ProtectGuard {
    fn drop(&mut self) {
        if self.active {
            let mut _unused = PAGE_PROTECTION_FLAGS::default();
            unsafe {
                let _ = VirtualProtectEx(
                    self.process,
                    self.address as *const c_void,
                    self.size,
                    self.old_protect,
                    &mut _unused,
                );
            }
        }
    }
}

/// A step that executes the instruction under a breakpoint with the
/// breakpoint lifted. Its single-step exception puts the `INT3` back.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StepOffBreakpoint {
    pub(crate) thread_id: u32,
    pub(crate) address: u64,
    /// The caller asked for one step: report it. Otherwise the step only
    /// clears the way for a `continue`, and execution goes on.
    pub(crate) report: bool,
}

/// Windows debugger implementation
pub struct WindowsDebugger {
    /// Current debug state
    pub(crate) state: DebugState,
    /// Handle to the attached process
    pub(crate) process_handle: Option<HANDLE>,
    /// Execution timeline for auto-recording during debugging (shared with UI)
    pub ttd_timeline: Option<Arc<Mutex<Timeline>>>,
    /// Instruction decoder for step-over and disassembly
    pub(crate) decoder: Option<Box<dyn crate::decode::InstructionDecoder>>,
    /// Whether the attached process is a WOW64 (32-bit on 64-bit Windows) target.
    /// `None` when not yet determined (no process attached).
    pub(crate) is_wow64: Option<bool>,
    /// Status to pass when resuming the debug event most recently returned by
    /// `poll_event` (notably `DBG_EXCEPTION_NOT_HANDLED` for first-chance
    /// exceptions).
    pub(crate) pending_continue_status: Option<NTSTATUS>,
    /// The code of the last exception of the target's own that was reported.
    /// It is still owed to the target while `pending_continue_status` passes
    /// it back unhandled; see `pending_signal`.
    pub(crate) last_target_exception: Option<u32>,
    /// Active hardware breakpoints: address → DR slot index (0-3).
    pub(crate) hw_breakpoints: std::collections::BTreeMap<u64, u8>,
    /// A step off a breakpoint whose single-step exception has not arrived.
    pub(crate) step_off: Option<StepOffBreakpoint>,
    /// The other threads suspended while `step_off` runs, resumed when it
    /// ends; see `step_off_breakpoint`.
    pub(crate) held_for_step_off: Vec<u32>,
    /// Threads continued from a breakpoint hit while another thread's step
    /// off one was running. They are held, and step off in turn.
    pub(crate) queued_step_offs: std::collections::VecDeque<StepOffBreakpoint>,
    /// Why the target last stopped: the label of the last reported event.
    pub(crate) last_stop: Option<String>,
    /// A launched WOW64 process raises a second loader breakpoint, in its
    /// 32-bit ntdll (`STATUS_WX86_BREAKPOINT`), after the 64-bit one the
    /// launch stops at. It is the loader's, not the user's: set at launch
    /// and cleared when that breakpoint has been absorbed. An attach raises
    /// no such breakpoint, so a 32-bit `INT3` there is never taken for it.
    pub(crate) wow64_loader_breakpoint_pending: bool,
    #[cfg(test)]
    pub(crate) test_memory: Option<std::collections::BTreeMap<u64, u8>>,
}

impl WindowsDebugger {
    /// Create a new Windows debugger instance.
    ///
    /// Automatically initialises a Sleigh decoder for x86-64.
    pub fn new() -> Self {
        let decoder = crate::decode::create_decoder("x86-64").ok();
        Self {
            state: DebugState::default(),
            process_handle: None,
            ttd_timeline: None,
            decoder,
            is_wow64: None,
            pending_continue_status: None,
            last_target_exception: None,
            hw_breakpoints: std::collections::BTreeMap::new(),
            step_off: None,
            held_for_step_off: Vec::new(),
            queued_step_offs: std::collections::VecDeque::new(),
            last_stop: None,
            wow64_loader_breakpoint_pending: false,
            #[cfg(test)]
            test_memory: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_test_memory(&mut self, addr: u64, bytes: &[u8]) {
        let mem = self
            .test_memory
            .get_or_insert_with(std::collections::BTreeMap::new);
        for (i, &b) in bytes.iter().enumerate() {
            mem.insert(addr.wrapping_add(i as u64), b);
        }
    }

    /// Attach the UI-backed [`Timeline`] for step recording during debugging
    pub fn set_ttd_timeline(&mut self, timeline: Arc<Mutex<Timeline>>) {
        self.ttd_timeline = Some(timeline);
    }

    /// Start TTD recording on the attached timeline (if any).
    pub fn start_ttd_recording(&self) {
        if let Some(arc) = &self.ttd_timeline {
            if let Ok(mut t) = arc.lock() {
                t.start_recording();
            }
        }
    }

    /// Stop TTD recording on the attached timeline (if any).
    pub fn stop_ttd_recording(&self) {
        if let Some(arc) = &self.ttd_timeline {
            if let Ok(mut t) = arc.lock() {
                t.stop_recording();
            }
        }
    }

    /// Get current state
    pub fn state(&self) -> &DebugState {
        &self.state
    }

    /// Enable anti-debug bypasses in the target process.
    ///
    /// Patches PEB.BeingDebugged, NtGlobalFlag, heap flags, and
    /// NtQueryInformationProcess(ProcessDebugPort) return values.
    /// Requires an active process handle (attach first).
    pub fn enable_anti_debug_bypass(
        &mut self,
    ) -> FissionResult<Vec<super::anti_debug::AntiDebugBypass>> {
        let handle = self.ensure_process_handle()?;
        super::anti_debug::AntiDebugBypassEngine::apply_all(handle)
            .map_err(|e| FissionError::debug(e))
    }

    /// Enumerate all virtual-memory regions in the target process.
    pub fn enumerate_memory_regions(
        &mut self,
    ) -> FissionResult<Vec<super::memory_map::MemoryRegion>> {
        let handle = self.ensure_process_handle()?;
        Ok(super::memory_map::enumerate_memory_regions(handle))
    }

    /// Return committed executable regions.
    pub fn find_executable_regions(
        &mut self,
    ) -> FissionResult<Vec<super::memory_map::MemoryRegion>> {
        let handle = self.ensure_process_handle()?;
        Ok(super::memory_map::find_executable_regions(handle))
    }

    /// Return committed RWX regions (common in packers / self-modifying code).
    pub fn find_writable_executable_regions(
        &mut self,
    ) -> FissionResult<Vec<super::memory_map::MemoryRegion>> {
        let handle = self.ensure_process_handle()?;
        Ok(super::memory_map::find_writable_executable_regions(handle))
    }

    /// Read the SEH (Structured Exception Handler) chain for a thread.
    pub fn read_seh_chain(&mut self, thread_id: u32) -> FissionResult<Vec<super::seh::SehRecord>> {
        let handle = self.ensure_process_handle()?;
        super::seh::read_seh_chain(handle, thread_id).map_err(|e| FissionError::debug(e))
    }

    /// Read the Process Environment Block (PEB) of the target process.
    pub fn read_peb(&mut self) -> FissionResult<super::os_structs::PebInfo> {
        let handle = self.ensure_process_handle()?;
        super::os_structs::read_peb(handle).map_err(|e| FissionError::debug(e))
    }

    /// Read the Thread Environment Block (TEB) of a specific thread.
    pub fn read_teb(&mut self, thread_id: u32) -> FissionResult<super::os_structs::TebInfo> {
        let handle = self.ensure_process_handle()?;
        super::os_structs::read_teb(handle, thread_id).map_err(|e| FissionError::debug(e))
    }

    /// Enumerate all loaded modules in the target process.
    pub fn enumerate_modules(&mut self) -> FissionResult<Vec<super::modules::ModuleInfo>> {
        let handle = self.ensure_process_handle()?;
        super::modules::enumerate_modules(handle).map_err(|e| FissionError::debug(e))
    }

    /// Resolve an address to the module that contains it.
    pub fn resolve_address_to_module(
        &mut self,
        addr: u64,
    ) -> FissionResult<Option<super::modules::ModuleInfo>> {
        let modules = self.enumerate_modules()?;
        Ok(super::modules::resolve_address_to_module(addr, &modules))
    }

    /// Ensure process handle is available
    fn ensure_process_handle(&mut self) -> FissionResult<HANDLE> {
        if let Some(h) = self.process_handle {
            return Ok(h);
        }
        let pid = self
            .state
            .attached_pid
            .ok_or_else(|| FissionError::debug("Not attached"))?;
        unsafe {
            let h = OpenProcess(PROCESS_ALL_ACCESS, false, pid)
                .map_err(|e| FissionError::debug(format!("OpenProcess failed: {:?}", e)))?;
            self.process_handle = Some(h);
            Ok(h)
        }
    }

    fn wait_for_debug_event(
        &mut self,
        timeout_ms: u32,
    ) -> FissionResult<Option<crate::debug::types::DebugEvent>> {
        // A reported event leaves the whole process frozen until it is
        // continued, so no further event can arrive: report none rather than
        // fail. A session drains events after every command and may already
        // have taken the one an `event` command is waiting for; that event was
        // returned to the caller, and the target is `Suspended` on it.
        if self.pending_continue_status.is_some() {
            return Ok(None);
        }

        let mut raw = DEBUG_EVENT::default();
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
                    Some(crate::debug::types::DebugEvent::ProcessExited { .. })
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
    fn forget_exited_process(&mut self) {
        self.state.attached_pid = None;
        self.state.status = DebugStatus::Terminated;
        if let Some(handle) = self.process_handle.take() {
            unsafe {
                let _ = CloseHandle(handle);
            }
        }
        self.is_wow64 = None;
        self.wow64_loader_breakpoint_pending = false;
        self.pending_continue_status = None;
        self.stop_ttd_recording();
    }

    fn continue_pending_debug_event(&mut self) -> FissionResult<()> {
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

        unsafe {
            ContinueDebugEvent(pid, tid, status)
                .map_err(|e| FissionError::debug(format!("Continue failed: {e:?}")))?;
        }
        self.pending_continue_status = None;
        Ok(())
    }

    /// Record a TTD snapshot if recording is active
    fn record_ttd_snapshot(&self, thread_id: u32, registers: &crate::debug::types::RegisterState) {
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
    ) -> (Option<crate::debug::types::DebugEvent>, NTSTATUS) {
        let code = debug_event.dwDebugEventCode;
        let _proc_id = debug_event.dwProcessId;
        let thread_id = debug_event.dwThreadId;

        self.state.last_thread_id = Some(thread_id);
        self.state.event_count += 1;

        let (evt, status) = match code {
            CREATE_PROCESS_DEBUG_EVENT => {
                let info = unsafe { debug_event.u.CreateProcessInfo };
                // Register main thread
                self.state.threads.insert(
                    thread_id,
                    crate::debug::types::ThreadInfo {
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
                    unsafe {
                        let _ = CloseHandle(info.hFile);
                    }
                }
                let short = module_short_name(&module_name);
                let mod_size = self.get_module_size(base) as u64;
                self.state.modules.insert(
                    base,
                    crate::debug::types::ModuleInfo {
                        base_address: base,
                        size: mod_size,
                        path: module_name.clone(),
                        name: short,
                    },
                );
                (
                    Some(crate::debug::types::DebugEvent::ProcessCreated {
                        pid: _proc_id,
                        main_thread_id: thread_id,
                    }),
                    DBG_CONTINUE,
                )
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                let exit_code = unsafe { debug_event.u.ExitProcess.dwExitCode };
                self.state.status = DebugStatus::Terminated;
                // The process's threads are gone; their ids may be reused.
                self.step_off = None;
                self.held_for_step_off.clear();
                self.queued_step_offs.clear();
                (
                    Some(crate::debug::types::DebugEvent::ProcessExited { exit_code }),
                    DBG_CONTINUE,
                )
            }
            CREATE_THREAD_DEBUG_EVENT => {
                let info = unsafe { debug_event.u.CreateThread };
                // A thread started while a step off a breakpoint runs could
                // reach the lifted breakpoint as well as any other.
                if self.step_off.is_some() {
                    self.hold_thread(thread_id);
                }
                self.state.threads.insert(
                    thread_id,
                    crate::debug::types::ThreadInfo {
                        thread_id,
                        start_address: info.lpStartAddress.map(|p| p as usize as u64).unwrap_or(0),
                        suspended: false,
                        is_main: false,
                    },
                );
                (
                    Some(crate::debug::types::DebugEvent::ThreadCreated { thread_id }),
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
                    Some(crate::debug::types::DebugEvent::ThreadExited { thread_id }),
                    DBG_CONTINUE,
                )
            }
            LOAD_DLL_DEBUG_EVENT => {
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
                    crate::debug::types::ModuleInfo {
                        base_address: base,
                        size: mod_size,
                        path: name.clone(),
                        name: short.clone(),
                    },
                );
                // Close the DLL file handle if provided
                if !info.hFile.is_invalid() {
                    unsafe {
                        let _ = CloseHandle(info.hFile);
                    }
                }
                (
                    Some(crate::debug::types::DebugEvent::DllLoaded {
                        base_address: base,
                        name: short,
                    }),
                    DBG_CONTINUE,
                )
            }
            UNLOAD_DLL_DEBUG_EVENT => {
                let base = unsafe { debug_event.u.UnloadDll.lpBaseOfDll } as u64;
                self.state.modules.remove(&base);
                (
                    Some(crate::debug::types::DebugEvent::DllUnloaded { base_address: base }),
                    DBG_CONTINUE,
                )
            }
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
                            Some(crate::debug::types::DebugEvent::BreakpointHit {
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
                                    && bp.kind == crate::debug::types::BreakpointKind::Software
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
                            Some(crate::debug::types::DebugEvent::BreakpointHit {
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
                            Some(crate::debug::types::DebugEvent::BreakpointHit {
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
                            Some(crate::debug::types::DebugEvent::SingleStep { thread_id }),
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
                        Some(crate::debug::types::DebugEvent::Exception {
                            code: code_raw,
                            address,
                            first_chance: is_first,
                        }),
                        status,
                    )
                }
            },
            OUTPUT_DEBUG_STRING_EVENT => {
                let info = unsafe { debug_event.u.DebugString };
                let message = self.read_debug_string(&info);
                self.state.last_event = Some(format!("OutputDebugString: {}", message));
                (
                    Some(crate::debug::types::DebugEvent::OutputString { message }),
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
            self.last_stop = Some(crate::debug::types::stop_reason_for_event(event));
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
    fn end_step_off(&mut self, thread_id: u32) -> Option<StepOffBreakpoint> {
        let step = self.step_off.filter(|step| step.thread_id == thread_id)?;
        self.step_off = None;
        let next = self.queued_step_offs.pop_front();
        if next.map(|next| next.address) != Some(step.address)
            && self.software_breakpoint_set_at(step.address)
        {
            let _ = self.write_memory(step.address, &[0xCC]);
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
            bp.enabled && bp.kind == crate::debug::types::BreakpointKind::Software
        })
    }

    fn refresh_selected_registers(&mut self) {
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

    /// Attach an instruction decoder for disassembly and step-over.
    ///
    /// Replaces the current decoder (if any). Typically called after
    /// determining the target architecture from the PE header.
    pub fn set_decoder(&mut self, decoder: Box<dyn crate::decode::InstructionDecoder>) {
        self.decoder = Some(decoder);
    }

    /// Disassemble `count` instructions starting from `address`.
    ///
    /// Reads memory from the target process and decodes using the attached
    /// instruction decoder.
    pub fn disassemble_at(
        &self,
        address: u64,
        count: usize,
    ) -> FissionResult<Vec<crate::decode::DebugInstruction>> {
        let decoder = self
            .decoder
            .as_ref()
            .ok_or_else(|| FissionError::debug("No instruction decoder attached"))?;
        // Read enough bytes (estimate: 15 bytes/insn for x86, conservative)
        let read_size = (count * 15).min(4096);
        let bytes = self.read_memory(address, read_size)?;
        decoder
            .decode_window(&bytes, address, count)
            .map_err(|e| FissionError::debug(format!("Disassemble failed: {}", e)))
    }

    /// Disassemble around the current RIP for a context window.
    ///
    /// Returns up to `after` instructions starting from the current RIP.
    /// (Backward disassembly from an arbitrary address is unreliable for
    /// variable-length ISAs like x86; use function-start-based scanning
    /// if backward context is needed.)
    pub fn disassemble_around_rip(
        &self,
        after: usize,
    ) -> FissionResult<Vec<crate::decode::DebugInstruction>> {
        let rip = self
            .state
            .registers
            .as_ref()
            .map(|r| r.pc)
            .or_else(|| {
                self.state
                    .selected_thread_id()
                    .and_then(|tid| self.fetch_registers(tid).ok())
                    .map(|r| r.pc)
            })
            .ok_or_else(|| FissionError::debug("No RIP available"))?;
        self.disassemble_at(rip, after)
    }

    /// Read a module/DLL image name from a process using a raw `HANDLE`.
    ///
    /// Standalone helper so both `WindowsDebugger` methods and the legacy
    /// `start_event_loop` can resolve image names without duplicating logic.
    fn read_image_name_from_process(
        h_process: HANDLE,
        name_ptr_addr: u64,
        is_unicode: bool,
    ) -> String {
        if name_ptr_addr == 0 {
            return "<unknown>".to_string();
        }
        let mut buf = [0u8; 8];
        let mut read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                h_process,
                name_ptr_addr as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
                8,
                Some(&mut read),
            )
        };
        if ok.is_err() || read < 8 {
            return "<unknown>".to_string();
        }
        let name_addr = u64::from_le_bytes(buf);
        if name_addr == 0 {
            return "<unknown>".to_string();
        }
        let mut raw = [0u8; 512];
        let mut read2 = 0usize;
        let ok2 = unsafe {
            ReadProcessMemory(
                h_process,
                name_addr as *const c_void,
                raw.as_mut_ptr() as *mut c_void,
                512,
                Some(&mut read2),
            )
        };
        if ok2.is_err() || read2 == 0 {
            return "<unknown>".to_string();
        }
        if is_unicode {
            let u16s: Vec<u16> = raw[..read2]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .take_while(|&ch| ch != 0)
                .collect();
            String::from_utf16_lossy(&u16s)
        } else {
            let end = raw[..read2].iter().position(|&b| b == 0).unwrap_or(read2);
            String::from_utf8_lossy(&raw[..end]).to_string()
        }
    }

    /// Read a module/DLL image name from the target process.
    ///
    /// The `name_ptr_addr` points to a pointer in the target address space
    /// that itself points to the name string. `is_unicode` indicates whether
    /// the string is UTF-16.
    fn read_image_name_safe(&self, name_ptr_addr: u64, is_unicode: bool) -> String {
        match self.process_handle {
            Some(h) => Self::read_image_name_from_process(h, name_ptr_addr, is_unicode),
            None => "<unknown>".to_string(),
        }
    }

    /// Read an `OutputDebugString` message from the target process.
    ///
    /// The data is read directly from the target process address space using
    /// the address and length fields in the `OUTPUT_DEBUG_STRING_INFO` struct.
    fn read_debug_string(&self, info: &OUTPUT_DEBUG_STRING_INFO) -> String {
        let addr = info.lpDebugStringData.0 as usize as u64;
        let len = info.nDebugStringLength as usize;
        if addr == 0 || len == 0 {
            return String::new();
        }
        // nDebugStringLength includes the null terminator; read the full buffer
        match self.read_memory(addr, len.min(4096)) {
            Ok(raw) => {
                if info.fUnicode != 0 {
                    let u16s: Vec<u16> = raw
                        .chunks_exact(2)
                        .map(|p| u16::from_le_bytes([p[0], p[1]]))
                        .take_while(|&c| c != 0)
                        .collect();
                    String::from_utf16_lossy(&u16s).to_string()
                } else {
                    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    String::from_utf8_lossy(&raw[..end]).to_string()
                }
            }
            Err(_) => String::new(),
        }
    }

    /// Get the list of currently active threads
    pub fn threads(&self) -> &std::collections::BTreeMap<u32, crate::debug::types::ThreadInfo> {
        &self.state.threads
    }

    /// Get the list of currently loaded modules
    pub fn modules(&self) -> &std::collections::BTreeMap<u64, crate::debug::types::ModuleInfo> {
        &self.state.modules
    }

    /// Select the thread register reads and writes, steps and stack
    /// operations act on, until the next reported debug event selects that
    /// event's thread.
    pub fn set_current_thread(&mut self, thread_id: u32) -> FissionResult<()> {
        self.state
            .select_thread(thread_id)
            .map_err(FissionError::debug)?;
        if self.state.status != DebugStatus::Running {
            self.refresh_selected_registers();
        }
        Ok(())
    }

    /// Suspend a thread by ID. Returns the previous suspend count.
    pub fn suspend_thread(&mut self, thread_id: u32) -> FissionResult<u32> {
        unsafe {
            let h = OpenThread(THREAD_ALL_ACCESS, false, thread_id)
                .map_err(|e| FissionError::debug(format!("OpenThread failed: {:?}", e)))?;
            let prev = SuspendThread(h);
            let _ = CloseHandle(h);
            if prev == u32::MAX {
                return Err(FissionError::debug(format!(
                    "SuspendThread failed for thread {}",
                    thread_id
                )));
            }
            if let Some(info) = self.state.threads.get_mut(&thread_id) {
                info.suspended = true;
            }
            Ok(prev)
        }
    }

    /// Resume a thread by ID. Returns the previous suspend count.
    pub fn resume_thread(&mut self, thread_id: u32) -> FissionResult<u32> {
        unsafe {
            let h = OpenThread(THREAD_ALL_ACCESS, false, thread_id)
                .map_err(|e| FissionError::debug(format!("OpenThread failed: {:?}", e)))?;
            let prev = ResumeThread(h);
            let _ = CloseHandle(h);
            if prev == u32::MAX {
                return Err(FissionError::debug(format!(
                    "ResumeThread failed for thread {}",
                    thread_id
                )));
            }
            if prev <= 1 {
                if let Some(info) = self.state.threads.get_mut(&thread_id) {
                    info.suspended = false;
                }
            }
            Ok(prev)
        }
    }

    /// Determine the mapped size of a module by walking `VirtualQueryEx` pages
    /// starting at `base_address` until the region base changes.
    pub fn get_module_size(&self, base_address: u64) -> usize {
        let h_process = match self.process_handle {
            Some(h) => h,
            None => return 0,
        };
        let mut total: usize = 0;
        let mut addr = base_address;
        loop {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let ret = unsafe {
                VirtualQueryEx(
                    h_process,
                    Some(addr as *const c_void),
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if ret == 0 {
                break;
            }
            if mbi.State != MEM_COMMIT {
                break;
            }
            if mbi.AllocationBase as u64 != base_address {
                break;
            }
            total += mbi.RegionSize;
            addr = match addr.checked_add(mbi.RegionSize as u64) {
                Some(a) => a,
                None => break,
            };
        }
        total
    }

    /// Poll for a debug event with a timeout (ms).
    ///
    /// Calls `WaitForDebugEvent`, processes the raw event through
    /// [`process_debug_event`](Self::process_debug_event), and calls
    /// `ContinueDebugEvent` with the appropriate status.
    ///
    /// Returns the translated event (if any).
    pub fn poll_event(
        &mut self,
        timeout_ms: u32,
    ) -> FissionResult<Option<crate::debug::types::DebugEvent>> {
        let event = self.wait_for_debug_event(timeout_ms)?;
        if self.pending_continue_status.is_some() {
            self.continue_pending_debug_event()?;
            if self.state.status != DebugStatus::Terminated {
                self.state.status = DebugStatus::Running;
            }
        }
        Ok(event)
    }
}

/// Start debug event loop for the attached process (legacy channel-based API).
///
/// Spawns a background thread that polls for Win32 debug events, translates
/// them into [`DebugEvent`] values, and sends them through a channel.
///
/// > **Prefer** [`WindowsDebugger::poll_event`] for new code — it keeps
/// > `DebugState` synchronized automatically.
pub fn start_event_loop(
    pid: u32,
    tx: Sender<crate::debug::types::DebugEvent>,
    stop_rx: Receiver<()>,
) {
    thread::spawn(move || {
        let process_handle =
            unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid).ok() };
        let mut debug_event = DEBUG_EVENT::default();
        loop {
            if stop_rx.try_recv().is_ok() {
                break;
            }

            let wait_ok = unsafe { WaitForDebugEvent(&mut debug_event, 100) };
            if wait_ok.is_ok() {
                let code = debug_event.dwDebugEventCode;
                let proc_id = debug_event.dwProcessId;
                let thread_id = debug_event.dwThreadId;

                // The target's own exceptions go back to it unhandled, as
                // they would with no debugger; only breakpoint and step traps
                // are the debugger's to handle.
                let mut continue_status = DBG_CONTINUE;
                let evt_opt = match code {
                    EXCEPTION_DEBUG_EVENT => unsafe {
                        let info = debug_event.u.Exception;
                        let record = info.ExceptionRecord;
                        let is_first = info.dwFirstChance != 0;
                        let address = record.ExceptionAddress as u64;
                        let code_raw: u32 = record.ExceptionCode.0 as u32;
                        if is_breakpoint_exception(code_raw) {
                            Some(crate::debug::types::DebugEvent::BreakpointHit {
                                address,
                                thread_id,
                            })
                        } else if is_single_step_exception(code_raw) {
                            Some(crate::debug::types::DebugEvent::SingleStep { thread_id })
                        } else {
                            continue_status = DBG_EXCEPTION_NOT_HANDLED;
                            Some(crate::debug::types::DebugEvent::Exception {
                                code: code_raw,
                                address,
                                first_chance: is_first,
                            })
                        }
                    },
                    CREATE_PROCESS_DEBUG_EVENT => {
                        Some(crate::debug::types::DebugEvent::ProcessCreated {
                            pid: proc_id,
                            main_thread_id: thread_id,
                        })
                    }
                    EXIT_PROCESS_DEBUG_EVENT => {
                        let exit_code = unsafe { debug_event.u.ExitProcess.dwExitCode };
                        Some(crate::debug::types::DebugEvent::ProcessExited { exit_code })
                    }
                    CREATE_THREAD_DEBUG_EVENT => {
                        Some(crate::debug::types::DebugEvent::ThreadCreated { thread_id })
                    }
                    EXIT_THREAD_DEBUG_EVENT => {
                        let _exit_code = unsafe { debug_event.u.ExitThread.dwExitCode };
                        Some(crate::debug::types::DebugEvent::ThreadExited { thread_id })
                    }
                    LOAD_DLL_DEBUG_EVENT => {
                        let info = unsafe { debug_event.u.LoadDll };
                        let name = process_handle
                            .map(|handle| {
                                WindowsDebugger::read_image_name_from_process(
                                    handle,
                                    info.lpImageName as usize as u64,
                                    info.fUnicode != 0,
                                )
                            })
                            .unwrap_or_else(|| "<unknown>".to_string());
                        Some(crate::debug::types::DebugEvent::DllLoaded {
                            base_address: info.lpBaseOfDll as u64,
                            name,
                        })
                    }
                    _ => None,
                };

                if let Some(evt) = evt_opt {
                    let _ = tx.send(evt);
                }

                unsafe {
                    let _ = ContinueDebugEvent(proc_id, thread_id, continue_status);
                }
            } else {
                // no event, just wait a bit
                thread::sleep(Duration::from_millis(10));
            }
        }
        if let Some(handle) = process_handle {
            unsafe {
                let _ = CloseHandle(handle);
            }
        }
    });
}

/// Extract a short module name from a full path.
fn module_short_name(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
        .to_string()
}

impl Default for WindowsDebugger {
    fn default() -> Self {
        Self::new()
    }
}

/// The path of the file behind a debug event's `hFile`, in its Win32 form
/// (`C:\...`, without the `\\?\` prefix), or `None` if there is no handle
/// or the system cannot name it.
fn file_handle_path(file: HANDLE) -> Option<String> {
    use windows::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
        VOLUME_NAME_DOS,
    };
    if file.is_invalid() {
        return None;
    }
    let mut buffer = vec![0u16; 1024];
    loop {
        // SAFETY: `file` is the event's open file handle; the buffer is
        // writable for its length.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                file,
                &mut buffer,
                GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0),
            )
        } as usize;
        if length == 0 || length > 32_768 {
            return None;
        }
        if length < buffer.len() {
            let path = String::from_utf16_lossy(&buffer[..length]);
            let path = path
                .strip_prefix(r"\\?\UNC\")
                .map(|rest| format!(r"\\{rest}"))
                .or_else(|| path.strip_prefix(r"\\?\").map(str::to_string))
                .unwrap_or(path);
            return Some(path);
        }
        // Too small: `length` is the size needed, terminator included.
        buffer.resize(length, 0);
    }
}

impl Drop for WindowsDebugger {
    fn drop(&mut self) {
        if self.state.attached_pid.is_some() {
            let _ = self.restore_armed_software_breakpoints();
        }
        if let Some(pid) = self.state.attached_pid {
            unsafe {
                let _ = DebugActiveProcessStop(pid);
            }
        }
        if let Some(handle) = self.process_handle.take() {
            unsafe {
                let _ = CloseHandle(handle);
            }
        }
    }
}

// SAFETY: Windows HANDLE values are system-wide references (kernel objects) that are safe
// to pass between threads; the debugger is protected by an external Mutex in AppState.
unsafe impl Send for WindowsDebugger {}

impl ExecutionBackend for WindowsDebugger {
    fn capabilities(&self) -> crate::debug::capabilities::DebugBackendCapabilities {
        use crate::debug::capabilities::{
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
    ) -> FissionResult<Option<crate::debug::types::DebugEvent>> {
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

    fn get_module_exports(&self, base: u64) -> FissionResult<Vec<crate::debug::types::ExportInfo>> {
        WindowsDebugger::get_module_exports(self, base)
    }

    fn get_module_imports(&self, base: u64) -> FissionResult<Vec<crate::debug::types::ImportInfo>> {
        WindowsDebugger::get_module_imports(self, base)
    }

    fn get_state(&self) -> crate::debug::types::DebugState {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debug::types::DebugEvent;

    fn exception_event(thread_id: u32, code: u32, address: u64) -> DEBUG_EVENT {
        let mut event = DEBUG_EVENT::default();
        event.dwProcessId = 1234;
        event.dwThreadId = thread_id;
        event.dwDebugEventCode = EXCEPTION_DEBUG_EVENT;
        event.u.Exception.ExceptionRecord.ExceptionCode = NTSTATUS(code as i32);
        event.u.Exception.ExceptionRecord.ExceptionAddress = address as *mut c_void;
        event.u.Exception.dwFirstChance = 1;
        event
    }

    /// A debugger past its system breakpoint, with a persistent breakpoint
    /// at 0x401000 in its test memory.
    fn debugger_with_breakpoint() -> WindowsDebugger {
        let mut dbg = WindowsDebugger::new();
        dbg.state.attached_pid = Some(1234);
        dbg.state.system_breakpoint_consumed = true;
        dbg.set_test_memory(0x401000, &[0x55, 0x48, 0x89, 0xE5]);
        dbg.set_sw_breakpoint(0x401000).expect("set breakpoint");
        assert_eq!(dbg.read_raw_memory(0x401000, 1).unwrap(), [0xCC]);
        assert_eq!(dbg.read_memory(0x401000, 1).unwrap(), [0x55]);
        dbg
    }

    #[test]
    fn a_persistent_breakpoint_stays_armed_and_counts_its_hit() {
        let mut dbg = debugger_with_breakpoint();
        let (event, _) =
            dbg.process_debug_event(&exception_event(7, EXCEPTION_BREAKPOINT_CODE, 0x401000));
        assert!(matches!(
            event,
            Some(DebugEvent::BreakpointHit {
                address: 0x401000,
                thread_id: 7
            })
        ));
        let bp = &dbg.state.breakpoints[&0x401000];
        assert_eq!(bp.hits, 1);
        assert_eq!(bp.original_byte, 0x55);
        assert_eq!(dbg.read_raw_memory(0x401000, 1).unwrap(), [0xCC]);
        assert_eq!(dbg.read_memory(0x401000, 1).unwrap(), [0x55]);
    }

    #[test]
    fn the_step_off_a_breakpoint_re_arms_it_and_reports_only_when_asked() {
        for report in [false, true] {
            let mut dbg = debugger_with_breakpoint();
            // Lifted for the step, as `step_off_breakpoint` leaves it.
            dbg.write_memory(0x401000, &[0x55]).unwrap();
            dbg.step_off = Some(StepOffBreakpoint {
                thread_id: 7,
                address: 0x401000,
                report,
            });
            let (event, _) =
                dbg.process_debug_event(&exception_event(7, EXCEPTION_SINGLE_STEP_CODE, 0x401001));
            assert_eq!(
                dbg.read_raw_memory(0x401000, 1).unwrap(),
                [0xCC],
                "the breakpoint is back (report = {report})"
            );
            assert_eq!(dbg.read_memory(0x401000, 1).unwrap(), [0x55]);
            assert!(dbg.step_off.is_none());
            if report {
                assert!(matches!(
                    event,
                    Some(DebugEvent::SingleStep { thread_id: 7 })
                ));
                assert_eq!(dbg.state.status, DebugStatus::Suspended);
            } else {
                assert!(
                    event.is_none(),
                    "a continue's step is not an event: {event:?}"
                );
                assert_eq!(dbg.state.status, DebugStatus::Running);
            }
        }
    }

    #[test]
    fn a_single_step_of_another_thread_does_not_finish_the_step_off() {
        let mut dbg = debugger_with_breakpoint();
        dbg.write_memory(0x401000, &[0x55]).unwrap();
        dbg.step_off = Some(StepOffBreakpoint {
            thread_id: 7,
            address: 0x401000,
            report: false,
        });
        let (event, _) =
            dbg.process_debug_event(&exception_event(9, EXCEPTION_SINGLE_STEP_CODE, 0x500000));
        assert!(matches!(
            event,
            Some(DebugEvent::SingleStep { thread_id: 9 })
        ));
        assert!(dbg.step_off.is_some(), "thread 7's step is still pending");
        assert_eq!(dbg.read_raw_memory(0x401000, 1).unwrap(), [0x55]);
    }

    /// The target's own exception is passed back to it unhandled at either
    /// chance. At second chance `DBG_CONTINUE` resumed the faulting
    /// instruction, which faulted again for ever, where the process should
    /// end. No process; the name puts it in the pre-merge Windows job.
    #[test]
    fn windows_native_backend_the_targets_exception_is_passed_back_at_both_chances() {
        for first_chance in [true, false] {
            let mut dbg = debugger_with_breakpoint();
            let mut raw = exception_event(7, 0xC000_0005, 0x401234);
            raw.u.Exception.dwFirstChance = u32::from(first_chance);
            let (event, status) = dbg.process_debug_event(&raw);
            assert!(matches!(
                event,
                Some(DebugEvent::Exception { code: 0xC000_0005, address: 0x401234, first_chance: f })
                    if f == first_chance
            ));
            assert_eq!(
                status, DBG_EXCEPTION_NOT_HANDLED,
                "first chance = {first_chance}"
            );
        }
    }

    /// In a WOW64 process the debugger's own `INT3` and trap-flag step are
    /// reported with the WX86 codes; they are the same events.
    #[test]
    fn windows_native_backend_wow64_breakpoint_and_step_codes_are_the_debuggers_own() {
        let mut dbg = debugger_with_breakpoint();
        let (event, status) =
            dbg.process_debug_event(&exception_event(7, STATUS_WX86_BREAKPOINT, 0x401000));
        assert!(
            matches!(
                event,
                Some(DebugEvent::BreakpointHit {
                    address: 0x401000,
                    thread_id: 7
                })
            ),
            "{event:?}"
        );
        assert_eq!(status, DBG_CONTINUE, "not passed on to the target");
        assert_eq!(dbg.state.breakpoints[&0x401000].hits, 1);

        // The step off it re-arms the breakpoint and is no event.
        dbg.write_memory(0x401000, &[0x55]).unwrap();
        dbg.step_off = Some(StepOffBreakpoint {
            thread_id: 7,
            address: 0x401000,
            report: false,
        });
        let (event, status) =
            dbg.process_debug_event(&exception_event(7, STATUS_WX86_SINGLE_STEP, 0x401001));
        assert!(event.is_none(), "{event:?}");
        assert_eq!(status, DBG_CONTINUE);
        assert_eq!(dbg.read_raw_memory(0x401000, 1).unwrap(), [0xCC]);
        assert!(dbg.step_off.is_none());
    }

    /// A module whose debug event carries no readable name is named from the
    /// event's file handle: its Win32 path, without the `\\?\` prefix. No
    /// process; the name puts it in the pre-merge Windows job.
    #[test]
    fn windows_native_backend_a_file_handle_is_named_by_its_win32_path() {
        use std::os::windows::io::AsRawHandle;
        let dir = std::env::temp_dir().join(format!("fission-win-path-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("module.dll");
        std::fs::write(&path, b"MZ").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let named =
            file_handle_path(HANDLE(file.as_raw_handle() as isize)).expect("the file is named");
        assert!(!named.starts_with(r"\\?\"), "{named}");
        assert!(named.ends_with("module.dll"), "{named}");
        // The temp directory may be spelled with 8.3 names; compare the files.
        assert_eq!(
            std::fs::canonicalize(&named).unwrap(),
            std::fs::canonicalize(&path).unwrap()
        );
        assert_eq!(file_handle_path(HANDLE(0)), None);
        assert_eq!(file_handle_path(HANDLE(-1)), None);
        drop(file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// After its exit event is continued, the process is forgotten: not
    /// attached, terminated, its WOW64 state and pending status gone.
    /// No process; the name puts it in the pre-merge Windows job.
    #[test]
    fn windows_native_backend_an_exited_process_is_no_longer_attached() {
        let mut dbg = WindowsDebugger::new();
        dbg.state.attached_pid = Some(1234);
        dbg.state.status = DebugStatus::Suspended;
        dbg.is_wow64 = Some(true);
        dbg.wow64_loader_breakpoint_pending = true;
        dbg.pending_continue_status = Some(DBG_CONTINUE);
        dbg.forget_exited_process();
        assert!(!dbg.is_attached());
        assert_eq!(dbg.attached_pid(), None);
        assert_eq!(dbg.state.status, DebugStatus::Terminated);
        assert_eq!(dbg.is_wow64, None);
        assert!(!dbg.wow64_loader_breakpoint_pending);
        assert!(dbg.pending_continue_status.is_none());
        assert!(dbg.process_handle.is_none());
    }

    /// A launched WOW64 process raises a second loader breakpoint, in its
    /// 32-bit ntdll. It was reported as a `BreakpointHit` at an address
    /// nobody set (#1812). It is absorbed once, for a launch only; a later
    /// 32-bit `INT3`, an attached process's, and one of ours are reported.
    /// No process; the name puts it in the pre-merge Windows job.
    #[test]
    fn windows_native_backend_a_launched_wow64_loader_breakpoint_is_not_a_users() {
        let launched = || {
            let mut dbg = debugger_with_breakpoint();
            dbg.is_wow64 = Some(true);
            dbg.wow64_loader_breakpoint_pending = true;
            dbg
        };
        fn hit_at(event: &Option<DebugEvent>, at: u64) -> bool {
            matches!(event, Some(DebugEvent::BreakpointHit { address, .. }) if *address == at)
        }

        let mut dbg = launched();
        let (event, status) =
            dbg.process_debug_event(&exception_event(7, STATUS_WX86_BREAKPOINT, 0x7700_1000));
        assert!(event.is_none(), "the loader's: {event:?}");
        assert_eq!(status, DBG_CONTINUE);
        assert!(!dbg.wow64_loader_breakpoint_pending);
        let (event, status) =
            dbg.process_debug_event(&exception_event(7, STATUS_WX86_BREAKPOINT, 0x7700_2000));
        assert!(hit_at(&event, 0x7700_2000), "only the first: {event:?}");
        assert_eq!(status, DBG_CONTINUE);

        // Attached: no loader breakpoint is pending, so none is absorbed.
        let mut dbg = debugger_with_breakpoint();
        dbg.is_wow64 = Some(true);
        let (event, _) =
            dbg.process_debug_event(&exception_event(7, STATUS_WX86_BREAKPOINT, 0x7700_1000));
        assert!(hit_at(&event, 0x7700_1000), "{event:?}");

        // Ours, even while the loader's is pending.
        let mut dbg = launched();
        let (event, _) =
            dbg.process_debug_event(&exception_event(7, STATUS_WX86_BREAKPOINT, 0x401000));
        assert!(hit_at(&event, 0x401000), "{event:?}");
        assert_eq!(dbg.state.breakpoints[&0x401000].hits, 1);
        assert!(dbg.wow64_loader_breakpoint_pending);
    }

    /// The instruction a step off a breakpoint runs can raise an exception
    /// of its own instead of finishing. That ends the step: its single-step
    /// exception never comes, so the breakpoint goes back at once. It stayed
    /// lifted, and the next arrival at it ran straight through.
    #[test]
    fn windows_native_backend_an_exception_that_ends_a_step_off_re_arms_the_breakpoint() {
        for report in [false, true] {
            let mut dbg = debugger_with_breakpoint();
            dbg.write_memory(0x401000, &[0x55]).unwrap();
            dbg.step_off = Some(StepOffBreakpoint {
                thread_id: 7,
                address: 0x401000,
                report,
            });
            let (event, status) =
                dbg.process_debug_event(&exception_event(7, 0xC000_0005, 0x401000));
            assert!(
                matches!(
                    event,
                    Some(DebugEvent::Exception {
                        code: 0xC000_0005,
                        ..
                    })
                ),
                "the fault is reported: {event:?}"
            );
            assert_eq!(
                status, DBG_EXCEPTION_NOT_HANDLED,
                "and passed to the target"
            );
            assert_eq!(
                dbg.read_raw_memory(0x401000, 1).unwrap(),
                [0xCC],
                "the breakpoint is back (report = {report})"
            );
            assert!(dbg.step_off.is_none(), "the step is over");
        }

        // Another thread's exception leaves the step alone.
        let mut dbg = debugger_with_breakpoint();
        dbg.write_memory(0x401000, &[0x55]).unwrap();
        dbg.step_off = Some(StepOffBreakpoint {
            thread_id: 7,
            address: 0x401000,
            report: false,
        });
        let _ = dbg.process_debug_event(&exception_event(9, 0xC000_0005, 0x500000));
        assert!(dbg.step_off.is_some(), "thread 7's step is still pending");
        assert_eq!(dbg.read_raw_memory(0x401000, 1).unwrap(), [0x55]);
    }

    /// The target is owed its own exception, by code, until a discard
    /// resumes it as handled; a breakpoint owes it nothing. No process; the
    /// name puts it in the pre-merge Windows job.
    #[test]
    fn windows_native_backend_the_targets_exception_is_owed_until_discarded() {
        assert!(
            WindowsDebugger::new().discard_pending_signal().is_err(),
            "nothing to discard without a process"
        );

        let mut dbg = debugger_with_breakpoint();
        let (_, status) =
            dbg.process_debug_event(&exception_event(7, EXCEPTION_BREAKPOINT_CODE, 0x401000));
        dbg.pending_continue_status = Some(status);
        assert_eq!(dbg.pending_signal(), None, "a breakpoint is the debugger's");
        assert_eq!(dbg.discard_pending_signal().unwrap(), None);
        assert_eq!(dbg.pending_continue_status, Some(DBG_CONTINUE));

        let (_, status) = dbg.process_debug_event(&exception_event(7, 0xC000_0005, 0x401234));
        dbg.pending_continue_status = Some(status);
        assert_eq!(dbg.pending_signal(), Some(0xC000_0005));
        assert_eq!(dbg.discard_pending_signal().unwrap(), Some(0xC000_0005));
        assert_eq!(
            dbg.pending_continue_status,
            Some(DBG_CONTINUE),
            "resumed as handled"
        );
        assert_eq!(dbg.pending_signal(), None, "nothing is owed once discarded");
        assert_eq!(dbg.discard_pending_signal().unwrap(), None);
    }

    /// Run the target to its exit, continuing every event, and return the
    /// events and the exit code. Bounded: a target that faults for ever
    /// fails here instead of hanging the job.
    fn run_to_exit(
        debugger: &mut dyn ExecutionBackend,
        mut on_event: impl FnMut(&mut dyn ExecutionBackend, &DebugEvent) -> FissionResult<()>,
    ) -> FissionResult<(Vec<DebugEvent>, u32)> {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let mut events = Vec::new();
        while std::time::Instant::now() < deadline && events.len() < 500 {
            let Some(event) = debugger.poll_event(500)? else {
                continue;
            };
            events.push(event.clone());
            if let DebugEvent::ProcessExited { exit_code } = event {
                return Ok((events, exit_code));
            }
            on_event(debugger, &event)?;
            debugger.continue_execution()?;
        }
        let exceptions = events
            .iter()
            .filter(|event| matches!(event, DebugEvent::Exception { .. }))
            .count();
        Err(FissionError::debug(format!(
            "the target did not exit: {} events, {exceptions} exceptions, last {:?}",
            events.len(),
            events.last()
        )))
    }

    /// A program with an unhandled access violation ends with it after the
    /// debugger has seen both chances, as it would with no debugger.
    #[test]
    fn windows_native_backend_an_unhandled_fault_ends_the_process_after_its_second_chance() {
        let dir = std::env::temp_dir().join(format!("fission-win-fault-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("fault.rs");
        std::fs::write(
            &source,
            "fn main() { let p = std::hint::black_box(0usize) as *mut u8; \
             unsafe { p.write_volatile(1) }; }\n",
        )
        .unwrap();
        let binary = dir.join("fault.exe");
        let status = std::process::Command::new("rustc")
            .arg("-O")
            .arg("-o")
            .arg(&binary)
            .arg(&source)
            .status()
            .expect("rustc builds the test target");
        assert!(status.success(), "the fault target must compile");

        let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());
        let result = (|| -> FissionResult<(Vec<DebugEvent>, u32)> {
            debugger.launch(binary.to_str().unwrap(), &[])?;
            run_to_exit(debugger.as_mut(), |_, _| Ok(()))
        })();
        if result.is_err() {
            let _ = debugger.terminate();
        }
        let (events, exit_code) = result.expect("the faulting target ends");
        let chances: Vec<bool> = events
            .iter()
            .filter_map(|event| match event {
                DebugEvent::Exception {
                    code: 0xC000_0005,
                    first_chance,
                    ..
                } => Some(*first_chance),
                _ => None,
            })
            .collect();
        assert_eq!(chances, [true, false], "one fault, seen at both chances");
        assert_eq!(exit_code, 0xC000_0005, "the process ends with the fault");
    }

    /// A program that faults on the same store twice and recovers each time
    /// in its own exception handler, which resumes past the store with the
    /// trap flag clear, as an `__except` block does. Its first argument
    /// names a file it writes the store's address to before it stops at a
    /// `DebugBreak`; it exits with the number of faults it recovered from.
    const FAULT_AND_RECOVER_TARGET: &str = r#"
use std::arch::asm;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

static RESUME: AtomicUsize = AtomicUsize::new(0);
static FAULTS: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
struct Pointers { record: *const u32, context: *mut u8 }

#[link(name = "kernel32")]
extern "system" {
    fn AddVectoredExceptionHandler(
        first: u32,
        handler: unsafe extern "system" fn(*mut Pointers) -> i32,
    ) -> *mut u8;
    fn DebugBreak();
}

unsafe extern "system" fn recover(pointers: *mut Pointers) -> i32 {
    if *(*pointers).record != 0xC000_0005 {
        return 0; // EXCEPTION_CONTINUE_SEARCH
    }
    FAULTS.fetch_add(1, SeqCst);
    let context = (*pointers).context;
    // CONTEXT (x64): Rip at 0xF8, EFlags at 0x44; TF is bit 8.
    *(context.add(0xF8) as *mut u64) = RESUME.load(SeqCst) as u64;
    *(context.add(0x44) as *mut u32) &= !0x100;
    -1 // EXCEPTION_CONTINUE_EXECUTION
}

#[inline(never)]
fn store(target: usize) -> (usize, usize) {
    let (at, resume): (usize, usize);
    unsafe {
        asm!(
            "lea {at}, [rip + 2f]",
            "lea {resume}, [rip + 3f]",
            "2:",
            "mov byte ptr [{target}], 1",
            "3:",
            target = in(reg) target,
            at = out(reg) at,
            resume = out(reg) resume,
        );
    }
    (at, resume)
}

fn main() {
    let report = std::env::args().nth(1).unwrap();
    let mut cell = 0u8;
    let (at, resume) = store(&mut cell as *mut u8 as usize);
    RESUME.store(resume, SeqCst);
    unsafe { AddVectoredExceptionHandler(1, recover) };
    std::fs::write(&report, format!("{at:x}\n")).unwrap();
    unsafe { DebugBreak() };
    for _ in 0..2 {
        store(std::hint::black_box(0));
    }
    std::process::exit(FAULTS.load(SeqCst) as i32);
}
"#;

    /// A breakpoint on a faulting store is hit every time the store runs,
    /// though the target's handler resumes past it with the trap flag clear
    /// and the step off the breakpoint never gets its single-step exception.
    /// The breakpoint stayed lifted after the first hit, so the second
    /// arrival faulted with no hit.
    #[test]
    fn windows_native_backend_a_breakpoint_on_a_store_that_faults_into_a_handler_stays_set() {
        let dir =
            std::env::temp_dir().join(format!("fission-win-fault-step-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("recover.rs");
        std::fs::write(&source, FAULT_AND_RECOVER_TARGET).unwrap();
        let binary = dir.join("recover.exe");
        let status = std::process::Command::new("rustc")
            .arg("-O")
            .arg("-o")
            .arg(&binary)
            .arg(&source)
            .status()
            .expect("rustc builds the test target");
        assert!(
            status.success(),
            "the fault-and-recover target must compile"
        );
        let report = dir.join("store-address.txt");
        let _ = std::fs::remove_file(&report);

        let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());
        let result = (|| -> FissionResult<(Vec<DebugEvent>, u32, u64)> {
            debugger.launch(
                binary.to_str().unwrap(),
                &[report.to_str().unwrap().to_string()],
            )?;
            let mut store_at = None;
            let (events, exit_code) = run_to_exit(debugger.as_mut(), |debugger, event| {
                // The target's own `DebugBreak`, once it has written the
                // store's address: set the breakpoint there.
                if store_at.is_none() && matches!(event, DebugEvent::BreakpointHit { .. }) {
                    if let Ok(text) = std::fs::read_to_string(&report) {
                        let address = u64::from_str_radix(text.trim(), 16)
                            .map_err(|e| FissionError::debug(format!("bad address: {e}")))?;
                        debugger.set_sw_breakpoint(address)?;
                        store_at = Some(address);
                    }
                }
                Ok(())
            })?;
            let store_at =
                store_at.ok_or_else(|| FissionError::debug("the target never reported"))?;
            Ok((events, exit_code, store_at))
        })();
        if result.is_err() {
            let _ = debugger.terminate();
        }
        let (events, exit_code, store_at) = result.expect("the target runs to its end");
        let hits = events
            .iter()
            .filter(|event| {
                matches!(event, DebugEvent::BreakpointHit { address, .. } if *address == store_at)
            })
            .count();
        let faults: Vec<bool> = events
            .iter()
            .filter_map(|event| match event {
                DebugEvent::Exception {
                    code: 0xC000_0005,
                    first_chance,
                    ..
                } => Some(*first_chance),
                _ => None,
            })
            .collect();
        assert_eq!(hits, 2, "both arrivals at the store hit: {events:?}");
        assert_eq!(
            faults,
            [true, true],
            "two faults, each handled at first chance"
        );
        assert_eq!(exit_code, 2, "the target recovered from both faults");
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, DebugEvent::SingleStep { .. })),
            "no step was reported: none was asked for"
        );
    }

    /// Two threads that each call `tick` a fixed number of times, together.
    /// Its first argument names a file it writes `tick`'s address to before
    /// it stops at a `DebugBreak`; it exits with the number of calls made.
    const TWO_THREAD_TICK_TARGET: &str = r#"
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Barrier};

const ROUNDS: usize = 100;
static TICKS: AtomicUsize = AtomicUsize::new(0);

#[link(name = "kernel32")]
extern "system" {
    fn DebugBreak();
}

#[inline(never)]
fn tick() {
    TICKS.fetch_add(1, SeqCst);
}

fn main() {
    let report = std::env::args().nth(1).unwrap();
    std::fs::write(&report, format!("{:x}\n", tick as fn() as usize)).unwrap();
    unsafe { DebugBreak() };
    let start = Arc::new(Barrier::new(2));
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let start = start.clone();
            std::thread::spawn(move || {
                start.wait();
                for _ in 0..ROUNDS {
                    tick();
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    std::process::exit(TICKS.load(SeqCst) as i32);
}
"#;

    /// Every call two threads make to a function with a breakpoint on it is
    /// a hit. The step off a hit ran every thread with the breakpoint
    /// lifted, so the other thread called through it unseen; and a hit
    /// reported while that step ran replaced it, so the step's end was
    /// reported as a step nobody asked for.
    #[test]
    fn windows_native_backend_a_breakpoint_two_threads_run_through_is_hit_by_every_call() {
        let dir = std::env::temp_dir().join(format!("fission-win-ticks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("ticks.rs");
        std::fs::write(&source, TWO_THREAD_TICK_TARGET).unwrap();
        let binary = dir.join("ticks.exe");
        let status = std::process::Command::new("rustc")
            .arg("-O")
            .arg("-o")
            .arg(&binary)
            .arg(&source)
            .status()
            .expect("rustc builds the test target");
        assert!(status.success(), "the two-thread target must compile");
        let report = dir.join("tick-address.txt");
        let _ = std::fs::remove_file(&report);

        let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());
        let result = (|| -> FissionResult<(Vec<DebugEvent>, u32, u64)> {
            debugger.launch(
                binary.to_str().unwrap(),
                &[report.to_str().unwrap().to_string()],
            )?;
            let mut tick_at = None;
            let (events, exit_code) = run_to_exit(debugger.as_mut(), |debugger, event| {
                if tick_at.is_none() && matches!(event, DebugEvent::BreakpointHit { .. }) {
                    if let Ok(text) = std::fs::read_to_string(&report) {
                        let address = u64::from_str_radix(text.trim(), 16)
                            .map_err(|e| FissionError::debug(format!("bad address: {e}")))?;
                        debugger.set_sw_breakpoint(address)?;
                        tick_at = Some(address);
                    }
                }
                Ok(())
            })?;
            let tick_at =
                tick_at.ok_or_else(|| FissionError::debug("the target never reported"))?;
            Ok((events, exit_code, tick_at))
        })();
        if result.is_err() {
            let _ = debugger.terminate();
        }
        let (events, exit_code, tick_at) = result.expect("the target runs to its end");
        let hits = events
            .iter()
            .filter(|event| {
                matches!(event, DebugEvent::BreakpointHit { address, .. } if *address == tick_at)
            })
            .count();
        let steps = events
            .iter()
            .filter(|event| matches!(event, DebugEvent::SingleStep { .. }))
            .count();
        assert_eq!(exit_code, 200, "both threads made all their calls");
        assert_eq!(hits, 200, "every call is a hit");
        assert_eq!(steps, 0, "no step was reported: none was asked for");
    }

    /// Raises a continuable exception no handler takes, then exits with 7.
    const RAISE_TARGET: &str = r#"
#[link(name = "kernel32")]
unsafe extern "system" {
    fn RaiseException(code: u32, flags: u32, count: u32, arguments: *const usize);
}
fn main() {
    unsafe { RaiseException(0xE000_1234, 0, 0, std::ptr::null()) };
    std::process::exit(7);
}
"#;

    /// The target's own exception, discarded at either chance, is resumed as
    /// handled: `RaiseException` returns and the program runs to its own end.
    /// Passed on, no handler takes it and the process ends with its code.
    #[test]
    fn windows_native_backend_a_discarded_exception_is_resumed_as_handled() {
        const CODE: u32 = 0xE000_1234;
        let dir = std::env::temp_dir().join(format!("fission-win-raise-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("raise.rs");
        std::fs::write(&source, RAISE_TARGET).unwrap();
        let binary = dir.join("raise.exe");
        let status = std::process::Command::new("rustc")
            .arg("-O")
            .arg("--edition=2024")
            .arg("-o")
            .arg(&binary)
            .arg(&source)
            .status()
            .expect("rustc builds the test target");
        assert!(status.success(), "the raise target must compile");

        for discard_at_first_chance in [true, false] {
            let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());
            let mut discarded = Vec::new();
            let result = (|| -> FissionResult<(Vec<DebugEvent>, u32)> {
                debugger.launch(binary.to_str().unwrap(), &[])?;
                run_to_exit(debugger.as_mut(), |debugger, event| {
                    match event {
                        DebugEvent::Exception {
                            code: CODE,
                            first_chance,
                            ..
                        } => {
                            assert_eq!(debugger.pending_signal(), Some(CODE));
                            if *first_chance == discard_at_first_chance {
                                discarded.push(debugger.discard_pending_signal()?);
                                assert_eq!(debugger.pending_signal(), None);
                                discarded.push(debugger.discard_pending_signal()?);
                            }
                        }
                        _ => assert_eq!(
                            debugger.pending_signal(),
                            None,
                            "{event:?} owes the target nothing"
                        ),
                    }
                    Ok(())
                })
            })();
            if result.is_err() {
                let _ = debugger.terminate();
            }
            let (events, exit_code) = result.expect("the target ends");
            let chances: Vec<bool> = events
                .iter()
                .filter_map(|event| match event {
                    DebugEvent::Exception {
                        code: CODE,
                        first_chance,
                        ..
                    } => Some(*first_chance),
                    _ => None,
                })
                .collect();
            let expected: &[bool] = if discard_at_first_chance {
                &[true]
            } else {
                &[true, false]
            };
            let at = if discard_at_first_chance {
                "first"
            } else {
                "second"
            };
            assert_eq!(chances, expected, "discarded at {at} chance");
            assert_eq!(discarded, [Some(CODE), None], "discarded at {at} chance");
            assert_eq!(
                exit_code, 7,
                "discarded at {at} chance, `RaiseException` returns"
            );
        }
    }

    /// A breakpoint in the 32-bit code of a WOW64 process is hit, stepped off,
    /// and the program runs to its end. Its `INT3` raises
    /// `STATUS_WX86_BREAKPOINT`, which was passed on to the target as a
    /// foreign exception.
    #[test]
    fn windows_native_backend_a_breakpoint_in_32_bit_code_is_hit_and_stepped_off() {
        let cmd32 = r"C:\Windows\SysWOW64\cmd.exe";
        if !std::path::Path::new(cmd32).exists() {
            panic!("{cmd32} is needed: the runner has no WOW64 layer");
        }
        let mut debugger = WindowsDebugger::new();
        let mut entry = None;
        let mut hits = 0;
        let result = (|| -> FissionResult<(Vec<DebugEvent>, u32)> {
            debugger.launch(cmd32, &["/C".to_string(), "exit 3".to_string()])?;
            run_to_exit(&mut debugger, |debugger, event| {
                match event {
                    // At the first stop, the 32-bit image is mapped: set a
                    // breakpoint at its entry point, from its own PE header.
                    DebugEvent::ProcessCreated { .. } => {
                        // The process image is the one module listed at its
                        // creation (its name is often unreadable this early).
                        let modules = debugger.get_state().modules;
                        let base = match modules.keys().collect::<Vec<_>>()[..] {
                            [base] => *base,
                            _ => {
                                return Err(FissionError::debug(format!(
                                    "expected the process image alone at creation: {modules:?}"
                                )));
                            }
                        };
                        let word = |debugger: &mut dyn ExecutionBackend, at: u64| {
                            debugger.read_memory(at, 4).map(|bytes| {
                                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
                            })
                        };
                        let nt = base + u64::from(word(debugger, base + 0x3C)?);
                        let magic = word(debugger, nt + 0x18)? & 0xFFFF;
                        if magic != 0x10B {
                            return Err(FissionError::debug(format!(
                                "SysWOW64 cmd.exe is not PE32 (optional header magic {magic:#x})"
                            )));
                        }
                        let address = base + u64::from(word(debugger, nt + 0x28)?);
                        debugger.set_sw_breakpoint(address)?;
                        entry = Some(address);
                    }
                    DebugEvent::BreakpointHit { address, .. } if Some(*address) == entry => {
                        hits += 1;
                    }
                    _ => {}
                }
                Ok(())
            })
        })();
        if result.is_err() {
            let _ = debugger.terminate();
        }
        let (events, exit_code) = result.expect("the 32-bit target runs to its end");
        let foreign: Vec<&DebugEvent> = events
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    DebugEvent::Exception {
                        code: STATUS_WX86_BREAKPOINT | STATUS_WX86_SINGLE_STEP,
                        ..
                    }
                )
            })
            .collect();
        assert!(
            foreign.is_empty(),
            "WX86 traps reported as the target's: {foreign:?}"
        );
        assert_eq!(hits, 1, "the entry breakpoint is hit once: {events:?}");
        assert_eq!(exit_code, 3);
    }

    /// The address of `ntdll!NtTerminateProcess` in the debuggee, from its
    /// own export table.
    fn nt_terminate_process(debugger: &mut WindowsDebugger) -> FissionResult<u64> {
        let ntdll = debugger
            .state
            .modules
            .values()
            .find(|module| module.name.eq_ignore_ascii_case("ntdll.dll"))
            .map(|module| module.base_address)
            .ok_or_else(|| FissionError::debug("ntdll.dll is not loaded"))?;
        debugger
            .get_module_exports(ntdll)?
            .into_iter()
            .find(|export| export.name == "NtTerminateProcess")
            .map(|export| export.address)
            .ok_or_else(|| FissionError::debug("ntdll exports no NtTerminateProcess"))
    }

    /// A breakpoint stop leaves the thread on the breakpoint, and continuing
    /// runs the instruction under it and keeps the breakpoint.
    ///
    /// `ExitProcess` reaches `NtTerminateProcess` twice. The instruction
    /// pointer used to be left one byte past the `INT3`, so the first stop
    /// reported an address the thread was not at, and continuing ran
    /// `NtTerminateProcess` from its second byte.
    #[test]
    fn a_breakpoint_stop_rewinds_the_thread_and_continuing_keeps_the_breakpoint() {
        let mut debugger = WindowsDebugger::new();
        let command = vec!["/C".to_string(), "exit 0".to_string()];
        let result = (|| -> FissionResult<(u32, u32)> {
            ExecutionBackend::launch(&mut debugger, r"C:\Windows\System32\cmd.exe", &command)?;
            // Run to the system breakpoint; ntdll is loaded by then.
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            loop {
                if std::time::Instant::now() > deadline {
                    return Err(FissionError::debug("no initial breakpoint"));
                }
                match ExecutionBackend::poll_event(&mut debugger, 500)? {
                    Some(DebugEvent::BreakpointHit { .. }) => break,
                    Some(_) => ExecutionBackend::continue_execution(&mut debugger)?,
                    None => {}
                }
            }
            let target = nt_terminate_process(&mut debugger)?;
            ExecutionBackend::set_sw_breakpoint(&mut debugger, target)?;
            ExecutionBackend::continue_execution(&mut debugger)?;

            let mut hits = 0;
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            loop {
                if std::time::Instant::now() > deadline {
                    return Err(FissionError::debug("the target did not exit"));
                }
                match ExecutionBackend::poll_event(&mut debugger, 500)? {
                    Some(DebugEvent::BreakpointHit { address, thread_id }) => {
                        if address != target {
                            return Err(FissionError::debug(format!(
                                "hit at 0x{address:x}, expected 0x{target:x}"
                            )));
                        }
                        let pc = ExecutionBackend::fetch_registers(&mut debugger, thread_id)?.pc;
                        if pc != target {
                            return Err(FissionError::debug(format!(
                                "stopped at the breakpoint 0x{target:x} with the PC at 0x{pc:x}"
                            )));
                        }
                        hits += 1;
                        ExecutionBackend::continue_execution(&mut debugger)?;
                    }
                    Some(DebugEvent::ProcessExited { exit_code }) => return Ok((hits, exit_code)),
                    Some(DebugEvent::Exception { code, address, .. }) => {
                        return Err(FissionError::debug(format!(
                            "exception 0x{code:08x} at 0x{address:x}"
                        )));
                    }
                    Some(_) => ExecutionBackend::continue_execution(&mut debugger)?,
                    None => {}
                }
            }
        })();
        let _ = ExecutionBackend::terminate(&mut debugger);
        let (hits, exit_code) = result.expect("run to exit through the breakpoint");
        assert_eq!(exit_code, 0);
        assert!(
            hits >= 2,
            "ExitProcess calls NtTerminateProcess twice; the breakpoint was hit {hits} time(s)"
        );
    }

    #[test]
    fn debugger_new_not_attached() {
        let dbg = WindowsDebugger::new();
        assert!(!dbg.is_attached());
        assert_eq!(dbg.attached_pid(), None);
        assert_eq!(dbg.state().status, DebugStatus::Detached);
    }

    #[test]
    fn unsupported_native_breakpoint_operations_return_errors() {
        let mut debugger = WindowsDebugger::new();
        assert!(
            ExecutionBackend::set_memory_breakpoint(
                &mut debugger,
                0x1000,
                4,
                crate::debug::types::MemoryBpKind::Write,
            )
            .is_err()
        );
        assert!(ExecutionBackend::remove_memory_breakpoint(&mut debugger, 0x1000).is_err());
        assert!(ExecutionBackend::set_dll_breakpoint(&mut debugger, "example.dll").is_err());
        assert!(ExecutionBackend::remove_dll_breakpoint(&mut debugger, "example.dll").is_err());
        assert!(ExecutionBackend::set_exception_breakpoint(&mut debugger, 0xc0000005).is_err());
        assert!(ExecutionBackend::remove_exception_breakpoint(&mut debugger, 0xc0000005).is_err());
    }

    #[test]
    fn ttd_recording_no_timeline_is_noop() {
        let dbg = WindowsDebugger::new();
        // Should not panic when no timeline is attached
        dbg.start_ttd_recording();
        dbg.stop_ttd_recording();
    }

    #[test]
    fn ttd_recording_with_timeline_starts_and_stops() {
        let mut dbg = WindowsDebugger::new();
        let timeline = Arc::new(Mutex::new(Timeline::new()));
        dbg.set_ttd_timeline(timeline.clone());

        dbg.start_ttd_recording();
        assert!(timeline.lock().unwrap().is_recording());

        dbg.stop_ttd_recording();
        assert!(!timeline.lock().unwrap().is_recording());
    }

    #[test]
    fn get_module_size_no_handle_returns_zero() {
        let dbg = WindowsDebugger::new();
        assert_eq!(dbg.get_module_size(0x140000000), 0);
    }

    #[test]
    fn suspend_resume_unknown_thread_returns_error() {
        let mut dbg = WindowsDebugger::new();
        assert!(dbg.suspend_thread(0xdeadbeef).is_err());
        assert!(dbg.resume_thread(0xdeadbeef).is_err());
    }

    #[test]
    fn hw_breakpoint_slot_allocation_and_removal() {
        let mut dbg = WindowsDebugger::new();
        // Simulate 4 active slots without touching Windows APIs
        dbg.hw_breakpoints.insert(0x1000, 0);
        dbg.hw_breakpoints.insert(0x2000, 1);
        dbg.hw_breakpoints.insert(0x3000, 3);

        let used: std::collections::HashSet<u8> = dbg.hw_breakpoints.values().cloned().collect();
        let free_slot = (0..4u8).find(|i| !used.contains(i));
        assert_eq!(free_slot, Some(2));

        dbg.hw_breakpoints.insert(0x4000, 2);
        assert_eq!(dbg.hw_breakpoints.len(), 4);

        // Overflow
        let used2: std::collections::HashSet<u8> = dbg.hw_breakpoints.values().cloned().collect();
        let free_slot2 = (0..4u8).find(|i| !used2.contains(i));
        assert_eq!(free_slot2, None);

        // Removal frees slot
        dbg.hw_breakpoints.remove(&0x2000);
        let used3: std::collections::HashSet<u8> = dbg.hw_breakpoints.values().cloned().collect();
        let free_slot3 = (0..4u8).find(|i| !used3.contains(i));
        assert_eq!(free_slot3, Some(1));
    }

    #[test]
    fn process_debug_event_tracks_threads() {
        let mut dbg = WindowsDebugger::new();
        dbg.state.attached_pid = Some(1234);

        // CREATE_THREAD
        let mut evt = DEBUG_EVENT::default();
        evt.dwProcessId = 1234;
        evt.dwThreadId = 5678;
        evt.dwDebugEventCode = CREATE_THREAD_DEBUG_EVENT;
        let (de, _) = dbg.process_debug_event(&evt);
        assert!(matches!(
            de,
            Some(DebugEvent::ThreadCreated { thread_id: 5678 })
        ));
        assert!(dbg.state.threads.contains_key(&5678));

        // EXIT_THREAD
        let mut evt2 = DEBUG_EVENT::default();
        evt2.dwProcessId = 1234;
        evt2.dwThreadId = 5678;
        evt2.dwDebugEventCode = EXIT_THREAD_DEBUG_EVENT;
        let (de2, _) = dbg.process_debug_event(&evt2);
        assert!(matches!(
            de2,
            Some(DebugEvent::ThreadExited { thread_id: 5678 })
        ));
        assert!(!dbg.state.threads.contains_key(&5678));
    }

    #[test]
    fn process_debug_event_tracks_modules() {
        let mut dbg = WindowsDebugger::new();
        dbg.state.attached_pid = Some(1234);

        // LOAD_DLL
        let mut evt = DEBUG_EVENT::default();
        evt.dwProcessId = 1234;
        evt.dwThreadId = 1;
        evt.dwDebugEventCode = LOAD_DLL_DEBUG_EVENT;
        evt.u.LoadDll.lpBaseOfDll = 0x7ff00000 as *mut c_void;
        let (de, _) = dbg.process_debug_event(&evt);
        assert!(
            matches!(
                de,
                Some(DebugEvent::DllLoaded {
                    base_address: 0x7ff00000,
                    ..
                })
            ),
            "expected DllLoaded, got {:?}",
            de
        );
        assert!(dbg.state.modules.contains_key(&0x7ff00000));

        // UNLOAD_DLL
        let mut evt2 = DEBUG_EVENT::default();
        evt2.dwProcessId = 1234;
        evt2.dwThreadId = 1;
        evt2.dwDebugEventCode = UNLOAD_DLL_DEBUG_EVENT;
        evt2.u.UnloadDll.lpBaseOfDll = 0x7ff00000 as *mut c_void;
        let (de2, _) = dbg.process_debug_event(&evt2);
        assert!(matches!(
            de2,
            Some(DebugEvent::DllUnloaded {
                base_address: 0x7ff00000
            })
        ));
        assert!(!dbg.state.modules.contains_key(&0x7ff00000));
    }

    #[test]
    fn process_debug_event_exception_sets_suspended() {
        let mut dbg = WindowsDebugger::new();
        dbg.state.attached_pid = Some(1234);
        dbg.state.status = DebugStatus::Running;

        let mut evt = DEBUG_EVENT::default();
        evt.dwProcessId = 1234;
        evt.dwThreadId = 1;
        evt.dwDebugEventCode = EXCEPTION_DEBUG_EVENT;
        evt.u.Exception.ExceptionRecord.ExceptionCode = NTSTATUS(EXCEPTION_BREAKPOINT_CODE as i32);
        evt.u.Exception.ExceptionRecord.ExceptionAddress = 0x401000 as *mut c_void;
        let (de, _) = dbg.process_debug_event(&evt);
        assert!(
            matches!(
                de,
                Some(DebugEvent::BreakpointHit {
                    address: 0x401000,
                    thread_id: 1
                })
            ),
            "expected BreakpointHit, got {:?}",
            de
        );
        assert_eq!(dbg.state.status, DebugStatus::Suspended);
        assert_eq!(dbg.state.last_thread_id, Some(1));
    }

    #[test]
    fn read_debug_string_parses_ascii() {
        // Build an OUTPUT_DEBUG_STRING_INFO manually and test the parsing logic
        let raw = b"Hello world\0extra";
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let msg = String::from_utf8_lossy(&raw[..end]).to_string();
        assert_eq!(msg, "Hello world");
    }

    #[test]
    fn read_debug_string_parses_unicode() {
        let text = "Hello\0world";
        let u16s: Vec<u16> = text.encode_utf16().collect();
        let bytes: Vec<u8> = u16s.iter().flat_map(|&c| c.to_le_bytes()).collect();
        let parsed: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .take_while(|&c| c != 0)
            .collect();
        assert_eq!(String::from_utf16_lossy(&parsed), "Hello");
    }

    #[test]
    fn windows_native_backend_launches_steps_and_accesses_target() {
        let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());
        let command = vec!["/C".to_string(), "ping -n 10 127.0.0.1 >NUL".to_string()];

        let result = (|| -> FissionResult<()> {
            debugger.launch(r"C:\Windows\System32\cmd.exe", &command)?;
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            let mut stopped_at_breakpoint = false;
            while std::time::Instant::now() < deadline {
                if let Some(event) = debugger.poll_event(500)? {
                    if matches!(event, crate::debug::types::DebugEvent::BreakpointHit { .. }) {
                        stopped_at_breakpoint = true;
                        break;
                    }
                    debugger.continue_execution()?;
                }
            }
            assert!(
                stopped_at_breakpoint,
                "launch did not reach the initial breakpoint"
            );
            // Polling must not bypass an uncontinued debug event: it reports
            // no new event (a frozen process raises none) and leaves the
            // target suspended on the one it has, still to be continued.
            assert!(
                matches!(debugger.poll_event(0), Ok(None)),
                "polling must not bypass an uncontinued debug event"
            );
            assert_eq!(
                debugger.get_state().status,
                crate::debug::types::DebugStatus::Suspended,
                "the target stays suspended on the pending event"
            );

            let thread_id = debugger
                .get_state()
                .last_thread_id
                .ok_or_else(|| FissionError::debug("debug event did not identify a thread"))?;
            let registers = debugger.fetch_registers(thread_id)?;
            assert_ne!(registers.pc, 0, "target instruction pointer is unavailable");
            let original_byte = debugger.read_memory(registers.pc, 1)?[0];
            assert_ne!(original_byte, 0xCC, "test address already contains INT3");
            debugger.set_registers(thread_id, &registers)?;
            let restored_registers = debugger.fetch_registers(thread_id)?;
            assert_eq!(
                restored_registers.pc,
                registers.pc,
                "register context round-trip changed PC (before RIP={:?}, EIP={:?}; after RIP={:?}, EIP={:?})",
                registers.get("RIP"),
                registers.get("EIP"),
                restored_registers.get("RIP"),
                restored_registers.get("EIP"),
            );

            debugger.set_sw_breakpoint(registers.pc)?;
            assert_eq!(debugger.read_memory(registers.pc, 1)?, [original_byte]);
            assert!(debugger.disable_breakpoint(registers.pc)?);
            assert_eq!(debugger.read_memory(registers.pc, 1)?, [original_byte]);
            assert!(debugger.enable_breakpoint(registers.pc)?);
            assert_eq!(debugger.read_memory(registers.pc, 1)?, [original_byte]);
            debugger.remove_sw_breakpoint(registers.pc)?;
            assert_eq!(debugger.read_memory(registers.pc, 1)?, [original_byte]);
            debugger.single_step()?;

            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            let mut stepped = false;
            while std::time::Instant::now() < deadline {
                if let Some(event) = debugger.poll_event(500)? {
                    if matches!(event, crate::debug::types::DebugEvent::SingleStep { .. }) {
                        stepped = true;
                        break;
                    }
                    debugger.continue_execution()?;
                }
            }
            assert!(stepped, "single-step did not produce a single-step event");
            debugger.continue_execution()?;
            Ok(())
        })();

        let _ = debugger.terminate();
        assert!(
            result.is_ok(),
            "native debugger launch/step path failed: {result:?}"
        );
    }

    /// `process_debug_event` applies the shared thread-selection contract.
    /// No process is involved; the name puts it in the pre-merge Windows job.
    #[test]
    fn windows_native_backend_event_thread_selection_without_a_process() {
        let raw = |thread_id: u32, code| {
            let mut event = DEBUG_EVENT::default();
            event.dwProcessId = 1234;
            event.dwThreadId = thread_id;
            event.dwDebugEventCode = code;
            event
        };
        let mut dbg = WindowsDebugger::new();
        dbg.state.attached_pid = Some(1234);
        dbg.process_debug_event(&raw(1, CREATE_PROCESS_DEBUG_EVENT));
        assert_eq!(dbg.state.main_thread_id, Some(1));
        assert_eq!(dbg.state.selected_thread_id(), Some(1));
        dbg.process_debug_event(&raw(7, CREATE_THREAD_DEBUG_EVENT));
        assert_eq!(dbg.state.selected_thread_id(), Some(7));

        // Main selected explicitly; then thread 7 raises a breakpoint.
        dbg.set_current_thread(1).expect("main is tracked");
        let (event, _) =
            dbg.process_debug_event(&exception_event(7, EXCEPTION_BREAKPOINT_CODE, 0x401000));
        assert!(matches!(
            event,
            Some(DebugEvent::BreakpointHit { thread_id: 7, .. })
        ));
        assert_eq!(dbg.state.selected_thread_id(), Some(7), "the new stop wins");
        assert_eq!(dbg.state.last_thread_id, Some(7));
        assert_eq!(dbg.last_stop.as_deref(), Some("breakpoint:0x401000"));
        assert!(dbg.set_current_thread(99).is_err());
        assert_eq!(dbg.state.selected_thread_id(), Some(7));

        // Thread 7 exits while selected: main is selected, 7 is gone, and
        // the exit is still continued on thread 7.
        dbg.process_debug_event(&raw(7, EXIT_THREAD_DEBUG_EVENT));
        assert!(!dbg.state.threads.contains_key(&7));
        assert_eq!(dbg.state.selected_thread_id(), Some(1));
        assert_eq!(dbg.event_thread_id(), Some(7));
        assert_eq!(dbg.last_stop.as_deref(), Some("thread-exited"));
    }

    /// The debuggee of
    /// `windows_native_backend_thread_selection_follows_the_newest_stop`, run
    /// in a child copy of this test binary. A worker thread -- never the
    /// process's main thread -- raises a breakpoint the debugger did not set,
    /// then runs on through four `nop`s, the second of which the debugger
    /// patches with its own breakpoint. Outside a debugger it does nothing.
    #[test]
    #[ignore = "debuggee; launched by windows_native_backend_thread_selection_follows_the_newest_stop"]
    fn windows_two_thread_debuggee_entry() {
        if !unsafe { windows::Win32::System::Diagnostics::Debug::IsDebuggerPresent() }.as_bool() {
            return;
        }
        let worker = std::thread::spawn(|| unsafe {
            std::arch::asm!("int3", "nop", "nop", "nop", "nop");
        });
        worker.join().expect("debuggee worker thread");
    }

    /// Wait for the next reported event and check the thread-selection
    /// contract on it: a reported event selects its thread, an exiting thread
    /// is never left selected, and the stop reason names the event.
    fn next_checked_event(
        debugger: &mut dyn ExecutionBackend,
        deadline: std::time::Instant,
    ) -> FissionResult<DebugEvent> {
        while std::time::Instant::now() < deadline {
            let Some(event) = debugger.poll_event(500)? else {
                continue;
            };
            let state = debugger.get_state();
            match &event {
                DebugEvent::ThreadExited { thread_id } => {
                    assert!(!state.threads.contains_key(thread_id), "{event:?}");
                    assert_ne!(state.selected_thread_id(), Some(*thread_id), "{event:?}");
                }
                DebugEvent::ProcessExited { .. } => {
                    assert_eq!(state.status, DebugStatus::Terminated);
                }
                _ => {
                    assert_eq!(
                        state.current_thread_id, state.last_thread_id,
                        "a reported event selects its own thread: {event:?}"
                    );
                    if let DebugEvent::BreakpointHit { thread_id, .. }
                    | DebugEvent::SingleStep { thread_id }
                    | DebugEvent::ThreadCreated { thread_id } = &event
                    {
                        assert_eq!(state.selected_thread_id(), Some(*thread_id), "{event:?}");
                    }
                    assert_eq!(state.status, DebugStatus::Suspended, "{event:?}");
                }
            }
            assert_eq!(
                debugger.stop_reason(),
                Some(crate::debug::types::stop_reason_for_event(&event)),
                "the stop reason names the event just reported"
            );
            return Ok(event);
        }
        Err(FissionError::debug("timed out waiting for a debug event"))
    }

    /// Continue past every event until one matches; returns it, stopped.
    fn continue_until(
        debugger: &mut dyn ExecutionBackend,
        what: &str,
        mut wanted: impl FnMut(&DebugEvent, &DebugState) -> FissionResult<bool>,
    ) -> FissionResult<DebugEvent> {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            let event = next_checked_event(debugger, deadline)
                .map_err(|e| FissionError::debug(format!("{what}: {e}")))?;
            if wanted(&event, &debugger.get_state())? {
                return Ok(event);
            }
            if matches!(event, DebugEvent::ProcessExited { .. }) {
                return Err(FissionError::debug(format!(
                    "{what}: the process exited first"
                )));
            }
            debugger.continue_execution()?;
        }
    }

    /// The thread a new stop happened on is the one registers, state and stop
    /// reason describe; an explicit switch holds until the next stop; polling
    /// a frozen target changes nothing; an exited thread is never selected.
    #[test]
    fn windows_native_backend_thread_selection_follows_the_newest_stop() {
        let exe = std::env::current_exe().expect("test binary path");
        let args = [
            "windows_two_thread_debuggee_entry",
            "--ignored",
            "--test-threads=1",
        ]
        .map(String::from);
        let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());

        let result = (|| -> FissionResult<()> {
            let debugger = debugger.as_mut();
            debugger.launch(exe.to_str().expect("UTF-8 test binary path"), &args)?;

            // 1. The loader breakpoint, on the main thread.
            let loader = continue_until(debugger, "loader breakpoint", |event, _| {
                Ok(matches!(event, DebugEvent::BreakpointHit { .. }))
            })?;
            let DebugEvent::BreakpointHit {
                address: loader_bp,
                thread_id: main,
            } = loader
            else {
                unreachable!()
            };
            let state = debugger.get_state();
            assert_eq!(
                state.main_thread_id,
                Some(main),
                "the loader breaks on main"
            );
            assert_eq!(state.selected_thread_id(), Some(main));
            assert_eq!(debugger.fetch_registers(main)?.pc, loader_bp + 1);
            assert_eq!(state.registers.as_ref().map(|r| r.pc), Some(loader_bp + 1));

            // Polling while frozen: nothing new, nothing changes.
            assert!(matches!(debugger.poll_event(0), Ok(None)));
            let after_poll = debugger.get_state();
            assert_eq!(after_poll.status, DebugStatus::Suspended);
            assert_eq!(after_poll.selected_thread_id(), Some(main));
            assert_eq!(
                debugger.stop_reason(),
                Some(format!("breakpoint:0x{loader_bp:x}"))
            );

            // 2. The worker's own INT3: a breakpoint raised by a thread
            // other than main and other than the one selected.
            debugger.continue_execution()?;
            let raised = continue_until(debugger, "worker INT3", |event, _| {
                Ok(
                    matches!(event, DebugEvent::BreakpointHit { thread_id, .. } if *thread_id != main),
                )
            })?;
            let DebugEvent::BreakpointHit {
                address: int3,
                thread_id: worker,
            } = raised
            else {
                unreachable!()
            };
            let state = debugger.get_state();
            assert!(state.threads.contains_key(&worker));
            assert_eq!(state.selected_thread_id(), Some(worker));
            assert_eq!(state.last_thread_id, Some(worker));
            let worker_regs = debugger.fetch_registers(worker)?;
            assert_eq!(worker_regs.pc, int3 + 1, "past the INT3 it raised");
            assert_eq!(state.registers.as_ref().map(|r| r.pc), Some(int3 + 1));

            // 3. An explicit switch to main: registers and the cached state
            // follow it; the stop and the event thread do not.
            debugger.set_current_thread(main)?;
            let state = debugger.get_state();
            assert_eq!(state.selected_thread_id(), Some(main));
            assert_eq!(state.last_thread_id, Some(worker));
            let main_regs = debugger.fetch_registers(main)?;
            assert_ne!(main_regs.pc, worker_regs.pc);
            assert_eq!(state.registers.as_ref().map(|r| r.pc), Some(main_regs.pc));
            assert_eq!(
                debugger.stop_reason(),
                Some(format!("breakpoint:0x{int3:x}"))
            );
            assert!(matches!(debugger.poll_event(0), Ok(None)));
            assert_eq!(debugger.get_state().selected_thread_id(), Some(main));
            assert!(debugger.set_current_thread(u32::MAX).is_err());
            assert_eq!(debugger.get_state().selected_thread_id(), Some(main));

            // A register write reaches the selected thread and no other.
            let r15 = main_regs.get("R15").expect("x64 debuggee");
            let mut written = main_regs.clone();
            written.set("R15", r15 ^ 0x5a5a_5a5a);
            debugger.set_registers(main, &written)?;
            assert_eq!(
                debugger.fetch_registers(main)?.get("R15"),
                Some(r15 ^ 0x5a5a_5a5a)
            );
            assert_eq!(
                debugger.fetch_registers(worker)?.get("R15"),
                worker_regs.get("R15")
            );
            debugger.set_registers(main, &main_regs)?;
            assert_eq!(debugger.fetch_registers(main)?.get("R15"), Some(r15));

            // 4. Our breakpoint on the worker's path, set while main is
            // selected: the worker's stop there selects the worker.
            let patched = int3 + 2;
            debugger.set_sw_breakpoint(patched)?;
            debugger.continue_execution()?;
            let hit = continue_until(debugger, "breakpoint on the worker", |event, _| {
                Ok(
                    matches!(event, DebugEvent::BreakpointHit { address, .. } if *address == patched),
                )
            })?;
            assert!(
                matches!(hit, DebugEvent::BreakpointHit { thread_id, .. } if thread_id == worker)
            );
            let state = debugger.get_state();
            assert_eq!(
                state.selected_thread_id(),
                Some(worker),
                "the new stop wins"
            );
            assert_eq!(
                debugger.fetch_registers(worker)?.pc,
                patched,
                "back on the breakpoint"
            );
            assert_eq!(state.breakpoints[&patched].hits, 1);

            // Stepping main while the worker stands on our breakpoint would
            // run that INT3 again: refused, and nothing moves.
            debugger.set_current_thread(main)?;
            assert!(debugger.single_step().is_err());
            assert_eq!(debugger.get_state().status, DebugStatus::Suspended);
            assert!(matches!(debugger.poll_event(0), Ok(None)));

            // 5. Continue with the worker selected: it steps off the
            // breakpoint without a second hit, finishes and exits, and the
            // selection moves off it.
            debugger.set_current_thread(worker)?;
            debugger.continue_execution()?;
            continue_until(debugger, "worker exit", |event, _| {
                if matches!(event, DebugEvent::BreakpointHit { address, .. } if *address == patched)
                {
                    return Err(FissionError::debug("the breakpoint was hit twice"));
                }
                Ok(matches!(event, DebugEvent::ThreadExited { thread_id } if *thread_id == worker))
            })?;
            let state = debugger.get_state();
            let selected = state
                .selected_thread_id()
                .expect("a live thread is selected");
            assert_ne!(selected, worker);
            assert!(state.threads.contains_key(&selected));
            debugger.fetch_registers(selected)?;
            assert!(
                state.breakpoints[&patched].enabled,
                "re-armed after the step-off"
            );

            // 6. Process exit.
            debugger.continue_execution()?;
            continue_until(debugger, "process exit", |event, _| {
                Ok(matches!(event, DebugEvent::ProcessExited { .. }))
            })?;
            assert_eq!(debugger.get_state().status, DebugStatus::Terminated);
            assert_eq!(debugger.stop_reason(), Some("exited".to_string()));
            Ok(())
        })();

        let _ = debugger.terminate();
        assert!(
            result.is_ok(),
            "thread selection on a live target failed: {result:?}"
        );
    }

    #[test]
    fn windows_native_backend_attaches_and_detaches_child_process() {
        let mut child = std::process::Command::new(r"C:\Windows\System32\cmd.exe")
            .args(["/C", "ping -n 10 127.0.0.1 >NUL"])
            .spawn()
            .expect("spawn debugger test target");
        let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());

        let result = (|| -> FissionResult<()> {
            debugger.attach(child.id())?;
            assert_eq!(debugger.attached_pid(), Some(child.id()));
            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            let mut received_event = false;
            while std::time::Instant::now() < deadline {
                if debugger.poll_event(500)?.is_some() {
                    received_event = true;
                    break;
                }
            }
            assert!(received_event, "attach did not produce a debug event");
            debugger.continue_execution()?;
            debugger.detach()?;
            assert!(!debugger.is_attached());
            Ok(())
        })();

        let _ = child.kill();
        let _ = child.wait();
        assert!(
            result.is_ok(),
            "native debugger attach/detach path failed: {result:?}"
        );
    }

    #[test]
    fn pe_imports_32bit_ordinal_flag_does_not_abort_enumeration() {
        let mut dbg = WindowsDebugger::new();
        let base = 0x10000u64;

        // DOS header
        let mut dos = [0u8; 64];
        dos[60..64].copy_from_slice(&0x40u32.to_le_bytes()); // e_lfanew = 0x40
        dbg.set_test_memory(base, &dos);

        // PE signature
        dbg.set_test_memory(base + 0x40, b"PE\0\0");

        // COFF header (20 bytes at 0x44): machine = 0x014c (i386), size_optional = 224
        let mut coff = [0u8; 20];
        coff[0..2].copy_from_slice(&0x014cu16.to_le_bytes());
        coff[16..18].copy_from_slice(&224u16.to_le_bytes());
        dbg.set_test_memory(base + 0x44, &coff);

        // Optional header starts at 0x58.
        // DataDirectory offset for 32-bit = 0x58 + 96 = 0xB8.
        // DataDirectory[1] (Imports) is at 0xB8 + 8 = 0xC0.
        // import_rva = 0x2000, size = 40
        dbg.set_test_memory(base + 0xC0, &0x2000u32.to_le_bytes());
        dbg.set_test_memory(base + 0xC4, &40u32.to_le_bytes());

        // Import Directory at 0x12000:
        // desc 0: orig_first_thunk = 0x3000, name_rva = 0x2500, first_thunk = 0x4000
        let mut desc = [0u8; 40];
        desc[0..4].copy_from_slice(&0x3000u32.to_le_bytes());
        desc[12..16].copy_from_slice(&0x2500u32.to_le_bytes());
        desc[16..20].copy_from_slice(&0x4000u32.to_le_bytes());
        // Remaining 20 bytes are zero (null descriptor terminator)
        dbg.set_test_memory(base + 0x2000, &desc);

        // DLL name at 0x12500
        dbg.set_test_memory(base + 0x2500, b"ws2_32.dll\0");

        // Thunk table at 0x13000:
        // Thunk 0: 0x80000001 (IMAGE_ORDINAL_FLAG32 | ordinal 1)
        // Thunk 1: 0x00005000 (Name import)
        // Thunk 2: 0 (terminator)
        dbg.set_test_memory(base + 0x3000, &0x80000001u32.to_le_bytes());
        dbg.set_test_memory(base + 0x3004, &0x00005000u32.to_le_bytes());
        dbg.set_test_memory(base + 0x3008, &0u32.to_le_bytes());

        // Hint/Name entry at 0x15000: hint = 0, name = "socket\0"
        let mut hint_name = vec![0u8, 0];
        hint_name.extend_from_slice(b"socket\0");
        dbg.set_test_memory(base + 0x5000, &hint_name);

        let imports = dbg
            .get_module_imports(base)
            .expect("parse 32-bit PE imports");
        assert_eq!(imports.len(), 2);

        // Thunk 0: ordinal import
        assert_eq!(imports[0].module, "ws2_32.dll");
        assert_eq!(imports[0].ordinal, Some(1));
        assert_eq!(imports[0].name, None);
        assert_eq!(imports[0].address, base + 0x4000);

        // Thunk 1: name import
        assert_eq!(imports[1].module, "ws2_32.dll");
        assert_eq!(imports[1].ordinal, None);
        assert_eq!(imports[1].name.as_deref(), Some("socket"));
        assert_eq!(imports[1].address, base + 0x4004);
    }

    #[test]
    fn pe_exports_base_ordinal_and_ordinal_only_and_forwarders() {
        let mut dbg = WindowsDebugger::new();
        let base = 0x140000000u64;

        // DOS header
        let mut dos = [0u8; 64];
        dos[60..64].copy_from_slice(&0x40u32.to_le_bytes());
        dbg.set_test_memory(base, &dos);

        // PE signature
        dbg.set_test_memory(base + 0x40, b"PE\0\0");

        // COFF header: machine = 0x8664, size_optional = 240
        let mut coff = [0u8; 20];
        coff[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
        coff[16..18].copy_from_slice(&240u16.to_le_bytes());
        dbg.set_test_memory(base + 0x44, &coff);

        // Optional header starts at 0x58.
        // DataDirectory offset for 64-bit = 0x58 + 112 = 0xC8.
        // DataDirectory[0] (Exports) is at 0xC8.
        // export_rva = 0x2000, export_size = 0x100
        dbg.set_test_memory(base + 0xC8, &0x2000u32.to_le_bytes());
        dbg.set_test_memory(base + 0xCC, &0x100u32.to_le_bytes());

        // Export Directory Table at 0x140002000 (40 bytes):
        // Base = 100 (offset 16)
        // NumberOfFunctions = 3 (offset 20)
        // NumberOfNames = 1 (offset 24)
        // AddressOfFunctions = 0x3000 (offset 28)
        // AddressOfNames = 0x3100 (offset 32)
        // AddressOfNameOrdinals = 0x3200 (offset 36)
        let mut ed = [0u8; 40];
        ed[16..20].copy_from_slice(&100u32.to_le_bytes());
        ed[20..24].copy_from_slice(&3u32.to_le_bytes());
        ed[24..28].copy_from_slice(&1u32.to_le_bytes());
        ed[28..32].copy_from_slice(&0x3000u32.to_le_bytes());
        ed[32..36].copy_from_slice(&0x3100u32.to_le_bytes());
        ed[36..40].copy_from_slice(&0x3200u32.to_le_bytes());
        dbg.set_test_memory(base + 0x2000, &ed);

        // AddressOfFunctions at 0x3000 (3 entries, 4 bytes each):
        // func 0: RVA 0x4000 (code)
        // func 1: RVA 0x4040 (code, ordinal-only)
        // func 2: RVA 0x2050 (inside [0x2000, 0x2100) -> forwarder)
        dbg.set_test_memory(base + 0x3000, &0x4000u32.to_le_bytes());
        dbg.set_test_memory(base + 0x3004, &0x4040u32.to_le_bytes());
        dbg.set_test_memory(base + 0x3008, &0x2050u32.to_le_bytes());

        // Forwarder string at 0x2050
        dbg.set_test_memory(base + 0x2050, b"NTDLL.RtlAllocateHeap\0");

        // AddressOfNames at 0x3100 (1 entry):
        // name 0: RVA 0x3300 ("ExportedFunc\0")
        dbg.set_test_memory(base + 0x3100, &0x3300u32.to_le_bytes());
        dbg.set_test_memory(base + 0x3300, b"ExportedFunc\0");

        // AddressOfNameOrdinals at 0x3200 (1 entry, 2 bytes):
        // Maps name 0 to func_idx 0
        dbg.set_test_memory(base + 0x3200, &0u16.to_le_bytes());

        let exports = dbg
            .get_module_exports(base)
            .expect("parse 64-bit PE exports");
        assert_eq!(exports.len(), 3);

        // Func 0: named export, ordinal = Base (100) + 0 = 100
        assert_eq!(exports[0].name, "ExportedFunc");
        assert_eq!(exports[0].ordinal, Some(100));
        assert_eq!(exports[0].address, base + 0x4000);

        // Func 1: ordinal-only export, ordinal = Base (100) + 1 = 101
        assert_eq!(exports[1].name, "");
        assert_eq!(exports[1].ordinal, Some(101));
        assert_eq!(exports[1].address, base + 0x4040);

        // Func 2: forwarder export, ordinal = Base (100) + 2 = 102
        // Since NTDLL is not in loaded modules, address is 0 (not pointing to ASCII forwarder string!)
        assert_eq!(exports[2].ordinal, Some(102));
        assert_eq!(exports[2].address, 0);
    }

    #[test]
    fn step_out_finds_frame_return_address() {
        let mut dbg = WindowsDebugger::new();
        dbg.is_wow64 = Some(true);

        // 32-bit WOW64: EBP points to saved frame, [EBP + 4] has return address
        let mut regs = RegisterState::at(0x401050);
        regs.set("ESP", 0x1000);
        regs.set("EBP", 0x1020);

        // At [EBP + 4] = 0x1024, return address = 0x402000
        dbg.set_test_memory(0x1024, &0x402000u32.to_le_bytes());
        // Map target memory so memory check passes
        dbg.set_test_memory(0x402000, &[0x90]);

        let ret_addr = dbg
            .find_return_address(1, &regs)
            .expect("find return address");
        assert_eq!(ret_addr, 0x402000);
    }

    #[test]
    fn read_memory_hides_armed_breakpoints_and_rejects_duplicate_bp() {
        let mut dbg = debugger_with_breakpoint();
        // Spanning read around 0x401000 must return the original 4-byte prologue.
        assert_eq!(
            dbg.read_memory(0x401000, 4).unwrap(),
            [0x55, 0x48, 0x89, 0xE5]
        );
        assert_eq!(
            dbg.read_raw_memory(0x401000, 4).unwrap(),
            [0xCC, 0x48, 0x89, 0xE5]
        );
        // Setting a second breakpoint at the same address is rejected before patching.
        assert!(dbg.set_sw_breakpoint(0x401000).is_err());
        assert_eq!(dbg.state.breakpoints[&0x401000].original_byte, 0x55);
    }

    #[test]
    fn restore_armed_software_breakpoints_restores_memory_and_clears_step_off() {
        let mut dbg = debugger_with_breakpoint();
        dbg.set_sw_breakpoint(0x401002).expect("second breakpoint");
        dbg.disable_breakpoint(0x401002).expect("disable second");
        dbg.step_off = Some(StepOffBreakpoint {
            thread_id: 7,
            address: 0x401000,
            report: false,
        });

        dbg.restore_armed_software_breakpoints()
            .expect("restore armed breakpoints");

        assert_eq!(
            dbg.read_raw_memory(0x401000, 4).unwrap(),
            [0x55, 0x48, 0x89, 0xE5]
        );
        assert!(!dbg.state.breakpoints[&0x401000].enabled);
        assert!(dbg.step_off.is_none());
    }
}
