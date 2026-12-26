//! Windows-specific debugger implementation using Win32 Debug API.

mod backend;
mod breakpoint;
mod events;
mod execution;
mod inspect;
mod memory;
mod pe;
mod process;
mod register;
mod stack;
#[cfg(test)]
mod tests;

pub use process::enumerate_processes;

use fission_core::{FissionError, Result as FissionResult};
use fission_dynamic::debug::isa;
use fission_dynamic::debug::timeline::Timeline;
use fission_dynamic::debug::traits::ExecutionBackend;
use fission_dynamic::debug::types::{
    Breakpoint, DebugState, DebugStatus, ProcessInfo, RegisterState,
};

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

/// Both targets this backend controls, x86-64 and WOW64 x86, take these from
/// the x86 rows of the CPU table.
const BREAKPOINT_BYTE: u8 = isa::X86_64.breakpoint[0];
// This backend reads, patches and restores a single byte.
const _: () = assert!(isa::X86_64.breakpoint.len() == 1);
const TRAP_FLAG: u64 = isa::X86_64.single_step.mask();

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

/// A `CONTEXT` on the 16-byte boundary `GetThreadContext` and `SetThreadContext`
/// require on x86-64. The `windows` crate declares the type `repr(C)` only,
/// which is 8, so a bare local makes those calls fail with `ERROR_NOACCESS`
/// whenever the compiler puts it on the wrong slot.
#[repr(C, align(16))]
struct AlignedContext(CONTEXT);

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
            // SAFETY: `self.process` is the open handle `write_memory` (the only creator of a
            // `ProtectGuard`, in `breakpoint.rs`) passed in, and the guard is dropped inside that
            // call, before anything can close the handle. `address` and `size` describe debuggee
            // memory that is never dereferenced here; `old_protect` is the protection
            // VirtualProtectEx reported for that range; `_unused` is a live out-parameter.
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
    pub(crate) decoder: Option<Box<dyn fission_dynamic::decode::InstructionDecoder>>,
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
        let decoder = fission_dynamic::decode::create_decoder("x86-64").ok();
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
    tx: Sender<fission_dynamic::debug::types::DebugEvent>,
    stop_rx: Receiver<()>,
) {
    thread::spawn(move || {
        let process_handle =
            // SAFETY: OpenProcess takes no pointers. The handle belongs to this thread's closure
            // and is closed after the loop, the only way out of it.
            unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid).ok() };
        let mut debug_event = DEBUG_EVENT::default();
        loop {
            if stop_rx.try_recv().is_ok() {
                break;
            }

            // SAFETY: `debug_event` is a live, zero-initialised `DEBUG_EVENT` local to this thread,
            // overwritten by each successful wait and read only after one.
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
                    // SAFETY: the event was just filled by WaitForDebugEvent, `dwDebugEventCode`
                    // selected this arm, and every field of the `u` variants is plain integer or
                    // pointer data, so reading `u.Exception` yields a valid value. Only the
                    // `debug_event.u` read needs `unsafe`; the rest of this arm is safe code inside
                    // the same block.
                    EXCEPTION_DEBUG_EVENT => unsafe {
                        let info = debug_event.u.Exception;
                        let record = info.ExceptionRecord;
                        let is_first = info.dwFirstChance != 0;
                        let address = record.ExceptionAddress as u64;
                        let code_raw: u32 = record.ExceptionCode.0 as u32;
                        if is_breakpoint_exception(code_raw) {
                            Some(fission_dynamic::debug::types::DebugEvent::BreakpointHit {
                                address,
                                thread_id,
                            })
                        } else if is_single_step_exception(code_raw) {
                            Some(fission_dynamic::debug::types::DebugEvent::SingleStep {
                                thread_id,
                            })
                        } else {
                            continue_status = DBG_EXCEPTION_NOT_HANDLED;
                            Some(fission_dynamic::debug::types::DebugEvent::Exception {
                                code: code_raw,
                                address,
                                first_chance: Some(is_first),
                            })
                        }
                    },
                    CREATE_PROCESS_DEBUG_EVENT => {
                        Some(fission_dynamic::debug::types::DebugEvent::ProcessCreated {
                            pid: proc_id,
                            main_thread_id: thread_id,
                        })
                    }
                    EXIT_PROCESS_DEBUG_EVENT => {
                        // SAFETY: `dwDebugEventCode` selected this arm, which reads
                        // `u.ExitProcess`, a plain `u32` field of an event WaitForDebugEvent just
                        // filled.
                        let exit_code = unsafe { debug_event.u.ExitProcess.dwExitCode };
                        Some(fission_dynamic::debug::types::DebugEvent::ProcessExited { exit_code })
                    }
                    CREATE_THREAD_DEBUG_EVENT => {
                        Some(fission_dynamic::debug::types::DebugEvent::ThreadCreated { thread_id })
                    }
                    EXIT_THREAD_DEBUG_EVENT => {
                        // SAFETY: `dwDebugEventCode` selected this arm, which reads `u.ExitThread`,
                        // a plain `u32` field of an event WaitForDebugEvent just filled.
                        let _exit_code = unsafe { debug_event.u.ExitThread.dwExitCode };
                        Some(fission_dynamic::debug::types::DebugEvent::ThreadExited { thread_id })
                    }
                    LOAD_DLL_DEBUG_EVENT => {
                        // SAFETY: `dwDebugEventCode` selected this arm, which reads `u.LoadDll`
                        // (plain integer and pointer fields) of an event WaitForDebugEvent just
                        // filled; the copy is by value.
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
                        Some(fission_dynamic::debug::types::DebugEvent::DllLoaded {
                            base_address: info.lpBaseOfDll as u64,
                            name,
                        })
                    }
                    _ => None,
                };

                if let Some(evt) = evt_opt {
                    let _ = tx.send(evt);
                }

                // SAFETY: takes plain ids and a status, no pointers; `proc_id` and `thread_id` are
                // those of the event WaitForDebugEvent returned just above on this thread. A
                // failure is ignored.
                unsafe {
                    let _ = ContinueDebugEvent(proc_id, thread_id, continue_status);
                }
            } else {
                // no event, just wait a bit
                thread::sleep(Duration::from_millis(10));
            }
        }
        if let Some(handle) = process_handle {
            // SAFETY: `handle` came from the OpenProcess in this closure and is closed once here,
            // after the loop that used it.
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
            // SAFETY: takes a plain process id; `attached_pid` is set only after a successful
            // attach or launch and cleared on detach and on exit. The result is ignored because
            // this is `Drop`.
            unsafe {
                let _ = DebugActiveProcessStop(pid);
            }
        }
        if let Some(handle) = self.process_handle.take() {
            // SAFETY: `handle` was taken out of `self.process_handle`, so this is its only close
            // and the field no longer holds it.
            unsafe {
                let _ = CloseHandle(handle);
            }
        }
    }
}

// SAFETY: Windows HANDLE values are system-wide references (kernel objects) that are safe
// to pass between threads; the debugger is protected by an external Mutex in AppState.
unsafe impl Send for WindowsDebugger {}
