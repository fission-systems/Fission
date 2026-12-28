//! Process enumeration using Windows API.

use super::*;
use fission_dynamic::debug::types::ProcessInfo;

use windows::Win32::Foundation::{CloseHandle, HANDLE, MAX_PATH};
use windows::Win32::System::ProcessStatus::{EnumProcesses, GetModuleBaseNameW};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_READ, QueryFullProcessImageNameW,
};

/// Enumerate all running processes
pub fn enumerate_processes() -> Vec<ProcessInfo> {
    let mut processes = Vec::new();

    // SAFETY: `buf` is a live `Vec<u32>` of `capacity` entries and `cb` is its size in bytes, as
    // EnumProcesses requires; `bytes_returned` is a live local. Each `handle` is opened by
    // OpenProcess in this block and closed once, after the two helpers that use it; the only
    // `continue` taken before that happens when no handle was opened.
    unsafe {
        // Dynamically grow the PID buffer until EnumProcesses has room for all PIDs.
        // The API fills the buffer and sets bytes_returned; if bytes_returned >= cb
        // the buffer may have been truncated — double the capacity and retry.
        let mut capacity = 512usize;
        let mut bytes_returned: u32 = 0;
        let pids: Vec<u32> = loop {
            let mut buf = vec![0u32; capacity];
            let cb = (capacity * std::mem::size_of::<u32>()) as u32;
            if EnumProcesses(buf.as_mut_ptr(), cb, &mut bytes_returned).is_err() {
                return processes;
            }
            if bytes_returned >= cb {
                capacity = capacity.saturating_mul(2);
                continue;
            }
            break buf;
        };

        let num_processes = bytes_returned as usize / std::mem::size_of::<u32>();

        for &pid in pids.iter().take(num_processes) {
            if pid == 0 {
                continue;
            }

            // Try to open process with query info rights
            let handle = match OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
            {
                Ok(h) => h,
                Err(_) => {
                    // Try with limited info
                    match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                        Ok(h) => h,
                        Err(_) => continue,
                    }
                }
            };

            // Get process name
            let name = get_process_name(handle).unwrap_or_else(|| format!("<PID {}>", pid));

            // Get executable path
            let exe_path = get_process_exe_path(handle);

            let _ = CloseHandle(handle);

            processes.push(ProcessInfo {
                pid,
                name,
                exe_path,
            });
        }
    }

    // Sort by name
    processes.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));

    processes
}

/// Get process name from handle
fn get_process_name(handle: HANDLE) -> Option<String> {
    let mut name_buf = [0u16; MAX_PATH as usize];

    // SAFETY: `name_buf` is a live `[u16; MAX_PATH]`, and the slice passed bounds what
    // GetModuleBaseNameW may write. `handle` is owned by the caller and open for the call.
    unsafe {
        let len = GetModuleBaseNameW(handle, None, &mut name_buf);

        if len == 0 {
            return None;
        }

        Some(String::from_utf16_lossy(&name_buf[..len as usize]))
    }
}

/// The full path of the process's image, from a handle to it.
pub(super) fn process_image_path(handle: HANDLE) -> Option<String> {
    get_process_exe_path(handle)
}

/// Get the full executable path from handle
fn get_process_exe_path(handle: HANDLE) -> Option<String> {
    let mut path_buf = [0u16; MAX_PATH as usize * 2];
    let mut size = path_buf.len() as u32;

    // SAFETY: `path_buf` is live and `size` starts as its length in `u16`s;
    // QueryFullProcessImageNameW writes at most that many and sets `size` to the count written.
    // `path_buf[..size]` is read only when the call succeeded. `handle` is owned by the caller and
    // open for the call.
    unsafe {
        if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            windows::core::PWSTR(path_buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok()
            && size > 0
        {
            Some(String::from_utf16_lossy(&path_buf[..size as usize]))
        } else {
            None
        }
    }
}

use super::WindowsDebugger;
use fission_core::{FissionError, Result as FissionResult};

impl WindowsDebugger {
    pub(super) fn attach(&mut self, pid: u32) -> FissionResult<()> {
        if self.is_attached() {
            return Err(FissionError::debug(
                "Detach from the current process before attaching another one",
            ));
        }
        self.state.status = DebugStatus::Attaching;
        // Per-process: the break-in of this attach is its system breakpoint,
        // and an attach raises no WOW64 loader breakpoint.
        self.state.system_breakpoint_consumed = false;
        self.wow64_loader_breakpoint_pending = false;

        // SAFETY: takes a plain process id and no pointers. A failure is reported and the state is
        // reset to `Detached`.
        if let Err(error) = unsafe { DebugActiveProcess(pid) } {
            self.state.status = DebugStatus::Detached;
            return Err(FissionError::debug(format!(
                "Failed to attach to process {}: {:?}",
                pid, error
            )));
        }

        self.state.attached_pid = Some(pid);
        self.state.status = DebugStatus::Running;
        self.state.last_event = Some(format!("Attached to PID {}", pid));

        // Open process handle immediately
        if let Err(error) = self.ensure_process_handle() {
            // SAFETY: takes a plain process id; it undoes the DebugActiveProcess that succeeded
            // above.
            unsafe {
                let _ = DebugActiveProcessStop(pid);
            }
            self.state.attached_pid = None;
            self.state.status = DebugStatus::Detached;
            self.state.last_event = Some("Attach failed while opening process handle".to_string());
            return Err(error);
        }

        // Detect WOW64 (32-bit process on 64-bit Windows)
        if let Some(h) = self.process_handle {
            let mut process_machine = IMAGE_FILE_MACHINE(0);
            let mut native_machine = IMAGE_FILE_MACHINE(0);
            // SAFETY: `h` is the open handle `ensure_process_handle` just stored in
            // `self.process_handle`; both out-parameters are live locals.
            if unsafe { IsWow64Process2(h, &mut process_machine, Some(&mut native_machine)) }
                .is_ok()
            {
                self.is_wow64 = Some(process_machine == IMAGE_FILE_MACHINE_I386);
            } else {
                self.is_wow64 = Some(false);
            }
        }

        // Auto-start TTD recording if a timeline is already attached
        self.start_ttd_recording();

        Ok(())
    }

    /// Leave no breakpoint instruction behind in a process we let go of: it
    /// would die on the first one it reached, with no debugger to take the
    /// exception.
    pub(super) fn restore_armed_software_breakpoints(&mut self) -> FissionResult<()> {
        let armed: Vec<(u64, u8)> = self
            .state
            .breakpoints
            .values()
            .filter(|bp| {
                bp.enabled && bp.kind == fission_dynamic::debug::types::BreakpointKind::Software
            })
            .map(|bp| (bp.address, bp.original_byte))
            .collect();
        let mut first_err = None;
        for (address, original_byte) in armed {
            if let Err(err) = self.write_memory(address, &[original_byte]) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            } else if let Some(bp) = self.state.breakpoints.get_mut(&address) {
                bp.enabled = false;
            }
        }
        self.step_off = None;
        self.queued_step_offs.clear();
        self.release_threads_held_for_step_off();
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn detach(&mut self) -> FissionResult<()> {
        let pid = self
            .state
            .attached_pid
            .ok_or_else(|| FissionError::debug("Not attached to any process"))?;

        self.restore_armed_software_breakpoints()?;
        self.state.breakpoints.clear();

        if self.pending_continue_status.is_some() {
            self.continue_pending_debug_event()?;
        }

        // SAFETY: takes a plain process id; `pid` came from `attached_pid`, which is set only after
        // DebugActiveProcess succeeded.
        unsafe {
            DebugActiveProcessStop(pid).map_err(|e| {
                FissionError::debug(format!("Failed to detach from process {}: {:?}", pid, e))
            })?;
        }

        if let Some(h) = self.process_handle.take() {
            // SAFETY: `h` was taken out of `self.process_handle`, so this is the only close and the
            // field no longer holds it.
            unsafe {
                let _ = CloseHandle(h);
            }
        }

        self.state.attached_pid = None;
        self.state.main_thread_id = None;
        self.state.last_thread_id = None;
        self.state.current_thread_id = None;
        self.last_stop = None;
        self.state.status = DebugStatus::Detached;
        self.state.last_event = Some("Detached".to_string());
        self.is_wow64 = None;

        // Stop TTD recording if active
        self.stop_ttd_recording();

        Ok(())
    }

    pub(super) fn is_attached(&self) -> bool {
        self.state.attached_pid.is_some()
    }

    pub(super) fn attached_pid(&self) -> Option<u32> {
        self.state.attached_pid
    }

    pub(super) fn launch(&mut self, path: &str, args: &[String]) -> FissionResult<u32> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;

        if self.is_attached() {
            return Err(FissionError::debug(
                "Detach from the current process before launching another one",
            ));
        }

        let wide_path: Vec<u16> = OsStr::new(path).encode_wide().chain(Some(0)).collect();
        // argv[0] is quoted so a path with a space stays one argument; the
        // rest are passed as the caller wrote them.
        let mut cmd_line = if path.contains(char::is_whitespace) {
            format!("\"{path}\"")
        } else {
            path.to_string()
        };
        for a in args {
            cmd_line.push(' ');
            cmd_line.push_str(a);
        }
        let mut wide_cmd: Vec<u16> = OsStr::new(&cmd_line).encode_wide().chain(Some(0)).collect();

        // SAFETY: `STARTUPINFOW` is a plain C struct for which all-zero (null pointers, zero flags)
        // is valid; `cb` is set on the next line, as CreateProcessW requires.
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        // SAFETY: `PROCESS_INFORMATION` is a plain C out-struct; all-zero is valid.
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        let creation_flags = windows::Win32::System::Threading::DEBUG_PROCESS
            | windows::Win32::System::Threading::DEBUG_ONLY_THIS_PROCESS;

        // SAFETY: `wide_path` and `wide_cmd` are NUL-terminated (`chain(Some(0))`) and outlive the
        // call; `wide_cmd` is a mutable buffer we own because CreateProcessW may write to the
        // command line. `si` and `pi` are live locals, `si.cb` is set, and no handle is inherited
        // (`false`).
        unsafe {
            CreateProcessW(
                windows::core::PCWSTR(wide_path.as_ptr()),
                Some(PWSTR(wide_cmd.as_mut_ptr())),
                None,
                None,
                false,
                creation_flags,
                None,
                windows::core::PCWSTR::null(),
                &si,
                &mut pi,
            )
            .map_err(|e| FissionError::debug(format!("CreateProcessW failed: {:?}", e)))?;
        }

        let pid = pi.dwProcessId;
        if let Some(old_handle) = self.process_handle.replace(pi.hProcess) {
            // SAFETY: `old_handle` was the previous `self.process_handle`, just replaced, so it is
            // closed once and no longer stored.
            unsafe {
                let _ = CloseHandle(old_handle);
            }
        }
        // SAFETY: `pi.hThread` was returned by the successful CreateProcessW and is owned here; it
        // is closed once and not used again in this function.
        unsafe {
            let _ = CloseHandle(pi.hThread);
        }
        self.state.attached_pid = Some(pid);
        self.state.status = DebugStatus::Running;
        self.state.last_event = Some(format!("Launched PID {} ({})", pid, path));
        // Per-process: this launch's first breakpoint is its system one.
        self.state.system_breakpoint_consumed = false;

        // Open process handle immediately
        let _ = self.ensure_process_handle();

        // Detect WOW64
        if let Some(h) = self.process_handle {
            let mut process_machine = IMAGE_FILE_MACHINE(0);
            let mut native_machine = IMAGE_FILE_MACHINE(0);
            // SAFETY: `h` is the open handle `ensure_process_handle` stored in
            // `self.process_handle`; both out-parameters are live locals.
            if unsafe { IsWow64Process2(h, &mut process_machine, Some(&mut native_machine)) }
                .is_ok()
            {
                self.is_wow64 = Some(process_machine == IMAGE_FILE_MACHINE_I386);
            } else {
                self.is_wow64 = Some(false);
            }
        }
        // A launched 32-bit process stops at the 64-bit loader breakpoint and
        // then raises one more in its 32-bit ntdll; see `process_debug_event`.
        self.wow64_loader_breakpoint_pending = self.is_wow64 == Some(true);

        // Auto-start TTD recording if a timeline is already attached
        self.start_ttd_recording();

        Ok(pid)
    }
    pub(super) fn pause(&mut self) -> FissionResult<()> {
        let h = self
            .process_handle
            .ok_or_else(|| FissionError::debug("Not attached to any process"))?;
        // SAFETY: `h` is the open handle held in `self.process_handle` (opened by
        // `ensure_process_handle`; it is closed only where the field is taken out or replaced:
        // `detach`, `launch`, `forget_exited_process` and `Drop`). The call takes no pointers.
        unsafe {
            DebugBreakProcess(h)
                .map_err(|e| FissionError::debug(format!("DebugBreakProcess failed: {:?}", e)))?;
        }
        self.state.last_event = Some("Break requested".to_string());
        Ok(())
    }
    pub(super) fn terminate(&mut self) -> FissionResult<()> {
        let h = self
            .process_handle
            .ok_or_else(|| FissionError::debug("Not attached to any process"))?;
        // SAFETY: `h` is the open handle held in `self.process_handle` (opened by
        // `ensure_process_handle`; it is closed only where the field is taken out or replaced:
        // `detach`, `launch`, `forget_exited_process` and `Drop`). The call takes no pointers.
        unsafe {
            TerminateProcess(h, 1)
                .map_err(|e| FissionError::debug(format!("TerminateProcess failed: {:?}", e)))?;
        }
        self.state.status = DebugStatus::Terminated;
        self.state.last_event = Some("Process terminated".to_string());
        Ok(())
    }
}
