use super::console_io::{
    STRING_BYTES_MAX, handle_console_screen_buffer_info, handle_create_file_a,
    handle_create_file_w, handle_get_console_mode, handle_get_startup_info_a,
    handle_get_startup_info_w, handle_get_std_handle, handle_multi_byte_to_wide_char,
    handle_read_console_a, handle_read_console_w, handle_wide_char_to_multi_byte,
    handle_write_console_a, handle_write_console_w, handle_write_file, is_console_or_stdout_handle,
    read_string, read_string_bytes, read_wide_string,
};
use super::memory_and_crt::{
    crt_globals, handle_getmainargs, handle_heap_alloc, handle_heap_free, handle_heap_realloc,
    handle_initterm, handle_longjmp, handle_memcmp, handle_memset, handle_rtl_move_memory,
    handle_rtl_zero_memory, handle_setjmp, handle_system_time_to_file_time, handle_virtual_alloc,
    handle_virtual_protect, handle_virtual_query, heap_alloc_mapped, segment_base,
};
use super::modules::{
    SYSTEM_DIRECTORY, WINDOWS_DIRECTORY, guest_block, handle_current_directory_a,
    handle_current_directory_w, handle_directory_a, handle_directory_w, handle_duplicate_handle,
    handle_get_command_line_a, handle_get_command_line_w, handle_get_module_file_name_a,
    handle_get_module_file_name_w, handle_get_module_handle_a, handle_get_module_handle_ex,
    handle_get_module_handle_w, handle_get_proc_address, handle_get_system_info,
    handle_get_version_ex, handle_load_library_a, handle_load_library_w,
    handle_nt_query_system_information, handle_set_current_directory,
};
use super::seh::{
    SEH_RETURN_STUB, STATUS_PRIVILEGED_INSTRUCTION, handle_seh_return, raise_x86_32_seh,
};
use super::strings::{
    handle_case, handle_ctype, handle_lstrcat_a, handle_lstrcpy_a, handle_lstrlen_a, handle_strchr,
    handle_strcmp, handle_stricmp, handle_strncpy, handle_strpbrk, handle_strrchr, handle_strspn,
    handle_strstr, handle_wcscmp, handle_wcslen, handle_wcsrchr,
};
use super::{
    CREATE_EVENT_INITIAL_SET, CREATE_EVENT_MANUAL_RESET, CREATE_SUSPENDED, FIXED_EPOCH_SECONDS,
    FIXED_FILETIME_BASE, THREAD_RETURN_STUB, UnmodelledStdcall, WindowsEnv, advance_clock,
    uptime_ms,
};
use crate::core::Emulator;
use crate::os::env::HleResult;
use crate::os::windows::files;
use crate::os::windows::legacy_api;
use crate::os::windows::threads::StartConvention;
use anyhow::Result;

impl WindowsEnv {
    pub(super) fn dispatch_hle_inner(
        &self,
        emu: &mut Emulator,
        func_name: &str,
    ) -> Result<HleResult> {
        tracing::info!("HLE Intercept: {}", func_name);
        emu.metrics.note_userop(&format!("win32:{func_name}"));
        let globals = *self.crt_globals.lock().unwrap_or_else(|e| e.into_inner());
        match func_name {
            "LoadLibraryA" | "LoadLibraryExA" => handle_load_library_a(emu, self)?,
            "LoadLibraryW" | "LoadLibraryExW" => handle_load_library_w(emu, self)?,
            "GetProcAddress" => handle_get_proc_address(emu, self)?,
            "FreeLibrary" => {
                emu.write_return_val(1)?;
            }
            "VirtualAlloc" | "VirtualAllocEx" => handle_virtual_alloc(emu)?,
            "VirtualFree" | "VirtualFreeEx" => {
                let addr = emu.read_arg(0).unwrap_or(0);
                let size = emu.read_arg(1).unwrap_or(0);
                let free_type = emu.read_arg(2).unwrap_or(0);
                let free_size = if (free_type & 0x8000) != 0 {
                    // MEM_RELEASE (0x8000): dwSize must be 0 per MSDN.
                    // Release the entire region starting at or containing addr.
                    if size > 0 {
                        size
                    } else if let Some(m) = emu
                        .state
                        .page_map
                        .mappings()
                        .iter()
                        .find(|m| m.contains(addr) || m.start == (addr & !0xFFFu64))
                    {
                        m.end.saturating_sub(addr & !0xFFFu64)
                    } else {
                        0x1000
                    }
                } else {
                    size
                };
                if free_size > 0 {
                    emu.block_cache.invalidate_range(addr, free_size);
                    emu.state.page_map.unmap_region(addr, free_size);
                }
                emu.win_last_error = 0;
                emu.write_return_val(1)?;
            }
            "VirtualProtect" => handle_virtual_protect(emu)?,
            "VirtualQuery" => handle_virtual_query(emu)?,

            // Heap
            "GetProcessHeap" => {
                let heap = self.sync_heap_base(emu);
                emu.write_return_val(heap)?;
            }
            "HeapCreate" => {
                let heap = self.sync_heap_base(emu);
                emu.write_return_val(heap)?;
            }
            "HeapAlloc" | "RtlAllocateHeap" => handle_heap_alloc(emu, self)?,
            "HeapFree" | "RtlFreeHeap" => handle_heap_free(emu, self)?,
            "HeapReAlloc" => handle_heap_realloc(emu, self)?,
            "HeapSize" => {
                let _h = emu.read_arg(0)?;
                let _f = emu.read_arg(1)?;
                let _p = emu.read_arg(2)?;
                emu.write_return_val(0x1000)?;
            }
            "HeapSetInformation" => {
                let _h = emu.read_arg(0)?;
                let _info_class = emu.read_arg(1)?;
                let _info = emu.read_arg(2)?;
                let _info_len = emu.read_arg(3)?;
                emu.write_return_val(1)?;
            }

            // Console / stdio / CRT bootstrap
            "GetStdHandle" => handle_get_std_handle(emu)?,
            "GetConsoleMode" => handle_get_console_mode(emu)?,
            "SetConsoleMode" => {
                emu.write_return_val(1)?;
            }
            "WriteConsoleA" => handle_write_console_a(emu)?,
            "WriteFile" => match files::file_argument(emu)? {
                Some(fd) => files::write_file(emu, fd)?,
                None => handle_write_file(emu)?,
            },
            "WriteConsoleW" => handle_write_console_w(emu)?,
            "ReadConsoleA" => handle_read_console_a(emu)?,
            "ReadFile" => {
                let handle = emu.read_arg(0)?;
                match files::descriptor_for_handle(emu, handle) {
                    Some(fd) => files::read_file(emu, fd)?,
                    None if is_console_or_stdout_handle(handle) => handle_read_console_a(emu)?,
                    None => files::bad_handle(emu)?,
                }
            }
            "ReadConsoleW" => handle_read_console_w(emu)?,
            "AllocConsole" | "AttachConsole" | "FreeConsole" => {
                emu.write_return_val(1)?;
            }
            "FlushFileBuffers" | "SetEndOfFile" => {
                emu.write_return_val(1)?;
            }
            "CreateFileA" => handle_create_file_a(emu)?,
            "CreateFileW" => handle_create_file_w(emu)?,
            "GetFileSize" => match files::file_argument(emu)? {
                Some(fd) => files::get_file_size(emu, fd)?,
                None => emu.write_return_val(0)?,
            },
            "GetFileSizeEx" => match files::file_argument(emu)? {
                Some(fd) => files::get_file_size_ex(emu, fd)?,
                None => emu.write_return_val(0)?,
            },
            "SetFilePointer" => match files::file_argument(emu)? {
                Some(fd) => files::set_file_pointer(emu, fd)?,
                None => files::set_file_pointer_bad_handle(emu, false)?,
            },
            "SetFilePointerEx" => match files::file_argument(emu)? {
                Some(fd) => files::set_file_pointer_ex(emu, fd)?,
                None => files::set_file_pointer_bad_handle(emu, true)?,
            },
            "GetStartupInfoA" => handle_get_startup_info_a(emu)?,
            "GetStartupInfoW" => handle_get_startup_info_w(emu)?,
            "GetACP" | "GetOEMCP" => {
                emu.write_return_val(65001)?;
            } // UTF-8
            "IsProcessorFeaturePresent" => {
                emu.write_return_val(0)?;
            }
            // Zero means the call failed, and a caller is entitled to stop
            // there: the Go runtime does, with "Unable to determine system
            // directory", before it reaches `main`.
            "GetSystemDirectoryA" => handle_directory_a(emu, SYSTEM_DIRECTORY)?,
            "GetSystemDirectoryW" => handle_directory_w(emu, SYSTEM_DIRECTORY)?,
            "GetWindowsDirectoryA" => handle_directory_a(emu, WINDOWS_DIRECTORY)?,
            "GetWindowsDirectoryW" => handle_directory_w(emu, WINDOWS_DIRECTORY)?,
            "GetCurrentDirectoryA" | "GetCurrentDirectoryW" => {
                let dir = self
                    .current_dir
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if func_name == "GetCurrentDirectoryW" {
                    handle_current_directory_w(emu, &String::from_utf8_lossy(&dir))?;
                } else {
                    handle_current_directory_a(emu, &dir)?;
                }
            }
            "SetCurrentDirectoryA" => handle_set_current_directory(emu, self, false)?,
            "SetCurrentDirectoryW" => handle_set_current_directory(emu, self, true)?,
            "FlsAlloc" => {
                emu.write_return_val(1)?;
            }
            "FlsGetValue" => {
                emu.write_return_val(0)?;
            }
            "FlsSetValue" | "FlsFree" => {
                emu.write_return_val(1)?;
            }
            // Thread / Sync / process identity
            "CreateThread" | "_beginthreadex" => {
                // (attributes, stack size, start, parameter, flags, &id)
                let stack_size = emu.read_arg(1)?;
                let start = emu.read_arg(2)?;
                let parameter = emu.read_arg(3)?;
                let flags = emu.read_arg(4)?;
                let id_out = emu.read_arg(5)?;
                let handle = self.spawn_thread(
                    emu,
                    start,
                    parameter,
                    stack_size,
                    flags & CREATE_SUSPENDED != 0,
                    StartConvention::Stdcall,
                )?;
                if let Some((handle, tid)) = handle {
                    if id_out != 0 {
                        emu.hle_write(id_out, &(tid as u32).to_le_bytes())?;
                    }
                    emu.write_return_val(handle)?;
                } else {
                    emu.write_return_val(0)?;
                }
            }
            "_beginthread" => {
                // (start, stack size, argument) -> handle, or -1
                let start = emu.read_arg(0)?;
                let stack_size = emu.read_arg(1)?;
                let parameter = emu.read_arg(2)?;
                let handle = self.spawn_thread(
                    emu,
                    start,
                    parameter,
                    stack_size,
                    false,
                    StartConvention::Cdecl,
                )?;
                emu.write_return_val(handle.map_or(u64::MAX, |(h, _)| h))?;
            }
            "ExitThread" | "_endthreadex" => {
                let code = emu.read_arg(0).unwrap_or(0) as u32;
                return self.lock_threads().exit_current(emu, code);
            }
            "_endthread" => return self.lock_threads().exit_current(emu, 0),
            SEH_RETURN_STUB => return handle_seh_return(emu, self),
            THREAD_RETURN_STUB => {
                // A start routine returned: its value is the exit code.
                let code = emu.read_register_u64(emu.arch.cc.return_reg())? as u32;
                return self.lock_threads().exit_current(emu, code);
            }
            "ResumeThread" => {
                let handle = emu.read_arg(0)?;
                let previous = self.lock_threads().resume_thread(handle);
                emu.write_return_val(previous)?;
            }
            "SuspendThread" => {
                // A thread here runs only when the running one gives way, so
                // another thread is never mid-instruction to be suspended,
                // and its context is not exposed to `GetThreadContext`.
                // -1 is the documented failure; the Go runtime treats it as
                // "the thread has gone" and drops the preemption request.
                emu.write_return_val(crate::os::windows::threads::WAIT_FAILED)?;
            }
            "GetExitCodeThread" => {
                let handle = emu.read_arg(0)?;
                let out = emu.read_arg(1)?;
                match self.lock_threads().exit_code(handle) {
                    Some(code) => {
                        if out != 0 {
                            emu.hle_write(out, &(code as u32).to_le_bytes())?;
                        }
                        emu.write_return_val(1)?;
                    }
                    None => emu.write_return_val(0)?,
                }
            }
            // Events: (attributes, manual reset, initial state, name) and the
            // Ex form (attributes, name, flags, access).
            "CreateEventA" | "CreateEventW" => {
                let manual = emu.read_arg(1)? & 0xFFFF_FFFF != 0;
                let initial = emu.read_arg(2)? & 0xFFFF_FFFF != 0;
                let handle = self.lock_threads().create_event(emu, manual, initial);
                emu.write_return_val(handle)?;
            }
            "CreateEventExA" | "CreateEventExW" => {
                let flags = emu.read_arg(2)?;
                let handle = self.lock_threads().create_event(
                    emu,
                    flags & CREATE_EVENT_MANUAL_RESET != 0,
                    flags & CREATE_EVENT_INITIAL_SET != 0,
                );
                emu.write_return_val(handle)?;
            }
            "SetEvent" => {
                let handle = emu.read_arg(0)?;
                let ok = self.lock_threads().set_event(emu, handle);
                emu.write_return_val(u64::from(ok))?;
            }
            "ResetEvent" => {
                let handle = emu.read_arg(0)?;
                let ok = self.lock_threads().reset_event(handle);
                emu.write_return_val(u64::from(ok))?;
            }
            "WaitForMultipleObjects" | "WaitForMultipleObjectsEx" => {
                // (count, handles, wait all, milliseconds)
                let count = emu.read_arg(0)? & 0xFFFF_FFFF;
                let array = emu.read_arg(1)?;
                let all = emu.read_arg(2)? & 0xFFFF_FFFF != 0;
                let timeout = emu.read_arg(3)? & 0xFFFF_FFFF;
                if count == 0 || count > 64 || array == 0 {
                    emu.write_return_val(crate::os::windows::threads::WAIT_FAILED)?;
                } else {
                    let mut handles = Vec::with_capacity(count as usize);
                    for index in 0..count {
                        let at = array + index * u64::from(emu.arch.pointer_size);
                        handles.push(crate::os::windows::threads::read_pointer(emu, at)?);
                    }
                    return self
                        .lock_threads()
                        .wait(emu, func_name, handles, all, timeout);
                }
            }
            "SwitchToThread" => return self.lock_threads().yield_now(emu, func_name),
            // A condition variable is a pointer-sized word the caller owns.
            // Nothing here schedules, so initialising it to zero and waking
            // nobody is the whole of it -- and a program that waits on one
            // would deadlock against a stub that pretended to block.
            "InitializeConditionVariable" => {
                let pointer = emu.read_arg(0).unwrap_or(0);
                if pointer != 0 {
                    // Pointer-sized: 8 bytes here was 4 too many on a
                    // 32-bit guest.
                    let width = usize::from(emu.arch.pointer_size).min(8);
                    let _ = emu.hle_write(pointer, &0u64.to_le_bytes()[..width]);
                }
                emu.write_return_val(0)?;
            }
            "WakeConditionVariable" | "WakeAllConditionVariable" => {
                emu.write_return_val(0)?;
            }
            "SetConsoleCtrlHandler" => {
                // Installed and never called: there is no Ctrl-C here.
                emu.write_return_val(1)?;
            }
            "GetSystemInfo" | "GetNativeSystemInfo" => handle_get_system_info(emu)?,
            "SystemTimeToFileTime" => handle_system_time_to_file_time(emu)?,
            "GetConsoleScreenBufferInfo" => handle_console_screen_buffer_info(emu)?,
            "SetConsoleTextAttribute" | "SetConsoleCP" | "SetConsoleOutputCP" => {
                emu.write_return_val(1)?;
            }
            // A fixed instant, because a replay has to read the same one. A
            // program that prints a timestamp prints this one; a program that
            // measures an interval gets zero, which is what a machine this
            // fast would report anyway.
            "time" | "_time64" | "_time32" => {
                // `_time32` stores a 4-byte `__time32_t` and `_time64` an
                // 8-byte one; `time` is the CRT's `time_t`, which is 32-bit
                // in a 32-bit msvcrt and 64-bit in a 64-bit one. All three
                // stored 8 bytes, over whatever followed a 4-byte one.
                let width = match func_name {
                    "_time32" => 4,
                    "_time64" => 8,
                    _ => usize::from(emu.arch.pointer_size).min(8),
                };
                let pointer = emu.read_arg(0).unwrap_or(0);
                if pointer != 0 {
                    let _ = emu.hle_write(pointer, &FIXED_EPOCH_SECONDS.to_le_bytes()[..width]);
                }
                emu.write_return_val(FIXED_EPOCH_SECONDS)?;
            }
            // Installed and never delivered: nothing here raises a signal.
            // Reporting the previous handler as SIG_DFL is what a first
            // installation sees.
            "signal" | "raise" => {
                emu.write_return_val(0)?;
            }
            // `setjmp` records where it was called from and returns zero;
            // `longjmp` returns there a second time with a non-zero value.
            //
            // This used to answer zero and save nothing, under a comment
            // saying a program that took the `longjmp` path "stops being
            // followed". It did not stop: `longjmp` fell through to the
            // generic miss, returned zero and carried on. Both script engines
            // in the corpus report every error that way -- duktape aborted on
            // a ReferenceError, Lua spun for two hundred million instructions
            // after its first.
            "__intrinsic_setjmpex" | "__intrinsic_setjmp" | "_setjmpex" | "_setjmp" | "setjmp" => {
                handle_setjmp(emu)?
            }
            "longjmp" | "_longjmp" => return handle_longjmp(emu),
            "WaitForSingleObject" | "WaitForSingleObjectEx" => {
                let handle = emu.read_arg(0)?;
                let timeout = emu.read_arg(1)? & 0xFFFF_FFFF;
                return self
                    .lock_threads()
                    .wait(emu, func_name, vec![handle], false, timeout);
            }
            "CloseHandle" => match files::file_argument(emu)? {
                Some(fd) => files::close_file(emu, fd)?,
                None => emu.write_return_val(1)?,
            },
            "GetCurrentProcess" => {
                emu.write_return_val(!0u64)?;
            } // pseudo -1
            "DuplicateHandle" => {
                let current_thread = self.lock_threads().current_handle(emu);
                handle_duplicate_handle(emu, current_thread)?
            }
            "NtGetContextThread" | "GetThreadContext" => {
                let handle = emu.read_arg(0)?;
                let context = emu.read_arg(1)?;
                let current = self.lock_threads().current_handle(emu);
                let pseudo = crate::os::windows::thread_context::is_current_thread_pseudo_handle(
                    handle,
                    emu.arch.pointer_size,
                );
                let status = if pseudo || handle == current {
                    crate::os::windows::thread_context::get_context(emu, context)?
                } else {
                    // Another thread's registers are not kept in a form this
                    // can answer from.
                    emu.metrics.note_hle_miss(func_name);
                    crate::os::windows::thread_context::STATUS_NOT_IMPLEMENTED
                };
                if func_name == "NtGetContextThread" {
                    emu.write_return_val(u64::from(status))?;
                } else {
                    if status != 0 {
                        emu.win_last_error =
                            crate::os::windows::thread_context::last_error_for(status);
                    }
                    emu.write_return_val(u64::from(status == 0))?;
                }
            }
            "GetCurrentProcessId" => {
                emu.write_return_val(1000)?;
            }
            "NtQueryInformationProcess" => {
                crate::os::windows::nt_info::handle_query_information_process(emu, 1000)?
            }
            "NtQuerySystemInformation" => handle_nt_query_system_information(emu)?,
            "GetCurrentThread" => {
                // The pseudo-handle is -2; -1 is the process's.
                emu.write_return_val(!1u64)?;
            }
            "GetCurrentThreadId" => {
                let tid = self.lock_threads().current_tid();
                emu.write_return_val(tid)?;
            }
            // TLS lives in each thread's TEB, where programs also read it
            // directly through the segment register.
            "TlsAlloc" => {
                let index = self.lock_threads().tls_alloc(emu)?;
                if index == crate::os::windows::threads::TLS_OUT_OF_INDEXES {
                    emu.win_last_error = 8; // ERROR_NOT_ENOUGH_MEMORY
                }
                emu.write_return_val(index)?;
            }
            "TlsFree" => {
                let index = emu.read_arg(0)? & 0xFFFF_FFFF;
                let ok = self.lock_threads().tls_free(index);
                if !ok {
                    emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
                }
                emu.write_return_val(u64::from(ok))?;
            }
            "TlsGetValue" => {
                let index = emu.read_arg(0)? & 0xFFFF_FFFF;
                let slot = self.lock_threads().tls_slot(emu, index);
                match slot {
                    Some(slot) => {
                        let value = crate::os::windows::threads::read_pointer(emu, slot)?;
                        emu.win_last_error = 0; // ERROR_SUCCESS
                        emu.write_return_val(value)?;
                    }
                    None => {
                        emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
                        emu.write_return_val(0)?;
                    }
                }
            }
            "TlsSetValue" => {
                let index = emu.read_arg(0)? & 0xFFFF_FFFF;
                let value = emu.read_arg(1)?;
                let slot = self.lock_threads().tls_slot(emu, index);
                match slot {
                    Some(slot) => {
                        crate::os::windows::threads::write_pointer(emu, slot, value)?;
                        emu.write_return_val(1)?;
                    }
                    None => {
                        emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
                        emu.write_return_val(0)?;
                    }
                }
            }
            "InitializeCriticalSection"
            | "InitializeCriticalSectionEx"
            | "InitializeCriticalSectionAndSpinCount"
            | "EnterCriticalSection"
            | "LeaveCriticalSection"
            | "DeleteCriticalSection"
            | "InitializeSListHead" => {
                emu.write_return_val(1)?;
            }

            // Error state
            "GetLastError" => {
                emu.write_return_val(emu.win_last_error as u64)?;
            }
            "SetLastError" => {
                emu.win_last_error = emu.read_arg(0).unwrap_or(0) as u32;
                emu.write_return_val(0)?;
            }
            "SetUnhandledExceptionFilter" => {
                emu.write_return_val(0)?;
            }
            "IsDebuggerPresent" => {
                emu.write_return_val(0)?;
            }
            "IsBadReadPtr" | "IsBadWritePtr" => {
                let ptr = emu.read_arg(0).unwrap_or(0);
                let len = emu.read_arg(1).unwrap_or(0) as usize;
                let kind = if func_name == "IsBadWritePtr" {
                    crate::pcode::page_map::AccessKind::Write
                } else {
                    crate::pcode::page_map::AccessKind::Read
                };
                let bad = if len == 0 {
                    false
                } else if ptr == 0 {
                    true
                } else {
                    // Walks mappings, not bytes, so the length can be anything.
                    emu.state.page_map.check_range(ptr, len, kind).is_err()
                };
                emu.write_return_val(u64::from(bad))?;
            }
            "RegOpenKeyA" | "RegOpenKeyW" => {
                let phk = emu.read_arg(2).unwrap_or(0);
                if phk != 0 {
                    let zeros = if emu.arch.pointer_size >= 8 {
                        &0u64.to_le_bytes()[..8]
                    } else {
                        &0u32.to_le_bytes()[..4]
                    };
                    let _ = emu.hle_write(phk, zeros);
                }
                emu.write_return_val(2)?; // ERROR_FILE_NOT_FOUND
            }
            "RegOpenKeyExA" | "RegOpenKeyExW" => {
                let phk = emu.read_arg(4).unwrap_or(0);
                if phk != 0 {
                    let zeros = if emu.arch.pointer_size >= 8 {
                        &0u64.to_le_bytes()[..8]
                    } else {
                        &0u32.to_le_bytes()[..4]
                    };
                    let _ = emu.hle_write(phk, zeros);
                }
                emu.write_return_val(2)?; // ERROR_FILE_NOT_FOUND
            }
            "RegQueryValueExA" | "RegQueryValueExW" => {
                emu.write_return_val(2)?; // ERROR_FILE_NOT_FOUND
            }
            "RegCloseKey" => {
                emu.write_return_val(0)?; // ERROR_SUCCESS
            }
            "GetForegroundWindow" => {
                emu.write_return_val(0)?; // No foreground window in headless emulation
            }
            "GetWindowTextA" | "GetClassNameA" => {
                let buf = emu.read_arg(1).unwrap_or(0);
                let max = emu.read_arg(2).unwrap_or(0) as i32;
                if buf != 0 && max > 0 {
                    let _ = emu.hle_write(buf, &[0u8]);
                }
                emu.win_last_error = 1400; // ERROR_INVALID_WINDOW_HANDLE
                emu.write_return_val(0)?;
            }
            "GetWindowTextW" | "GetClassNameW" => {
                let buf = emu.read_arg(1).unwrap_or(0);
                let max = emu.read_arg(2).unwrap_or(0) as i32;
                if buf != 0 && max > 0 {
                    let _ = emu.hle_write(buf, &[0u8; 2]);
                }
                emu.win_last_error = 1400; // ERROR_INVALID_WINDOW_HANDLE
                emu.write_return_val(0)?;
            }
            "FindWindowA" | "FindWindowW" | "FindWindowExA" | "FindWindowExW" => {
                emu.win_last_error = 0;
                emu.write_return_val(0)?; // No matching window in headless emulation
            }
            "CharLowerBuffA" | "CharUpperBuffA" => {
                let ptr = emu.read_arg(0)?;
                let len = emu.read_arg(1)? as usize;
                let upper = func_name == "CharUpperBuffA";
                if ptr != 0 && len > 0 {
                    let cap = len.min(0x10_0000);
                    let mut buf = emu.state.read_space(emu.state.ram_space(), ptr, cap)?;
                    for b in &mut buf {
                        *b = if upper {
                            b.to_ascii_uppercase()
                        } else {
                            b.to_ascii_lowercase()
                        };
                    }
                    emu.hle_write(ptr, &buf)?;
                    emu.write_return_val(cap as u64)?;
                } else {
                    emu.write_return_val(0)?;
                }
            }
            "CharLowerA" | "CharUpperA" => {
                let arg = emu.read_arg(0)?;
                let upper = func_name == "CharUpperA";
                if arg < 0x1_0000 {
                    let c = arg as u8;
                    let out = if upper {
                        c.to_ascii_uppercase()
                    } else {
                        c.to_ascii_lowercase()
                    };
                    emu.write_return_val(u64::from(out))?;
                } else {
                    // In place: the guest's bytes, as many as it has.
                    let mut s = read_string_bytes(emu, arg, STRING_BYTES_MAX)?;
                    if upper {
                        s.make_ascii_uppercase();
                    } else {
                        s.make_ascii_lowercase();
                    }
                    emu.hle_write(arg, &s)?;
                    emu.write_return_val(arg)?;
                }
            }
            "CreateToolhelp32Snapshot" => {
                emu.win_last_error = 0;
                emu.write_return_val(u64::MAX)?; // INVALID_HANDLE_VALUE
            }
            "Process32First" | "Process32Next" | "Module32First" | "Module32Next" => {
                emu.win_last_error = 18; // ERROR_NO_MORE_FILES
                emu.write_return_val(0)?;
            }
            "GetVersion" => {
                // Windows 10.0 build 19045 packed as DWORD:
                // low byte = major (10), next = minor (0), high word = build (19045).
                emu.write_return_val(10 | (19045 << 16))?;
            }
            "GetVersionExA" => {
                handle_get_version_ex(emu, false)?;
            }
            "GetVersionExW" => {
                handle_get_version_ex(emu, true)?;
            }
            "RtlGetVersion" => {
                const STATUS_INVALID_PARAMETER: u64 = 0xC000_000D;
                let filled = handle_get_version_ex(emu, true)?;
                emu.write_return_val(if filled { 0 } else { STATUS_INVALID_PARAMETER })?;
            }
            "CheckRemoteDebuggerPresent" => {
                let p = emu.read_arg(1).unwrap_or(0);
                if p != 0 {
                    let _ = emu.hle_write(p, &[0u8; 4]);
                }
                emu.write_return_val(1)?;
            }
            "OutputDebugStringA" => {
                let p = emu.read_arg(0).unwrap_or(0);
                if p != 0 {
                    if let Ok(s) = read_string(emu, p) {
                        tracing::debug!("OutputDebugStringA: {}", s);
                    }
                }
                emu.write_return_val(0)?;
            }
            "OutputDebugStringW" => {
                emu.write_return_val(0)?;
            }

            // Str / Mem / codepage
            "lstrcpy" | "lstrcpyA" | "strcpy" => handle_lstrcpy_a(emu)?,
            "strcmp" | "lstrcmpA" => handle_strcmp(emu, None)?,
            "lstrcmpiA" | "_stricmp" | "stricmp" => handle_stricmp(emu)?,
            "strncmp" => {
                let limit = emu.read_arg(2).unwrap_or(0);
                handle_strcmp(emu, Some(limit))?;
            }
            "strrchr" => handle_strrchr(emu)?,
            "strchr" => handle_strchr(emu)?,
            // The C-locale character classes. Lua's `tonumber` asked `isalpha`
            // and got zero -- "no letter here" -- for every character.
            "isalpha" | "isdigit" | "isspace" | "isalnum" | "isxdigit" | "isupper" | "islower"
            | "ispunct" | "iscntrl" | "isprint" | "isgraph" | "isblank" | "_isctype" => {
                handle_ctype(emu, func_name)?
            }
            "toupper" | "tolower" | "_toupper" | "_tolower" => handle_case(emu, func_name)?,
            "strpbrk" => handle_strpbrk(emu)?,
            "strspn" => handle_strspn(emu, true)?,
            "strcspn" => handle_strspn(emu, false)?,
            // The wide-character spellings, which a `wmain` program reaches
            // for before anything else. libdeflate's gzip driver is one.
            "wcslen" | "lstrlenW" => handle_wcslen(emu)?,
            "wcsrchr" => handle_wcsrchr(emu)?,
            "wcscmp" | "lstrcmpW" => handle_wcscmp(emu, false)?,
            "_wcsicmp" | "lstrcmpiW" => handle_wcscmp(emu, true)?,
            "strstr" => handle_strstr(emu)?,
            "strncpy" | "lstrcpynA" => handle_strncpy(emu)?,
            "memcmp" | "RtlCompareMemory" => handle_memcmp(emu)?,
            "lstrcatA" | "strcat" => handle_lstrcat_a(emu)?,
            "lstrlenA" | "strlen" => handle_lstrlen_a(emu)?,
            "RtlMoveMemory" => handle_rtl_move_memory(emu)?,
            // `memcpy` and `memmove` return the destination, which
            // `RtlMoveMemory` (void) does not; a caller chaining on the result
            // got a null pointer.
            "memmove" | "memcpy" => {
                handle_rtl_move_memory(emu)?;
                let dst = emu.read_arg(0)?;
                emu.write_return_val(dst)?;
            }
            "RtlZeroMemory" => handle_rtl_zero_memory(emu)?,
            "memset" => handle_memset(emu)?,
            "MultiByteToWideChar" => handle_multi_byte_to_wide_char(emu)?,
            "WideCharToMultiByte" => handle_wide_char_to_multi_byte(emu)?,

            // Module
            "GetModuleHandleA" => handle_get_module_handle_a(emu, self)?,
            "GetModuleHandleW" => handle_get_module_handle_w(emu, self)?,
            "GetModuleHandleExA" => handle_get_module_handle_ex(emu, self, false)?,
            "GetModuleHandleExW" => handle_get_module_handle_ex(emu, self, true)?,
            "GetModuleFileNameA" => handle_get_module_file_name_a(emu)?,
            "GetModuleFileNameW" => handle_get_module_file_name_w(emu)?,
            "GetCommandLineA" => handle_get_command_line_a(emu, self)?,
            "GetCommandLineW" => handle_get_command_line_w(emu, self)?,
            "GetEnvironmentStringsW" => {
                // A block of `NAME=value\0` strings ending in an empty one.
                // Each call gets its own copy, as on Windows, which is what
                // `FreeEnvironmentStrings` is for.
                let data = "PATH=C:\\Windows\\System32\0\0"
                    .encode_utf16()
                    .flat_map(|c| c.to_le_bytes())
                    .collect::<Vec<_>>();
                let block = guest_block(emu, self, &data)?;
                emu.write_return_val(block)?;
            }
            "FreeEnvironmentStringsW" | "FreeEnvironmentStringsA" => {
                emu.write_return_val(1)?;
            }

            "ExitProcess" | "TerminateProcess" => {
                let code = emu.read_arg(0).unwrap_or(0) as u32;
                tracing::info!("ExitProcess({}). Emulation finished.", code);
                return Ok(HleResult::Halt(code));
            }

            // ── msvcrt: what a mingw binary imports before it reaches main ──
            //
            // These are imports, not code in the image: mingw links against
            // msvcrt.dll, so the CRT's own start-up runs through the PLT and
            // ends up here. Without them `exit` did not exit, and start-up
            // looped for as long as the instruction budget allowed.
            "exit" | "_exit" | "_Exit" | "quick_exit" | "abort" => {
                let code = if func_name == "abort" {
                    3
                } else {
                    emu.read_arg(0).unwrap_or(0) as u32
                };
                tracing::info!("{func_name}({code}). Emulation finished.");
                return Ok(HleResult::Halt(code));
            }
            "malloc" => {
                let bytes = emu.read_arg(0)? as usize;
                let addr = heap_alloc_mapped(emu, self, bytes);
                tracing::debug!("malloc({bytes}) -> 0x{addr:X}");
                emu.write_return_val(addr)?;
            }
            "calloc" => {
                let count = emu.read_arg(0)? as usize;
                let size = emu.read_arg(1)? as usize;
                let addr = match count.checked_mul(size) {
                    Some(bytes) => {
                        let addr = heap_alloc_mapped(emu, self, bytes);
                        if addr != 0 {
                            emu.state.zero_range(addr, bytes as u64);
                        }
                        addr
                    }
                    // `count * size` overflows: NULL, as the CRT returns.
                    None => 0,
                };
                emu.write_return_val(addr)?;
            }
            "free" => {
                let addr = emu.read_arg(0)?;
                if addr != 0 {
                    self.heap
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .free(addr);
                }
                emu.write_return_val(0)?;
            }
            "realloc" => {
                let old = emu.read_arg(0)?;
                let bytes = emu.read_arg(1)? as usize;
                // The old block's size, which the heap records. This copied
                // the *new* size out of the old block, so a grown block came
                // back holding whatever had been allocated after the old one.
                let old_size = self
                    .heap
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .allocations
                    .get(&old)
                    .copied();
                let addr = heap_alloc_mapped(emu, self, bytes);
                if old != 0 && addr != 0 && bytes > 0 {
                    // A pointer this heap did not hand out has no recorded
                    // size: copy what is readable of the new size, as before.
                    let keep = match old_size {
                        Some(size) => size.min(bytes),
                        None => emu.state.readable_len(old, bytes),
                    };
                    let ram = emu.state.ram_space();
                    if keep > 0 {
                        let prev = emu.state.read_space(ram, old, keep)?;
                        emu.hle_write(addr, &prev)?;
                    }
                    self.heap
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .free(old);
                }
                emu.write_return_val(addr)?;
            }
            // Registration of an at-exit handler. Nothing here runs at exit --
            // `Halt` ends the run -- so this reports success by handing the
            // function back, which is what `_onexit` returns on success.
            // libgcc's exception tables. Nothing here unwinds, so registering
            // one is a no-op -- but it has to *answer*, because mingw's
            // start-up calls it before `main`.
            "__register_frame_info"
            | "__deregister_frame_info"
            | "__register_frame_info_bases"
            | "__deregister_frame_info_bases" => {
                emu.write_return_val(0)?;
            }
            "_onexit" | "atexit" | "__dllonexit" => {
                let func = emu.read_arg(0).unwrap_or(0);
                emu.write_return_val(if func_name == "atexit" { 0 } else { func })?;
            }
            "_initterm" | "_initterm_e" => {
                return handle_initterm(emu, self, func_name);
            }
            // Console vs GUI. Nothing here behaves differently, so recording
            // it would be recording a number nobody reads.
            "__set_app_type"
            | "_set_app_type"
            | "__setusermatherr"
            | "_configure_narrow_argv"
            | "_configure_wide_argv"
            | "_initialize_narrow_environment"
            | "_initialize_wide_environment" => {
                emu.write_return_val(0)?;
            }
            "__getmainargs" => handle_getmainargs(emu, self, false)?,
            "__wgetmainargs" => handle_getmainargs(emu, self, true)?,
            // The `__p_*` family: each returns the *address* of a CRT global.
            // A stub that returned zero here is why every UCRT binary in the
            // dev corpus died -- the start-up assigns through the pointer
            // before `main` is reached.
            "__p___argc" | "__p___argv" | "__p___wargv" | "__p__environ" | "__p__wenviron"
            | "__p__commode" | "__p__fmode" | "__p__acmdln" | "__p__wcmdln" => {
                let g = crt_globals(emu, self)?;
                let addr = match func_name {
                    "__p___argc" => g.argc,
                    // The wide forms get their own UTF-16 storage. They used
                    // to share the narrow cells on the grounds that nothing
                    // read them as text; a `wmain` program does.
                    "__p___argv" => g.argv,
                    "__p___wargv" => g.wargv,
                    "__p__environ" => g.environ,
                    "__p__wenviron" => g.wenviron,
                    "__p__commode" => g.commode,
                    "__p__acmdln" => g.acmdln,
                    "__p__wcmdln" => g.wcmdln,
                    _ => g.fmode,
                };
                emu.write_return_val(addr)?;
            }
            // UCRT's own accessors for the same two vectors, which hand back
            // the vector rather than its address.
            "_get_initial_narrow_environment" => {
                let g = crt_globals(emu, self)?;
                emu.write_return_val(g.environ_vector)?;
            }
            "_get_initial_wide_environment" => {
                let g = crt_globals(emu, self)?;
                emu.write_return_val(g.wenviron_vector)?;
            }
            // At-exit registration, UCRT spelling. Nothing runs at exit here,
            // so this is the same answer `atexit` gives: registered fine.
            "_crt_atexit"
            | "_crt_at_quick_exit"
            | "_register_onexit_function"
            | "_initialize_onexit_table"
            | "_register_thread_local_exe_atexit_callback" => {
                emu.write_return_val(0)?;
            }
            // Policy knobs. Each returns the *previous* setting, and the
            // previous setting is always the default, because nothing here
            // ever changes behaviour on them.
            "_set_invalid_parameter_handler"
            | "_set_thread_local_invalid_parameter_handler"
            | "_set_new_mode"
            | "_set_error_mode"
            | "_configthreadlocale"
            | "_controlfp_s"
            | "__setusermatherr_ucrt" => {
                emu.write_return_val(0)?;
            }
            // Time / Process identity (deterministic, tick-based)
            "Sleep" | "SleepEx" => {
                let ms = emu.read_arg(0).unwrap_or(0) & 0xFFFF_FFFF;
                let mut threads = self.lock_threads();
                if threads.has_other_threads() {
                    return threads.sleep(emu, func_name, ms);
                }
                // One thread: nothing else could run, so the clock simply
                // moves on (no real sleep).
                drop(threads);
                advance_clock(emu, ms);
                tracing::debug!("Sleep({}ms) — tick_count now {}", ms, emu.tick_count);
                emu.write_return_val(0)?;
            }
            "GetTickCount" | "timeGetTime" => {
                advance_clock(emu, 15); // ~15ms per call
                emu.write_return_val(uptime_ms(emu) & 0xFFFF_FFFF)?;
            }
            "GetTickCount64" => {
                advance_clock(emu, 15);
                emu.write_return_val(uptime_ms(emu))?;
            }
            "GetSystemTimeAsFileTime" | "GetSystemTimePreciseAsFileTime" => {
                // lpSystemTimeAsFileTime: pointer in RCX (arg 0)
                // Return a deterministic fake FILETIME (100-ns intervals since 1601-01-01).
                // The same instant `_time64` reports, plus the tick offset. These
                // were two clocks a year apart: a program comparing a FILETIME
                // with a `time_t` saw its own start-up happen in 2025.
                let file_time_base: u64 = FIXED_FILETIME_BASE;
                let fake_time = file_time_base.wrapping_add(emu.tick_count.wrapping_mul(10_000));
                let ptr = emu.read_arg(0).unwrap_or(0);
                if ptr != 0 {
                    let _ = emu.hle_write(ptr, &fake_time.to_le_bytes());
                }
                advance_clock(emu, 1);
                // void return
            }
            "QueryPerformanceCounter" => {
                // lpPerformanceCount: pointer in RCX
                let ptr = emu.read_arg(0).unwrap_or(0);
                if ptr != 0 {
                    let counter = uptime_ms(emu).wrapping_mul(10_000);
                    let _ = emu.hle_write(ptr, &counter.to_le_bytes());
                }
                advance_clock(emu, 1);
                emu.write_return_val(1)?; // TRUE = success
            }
            "QueryPerformanceFrequency" => {
                let ptr = emu.read_arg(0).unwrap_or(0);
                if ptr != 0 {
                    // Return 10,000,000 Hz (100-ns resolution, matches FILETIME)
                    let freq: u64 = 10_000_000;
                    let _ = emu.hle_write(ptr, &freq.to_le_bytes());
                }
                emu.write_return_val(1)?;
            }
            "GetEnvironmentVariableA" | "GetEnvironmentVariableW" => {
                let name_ptr = emu.read_arg(0).unwrap_or(0);
                let name = if name_ptr != 0 {
                    if func_name == "GetEnvironmentVariableW" {
                        read_wide_string(emu, name_ptr).unwrap_or_default()
                    } else {
                        read_string(emu, name_ptr).unwrap_or_default()
                    }
                } else {
                    String::new()
                };
                tracing::info!("{func_name}(\"{name}\")");
                emu.win_last_error = 203; // ERROR_ENVVAR_NOT_FOUND
                emu.write_return_val(0)?; // not found
            }
            other => {
                // The C runtime's own surface, which needs the process data
                // page the loader built -- `__acrt_iob_func` hands out
                // addresses inside it.
                let handled = legacy_api::dispatch(emu, self, other)?
                    || crate::os::windows::crt_math::dispatch(emu, other)?
                    || match globals.as_ref() {
                        Some(globals) => {
                            crate::os::windows::crt_stdio::dispatch(emu, globals, other)?
                        }
                        None => false,
                    };
                if !handled && emu.strict_hle() {
                    return Ok(HleResult::Unimplemented(func_name.to_string()));
                }
                if !handled {
                    emu.metrics.note_hle_miss(func_name);
                    if self.stack_cleanup_unknown(emu, func_name) {
                        return Err(UnmodelledStdcall {
                            api: func_name.to_string(),
                        }
                        .into());
                    }
                    tracing::warn!("Unimplemented Win32 API: {}. Returning 0.", func_name);
                    emu.win_last_error = 127; // ERROR_PROC_NOT_FOUND-ish
                    emu.write_return_val(0)?;
                }
            }
        }
        Ok(HleResult::Continue)
    }

    pub(super) fn dispatch_userop_inner(
        &self,
        emu: &mut Emulator,
        userop_name: &str,
        inputs: &[u64],
        _output_size: u32,
    ) -> Result<HleResult> {
        match userop_name {
            // `fs:[x]` in 32 bits and `gs:[x]` in 64 both mean the TEB, which
            // the loader maps and `apply_stack_and_entry` records the address
            // of. This used to log the offset and return nothing, back when
            // there was no TEB to point at; a zero here reads address 0x18 and
            // the CRT walks off into nothing.
            "segment_fs" | "segment_gs" | "segment" => {
                let (base, offset) = segment_base(emu, userop_name, inputs);
                emu.callother_result = base.wrapping_add(offset);
                tracing::debug!(
                    "Win32 HLE: {userop_name} base=0x{base:X} off=0x{offset:X} -> 0x{:X}",
                    emu.callother_result
                );
            }
            "LocalDescriptorTableRegister" => {
                // On a standard Windows host, the LDT selector (`SLDT`) is 0.
                emu.callother_result = 0;
            }
            "InterruptDescriptorTableRegister" => {
                // Bare-metal Windows x86 IDT base (high-byte 0x80 avoids VM/sandbox
                // RedPill ranges such as 0xE8xx/0xFFxx).
                emu.callother_result = if emu.arch.pointer_size >= 8 {
                    0xFFFF_F800_0000_F000
                } else {
                    0x8003_F400
                };
            }
            "GlobalDescriptorTableRegister" => {
                emu.callother_result = if emu.arch.pointer_size >= 8 {
                    0xFFFF_F800_0000_E000
                } else {
                    0x8003_F000
                };
            }
            "in" | "out" if emu.arch.pointer_size == 4 => {
                if let Some(handler_va) =
                    raise_x86_32_seh(emu, self, STATUS_PRIVILEGED_INSTRUCTION)?
                {
                    return Ok(HleResult::JumpTo(handler_va));
                }
                emu.note_unanswered_userop(userop_name);
            }
            // Processor semantics rather than OS services: barriers,
            // exclusive access, hints. The same answer under every
            // environment, so it is written once.
            _ if crate::os::env::answer_processor_userop(emu, userop_name, inputs) => {}
            _ => {
                tracing::debug!(
                    "Win32 HLE: Unhandled USEROP: {} (inputs: {:?})",
                    userop_name,
                    inputs
                );
                emu.note_unanswered_userop(userop_name);
            }
        }
        Ok(HleResult::Continue)
    }
}
