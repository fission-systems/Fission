//! Windows Memory Implementation
//!
//! Provides process memory operations using Windows API:
//! - `OpenProcess` for accessing target process
//! - `ReadProcessMemory` / `WriteProcessMemory` for memory I/O
//! - `VirtualQueryEx` for memory region enumeration

use fission_dynamic::debug::memory::{MemoryError, MemoryProtection, MemoryRegion};
use fission_dynamic::debug::platform::PlatformMemory;

/// Windows-specific memory manager
///
/// Uses Win32 API for process memory operations. Requires appropriate
/// privileges (SeDebugPrivilege) for accessing other processes.
pub struct WindowsMemory {
    /// Handle to the target process (HANDLE stored as isize)
    process_handle: Option<isize>,
}

impl WindowsMemory {
    /// Create a new Windows memory manager
    pub fn new() -> Self {
        Self {
            process_handle: None,
        }
    }

    /// Get the process handle if available
    fn get_handle(&self) -> Result<isize, MemoryError> {
        self.process_handle.ok_or(MemoryError::NoProcess)
    }
}

fn close_handle(handle: isize) {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    // SAFETY: HANDLE is repr(transparent) over the value `OpenProcess` gave;
    // it is closed once, by its owner.
    unsafe {
        let _ = CloseHandle(HANDLE(handle as _));
    }
}

impl Drop for WindowsMemory {
    fn drop(&mut self) {
        if let Some(handle) = self.process_handle.take() {
            close_handle(handle);
        }
    }
}

impl Default for WindowsMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformMemory for WindowsMemory {
    fn open_process(&mut self, pid: u32) -> Result<(), MemoryError> {
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_ALL_ACCESS};

        // SAFETY: OpenProcess takes no pointers; the handle is stored in `self.process_handle`
        // below, which owns it and closes it in `Drop` or when `open_process` replaces it.
        let handle = unsafe {
            OpenProcess(PROCESS_ALL_ACCESS, false, pid).map_err(|e| MemoryError::ReadFailed {
                address: 0,
                reason: format!("OpenProcess failed: {}", e),
            })?
        };

        // Opening another process replaces the handle; the old one is closed
        // rather than dropped on the floor.
        if let Some(previous) = self.process_handle.replace(handle.0 as isize) {
            close_handle(previous);
        }
        Ok(())
    }

    fn read_into(&self, address: u64, buffer: &mut [u8]) -> Result<usize, MemoryError> {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;

        let handle_val = self.get_handle()?;
        if buffer.is_empty() {
            return Ok(0);
        }
        // SAFETY: HANDLE is repr(transparent) wrapper around isize
        let handle: HANDLE = unsafe { std::mem::transmute(handle_val) };
        let mut bytes_read = 0usize;

        // SAFETY: `handle` is the process handle stored by `open_process`, rebuilt from its `isize`
        // (`HANDLE` is `repr(transparent)` over `isize` in windows 0.54). The `&self` borrow keeps
        // `open_process` and `Drop`, which take `&mut self`, from closing it during the call.
        // `buffer` is non-empty and writable for `buffer.len()` bytes, `bytes_read` is a live
        // local, and the bytes written are not read as more than the returned count. The address
        // names memory in the debuggee, is passed as an integer-cast pointer and is never
        // dereferenced in this process.
        unsafe {
            ReadProcessMemory(
                handle,
                address as *const std::ffi::c_void,
                buffer.as_mut_ptr() as *mut std::ffi::c_void,
                buffer.len(),
                Some(&mut bytes_read),
            )
            .map_err(|e| match e.code().0 as u32 & 0xFFFF {
                5 => MemoryError::AccessDenied { address }, // ERROR_ACCESS_DENIED
                6 => MemoryError::ProcessExited { address }, // ERROR_INVALID_HANDLE
                299 => MemoryError::Unmapped {
                    address,
                    size: buffer.len(),
                }, // ERROR_PARTIAL_COPY
                _ => MemoryError::ReadFailed {
                    address,
                    reason: e.to_string(),
                },
            })?;
        }

        fission_dynamic::debug::memory::checked_transfer_len(address, buffer.len(), bytes_read)
    }

    fn write(&self, address: u64, data: &[u8]) -> Result<usize, MemoryError> {
        use std::ffi::c_void;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        use windows::Win32::System::Memory::{
            PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS, VirtualProtectEx,
        };

        let handle_val = self.get_handle()?;
        // SAFETY: HANDLE is repr(transparent) wrapper around isize
        let handle: HANDLE = unsafe { std::mem::transmute(handle_val) };

        // Make the target page writable (e.g. for software breakpoint injection
        // into .text sections).  Restore the original protection afterwards
        // regardless of whether the write succeeded.
        let mut old_protect = PAGE_PROTECTION_FLAGS::default();
        // SAFETY: `handle` is the process handle stored by `open_process`, rebuilt from its `isize`
        // (`HANDLE` is `repr(transparent)` over `isize` in windows 0.54). The `&self` borrow keeps
        // `open_process` and `Drop`, which take `&mut self`, from closing it during the call. The
        // address names memory in the debuggee, is passed as an integer-cast pointer and is never
        // dereferenced in this process. `old_protect` is a live out-parameter.
        let protect_ok = unsafe {
            VirtualProtectEx(
                handle,
                address as *const c_void,
                data.len(),
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            )
        };

        let mut bytes_written = 0usize;
        // SAFETY: `handle` is the process handle stored by `open_process`, rebuilt from its `isize`
        // (`HANDLE` is `repr(transparent)` over `isize` in windows 0.54). The `&self` borrow keeps
        // `open_process` and `Drop`, which take `&mut self`, from closing it during the call.
        // `data` is readable for `data.len()` bytes and is only read by the call; `bytes_written`
        // is a live local. The address names memory in the debuggee, is passed as an integer-cast
        // pointer and is never dereferenced in this process.
        let write_result = unsafe {
            WriteProcessMemory(
                handle,
                address as *const c_void,
                data.as_ptr() as *const c_void,
                data.len(),
                Some(&mut bytes_written),
            )
        };

        // Restore protection regardless of write outcome (best-effort).
        if protect_ok.is_ok() {
            let mut _unused = PAGE_PROTECTION_FLAGS::default();
            // SAFETY: `handle` is the process handle stored by `open_process`, rebuilt from its
            // `isize` (`HANDLE` is `repr(transparent)` over `isize` in windows 0.54). The `&self`
            // borrow keeps `open_process` and `Drop`, which take `&mut self`, from closing it
            // during the call. The address names memory in the debuggee, is passed as an integer-
            // cast pointer and is never dereferenced in this process. `old_protect` is the value
            // the first VirtualProtectEx returned, taken only when that call succeeded; `_unused`
            // is a live out-parameter.
            unsafe {
                let _ = VirtualProtectEx(
                    handle,
                    address as *const c_void,
                    data.len(),
                    old_protect,
                    &mut _unused,
                );
            }
        }

        write_result.map_err(|e| MemoryError::WriteFailed {
            address,
            reason: e.to_string(),
        })?;

        Ok(bytes_written)
    }

    fn query_regions(&self) -> Result<Vec<MemoryRegion>, MemoryError> {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Memory::{
            MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_READONLY, PAGE_READWRITE,
            PAGE_WRITECOPY, VirtualQueryEx,
        };

        let handle_val = self.get_handle()?;
        // SAFETY: `HANDLE` is `repr(transparent)` over `isize` in windows 0.54 and `handle_val` is
        // the value `open_process` stored. The `&self` borrow keeps the handle open for as long as
        // `handle` is used.
        let handle: HANDLE = unsafe { std::mem::transmute(handle_val) };

        let mut regions = Vec::new();
        let mut address: usize = 0;
        // SAFETY: `MEMORY_BASIC_INFORMATION` is a plain C out-struct for which all-zero is valid.
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let mbi_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();

        loop {
            // SAFETY: `handle` is as above; `mbi` is a live local and `mbi_size` is its size. The
            // address names memory in the debuggee, is passed as an integer-cast pointer and is
            // never dereferenced in this process. A zero return ends the loop.
            let result = unsafe {
                VirtualQueryEx(
                    handle,
                    Some(address as *const std::ffi::c_void),
                    &mut mbi,
                    mbi_size,
                )
            };

            if result == 0 {
                break;
            }

            // Only include committed memory
            if mbi.State == MEM_COMMIT {
                let protection = match mbi.Protect {
                    PAGE_EXECUTE => MemoryProtection {
                        read: false,
                        write: false,
                        execute: true,
                    },
                    PAGE_EXECUTE_READ => MemoryProtection::RX,
                    PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY => MemoryProtection::RWX,
                    PAGE_READONLY => MemoryProtection {
                        read: true,
                        write: false,
                        execute: false,
                    },
                    PAGE_READWRITE | PAGE_WRITECOPY => MemoryProtection::RW,
                    _ => MemoryProtection::NONE,
                };

                regions.push(MemoryRegion {
                    base_address: mbi.BaseAddress as u64,
                    size: mbi.RegionSize,
                    protection,
                    name: None, // Would need GetMappedFileName for this
                });
            }

            address = mbi.BaseAddress as usize + mbi.RegionSize;

            // Sanity check to avoid infinite loop
            if address == 0 || mbi.RegionSize == 0 {
                break;
            }
        }

        Ok(regions)
    }

    fn is_open(&self) -> bool {
        self.process_handle.is_some()
    }
}
