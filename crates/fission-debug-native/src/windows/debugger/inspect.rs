//! Decoder/disassembly, image-name and debug-string reads, thread/module queries and `poll_event`.

use super::*;

impl WindowsDebugger {
    /// Attach an instruction decoder for disassembly and step-over.
    ///
    /// Replaces the current decoder (if any). Typically called after
    /// determining the target architecture from the PE header.
    pub fn set_decoder(&mut self, decoder: Box<dyn fission_dynamic::decode::InstructionDecoder>) {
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
    ) -> FissionResult<Vec<fission_dynamic::decode::DebugInstruction>> {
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
    ) -> FissionResult<Vec<fission_dynamic::decode::DebugInstruction>> {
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
    pub(super) fn read_image_name_from_process(
        h_process: HANDLE,
        name_ptr_addr: u64,
        is_unicode: bool,
    ) -> String {
        if name_ptr_addr == 0 {
            return "<unknown>".to_string();
        }
        let mut buf = [0u8; 8];
        let mut read = 0usize;
        // SAFETY: `h_process` is the open process handle the caller passes in. The destination is
        // the local 8-byte array `buf`, and `8` is its length; `read` is a local `usize`. The
        // address names memory in the debuggee, is passed as an integer-cast pointer and is never
        // dereferenced in this process; a failed or short read comes back as an error or a small
        // `read`, both handled below.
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
        // SAFETY: As above: `h_process` is the open handle passed in, the destination is the local
        // array `raw` and `512` is its length, `read2` is a local `usize`. `name_addr` is an
        // address in the debuggee and is never dereferenced here. Only `raw[..read2]` is used
        // afterwards.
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
    pub(super) fn read_image_name_safe(&self, name_ptr_addr: u64, is_unicode: bool) -> String {
        match self.process_handle {
            Some(h) => Self::read_image_name_from_process(h, name_ptr_addr, is_unicode),
            None => "<unknown>".to_string(),
        }
    }

    /// Read an `OutputDebugString` message from the target process.
    ///
    /// The data is read directly from the target process address space using
    /// the address and length fields in the `OUTPUT_DEBUG_STRING_INFO` struct.
    pub(super) fn read_debug_string(&self, info: &OUTPUT_DEBUG_STRING_INFO) -> String {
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
    pub fn threads(
        &self,
    ) -> &std::collections::BTreeMap<u32, fission_dynamic::debug::types::ThreadInfo> {
        &self.state.threads
    }

    /// Get the list of currently loaded modules
    pub fn modules(
        &self,
    ) -> &std::collections::BTreeMap<u64, fission_dynamic::debug::types::ModuleInfo> {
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
        // SAFETY: `OpenThread` takes no pointers and its handle `h` is used only inside this block:
        // it is passed to `SuspendThread` and then closed by `CloseHandle` on every path after the
        // `?` (when `OpenThread` fails there is no handle to close).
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
        // SAFETY: Same as `suspend_thread`: the handle `h` comes from `OpenThread`, is used only
        // for `ResumeThread` and is closed by `CloseHandle` on every path after the `?`.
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
            // SAFETY: `MEMORY_BASIC_INFORMATION` holds only integers and raw pointers, so the all-
            // zero bit pattern is a valid value.
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: `h_process` is the open handle held in `self.process_handle`. `mbi` is a
            // local out-structure and the length passed is `size_of::<MEMORY_BASIC_INFORMATION>()`.
            // `addr` names memory in the debuggee and is passed as an integer-cast pointer, never
            // dereferenced here.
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
    ) -> FissionResult<Option<fission_dynamic::debug::types::DebugEvent>> {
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
