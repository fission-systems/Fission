use super::*;
use fission_core::{FissionError, Result as FissionResult};

impl WindowsDebugger {
    pub(super) fn remote_alloc(&mut self, address: u64, size: usize) -> FissionResult<u64> {
        let h = self
            .process_handle
            .ok_or_else(|| FissionError::debug("Process handle not available"))?;
        // SAFETY: `h` is the open handle held in `self.process_handle` (opened by
        // `ensure_process_handle`; it is closed only where the field is taken out or replaced:
        // `detach`, `launch`, `forget_exited_process` and `Drop`). The address names memory in the
        // debuggee, is passed as an integer-cast pointer and is never dereferenced in this process.
        // A null result is checked below.
        let addr = unsafe {
            VirtualAllocEx(
                h,
                if address == 0 {
                    None
                } else {
                    Some(address as *const c_void)
                },
                size,
                VIRTUAL_ALLOCATION_TYPE(MEM_COMMIT.0 | MEM_RESERVE.0),
                PAGE_EXECUTE_READWRITE,
            )
        };
        if addr.is_null() {
            return Err(FissionError::debug("VirtualAllocEx failed"));
        }
        Ok(addr as u64)
    }

    pub(super) fn remote_free(&mut self, address: u64) -> FissionResult<()> {
        let h = self
            .process_handle
            .ok_or_else(|| FissionError::debug("Process handle not available"))?;
        // SAFETY: `h` is the open handle held in `self.process_handle` (opened by
        // `ensure_process_handle`; it is closed only where the field is taken out or replaced:
        // `detach`, `launch`, `forget_exited_process` and `Drop`). The address names memory in the
        // debuggee, is passed as an integer-cast pointer and is never dereferenced in this process.
        unsafe {
            VirtualFreeEx(
                h,
                address as *mut c_void,
                0,
                VIRTUAL_FREE_TYPE(MEM_RELEASE.0),
            )
            .map_err(|e| FissionError::debug(format!("VirtualFreeEx failed: {:?}", e)))?;
        }
        Ok(())
    }

    pub(super) fn get_page_rights(&self, address: u64) -> FissionResult<u32> {
        let h = self
            .process_handle
            .ok_or_else(|| FissionError::debug("Process handle not available"))?;
        // SAFETY: `MEMORY_BASIC_INFORMATION` is a plain C out-struct for which all-zero is valid.
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `h` is the open handle held in `self.process_handle` (opened by
        // `ensure_process_handle`; it is closed only where the field is taken out or replaced:
        // `detach`, `launch`, `forget_exited_process` and `Drop`). `mbi` is a live local and the
        // size passed is its size. The address names memory in the debuggee, is passed as an
        // integer-cast pointer and is never dereferenced in this process. A zero return is checked
        // below.
        let query_size = unsafe {
            VirtualQueryEx(
                h,
                Some(address as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if query_size == 0 {
            return Err(FissionError::debug("VirtualQueryEx failed"));
        }
        Ok(mbi.Protect.0)
    }

    pub(super) fn set_page_rights(
        &mut self,
        address: u64,
        size: usize,
        protect: u32,
    ) -> FissionResult<()> {
        let h = self
            .process_handle
            .ok_or_else(|| FissionError::debug("Process handle not available"))?;
        // SAFETY: `h` is the open handle held in `self.process_handle` (opened by
        // `ensure_process_handle`; it is closed only where the field is taken out or replaced:
        // `detach`, `launch`, `forget_exited_process` and `Drop`). The address names memory in the
        // debuggee, is passed as an integer-cast pointer and is never dereferenced in this process.
        // `_unused` is a live out-parameter for the previous protection.
        unsafe {
            let mut _unused = PAGE_PROTECTION_FLAGS::default();
            VirtualProtectEx(
                h,
                address as *const c_void,
                size,
                PAGE_PROTECTION_FLAGS(protect),
                &mut _unused,
            )
            .map_err(|e| FissionError::debug(format!("VirtualProtectEx failed: {:?}", e)))?;
        }
        Ok(())
    }
}
