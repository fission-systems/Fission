//! Isolated W^X executable-memory slab allocator (zero extra dependencies).
//!
//! This is the **only** module in `fission-jit` that contains `unsafe` code
//! for OS executable memory allocation (`VirtualAlloc`/`VirtualProtect`/
//! `VirtualFree`/`FlushInstructionCache` on Windows; `mmap`/`mprotect`/`munmap`
//! on Unix).

use crate::context::JitContext;
use crate::tlb::{SoftTlb, TlbEntry};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ExecMemError {
    #[error("failed to allocate {0} bytes of executable memory")]
    AllocFailed(usize),
    #[error("failed to change memory protection (W^X transition)")]
    ProtectFailed,
    #[error("code slab out of space (requested {requested}, remaining {remaining})")]
    OutOfSpace { requested: usize, remaining: usize },
    #[error("patch offset {offset} out of bounds for slab length {len}")]
    PatchOutOfBounds { offset: usize, len: usize },
    #[error("code slab is not executable (call make_executable first)")]
    NotExecutable,
    #[error("direct JIT execution is not supported on this host architecture")]
    UnsupportedHostArch,
}

/// W^X-enforced executable memory slab storing compiled native translation blocks.
pub struct CodeSlab {
    ptr: *mut u8,
    capacity: usize,
    used: usize,
    executable: bool,
}

// Safety: `CodeSlab` uniquely owns its OS-allocated region and exposes
// mutation only through `&mut self`.
unsafe impl Send for CodeSlab {}

impl CodeSlab {
    /// Allocate a page-aligned W^X slab initially in **Writable (RW)** state.
    pub fn allocate(min_capacity: usize) -> Result<Self, ExecMemError> {
        let capacity = min_capacity.max(4096).next_multiple_of(4096);
        let ptr = os::alloc_rw(capacity)?;
        Ok(Self {
            ptr,
            capacity,
            used: 0,
            executable: false,
        })
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub fn is_executable(&self) -> bool {
        self.executable
    }

    pub fn base_ptr(&self) -> *const u8 {
        self.ptr
    }

    /// Return a pointer at byte `offset` within the initialized region of this slab.
    pub fn ptr_at(&self, offset: usize) -> Option<*const u8> {
        if offset >= self.used {
            return None;
        }
        // Safety: `offset < self.used <= self.capacity`.
        Some(unsafe { self.ptr.add(offset) })
    }

    /// Transition slab to Writable (RW) before appending or patching code.
    pub fn make_writable(&mut self) -> Result<(), ExecMemError> {
        if !self.executable {
            return Ok(());
        }
        os::protect_rw(self.ptr, self.capacity)?;
        self.executable = false;
        Ok(())
    }

    /// Transition slab to Executable (RX) and flush the instruction cache.
    pub fn make_executable(&mut self) -> Result<(), ExecMemError> {
        if self.executable {
            return Ok(());
        }
        os::protect_rx(self.ptr, self.capacity)?;
        os::flush_icache(self.ptr, self.used);
        self.executable = true;
        Ok(())
    }

    /// Append compiled machine code bytes aligned to 16 bytes.
    /// Returns `(offset_in_slab, entry_ptr)`.
    pub fn append_aligned(&mut self, code: &[u8]) -> Result<(usize, *const u8), ExecMemError> {
        self.make_writable()?;
        let aligned_used = self.used.next_multiple_of(16);
        let end = aligned_used
            .checked_add(code.len())
            .ok_or(ExecMemError::OutOfSpace {
                requested: code.len(),
                remaining: self.capacity.saturating_sub(self.used),
            })?;
        if end > self.capacity {
            return Err(ExecMemError::OutOfSpace {
                requested: code.len(),
                remaining: self.capacity.saturating_sub(self.used),
            });
        }
        // Safety: `ptr` is RW with size `capacity`, and `end <= capacity`.
        unsafe {
            core::ptr::copy_nonoverlapping(code.as_ptr(), self.ptr.add(aligned_used), code.len());
        }
        self.used = end;
        // Safety: `aligned_used < capacity`.
        let entry = unsafe { self.ptr.add(aligned_used) };
        Ok((aligned_used, entry))
    }

    /// Patch a 32-bit relative jump displacement (`jmp rel32`) at `disp_offset`
    /// to target `target_offset` inside this slab (direct TB chaining).
    pub fn patch_rel32(
        &mut self,
        disp_offset: usize,
        target_offset: usize,
    ) -> Result<(), ExecMemError> {
        if disp_offset + 4 > self.used || target_offset > self.used {
            return Err(ExecMemError::PatchOutOfBounds {
                offset: disp_offset,
                len: self.used,
            });
        }
        self.make_writable()?;
        let next_ip = (disp_offset + 4) as i64;
        let rel = (target_offset as i64 - next_ip) as i32;
        let bytes = rel.to_le_bytes();
        // Safety: `disp_offset + 4 <= self.used <= self.capacity` and slab is RW.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr.add(disp_offset), 4);
        }
        // SAFETY: `disp_offset < self.used <= self.capacity`, so the pointer stays in bounds.
        os::flush_icache(unsafe { self.ptr.add(disp_offset) }, 4);
        Ok(())
    }

    /// Patch an AArch64 unconditional branch (`b imm26`) at `insn_offset`
    /// to target `target_offset` inside this slab (direct TB chaining).
    pub fn patch_b26(
        &mut self,
        insn_offset: usize,
        target_offset: usize,
    ) -> Result<(), ExecMemError> {
        if insn_offset + 4 > self.used || target_offset > self.used {
            return Err(ExecMemError::PatchOutOfBounds {
                offset: insn_offset,
                len: self.used,
            });
        }
        self.make_writable()?;
        let diff = (target_offset as i64 - insn_offset as i64) >> 2;
        let word = 0x1400_0000u32 | ((diff as u32) & 0x03FF_FFFF);
        let bytes = word.to_le_bytes();
        // Safety: `insn_offset + 4 <= self.used <= self.capacity` and slab is RW.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr.add(insn_offset), 4);
        }
        // SAFETY: `insn_offset < self.used <= self.capacity`.
        os::flush_icache(unsafe { self.ptr.add(insn_offset) }, 4);
        Ok(())
    }

    /// Invoke a compiled translation block at `slab_offset`.
    ///
    /// # Safety
    /// - The code starting at `slab_offset` must be a valid translation block
    ///   compiled for the current host architecture and ABI.
    /// - `ctx` and `tlb` must stay uniquely valid for the duration of the call.
    pub unsafe fn call_block(
        &self,
        slab_offset: usize,
        ctx: &mut JitContext,
        tlb: &mut SoftTlb,
    ) -> Result<(), ExecMemError> {
        if !self.executable {
            return Err(ExecMemError::NotExecutable);
        }
        let ptr = self
            .ptr_at(slab_offset)
            .ok_or(ExecMemError::PatchOutOfBounds {
                offset: slab_offset,
                len: self.used,
            })?;
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            type BlockFn = extern "C" fn(*mut JitContext, *mut TlbEntry);
            // SAFETY: caller guarantees `ptr` points to a valid host-ABI compiled block
            // inside this RX slab, and `ctx`/`tlb` are valid unique pointers.
            let func: BlockFn = unsafe { core::mem::transmute(ptr) };
            func(ctx as *mut JitContext, tlb.as_mut_ptr());
            Ok(())
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = (ptr, ctx, tlb, core::mem::size_of::<TlbEntry>());
            Err(ExecMemError::UnsupportedHostArch)
        }
    }

    /// Reset the bump cursor (drops all compiled blocks in O(1)).
    pub fn clear(&mut self) -> Result<(), ExecMemError> {
        self.make_writable()?;
        self.used = 0;
        Ok(())
    }
}

impl Drop for CodeSlab {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            os::free(self.ptr, self.capacity);
        }
    }
}

#[cfg(windows)]
mod os {
    use super::ExecMemError;
    use core::ffi::c_void;

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READ: u32 = 0x20;

    unsafe extern "system" {
        fn VirtualAlloc(
            addr: *mut c_void,
            size: usize,
            alloc_type: u32,
            protect: u32,
        ) -> *mut c_void;
        fn VirtualProtect(
            addr: *mut c_void,
            size: usize,
            new_protect: u32,
            old_protect: *mut u32,
        ) -> i32;
        fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn FlushInstructionCache(process: *mut c_void, base: *const c_void, size: usize) -> i32;
    }

    pub fn alloc_rw(size: usize) -> Result<*mut u8, ExecMemError> {
        // SAFETY: `VirtualAlloc` with null address reserves and commits `size` page-aligned RW bytes.
        let p = unsafe {
            VirtualAlloc(
                core::ptr::null_mut(),
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if p.is_null() {
            Err(ExecMemError::AllocFailed(size))
        } else {
            Ok(p.cast::<u8>())
        }
    }

    pub fn protect_rw(ptr: *mut u8, size: usize) -> Result<(), ExecMemError> {
        let mut old = 0u32;
        // SAFETY: `ptr` was allocated by `VirtualAlloc` with length `size`.
        let ok = unsafe { VirtualProtect(ptr.cast::<c_void>(), size, PAGE_READWRITE, &mut old) };
        if ok != 0 {
            Ok(())
        } else {
            Err(ExecMemError::ProtectFailed)
        }
    }

    pub fn protect_rx(ptr: *mut u8, size: usize) -> Result<(), ExecMemError> {
        let mut old = 0u32;
        // SAFETY: `ptr` was allocated by `VirtualAlloc` with length `size`.
        let ok = unsafe { VirtualProtect(ptr.cast::<c_void>(), size, PAGE_EXECUTE_READ, &mut old) };
        if ok != 0 {
            Ok(())
        } else {
            Err(ExecMemError::ProtectFailed)
        }
    }

    pub fn flush_icache(ptr: *const u8, size: usize) {
        if size > 0 {
            // SAFETY: `[ptr, ptr + size)` lies inside the live `VirtualAlloc` slab.
            unsafe {
                let _ = FlushInstructionCache(GetCurrentProcess(), ptr.cast::<c_void>(), size);
            }
        }
    }

    pub fn free(ptr: *mut u8, _size: usize) {
        // SAFETY: `ptr` was allocated by `VirtualAlloc` and is released once on `Drop`.
        unsafe {
            let _ = VirtualFree(ptr.cast::<c_void>(), 0, MEM_RELEASE);
        }
    }
}

#[cfg(unix)]
mod os {
    use super::ExecMemError;
    use core::ffi::c_void;

    const PROT_READ: i32 = 0x1;
    const PROT_WRITE: i32 = 0x2;
    const PROT_EXEC: i32 = 0x4;
    const MAP_PRIVATE: i32 = 0x02;
    #[cfg(target_os = "macos")]
    const MAP_ANON: i32 = 0x1000;
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    const MAP_JIT: i32 = 0x0800;
    #[cfg(not(target_os = "macos"))]
    const MAP_ANON: i32 = 0x20;
    const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        fn pthread_jit_write_protect_np(enabled: i32);
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        fn sys_icache_invalidate(start: *mut c_void, len: usize);
        #[cfg(all(not(target_os = "macos"), target_arch = "aarch64"))]
        fn __clear_cache(start: *mut c_void, end: *mut c_void);
    }

    pub fn alloc_rw(size: usize) -> Result<*mut u8, ExecMemError> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            // SAFETY: Apple Silicon requires `MAP_JIT` with RWX + per-thread W^X toggle.
            let p = unsafe {
                mmap(
                    core::ptr::null_mut(),
                    size,
                    PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANON | MAP_JIT,
                    -1,
                    0,
                )
            };
            if p == MAP_FAILED || p.is_null() {
                return Err(ExecMemError::AllocFailed(size));
            }
            // SAFETY: switch current thread into writable mode for this MAP_JIT slab.
            unsafe {
                pthread_jit_write_protect_np(0);
            }
            Ok(p.cast::<u8>())
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            // SAFETY: anonymous private `mmap` allocates `size` page-aligned RW bytes.
            let p = unsafe {
                mmap(
                    core::ptr::null_mut(),
                    size,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANON,
                    -1,
                    0,
                )
            };
            if p == MAP_FAILED || p.is_null() {
                Err(ExecMemError::AllocFailed(size))
            } else {
                Ok(p.cast::<u8>())
            }
        }
    }

    pub fn protect_rw(ptr: *mut u8, size: usize) -> Result<(), ExecMemError> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let _ = (ptr, size);
            // SAFETY: disables execute / enables write for MAP_JIT on the current thread.
            unsafe {
                pthread_jit_write_protect_np(0);
            }
            Ok(())
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            // SAFETY: `ptr` was allocated by `mmap` with length `size`.
            let rc = unsafe { mprotect(ptr.cast::<c_void>(), size, PROT_READ | PROT_WRITE) };
            if rc == 0 {
                Ok(())
            } else {
                Err(ExecMemError::ProtectFailed)
            }
        }
    }

    pub fn protect_rx(ptr: *mut u8, size: usize) -> Result<(), ExecMemError> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            let _ = (ptr, size);
            // SAFETY: disables write / enables execute for MAP_JIT on the current thread.
            unsafe {
                pthread_jit_write_protect_np(1);
            }
            Ok(())
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            // SAFETY: `ptr` was allocated by `mmap` with length `size`.
            let rc = unsafe { mprotect(ptr.cast::<c_void>(), size, PROT_READ | PROT_EXEC) };
            if rc == 0 {
                Ok(())
            } else {
                Err(ExecMemError::ProtectFailed)
            }
        }
    }

    pub fn flush_icache(ptr: *const u8, size: usize) {
        if size == 0 {
            return;
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        // SAFETY: `[ptr, ptr + size)` lies inside the live MAP_JIT slab.
        unsafe {
            sys_icache_invalidate(ptr.cast_mut().cast::<c_void>(), size);
        }
        #[cfg(all(not(target_os = "macos"), target_arch = "aarch64"))]
        // SAFETY: `[ptr, ptr + size)` lies inside the live executable slab.
        unsafe {
            let start = ptr.cast_mut().cast::<c_void>();
            let end = ptr.add(size).cast_mut().cast::<c_void>();
            __clear_cache(start, end);
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = (ptr, size);
    }

    pub fn free(ptr: *mut u8, size: usize) {
        // SAFETY: `ptr` was allocated by `mmap` with length `size` and is unmapped once on `Drop`.
        unsafe {
            let _ = munmap(ptr.cast::<c_void>(), size);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_slab_wx_transitions_and_rel32_patch() {
        let mut slab = CodeSlab::allocate(8192).unwrap();
        assert!(!slab.is_executable());
        let (off0, _) = slab
            .append_aligned(&[0xE9, 0x00, 0x00, 0x00, 0x00])
            .unwrap();
        let (off1, _) = slab.append_aligned(&[0xC3]).unwrap();
        assert_eq!(off0, 0);
        assert_eq!(off1, 16);

        slab.patch_rel32(off0 + 1, off1).unwrap();
        // Verify relative offset: 16 - (1 + 4) = 11.
        // SAFETY: `off0 == 0` and at least 5 bytes were appended to this live slab.
        let bytes = unsafe { core::slice::from_raw_parts(slab.base_ptr(), 5) };
        assert_eq!(&bytes[1..5], &11i32.to_le_bytes());

        slab.make_executable().unwrap();
        assert!(slab.is_executable());
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let mut ctx = JitContext::new();
            let mut tlb = SoftTlb::new();
            // SAFETY: expected to return `UnsupportedHostArch` before executing any code.
            let err = unsafe { slab.call_block(off1, &mut ctx, &mut tlb) }.unwrap_err();
            assert_eq!(err, ExecMemError::UnsupportedHostArch);
        }
        slab.clear().unwrap();
        assert_eq!(slab.used(), 0);
        assert!(!slab.is_executable());
        let mut ctx = JitContext::new();
        let mut tlb = SoftTlb::new();
        // SAFETY: slab is cleared and non-executable, so `call_block` returns `NotExecutable`.
        let err = unsafe { slab.call_block(0, &mut ctx, &mut tlb) }.unwrap_err();
        assert_eq!(err, ExecMemError::NotExecutable);
    }
}
