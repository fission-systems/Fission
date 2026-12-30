//! Executable memory: the only module that handles raw pointers.
//!
//! A slab is writable or executable, never both, and is writable only inside
//! [`CodeSlab::write`]. Linux and Windows change the protection of the slab's
//! pages. Apple Silicon maps them `MAP_JIT` and changes the protection of
//! every such page for the *calling thread*, whatever slab it belongs to, so
//! there the state is set at each write and before each call instead of
//! being remembered.

#![allow(unsafe_code)]

use crate::context::JitContext;
use crate::error::JitError;

/// The largest slab: every jump inside it is within reach of a direct branch
/// on both hosts (AArch64's `B` spans 128 MiB either way).
pub const MAX_SLAB_BYTES: usize = 64 << 20;

const PAGE: usize = 4096;

/// Whether this build has the parts below for its host: the hosts the tests
/// run on.
pub(crate) const HOST_SUPPORTED: bool = cfg!(any(
    all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_os = "linux", windows)
    ),
    all(target_arch = "aarch64", target_os = "macos"),
));

/// Memory for compiled code, filled from the start and emptied at once.
pub(crate) struct CodeSlab {
    ptr: *mut u8,
    capacity: usize,
    used: usize,
    /// Cleared while the slab is being written, and left so if that fails.
    executable: bool,
}

// SAFETY: the slab owns its mapping, which any thread may use; writing needs
// `&mut self`.
unsafe impl Send for CodeSlab {}

impl CodeSlab {
    pub(crate) fn allocate(min_capacity: usize) -> Result<Self, JitError> {
        if !HOST_SUPPORTED {
            return Err(JitError::UnsupportedHost);
        }
        if min_capacity > MAX_SLAB_BYTES {
            return Err(JitError::SlabTooLarge {
                requested: min_capacity,
                max: MAX_SLAB_BYTES,
            });
        }
        let capacity = min_capacity.max(PAGE).next_multiple_of(PAGE);
        Ok(Self {
            ptr: os::allocate(capacity)?,
            capacity,
            used: 0,
            executable: false,
        })
    }

    pub(crate) fn used(&self) -> usize {
        self.used
    }

    /// Where `len` more bytes would go.
    pub(crate) fn reserve(&self, len: usize) -> Result<usize, JitError> {
        let at = self.used.next_multiple_of(16);
        if len > self.capacity.saturating_sub(at) {
            return Err(JitError::SlabFull {
                requested: len,
                remaining: self.capacity - self.used,
            });
        }
        Ok(at)
    }

    /// Append `code` at `at`, which [`Self::reserve`] returned for it, and
    /// overwrite the four bytes at each offset in `patches`.
    ///
    /// On an error the slab holds no code that may run.
    pub(crate) fn write(
        &mut self,
        at: usize,
        code: &[u8],
        patches: &[(usize, [u8; 4])],
    ) -> Result<(), JitError> {
        self.executable = false;
        os::make_writable(self.ptr, self.capacity)?;
        {
            // SAFETY: the mapping is `capacity` bytes that started out
            // zeroed, it is writable now, and `&mut self` makes this the only
            // use of it.
            let slab = unsafe { core::slice::from_raw_parts_mut(self.ptr, self.capacity) };
            slab[at..at + code.len()].copy_from_slice(code);
            for (offset, bytes) in patches {
                slab[*offset..offset + 4].copy_from_slice(bytes);
            }
        }
        self.used = at + code.len();
        os::make_executable(self.ptr, self.capacity)?;
        // SAFETY: as above, and readable in either state.
        let slab = unsafe { core::slice::from_raw_parts(self.ptr, self.capacity) };
        os::sync_instructions(&slab[at..at + code.len()]);
        for (offset, _) in patches {
            os::sync_instructions(&slab[*offset..offset + 4]);
        }
        self.executable = true;
        Ok(())
    }

    /// Forget the code. Its bytes stay until they are written over.
    pub(crate) fn clear(&mut self) {
        self.used = 0;
        self.executable = false;
    }

    /// Call the code at `offset` with `context`.
    ///
    /// # Safety
    ///
    /// The bytes from `offset` must be the code of a block that
    /// [`crate::lower::compile`] made for this host, with every link in it
    /// pointing at the chain entry of another one in this slab.
    pub(crate) unsafe fn call(
        &self,
        offset: usize,
        context: &mut JitContext,
    ) -> Result<(), JitError> {
        if !self.executable || offset >= self.used {
            return Err(JitError::ProtectFailed);
        }
        os::allow_execution();
        // SAFETY: the offset is inside the mapping, and the caller vouches
        // for a function with this signature there. The code keeps to the C
        // ABI, stores only inside the context, and returns.
        unsafe {
            let entry = self.ptr.add(offset);
            let block = core::mem::transmute::<*mut u8, extern "C" fn(*mut JitContext)>(entry);
            block(context);
        }
        Ok(())
    }
}

impl Drop for CodeSlab {
    fn drop(&mut self) {
        os::free(self.ptr, self.capacity);
    }
}

#[cfg(all(target_arch = "x86_64", target_pointer_width = "64", windows))]
mod os {
    use super::JitError;
    use core::ffi::c_void;

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READ: u32 = 0x20;

    unsafe extern "system" {
        fn VirtualAlloc(addr: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
        fn VirtualProtect(addr: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
        fn VirtualFree(addr: *mut c_void, size: usize, kind: u32) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn FlushInstructionCache(process: *mut c_void, base: *const c_void, size: usize) -> i32;
    }

    pub(super) fn allocate(size: usize) -> Result<*mut u8, JitError> {
        // SAFETY: a null address asks for new memory.
        let ptr = unsafe {
            VirtualAlloc(
                core::ptr::null_mut(),
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if ptr.is_null() {
            return Err(JitError::AllocFailed(size));
        }
        Ok(ptr.cast())
    }

    fn protect(ptr: *mut u8, size: usize, protection: u32) -> Result<(), JitError> {
        let mut old = 0;
        // SAFETY: `[ptr, ptr + size)` is a live `VirtualAlloc` allocation.
        match unsafe { VirtualProtect(ptr.cast(), size, protection, &mut old) } {
            0 => Err(JitError::ProtectFailed),
            _ => Ok(()),
        }
    }

    pub(super) fn make_writable(ptr: *mut u8, size: usize) -> Result<(), JitError> {
        protect(ptr, size, PAGE_READWRITE)
    }

    pub(super) fn make_executable(ptr: *mut u8, size: usize) -> Result<(), JitError> {
        protect(ptr, size, PAGE_EXECUTE_READ)
    }

    pub(super) fn sync_instructions(code: &[u8]) {
        // SAFETY: the range is live memory of this process.
        unsafe {
            FlushInstructionCache(GetCurrentProcess(), code.as_ptr().cast(), code.len());
        }
    }

    pub(super) fn allow_execution() {}

    pub(super) fn free(ptr: *mut u8, _size: usize) {
        // SAFETY: `ptr` came from `VirtualAlloc` and is not used again.
        unsafe {
            VirtualFree(ptr.cast(), 0, MEM_RELEASE);
        }
    }
}

#[cfg(any(
    all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        target_os = "linux"
    ),
    all(target_arch = "aarch64", target_os = "macos"),
))]
mod os {
    use super::JitError;
    use core::ffi::c_void;

    const PROT_READ: i32 = 0x1;
    const PROT_WRITE: i32 = 0x2;
    const PROT_EXEC: i32 = 0x4;
    const MAP_PRIVATE: i32 = 0x2;
    const MAP_FAILED: *mut c_void = usize::MAX as *mut c_void;

    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
    }

    fn map(size: usize, protection: i32, flags: i32) -> Result<*mut u8, JitError> {
        // SAFETY: a null address asks for new, zeroed memory.
        let ptr = unsafe {
            mmap(
                core::ptr::null_mut(),
                size,
                protection,
                MAP_PRIVATE | flags,
                -1,
                0,
            )
        };
        if ptr == MAP_FAILED || ptr.is_null() {
            return Err(JitError::AllocFailed(size));
        }
        Ok(ptr.cast())
    }

    pub(super) fn free(ptr: *mut u8, size: usize) {
        // SAFETY: `[ptr, ptr + size)` came from `mmap` and is not used again.
        unsafe {
            munmap(ptr.cast(), size);
        }
    }

    pub(super) use platform::*;

    #[cfg(target_os = "linux")]
    mod platform {
        use super::{JitError, PROT_EXEC, PROT_READ, PROT_WRITE, c_void, map};

        const MAP_ANONYMOUS: i32 = 0x20;

        unsafe extern "C" {
            fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        }

        pub(in super::super) fn allocate(size: usize) -> Result<*mut u8, JitError> {
            map(size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS)
        }

        fn protect(ptr: *mut u8, size: usize, protection: i32) -> Result<(), JitError> {
            // SAFETY: `[ptr, ptr + size)` is a live mapping.
            match unsafe { mprotect(ptr.cast(), size, protection) } {
                0 => Ok(()),
                _ => Err(JitError::ProtectFailed),
            }
        }

        pub(in super::super) fn make_writable(ptr: *mut u8, size: usize) -> Result<(), JitError> {
            protect(ptr, size, PROT_READ | PROT_WRITE)
        }

        pub(in super::super) fn make_executable(ptr: *mut u8, size: usize) -> Result<(), JitError> {
            protect(ptr, size, PROT_READ | PROT_EXEC)
        }

        /// x86 keeps its instruction fetches coherent with stores.
        pub(in super::super) fn sync_instructions(_code: &[u8]) {}

        pub(in super::super) fn allow_execution() {}
    }

    #[cfg(target_os = "macos")]
    mod platform {
        use super::{JitError, PROT_EXEC, PROT_READ, PROT_WRITE, c_void, map};

        const MAP_ANON: i32 = 0x1000;
        const MAP_JIT: i32 = 0x800;

        unsafe extern "C" {
            fn pthread_jit_write_protect_np(enabled: i32);
            fn sys_icache_invalidate(start: *mut c_void, len: usize);
        }

        pub(in super::super) fn allocate(size: usize) -> Result<*mut u8, JitError> {
            map(size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_JIT)
        }

        pub(in super::super) fn make_writable(_: *mut u8, _: usize) -> Result<(), JitError> {
            // SAFETY: affects only what this thread may do with MAP_JIT pages.
            unsafe { pthread_jit_write_protect_np(0) };
            Ok(())
        }

        pub(in super::super) fn make_executable(_: *mut u8, _: usize) -> Result<(), JitError> {
            allow_execution();
            Ok(())
        }

        pub(in super::super) fn sync_instructions(code: &[u8]) {
            // SAFETY: the range is live memory of this process.
            unsafe { sys_icache_invalidate(code.as_ptr().cast_mut().cast(), code.len()) };
        }

        pub(in super::super) fn allow_execution() {
            // SAFETY: affects only what this thread may do with MAP_JIT pages.
            unsafe { pthread_jit_write_protect_np(1) };
        }
    }
}

/// Never reached: [`CodeSlab::allocate`] refuses the host first.
#[cfg(not(any(
    all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_os = "linux", windows)
    ),
    all(target_arch = "aarch64", target_os = "macos"),
)))]
mod os {
    use super::JitError;

    pub(super) fn allocate(_: usize) -> Result<*mut u8, JitError> {
        Err(JitError::UnsupportedHost)
    }

    pub(super) fn make_writable(_: *mut u8, _: usize) -> Result<(), JitError> {
        Err(JitError::UnsupportedHost)
    }

    pub(super) fn make_executable(_: *mut u8, _: usize) -> Result<(), JitError> {
        Err(JitError::UnsupportedHost)
    }

    pub(super) fn sync_instructions(_: &[u8]) {}

    pub(super) fn allow_execution() {}

    pub(super) fn free(_: *mut u8, _: usize) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slab_past_the_reach_of_a_branch_is_refused() {
        if !HOST_SUPPORTED {
            return;
        }
        for requested in [MAX_SLAB_BYTES + 1, usize::MAX] {
            assert_eq!(
                CodeSlab::allocate(requested).err(),
                Some(JitError::SlabTooLarge {
                    requested,
                    max: MAX_SLAB_BYTES
                })
            );
        }
    }

    #[test]
    fn a_full_slab_refuses_and_keeps_what_it_has() {
        let Ok(mut slab) = CodeSlab::allocate(1) else {
            assert!(!HOST_SUPPORTED);
            return;
        };
        let at = slab.reserve(PAGE - 8).unwrap();
        slab.write(at, &vec![0; PAGE - 8], &[]).unwrap();
        assert_eq!(
            slab.reserve(1),
            Err(JitError::SlabFull {
                requested: 1,
                remaining: 8
            })
        );
        assert_eq!(slab.used(), PAGE - 8);
        slab.clear();
        assert_eq!(slab.reserve(PAGE), Ok(0));
    }
}
