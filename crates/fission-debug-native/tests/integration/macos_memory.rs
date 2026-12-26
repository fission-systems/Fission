//! The macOS memory backend against this test's own process.

#![cfg(target_os = "macos")]

use fission_debug_native::macos::MacOSMemory;
use fission_dynamic::debug::memory::{
    MemoryError, MemoryGapReason, MemoryManager, SparseByte, SparseReadOptions,
};

#[test]
fn native_self_process_read_and_sparse_capture_distinguish_zeros_holes_and_denied_pages() {
    unsafe extern "C" {
        fn mmap(
            addr: *mut std::ffi::c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut std::ffi::c_void;
        fn munmap(addr: *mut std::ffi::c_void, len: usize) -> i32;
        fn mprotect(addr: *mut std::ffi::c_void, len: usize, prot: i32) -> i32;
        fn getpagesize() -> i32;
    }
    const PROT_NONE: i32 = 0;
    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const MAP_PRIVATE: i32 = 0x0002;
    const MAP_ANON: i32 = 0x1000;
    const MAP_FAILED: *mut std::ffi::c_void = !0usize as *mut std::ffi::c_void;

    let page = unsafe { getpagesize() } as usize;
    assert!(page >= 4096);

    // Allocate 4 contiguous RW pages:
    // page 0: genuine zeros + sentinel bytes at tail
    // page 1: munmap -> unmapped hole
    // page 2: mprotect(PROT_NONE) -> access denied
    // page 3: nonzero pattern readable after gaps
    let base_ptr = unsafe {
        mmap(
            std::ptr::null_mut(),
            page * 4,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANON,
            -1,
            0,
        )
    };
    assert_ne!(base_ptr, MAP_FAILED, "mmap failed");

    struct MmapGuard {
        base: usize,
        page: usize,
        page1_unmapped: bool,
    }
    impl Drop for MmapGuard {
        fn drop(&mut self) {
            unsafe {
                munmap(self.base as *mut _, self.page);
                if !self.page1_unmapped {
                    munmap((self.base + self.page) as *mut _, self.page);
                }
                munmap((self.base + self.page * 2) as *mut _, self.page);
                munmap((self.base + self.page * 3) as *mut _, self.page);
            }
        }
    }

    let base = base_ptr as u64;
    let mut guard = MmapGuard {
        base: base_ptr as usize,
        page,
        page1_unmapped: false,
    };

    unsafe {
        let p0 = std::slice::from_raw_parts_mut(base_ptr as *mut u8, page);
        p0.fill(0x00);
        p0[page - 4..].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        let p3_ptr = (base_ptr as usize + page * 3) as *mut u8;
        let p3 = std::slice::from_raw_parts_mut(p3_ptr, page);
        p3.fill(0x5a);
        p3[0] = 0x00;

        assert_eq!(munmap((base_ptr as usize + page) as *mut _, page), 0);
        guard.page1_unmapped = true;

        assert_eq!(
            mprotect((base_ptr as usize + page * 2) as *mut _, page, PROT_NONE),
            0
        );
    }

    let mut mem = MemoryManager::with_backend(MacOSMemory::new());
    mem.open_process(std::process::id())
        .expect("open self task port");

    // Exact read on genuinely zeroed memory succeeds and preserves zeros.
    let zeros = mem.read(base, 16).expect("read genuine zeros on page 0");
    assert_eq!(zeros, vec![0u8; 16]);
    assert_eq!(mem.read_u32(base).unwrap(), 0);

    // Exact read crossing page 0 -> unmapped page 1 must fail cleanly (no zero padding).
    let boundary_err = mem
        .read(base + page as u64 - 4, 8)
        .expect_err("crossing into unmapped page must fail");
    assert!(
        matches!(
            boundary_err,
            MemoryError::Unmapped { .. }
                | MemoryError::ShortRead { .. }
                | MemoryError::ReadFailed { .. }
        ),
        "{boundary_err:?}"
    );

    // Sparse acquisition captures page 0 + page 3 and tags page 1 & page 2 gaps accurately.
    let capture = mem
        .read_sparse(
            base,
            page * 4,
            SparseReadOptions {
                page_size: page,
                ..SparseReadOptions::default()
            },
        )
        .expect("sparse read self memory");

    assert_eq!(capture.coverage().requested_bytes, (page * 4) as u64);
    assert_eq!(capture.coverage().observed_bytes, (page * 2) as u64);
    assert_eq!(capture.coverage().missing_bytes, (page * 2) as u64);
    assert_eq!(capture.byte_at(base), Some(SparseByte::Observed(0x00)));
    assert_eq!(
        capture.byte_at(base + page as u64 - 1),
        Some(SparseByte::Observed(0xef))
    );
    assert_eq!(
        capture.byte_at(base + page as u64),
        Some(SparseByte::Missing(&MemoryGapReason::Unmapped))
    );
    assert_eq!(
        capture.byte_at(base + (page * 2) as u64),
        Some(SparseByte::Missing(&MemoryGapReason::Denied))
    );
    assert_eq!(
        capture.byte_at(base + (page * 3) as u64),
        Some(SparseByte::Observed(0x00))
    );
    assert_eq!(
        capture.byte_at(base + (page * 3) as u64 + 1),
        Some(SparseByte::Observed(0x5a))
    );
}
