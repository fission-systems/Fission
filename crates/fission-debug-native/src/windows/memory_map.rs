//! Virtual memory region enumeration for a live Windows process.
//!
//! Wraps `VirtualQueryEx` to walk the full address space and classify
//! each region by state, type, and protection.

use std::ffi::c_void;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_FREE, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, MEM_RESERVE,
    MEMORY_BASIC_INFORMATION, PAGE_PROTECTION_FLAGS, VirtualQueryEx,
};

/// Describes a single virtual-memory region in the target process.
#[derive(Debug, Clone)]
pub struct MemoryRegion {
    pub base_address: u64,
    pub allocation_base: u64,
    pub size: usize,
    pub state: MemoryState,
    pub region_type: MemoryType,
    pub protection: PAGE_PROTECTION_FLAGS,
    pub allocation_protection: PAGE_PROTECTION_FLAGS,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryState {
    Commit,
    Reserve,
    Free,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryType {
    Image,
    Mapped,
    Private,
    Unknown,
}

impl MemoryRegion {
    /// True if `address` falls inside this region.
    pub fn contains(&self, address: u64) -> bool {
        address >= self.base_address && address < self.base_address + self.size as u64
    }

    /// Base protection, with modifier bits (`PAGE_GUARD`, `PAGE_NOCACHE`,
    /// `PAGE_WRITECOMBINE`) masked off so that equality checks against the
    /// `PAGE_*` access constants are meaningful.
    fn base_protection(&self) -> u32 {
        self.protection.0 & 0xff
    }

    /// True if region is readable (any protection other than `PAGE_NOACCESS`).
    pub fn is_readable(&self) -> bool {
        use windows::Win32::System::Memory::*;
        let p = self.base_protection();
        p != PAGE_NOACCESS.0 && p != 0
    }

    /// True if region is executable (any EXECUTE protection).
    pub fn is_executable(&self) -> bool {
        use windows::Win32::System::Memory::*;
        let p = self.base_protection();
        p == PAGE_EXECUTE.0
            || p == PAGE_EXECUTE_READ.0
            || p == PAGE_EXECUTE_READWRITE.0
            || p == PAGE_EXECUTE_WRITECOPY.0
    }

    /// True if region is writable (any WRITE protection).
    pub fn is_writable(&self) -> bool {
        use windows::Win32::System::Memory::*;
        let p = self.base_protection();
        p == PAGE_READWRITE.0
            || p == PAGE_EXECUTE_READWRITE.0
            || p == PAGE_WRITECOPY.0
            || p == PAGE_EXECUTE_WRITECOPY.0
    }

    /// True if region is both writable and executable (common in packers / self-modifying code).
    pub fn is_writable_executable(&self) -> bool {
        self.is_writable() && self.is_executable()
    }
}

/// Walk the entire virtual address space of `process` and return every region.
pub fn enumerate_memory_regions(process: HANDLE) -> Vec<MemoryRegion> {
    let mut regions = Vec::new();
    let mut address: u64 = 0;

    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `process` is the open process handle passed by the caller. `mbi` is a local out-
        // structure and the length passed is `size_of::<MEMORY_BASIC_INFORMATION>()`. `address`
        // names memory in the debuggee and is passed as an integer-cast pointer, never dereferenced
        // here.
        let size = unsafe {
            VirtualQueryEx(
                process,
                Some(address as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };

        if size == 0 {
            break;
        }

        regions.push(MemoryRegion {
            base_address: mbi.BaseAddress as u64,
            allocation_base: mbi.AllocationBase as u64,
            size: mbi.RegionSize,
            state: match mbi.State {
                MEM_COMMIT => MemoryState::Commit,
                MEM_RESERVE => MemoryState::Reserve,
                MEM_FREE => MemoryState::Free,
                _ => MemoryState::Unknown,
            },
            region_type: match mbi.Type {
                MEM_IMAGE => MemoryType::Image,
                MEM_MAPPED => MemoryType::Mapped,
                MEM_PRIVATE => MemoryType::Private,
                _ => MemoryType::Unknown,
            },
            protection: mbi.Protect,
            allocation_protection: mbi.AllocationProtect,
        });

        // Advance past this region
        let next = (mbi.BaseAddress as u64) + mbi.RegionSize as u64;
        if next <= address {
            break; // Overflow or stuck
        }
        address = next;
    }

    regions
}

/// Return only committed executable regions.
pub fn find_executable_regions(process: HANDLE) -> Vec<MemoryRegion> {
    enumerate_memory_regions(process)
        .into_iter()
        .filter(|r| r.state == MemoryState::Commit && r.is_executable())
        .collect()
}

/// Return committed regions that are both writable and executable.
pub fn find_writable_executable_regions(process: HANDLE) -> Vec<MemoryRegion> {
    enumerate_memory_regions(process)
        .into_iter()
        .filter(|r| r.state == MemoryState::Commit && r.is_writable_executable())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Memory::{
        PAGE_EXECUTE_READ, PAGE_GUARD, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READONLY,
        PAGE_READWRITE,
    };

    fn region(protection: PAGE_PROTECTION_FLAGS) -> MemoryRegion {
        MemoryRegion {
            base_address: 0x1000,
            allocation_base: 0x1000,
            size: 0x1000,
            state: MemoryState::Commit,
            region_type: MemoryType::Private,
            protection,
            allocation_protection: protection,
        }
    }

    #[test]
    fn readable_protection_is_reported_for_real_page_flags() {
        assert!(region(PAGE_READONLY).is_readable());
        assert!(region(PAGE_READWRITE).is_readable());
        assert!(region(PAGE_EXECUTE_READ).is_readable());
        assert!(!region(PAGE_NOACCESS).is_readable());
    }

    #[test]
    fn modifier_bits_do_not_hide_access_rights() {
        let guarded = region(PAGE_PROTECTION_FLAGS(PAGE_READWRITE.0 | PAGE_GUARD.0));
        assert!(guarded.is_readable());
        assert!(guarded.is_writable());
        assert!(!guarded.is_executable());
    }
}
