//! Direct-mapped L1 inline Software TLB (`4096 × 32 B = 128 KiB`).
//!
//! Host register `R14` holds `*mut TlbEntry` pointing to `entries[0]`.
//! Each guest `LOAD`/`STORE` fast path performs:
//! 1. `idx = ((va >> 12) & SOFT_TLB_MASK) << 5`
//! 2. `cmp [R14 + idx + read_tag/write_tag], (va & !0xFFF)`
//! 3. `jne slow_path`
//! 4. `mov dst, [R14 + idx + hva_addend] + va` (via `add`/`mov` — 0 calls!)

pub const SOFT_TLB_ENTRIES: usize = 4096;
pub const SOFT_TLB_MASK: usize = SOFT_TLB_ENTRIES - 1;
pub const TLB_INVALID_TAG: u64 = u64::MAX;
pub const TLB_FLAG_GLOBAL: u64 = 1 << 0;

/// Single 32-byte direct-mapped SoftTLB entry (matches x86-64 `shl idx, 5`).
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug)]
pub struct TlbEntry {
    pub read_tag: u64,
    pub write_tag: u64,
    /// `host_page_ptr.wrapping_sub(guest_page_base)` so `hva = hva_addend.wrapping_add(guest_va)`.
    pub hva_addend: u64,
    pub flags: u64,
}

impl Default for TlbEntry {
    fn default() -> Self {
        Self::INVALID
    }
}

impl TlbEntry {
    pub const INVALID: Self = Self {
        read_tag: TLB_INVALID_TAG,
        write_tag: TLB_INVALID_TAG,
        hva_addend: 0,
        flags: 0,
    };

    pub const OFFSET_READ_TAG: i32 = 0;
    pub const OFFSET_WRITE_TAG: i32 = 8;
    pub const OFFSET_HVA_ADDEND: i32 = 16;
    pub const SIZE: usize = 32;
}

const _: () = assert!(core::mem::size_of::<TlbEntry>() == TlbEntry::SIZE);

/// L1 direct-mapped SoftTLB table owned by a single vCPU / JIT instance.
pub struct SoftTlb {
    entries: Box<[TlbEntry]>,
    pub hits: u64,
    pub misses: u64,
}

impl Default for SoftTlb {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftTlb {
    pub fn new() -> Self {
        Self {
            entries: vec![TlbEntry::INVALID; SOFT_TLB_ENTRIES].into_boxed_slice(),
            hits: 0,
            misses: 0,
        }
    }

    #[inline]
    pub fn index_of(guest_va: u64) -> usize {
        ((guest_va >> 12) as usize) & SOFT_TLB_MASK
    }

    /// Raw pointer to `entries[0]` (pinned in host register `R14`).
    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut TlbEntry {
        self.entries.as_mut_ptr()
    }

    /// Populate one 4 KiB page translation into the direct-mapped slot.
    pub fn insert(&mut self, guest_page: u64, host_page_addr: usize, writable: bool, global: bool) {
        let aligned = guest_page & !0xFFF;
        let idx = Self::index_of(aligned);
        let addend = (host_page_addr as u64).wrapping_sub(aligned);
        self.entries[idx] = TlbEntry {
            read_tag: aligned,
            write_tag: if writable { aligned } else { TLB_INVALID_TAG },
            hva_addend: addend,
            flags: if global { TLB_FLAG_GLOBAL } else { 0 },
        };
    }

    /// Lookup a guest virtual address for reading or writing.
    pub fn lookup(&mut self, guest_va: u64, is_write: bool) -> Option<u64> {
        let page = guest_va & !0xFFF;
        let entry = self.entries[Self::index_of(page)];
        let tag = if is_write {
            entry.write_tag
        } else {
            entry.read_tag
        };
        if tag == page {
            self.hits += 1;
            Some(entry.hva_addend.wrapping_add(guest_va))
        } else {
            self.misses += 1;
            None
        }
    }

    pub fn invalidate_page(&mut self, guest_va: u64) {
        let page = guest_va & !0xFFF;
        let idx = Self::index_of(page);
        if self.entries[idx].read_tag == page || self.entries[idx].write_tag == page {
            self.entries[idx] = TlbEntry::INVALID;
        }
    }

    pub fn flush_all(&mut self) {
        self.entries.fill(TlbEntry::INVALID);
    }

    pub fn flush_non_global(&mut self) {
        for e in &mut self.entries {
            if (e.flags & TLB_FLAG_GLOBAL) == 0 {
                *e = TlbEntry::INVALID;
            }
        }
    }

    pub fn hit_rate(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soft_tlb_fast_path_permissions_and_invalidation() {
        let mut tlb = SoftTlb::new();
        let host_buf = vec![0xAAu8; 4096];
        let host_base = host_buf.as_ptr() as usize;

        tlb.insert(0x0040_0000, host_base, false, false);
        assert_eq!(
            tlb.lookup(0x0040_0123, false),
            Some((host_base + 0x123) as u64)
        );
        // Read-only entry misses on write.
        assert_eq!(tlb.lookup(0x0040_0123, true), None);

        // Global entry survives non-global flush, cleared by full flush.
        tlb.insert(0xFFFF_8000_0000_0000, host_base, true, true);
        tlb.flush_non_global();
        assert_eq!(tlb.lookup(0x0040_0000, false), None);
        assert!(tlb.lookup(0xFFFF_8000_0000_0010, true).is_some());
        tlb.flush_all();
        assert_eq!(tlb.lookup(0xFFFF_8000_0000_0010, true), None);
    }
}
