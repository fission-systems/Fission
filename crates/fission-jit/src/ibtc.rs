//! Direct-mapped Indirect Branch Translation Cache (IBTC, `4096 × 16 B = 64 KiB`).
//!
//! Eliminates Rust dispatcher round-trips on hot `RET` / `CALL reg` / `JMP [mem]`
//! instructions by jumping straight to the target block's post-prologue
//! `chain_entry_ptr` (which still enforces the cycle-budget check).
//!
//! # Safety invariant
//! `native_ptr` points into a [`crate::exec_mem::CodeSlab`]; call [`IbtcTable::clear`]
//! whenever the owning [`crate::chain::BlockRegistry`] flushes its slab.

pub const IBTC_ENTRIES: usize = 4096;
pub const IBTC_MASK: usize = IBTC_ENTRIES - 1;
pub const IBTC_INVALID_PC: u64 = u64::MAX;

/// Single 16-byte direct-mapped IBTC slot (matches x86-64 `shl idx, 4`).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug)]
pub struct IbtcEntry {
    pub guest_pc: u64,
    pub native_ptr: usize,
}

impl Default for IbtcEntry {
    fn default() -> Self {
        Self::INVALID
    }
}

impl IbtcEntry {
    pub const INVALID: Self = Self {
        guest_pc: IBTC_INVALID_PC,
        native_ptr: 0,
    };

    pub const OFFSET_GUEST_PC: i32 = 0;
    pub const OFFSET_NATIVE_PTR: i32 = 8;
    pub const SIZE: usize = 16;
}

const _: () = assert!(core::mem::size_of::<IbtcEntry>() == IbtcEntry::SIZE);

/// L1 direct-mapped cache mapping dynamic guest PCs to native chain entry pointers.
pub struct IbtcTable {
    entries: Box<[IbtcEntry]>,
    pub hits: u64,
    pub misses: u64,
}

impl Default for IbtcTable {
    fn default() -> Self {
        Self::new()
    }
}

impl IbtcTable {
    pub fn new() -> Self {
        Self {
            entries: vec![IbtcEntry::INVALID; IBTC_ENTRIES].into_boxed_slice(),
            hits: 0,
            misses: 0,
        }
    }

    #[inline]
    pub fn index_of(guest_pc: u64) -> usize {
        ((guest_pc >> 1) as usize) & IBTC_MASK
    }

    /// Raw pointer to `entries[0]`, stored in [`crate::context::JitContext::ibtc_ptr`].
    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut IbtcEntry {
        self.entries.as_mut_ptr()
    }

    #[inline]
    pub fn insert(&mut self, guest_pc: u64, native_chain_entry: usize) {
        if guest_pc == IBTC_INVALID_PC || native_chain_entry == 0 {
            return;
        }
        let idx = Self::index_of(guest_pc);
        self.entries[idx] = IbtcEntry {
            guest_pc,
            native_ptr: native_chain_entry,
        };
    }

    #[inline]
    pub fn lookup(&mut self, guest_pc: u64) -> Option<usize> {
        let entry = self.entries[Self::index_of(guest_pc)];
        if entry.guest_pc == guest_pc && entry.native_ptr != 0 {
            self.hits += 1;
            Some(entry.native_ptr)
        } else {
            self.misses += 1;
            None
        }
    }

    #[inline]
    pub fn invalidate(&mut self, guest_pc: u64) {
        let idx = Self::index_of(guest_pc);
        if self.entries[idx].guest_pc == guest_pc {
            self.entries[idx] = IbtcEntry::INVALID;
        }
    }

    pub fn clear(&mut self) {
        self.entries.fill(IbtcEntry::INVALID);
        self.hits = 0;
        self.misses = 0;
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
    fn ibtc_insert_lookup_invalidate_and_clear() {
        let mut ibtc = IbtcTable::new();
        assert_eq!(ibtc.lookup(0x1400_0100), None);
        ibtc.insert(0x1400_0100, 0x7FF0_0020);
        assert_eq!(ibtc.lookup(0x1400_0100), Some(0x7FF0_0020));
        assert_eq!(ibtc.lookup(0x1400_0102), None);
        ibtc.invalidate(0x1400_0100);
        assert_eq!(ibtc.lookup(0x1400_0100), None);
        ibtc.insert(0x1400_0200, 0x7FF0_0040);
        ibtc.clear();
        assert_eq!(ibtc.lookup(0x1400_0200), None);
        // Invalid sentinel PC is ignored.
        ibtc.insert(IBTC_INVALID_PC, 0x7FF0_0080);
        assert_eq!(ibtc.lookup(IBTC_INVALID_PC), None);
    }
}
