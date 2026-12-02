//! JIT translation-block cache with page invalidation and hard-chain slots.
//!
//! Hard chaining (QEMU-inspired): a **global** table maps guest entry PC →
//! host function pointer (`AtomicUsize`). Any TB exit to that PC can hard-chain
//! (fallthrough **or** absolute branch/call), without a soft lookup once linked.
//!
//! The run loop calls whatever host pointer the cache holds, so publishing one
//! is `unsafe` and the tables are private. Safe code cannot make the emulator
//! jump to an arbitrary address:
//!
//! ```compile_fail,E0133
//! use fission_emulator::jit::cache::{JitBlock, JitCache};
//! let block = JitBlock {
//!     guest_pc: 0x1000,
//!     host_func_ptr: 0x10 as *const u8,
//!     block_size: 4,
//!     guest_insns: 1,
//!     next_pc: None,
//!     pages: vec![0x1000],
//!     abs_exit_targets: Vec::new(),
//! };
//! JitCache::new().insert(0x1000, std::sync::Arc::new(block));
//! ```
//!
//! ```compile_fail,E0616
//! use fission_emulator::jit::cache::JitCache;
//! let cache = JitCache::new();
//! assert_eq!(cache.blocks.read().unwrap().len(), 0);
//! ```

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

/// Guest addresses hashed with one multiply instead of SipHash: the keys are
/// guest PCs and page bases the guest cannot choose to collide on any more
/// than it can choose its own code layout, and the run loop hashes one or two
/// of them per block.
#[derive(Default, Clone, Copy)]
pub struct PcHasher(u64);

impl std::hash::Hasher for PcHasher {
    fn finish(&self) -> u64 {
        // A product's low bits depend only on the key's low bits, and a page
        // base's are all zero: bring the well-mixed high bits down.
        self.0.rotate_left(26)
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0.rotate_left(5) ^ n).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

type HashMap<K, V> = std::collections::HashMap<K, V, std::hash::BuildHasherDefault<PcHasher>>;

/// One compiled host translation block (may cover multiple guest instructions).
pub struct JitBlock {
    /// First guest PC covered by this block.
    pub guest_pc: u64,
    pub host_func_ptr: *const u8,
    /// Total guest bytes covered (sum of insn lengths).
    pub block_size: usize,
    /// Number of guest instructions in the TB.
    pub guest_insns: u32,
    /// Fall-through next PC if the TB ends without an absolute branch (hint).
    pub next_pc: Option<u64>,
    /// Guest pages touched by the TB (for SMC invalidation).
    pub pages: Vec<u64>,
    /// Known absolute exit targets seen while compiling (for documentation/metrics).
    pub abs_exit_targets: Vec<u64>,
}

// SAFETY: `host_func_ptr` points to finalized executable machine code owned by
// the `Emulator`'s `JITModule` for as long as the block stays in `JitCache`; the
// generated code bytes are immutable once published.
unsafe impl Send for JitBlock {}
// SAFETY: Shared references to `JitBlock` only expose immutable metadata and the
// thread-safe finalized code entry point.
unsafe impl Sync for JitBlock {}

/// Guest PC → host block map with page-level invalidation and global hard-chain table.
pub struct JitCache {
    blocks: RwLock<HashMap<u64, Arc<JitBlock>>>,
    /// Page base → list of TB entry PCs intersecting that page.
    page_to_blocks: RwLock<HashMap<u64, Vec<u64>>>,
    /// Guest entry PC → hard-chain slot (host `*const u8` as usize, 0 = unresolved).
    /// Shared by fallthrough and absolute exits targeting this PC.
    chain_table: RwLock<HashMap<u64, Arc<AtomicUsize>>>,
    /// Revision metadata for active cached blocks, cleared on page/cache invalidation.
    block_revisions: RwLock<HashMap<u64, crate::observe::CodeRevisionId>>,
    /// Monotonic mapping/invalidation epoch incremented on page invalidation or flush.
    epoch: AtomicU64,
    /// Decoded (lifted) blocks for the interpreter, keyed by entry PC, with
    /// the pages they cover. Shares `page_to_blocks`, so every invalidation
    /// that drops a compiled block drops a decoded one too.
    decoded: RwLock<HashMap<u64, (Arc<crate::interp::PreparedBlock>, Vec<u64>)>>,
    /// Pages [`Self::invalidate_page`] was called for since the last
    /// [`Self::drop_blocks_on_written_pages`]: executable pages the guest
    /// wrote to.
    written_pages: std::sync::Mutex<std::collections::BTreeSet<u64>>,
}

impl JitCache {
    pub fn new() -> Self {
        Self {
            blocks: RwLock::new(HashMap::default()),
            page_to_blocks: RwLock::new(HashMap::default()),
            chain_table: RwLock::new(HashMap::default()),
            block_revisions: RwLock::new(HashMap::default()),
            epoch: AtomicU64::new(1),
            decoded: RwLock::new(HashMap::default()),
            written_pages: std::sync::Mutex::new(std::collections::BTreeSet::new()),
        }
    }

    /// Monotonic mapping/cache invalidation epoch (starts at 1).
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub fn set_block_revision(&self, pc: u64, revision: crate::observe::CodeRevisionId) {
        self.block_revisions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pc, revision);
    }

    pub fn block_revision(&self, pc: u64) -> Option<crate::observe::CodeRevisionId> {
        self.block_revisions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pc)
            .copied()
    }

    pub fn lookup(&self, pc: u64) -> Option<Arc<JitBlock>> {
        self.blocks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pc)
            .cloned()
    }

    /// The decoded block entered at `pc`, if one is cached.
    pub fn lookup_decoded(&self, pc: u64) -> Option<Arc<crate::interp::PreparedBlock>> {
        self.decoded
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pc)
            .map(|(insns, _)| insns.clone())
    }

    /// Cache a decoded block under its entry PC.
    pub fn insert_decoded(&self, pc: u64, insns: Arc<crate::interp::PreparedBlock>) {
        let mut pages: Vec<u64> = Vec::new();
        for insn in insns.insns.iter() {
            let first = insn.pc & !0xFFF;
            let last = insn.pc.wrapping_add(u64::from(insn.len.max(1)) - 1) & !0xFFF;
            for p in [first, last] {
                if !pages.contains(&p) {
                    pages.push(p);
                }
            }
        }
        let mut ptb = self
            .page_to_blocks
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for p in &pages {
            let list = ptb.entry(*p).or_default();
            if !list.contains(&pc) {
                list.push(pc);
            }
        }
        self.decoded
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pc, (insns, pages));
    }

    /// Whether any cached block (compiled or decoded) covers `page`.
    pub fn has_page(&self, page: u64) -> bool {
        self.page_to_blocks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&page)
    }

    /// Get or create the hard-chain slot for a guest PC.
    pub fn chain_slot(&self, pc: u64) -> Arc<AtomicUsize> {
        let mut table = self.chain_table.write().unwrap_or_else(|e| e.into_inner());
        table
            .entry(pc)
            .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
            .clone()
    }

    /// Load host function for hard chain, if resolved.
    pub fn hard_chain_host(&self, pc: u64) -> Option<*const u8> {
        let table = self.chain_table.read().unwrap_or_else(|e| e.into_inner());
        let slot = table.get(&pc)?;
        let host = slot.load(Ordering::Acquire);
        if host == 0 {
            None
        } else {
            Some(host as *const u8)
        }
    }

    /// Insert a TB and publish its host entry into the global chain table.
    /// Null host function pointers are rejected so they can never be called.
    ///
    /// # Safety
    ///
    /// `block.host_func_ptr` must be the entry of finalized machine code with
    /// the signature `extern "C" fn(*mut Emulator) -> u64`, honouring the
    /// [`crate::jit::callbacks`] contract, and must stay valid for as long as
    /// the block can be looked up or hard-chained to. The emulator meets this
    /// with code from its own `JITModule`, which never frees code memory while
    /// the emulator lives (so invalidating a block that is still on the host
    /// stack cannot leave a dangling return address). The run loop and the
    /// chaining callbacks call the pointer without further checks.
    pub unsafe fn insert(&self, pc: u64, block: Arc<JitBlock>) {
        if block.host_func_ptr.is_null() {
            tracing::error!("JITCache::insert: rejecting null host_func_ptr at guest PC {pc:#x}");
            return;
        }
        let pages = block.pages.clone();
        let host = block.host_func_ptr as usize;

        // Publish hard-chain target for this entry PC (absolute + fallthrough inbound).
        self.chain_slot(pc).store(host, Ordering::Release);
        tracing::debug!(
            "JIT hard-chain: publish TB@0x{:X} host={:p}",
            pc,
            block.host_func_ptr
        );

        self.blocks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pc, block);
        let mut ptb = self
            .page_to_blocks
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for page in pages {
            ptb.entry(page).or_default().push(pc);
        }
    }

    pub fn invalidate_page(&self, page_addr: u64) {
        self.written_pages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(page_addr);
        self.drop_page(page_addr);
    }

    /// Drop the blocks on every page invalidated since the last call.
    ///
    /// A write to an executable page drops the blocks compiled from it, but
    /// blocks compiled *afterwards* are built from the written bytes and stay
    /// cached. A caller that then restores the memory image (reverting the
    /// bytes, not the cache) calls this to drop those too, without flushing
    /// blocks on pages nothing wrote to. Returns how many pages held blocks.
    pub fn drop_blocks_on_written_pages(&self) -> usize {
        let pages =
            std::mem::take(&mut *self.written_pages.lock().unwrap_or_else(|e| e.into_inner()));
        let mut dropped = 0;
        for page in pages {
            let has_blocks = self
                .page_to_blocks
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&page);
            if has_blocks {
                self.drop_page(page);
                dropped += 1;
            }
        }
        dropped
    }

    fn drop_page(&self, page_addr: u64) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let mut ptb = self
            .page_to_blocks
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut blks = self.blocks.write().unwrap_or_else(|e| e.into_inner());
        let mut revs = self
            .block_revisions
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let table = self.chain_table.read().unwrap_or_else(|e| e.into_inner());
        let mut decoded = self.decoded.write().unwrap_or_else(|e| e.into_inner());

        if let Some(pcs) = ptb.remove(&page_addr) {
            let mut removed_hosts = Vec::new();
            for pc in pcs {
                revs.remove(&pc);
                if let Some((_, pages)) = decoded.remove(&pc) {
                    for p in &pages {
                        if *p != page_addr {
                            if let Some(list) = ptb.get_mut(p) {
                                list.retain(|x| *x != pc);
                            }
                        }
                    }
                }
                if let Some(block) = blks.remove(&pc) {
                    removed_hosts.push(block.host_func_ptr as usize);
                    // Clear published chain slot for this entry.
                    if let Some(slot) = table.get(&pc) {
                        slot.store(0, Ordering::Release);
                    }
                    for p in &block.pages {
                        if *p != page_addr {
                            if let Some(list) = ptb.get_mut(p) {
                                list.retain(|x| *x != pc);
                            }
                        }
                    }
                    tracing::info!("JIT Cache: Invalidated TB at 0x{:X} due to SMC", pc);
                }
            }
            // Any other slot that still holds a removed host pointer must be cleared.
            // (Should not happen if slots are only set for their own entry PC.)
            if !removed_hosts.is_empty() {
                for (entry_pc, slot) in table.iter() {
                    let cur = slot.load(Ordering::Acquire);
                    if removed_hosts.contains(&cur) {
                        slot.store(0, Ordering::Release);
                        tracing::debug!("JIT hard-chain: cleared stale slot for 0x{:X}", entry_pc);
                    }
                }
            }
        }
    }

    /// Invalidate the blocks on every page `[addr, addr + len)` touches.
    ///
    /// The range is whatever was unmapped or re-protected, and its length is
    /// the guest's: walking it a page at a time made `munmap(p, 1 << 60)` a
    /// loop the run never came back from. So the walk is over whichever is
    /// shorter -- the pages of the range, or the pages that hold code.
    pub fn invalidate_range(&self, addr: u64, len: u64) {
        if len == 0 {
            return;
        }
        const PAGE: u64 = 0x1000;
        let first = addr & !(PAGE - 1);
        let last = addr.saturating_add(len - 1) & !(PAGE - 1);
        let span = (last - first) / PAGE + 1;
        let pages: Vec<u64> = {
            let ptb = self
                .page_to_blocks
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if span <= ptb.len() as u64 {
                (0..span)
                    .map(|i| first + i * PAGE)
                    .filter(|page| ptb.contains_key(page))
                    .collect()
            } else {
                ptb.keys()
                    .copied()
                    .filter(|page| (first..=last).contains(page))
                    .collect()
            }
        };
        self.epoch.fetch_add(1, Ordering::AcqRel);
        for page in pages {
            self.drop_page(page);
        }
    }

    /// Drop every compiled block and unpublish every chain slot.
    ///
    /// QEMU's `tb_flush`, and needed for the same reason: instrumentation is
    /// decided when a block is translated, so a block compiled before an
    /// observer subscribed carries no callbacks and would keep running
    /// uninstrumented for as long as it stays cached.
    pub fn flush_all(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.written_pages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let mut blks = self.blocks.write().unwrap_or_else(|e| e.into_inner());
        let mut ptb = self
            .page_to_blocks
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut revs = self
            .block_revisions
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let table = self.chain_table.read().unwrap_or_else(|e| e.into_inner());
        for slot in table.values() {
            slot.store(0, Ordering::Release);
        }
        let dropped = blks.len();
        blks.clear();
        self.decoded
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        ptb.clear();
        revs.clear();
        if dropped > 0 {
            tracing::info!("JIT cache: flushed {dropped} blocks (instrumentation changed)");
        }
    }

    pub fn len(&self) -> usize {
        self.blocks.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for JitCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_bases_spread_over_the_low_bits() {
        use std::hash::{BuildHasher, BuildHasherDefault};
        let build = BuildHasherDefault::<PcHasher>::default();
        let low: std::collections::HashSet<u64> = (0..256u64)
            .map(|i| build.hash_one(0x1000_0000 + i * 0x1000) & 0xFF)
            .collect();
        assert!(low.len() > 128, "only {} distinct low bytes", low.len());
    }

    #[test]
    fn rejects_null_host_func_ptr_and_clears_chain_slots_on_invalidation() {
        let cache = JitCache::new();
        // SAFETY: the null pointer is rejected; nothing is ever called.
        unsafe {
            cache.insert(
                0x1000,
                Arc::new(JitBlock {
                    guest_pc: 0x1000,
                    host_func_ptr: std::ptr::null(),
                    block_size: 4,
                    guest_insns: 1,
                    next_pc: Some(0x1004),
                    pages: vec![0x1000],
                    abs_exit_targets: Vec::new(),
                }),
            );
        }
        assert!(cache.is_empty());
        assert!(cache.lookup(0x1000).is_none());
        assert!(cache.hard_chain_host(0x1000).is_none());

        let dummy_fn: usize = 0x1234_5678;
        // SAFETY: this test only inspects and invalidates the published
        // pointer; it never calls it.
        unsafe {
            cache.insert(
                0x2000,
                Arc::new(JitBlock {
                    guest_pc: 0x2000,
                    host_func_ptr: dummy_fn as *const u8,
                    block_size: 4,
                    guest_insns: 1,
                    next_pc: Some(0x2004),
                    pages: vec![0x2000],
                    abs_exit_targets: Vec::new(),
                }),
            );
        }
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.hard_chain_host(0x2000), Some(dummy_fn as *const u8));
        cache.invalidate_range(0x2000, 0x1000);
        assert!(cache.is_empty());
        assert!(cache.hard_chain_host(0x2000).is_none());
    }

    #[test]
    fn blocks_compiled_after_a_page_write_are_dropped_on_demand_only_there() {
        let cache = JitCache::new();
        let dummy_fn: usize = 0x1234_5678;
        let block = |pc: u64| {
            Arc::new(JitBlock {
                guest_pc: pc,
                host_func_ptr: dummy_fn as *const u8,
                block_size: 4,
                guest_insns: 1,
                next_pc: Some(pc + 4),
                pages: vec![pc & !0xfff],
                abs_exit_targets: Vec::new(),
            })
        };
        // SAFETY: the pointer is only stored and compared, never called.
        unsafe {
            cache.insert(0x1000, block(0x1000));
            cache.insert(0x5000, block(0x5000));
        }
        // The guest writes page 0x1000: its block goes, then a block built
        // from the written bytes is compiled and cached.
        cache.invalidate_page(0x1000);
        assert!(cache.lookup(0x1000).is_none());
        // SAFETY: as above.
        unsafe { cache.insert(0x1100, block(0x1100)) };
        // A write to a page with no code is remembered too, and harmless.
        cache.invalidate_page(0x9000);

        assert_eq!(cache.drop_blocks_on_written_pages(), 1);
        assert!(cache.lookup(0x1100).is_none(), "block from written bytes");
        assert!(cache.lookup(0x5000).is_some(), "untouched page stays hot");
        // Drained: nothing more to drop.
        assert_eq!(cache.drop_blocks_on_written_pages(), 0);
    }
}
