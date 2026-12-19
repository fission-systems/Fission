//! Decoded translation blocks, by entry PC, with page-level invalidation.
//!
//! Decoding and lifting a block costs far more than interpreting it once, so
//! a block is decoded the first time it runs and kept. Anything that can make
//! a kept block wrong drops it: a write into a page it came from
//! (self-modifying code, `mprotect`, `munmap`), and anything that changes how
//! a block is cut or decoded (breakpoints, watchpoints, observers, the decode
//! context) flushes the whole cache.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::interp::PreparedBlock;

/// A cached translation's identity: entry PC and the decode context it was
/// decoded under.
///
/// The same bytes at one address can decode to different instructions under a
/// different SLEIGH context -- ARM/Thumb interworking, a Thumb IT block's
/// `condit`, Blackfin hardware-loop `lpend` -- so the address alone is not a
/// key. `None` is the common no-context case (x86, AArch64); a context whose
/// mask is empty is the same as `None`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct BlockKey {
    pub pc: u64,
    pub context: Option<fission_sleigh::runtime::PackedContextOverride>,
}

impl BlockKey {
    pub fn new(pc: u64, context: Option<fission_sleigh::runtime::PackedContextOverride>) -> Self {
        Self {
            pc,
            context: context.filter(|c| !c.mask().is_zero()),
        }
    }
}

impl std::hash::Hash for BlockKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u64(self.pc);
        match self.context {
            None => state.write_u8(0),
            Some(context) => {
                state.write_u8(1);
                for &word in context.context().words() {
                    state.write_u32(word);
                }
                for &word in context.mask().words() {
                    state.write_u32(word);
                }
            }
        }
    }
}

/// Bound the number of retained translations even when every guest PC is new.
/// A block is only a decoded copy: evicting it never changes guest state.
const MAX_CACHED_BLOCKS: usize = 8192;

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

/// A map keyed by guest addresses, hashed with [`PcHasher`].
pub(crate) type PcHashMap<K, V> =
    std::collections::HashMap<K, V, std::hash::BuildHasherDefault<PcHasher>>;
type HashMap<K, V> = PcHashMap<K, V>;

/// A set of guest addresses hashed with [`PcHasher`]: for membership tests
/// made once per block, where a `BTreeSet` walk showed up in profiles.
pub type PcHashSet = std::collections::HashSet<u64, std::hash::BuildHasherDefault<PcHasher>>;

/// Guest PC and decode context → decoded block, with page → blocks for
/// invalidation.
#[derive(Default)]
pub struct BlockCache {
    blocks: HashMap<BlockKey, (Arc<PreparedBlock>, Vec<u64>)>,
    /// Entry PC → the keys cached for it (one per decode context).
    by_pc: HashMap<u64, Vec<BlockKey>>,
    /// Page base → entry PCs of the blocks with an instruction on that page.
    page_to_blocks: HashMap<u64, Vec<u64>>,
    /// Revision metadata for cached blocks, cleared with them.
    block_revisions: HashMap<BlockKey, crate::observe::CodeRevisionId>,
    /// Monotonic mapping/invalidation epoch, bumped on every invalidation.
    epoch: AtomicU64,
    /// Pages [`Self::invalidate_page`] was called for since the last
    /// [`Self::drop_blocks_on_written_pages`]: executable pages the guest
    /// wrote to.
    written_pages: std::collections::BTreeSet<u64>,
    /// Pages that gained their first cached block since the last
    /// [`Self::drop_blocks_for_restore`]. A run can map code and decode it;
    /// after the memory image is restored the page may be gone or hold
    /// something else, and nothing wrote to it from the restored image's
    /// point of view.
    new_pages: std::collections::BTreeSet<u64>,
}

impl BlockCache {
    pub fn new() -> Self {
        Self {
            epoch: AtomicU64::new(1),
            ..Self::default()
        }
    }

    /// Monotonic mapping/cache invalidation epoch (starts at 1).
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub fn set_block_revision(
        &mut self,
        pc: u64,
        context: Option<fission_sleigh::runtime::PackedContextOverride>,
        revision: crate::observe::CodeRevisionId,
    ) {
        self.block_revisions
            .insert(BlockKey::new(pc, context), revision);
    }

    pub fn block_revision(
        &self,
        pc: u64,
        context: Option<fission_sleigh::runtime::PackedContextOverride>,
    ) -> Option<crate::observe::CodeRevisionId> {
        self.block_revisions
            .get(&BlockKey::new(pc, context))
            .copied()
    }

    /// The decoded block entered at `pc` under `context`, if one is cached.
    pub fn lookup(
        &self,
        pc: u64,
        context: Option<fission_sleigh::runtime::PackedContextOverride>,
    ) -> Option<Arc<PreparedBlock>> {
        self.blocks
            .get(&BlockKey::new(pc, context))
            .map(|(block, _)| block.clone())
    }

    /// Whether a block is cached at `pc` under any context.
    pub fn contains(&self, pc: u64) -> bool {
        self.by_pc.contains_key(&pc)
    }

    /// Cache a decoded block under its entry PC and decode context.
    pub fn insert(
        &mut self,
        pc: u64,
        context: Option<fission_sleigh::runtime::PackedContextOverride>,
        block: Arc<PreparedBlock>,
    ) {
        let key = BlockKey::new(pc, context);
        if self.blocks.len() >= MAX_CACHED_BLOCKS && !self.blocks.contains_key(&key) {
            // Amortize maintenance by dropping translations in a batch.
            // Unlike invalidation, this does not change the code or mapping
            // epoch. Keep written-page history: a block decoded after this
            // eviction can still be stale when the original image is restored.
            self.blocks.clear();
            self.by_pc.clear();
            self.page_to_blocks.clear();
            self.block_revisions.clear();
            self.new_pages.clear();
        }
        let entry = self.by_pc.entry(pc).or_default();
        if !entry.contains(&key) {
            entry.push(key);
        }
        let mut pages: Vec<u64> = Vec::new();
        for insn in &block.insns {
            let first = insn.pc & !0xFFF;
            let last = insn.pc.wrapping_add(u64::from(insn.len.max(1)) - 1) & !0xFFF;
            for page in [first, last] {
                if !pages.contains(&page) {
                    pages.push(page);
                }
            }
        }
        for page in &pages {
            if !self.page_to_blocks.contains_key(page) {
                self.new_pages.insert(*page);
            }
            let list = self.page_to_blocks.entry(*page).or_default();
            if !list.contains(&pc) {
                list.push(pc);
            }
        }
        self.blocks.insert(key, (block, pages));
    }

    /// Whether any cached block has an instruction on `page`.
    pub fn has_page(&self, page: u64) -> bool {
        self.page_to_blocks.contains_key(&page)
    }

    /// Drop every block with an instruction on the page at `page_addr`, and
    /// remember the page as written.
    pub fn invalidate_page(&mut self, page_addr: u64) {
        self.written_pages.insert(page_addr);
        self.drop_page(page_addr);
    }

    /// A guest store reached the executable page at `page_addr`.
    ///
    /// Remembered whether or not a block is cached there yet: blocks decoded
    /// from the written bytes later in the run are as stale, once the image
    /// is restored, as blocks decoded before the write.
    pub fn note_exec_write(&mut self, page_addr: u64) {
        if self.page_to_blocks.contains_key(&page_addr) {
            self.invalidate_page(page_addr);
        } else {
            self.written_pages.insert(page_addr);
        }
    }

    /// Drop every block that may not match a memory image about to be
    /// restored: blocks on pages the run wrote to, and blocks on pages first
    /// decoded during the run that `is_exec` (asked of the image being
    /// restored) says are not executable there. Everything else stays hot,
    /// which is what makes restoring the same image thousands of times cheap.
    ///
    /// Returns how many pages were dropped.
    pub fn drop_blocks_for_restore(&mut self, is_exec: impl Fn(u64) -> bool) -> usize {
        let mut dropped = self.drop_blocks_on_written_pages();
        for page in std::mem::take(&mut self.new_pages) {
            if self.page_to_blocks.contains_key(&page) && !is_exec(page) {
                self.drop_page(page);
                dropped += 1;
            }
        }
        dropped
    }

    /// Drop the blocks on every page invalidated since the last call.
    ///
    /// A write to an executable page drops the blocks decoded from it, but
    /// blocks decoded *afterwards* are built from the written bytes and stay
    /// cached. A caller that then restores the memory image (reverting the
    /// bytes, not the cache) calls this to drop those too, without flushing
    /// blocks on pages nothing wrote to. Returns how many pages held blocks.
    pub fn drop_blocks_on_written_pages(&mut self) -> usize {
        let mut dropped = 0;
        for page in std::mem::take(&mut self.written_pages) {
            if self.page_to_blocks.contains_key(&page) {
                self.drop_page(page);
                dropped += 1;
            }
        }
        dropped
    }

    fn drop_page(&mut self, page_addr: u64) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let Some(pcs) = self.page_to_blocks.remove(&page_addr) else {
            return;
        };
        for pc in pcs {
            let keys = self.by_pc.remove(&pc).unwrap_or_default();
            for key in keys {
                self.block_revisions.remove(&key);
                if let Some((_, pages)) = self.blocks.remove(&key) {
                    for page in pages.iter().filter(|p| **p != page_addr) {
                        if let Some(list) = self.page_to_blocks.get_mut(page) {
                            list.retain(|x| *x != pc);
                            if list.is_empty() {
                                self.page_to_blocks.remove(page);
                            }
                        }
                    }
                    tracing::debug!(
                        "block cache: dropped the block at 0x{pc:X} (code page written)"
                    );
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
    pub fn invalidate_range(&mut self, addr: u64, len: u64) {
        if len == 0 {
            return;
        }
        const PAGE: u64 = 0x1000;
        let first = addr & !(PAGE - 1);
        let last = addr.saturating_add(len - 1) & !(PAGE - 1);
        let span = (last - first) / PAGE + 1;
        let pages: Vec<u64> = if span <= self.page_to_blocks.len() as u64 {
            (0..span)
                .map(|i| first + i * PAGE)
                .filter(|page| self.page_to_blocks.contains_key(page))
                .collect()
        } else {
            self.page_to_blocks
                .keys()
                .copied()
                .filter(|page| (first..=last).contains(page))
                .collect()
        };
        self.epoch.fetch_add(1, Ordering::AcqRel);
        for page in pages {
            self.invalidate_page(page);
        }
    }

    /// Drop every block.
    ///
    /// QEMU's `tb_flush`, and needed for the same reason: how a block is cut
    /// (at a breakpoint, after a watched access) is decided when it is
    /// decoded, so a block decoded before the change would keep running past
    /// the new stop for as long as it stayed cached.
    pub fn flush_all(&mut self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let dropped = self.blocks.len();
        self.blocks.clear();
        self.by_pc.clear();
        self.page_to_blocks.clear();
        self.block_revisions.clear();
        self.written_pages.clear();
        self.new_pages.clear();
        if dropped > 0 {
            tracing::debug!("block cache: flushed {dropped} blocks");
        }
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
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

    fn block_at(pc: u64, len: u32) -> Arc<PreparedBlock> {
        let insn = crate::block::GuestInsn {
            pc,
            len,
            ops: Vec::new(),
        };
        Arc::new(PreparedBlock::new(vec![insn], 4, 1).expect("non-empty block"))
    }

    #[test]
    fn cache_growth_is_bounded_and_eviction_preserves_restore_history() {
        let mut cache = BlockCache::new();
        let written = 0x1000;
        cache.note_exec_write(written);
        let epoch = cache.epoch();
        for index in 0..MAX_CACHED_BLOCKS {
            let pc = 0x10000 + index as u64 * 0x1000;
            cache.insert(pc, None, block_at(pc, 2));
        }
        assert_eq!(cache.len(), MAX_CACHED_BLOCKS);
        cache.insert(written, None, block_at(written, 2));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.epoch(), epoch);
        assert!(cache.lookup(0x10000, None).is_none());
        assert!(!cache.has_page(0x10000));
        assert!(cache.lookup(written, None).is_some());

        // The earlier guest write is still tracked after capacity eviction.
        assert_eq!(cache.drop_blocks_for_restore(|_| true), 1);
        assert!(cache.lookup(written, None).is_none());
        assert!(cache.is_empty());
    }

    #[test]
    fn a_write_to_any_page_of_a_block_drops_it() {
        let mut cache = BlockCache::new();
        // An instruction straddling two pages.
        cache.insert(0x1FFE, None, block_at(0x1FFE, 4));
        cache.insert(0x3000, None, block_at(0x3000, 2));
        assert_eq!(cache.len(), 2);
        cache.invalidate_range(0x2000, 1);
        assert!(cache.lookup(0x1FFE, None).is_none());
        assert!(
            !cache.has_page(0x1000),
            "the block's other page is forgotten"
        );
        assert!(cache.lookup(0x3000, None).is_some());
        // Blocks decoded from the written bytes go too, once the image is
        // restored; untouched pages stay hot.
        cache.insert(0x2000, None, block_at(0x2000, 2));
        assert_eq!(cache.drop_blocks_on_written_pages(), 1);
        assert!(
            cache.lookup(0x2000, None).is_none(),
            "block from written bytes"
        );
        assert!(
            cache.lookup(0x3000, None).is_some(),
            "untouched page stays hot"
        );
        assert_eq!(cache.drop_blocks_on_written_pages(), 0, "drained");
        let before = cache.epoch();
        cache.flush_all();
        assert!(cache.is_empty());
        assert!(cache.epoch() > before);
    }

    #[test]
    fn a_restore_drops_blocks_the_restored_image_does_not_back() {
        let mut cache = BlockCache::new();
        cache.insert(0x1000, None, block_at(0x1000, 2));
        // The baseline's code: decoded, then the first restore keeps it.
        assert_eq!(cache.drop_blocks_for_restore(|_| true), 0);
        // A run writes to a page before any block there was decoded, then
        // decodes from the written bytes: stale once the image is restored.
        cache.note_exec_write(0x2000);
        cache.insert(0x2000, None, block_at(0x2000, 2));
        // A run maps a new page and decodes from it; the restored image does
        // not have it.
        cache.insert(0x5000, None, block_at(0x5000, 2));
        let dropped = cache.drop_blocks_for_restore(|page| page != 0x5000);
        assert_eq!(dropped, 2);
        assert!(
            cache.lookup(0x1000, None).is_some(),
            "baseline code stays hot"
        );
        assert!(
            cache.lookup(0x2000, None).is_none(),
            "decoded after a write"
        );
        assert!(
            cache.lookup(0x5000, None).is_none(),
            "decoded from a page the image lacks"
        );
        assert_eq!(cache.drop_blocks_for_restore(|_| false), 0, "drained");
    }

    #[test]
    fn the_same_address_under_two_contexts_is_cached_separately() {
        use fission_sleigh::runtime::PackedContextOverride;
        let mut cache = BlockCache::new();
        let arm = Some(PackedContextOverride::new(0, 1));
        let thumb = Some(PackedContextOverride::new(1, 1));
        cache.insert(0x1000, arm, block_at(0x1000, 4));
        cache.insert(0x1000, thumb, block_at(0x1000, 2));
        assert_eq!(cache.len(), 2);
        assert!(cache.contains(0x1000));
        assert!(cache.lookup(0x1000, arm).is_some());
        assert!(cache.lookup(0x1000, thumb).is_some());
        assert!(cache.lookup(0x1000, None).is_none());
        // An empty-mask override is the no-context key, not a second entry.
        cache.insert(
            0x1000,
            Some(PackedContextOverride::default()),
            block_at(0x1000, 4),
        );
        assert!(cache.lookup(0x1000, None).is_some());
        assert_eq!(cache.len(), 3);
        cache.invalidate_range(0x1000, 1);
        assert!(cache.is_empty());
        assert!(!cache.contains(0x1000));
    }
}
