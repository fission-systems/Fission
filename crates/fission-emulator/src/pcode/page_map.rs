//! Guest page map with protection flags.
//!
//! Cleanroom design inspired by QEMU linux-user page protection concepts
//! (`PAGE_READ` / `PAGE_WRITE` / `PAGE_EXEC` / `PAGE_VALID`), without any
//! vendor code dependency or ABI coupling.
//!
//! Responsibilities:
//! - track mapped virtual regions and per-page protections
//! - gate access checks for R/W/X
//! - surface executable-page writes for SMC (block cache invalidation)

use serde::{Deserialize, Serialize};

/// Page protection bits (same shape as POSIX PROT_* / QEMU PAGE_*).
pub mod prot {
    pub const NONE: u8 = 0;
    pub const READ: u8 = 0x01;
    pub const WRITE: u8 = 0x02;
    pub const EXEC: u8 = 0x04;
    pub const VALID: u8 = 0x08;
    /// Original write flag before W^X / SMC tracking demotes write permission.
    pub const WRITE_ORG: u8 = 0x10;
    /// Anonymous mapping (not file-backed).
    pub const ANON: u8 = 0x80;

    pub const RW: u8 = READ | WRITE;
    pub const RX: u8 = READ | EXEC;
    pub const RWX: u8 = READ | WRITE | EXEC;
}

pub const PAGE_SHIFT: u32 = 12;
pub const PAGE_SIZE: u64 = 1 << PAGE_SHIFT;
pub const PAGE_MASK: u64 = !(PAGE_SIZE - 1);

#[inline]
pub fn page_align_down(addr: u64) -> u64 {
    addr & PAGE_MASK
}

/// `addr` rounded up to a page boundary. An address in the top page has no
/// boundary above it in 64 bits, so it rounds to the top page's own start --
/// the highest boundary there is -- rather than overflowing: unchecked, that
/// panicked in a debug build and wrapped to 0 in a release one, which made a
/// `map_region` reaching the top a silent no-op.
#[inline]
pub fn page_align_up(addr: u64) -> u64 {
    addr.checked_add(PAGE_SIZE - 1)
        .map_or(PAGE_MASK, |end| end & PAGE_MASK)
}

/// Contiguous byte span from `addr` to the end of the guest address space
/// (`2^32` for 32-bit guests, `2^64` for 64-bit guests) without wrapping.
#[inline]
pub fn guest_addr_span(addr: u64, is_64bit: bool) -> u64 {
    let space_end: u128 = if is_64bit { 1u128 << 64 } else { 1u128 << 32 };
    space_end
        .saturating_sub(u128::from(addr))
        .min(u128::from(u64::MAX)) as u64
}

/// Error returned by checked `PageMap` placement primitives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmapPlacementError {
    InvalidRange,
    Exists,
    NoMemory,
}

#[inline]
fn checked_aligned_len(len: u64, max_address: u64) -> Option<u64> {
    if len == 0 || len > max_address {
        return None;
    }
    let end = len.checked_add(PAGE_SIZE - 1)?;
    let aligned = end & PAGE_MASK;
    (aligned > 0 && aligned <= max_address).then_some(aligned)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessKind {
    Read,
    Write,
    Execute,
}

impl AccessKind {
    pub fn required_prot(self) -> u8 {
        match self {
            AccessKind::Read => prot::READ,
            AccessKind::Write => prot::WRITE,
            AccessKind::Execute => prot::EXEC,
        }
    }
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum PageFault {
    #[error("page not mapped at 0x{addr:X} ({kind:?})")]
    NotMapped { addr: u64, kind: AccessKind },
    #[error("protection fault at 0x{addr:X} ({kind:?}, prot=0x{prot:02X})")]
    Prot {
        addr: u64,
        kind: AccessKind,
        prot: u8,
    },
}

/// A contiguous guest mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestMapping {
    pub start: u64,
    /// Exclusive end address (page-aligned).
    pub end: u64,
    pub prot: u8,
    pub anon: bool,
}

impl GuestMapping {
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
    }

    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }
}

/// The guest's virtual memory map for user-mode: which ranges exist and what
/// may be done to them.
///
/// The mappings *are* the page table. There used to be a second one beside
/// them -- a map from every page's address to its flags -- so that mapping a
/// range cost an entry per page: a guest `mmap` of a terabyte, which a kernel
/// answers by writing down one interval, asked the host for a quarter of a
/// billion tree nodes. The two tables also had to be kept in agreement by
/// hand, and had already disagreed once.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PageMap {
    /// Ordered, non-overlapping, page-aligned mappings, coalesced where
    /// neighbours agree. A page's flags are its mapping's `prot`.
    mappings: Vec<GuestMapping>,
    /// Names the content of `mappings`: drawn from a process-wide counter
    /// whenever they change, so two maps with the same generation hold the
    /// same mappings -- a clone keeps its original's, and a map built or
    /// deserialised anew gets one nothing else has. What lets
    /// [`crate::pcode::state::MachineState`] cache a page's flags exactly:
    /// a cached entry is good while the generation it was read under is
    /// still the map's.
    #[serde(skip, default = "next_generation")]
    generation: u64,
    /// Next address hint for anonymous `mmap` without a fixed base.
    pub mmap_hint: u64,
    /// Current program break (heap end) for `brk`.
    pub brk: u64,
    /// Initial program break (heap start).
    pub brk_base: u64,
    /// Guest architecture is 64-bit (affects address space upper bounds).
    pub is_64bit: bool,
}

/// A generation no page map has had yet.
fn next_generation() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl Default for PageMap {
    fn default() -> Self {
        Self::new()
    }
}

impl PageMap {
    pub fn new() -> Self {
        Self {
            mappings: Vec::new(),
            generation: next_generation(),
            // High enough to avoid typical ELF load ranges; still below stack.
            mmap_hint: 0x0000_0000_6000_0000,
            brk: 0,
            brk_base: 0,
            is_64bit: true,
        }
    }

    pub fn set_64bit(&mut self, is_64bit: bool) {
        self.is_64bit = is_64bit;
        if !is_64bit && self.mmap_hint >= 0xFFFF_0000 {
            self.mmap_hint = 0x4000_0000;
        }
    }

    pub fn max_address(&self) -> u64 {
        if self.is_64bit {
            0x0000_7FFF_0000_0000
        } else {
            0xFFFF_0000
        }
    }

    pub fn mappings(&self) -> &[GuestMapping] {
        &self.mappings
    }

    /// The generation of the current mappings (see the field). Any change
    /// to them -- map, unmap, `mprotect`, a restored layout -- gives a new
    /// one.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The mappings are about to change.
    fn new_generation(&mut self) {
        self.generation = next_generation();
    }

    pub fn set_brk_base(&mut self, base: u64) {
        let aligned = page_align_up(base);
        self.brk_base = aligned;
        self.brk = aligned;
    }

    /// The mapping that holds `addr`.
    fn mapping_at(&self, addr: u64) -> Option<&GuestMapping> {
        let index = self.mappings.partition_point(|m| m.end <= addr);
        self.mappings.get(index).filter(|m| m.start <= addr)
    }

    /// The mappings that overlap `[start, end)`, as an index range.
    fn overlapping(&self, start: u64, end: u64) -> std::ops::Range<usize> {
        let lo = self.mappings.partition_point(|m| m.end <= start);
        let hi = self.mappings.partition_point(|m| m.start < end);
        lo..hi.max(lo)
    }

    /// Whether every page of `[start, end)` is mapped.
    fn covers(&self, start: u64, end: u64) -> bool {
        let mut at = start;
        while at < end {
            match self.mapping_at(at) {
                Some(m) => at = m.end,
                None => return false,
            }
        }
        true
    }

    /// Rewrite what lies in the page-aligned `[start, end)`: each overlapped
    /// mapping keeps the parts of itself outside the range, and `inside`
    /// says what becomes of the part within it (nothing, when it is `None`).
    fn rewrite_range(
        &mut self,
        start: u64,
        end: u64,
        inside: impl Fn(&GuestMapping) -> Option<(u8, bool)>,
    ) {
        let range = self.overlapping(start, end);
        let merge_from = range.start.saturating_sub(1);
        let mut pieces = Vec::with_capacity(range.len() + 2);
        for m in &self.mappings[range.clone()] {
            if m.start < start {
                pieces.push(GuestMapping {
                    start: m.start,
                    end: start,
                    prot: m.prot,
                    anon: m.anon,
                });
            }
            if let Some((prot, anon)) = inside(m) {
                pieces.push(GuestMapping {
                    start: m.start.max(start),
                    end: m.end.min(end),
                    prot,
                    anon,
                });
            }
            if m.end > end {
                pieces.push(GuestMapping {
                    start: end,
                    end: m.end,
                    prot: m.prot,
                    anon: m.anon,
                });
            }
        }
        let merge_to = range.start.saturating_add(pieces.len()).saturating_add(1);
        self.new_generation();
        self.mappings.splice(range, pieces);
        self.coalesce_range(merge_from, merge_to);
    }

    /// The parts of `[start, end)` that are anonymous and writable.
    pub fn anonymous_writable_ranges(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        self.mappings[self.overlapping(start, end)]
            .iter()
            .filter(|m| m.anon && m.prot & prot::WRITE != 0)
            .map(|m| (m.start.max(start), m.end.min(end)))
            .collect()
    }

    /// Map `[start, start+len)` with the given protection. Overlapping pages
    /// are replaced while unaffected portions of partially overlapped
    /// mappings are preserved.
    ///
    /// Page span is computed from the **original** half-open range, not from
    /// `align_down(start) + len`. Using the latter drops the trailing page when
    /// `start` is unaligned (e.g. ELF `.bss` at `0x…7D00` with size spanning
    /// into the next page) — silent write failures there then corrupt
    /// musl mallocng globals (`brk_cur`, size-class counters, locks).
    pub fn map_region(&mut self, start: u64, len: u64, mut page_prot: u8, anon: bool) {
        if len == 0 {
            return;
        }
        let end_addr = start.saturating_add(len);
        let start = page_align_down(start);
        let end = page_align_up(end_addr);
        if start >= end {
            // Entirely inside the top page, which has no boundary above it.
            return;
        }
        page_prot |= prot::VALID;
        if anon {
            page_prot |= prot::ANON;
        }
        // Remember original write bit for SMC tracking.
        if page_prot & prot::WRITE != 0 {
            page_prot |= prot::WRITE_ORG;
        }

        let range = self.overlapping(start, end);
        let merge_from = range.start.saturating_sub(1);
        let mut pieces = Vec::with_capacity(3);
        if !range.is_empty()
            && let Some(first) = self.mappings.get(range.start)
            && first.start < start
        {
            pieces.push(GuestMapping {
                start: first.start,
                end: start,
                prot: first.prot,
                anon: first.anon,
            });
        }
        pieces.push(GuestMapping {
            start,
            end,
            prot: page_prot,
            anon,
        });
        if range.end > range.start
            && let Some(last) = self.mappings.get(range.end - 1)
            && last.end > end
        {
            pieces.push(GuestMapping {
                start: end,
                end: last.end,
                prot: last.prot,
                anon: last.anon,
            });
        }
        let merge_to = range.start.saturating_add(pieces.len()).saturating_add(1);
        self.new_generation();
        self.mappings.splice(range, pieces);
        self.coalesce_range(merge_from, merge_to);
    }

    /// [`Self::map_region`] that adds `page_prot` to what the pages already
    /// allow instead of replacing it. Image sections that share a page have
    /// no program header to say what the page is: a read-only section after
    /// `.text` on its page must not take `.text`'s execute permission.
    pub fn map_region_union(&mut self, start: u64, len: u64, page_prot: u8) {
        if len == 0 {
            return;
        }
        let low = page_align_down(start);
        let high = page_align_up(start.saturating_add(len));
        let earlier: Vec<(u64, u64, u8)> = self
            .mappings
            .iter()
            .filter(|m| m.start < high && m.end > low)
            .map(|m| (m.start.max(low), m.end.min(high), m.prot))
            .collect();
        self.map_region(start, len, page_prot, false);
        for (from, to, prot) in earlier {
            self.map_region(from, to - from, page_prot | prot, false);
        }
    }

    /// Unmap `[start, start+len)` (page-rounded).
    pub fn unmap_region(&mut self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        let end_addr = start.saturating_add(len);
        let start = page_align_down(start);
        let end = page_align_up(end_addr);
        self.rewrite_range(start, end, |_| None);
    }

    pub fn mprotect(&mut self, start: u64, len: u64, new_prot: u8) {
        let _ = self.mprotect_checked(start, len, new_prot);
    }

    /// Update protections on `[start, start+len)`. Returns `false` if any page
    /// in the range is unmapped (Linux `mprotect` → `-ENOMEM`).
    pub fn mprotect_checked(&mut self, start: u64, len: u64, mut new_prot: u8) -> bool {
        if len == 0 {
            return true;
        }
        let end_addr = start.saturating_add(len);
        let start = page_align_down(start);
        let end = page_align_up(end_addr);
        new_prot |= prot::VALID;
        if new_prot & prot::WRITE != 0 {
            new_prot |= prot::WRITE_ORG;
        }
        // Fail if any page is unmapped — do not partially apply.
        if !self.covers(start, end) {
            return false;
        }
        // A mapping that only partly overlaps the range is split, so the part
        // outside keeps its old protection and the part inside takes the new
        // one. Whether a page is anonymous is not something `mprotect`
        // changes.
        self.rewrite_range(start, end, |m| {
            Some((new_prot | (m.prot & prot::ANON), m.anon))
        });
        true
    }

    pub fn page_flags(&self, addr: u64) -> Option<u8> {
        self.mapping_at(addr).map(|m| m.prot)
    }

    pub fn is_mapped(&self, addr: u64) -> bool {
        self.page_flags(addr).is_some_and(|f| f & prot::VALID != 0)
    }

    pub fn check_access(&self, addr: u64, kind: AccessKind) -> Result<(), PageFault> {
        Self::permit(self.page_flags(addr), addr, kind)
    }

    /// Whether a mapped page with these flags allows `kind`: the test
    /// [`Self::check_access`] makes, for a caller that already has them.
    #[inline]
    pub fn flags_allow(flags: u8, kind: AccessKind) -> bool {
        flags & prot::VALID != 0 && flags & kind.required_prot() != 0
    }

    /// Whether a page with these flags (`None`: no page) allows `kind`.
    fn permit(flags: Option<u8>, addr: u64, kind: AccessKind) -> Result<(), PageFault> {
        match flags {
            None => Err(PageFault::NotMapped { addr, kind }),
            Some(f) if f & prot::VALID == 0 => Err(PageFault::NotMapped { addr, kind }),
            Some(f) if f & kind.required_prot() == 0 => Err(PageFault::Prot {
                addr,
                kind,
                prot: f,
            }),
            Some(_) => Ok(()),
        }
    }

    /// Check every byte of a multi-byte access.
    ///
    /// A mapping at a time, so the cost is in how many mappings the range
    /// crosses and not in how long it is: the length is the guest's to choose.
    pub fn check_range(&self, addr: u64, size: usize, kind: AccessKind) -> Result<(), PageFault> {
        if size == 0 {
            return Ok(());
        }
        let last = addr.saturating_add(size as u64 - 1);
        let mut at = page_align_down(addr);
        loop {
            let mapping = self.mapping_at(at);
            // The fault names the first byte that cannot be reached -- the
            // access's own address on its first page, not that page's base.
            // It becomes the guest's `si_addr`.
            Self::permit(mapping.map(|m| m.prot), at.max(addr), kind)?;
            match mapping {
                Some(m) if last >= m.end => at = m.end,
                _ => return Ok(()),
            }
        }
    }

    /// Calculate the contiguous accessible byte count starting at `addr`, up to
    /// `max_len`, without wrapping past the guest address-space limit.
    ///
    /// When `allow_unmapped` is `true`, unmapped gaps count as accessible up to
    /// the next mapped page that refuses `kind` (matching lazy-memory demand
    /// paging, which preserves protections on already-mapped pages).
    pub fn accessible_extent(
        &self,
        addr: u64,
        max_len: usize,
        kind: AccessKind,
        allow_unmapped: bool,
    ) -> usize {
        let limit = (max_len as u64).min(guest_addr_span(addr, self.is_64bit));
        let mut available = 0u64;
        while available < limit {
            let Some(at) = addr.checked_add(available) else {
                break;
            };
            match self.mapping_at(at) {
                Some(m) => {
                    if Self::permit(Some(m.prot), at, kind).is_err() {
                        break;
                    }
                    let end = if self.is_64bit {
                        m.end
                    } else {
                        m.end.min(1u64 << 32)
                    };
                    if end <= at {
                        break;
                    }
                    available = available.saturating_add(end - at).min(limit);
                }
                None => {
                    if !allow_unmapped {
                        break;
                    }
                    let idx = self.mappings.partition_point(|m| m.end <= at);
                    let remaining = limit - available;
                    let gap = self
                        .mappings
                        .get(idx)
                        .map_or(remaining, |m| m.start.saturating_sub(at).min(remaining));
                    if gap == 0 {
                        break;
                    }
                    available += gap;
                }
            }
        }
        available as usize
    }

    /// Calculate the contiguous readable byte count starting at `addr`, up to `max_len`.
    ///
    /// If `addr` itself is not readable, returns 0. Otherwise, checks subsequent pages
    /// and returns the number of contiguous readable bytes before the first unmapped
    /// or unreadable page boundary, capped at `max_len`.
    pub fn readable_extent(&self, addr: u64, max_len: usize) -> usize {
        self.accessible_extent(addr, max_len, AccessKind::Read, false)
    }

    /// Calculate the contiguous writable byte count starting at `addr`, up to `max_len`.
    ///
    /// If `addr` itself is not writable, returns 0. Otherwise, walks mapped pages
    /// until an unmapped or non-writable page or the guest address-space limit.
    pub fn writable_extent(&self, addr: u64, max_len: usize) -> usize {
        self.accessible_extent(addr, max_len, AccessKind::Write, false)
    }

    /// Whether no page of `[start, start + len)` is mapped.
    pub fn range_is_free(&self, start: u64, len: u64) -> bool {
        let first = page_align_down(start);
        let end = page_align_up(start.saturating_add(len.max(1)));
        self.overlapping(first, end).is_empty()
    }

    /// The parts of `[start, start + len)` (page-rounded) that no mapping
    /// covers, as `(start, length)` pairs in address order.
    pub fn unmapped_ranges(&self, start: u64, len: u64) -> Vec<(u64, u64)> {
        let mut gaps = Vec::new();
        if len == 0 {
            return gaps;
        }
        let end = page_align_up(start.saturating_add(len));
        let mut at = page_align_down(start);
        for m in &self.mappings[self.overlapping(at, end)] {
            if m.start > at {
                gaps.push((at, m.start - at));
            }
            at = m.end;
        }
        if at < end {
            gaps.push((at, end - at));
        }
        gaps
    }

    /// Snapshot the mapping vector and `mmap_hint` so a failed backing copy can
    /// atomically roll back placement without disturbing prior mappings.
    #[must_use]
    pub fn snapshot_layout(&self) -> (Vec<GuestMapping>, u64) {
        (self.mappings.clone(), self.mmap_hint)
    }

    /// Restore a previously snapshotted mapping layout and hint.
    pub fn restore_layout(&mut self, saved: (Vec<GuestMapping>, u64)) {
        self.new_generation();
        self.mappings = saved.0;
        self.mmap_hint = saved.1;
    }

    /// Atomically place a fixed non-replacing mapping (`MAP_FIXED_NOREPLACE`),
    /// returning `Err(MmapPlacementError::Exists)` without mutating existing
    /// mappings or `mmap_hint` when any page overlaps.
    pub fn try_map_fixed_noreplace(
        &mut self,
        addr: u64,
        len: u64,
        page_prot: u8,
        anon: bool,
    ) -> Result<u64, MmapPlacementError> {
        if addr == 0 || addr % PAGE_SIZE != 0 {
            return Err(MmapPlacementError::InvalidRange);
        }
        let max_addr = self.max_address();
        let aligned_len = checked_aligned_len(len, max_addr).ok_or(MmapPlacementError::NoMemory)?;
        let Some(end) = addr.checked_add(aligned_len) else {
            return Err(MmapPlacementError::NoMemory);
        };
        if end > max_addr {
            return Err(MmapPlacementError::NoMemory);
        }
        if !self.overlapping(addr, end).is_empty() {
            return Err(MmapPlacementError::Exists);
        }
        self.map_region(addr, aligned_len, page_prot, anon);
        Ok(addr)
    }

    /// Place a fixed replacing mapping (`MAP_FIXED`), checking address
    /// alignment and guest bounds before mutating `PageMap`.
    pub fn try_map_fixed_replace(
        &mut self,
        addr: u64,
        len: u64,
        page_prot: u8,
        anon: bool,
    ) -> Result<u64, MmapPlacementError> {
        if addr == 0 || addr % PAGE_SIZE != 0 {
            return Err(MmapPlacementError::InvalidRange);
        }
        let max_addr = self.max_address();
        let aligned_len = checked_aligned_len(len, max_addr).ok_or(MmapPlacementError::NoMemory)?;
        let Some(end) = addr.checked_add(aligned_len) else {
            return Err(MmapPlacementError::NoMemory);
        };
        if end > max_addr {
            return Err(MmapPlacementError::NoMemory);
        }
        self.map_region(addr, aligned_len, page_prot, anon);
        Ok(addr)
    }

    /// Place a non-fixed mapping using `hint` if non-zero and free, or the
    /// next free hole otherwise, preserving `anon` accurately.
    pub fn try_map_hint_or_any(
        &mut self,
        hint: u64,
        len: u64,
        page_prot: u8,
        anon: bool,
    ) -> Result<u64, MmapPlacementError> {
        let max_addr = self.max_address();
        let aligned_len = checked_aligned_len(len, max_addr).ok_or(MmapPlacementError::NoMemory)?;
        if hint != 0 {
            let aligned_hint = page_align_down(hint);
            if aligned_hint >= PAGE_SIZE
                && aligned_hint
                    .checked_add(aligned_len)
                    .is_some_and(|end| end <= max_addr)
                && self
                    .overlapping(aligned_hint, aligned_hint + aligned_len)
                    .is_empty()
            {
                self.map_region(aligned_hint, aligned_len, page_prot, anon);
                return Ok(aligned_hint);
            }
        }
        let candidate = self
            .find_free_hole(aligned_len)
            .ok_or(MmapPlacementError::NoMemory)?;
        self.map_region(candidate, aligned_len, page_prot, anon);
        self.mmap_hint = candidate.saturating_add(aligned_len);
        Ok(candidate)
    }

    fn find_free_hole(&self, aligned_len: u64) -> Option<u64> {
        let max_addr = self.max_address();
        let wrap_start = if self.is_64bit {
            0x0000_0000_4000_0000
        } else {
            0x1000_0000
        };

        let start_hint = page_align_down(self.mmap_hint);
        let initial_candidate = if start_hint >= PAGE_SIZE
            && start_hint
                .checked_add(aligned_len)
                .is_some_and(|end| end <= max_addr)
        {
            start_hint
        } else {
            wrap_start
        };

        let ranges = if initial_candidate > wrap_start {
            vec![
                (initial_candidate, max_addr),
                (wrap_start, initial_candidate),
            ]
        } else {
            vec![(initial_candidate, max_addr)]
        };

        for (search_start, search_limit) in ranges {
            let mut candidate = search_start;
            while candidate
                .checked_add(aligned_len)
                .is_some_and(|end| end <= search_limit)
            {
                let overlap = self
                    .mappings
                    .iter()
                    .find(|m| candidate < m.end && candidate.saturating_add(aligned_len) > m.start);

                match overlap {
                    Some(m) => {
                        let next = page_align_up(m.end);
                        if next <= candidate {
                            candidate = candidate.saturating_add(PAGE_SIZE);
                        } else {
                            candidate = next;
                        }
                    }
                    None => return Some(candidate),
                }
            }
        }

        None
    }

    /// `mmap`'s placement rule. With `MAP_FIXED` the range is mapped exactly
    /// where asked, replacing whatever is there. Without it `addr` is only a
    /// hint: it is used when the range is free and ignored otherwise, so a
    /// hint that happens to name a live mapping never silently overwrites it.
    /// Returns the base, or 0 when no hole is large enough.
    pub fn mmap_with_hint(&mut self, addr: u64, len: u64, page_prot: u8, fixed: bool) -> u64 {
        // More than the address space holds: fail, as Linux does with
        // ENOMEM, rather than walk the page table across it.
        if len > self.max_address() {
            return 0;
        }
        if fixed {
            self.map_region(addr, len.max(1), page_prot, true);
            return page_align_down(addr);
        }
        if addr != 0 && self.range_is_free(addr, len) {
            self.map_region(addr, len.max(1), page_prot, true);
            return page_align_down(addr);
        }
        self.mmap_anon(len.max(1), page_prot)
    }

    /// Allocate an anonymous region of `len` bytes (page-rounded) near `mmap_hint`.
    /// Returns the base address on success, or `0` on allocation failure.
    pub fn mmap_anon(&mut self, len: u64, page_prot: u8) -> u64 {
        let Some(aligned_len) = checked_aligned_len(len.max(1), self.max_address()) else {
            return 0;
        };
        let Some(candidate) = self.find_free_hole(aligned_len) else {
            return 0;
        };
        self.map_region(candidate, aligned_len, page_prot | prot::ANON, true);
        self.mmap_hint = candidate.saturating_add(aligned_len);
        candidate
    }

    /// Adjust the program break. Returns the new break.
    ///
    /// Linux `brk` returns the **exact** requested address on success (musl
    /// compares `rax` to the request). Pages are mapped with page-aligned
    /// extents covering the expanded range.
    pub fn set_brk(&mut self, request: u64) -> u64 {
        if self.brk_base == 0 {
            // Lazy default heap if never initialized from the loader.
            self.set_brk_base(0x0000_0000_5000_0000);
        }
        if request == 0 {
            return self.brk;
        }
        // Failure: cannot move below heap base, or past the end of the
        // address space — return current break.
        if request < self.brk_base || request > self.max_address() {
            return self.brk;
        }
        let old_brk = self.brk;
        if request > old_brk {
            let start = if self.is_mapped(old_brk) {
                page_align_up(old_brk)
            } else {
                page_align_down(old_brk.max(self.brk_base))
            };
            let end = page_align_up(request);
            if end > start {
                let len = end - start;
                if !self.region_free(start, len) {
                    // Collision with existing mapping: fail closed, return old_brk without clobbering
                    return old_brk;
                }
                self.map_region(start, len, prot::RW | prot::ANON, true);
            }
        } else if request < old_brk {
            let unmap_from = page_align_up(request);
            let unmap_to = page_align_up(old_brk);
            if unmap_to > unmap_from {
                self.unmap_region(unmap_from, unmap_to - unmap_from);
            }
        }
        self.brk = request;
        request
    }

    /// Returns true if any page in `[addr, addr+size)` is executable.
    pub fn range_has_exec(&self, addr: u64, size: usize) -> bool {
        if size == 0 {
            return false;
        }
        let last = addr.saturating_add(size as u64 - 1);
        let range = self.overlapping(page_align_down(addr), last.saturating_add(1));
        self.mappings[range]
            .iter()
            .any(|m| m.prot & prot::EXEC != 0)
    }

    /// Collect distinct page bases in a write range that currently have EXEC.
    pub fn exec_pages_in_range(&self, addr: u64, size: usize) -> Vec<u64> {
        let mut out = Vec::new();
        if size == 0 {
            return out;
        }
        let first = page_align_down(addr);
        let last = page_align_down(addr.saturating_add(size as u64 - 1));
        let range = self.overlapping(first, last.saturating_add(1));
        for m in &self.mappings[range] {
            if m.prot & prot::EXEC == 0 {
                continue;
            }
            let mut page = m.start.max(first);
            while page < m.end && page <= last {
                out.push(page);
                page += PAGE_SIZE;
            }
        }
        out
    }

    fn region_free(&self, start: u64, len: u64) -> bool {
        self.overlapping(start, start.saturating_add(len))
            .is_empty()
    }

    /// Merge adjacent compatible mappings within `[from, to)` in place without
    /// rebuilding the entire vector. Callers guarantee everything outside
    /// `[from, to)` is already coalesced.
    fn coalesce_range(&mut self, from: usize, to: usize) {
        let len = self.mappings.len();
        if len < 2 || from >= len {
            return;
        }
        let end = to.min(len);
        if end.saturating_sub(from) < 2 {
            return;
        }
        let mut write = from;
        for read in (from + 1)..end {
            let can_merge = {
                let prev = &self.mappings[write];
                let cur = &self.mappings[read];
                prev.end == cur.start && prev.prot == cur.prot && prev.anon == cur.anon
            };
            if can_merge {
                self.mappings[write].end = self.mappings[read].end;
            } else {
                write += 1;
                if write != read {
                    self.mappings[write] = self.mappings[read];
                }
            }
        }
        if write + 1 < end {
            self.mappings.drain((write + 1)..end);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A range that reaches the top of the address space. `page_align_up`
    /// added `PAGE_SIZE - 1` unchecked: a panic in a debug build, and a wrap
    /// to 0 in a release one -- which made `map_region` a silent no-op.
    #[test]
    fn a_range_at_the_top_of_the_address_space_does_not_overflow() {
        assert_eq!(page_align_up(u64::MAX - 5), PAGE_MASK);
        assert_eq!(page_align_up(0x1001), 0x2000);
        assert_eq!(page_align_up(0x1000), 0x1000);

        let mut pm = PageMap::new();
        let near_top = PAGE_MASK - PAGE_SIZE; // second-highest page
        pm.map_region(near_top, 0x1800, prot::RW, true);
        assert!(pm.check_access(near_top, AccessKind::Write).is_ok());
    }

    #[test]
    fn local_coalesce_merges_adjacent_and_handles_scattered_pages() {
        let mut pm = PageMap::new();
        // Scattered pages never merge; local coalesce keeps them sorted and valid.
        for i in 0..2048u64 {
            let base = 0x10_0000 + i * 2 * PAGE_SIZE;
            pm.map_region(base, PAGE_SIZE, prot::RW, true);
        }
        assert_eq!(pm.mappings.len(), 2048);
        // Filling a gap between two pages merges all three into one mapping.
        pm.map_region(0x10_0000 + PAGE_SIZE, PAGE_SIZE, prot::RW, true);
        assert_eq!(pm.mappings.len(), 2047);
        assert_eq!(pm.mappings[0].start, 0x10_0000);
        assert_eq!(pm.mappings[0].end, 0x10_0000 + 3 * PAGE_SIZE);
        // Overwriting a middle slice with the same flags keeps a single mapping.
        pm.map_region(0x10_0000 + PAGE_SIZE, PAGE_SIZE, prot::RW, true);
        assert_eq!(pm.mappings.len(), 2047);
        // Overwriting a middle slice with different flags splits into three.
        pm.map_region(0x10_0000 + PAGE_SIZE, PAGE_SIZE, prot::READ, true);
        assert_eq!(pm.mappings.len(), 2049);
    }

    /// A length no address space can hold is refused rather than mapped page
    /// by page or rounded to nothing.
    #[test]
    fn an_mmap_larger_than_the_address_space_fails() {
        let mut pm = PageMap::new();
        assert_eq!(pm.mmap_with_hint(0, u64::MAX - 0x100, prot::RW, false), 0);
        assert_eq!(
            pm.mmap_with_hint(0x1000, u64::MAX - 0x100, prot::RW, true),
            0
        );
        assert_eq!(pm.mmap_anon(u64::MAX, prot::RW), 0);
    }

    /// Mapping, checking, re-protecting and unmapping a range cost what the
    /// number of mappings costs, not what its length does. With a table
    /// entry per page each of these walked the range -- here, a quarter of a
    /// billion pages -- and the first of them allocated as it went.
    #[test]
    fn a_terabyte_mapping_is_one_entry_and_is_checked_without_walking_it() {
        const BASE: u64 = 0x1_0000_0000;
        const LEN: u64 = 1 << 40;
        let mut pm = PageMap::new();
        pm.map_region(BASE, LEN, prot::RW, true);
        assert_eq!(pm.mappings().len(), 1);
        assert!(
            pm.check_range(BASE, usize::MAX >> 24, AccessKind::Write)
                .is_ok()
        );
        assert!(
            pm.check_range(BASE + 1, LEN as usize, AccessKind::Read)
                .is_err()
        );
        assert_eq!(pm.readable_extent(BASE + 5, usize::MAX), LEN as usize - 5);
        assert!(!pm.range_is_free(0, u64::MAX));
        assert!(!pm.range_has_exec(0, usize::MAX));

        assert!(pm.mprotect_checked(BASE + 0x1000, LEN - 0x2000, prot::READ));
        assert_eq!(pm.mappings().len(), 3);
        assert!(pm.check_access(BASE, AccessKind::Write).is_ok());
        assert!(
            pm.check_access(BASE + (LEN >> 1), AccessKind::Write)
                .is_err()
        );
        assert!(pm.check_access(BASE + LEN - 1, AccessKind::Write).is_ok());
        assert!(!pm.mprotect_checked(BASE, LEN + 0x1000, prot::READ));

        assert_eq!(
            pm.unmapped_ranges(BASE - 0x2000, LEN + 0x3000),
            vec![(BASE - 0x2000, 0x2000), (BASE + LEN, 0x1000)]
        );
        pm.unmap_region(0, u64::MAX);
        assert!(pm.mappings().is_empty());
        assert!(pm.range_is_free(BASE, LEN));
    }

    /// The break does not move past the end of the address space.
    #[test]
    fn brk_beyond_the_address_space_fails_closed() {
        let mut pm = PageMap::new();
        pm.set_brk_base(0x5000_0000);
        assert_eq!(pm.set_brk(1 << 60), 0x5000_0000);
        assert_eq!(pm.set_brk(pm.max_address() + 1), 0x5000_0000);
        assert!(pm.mappings().is_empty());
        // Positive control: a large break inside it is granted.
        assert_eq!(pm.set_brk(0x50_0000_0000), 0x50_0000_0000);
        assert_eq!(pm.mappings().len(), 1);
    }

    #[test]
    fn map_and_check_access() {
        let mut pm = PageMap::new();
        pm.map_region(0x1000, 0x2000, prot::RW, true);
        assert!(pm.check_access(0x1000, AccessKind::Read).is_ok());
        assert!(pm.check_access(0x1000, AccessKind::Write).is_ok());
        assert!(pm.check_access(0x1000, AccessKind::Execute).is_err());
        assert!(pm.check_access(0x4000, AccessKind::Read).is_err());
    }

    #[test]
    fn mmap_anon_and_brk() {
        let mut pm = PageMap::new();
        pm.set_brk_base(0x5000_0000);
        assert_eq!(pm.set_brk(0), 0x5000_0000);
        // Exact return (not force page-aligned) — musl checks rax == request.
        let new = pm.set_brk(0x5000_1000);
        assert_eq!(new, 0x5000_1000);
        assert!(pm.is_mapped(0x5000_0000));
        // Non-page-aligned request still returns exact address.
        let mid = pm.set_brk(0x5000_1800);
        assert_eq!(mid, 0x5000_1800);
        assert!(pm.is_mapped(0x5000_1000));

        let base = pm.mmap_anon(0x3000, prot::RW);
        assert!(base >= 0x6000_0000 || base >= 0x4000_0000);
        assert!(pm.is_mapped(base));
        assert!(pm.is_mapped(base + 0x2000));
    }

    #[test]
    fn exec_pages_for_smc() {
        let mut pm = PageMap::new();
        pm.map_region(0x400000, 0x1000, prot::RX, false);
        pm.map_region(0x401000, 0x1000, prot::RW, true);
        assert_eq!(pm.exec_pages_in_range(0x400800, 0x1000), vec![0x400000]);
        assert!(pm.exec_pages_in_range(0x401000, 16).is_empty());
    }

    #[test]
    fn unmapped_access_faults() {
        let pm = PageMap::new();
        assert!(matches!(
            pm.check_access(0xdead_beef, AccessKind::Read),
            Err(PageFault::NotMapped { .. })
        ));
    }

    /// ELF `.bss` is often unaligned (e.g. `0x1007D00`, size `0x9E0` → ends
    /// `0x10086E0`). Both the first and second pages must be mapped.
    #[test]
    fn map_region_unaligned_start_covers_tail_page() {
        let mut pm = PageMap::new();
        // Mirrors static musl .bss layout that held mallocng brk_cur / bins.
        pm.map_region(0x1007D00, 0x9E0, prot::RW, false);
        assert!(pm.is_mapped(0x1007D00), "bss base");
        assert!(pm.is_mapped(0x1007F20), "init flag page");
        assert!(
            pm.is_mapped(0x10082B0),
            "tail page (brk_cur) must be mapped — align_down(start)+len drops it"
        );
        assert!(pm.is_mapped(0x10086DF), "last bss byte");
        assert!(
            !pm.is_mapped(0x1009000),
            "must not over-map past page_align_up(end)"
        );
    }

    #[test]
    fn remapping_middle_preserves_mapping_prefix_and_suffix() {
        let mut pm = PageMap::new();
        pm.map_region(0x1000, 0x4000, prot::RW, false);
        pm.map_region(0x2000, 0x1000, prot::RX, false);

        let ranges: Vec<_> = pm
            .mappings()
            .iter()
            .map(|mapping| (mapping.start, mapping.end, mapping.prot, mapping.anon))
            .collect();
        assert_eq!(
            ranges,
            vec![
                (
                    0x1000,
                    0x2000,
                    prot::RW | prot::VALID | prot::WRITE_ORG,
                    false
                ),
                (0x2000, 0x3000, prot::RX | prot::VALID, false),
                (
                    0x3000,
                    0x5000,
                    prot::RW | prot::VALID | prot::WRITE_ORG,
                    false
                ),
            ]
        );
        assert!(pm.is_mapped(0x1000));
        assert!(pm.is_mapped(0x3000));

        // The preserved suffix must remain visible to the anonymous mmap
        // collision scan; otherwise this request would incorrectly reuse it.
        pm.mmap_hint = 0x3000;
        assert_eq!(pm.mmap_anon(0x1000, prot::RW), 0x5000);
    }

    #[test]
    fn mprotect_unmapped_returns_false() {
        let mut pm = PageMap::new();
        pm.map_region(0x1000, 0x1000, prot::RW, true);
        assert!(pm.mprotect_checked(0x1000, 0x1000, prot::READ));
        assert!(!pm.mprotect_checked(0x2000, 0x1000, prot::RW), "unmapped");
        assert!(
            !pm.mprotect_checked(0x1000, 0x2000, prot::RW),
            "partial unmapped must fail"
        );
    }

    #[test]
    fn mmap_anon_jumps_past_large_mapping_without_overwrite() {
        let mut pm = PageMap::new();
        // A large 32MB mapping starting at mmap_hint (0x6000_0000..0x6200_0000)
        pm.map_region(0x6000_0000, 32 * 1024 * 1024, prot::RW, false);
        pm.mmap_hint = 0x6000_0000;

        let base = pm.mmap_anon(0x1000, prot::RW);
        assert_eq!(base, 0x6200_0000, "must jump past the 32MB mapping");
        // Verify the existing 32MB mapping was not clobbered or overwritten
        assert!(pm.is_mapped(0x6000_0000));
        assert!(pm.is_mapped(0x61FF_F000));
        assert!(pm.is_mapped(0x6200_0000));
    }

    #[test]
    fn mmap_anon_32bit_guest_bounds() {
        let mut pm = PageMap::new();
        pm.set_64bit(false);
        pm.mmap_hint = 0xFFF0_0000;

        let base = pm.mmap_anon(0x1000, prot::RW);
        assert!(
            base < 0xFFFF_0000,
            "address must be strictly below 4GB limit for 32-bit guests: 0x{base:X}"
        );
    }

    #[test]
    fn set_brk_collision_detection_fails_closed() {
        let mut pm = PageMap::new();
        pm.set_brk_base(0x5000_0000);
        pm.set_brk(0x5000_1000);

        // Map an obstacle at 0x5000_2000..0x5000_4000
        pm.map_region(0x5000_2000, 0x2000, prot::RX, false);

        // Attempting to expand brk into the obstacle must fail closed and return old_brk
        let res = pm.set_brk(0x5000_3000);
        assert_eq!(res, 0x5000_1000, "must fail closed and return old brk");
        assert_eq!(pm.brk, 0x5000_1000);

        // Verify obstacle permissions were preserved
        let flags = pm.page_flags(0x5000_2000).expect("still mapped");
        assert_eq!(
            flags & prot::EXEC,
            prot::EXEC,
            "must not overwrite obstacle"
        );
    }

    #[test]
    fn readable_extent_clamps_to_unmapped_boundary() {
        let mut pm = PageMap::new();
        // Map page at 0x1000 (4096 bytes: 0x1000..0x2000)
        pm.map_region(0x1000, 0x1000, prot::RX, true);

        // Within page: request 32 bytes from 0x1000 -> 32
        assert_eq!(pm.readable_extent(0x1000, 32), 32);

        // Near end of page: 30 bytes before boundary at 0x1fe2 (0x2000 - 30)
        let near_edge = 0x2000 - 30;
        // Requesting 80 bytes should clamp to exactly 30 bytes because 0x2000 is unmapped
        assert_eq!(pm.readable_extent(near_edge, 80), 30);

        // Requesting exactly 30 bytes should return 30
        assert_eq!(pm.readable_extent(near_edge, 30), 30);

        // Requesting 10 bytes should return 10
        assert_eq!(pm.readable_extent(near_edge, 10), 10);

        // At unmapped address 0x2000 should return 0
        assert_eq!(pm.readable_extent(0x2000, 80), 0);

        // Now map the next page at 0x2000
        pm.map_region(0x2000, 0x1000, prot::READ, true);
        // Spanning across pages: 30 bytes in first page + 50 in next = 80
        assert_eq!(pm.readable_extent(near_edge, 80), 80);

        // Requesting across to unmapped 0x3000
        let near_second_edge = 0x3000 - 15;
        assert_eq!(pm.readable_extent(near_second_edge, 100), 15);
    }

    #[test]
    fn writable_extent_clamps_to_prot_and_guest_width_bounds() {
        let mut pm = PageMap::new();
        pm.map_region(0x1000, 0x1000, prot::RW, true);
        pm.map_region(0x2000, 0x1000, prot::READ, true);
        pm.map_region(0x3000, 0x1000, prot::RW, true);
        pm.map_region(0x4000, 0x1000, prot::NONE, true);

        // First page unmapped or non-writable returns 0.
        assert_eq!(pm.writable_extent(0x0, 64), 0);
        assert_eq!(pm.writable_extent(0x2000, 64), 0);
        assert_eq!(pm.writable_extent(0x4000, 64), 0);

        // Stops at read-only page boundary, PROT_NONE boundary, and unmapped gap.
        assert_eq!(pm.writable_extent(0x2000 - 12, 64), 12);
        assert_eq!(pm.writable_extent(0x4000 - 20, 64), 20);
        assert_eq!(pm.writable_extent(0x1000, 0x2000), 0x1000);

        // Lazy-memory mode skips unmapped gaps but still stops at RO/PROT_NONE.
        assert_eq!(
            pm.accessible_extent(0x0800, 0x2000, AccessKind::Write, true),
            0x1800
        );

        // 64-bit top-of-space wrap protection.
        assert_eq!(guest_addr_span(u64::MAX - 3, true), 4);
        assert_eq!(
            pm.accessible_extent(u64::MAX - 3, 16, AccessKind::Write, true),
            4
        );

        // 32-bit guest width clamps at 2^32.
        let mut pm32 = PageMap::new();
        pm32.set_64bit(false);
        pm32.map_region(0xFFFF_F000, 0x1000, prot::RW, true);
        assert_eq!(pm32.writable_extent(0xFFFF_FFF8, 32), 8);
        assert_eq!(pm32.writable_extent(0x1_0000_0000, 32), 0);
    }
    #[test]
    fn mprotect_splits_a_mapping_it_only_partly_covers() {
        let mut pm = PageMap::new();
        pm.map_region(0x1000, 0x4000, prot::RW, true);
        assert!(pm.mprotect_checked(0x2000, 0x1000, prot::READ | prot::EXEC));

        let spans: Vec<(u64, u64, bool)> = pm
            .mappings()
            .iter()
            .map(|m| (m.start, m.end, m.prot & prot::EXEC != 0))
            .collect();
        assert_eq!(
            spans,
            vec![
                (0x1000, 0x2000, false),
                (0x2000, 0x3000, true),
                (0x3000, 0x5000, false)
            ],
            "the mapping list must agree with the page flags"
        );
        for m in pm.mappings() {
            assert!(m.anon, "the split pieces stay anonymous");
        }
        // Every page's flags and its mapping's protection agree.
        for page in [0x1000u64, 0x2000, 0x3000, 0x4000] {
            let flags = pm.page_flags(page).unwrap();
            let m = pm.mappings().iter().find(|m| m.contains(page)).unwrap();
            assert_eq!(
                flags & (prot::READ | prot::WRITE | prot::EXEC),
                m.prot & (prot::READ | prot::WRITE | prot::EXEC),
                "page 0x{page:x}"
            );
        }
    }

    #[test]
    fn mprotect_back_to_the_original_protection_merges_the_pieces_again() {
        let mut pm = PageMap::new();
        pm.map_region(0x1000, 0x4000, prot::RW, true);
        assert!(pm.mprotect_checked(0x2000, 0x1000, prot::READ));
        assert_eq!(pm.mappings().len(), 3);
        assert!(pm.mprotect_checked(0x2000, 0x1000, prot::RW));
        assert_eq!(pm.mappings().len(), 1, "{:?}", pm.mappings());
        assert_eq!(
            (pm.mappings()[0].start, pm.mappings()[0].end),
            (0x1000, 0x5000)
        );
    }

    #[test]
    fn mprotect_over_several_mappings_changes_each_part_it_touches() {
        let mut pm = PageMap::new();
        pm.map_region(0x1000, 0x2000, prot::READ, true);
        pm.map_region(0x3000, 0x2000, prot::RW, false);
        // Covers the upper page of the first mapping and the lower of the second.
        assert!(pm.mprotect_checked(0x2000, 0x2000, prot::READ | prot::EXEC));
        let spans: Vec<(u64, u64, bool, bool)> = pm
            .mappings()
            .iter()
            .map(|m| (m.start, m.end, m.anon, m.prot & prot::EXEC != 0))
            .collect();
        assert_eq!(
            spans,
            vec![
                (0x1000, 0x2000, true, false),
                (0x2000, 0x3000, true, true),
                (0x3000, 0x4000, false, true),
                (0x4000, 0x5000, false, false),
            ]
        );
    }
    #[test]
    fn a_mmap_hint_naming_a_live_mapping_does_not_overwrite_it() {
        let mut pm = PageMap::new();
        pm.map_region(0x1000_0000, 0x2000, prot::RW, true);
        // Without MAP_FIXED the hint is advisory: it is taken, and the existing
        // mapping left alone, when the range is occupied.
        let base = pm.mmap_with_hint(0x1000_0000, 0x1000, prot::RW, false);
        assert_ne!(base, 0);
        assert!(
            base >= 0x1000_2000 || base + 0x1000 <= 0x1000_0000,
            "0x{base:x} overlaps the live mapping"
        );
        assert_eq!(
            pm.mappings()
                .iter()
                .find(|m| m.start == 0x1000_0000)
                .map(|m| m.end),
            Some(0x1000_2000),
            "the original mapping is untouched"
        );
    }

    #[test]
    fn a_free_mmap_hint_is_honoured_and_map_fixed_still_replaces() {
        let mut pm = PageMap::new();
        assert_eq!(
            pm.mmap_with_hint(0x2000_0000, 0x1000, prot::RW, false),
            0x2000_0000
        );
        assert!(pm.is_mapped(0x2000_0000));
        // MAP_FIXED over the live mapping replaces it at exactly that address.
        assert_eq!(
            pm.mmap_with_hint(0x2000_0000, 0x1000, prot::READ, true),
            0x2000_0000
        );
        assert_eq!(pm.page_flags(0x2000_0000).unwrap() & prot::WRITE, 0);
    }
}
