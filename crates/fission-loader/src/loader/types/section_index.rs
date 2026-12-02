//! Revision-bound interval index and sequential-lookup cursor for
//! execution-address section resolution on [`LoadedBinary`].
//!
//! Preserves the exact overlap, zero-size, virtual-vs-file extent, and tie-break
//! semantics of [`LoadedBinary::executable_section_containing_reference`] and
//! [`LoadedBinary::section_containing_for_execution_reference`] without
//! duplicating byte storage or letting stale indexes survive mapping edits.

use super::{LoadedBinary, LoadedBinaryStorageToken, SectionInfo};
use std::fmt;
use std::mem::size_of;
use std::sync::{Arc, RwLock};

/// Section count at or below which one-shot lookups use the zero-allocation
/// linear reference scan instead of constructing an interval index.
#[doc(hidden)]
pub const SMALL_SECTION_SCAN_THRESHOLD: usize = 16;

/// Half-open virtual extent `[start, end)` for a non-empty section, matching
/// [`section_contains`] across `u64::MAX` boundaries.
#[inline]
pub(crate) fn section_extent(section: &SectionInfo) -> Option<(u64, u64)> {
    let size = if section.virtual_size > 0 {
        section.virtual_size
    } else {
        section.file_size
    };
    if size == 0 {
        return None;
    }
    let start = section.virtual_address;
    let end = start.saturating_add(size);
    (start < end).then_some((start, end))
}

#[inline]
pub(crate) fn section_contains(section: &SectionInfo, address: u64) -> bool {
    section_extent(section).is_some_and(|(start, end)| address >= start && address < end)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SectionInterval {
    start: u64,
    end: u64,
    file_offset: u64,
    section_idx: usize,
}

#[derive(Debug, Clone, Default)]
struct SectionIntervalIndex {
    intervals: Vec<SectionInterval>,
    prefix_max_end: Vec<u64>,
    has_overlaps: bool,
}

impl SectionIntervalIndex {
    fn from_sections(sections: &[SectionInfo], only_executable: bool) -> Self {
        let mut intervals = sections
            .iter()
            .enumerate()
            .filter_map(|(section_idx, section)| {
                if only_executable && !section.is_executable {
                    return None;
                }
                let (start, end) = section_extent(section)?;
                Some(SectionInterval {
                    start,
                    end,
                    file_offset: section.file_offset,
                    section_idx,
                })
            })
            .collect::<Vec<_>>();

        intervals.sort_unstable_by_key(|iv| (iv.start, iv.end, iv.section_idx));

        let mut prefix_max_end = Vec::with_capacity(intervals.len());
        let mut max_end = 0u64;
        let mut has_overlaps = false;
        for iv in &intervals {
            if max_end > iv.start {
                has_overlaps = true;
            }
            max_end = max_end.max(iv.end);
            prefix_max_end.push(max_end);
        }

        Self {
            intervals,
            prefix_max_end,
            has_overlaps,
        }
    }

    #[inline]
    fn find_best(
        &self,
        address: u64,
        is_better: impl Fn(SectionInterval, SectionInterval) -> bool,
    ) -> Option<usize> {
        let mut cursor = self.intervals.partition_point(|iv| iv.start <= address);
        if cursor == 0 {
            return None;
        }
        if !self.has_overlaps {
            let iv = self.intervals[cursor - 1];
            return (address < iv.end).then_some(iv.section_idx);
        }

        let mut best: Option<SectionInterval> = None;
        while cursor > 0 && self.prefix_max_end[cursor - 1] > address {
            cursor -= 1;
            let cand = self.intervals[cursor];
            if address < cand.end && best.is_none_or(|cur| is_better(cand, cur)) {
                best = Some(cand);
            }
        }
        best.map(|iv| iv.section_idx)
    }

    fn estimated_bytes(&self) -> usize {
        size_of::<Self>()
            + self.intervals.capacity() * size_of::<SectionInterval>()
            + self.prefix_max_end.capacity() * size_of::<u64>()
    }
}

/// Immutable interval index for [`LoadedBinary::executable_section_containing`]
/// and [`LoadedBinary::section_containing_for_execution`], bound to the
/// binary's copy-on-write storage identity via [`LoadedBinaryStorageToken`].
///
/// Test/measurement support; no production caller outside `LoadedBinary`.
#[doc(hidden)]
#[derive(Clone)]
pub struct ExecutionSectionIndex {
    token: LoadedBinaryStorageToken,
    exec_intervals: SectionIntervalIndex,
    all_intervals: SectionIntervalIndex,
    section_count: usize,
}

impl fmt::Debug for ExecutionSectionIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionSectionIndex")
            .field("section_count", &self.section_count)
            .field("exec_sections", &self.exec_intervals.intervals.len())
            .field("has_exec_overlaps", &self.exec_intervals.has_overlaps)
            .field("has_all_overlaps", &self.all_intervals.has_overlaps)
            .finish()
    }
}

impl ExecutionSectionIndex {
    /// Build an index for `binary` without cloning image byte storage.
    pub fn build(binary: &LoadedBinary) -> Self {
        Self {
            token: binary.storage_token(),
            exec_intervals: SectionIntervalIndex::from_sections(&binary.sections, true),
            all_intervals: SectionIntervalIndex::from_sections(&binary.sections, false),
            section_count: binary.sections.len(),
        }
    }

    /// Return `true` iff this index belongs to `binary`'s current COW allocation.
    pub fn matches(&self, binary: &LoadedBinary) -> bool {
        self.token.matches(binary)
    }

    pub fn has_exec_overlaps(&self) -> bool {
        self.exec_intervals.has_overlaps
    }

    pub fn has_all_overlaps(&self) -> bool {
        self.all_intervals.has_overlaps
    }

    pub fn exec_section_count(&self) -> usize {
        self.exec_intervals.intervals.len()
    }

    pub fn section_count(&self) -> usize {
        self.section_count
    }

    /// Approximate heap footprint of this index in bytes (excluding the binary itself).
    pub fn estimated_bytes(&self) -> usize {
        size_of::<Self>()
            + self.exec_intervals.estimated_bytes()
            + self.all_intervals.estimated_bytes()
    }

    /// Resolve the executable section containing `address` (smallest `file_offset`,
    /// breaking ties by lowest canonical section index).
    #[inline]
    pub fn executable_section_idx(&self, address: u64) -> Option<usize> {
        self.exec_intervals.find_best(address, |cand, cur| {
            (cand.file_offset, cand.section_idx) < (cur.file_offset, cur.section_idx)
        })
    }

    /// Resolve any section containing `address`, preferring executable sections first.
    #[inline]
    pub fn execution_section_idx(&self, address: u64) -> Option<usize> {
        self.executable_section_idx(address).or_else(|| {
            self.all_intervals
                .find_best(address, |cand, cur| cand.section_idx < cur.section_idx)
        })
    }
}

/// Lazy, thread-safe COW cache attached to [`LoadedBinary`] outside the
/// serialized inner struct.
#[derive(Debug, Default)]
pub(crate) struct SectionIndexCache {
    inner: RwLock<Option<Arc<ExecutionSectionIndex>>>,
}

impl Clone for SectionIndexCache {
    fn clone(&self) -> Self {
        let cached = self
            .inner
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(Arc::clone));
        Self {
            inner: RwLock::new(cached),
        }
    }
}

impl SectionIndexCache {
    pub(crate) fn get_or_build(&self, binary: &LoadedBinary) -> Arc<ExecutionSectionIndex> {
        if let Ok(guard) = self.inner.read()
            && let Some(existing) = guard.as_ref()
            && existing.matches(binary)
        {
            return Arc::clone(existing);
        }

        let built = Arc::new(ExecutionSectionIndex::build(binary));
        if let Ok(mut guard) = self.inner.write() {
            if let Some(existing) = guard.as_ref()
                && existing.matches(binary)
            {
                return Arc::clone(existing);
            }
            *guard = Some(Arc::clone(&built));
        }
        built
    }
}

/// Counters recorded by [`ExecutionSectionCursor`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecutionLookupStats {
    pub lookups: u64,
    pub cursor_hits: u64,
    pub index_hits: u64,
    pub scan_hits: u64,
    pub rebuilds: u64,
}

/// Lock-free sequential-decode cursor caching the last resolved section when
/// overlap invariants allow `O(1)` locality reuse.
///
/// Test/measurement support; no production caller yet.
#[doc(hidden)]
pub struct ExecutionSectionCursor<'a> {
    binary: &'a LoadedBinary,
    index: Option<Arc<ExecutionSectionIndex>>,
    last_exec_idx: Option<usize>,
    last_any_idx: Option<usize>,
    stats: ExecutionLookupStats,
}

impl<'a> ExecutionSectionCursor<'a> {
    pub fn new(binary: &'a LoadedBinary) -> Self {
        let (index, rebuilds) = if binary.sections.len() > SMALL_SECTION_SCAN_THRESHOLD {
            (Some(binary.section_index_cache.get_or_build(binary)), 1)
        } else {
            (None, 0)
        };
        Self {
            binary,
            index,
            last_exec_idx: None,
            last_any_idx: None,
            stats: ExecutionLookupStats {
                rebuilds,
                ..ExecutionLookupStats::default()
            },
        }
    }

    /// Construct a cursor with an index regardless of section count (for testing
    /// and latency comparisons).
    #[doc(hidden)]
    pub fn with_forced_index(binary: &'a LoadedBinary) -> Self {
        let index = Arc::new(ExecutionSectionIndex::build(binary));
        Self {
            binary,
            index: Some(index),
            last_exec_idx: None,
            last_any_idx: None,
            stats: ExecutionLookupStats {
                rebuilds: 1,
                ..ExecutionLookupStats::default()
            },
        }
    }

    pub fn stats(&self) -> ExecutionLookupStats {
        self.stats
    }

    pub fn index(&self) -> Option<&ExecutionSectionIndex> {
        self.index.as_deref()
    }

    #[inline]
    pub fn executable_section_containing(&mut self, address: u64) -> Option<&'a SectionInfo> {
        self.stats.lookups += 1;

        if let Some(index) = self.index.as_ref() {
            let can_fast_hit = !index.has_exec_overlaps() && index.matches(self.binary);
            if can_fast_hit
                && let Some(idx) = self.last_exec_idx
                && let Some(section) = self.binary.sections.get(idx)
                && section.is_executable
                && section_contains(section, address)
            {
                self.stats.cursor_hits += 1;
                return Some(section);
            }
            if !index.matches(self.binary) {
                self.index = Some(self.binary.section_index_cache.get_or_build(self.binary));
                self.stats.rebuilds += 1;
                self.last_exec_idx = None;
                self.last_any_idx = None;
            }
            let idx = self
                .index
                .as_ref()
                .and_then(|idx_ref| idx_ref.executable_section_idx(address));
            self.last_exec_idx = idx;
            self.stats.index_hits += 1;
            return idx.and_then(|i| self.binary.sections.get(i));
        }

        // Small section count: no index; use the linear reference scan.
        self.stats.scan_hits += 1;
        self.binary.executable_section_containing_reference(address)
    }

    #[inline]
    pub fn section_containing_for_execution(&mut self, address: u64) -> Option<&'a SectionInfo> {
        self.stats.lookups += 1;

        if let Some(index) = self.index.as_ref() {
            if index.matches(self.binary)
                && let Some(idx) = self.last_any_idx
                && let Some(section) = self.binary.sections.get(idx)
                && (!index.has_all_overlaps()
                    || (section.is_executable && !index.has_exec_overlaps()))
                && section_contains(section, address)
            {
                self.stats.cursor_hits += 1;
                return Some(section);
            }
            if !index.matches(self.binary) {
                self.index = Some(self.binary.section_index_cache.get_or_build(self.binary));
                self.stats.rebuilds += 1;
                self.last_exec_idx = None;
                self.last_any_idx = None;
            }
            let idx = self
                .index
                .as_ref()
                .and_then(|idx_ref| idx_ref.execution_section_idx(address));
            self.last_any_idx = idx;
            self.stats.index_hits += 1;
            return idx.and_then(|i| self.binary.sections.get(i));
        }

        self.stats.scan_hits += 1;
        self.binary
            .section_containing_for_execution_reference(address)
    }

    #[inline]
    pub fn view_executable_bytes(&mut self, address: u64, size: usize) -> Option<&'a [u8]> {
        let section = self.executable_section_containing(address)?;
        self.binary.view_section_bytes(section, address, size)
    }

    #[inline]
    pub fn available_execution_bytes(&mut self, address: u64) -> Option<usize> {
        let section = self.section_containing_for_execution(address)?;
        self.binary.available_bytes_in_section(section, address)
    }
}
