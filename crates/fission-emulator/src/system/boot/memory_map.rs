//! The firmware's physical memory map: the one owner of who holds each page of
//! guest RAM while boot services run.
//!
//! `AllocatePages`, `FreePages`, `AllocatePool`, `FreePool` and `GetMemoryMap`
//! (UEFI 2.70 §7.2) read and change this table and nothing else, so an
//! allocation can never overlap a live one, freed pages can be handed out
//! again, and the map a guest reads always describes every page of RAM once.
//!
//! Every page starts out set aside for whoever builds the machine. Building the
//! firmware then claims the pages of its own tables and opens the heap; loading
//! an image claims the image. RAM outside
//! the heap that nobody claimed is described as `EfiBootServicesData`: the
//! guest must not touch it before `ExitBootServices` and may reclaim it after.
//! The legacy area between 640 KiB and 1 MiB is `EfiReservedMemoryType`.

use std::collections::BTreeMap;

use crate::system::boot::uefi_services::{
    EFI_INVALID_PARAMETER, EFI_NOT_FOUND, EFI_OUT_OF_RESOURCES,
};

pub const EFI_PAGE_SIZE: u64 = 4096;

/// `EFI_MEMORY_TYPE` values (UEFI 2.70 §7.2). A guest may also allocate with an
/// OEM or OS-defined type, so a type stays a plain `u32` throughout.
pub mod memory_type {
    pub const RESERVED: u32 = 0;
    pub const LOADER_CODE: u32 = 1;
    pub const LOADER_DATA: u32 = 2;
    pub const BOOT_SERVICES_DATA: u32 = 4;
    pub const RUNTIME_SERVICES_CODE: u32 = 5;
    pub const RUNTIME_SERVICES_DATA: u32 = 6;
    pub const CONVENTIONAL: u32 = 7;
    pub const ACPI_RECLAIM: u32 = 9;
    pub const PERSISTENT: u32 = 14;
    /// `EfiMaxMemoryType`: the first value the specification does not define.
    pub const MAX: u32 = 15;
    /// First OEM-defined type; everything from here up is a legal request.
    pub const OEM_MIN: u32 = 0x7000_0000;
}

/// `EFI_MEMORY_UC | WC | WT | WB`.
const CACHE_ATTRIBUTES: u64 = 0x0F;
/// `EFI_MEMORY_RUNTIME`: the region must stay mapped for runtime services.
pub(super) const RUNTIME_ATTRIBUTE: u64 = 1 << 63;

/// `EFI_MEMORY_DESCRIPTOR` (UEFI 2.70 §7.2), reported as 48 bytes per entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EfiMemoryDescriptor {
    pub mem_type: u32,
    pub physical_start: u64,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    pub attribute: u64,
}

pub const EFI_MEMORY_DESCRIPTOR_SIZE: usize = 48;
pub const EFI_MEMORY_DESCRIPTOR_VERSION: u32 = 1;

impl EfiMemoryDescriptor {
    pub(super) fn physical_end(&self) -> u64 {
        self.physical_start + self.number_of_pages * EFI_PAGE_SIZE
    }

    pub fn encode(&self) -> [u8; EFI_MEMORY_DESCRIPTOR_SIZE] {
        let mut out = [0u8; EFI_MEMORY_DESCRIPTOR_SIZE];
        out[0..4].copy_from_slice(&self.mem_type.to_le_bytes());
        out[8..16].copy_from_slice(&self.physical_start.to_le_bytes());
        out[16..24].copy_from_slice(&self.virtual_start.to_le_bytes());
        out[24..32].copy_from_slice(&self.number_of_pages.to_le_bytes());
        out[32..40].copy_from_slice(&self.attribute.to_le_bytes());
        out
    }
}

/// Who holds a run of pages. The allocation services hand out `Free` only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Holder {
    Free,
    /// Set aside for building the machine; [`PhysMemoryMap::claim`] may take it.
    Setup,
    /// Firmware tables, the loaded image, the boot stack, open file handles.
    /// The guest cannot free it.
    Firmware,
    /// `AllocatePages`. `FreePages` may return any part of it.
    Pages,
    /// `AllocatePool`. `FreePool` returns it whole.
    Pool,
}

/// Where an allocation may be placed (`EFI_ALLOCATE_TYPE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Placement {
    Any,
    /// `AllocateMaxAddress`: the last byte is at or below this address.
    Below(u64),
    /// `AllocateAddress`: exactly here.
    At(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Region {
    end: u64,
    mem_type: u32,
    holder: Holder,
}

/// See the module documentation.
pub struct PhysMemoryMap {
    /// Start address to region; regions never overlap and cover all RAM.
    regions: BTreeMap<u64, Region>,
    ram_bytes: u64,
    key: u64,
}

impl PhysMemoryMap {
    /// Describe `ram`, a list of disjoint `[start, end)` ranges, with nothing
    /// allocated. A partial page at either end of a range is left out.
    pub(crate) fn new(ram: impl IntoIterator<Item = (u64, u64)>) -> Self {
        const LEGACY_START: u64 = 0xA_0000;
        const LEGACY_END: u64 = 0x10_0000;
        let mut regions = BTreeMap::new();
        let mut ram_bytes = 0;
        for (start, end) in ram {
            let Some(start) = start.checked_next_multiple_of(EFI_PAGE_SIZE) else {
                continue;
            };
            let end = end & !(EFI_PAGE_SIZE - 1);
            for (low, high, mem_type) in [
                (0, LEGACY_START, memory_type::BOOT_SERVICES_DATA),
                (LEGACY_START, LEGACY_END, memory_type::RESERVED),
                (LEGACY_END, u64::MAX, memory_type::BOOT_SERVICES_DATA),
            ] {
                let (start, end) = (start.max(low), end.min(high));
                if start < end {
                    ram_bytes += end - start;
                    regions.insert(
                        start,
                        Region {
                            end,
                            mem_type,
                            holder: Holder::Setup,
                        },
                    );
                }
            }
        }
        Self {
            regions,
            ram_bytes,
            key: 1,
        }
    }

    /// Bytes of RAM the map describes.
    pub(crate) fn ram_bytes(&self) -> u64 {
        self.ram_bytes
    }

    /// The `MapKey` that `ExitBootServices` must present: it changes with
    /// every change of the map.
    pub(crate) fn key(&self) -> u64 {
        self.key
    }

    /// Open the whole pages of `[start, start + len)` to the allocation
    /// services. False, and no change, unless all of it was set aside.
    pub(crate) fn open_heap(&mut self, start: u64, len: u64) -> bool {
        let Some(first) = start.checked_next_multiple_of(EFI_PAGE_SIZE) else {
            return false;
        };
        let last = start.saturating_add(len) & !(EFI_PAGE_SIZE - 1);
        first >= last
            || self.reassign(
                first,
                last,
                |held| held == Holder::Setup,
                Holder::Free,
                memory_type::CONVENTIONAL,
            )
    }

    /// Take every page that `[start, start + len)` touches for the firmware.
    /// False, and no change, when part of it is not RAM or already in use.
    pub(crate) fn claim(&mut self, start: u64, len: u64, mem_type: u32) -> bool {
        let Some(end) = start
            .checked_add(len)
            .and_then(|end| end.checked_next_multiple_of(EFI_PAGE_SIZE))
        else {
            return false;
        };
        self.reassign(
            start & !(EFI_PAGE_SIZE - 1),
            end,
            |held| matches!(held, Holder::Setup | Holder::Free),
            Holder::Firmware,
            mem_type,
        )
    }

    /// Allocate `pages` contiguous pages at the lowest free address that
    /// `placement` allows. The error is an `EFI_STATUS`.
    pub(crate) fn allocate(
        &mut self,
        placement: Placement,
        mem_type: u32,
        pages: u64,
        holder: Holder,
    ) -> Result<u64, u64> {
        if pages == 0 || !is_allocatable(mem_type) {
            return Err(EFI_INVALID_PARAMETER);
        }
        let bytes = pages
            .checked_mul(EFI_PAGE_SIZE)
            .ok_or(EFI_OUT_OF_RESOURCES)?;
        let start = match placement {
            Placement::At(start) => {
                if !start.is_multiple_of(EFI_PAGE_SIZE) {
                    return Err(EFI_INVALID_PARAMETER);
                }
                start
            }
            Placement::Any | Placement::Below(_) => {
                let limit = match placement {
                    // `highest` is the last usable byte, so the end may equal
                    // `highest + 1`.
                    Placement::Below(highest) => highest.saturating_add(1),
                    _ => u64::MAX,
                };
                self.regions
                    .iter()
                    .filter(|(_, region)| region.holder == Holder::Free)
                    .find(|(start, region)| {
                        start
                            .checked_add(bytes)
                            .is_some_and(|end| end <= region.end.min(limit))
                    })
                    .map(|(&start, _)| start)
                    .ok_or(EFI_OUT_OF_RESOURCES)?
            }
        };
        let end = start.checked_add(bytes).ok_or(EFI_NOT_FOUND)?;
        if self.reassign(start, end, |held| held == Holder::Free, holder, mem_type) {
            Ok(start)
        } else {
            Err(EFI_NOT_FOUND)
        }
    }

    /// `FreePages`: any whole pages that `AllocatePages` handed out, also only
    /// a part of one allocation. The error is an `EFI_STATUS`.
    pub(crate) fn free_pages(&mut self, start: u64, pages: u64) -> Result<(), u64> {
        if pages == 0 || !start.is_multiple_of(EFI_PAGE_SIZE) {
            return Err(EFI_INVALID_PARAMETER);
        }
        let end = pages
            .checked_mul(EFI_PAGE_SIZE)
            .and_then(|bytes| start.checked_add(bytes))
            .ok_or(EFI_NOT_FOUND)?;
        if self.reassign(
            start,
            end,
            |held| held == Holder::Pages,
            Holder::Free,
            memory_type::CONVENTIONAL,
        ) {
            Ok(())
        } else {
            Err(EFI_NOT_FOUND)
        }
    }

    /// Free the one allocation that starts at `start` and belongs to `holder`.
    /// False when there is none.
    pub(crate) fn release(&mut self, start: u64, holder: Holder) -> bool {
        let Some(end) = self
            .regions
            .get(&start)
            .filter(|region| region.holder == holder)
            .map(|region| region.end)
        else {
            return false;
        };
        self.reassign(
            start,
            end,
            |_| true,
            Holder::Free,
            memory_type::CONVENTIONAL,
        )
    }

    /// The map as `GetMemoryMap` reports it: sorted, without overlaps, adjacent
    /// ranges of one type joined.
    pub(crate) fn descriptors(&self) -> Vec<EfiMemoryDescriptor> {
        let mut out: Vec<EfiMemoryDescriptor> = Vec::new();
        for (&start, region) in &self.regions {
            let pages = (region.end - start) / EFI_PAGE_SIZE;
            if let Some(last) = out.last_mut()
                && last.mem_type == region.mem_type
                && last.physical_start + last.number_of_pages * EFI_PAGE_SIZE == start
            {
                last.number_of_pages += pages;
                continue;
            }
            let runtime = matches!(
                region.mem_type,
                memory_type::RUNTIME_SERVICES_CODE | memory_type::RUNTIME_SERVICES_DATA
            );
            out.push(EfiMemoryDescriptor {
                mem_type: region.mem_type,
                physical_start: start,
                virtual_start: start,
                number_of_pages: pages,
                attribute: if runtime {
                    CACHE_ATTRIBUTES | RUNTIME_ATTRIBUTE
                } else {
                    CACHE_ATTRIBUTES
                },
            });
        }
        out
    }

    /// Hand page-aligned `[start, end)` to `holder`, provided every page of it
    /// is RAM whose holder satisfies `allowed`. All or nothing.
    fn reassign(
        &mut self,
        start: u64,
        end: u64,
        allowed: impl Fn(Holder) -> bool,
        holder: Holder,
        mem_type: u32,
    ) -> bool {
        if start >= end {
            return false;
        }
        let mut at = start;
        while at < end {
            match self.regions.range(..=at).next_back() {
                Some((_, region)) if region.end > at && allowed(region.holder) => at = region.end,
                _ => return false,
            }
        }

        self.split(start);
        self.split(end);
        while let Some((&inside, _)) = self.regions.range(start..end).next() {
            self.regions.remove(&inside);
        }
        let (mut start, mut end) = (start, end);
        if holder == Holder::Free {
            // Join the free neighbours, so a later allocation can span them.
            if let Some((&before, region)) = self.regions.range(..start).next_back()
                && region.end == start
                && region.holder == Holder::Free
            {
                self.regions.remove(&before);
                start = before;
            }
            if let Some(region) = self.regions.get(&end)
                && region.holder == Holder::Free
            {
                let after = region.end;
                self.regions.remove(&end);
                end = after;
            }
        }
        self.regions.insert(
            start,
            Region {
                end,
                mem_type,
                holder,
            },
        );
        self.key = self.key.wrapping_add(1);
        true
    }

    /// Make `at` a region boundary if it lies inside a region.
    fn split(&mut self, at: u64) {
        if let Some((_, region)) = self.regions.range_mut(..at).next_back()
            && region.end > at
        {
            let upper = *region;
            region.end = at;
            self.regions.insert(at, upper);
        }
    }
}

/// Whether a guest may allocate memory of this type. `EfiConventionalMemory`
/// names free memory, there is no persistent memory, and the specification
/// reserves the values between its own types and the OEM range.
fn is_allocatable(mem_type: u32) -> bool {
    !matches!(
        mem_type,
        memory_type::CONVENTIONAL | memory_type::PERSISTENT
    ) && (mem_type < memory_type::MAX || mem_type >= memory_type::OEM_MIN)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const PAGE: u64 = EFI_PAGE_SIZE;

    fn map() -> PhysMemoryMap {
        let mut map = PhysMemoryMap::new([(0, 0xB_8000), (0xC_0000, 64 * MIB)]);
        assert!(map.open_heap(2 * MIB, 62 * MIB));
        map
    }

    fn pages(map: &mut PhysMemoryMap, placement: Placement, pages: u64) -> Result<u64, u64> {
        map.allocate(placement, memory_type::LOADER_DATA, pages, Holder::Pages)
    }

    /// Descriptors are sorted, do not overlap and add up to the RAM given.
    fn assert_covers_ram_once(map: &PhysMemoryMap) {
        let descriptors = map.descriptors();
        for pair in descriptors.windows(2) {
            assert!(
                pair[0].physical_start + pair[0].number_of_pages * PAGE <= pair[1].physical_start,
                "{pair:X?}"
            );
        }
        let total: u64 = descriptors.iter().map(|d| d.number_of_pages * PAGE).sum();
        assert_eq!(total, 0xB_8000 + 64 * MIB - 0xC_0000);
        assert_eq!(total, map.ram_bytes());
    }

    #[test]
    fn describes_all_ram_and_keeps_low_memory_out_of_reach() {
        let mut map = map();
        assert_covers_ram_once(&map);
        let kinds: Vec<_> = map
            .descriptors()
            .iter()
            .map(|d| (d.physical_start, d.mem_type))
            .collect();
        assert_eq!(
            kinds,
            [
                (0, memory_type::BOOT_SERVICES_DATA),
                (0xA_0000, memory_type::RESERVED),
                (0xC_0000, memory_type::RESERVED),
                (MIB, memory_type::BOOT_SERVICES_DATA),
                (2 * MIB, memory_type::CONVENTIONAL),
            ]
        );
        for outside in [0, 0x1000, 0xF_8000, MIB, 64 * MIB, u64::MAX - 0xFFF] {
            assert_eq!(
                pages(&mut map, Placement::At(outside), 1),
                Err(EFI_NOT_FOUND),
                "0x{outside:X}"
            );
        }
        assert_eq!(pages(&mut map, Placement::Any, 1), Ok(2 * MIB));
    }

    #[test]
    fn an_address_inside_a_live_allocation_is_refused() {
        let mut map = map();
        let start = pages(&mut map, Placement::Any, 4).unwrap();
        let key = map.key();
        for page in 0..4 {
            assert_eq!(
                pages(&mut map, Placement::At(start + page * PAGE), 1),
                Err(EFI_NOT_FOUND)
            );
        }
        // Reaching into it from below fails as well, and changes nothing.
        assert_eq!(map.key(), key);
        assert_eq!(
            pages(&mut map, Placement::At(start + 4 * PAGE), 1),
            Ok(start + 4 * PAGE)
        );
        assert_ne!(map.key(), key);
        assert_eq!(map.free_pages(start + 2 * PAGE, 2), Ok(()));
        assert_eq!(
            pages(&mut map, Placement::At(start + 2 * PAGE), 3),
            Err(EFI_NOT_FOUND)
        );
        assert_covers_ram_once(&map);
    }

    #[test]
    fn freed_memory_is_handed_out_again_whole() {
        let mut map = map();
        let all = 62 * MIB / PAGE;
        for _ in 0..3 {
            let start = pages(&mut map, Placement::Any, all).unwrap();
            assert_eq!(
                pages(&mut map, Placement::Any, 1),
                Err(EFI_OUT_OF_RESOURCES)
            );
            // Returned in three pieces, middle last.
            assert_eq!(map.free_pages(start, 10), Ok(()));
            assert_eq!(map.free_pages(start + 20 * PAGE, all - 20), Ok(()));
            assert_eq!(map.free_pages(start + 10 * PAGE, 10), Ok(()));
            assert_covers_ram_once(&map);
        }
        assert_eq!(map.free_pages(2 * MIB, 1), Err(EFI_NOT_FOUND));
    }

    #[test]
    fn placement_limits_and_sizes_are_checked() {
        let mut map = map();
        assert_eq!(
            pages(&mut map, Placement::Below(2 * MIB + PAGE - 2), 1),
            Err(EFI_OUT_OF_RESOURCES)
        );
        assert_eq!(
            pages(&mut map, Placement::Below(2 * MIB + PAGE - 1), 1),
            Ok(2 * MIB)
        );
        assert_eq!(
            pages(&mut map, Placement::Below(u64::MAX), 1),
            Ok(2 * MIB + PAGE)
        );
        assert_eq!(
            pages(&mut map, Placement::At(3 * MIB + 1), 1),
            Err(EFI_INVALID_PARAMETER)
        );
        assert_eq!(
            pages(&mut map, Placement::Any, 0),
            Err(EFI_INVALID_PARAMETER)
        );
        for huge in [1 << 52, u64::MAX / PAGE, u64::MAX] {
            assert_eq!(
                pages(&mut map, Placement::Any, huge),
                Err(EFI_OUT_OF_RESOURCES)
            );
        }
    }

    #[test]
    fn types_and_the_runtime_attribute_are_reported_as_given() {
        let mut map = map();
        for mem_type in [0, 1, 6, 5, 10, 13, 0x7000_0000, 0x8000_0001] {
            let start = map
                .allocate(Placement::Any, mem_type, 1, Holder::Pool)
                .unwrap();
            let reported = map
                .descriptors()
                .into_iter()
                .find(|d| d.physical_start == start)
                .unwrap();
            assert_eq!(reported.mem_type, mem_type);
            assert_eq!(
                reported.attribute >> 63,
                u64::from(mem_type == 5 || mem_type == 6)
            );
        }
        for mem_type in [7, 14, 15, 0x6FFF_FFFF] {
            assert_eq!(
                map.allocate(Placement::Any, mem_type, 1, Holder::Pages),
                Err(EFI_INVALID_PARAMETER)
            );
        }
    }

    #[test]
    fn only_the_right_service_frees_an_allocation() {
        let mut map = map();
        let pool = map
            .allocate(Placement::Any, memory_type::LOADER_DATA, 2, Holder::Pool)
            .unwrap();
        assert!(map.claim(8 * MIB, 1, memory_type::LOADER_CODE));
        assert_eq!(map.free_pages(pool, 2), Err(EFI_NOT_FOUND));
        assert_eq!(map.free_pages(8 * MIB, 1), Err(EFI_NOT_FOUND));
        assert!(!map.release(pool + PAGE, Holder::Pool));
        assert!(!map.release(8 * MIB, Holder::Pool));
        assert!(map.release(pool, Holder::Pool));
        assert!(!map.release(pool, Holder::Pool));
        assert!(!map.claim(8 * MIB, 1, memory_type::LOADER_CODE));
        assert!(!map.claim(63 * MIB, 2 * MIB, memory_type::LOADER_CODE));
        assert!(!map.claim(u64::MAX, 1, memory_type::LOADER_CODE));
        assert_covers_ram_once(&map);
    }
}
