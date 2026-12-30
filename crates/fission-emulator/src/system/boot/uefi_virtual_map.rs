//! The virtual addresses an operating system gives runtime memory with
//! `SetVirtualAddressMap` (UEFI 2.70 §8.4).

use crate::system::boot::memory_map::{
    EFI_MEMORY_DESCRIPTOR_SIZE, EFI_PAGE_SIZE, EfiMemoryDescriptor, RUNTIME_ATTRIBUTE,
};
use crate::system::boot::uefi_services::{EFI_INVALID_PARAMETER, EFI_NO_MAPPING, EFI_NOT_FOUND};
use crate::system::x86::mmu::is_canonical;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    start: u64,
    end: u64,
    virtual_start: u64,
}

/// Physical to virtual addresses of all runtime memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VirtualMap {
    ranges: Vec<Range>,
}

impl VirtualMap {
    /// The runtime memory of `raw`, an array of memory descriptors
    /// `descriptor_size` bytes apart. It has to be that of `memory`: all of it,
    /// and nothing else.
    pub fn parse(
        raw: &[u8],
        descriptor_size: usize,
        memory: &[EfiMemoryDescriptor],
    ) -> Result<Self, u64> {
        let runtime = |attribute: u64| attribute & RUNTIME_ATTRIBUTE != 0;
        let memory = || memory.iter().filter(|d| runtime(d.attribute));
        let mut ranges = Vec::new();
        for descriptor in raw.chunks(descriptor_size) {
            let field = |at: usize| {
                descriptor
                    .get(at..at + 8)
                    .and_then(|bytes| bytes.try_into().ok())
                    .map(u64::from_le_bytes)
                    .ok_or(EFI_INVALID_PARAMETER)
            };
            let (start, virtual_start, pages) = (field(8)?, field(16)?, field(24)?);
            if descriptor.len() < EFI_MEMORY_DESCRIPTOR_SIZE {
                return Err(EFI_INVALID_PARAMETER);
            }
            if !runtime(field(32)?) {
                continue;
            }
            let len = pages
                .checked_mul(EFI_PAGE_SIZE)
                .filter(|&len| len != 0)
                .ok_or(EFI_INVALID_PARAMETER)?;
            let end = start.checked_add(len).ok_or(EFI_INVALID_PARAMETER)?;
            let last = virtual_start
                .checked_add(len - 1)
                .ok_or(EFI_INVALID_PARAMETER)?;
            if !start.is_multiple_of(EFI_PAGE_SIZE)
                || !virtual_start.is_multiple_of(EFI_PAGE_SIZE)
                || !is_canonical(virtual_start)
                || !is_canonical(last)
            {
                return Err(EFI_INVALID_PARAMETER);
            }
            if !memory().any(|d| d.physical_start <= start && end <= d.physical_end()) {
                return Err(EFI_NOT_FOUND);
            }
            ranges.push(Range {
                start,
                end,
                virtual_start,
            });
        }
        ranges.sort_unstable_by_key(|range| range.start);
        if ranges.windows(2).any(|pair| pair[0].end > pair[1].start) {
            return Err(EFI_INVALID_PARAMETER);
        }
        let map = Self { ranges };
        if memory().any(|d| !map.covers(d.physical_start, d.physical_end())) {
            return Err(EFI_NO_MAPPING);
        }
        Ok(map)
    }

    fn covers(&self, mut start: u64, end: u64) -> bool {
        for range in &self.ranges {
            if range.start <= start && start < range.end {
                start = range.end;
            }
        }
        start >= end
    }

    /// The virtual address of physical `addr`.
    pub fn convert(&self, addr: u64) -> Option<u64> {
        self.ranges
            .iter()
            .find(|range| range.start <= addr && addr < range.end)
            .map(|range| range.virtual_start + (addr - range.start))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HIGH: u64 = 0xFFFF_F800_0000_0000;

    fn descriptor(start: u64, pages: u64, virtual_start: u64) -> EfiMemoryDescriptor {
        EfiMemoryDescriptor {
            mem_type: 6,
            physical_start: start,
            virtual_start,
            number_of_pages: pages,
            attribute: RUNTIME_ATTRIBUTE | 0xF,
        }
    }

    fn parse(descriptors: &[EfiMemoryDescriptor]) -> Result<VirtualMap, u64> {
        let memory = [descriptor(0x1000, 2, 0), descriptor(0x8000, 1, 0)];
        let raw: Vec<u8> = descriptors
            .iter()
            .flat_map(EfiMemoryDescriptor::encode)
            .collect();
        VirtualMap::parse(&raw, EFI_MEMORY_DESCRIPTOR_SIZE, &memory)
    }

    #[test]
    fn every_runtime_page_needs_one_address() {
        let (first, second) = (descriptor(0x1000, 1, HIGH), descriptor(0x2000, 1, 0x7000));
        let last = descriptor(0x8000, 1, HIGH + 0x5000);
        let map = parse(&[last, second, first]).unwrap();
        for (physical, linear) in [
            (0x1000, Some(HIGH)),
            (0x1FFF, Some(HIGH + 0xFFF)),
            (0x2010, Some(0x7010)),
            (0x3000, None),
            (0x8004, Some(HIGH + 0x5004)),
            (0xFFF, None),
        ] {
            assert_eq!(map.convert(physical), linear, "0x{physical:X}");
        }

        assert_eq!(parse(&[]), Err(EFI_NO_MAPPING));
        assert_eq!(parse(&[first, last]), Err(EFI_NO_MAPPING));
        assert_eq!(
            parse(&[first, second, last, descriptor(0x9000, 1, HIGH)]),
            Err(EFI_NOT_FOUND)
        );
        // Memory without the runtime attribute needs none.
        let other = EfiMemoryDescriptor {
            attribute: 0xF,
            ..descriptor(0x9001, 0, 1)
        };
        assert!(parse(&[first, second, last, other]).is_ok());
    }

    #[test]
    fn malformed_descriptors_are_refused() {
        let rest = [descriptor(0x2000, 1, 0x7000), descriptor(0x8000, 1, HIGH)];
        for bad in [
            descriptor(0x1000, 1, 0x7001),
            descriptor(0x1001, 1, HIGH),
            descriptor(0x1000, 0, HIGH),
            descriptor(0x1000, u64::MAX, HIGH),
            descriptor(0x1000, 1 << 52, HIGH),
            descriptor(0x1000, 1, 0x1234_0000_0000_0000),
            descriptor(0x1000, 2, u64::MAX - 0xFFF),
            // Overlaps the second.
            descriptor(0x1000, 2, HIGH),
        ] {
            assert_eq!(
                parse(&[bad, rest[0], rest[1]]),
                Err(EFI_INVALID_PARAMETER),
                "{bad:X?}"
            );
        }
        let raw = [0u8; EFI_MEMORY_DESCRIPTOR_SIZE + 8];
        assert_eq!(
            VirtualMap::parse(&raw, EFI_MEMORY_DESCRIPTOR_SIZE, &[]),
            Err(EFI_INVALID_PARAMETER)
        );
    }
}
