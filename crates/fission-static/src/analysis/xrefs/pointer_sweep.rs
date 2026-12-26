use crate::analysis::xrefs::{OPERAND_INDEX_MNEMONIC, Xref, XrefType};
use fission_loader::loader::LoadedBinary;
use std::collections::BTreeMap;

/// Sweeps non-executable data sections to find hardcoded pointers (e.g. vtables, callback arrays).
pub struct PointerSweeper {
    /// Ordered map from start address to end address for fast lookup.
    valid_regions: BTreeMap<u64, u64>,
    pointer_size: usize,
    is_little_endian: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PointerSweepCoverage {
    pub candidate_sections: usize,
    pub completed_sections: usize,
    pub omitted_sections: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PointerSweepResult {
    pub xrefs: Vec<Xref>,
    pub coverage: PointerSweepCoverage,
}

impl PointerSweeper {
    pub fn new(binary: &LoadedBinary) -> Self {
        let mut intervals: Vec<(u64, u64)> = Vec::new();
        for section in &binary.inner().sections {
            if !section.is_addressable() {
                continue;
            }
            let start = section.virtual_address;
            let end = start.saturating_add(section.virtual_size);
            if start < end {
                intervals.push((start, end));
            }
        }
        // `is_valid_pointer` asks only the interval with the nearest start, so
        // the intervals must not overlap: a section nested in another, or two
        // starting at the same address, would otherwise hide the rest of the
        // longer one. Merge overlapping and touching ranges.
        intervals.sort_unstable();
        let mut valid_regions = BTreeMap::new();
        let mut merged: Option<(u64, u64)> = None;
        for (start, end) in intervals {
            merged = match merged {
                Some((cur_start, cur_end)) if start <= cur_end => {
                    Some((cur_start, cur_end.max(end)))
                }
                Some((cur_start, cur_end)) => {
                    valid_regions.insert(cur_start, cur_end);
                    Some((start, end))
                }
                None => Some((start, end)),
            };
        }
        if let Some((start, end)) = merged {
            valid_regions.insert(start, end);
        }

        // Detect pointer size based on architecture.
        // Default to 8 bytes for 64-bit, 4 bytes for 32-bit.
        let pointer_size = if binary.is_64bit { 8 } else { 4 };

        let is_little_endian = binary.is_little_endian();

        Self {
            valid_regions,
            pointer_size,
            is_little_endian,
        }
    }

    #[must_use]
    pub fn candidate_section_count(binary: &LoadedBinary) -> usize {
        binary
            .inner()
            .sections
            .iter()
            .filter(|section| is_pointer_sweep_candidate(section))
            .count()
    }

    /// Checks if a given value is a valid virtual address within the binary's mapped sections.
    pub fn is_valid_pointer(&self, val: u64) -> bool {
        if val == 0 {
            return false;
        }
        // Find the section that might contain this address.
        // range(..=val).next_back() gives the section with the largest start address <= val.
        if let Some((&start, &end)) = self.valid_regions.range(..=val).next_back() {
            if val >= start && val < end {
                return true;
            }
        }
        false
    }

    /// Sweeps all non-executable data sections and returns newly discovered Xrefs.
    pub fn sweep(&self, binary: &LoadedBinary) -> Vec<Xref> {
        self.sweep_with_coverage(binary).xrefs
    }

    /// Sweeps the documented pointer-sized slots and reports file-backed coverage.
    pub fn sweep_with_coverage(&self, binary: &LoadedBinary) -> PointerSweepResult {
        let mut result = PointerSweepResult::default();

        for section in &binary.inner().sections {
            // Only sweep non-executable sections that are readable and have actual file data.
            if !is_pointer_sweep_candidate(section) {
                continue;
            }
            result.coverage.candidate_sections += 1;

            let start_offset = section.file_offset as usize;
            let end_offset = start_offset.saturating_add(section.file_size as usize);
            let Some(code) = binary.data.as_slice().get(start_offset..end_offset) else {
                result.coverage.omitted_sections += 1;
                continue;
            };
            result.coverage.completed_sections += 1;

            let base_addr = section.virtual_address;

            // Stride by the pointer size over *aligned addresses* to reduce false
            // positives. The alignment is of the virtual address, not of the
            // offset into the section: a section that starts off-alignment
            // (its VA is 4 mod 8, say) holds its pointers at addresses that are
            // 0 mod 8, and striding from its first byte would never land on one.
            let alignment = self.pointer_size;
            let mut i = (alignment - (base_addr % alignment as u64) as usize) % alignment;

            while i + self.pointer_size <= code.len() {
                let chunk = &code[i..i + self.pointer_size];
                let val = if self.pointer_size == 8 {
                    if self.is_little_endian {
                        u64::from_le_bytes(chunk.try_into().unwrap())
                    } else {
                        u64::from_be_bytes(chunk.try_into().unwrap())
                    }
                } else {
                    if self.is_little_endian {
                        u32::from_le_bytes(chunk.try_into().unwrap()) as u64
                    } else {
                        u32::from_be_bytes(chunk.try_into().unwrap()) as u64
                    }
                };

                if self.is_valid_pointer(val) {
                    result.xrefs.push(Xref {
                        from_addr: base_addr + i as u64,
                        to_addr: val,
                        xref_type: XrefType::Data,
                        operand_index: OPERAND_INDEX_MNEMONIC,
                        sleigh_kind: None,
                        flow_kind: None,
                    });
                }

                i += alignment;
            }
        }

        result
    }
}

fn is_pointer_sweep_candidate(section: &fission_loader::loader::SectionInfo) -> bool {
    !section.is_executable && section.is_readable && section.file_size > 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, LoadedBinaryInner, SectionInfo};
    use std::collections::HashMap;
    use std::sync::Arc;

    #[test]
    fn test_pointer_sweeper() {
        let mut sections = Vec::new();

        // Dummy text section (0x1000..0x2000)
        sections.push(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x1000,
            file_offset: 0x1000,
            file_size: 0x1000,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        });

        // Dummy data section (0x2000..0x3000)
        sections.push(SectionInfo {
            name: ".data".to_string(),
            virtual_address: 0x2000,
            virtual_size: 0x1000,
            file_offset: 0x2000,
            file_size: 0x1000,
            is_executable: false,
            is_readable: true,
            is_writable: true,
        });

        // Construct 4096 bytes of dummy memory for the file.
        // We only care about file offset 0x2000 (which is the .data section).
        // Let's create a file of size 0x3000
        let mut file_data = vec![0u8; 0x3000];

        // Plant some valid 64-bit pointers in .data at offset 0x2000
        // Pointer 1: 0x1008 (points to .text) - Little Endian 64-bit
        file_data[0x2000..0x2008].copy_from_slice(&0x1008u64.to_le_bytes());

        // Pointer 2: 0x2050 (points to .data)
        file_data[0x2008..0x2010].copy_from_slice(&0x2050u64.to_le_bytes());

        // Pointer 3: 0x5000 (invalid pointer, outside sections)
        file_data[0x2010..0x2018].copy_from_slice(&0x5000u64.to_le_bytes());

        let inner = LoadedBinaryInner {
            path: "".to_string(),
            hash: "".to_string(),
            data: Arc::new(DataBuffer::Heap(file_data)),
            arch_spec: "x86:LE:64:default".to_string(),
            load_spec: None,
            architecture: None,
            entry_point: 0x1000,
            image_base: 0x0,
            functions: Vec::new(),
            sections,
            is_64bit: true,
            format: "ELF".to_string(),
            iat_symbols: HashMap::new(),
            global_symbols: HashMap::new(),
            global_symbol_sizes: HashMap::new(),
            relocation_symbols: HashMap::new(),
            pool_records: Vec::new(),
            function_addr_index: HashMap::new(),
            function_name_index: HashMap::new(),
            functions_sorted: true,
            inferred_types: Vec::new(),
            string_map: HashMap::new(),
            pdb_debug_info: None,
            relocations: Vec::new(),
            rich_header_records: None,
            symbol_versions: HashMap::new(),
            symbol_version_names: HashMap::new(),
            cfg_label_leaders: Vec::new(),
            low_bit_mode_starts: Vec::new(),
            mapped_data_ranges: Vec::new(),
            loader_symbols: Vec::new(),
            user_signatures: Default::default(),
            user_comments: Default::default(),
            user_breakpoints: Vec::new(),
            user_watchpoints: Vec::new(),
        };

        let binary = LoadedBinary::from_inner(inner);

        let sweeper = PointerSweeper::new(&binary);

        let xrefs = sweeper.sweep(&binary);

        // We expect exactly 2 xrefs (0x1008 and 0x2050)
        assert_eq!(xrefs.len(), 2);

        // Check first xref
        assert_eq!(xrefs[0].from_addr, 0x2000);
        assert_eq!(xrefs[0].to_addr, 0x1008);
        assert_eq!(xrefs[0].xref_type, XrefType::Data);

        // Check second xref
        assert_eq!(xrefs[1].from_addr, 0x2008);
        assert_eq!(xrefs[1].to_addr, 0x2050);
        assert_eq!(xrefs[1].xref_type, XrefType::Data);
    }

    #[test]
    fn test_pointer_sweeper_respects_big_endian_target() {
        let sections = vec![
            SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x1000,
                virtual_size: 0x10,
                file_offset: 0,
                file_size: 0x10,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            },
            SectionInfo {
                name: ".data".to_string(),
                virtual_address: 0x2000,
                virtual_size: 0x1000,
                file_offset: 0x10,
                file_size: 0x18,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            },
        ];
        let mut file_data = vec![0u8; 0x28];
        file_data[0x10..0x18].copy_from_slice(&0x1008u64.to_be_bytes());
        file_data[0x18..0x20].copy_from_slice(&0x2050u64.to_be_bytes());
        file_data[0x20..0x28].copy_from_slice(&0x5000u64.to_be_bytes());

        let binary = LoadedBinaryBuilder::new(
            "big-endian-pointer-test".to_string(),
            DataBuffer::Heap(file_data),
        )
        .format("ELF")
        .arch_spec("MIPS:BE:64:default")
        .is_64bit(true)
        .add_sections(sections)
        .build()
        .expect("synthetic big-endian binary should build");

        let sweeper = PointerSweeper::new(&binary);
        assert!(!sweeper.is_little_endian);

        let xrefs = sweeper.sweep(&binary);
        assert_eq!(
            xrefs
                .iter()
                .map(|xref| (xref.from_addr, xref.to_addr))
                .collect::<Vec<_>>(),
            vec![(0x2000, 0x1008), (0x2008, 0x2050)]
        );
    }

    /// A binary with a `.text` at 0x1000 and a data section at `data_va`
    /// holding two 8-byte pointers (to 0x1000 and 0x1008) at the first two
    /// 8-aligned *addresses* at or after `data_va`.
    fn sweep_data_section_at(data_va: u64) -> Vec<(u64, u64)> {
        let pad = (8 - data_va % 8) % 8; // bytes before the first aligned slot
        let mut file_data = vec![0u8; 0x10];
        file_data.extend(std::iter::repeat_n(0u8, pad as usize));
        file_data.extend_from_slice(&0x1000u64.to_le_bytes());
        file_data.extend_from_slice(&0x1008u64.to_le_bytes());
        let binary = LoadedBinaryBuilder::new(
            "unaligned-section-test".to_string(),
            DataBuffer::Heap(file_data.clone()),
        )
        .format("ELF")
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_sections(vec![
            SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x1000,
                virtual_size: 0x10,
                file_offset: 0,
                file_size: 0x10,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            },
            SectionInfo {
                name: ".rodata".to_string(),
                virtual_address: data_va,
                virtual_size: file_data.len() as u64 - 0x10,
                file_offset: 0x10,
                file_size: file_data.len() as u64 - 0x10,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            },
        ])
        .build()
        .expect("synthetic binary should build");
        PointerSweeper::new(&binary)
            .sweep(&binary)
            .iter()
            .map(|xref| (xref.from_addr, xref.to_addr))
            .collect()
    }

    #[test]
    fn pointers_in_a_section_that_starts_off_alignment_are_still_found() {
        // The section starts at 0x2004, so its pointers sit at 0x2008 and
        // 0x2010. Striding from the section's first byte read 0x2004, 0x200c, ...
        // and never saw an aligned slot.
        assert_eq!(
            sweep_data_section_at(0x2004),
            vec![(0x2008, 0x1000), (0x2010, 0x1008)]
        );
    }

    #[test]
    fn pointers_in_an_aligned_section_are_unchanged() {
        // Positive control: an aligned section is swept exactly as before.
        assert_eq!(
            sweep_data_section_at(0x2000),
            vec![(0x2000, 0x1000), (0x2008, 0x1008)]
        );
    }

    #[test]
    fn non_loadable_zero_address_section_is_not_a_pointer_target() {
        let mut file_data = vec![0u8; 0x38];
        file_data[0..8].copy_from_slice(&8u64.to_le_bytes());
        file_data[8..16].copy_from_slice(&0x3fu64.to_le_bytes());
        file_data[16..24].copy_from_slice(&0x1008u64.to_le_bytes());

        let binary = LoadedBinaryBuilder::new(
            "zero-vma-debug-pointer-test".to_string(),
            DataBuffer::Heap(file_data),
        )
        .format("ELF")
        .is_64bit(true)
        .add_sections(vec![
            SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x1000,
                virtual_size: 0x10,
                file_offset: 0x30,
                file_size: 0,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            },
            SectionInfo {
                name: ".data".to_string(),
                virtual_address: 0x2000,
                virtual_size: 0x18,
                file_offset: 0,
                file_size: 0x18,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            },
            SectionInfo {
                name: ".debug_info".to_string(),
                virtual_address: 0,
                virtual_size: 0x100,
                file_offset: 0x18,
                file_size: 0x20,
                is_executable: false,
                is_readable: false,
                is_writable: false,
            },
        ])
        .build()
        .expect("build synthetic ELF sections");

        let sweeper = PointerSweeper::new(&binary);
        let xrefs = sweeper.sweep(&binary);

        assert_eq!(
            xrefs
                .iter()
                .map(|xref| (xref.from_addr, xref.to_addr))
                .collect::<Vec<_>>(),
            vec![(0x2010, 0x1008)],
            "small values covered only by a zero-VMA debug section are not pointers"
        );
    }

    fn sweeper_over(sections: &[(u64, u64)]) -> PointerSweeper {
        let mut builder = LoadedBinaryBuilder::new(
            "pointer-sweep-intervals".to_string(),
            DataBuffer::Heap(vec![0u8; 0x10]),
        )
        .format("ELF")
        .image_base(0x1000)
        .arch_spec("x86:LE:64:default")
        .is_64bit(true);
        for (i, &(start, size)) in sections.iter().enumerate() {
            builder = builder.add_section(SectionInfo {
                name: format!(".s{i}"),
                virtual_address: start,
                virtual_size: size,
                file_offset: 0,
                file_size: 0,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            });
        }
        PointerSweeper::new(&builder.build().expect("synthetic binary should build"))
    }

    /// An address inside an enclosing section is a valid pointer even when a
    /// section nested in it starts closer to the address: the lookup takes the
    /// nearest start at or below the value, so a nested interval that ends
    /// early used to hide the rest of the one around it.
    #[test]
    fn a_nested_section_does_not_hide_the_tail_of_its_enclosing_section() {
        let sweeper = sweeper_over(&[(0x1000, 0x4000), (0x2000, 0x1000)]);
        assert!(sweeper.is_valid_pointer(0x2800), "inside both");
        assert!(
            sweeper.is_valid_pointer(0x3500),
            "tail of the enclosing one"
        );
        assert!(
            sweeper.is_valid_pointer(0x4fff),
            "last byte of the enclosing one"
        );
        assert!(!sweeper.is_valid_pointer(0x5000), "one past the end");
        assert!(!sweeper.is_valid_pointer(0xfff), "before the first section");
    }

    #[test]
    fn two_sections_with_the_same_start_keep_the_longer_extent() {
        let sweeper = sweeper_over(&[(0x2000, 0x2000), (0x2000, 0x100)]);
        assert!(sweeper.is_valid_pointer(0x2800));
    }

    #[test]
    fn disjoint_sections_still_leave_the_gap_between_them_invalid() {
        let sweeper = sweeper_over(&[(0x1000, 0x1000), (0x3000, 0x1000)]);
        assert!(sweeper.is_valid_pointer(0x1800));
        assert!(!sweeper.is_valid_pointer(0x2800), "the gap");
        assert!(sweeper.is_valid_pointer(0x3800));
    }
}
