use super::{FunctionInfo, LoadedBinary, START_ADDRESS_RECORD_ORIGIN, SectionInfo};
use crate::loader::reader::Endian;
use crate::prelude::*;

/// Largest image [`LoadedBinary::get_memory_mapped_data`] will materialise.
pub const MAX_MAPPED_IMAGE_BYTES: u64 = 1 << 30;

impl LoadedBinary {
    /// Sort sections by virtual address for binary search
    pub fn sort_sections(&mut self) {
        self.sections.sort_by_key(|s| s.virtual_address);
    }

    /// Get bytes at a given address using binary search for O(log N) lookup
    pub fn get_bytes(&self, address: u64, size: usize) -> Option<Vec<u8>> {
        self.view_bytes(address, size).map(|s| s.to_vec())
    }

    /// Get a slice of bytes at a given address (zero-copy)
    pub fn view_bytes(&self, address: u64, size: usize) -> Option<&[u8]> {
        let idx = self.sections.binary_search_by(|section| {
            if address < section.virtual_address {
                std::cmp::Ordering::Greater
            } else if address >= section.virtual_address.saturating_add(section.virtual_size) {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        });

        if let Ok(idx) = idx {
            let section = &self.sections[idx];
            if let Some(bytes) = self.view_section_bytes(section, address, size) {
                return Some(bytes);
            }
        }
        // The search assumes sections are disjoint and non-empty. A zero-sized
        // section can steer it past the section that does contain `address`,
        // and a relocatable object's overlapping placeholder ranges (`.text`,
        // `.data` and `.bss` all at 0) make it stop on an arbitrary one of
        // them -- `.bss`, say, which holds no bytes -- while a neighbour does.
        // A miss is confirmed against the (few) sections before it is believed.
        self.sections
            .iter()
            .filter(|section| section_contains(section, address))
            .find_map(|section| self.view_section_bytes(section, address, size))
    }

    /// [`view_bytes`](Self::view_bytes), but only when the section holds all
    /// `size` bytes at `address`. A fixed-width field read -- an opcode and its
    /// operand, say -- must not index into a window that the end of the section
    /// cut short.
    pub fn view_bytes_exact(&self, address: u64, size: usize) -> Option<&[u8]> {
        self.view_bytes(address, size)
            .filter(|bytes| bytes.len() == size)
    }

    /// Get bytes for instruction decoding, preferring executable sections when
    /// relocatable objects map multiple sections to the same virtual address.
    pub fn view_executable_bytes(&self, address: u64, size: usize) -> Option<&[u8]> {
        let section = self.executable_section_containing(address)?;
        self.view_section_bytes(section, address, size)
    }

    /// Return the executable section containing `address` via plain linear scan.
    pub fn executable_section_containing_reference(&self, address: u64) -> Option<&SectionInfo> {
        self.sections
            .iter()
            .filter(|section| section.is_executable && section_contains(section, address))
            .min_by_key(|section| section.file_offset)
    }

    /// Return the executable section containing `address`.
    /// Uses an immutable COW-token-bound interval index once `sections.len()`
    /// exceeds [`super::SMALL_SECTION_SCAN_THRESHOLD`].
    pub fn executable_section_containing(&self, address: u64) -> Option<&SectionInfo> {
        if self.sections.len() <= super::SMALL_SECTION_SCAN_THRESHOLD {
            return self.executable_section_containing_reference(address);
        }
        let index = self.section_index_cache.get_or_build(self);
        index
            .executable_section_idx(address)
            .and_then(|idx| self.sections.get(idx))
    }

    /// Return any section containing `address` via plain linear scan, preferring
    /// executable sections for overlapping relocatable-section address ranges.
    pub fn section_containing_for_execution_reference(&self, address: u64) -> Option<&SectionInfo> {
        self.executable_section_containing_reference(address)
            .or_else(|| {
                self.sections
                    .iter()
                    .find(|section| section_contains(section, address))
            })
    }

    /// Return any section containing `address`, preferring executable sections
    /// for overlapping relocatable-section address ranges.
    pub fn section_containing_for_execution(&self, address: u64) -> Option<&SectionInfo> {
        if self.sections.len() <= super::SMALL_SECTION_SCAN_THRESHOLD {
            return self.section_containing_for_execution_reference(address);
        }
        let index = self.section_index_cache.get_or_build(self);
        index
            .execution_section_idx(address)
            .and_then(|idx| self.sections.get(idx))
    }

    /// Create a sequential execution-lookup cursor over this binary.
    #[doc(hidden)]
    pub fn execution_cursor(&self) -> super::ExecutionSectionCursor<'_> {
        super::ExecutionSectionCursor::new(self)
    }

    /// Build a standalone [`super::ExecutionSectionIndex`] bound to the current
    /// COW allocation without duplicating image bytes.
    #[doc(hidden)]
    pub fn build_execution_section_index(&self) -> super::ExecutionSectionIndex {
        super::ExecutionSectionIndex::build(self)
    }

    /// Get a slice from a known section without re-running address lookup.
    pub fn view_section_bytes(
        &self,
        section: &SectionInfo,
        address: u64,
        size: usize,
    ) -> Option<&[u8]> {
        if !section_contains(section, address) {
            return None;
        }
        let offset_in_section = address - section.virtual_address;
        // A section can be larger in memory than in the file -- `.bss` is the
        // extreme case, `virtual_size` bytes against `file_size` of zero -- and
        // the bytes past `file_size` are not in the file at all. They must not
        // be read from wherever `file_offset + offset` happens to land: for
        // `.bss`, `file_offset` is 0, so every read returned the start of the
        // image. A PE's `.bss` came back holding "This program cannot be run in
        // DOS mode", which is how mingw's CRT ended up spinning for ever on a
        // once-lock whose zero it never saw.
        if offset_in_section >= section.file_size {
            return None;
        }
        // Short reads are normal -- a decoder asks for a window and takes what
        // it gets -- so hand back what the section actually holds rather than
        // refusing. What must never happen is reading *past* `file_size` into
        // whatever follows in the file.
        let available = (section.file_size - offset_in_section) as usize;
        let take = size.min(available);
        if take == 0 {
            return None;
        }
        let file_offset = (section.file_offset as usize).checked_add(offset_in_section as usize)?;
        let end = file_offset.checked_add(take)?;
        if end <= self.data.as_slice().len() {
            Some(&self.data.as_slice()[file_offset..end])
        } else {
            None
        }
    }

    /// Return how many bytes can be read from the execution section at `address`.
    pub fn available_execution_bytes(&self, address: u64) -> Option<usize> {
        let section = self.section_containing_for_execution(address)?;
        self.available_bytes_in_section(section, address)
    }

    pub(crate) fn available_bytes_in_section(
        &self,
        section: &SectionInfo,
        address: u64,
    ) -> Option<usize> {
        if !section_contains(section, address) {
            return None;
        }
        let offset_in_section = address.checked_sub(section.virtual_address)?;
        let virtual_size = if section.virtual_size > 0 {
            section.virtual_size
        } else {
            section.file_size
        };
        let virtual_remaining = virtual_size.checked_sub(offset_in_section)?;
        let file_remaining = section.file_size.checked_sub(offset_in_section)?;
        let file_offset = section.file_offset.checked_add(offset_in_section)?;
        let data_remaining = u64::try_from(self.data.as_slice().len())
            .ok()?
            .checked_sub(file_offset)?;
        let available = virtual_remaining.min(file_remaining).min(data_remaining);
        usize::try_from(available)
            .ok()
            .filter(|available| *available > 0)
    }

    /// Return the target byte order recorded by the loader.
    ///
    /// Fully parsed binaries carry this fact in `ArchitectureDescriptor`. The
    /// load-spec and legacy language-id fallbacks keep synthetic binaries and
    /// older snapshots compatible while preserving the historical little-endian
    /// default for inputs with no architecture metadata.
    pub fn endian(&self) -> Endian {
        self.architecture
            .as_ref()
            .and_then(|architecture| parse_endian_name(&architecture.endian))
            .or_else(|| {
                self.load_spec
                    .as_ref()
                    .and_then(|spec| parse_language_endian(spec.pair.language_id.as_str()))
            })
            .or_else(|| parse_language_endian(&self.arch_spec))
            .unwrap_or(Endian::Little)
    }

    /// Whether target integer fields are encoded most-significant byte first.
    #[inline]
    pub fn is_little_endian(&self) -> bool {
        self.endian() == Endian::Little
    }

    fn read_exact<const N: usize>(&self, address: u64, kind: &str) -> Result<[u8; N]> {
        let bytes = self.get_bytes(address, N).ok_or_else(|| {
            FissionError::loader(format!("Could not read {kind} at 0x{address:x}"))
        })?;
        bytes
            .try_into()
            .map_err(|_| FissionError::loader(format!("Could not read {kind} at 0x{address:x}")))
    }

    /// Read a target-endian 16-bit integer at the given address.
    pub fn read_u16(&self, address: u64) -> Result<u16> {
        let raw = self.read_exact::<2>(address, "u16")?;
        Ok(match self.endian() {
            Endian::Little => u16::from_le_bytes(raw),
            Endian::Big => u16::from_be_bytes(raw),
        })
    }

    /// Read a target-endian 32-bit integer at the given address.
    pub fn read_u32(&self, address: u64) -> Result<u32> {
        let raw = self.read_exact::<4>(address, "u32")?;
        Ok(match self.endian() {
            Endian::Little => u32::from_le_bytes(raw),
            Endian::Big => u32::from_be_bytes(raw),
        })
    }

    /// Read a target-endian 64-bit integer at the given address.
    pub fn read_u64(&self, address: u64) -> Result<u64> {
        let raw = self.read_exact::<8>(address, "u64")?;
        Ok(match self.endian() {
            Endian::Little => u64::from_le_bytes(raw),
            Endian::Big => u64::from_be_bytes(raw),
        })
    }

    /// Read a target-endian pointer at the given address.
    pub fn read_ptr(&self, address: u64) -> Result<u64> {
        if self.is_64bit {
            self.read_u64(address)
        } else {
            self.read_u32(address).map(u64::from)
        }
    }

    /// Get executable sections only
    pub fn executable_sections(&self) -> Vec<&SectionInfo> {
        self.sections.iter().filter(|s| s.is_executable).collect()
    }

    /// Iterate over imported functions.
    pub fn imports(&self) -> impl Iterator<Item = &FunctionInfo> {
        self.functions.iter().filter(|f| f.is_import)
    }

    /// Iterate over exported functions.
    pub fn exports(&self) -> impl Iterator<Item = &FunctionInfo> {
        self.functions.iter().filter(|f| f.is_export)
    }

    /// Get functions sorted by address
    pub fn functions_sorted(&self) -> Vec<&FunctionInfo> {
        if self.functions_sorted {
            self.functions.iter().collect()
        } else {
            let mut funcs: Vec<_> = self.functions.iter().collect();
            funcs.sort_by_key(|f| f.address);
            funcs
        }
    }

    /// Get iterator over functions (already sorted by address)
    #[inline]
    pub fn functions_iter(&self) -> impl Iterator<Item = &FunctionInfo> {
        self.functions.iter()
    }

    /// Find a function by name using O(1) HashMap lookup
    pub fn find_function(&self, name: &str) -> Option<&FunctionInfo> {
        self.function_name_index
            .get(name)
            .and_then(|&idx| self.functions.get(idx))
    }

    /// The binary as the decompiler should read its function table: every
    /// function except those discovery inferred from a scan alone.
    ///
    /// The decompiler treats a table entry as a function that exists: it ends
    /// the decode window of the function before it and turns a branch to it
    /// into a tail call. A start that only a scan names can land inside a
    /// function, and then both cut that function short (one benchmark
    /// function went from 10,948 characters to 47). The inventory keeps those
    /// starts; this view leaves them out. Cloning is cheap -- the binary is
    /// copy-on-write -- and the table is copied only when there is something
    /// to remove.
    #[must_use]
    pub fn without_scan_inferred_functions(&self) -> LoadedBinary {
        let mut view = self.clone();
        if view.functions.iter().any(FunctionInfo::is_scan_inferred) {
            view.functions.retain(|f| !f.is_scan_inferred());
            view.rebuild_function_indices();
        }
        view
    }

    /// Find function at exact address using O(1) HashMap lookup
    pub fn function_at(&self, address: u64) -> Option<&FunctionInfo> {
        if let Some(&idx) = self.function_addr_index.get(&address) {
            return self.functions.get(idx);
        }

        self.functions
            .iter()
            .find(|f| address >= f.address && address - f.address < f.size)
    }

    /// Find function at exact address only (no range check) - O(1) lookup
    #[inline]
    pub fn function_at_exact(&self, address: u64) -> Option<&FunctionInfo> {
        self.function_addr_index
            .get(&address)
            .and_then(|&idx| self.functions.get(idx))
    }

    /// Return the function with the lowest start address strictly greater than `address`.
    /// Useful for estimating the byte range of a function whose size is not recorded.
    pub fn function_after(&self, address: u64) -> Option<&FunctionInfo> {
        self.functions
            .iter()
            .filter(|f| f.address > address)
            .min_by_key(|f| f.address)
    }

    /// The entry point the file (or the caller, for a raw image) states, or
    /// `None` when there is none. `entry_point` is 0 for such a binary, and 0
    /// is also a real address in images based there, which a start-address
    /// record can name.
    pub fn declared_entry_point(&self) -> Option<u64> {
        let named_zero = || {
            self.functions.iter().any(|function| {
                function.address == 0
                    && function.origin.as_deref() == Some(START_ADDRESS_RECORD_ORIGIN)
            })
        };
        (self.entry_point != 0 || named_zero()).then_some(self.entry_point)
    }

    /// Get summary string
    pub fn summary(&self) -> String {
        format!(
            "{} {} binary\n\
             Entry: 0x{:x}\n\
             Image Base: 0x{:x}\n\
             Sections: {}\n\
             Functions: {}",
            if self.is_64bit { "64-bit" } else { "32-bit" },
            self.format,
            self.entry_point,
            self.image_base,
            self.sections.len(),
            self.functions.len()
        )
    }

    /// Convert a virtual address to file offset using binary search for O(log N) lookup
    pub fn va_to_file_offset(&self, va: u64) -> Option<usize> {
        let idx = self.sections.binary_search_by(|section| {
            let section_size = if section.virtual_size > 0 {
                section.virtual_size
            } else {
                section.file_size
            };

            if va < section.virtual_address {
                std::cmp::Ordering::Greater
            } else if va - section.virtual_address >= section_size {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        });

        if let Ok(idx) = idx {
            let section = &self.sections[idx];
            let offset_in_section = va - section.virtual_address;
            if offset_in_section >= section.file_size {
                return None;
            }
            let file_offset = section.file_offset.checked_add(offset_in_section)?;
            return usize::try_from(file_offset).ok();
        }
        None
    }

    /// Create a memory-mapped representation of the binary for the decompiler.
    ///
    /// Returns `None` when the sections span more than
    /// [`MAX_MAPPED_IMAGE_BYTES`]: the span is `max(end) - min(start)` over
    /// section headers, so two sparse sections in a small file can ask for
    /// terabytes of zeroes.
    pub fn get_memory_mapped_data(&self) -> Option<Vec<u8>> {
        let binary_data = self.inner().data.as_slice();
        if self.sections.is_empty() {
            return Some(binary_data.to_vec());
        }

        let min_va = self
            .sections
            .iter()
            .map(|s| s.virtual_address)
            .min()
            .unwrap_or(self.image_base)
            .min(self.image_base);
        let max_va_end = self
            .sections
            .iter()
            .filter_map(|s| {
                s.virtual_address
                    .checked_add(std::cmp::max(s.virtual_size, s.file_size))
            })
            .max()
            .unwrap_or(min_va);

        let span = max_va_end.saturating_sub(min_va);
        if span > MAX_MAPPED_IMAGE_BYTES {
            return None;
        }
        let total_size = usize::try_from(span).ok()?;
        let mut mapped = vec![0u8; total_size];

        for section in &self.sections {
            if section.file_size == 0 || section.file_offset as usize >= binary_data.len() {
                continue;
            }

            let start = section.file_offset as usize;
            let end = std::cmp::min(
                start.saturating_add(section.file_size as usize),
                binary_data.len(),
            );
            let size = end - start;

            let Some(dest_start) = section
                .virtual_address
                .checked_sub(min_va)
                .and_then(|v| usize::try_from(v).ok())
            else {
                continue;
            };
            if let Some(dest_end) = dest_start.checked_add(size)
                && dest_end <= mapped.len()
            {
                mapped[dest_start..dest_end].copy_from_slice(&binary_data[start..end]);
            }
        }
        Some(mapped)
    }
}

fn parse_endian_name(value: &str) -> Option<Endian> {
    match value.trim().to_ascii_lowercase().as_str() {
        "le" | "little" => Some(Endian::Little),
        "be" | "big" => Some(Endian::Big),
        _ => None,
    }
}

fn parse_language_endian(language_id: &str) -> Option<Endian> {
    language_id.split(':').nth(1).and_then(parse_endian_name)
}

fn section_contains(section: &SectionInfo, address: u64) -> bool {
    super::section_index::section_contains(section, address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::types::{DataBuffer, LoadedBinaryBuilder};

    fn binary_with_sections(sections: Vec<SectionInfo>) -> LoadedBinary {
        LoadedBinaryBuilder::new("query-test".to_string(), DataBuffer::Heap(vec![0; 0x100]))
            .add_sections(sections)
            .build()
            .expect("synthetic binary should build")
    }

    #[test]
    fn va_to_file_offset_rejects_virtual_only_section_bytes() {
        let binary = binary_with_sections(vec![SectionInfo {
            name: ".bss".to_string(),
            virtual_address: 0x2000,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0,
            is_executable: false,
            is_readable: true,
            is_writable: true,
        }]);

        assert_eq!(binary.va_to_file_offset(0x2050), None);
    }

    #[test]
    fn va_to_file_offset_stops_at_file_backed_section_tail() {
        let binary = binary_with_sections(vec![SectionInfo {
            name: ".data".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x100,
            file_offset: 0x40,
            file_size: 0x20,
            is_executable: false,
            is_readable: true,
            is_writable: true,
        }]);

        assert_eq!(binary.va_to_file_offset(0x101f), Some(0x5f));
        assert_eq!(binary.va_to_file_offset(0x1020), None);
    }

    fn binary_with_integer_bytes(arch_spec: &str, is_64bit: bool, bytes: Vec<u8>) -> LoadedBinary {
        LoadedBinaryBuilder::new("integer-test".to_string(), DataBuffer::Heap(bytes.clone()))
            .format("ELF")
            .arch_spec(arch_spec)
            .is_64bit(is_64bit)
            .add_section(SectionInfo {
                name: ".data".to_string(),
                virtual_address: 0x1000,
                virtual_size: bytes.len() as u64,
                file_offset: 0,
                file_size: bytes.len() as u64,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            })
            .build()
            .expect("synthetic integer binary should build")
    }

    #[test]
    fn read_integer_helpers_follow_target_endianness() {
        let little =
            binary_with_integer_bytes("MIPS:LE:32:default", false, vec![0x78, 0x56, 0x34, 0x12]);
        assert_eq!(little.endian(), Endian::Little);
        assert!(little.is_little_endian());
        assert_eq!(little.read_u16(0x1000).unwrap(), 0x5678);
        assert_eq!(little.read_u32(0x1000).unwrap(), 0x1234_5678);
        assert_eq!(little.read_ptr(0x1000).unwrap(), 0x1234_5678);

        let big =
            binary_with_integer_bytes("MIPS:BE:32:default", false, vec![0x12, 0x34, 0x56, 0x78]);
        assert_eq!(big.endian(), Endian::Big);
        assert!(!big.is_little_endian());
        assert_eq!(big.read_u16(0x1000).unwrap(), 0x1234);
        assert_eq!(big.read_u32(0x1000).unwrap(), 0x1234_5678);
        assert_eq!(big.read_ptr(0x1000).unwrap(), 0x1234_5678);
    }

    #[test]
    fn get_memory_mapped_data_handles_empty_sections_and_zero_virtual_size() {
        let raw_binary = LoadedBinaryBuilder::new(
            "raw.bin".to_string(),
            DataBuffer::Heap(vec![0xaa, 0xbb, 0xcc]),
        )
        .image_base(0x400000)
        .build()
        .expect("raw binary");
        assert_eq!(
            raw_binary.get_memory_mapped_data(),
            Some(vec![0xaa, 0xbb, 0xcc])
        );

        let coff_like = LoadedBinaryBuilder::new(
            "coff.obj".to_string(),
            DataBuffer::Heap(vec![0x11, 0x22, 0x33, 0x44]),
        )
        .image_base(0x2000)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x2000,
            virtual_size: 0,
            file_offset: 0,
            file_size: 4,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("coff binary");
        assert_eq!(
            coff_like.get_memory_mapped_data(),
            Some(vec![0x11, 0x22, 0x33, 0x44])
        );
    }

    fn sparse_section(name: &str, virtual_address: u64, virtual_size: u64) -> SectionInfo {
        SectionInfo {
            name: name.to_string(),
            virtual_address,
            virtual_size,
            file_offset: 0,
            file_size: 4,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        }
    }

    /// Two four-byte sections a terabyte apart: the mapped image is the span
    /// between them, which used to be allocated whatever its size.
    #[test]
    fn get_memory_mapped_data_refuses_a_span_far_larger_than_the_file() {
        let sparse = LoadedBinaryBuilder::new(
            "sparse.bin".to_string(),
            DataBuffer::Heap(vec![0x11, 0x22, 0x33, 0x44]),
        )
        .image_base(0x1000)
        .add_section(sparse_section(".low", 0x1000, 4))
        .add_section(sparse_section(".high", 0x1000 + (1 << 40), 4))
        .build()
        .expect("sparse binary");
        // `is_none`, not `assert_eq!`: a failure must not format a terabyte.
        assert!(sparse.get_memory_mapped_data().is_none());

        // The same two sections a megabyte apart are mapped as before.
        let near = LoadedBinaryBuilder::new(
            "near.bin".to_string(),
            DataBuffer::Heap(vec![0x11, 0x22, 0x33, 0x44]),
        )
        .image_base(0x1000)
        .add_section(sparse_section(".low", 0x1000, 4))
        .add_section(sparse_section(".high", 0x1000 + (1 << 20), 4))
        .build()
        .expect("near binary");
        let mapped = near.get_memory_mapped_data().expect("mapped");
        assert_eq!(mapped.len(), (1 << 20) + 4);
        assert_eq!(&mapped[..4], &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(&mapped[1 << 20..], &[0x11, 0x22, 0x33, 0x44]);
    }

    /// A section or function that ends at the top of the address space:
    /// `start + size` overflowed in the range tests.
    #[test]
    fn range_lookups_survive_extents_that_end_at_the_top_of_the_address_space() {
        let top = u64::MAX - 0xf;
        let binary = LoadedBinaryBuilder::new(
            "top.bin".to_string(),
            DataBuffer::Heap(vec![0x11, 0x22, 0x33, 0x44]),
        )
        .add_section(sparse_section(".top", top, u64::MAX))
        .add_function(FunctionInfo {
            name: "at_the_top".to_string(),
            address: top,
            size: u64::MAX,
            ..FunctionInfo::default()
        })
        .build()
        .expect("binary");
        assert_eq!(binary.va_to_file_offset(top + 2), Some(2));
        assert_eq!(binary.va_to_file_offset(top - 1), None);
        assert_eq!(
            binary.function_at(top + 8).map(|f| f.name.as_str()),
            Some("at_the_top")
        );
        assert!(binary.function_at(top - 1).is_none());
    }
}

#[cfg(test)]
mod view_bytes_tests {
    use crate::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

    fn section(name: &str, va: u64, size: u64, file_offset: u64) -> SectionInfo {
        SectionInfo {
            name: name.to_string(),
            virtual_address: va,
            virtual_size: size,
            file_offset,
            file_size: size,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        }
    }

    /// A zero-sized section that shares a start address with a real one cannot
    /// contain anything, and must not hide the real one from the search.
    #[test]
    fn a_zero_sized_section_does_not_hide_the_section_it_shares_an_address_with() {
        let mut bytes = vec![0u8; 0x300];
        bytes[0x120] = 0xab;
        let binary = LoadedBinaryBuilder::new("zero.bin".into(), DataBuffer::Heap(bytes))
            .format("ELF")
            .entry_point(0x1000)
            .add_section(section(".real", 0x1000, 0x200, 0x100))
            // Sorts after `.real` (same address, larger file offset), which puts
            // the empty section where a binary search probes first.
            .add_section(section(".empty", 0x1000, 0, 0x200))
            .add_section(section(".tail", 0x3000, 0x10, 0x100))
            .build()
            .unwrap();
        for address in [0x1000u64, 0x1020, 0x1100, 0x11ff] {
            assert!(
                binary.view_bytes(address, 1).is_some(),
                "0x{address:x} is inside .real"
            );
        }
        assert_eq!(binary.view_bytes(0x1020, 1), Some(&[0xab][..]));
        assert!(binary.view_bytes(0x2000, 1).is_none(), "between sections");
        assert!(binary.view_bytes(0x1200, 1).is_none(), "one past .real");
    }

    /// Sections of a relocatable object share a placeholder address. The search
    /// may stop on `.bss`, which holds no bytes, and must then still find the
    /// section that does.
    #[test]
    fn overlapping_sections_are_tried_until_one_has_the_bytes() {
        let mut bytes = vec![0u8; 0x100];
        bytes[0x40] = 0xcd;
        let bss = SectionInfo {
            name: ".bss".to_string(),
            virtual_address: 0,
            virtual_size: 0x80,
            // Sorts after `.text`, so the search's last probe lands here.
            file_offset: 0x90,
            file_size: 0,
            is_executable: false,
            is_readable: true,
            is_writable: true,
        };
        let text = section(".text", 0, 0x20, 0x40);
        let tbss = SectionInfo {
            name: ".tbss".to_string(),
            file_offset: 0xa0,
            ..bss.clone()
        };
        // Whichever of three the search probes first, the bytes are in `.text`.
        for sections in [
            vec![text.clone(), bss.clone(), tbss.clone()],
            vec![bss.clone(), text.clone(), tbss.clone()],
            vec![bss.clone(), tbss.clone(), text.clone()],
        ] {
            let binary = LoadedBinaryBuilder::new("obj.o".into(), DataBuffer::Heap(bytes.clone()))
                .format("ELF")
                .add_sections(sections)
                .build()
                .unwrap();
            assert_eq!(binary.view_bytes(0, 1), Some(&[0xcd][..]));
            assert!(
                binary.view_bytes(0x40, 1).is_none(),
                "past .text, only .bss covers it and .bss has no bytes"
            );
        }
    }
}
