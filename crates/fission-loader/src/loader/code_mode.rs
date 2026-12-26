//! Whether an ARM image executes Thumb code, and how to know without symbols.
//!
//! ARM's ABI marks Thumb by setting bit 0 of a *function symbol's* value, and
//! the loader clears that bit when it reads one. On a stripped Cortex-M image
//! there are no function symbols left to read it from, so a linear sweep
//! starting at an even section address decodes ARM-mode instructions over
//! Thumb bytes. It does not fail -- ARM has an encoding for almost every
//! 32-bit word -- it silently produces plausible nonsense, and the sweep
//! finds no call or jump targets at all in it. `libopencm3/mandel`'s
//! `push {r7}` (`80 b4`) reads as `addlt r11,r3,r0, lsl #0x9` that way.
//!
//! These are facts about the loaded image alone. Turning one into a decoder
//! context is the frontend's part
//! (`RuntimeSleighFrontend::low_bit_code_mode_override`); static analysis
//! (`fission_static::analysis::decode_context_for_address`) and the emulator
//! both combine the two, so neither depends on the other for the rule. Static
//! analysis also asks for a default
//! ([`LoadedBinary::defaults_to_low_bit_mode`]) where no fact decides.

use super::LoadedBinary;

/// Number of exception-vector entries examined after the initial stack
/// pointer. Cortex-M's table is longer, but the first handful -- NMI,
/// HardFault and friends -- are populated by every toolchain's startup file.
const EXAMINED_VECTORS: usize = 7;

/// ARMv7-M places SRAM at `0x2000_0000`; the reset vector's initial stack
/// pointer points into it.
const SRAM_REGION: u64 = 0x2000_0000;
const SRAM_REGION_MASK: u64 = 0xF000_0000;

impl LoadedBinary {
    /// Whether code at `address` decodes in the low-bit alternate mode
    /// (Thumb), when the address itself does not say so.
    ///
    /// True for a function the loader or discovery recorded as Thumb, a
    /// Thumb-marked ARM entry point, and every address of a Thumb-only image
    /// ([`Self::executes_thumb`]): a
    /// stripped Cortex-M image's functions are all even-addressed once the
    /// ABI's bit-0 marker is gone with the symbols, and all Thumb.
    pub fn decodes_in_low_bit_mode(&self, address: u64) -> bool {
        self.runs_in_low_bit_mode(address)
            || (is_arm32(self)
                && self.entry_point & 1 == 1
                && address & !1 == self.entry_point & !1)
            || self.executes_thumb()
    }

    /// The mode to decode `address` in first: every fact above, and otherwise
    /// a default, which is a guess and decides nothing.
    ///
    /// In an interworking image a Thumb-marked entry point proves nothing
    /// about other functions. But once stripping has removed the symbols that
    /// carried the bit it is the only hint left, and reading such an image as
    /// ARM finds few of its functions. A function symbol that is still there
    /// without the bit says ARM and wins over the default.
    pub fn defaults_to_low_bit_mode(&self, address: u64) -> bool {
        self.decodes_in_low_bit_mode(address)
            || (is_arm32(self)
                && self.entry_point & 1 == 1
                && !self.has_elf_function_symbol(address))
    }

    /// Whether an ELF symbol table names a function starting at `address`.
    fn has_elf_function_symbol(&self, address: u64) -> bool {
        self.function_addr_index
            .get(&(address & !1))
            .and_then(|&index| self.functions.get(index))
            .is_some_and(|function| {
                !function.is_import
                    && matches!(
                        function.origin.as_deref(),
                        Some("elf-symtab" | "elf-dynsym")
                    )
            })
    }

    /// Whether anything says this image holds low-bit-mode (Thumb) code at
    /// all: a Thumb image ([`Self::executes_thumb`]), a function the loader or
    /// discovery recorded as Thumb, or an entry point carrying the mode bit
    /// (the architecture-neutral form of the same marker, e.g. microMIPS).
    pub fn holds_low_bit_mode_code(&self) -> bool {
        self.entry_point & 1 == 1 || !self.low_bit_mode_starts.is_empty() || self.executes_thumb()
    }

    /// Whether there is image-wide Thumb-only evidence.
    ///
    /// A Thumb-marked entry point says nothing about other functions in an
    /// interworking image. An explicitly selected M-profile architecture or
    /// a Cortex-M vector table supports the image-wide default.
    pub fn executes_thumb(&self) -> bool {
        if !is_arm32(self) {
            return false;
        }
        self.architecture
            .as_ref()
            .is_some_and(|arch| arch.variant == "v8-m")
            || has_cortex_m_vector_table(self)
    }
}

fn is_arm32(binary: &LoadedBinary) -> bool {
    binary
        .architecture
        .as_ref()
        .is_some_and(|arch| arch.processor == "ARM" && !binary.is_64bit)
}

fn has_cortex_m_vector_table(binary: &LoadedBinary) -> bool {
    let Some(words) = vector_table_words(binary) else {
        return false;
    };
    let (initial_sp, handlers) = words.split_first().expect("non-empty by construction");
    if initial_sp & SRAM_REGION_MASK != SRAM_REGION {
        return false;
    }
    // A populated handler is a Thumb function address; an unused slot is
    // zero. Requiring every *populated* one to be Thumb-marked keeps a table
    // with reserved gaps (they are common) from reading as ambiguous, while
    // still refusing a table with no populated entries at all.
    let populated: Vec<u64> = handlers.iter().copied().filter(|word| *word != 0).collect();
    !populated.is_empty() && populated.iter().all(|word| word & 1 == 1)
}

/// The first `EXAMINED_VECTORS + 1` words at the lowest loaded address.
///
/// The table is looked for in the lowest *loaded* section, not the lowest
/// executable one. A Cortex-M vector table is a table of addresses, so
/// toolchains mark it allocated and not executable -- crazyflie's
/// `.isr_vector` is `A` while `.text` is `AX` -- and starting from the
/// lowest executable section reads the first instructions of `.text`
/// instead, which look nothing like a vector table.
fn vector_table_words(binary: &LoadedBinary) -> Option<Vec<u64>> {
    let section = binary
        .sections
        .iter()
        .filter(|section| section.is_addressable() && section.file_size >= 4)
        .min_by_key(|section| section.virtual_address)?;
    let start = usize::try_from(section.file_offset).ok()?;
    let file_size = usize::try_from(section.file_size).ok()?;
    let needed = (EXAMINED_VECTORS + 1) * 4;
    if file_size < needed {
        return None;
    }
    let data = binary.data.as_slice();
    let end = start.checked_add(needed)?;
    if end > data.len() {
        return None;
    }
    Some(
        data[start..end]
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]]) as u64)
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use crate::loader::{DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo};
    use fission_core::architecture::ArchitectureDescriptor;

    fn arm32() -> ArchitectureDescriptor {
        ArchitectureDescriptor {
            processor: "ARM".to_string(),
            endian: "little".to_string(),
            bitness: 32,
            variant: "v8".to_string(),
            abi: None,
            raw_machine: "EM_ARM".to_string(),
        }
    }

    fn arm32_image(entry_point: u64) -> LoadedBinary {
        LoadedBinaryBuilder::new("unit.bin".to_string(), DataBuffer::Heap(vec![0; 0x100]))
            .format("ELF")
            .entry_point(entry_point)
            .arch_spec("ARM:LE:32:v8")
            .architecture(arm32())
            .build()
            .expect("ARM32 shell")
    }

    #[test]
    fn a_thumb_marked_entry_does_not_decide_other_addresses() {
        let thumb = arm32_image(0x4429);
        assert!(!thumb.executes_thumb());
        assert!(thumb.holds_low_bit_mode_code());
        assert!(thumb.decodes_in_low_bit_mode(0x4428));
        assert!(thumb.decodes_in_low_bit_mode(0x4429));
        assert!(!thumb.decodes_in_low_bit_mode(0x4800));

        let arm = arm32_image(0x4428);
        assert!(!arm.executes_thumb());
        assert!(!arm.holds_low_bit_mode_code());
        assert!(!arm.decodes_in_low_bit_mode(0x4800));
    }

    #[test]
    fn a_thumb_marked_entry_is_the_default_only_where_nothing_says_otherwise() {
        let symbol = |address| FunctionInfo {
            address,
            origin: Some("elf-symtab".to_string()),
            ..FunctionInfo::default()
        };
        // Both functions have symbols; only 0x4700's carried the Thumb bit.
        let image =
            LoadedBinaryBuilder::new("unit.bin".to_string(), DataBuffer::Heap(vec![0; 0x100]))
                .format("ELF")
                .entry_point(0x4429)
                .arch_spec("ARM:LE:32:v8")
                .architecture(arm32())
                .add_function(symbol(0x4600))
                .add_function(symbol(0x4700))
                .low_bit_mode_starts([0x4700])
                .build()
                .expect("ARM32 shell");

        // Nothing is known about 0x4800: no fact, but Thumb is tried first.
        assert!(!image.decodes_in_low_bit_mode(0x4800));
        assert!(image.defaults_to_low_bit_mode(0x4800));
        // A symbol without the bit is ARM, a symbol with it is Thumb.
        assert!(!image.defaults_to_low_bit_mode(0x4600));
        assert!(image.defaults_to_low_bit_mode(0x4700));
        // An even entry offers no default.
        assert!(!arm32_image(0x4428).defaults_to_low_bit_mode(0x4800));
    }

    #[test]
    fn a_known_thumb_function_decodes_as_thumb_in_an_arm_image() {
        let mut image = arm32_image(0x4428);
        image.mark_low_bit_mode_start(0x4800);
        assert!(!image.executes_thumb());
        assert!(image.holds_low_bit_mode_code());
        assert!(image.decodes_in_low_bit_mode(0x4800));
        // The mode bit on the address is not part of the lookup.
        assert!(image.decodes_in_low_bit_mode(0x4801));
        // Its neighbours are still ARM.
        assert!(!image.decodes_in_low_bit_mode(0x4804));
        assert!(!image.decodes_in_low_bit_mode(0x4428));
    }

    #[test]
    fn a_thumb_marked_entry_is_not_thumb_off_arm32() {
        // The same odd entry on another architecture is no Thumb evidence;
        // only `holds_low_bit_mode_code` reads the bit generically.
        let mut descriptor = arm32();
        descriptor.processor = "MIPS".to_string();
        let mips =
            LoadedBinaryBuilder::new("unit.bin".to_string(), DataBuffer::Heap(vec![0; 0x100]))
                .format("ELF")
                .entry_point(0x4429)
                .arch_spec("MIPS:LE:32:default")
                .architecture(descriptor)
                .build()
                .expect("MIPS shell");
        assert!(!mips.executes_thumb());
        assert!(mips.holds_low_bit_mode_code());
        assert!(!mips.decodes_in_low_bit_mode(0x4800));
    }

    #[test]
    fn cortex_m_isr_vector_at_vma_zero_is_detected_while_unallocated_metadata_is_ignored() {
        let mut raw = vec![0u8; 0x200];
        // Non-allocated metadata at file offset 0..0x80 (contains garbage non-Thumb words)
        for word in raw[..0x80].chunks_exact_mut(4) {
            word.copy_from_slice(&0xea00_00b8u32.to_le_bytes());
        }
        // Allocated .isr_vector at VMA 0x0, file_offset 0x80: SRAM SP + Thumb handlers
        raw[0x80..0x84].copy_from_slice(&0x2001_0000u32.to_le_bytes());
        for slot in 1..=7usize {
            let off = 0x80 + slot * 4;
            raw[off..off + 4].copy_from_slice(&((0x100 + slot as u32 * 4) | 1).to_le_bytes());
        }

        let image = LoadedBinaryBuilder::new("cortexm.elf".to_string(), DataBuffer::Heap(raw))
            .format("ELF")
            .entry_point(0x8000) // even entry point
            .arch_spec("ARM:LE:32:v8")
            .architecture(arm32())
            .add_section(SectionInfo {
                name: ".comment".to_string(),
                virtual_address: 0,
                virtual_size: 0x80,
                file_offset: 0,
                file_size: 0x80,
                is_executable: false,
                is_readable: false,
                is_writable: false,
            })
            .add_section(SectionInfo {
                name: ".isr_vector".to_string(),
                virtual_address: 0,
                virtual_size: 0x80,
                file_offset: 0x80,
                file_size: 0x80,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("cortex-m ELF");

        assert!(image.executes_thumb());
        assert!(image.decodes_in_low_bit_mode(0x100));
    }
}
