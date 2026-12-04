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

use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::{PackedContextOverride, RuntimeSleighFrontend};

/// The decode context to lift an address with, once a Thumb-only image is
/// accounted for.
///
/// `normalize_low_bit_code_address` can only speak for the *address*: it
/// yields a Thumb context when the caller passed the ABI's bit-0 marker, and
/// nothing when the address is even. Every path that stopped there lifted a
/// Cortex-M image's even-addressed functions in the language's default ARM
/// mode -- and those are all of them, because the marker went with the
/// symbols. `disasm` and function discovery each grew their own copy of this
/// fallback; `raw-pcode`, `similar`, and the decomp fact cache did not, so
/// they failed to decode the very addresses `list` had just handed out.
///
/// One primitive, so a path cannot be written that forgets it.
pub fn decode_context_for_address(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    address: u64,
    from_address: Option<PackedContextOverride>,
) -> Option<PackedContextOverride> {
    // What the address itself says always wins: a mode switch encoded in the
    // stream is more specific than a whole-image guess.
    if from_address.is_some() {
        return from_address;
    }
    // A function the loader or discovery knows runs in the alternate mode
    // (Thumb) decodes in it, in an image that also holds ARM code.
    if binary.runs_in_low_bit_mode(address) {
        return frontend.low_bit_code_mode_override();
    }
    if !image_executes_thumb(binary) {
        return None;
    }
    frontend.low_bit_code_mode_override()
}

/// The mode an address *must* decode in, when a fact rather than a guess
/// decides it: `Some(true)` for the low-bit alternate mode (Thumb),
/// `Some(false)` for the default one (ARM), `None` when the address is open.
///
/// [`decode_context_for_address`] answers `None` both for "the default mode"
/// and for "nothing is known", and the two must not be confused. In an image
/// that mixes ARM and Thumb, `None` is open: a decoder may try the other mode
/// when the default one fails. In an image with no Thumb evidence at all,
/// `None` is closed. The address is ARM, and every retry in the alternate
/// mode -- forcing the Thumb context, or a sibling language whose default
/// mode is Thumb (`ARM:LE:32:v8T`, the Thumb-only `v8-m`) -- can only replace
/// a failed but real ARM decode with a clean-looking Thumb decode of code
/// that does not exist. ARM's encoding space is dense, so that Thumb decode
/// rarely fails; it just prints the wrong program while `disasm` of the same
/// address shows the right one.
pub fn decided_low_bit_mode(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    address: u64,
    from_address: Option<PackedContextOverride>,
) -> Option<bool> {
    // A language without a low-bit mode (x86, AArch64) has nothing to decide.
    frontend.low_bit_code_mode_override()?;
    if decode_context_for_address(binary, frontend, address, from_address).is_some() {
        return Some(true);
    }
    // ARM instructions are 4-byte aligned: an address that is not cannot be
    // default-mode code, whatever the image says.
    if address & 3 != 0 {
        return None;
    }
    (!image_holds_low_bit_mode_code(binary)).then_some(false)
}

/// Whether anything says this image holds low-bit-mode (Thumb) code at all:
/// a Thumb image ([`image_executes_thumb`]), a function the loader or
/// discovery recorded as Thumb, or an entry point carrying the mode bit (the
/// architecture-neutral form of the same marker, e.g. microMIPS).
pub fn image_holds_low_bit_mode_code(binary: &LoadedBinary) -> bool {
    binary.entry_point & 1 == 1
        || !binary.low_bit_mode_starts.is_empty()
        || image_executes_thumb(binary)
}

/// Number of exception-vector entries examined after the initial stack
/// pointer. Cortex-M's table is longer, but the first handfulNMI, HardFault
/// and friends -- are populated by every toolchain's startup file.
const EXAMINED_VECTORS: usize = 7;

/// ARMv7-M places SRAM at `0x2000_0000`; the reset vector's initial stack
/// pointer points into it.
const SRAM_REGION: u64 = 0x2000_0000;
const SRAM_REGION_MASK: u64 = 0xF000_0000;

/// Whether this binary's code is Thumb.
///
/// Two independent signals, either of which is decisive:
///
/// 1. The entry point carries the ABI's bit-0 Thumb marker. Toolchains
///    normally emit it, but not always -- crazyflie's images enter at an
///    even `0x8004_1c0` while being Cortex-M throughout.
/// 2. The image opens with a Cortex-M vector table: initial stack pointer
///    into SRAM, followed by exception handlers that all carry the Thumb
///    bit. This is what separates a Cortex-M image from a Cortex-A one --
///    u-boot's ARM-mode image opens with a branch instruction
///    (`0xea0000b8`) and no Thumb-marked words follow it.
pub fn image_executes_thumb(binary: &LoadedBinary) -> bool {
    if !is_arm32(binary) {
        return false;
    }
    if binary.entry_point & 1 == 1 {
        return true;
    }
    has_cortex_m_vector_table(binary)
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
    use super::{decided_low_bit_mode, decode_context_for_address, image_executes_thumb};
    use fission_core::architecture::ArchitectureDescriptor;
    use fission_loader::loader::{DataBuffer, LoadedBinary, LoadedBinaryBuilder};
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    fn arm32_image(entry_point: u64) -> LoadedBinary {
        LoadedBinaryBuilder::new("unit.bin".to_string(), DataBuffer::Heap(vec![0; 0x100]))
            .format("ELF")
            .entry_point(entry_point)
            .arch_spec("ARM:LE:32:v8")
            .architecture(ArchitectureDescriptor {
                processor: "ARM".to_string(),
                endian: "little".to_string(),
                bitness: 32,
                variant: "v8".to_string(),
                abi: None,
                raw_machine: "EM_ARM".to_string(),
            })
            .build()
            .expect("ARM32 shell")
    }

    #[test]
    fn an_even_address_in_a_thumb_image_still_lifts_as_thumb() {
        let frontend = RuntimeSleighFrontend::new_for_language("ARM8_le").expect("ARM8 runtime");

        // A stripped Cortex-M image: the entry keeps the ABI's bit-0 marker,
        // every other address lost it with the symbols. Passing `None` is
        // what every even address produces, and the answer must still be
        // Thumb -- `raw-pcode`, `similar`, and the decomp fact cache each
        // stopped here and lifted ARM over Thumb bytes, failing to decode the
        // very addresses `list` had just printed.
        let thumb = arm32_image(0x4429);
        assert!(image_executes_thumb(&thumb));
        assert!(decode_context_for_address(&thumb, &frontend, 0, None).is_some());

        // And an ARM-mode image is not forced into Thumb by the same call.
        let arm = arm32_image(0x4428);
        assert!(!image_executes_thumb(&arm));
        assert!(decode_context_for_address(&arm, &frontend, 0, None).is_none());
    }

    #[test]
    fn the_mode_is_decided_only_where_a_fact_decides_it() {
        let frontend = RuntimeSleighFrontend::new_for_language("ARM8_le").expect("ARM8 runtime");

        // No Thumb evidence: an aligned address is ARM, and nothing may
        // retry it as Thumb. A 2-mod-4 address cannot be ARM, so it stays open.
        let arm = arm32_image(0x4428);
        assert_eq!(
            decided_low_bit_mode(&arm, &frontend, 0x4800, None),
            Some(false)
        );
        assert_eq!(decided_low_bit_mode(&arm, &frontend, 0x4802, None), None);

        // A Thumb image decides Thumb everywhere.
        let thumb = arm32_image(0x4429);
        assert_eq!(
            decided_low_bit_mode(&thumb, &frontend, 0x4800, None),
            Some(true)
        );

        // An image that mixes both: the known Thumb function is Thumb, and
        // every other address is open -- the image could hold either mode.
        let mut mixed = arm32_image(0x4428);
        mixed.mark_low_bit_mode_start(0x4900);
        assert_eq!(
            decided_low_bit_mode(&mixed, &frontend, 0x4900, None),
            Some(true)
        );
        assert_eq!(decided_low_bit_mode(&mixed, &frontend, 0x4800, None), None);
    }

    #[test]
    fn the_address_s_own_mode_outranks_the_image_s() {
        let frontend = RuntimeSleighFrontend::new_for_language("ARM8_le").expect("ARM8 runtime");
        let from_address = frontend
            .low_bit_code_mode_override()
            .expect("ARM has a Thumb context field");
        // A mode the address carries is more specific than a whole-image
        // guess, so it is returned unchanged -- including on an image the
        // whole-image signal calls ARM.
        let arm = arm32_image(0x4428);
        assert_eq!(
            decode_context_for_address(&arm, &frontend, 0, Some(from_address)),
            Some(from_address)
        );
    }
    #[test]
    fn a_function_the_loader_knows_is_thumb_decodes_as_thumb_in_an_arm_image() {
        let frontend = RuntimeSleighFrontend::new_for_language("ARM8_le").expect("ARM8 runtime");
        // An ARM-mode image (even entry, no vector table) that also holds one
        // Thumb function. The function's own entry decides, not the image.
        let mut image = arm32_image(0x4428);
        image.mark_low_bit_mode_start(0x4800);
        assert!(decode_context_for_address(&image, &frontend, 0x4800, None).is_some());
        // The mode bit on the address is not part of the lookup.
        assert!(decode_context_for_address(&image, &frontend, 0x4801, None).is_some());
        // Its neighbours are still ARM.
        assert!(decode_context_for_address(&image, &frontend, 0x4804, None).is_none());
        assert!(decode_context_for_address(&image, &frontend, 0x4428, None).is_none());
    }

    #[test]
    fn cortex_m_isr_vector_at_vma_zero_is_detected_while_unallocated_metadata_is_ignored() {
        use fission_loader::loader::SectionInfo;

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
            .architecture(ArchitectureDescriptor {
                processor: "ARM".to_string(),
                endian: "little".to_string(),
                bitness: 32,
                variant: "v8".to_string(),
                abi: None,
                raw_machine: "EM_ARM".to_string(),
            })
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

        assert!(image_executes_thumb(&image));
    }
}

/// The processor context a sweep or validation decode should start from.
///
/// `None` everywhere except a Thumb image, whose addresses cannot say what
/// mode they are in once the ABI's bit-0 marker is gone with the symbols.
/// Cheap enough to ask per candidate: it reads the vector table's first
/// words and the language's context-field layout, against validation's own
/// budget of up to four thousand decoded instructions.
pub(super) fn image_decode_context(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
) -> Option<PackedContextOverride> {
    decode_context_for_address(binary, frontend, 0, None)
}
