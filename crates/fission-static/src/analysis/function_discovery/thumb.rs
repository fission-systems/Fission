//! The decode context an address lifts in, on images that mix ARM and Thumb.
//!
//! Whether an image or a function is Thumb is a loader fact
//! (`fission_loader::loader::code_mode`); this module turns it into the
//! frontend's context override and decides when a retry in the other mode
//! is allowed.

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
/// One primitive on the static side, so a path cannot be written that
/// forgets it. The rule itself is the loader's
/// ([`LoadedBinary::defaults_to_low_bit_mode`]). Its facts
/// ([`LoadedBinary::decodes_in_low_bit_mode`]) are what the emulator applies,
/// without depending on this crate.
pub fn decode_context_for_address(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    address: u64,
    from_address: Option<PackedContextOverride>,
) -> Option<PackedContextOverride> {
    // What the address itself says always wins: a mode switch encoded in the
    // stream is more specific than a whole-image guess. Otherwise a function
    // the loader or discovery knows runs in the alternate mode, or any
    // address of a Thumb image, decodes in it; and in an image with a Thumb
    // entry, so does an address nothing is known about.
    if from_address.is_some() {
        return from_address;
    }
    if binary.defaults_to_low_bit_mode(address) {
        return frontend.low_bit_code_mode_override();
    }
    None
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
    // Facts only: the default `decode_context_for_address` tries first must
    // not forbid the retry in the other mode.
    if from_address.is_some() || binary.decodes_in_low_bit_mode(address) {
        return Some(true);
    }
    // ARM instructions are 4-byte aligned: an address that is not cannot be
    // default-mode code, whatever the image says.
    if address & 3 != 0 {
        return None;
    }
    (!binary.holds_low_bit_mode_code()).then_some(false)
}

/// Whether every reader of the function at `address` starts it in the same
/// mode. An address nothing is known about defaults to ARM, while the
/// decompiler may still prefer Thumb there. And an ARM or Thumb function does
/// not start on an odd address: that bit names the mode, not a byte.
pub(super) fn has_settled_mode(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    address: u64,
) -> bool {
    if frontend.low_bit_code_mode_override().is_none() {
        return true;
    }
    address & 1 == 0
        && (decode_context_for_address(binary, frontend, address, None).is_some()
            || decided_low_bit_mode(binary, frontend, address, None) == Some(false))
}

#[cfg(test)]
mod tests {
    use super::{decided_low_bit_mode, decode_context_for_address};
    use fission_core::architecture::ArchitectureDescriptor;
    use fission_loader::loader::{DataBuffer, LoadedBinary, LoadedBinaryBuilder};
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    fn arm32_image(entry_point: u64) -> LoadedBinary {
        arm32_image_with_variant(entry_point, "v8")
    }

    fn arm32_image_with_variant(entry_point: u64, variant: &str) -> LoadedBinary {
        LoadedBinaryBuilder::new("unit.bin".to_string(), DataBuffer::Heap(vec![0; 0x100]))
            .format("ELF")
            .entry_point(entry_point)
            .arch_spec(&format!("ARM:LE:32:{variant}"))
            .architecture(ArchitectureDescriptor {
                processor: "ARM".to_string(),
                endian: "little".to_string(),
                bitness: 32,
                variant: variant.to_string(),
                abi: None,
                raw_machine: "EM_ARM".to_string(),
            })
            .build()
            .expect("ARM32 shell")
    }

    #[test]
    fn an_even_address_in_a_thumb_image_still_lifts_as_thumb() {
        let frontend = RuntimeSleighFrontend::new_for_language("ARM8_le").expect("ARM8 runtime");

        // An explicitly selected M-profile image: every address is Thumb
        // even without a symbol's mode bit. Passing `None` is
        // what every even address produces, and the answer must still be
        // Thumb -- `raw-pcode`, `similar`, and the decomp fact cache each
        // stopped here and lifted ARM over Thumb bytes, failing to decode the
        // very addresses `list` had just printed.
        let thumb = arm32_image_with_variant(0x4429, "v8-m");
        assert!(thumb.executes_thumb());
        assert!(decode_context_for_address(&thumb, &frontend, 0, None).is_some());

        // And an ARM-mode image is not forced into Thumb by the same call.
        let arm = arm32_image(0x4428);
        assert!(!arm.executes_thumb());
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

        // An odd entry is only evidence for that entry.
        let mixed_entry = arm32_image(0x4429);
        assert_eq!(
            decided_low_bit_mode(&mixed_entry, &frontend, 0x4428, None),
            Some(true)
        );
        assert_eq!(
            decided_low_bit_mode(&mixed_entry, &frontend, 0x4800, None),
            None
        );

        // An explicitly selected M-profile image decides Thumb everywhere.
        let thumb = arm32_image_with_variant(0x4429, "v8-m");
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
}

/// The processor context a sweep or validation decode should start from.
///
/// `None` everywhere except a Thumb image or one with a Thumb entry point,
/// whose addresses cannot say what mode they are in once the ABI's bit-0
/// marker is gone with the symbols.
/// Cheap enough to ask per candidate: it reads the vector table's first
/// words and the language's context-field layout, against validation's own
/// budget of up to four thousand decoded instructions.
pub(super) fn image_decode_context(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
) -> Option<PackedContextOverride> {
    decode_context_for_address(binary, frontend, 0, None)
}
