//! A 32-bit value carried around a loop of which only the low part is used
//! afterwards. The read of the low part cuts the register in two lanes, and
//! the upper lane's entry value is never observed, only carried. Refusing that
//! lane took the whole register off the emission plan, and the loop then read
//! a local nothing assigns in place of the carried value.

use super::unrolled_remainder_loop::{lift_x86_64, locals_never_assigned};
use super::*;

/// `uint32_t f(const uint8_t *a, uint32_t n, uint32_t c)` as `gcc -O1`
/// (x86-64 ELF) emits `for (...) c = c * 33 ^ a[i];` followed by
/// `return (uint16_t)c;`.
const LOW_HALF: [u8; 41] = [
    0xf3, 0x0f, 0x1e, 0xfa, 0x85, 0xf6, 0x74, 0x1d, 0x48, 0x89, 0xf8, 0x89, 0xf6, 0x48, 0x01, 0xf7,
    0x89, 0xd1, 0xc1, 0xe1, 0x05, 0x01, 0xca, 0x0f, 0xb6, 0x08, 0x31, 0xca, 0x48, 0x83, 0xc0, 0x01,
    0x48, 0x39, 0xf8, 0x75, 0xeb, 0x0f, 0xb7, 0xc2, 0xc3,
];

/// The same loop followed by `return (uint8_t)c;` (`movzbl %dl,%eax`), which
/// leaves three bytes of the register unobserved.
fn low_byte() -> Vec<u8> {
    let mut code = LOW_HALF.to_vec();
    code[38] = 0xb6;
    code
}

const X86_64: &str = "x86:LE:64:default";

/// Renders `code` with the language's user operations named and classed, as
/// the decompiler hands them to the builder.
fn render(code: &[u8]) -> String {
    let pcode = lift_x86_64(code, 0x1000);
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.image_base = 0;
    let userops: std::collections::HashMap<u32, String> =
        fission_sleigh::runtime::RuntimeSleighFrontend::new_for_language(X86_64)
            .expect("runtime")
            .compiled_frontend()
            .expect("compiled spec")
            .userops
            .iter()
            .map(|(&index, name)| (index, name.clone()))
            .collect();
    options.userop_classes = fission_sleigh::runtime::userop_classes(X86_64, &userops).into();
    options.userops = userops.into();
    render_mlil_preview(&pcode, "f", 0x1000, &options).expect("renders")
}

#[test]
fn a_loop_value_of_which_only_the_low_part_is_returned_reads_no_unassigned_local() {
    for code in [LOW_HALF.to_vec(), low_byte()] {
        let printed = render(&code);
        assert_eq!(
            locals_never_assigned(&printed),
            Vec::<String>::new(),
            "{printed}"
        );
    }
}

/// `clang -O2` (x86-64 ELF), unrolled by two, for
///
/// ```c
/// for (i = 0; i < n; i++) {
///     c = _mm_crc32_u8(c, w[i]);
///     s += (uint16_t)c;
///     w[i] = c;
/// }
/// return s;
/// ```
///
/// `crc32` is a value operation, so the loop is emitted as arithmetic, and the
/// checksum's upper half is only ever carried to the next iteration.
const CRC32_LOW_HALF_UNROLLED: [u8; 95] = [
    0x85, 0xf6, 0x74, 0x0e, 0x41, 0x89, 0xf0, 0x83, 0xfe, 0x01, 0x75, 0x09, 0x31, 0xc9, 0x31, 0xc0,
    0xeb, 0x38, 0x31, 0xc0, 0xc3, 0x44, 0x89, 0xc6, 0x83, 0xe6, 0xfe, 0x31, 0xc9, 0x31, 0xc0, 0x90,
    0xf2, 0x0f, 0x38, 0xf0, 0x14, 0x8f, 0x44, 0x0f, 0xb7, 0xca, 0x41, 0x01, 0xc1, 0x89, 0x14, 0x8f,
    0xf2, 0x0f, 0x38, 0xf0, 0x54, 0x8f, 0x04, 0x0f, 0xb7, 0xc2, 0x44, 0x01, 0xc8, 0x89, 0x54, 0x8f,
    0x04, 0x48, 0x83, 0xc1, 0x02, 0x48, 0x39, 0xce, 0x75, 0xd6, 0x41, 0xf6, 0xc0, 0x01, 0x74, 0x0e,
    0xf2, 0x0f, 0x38, 0xf0, 0x14, 0x8f, 0x0f, 0xb7, 0xf2, 0x01, 0xf0, 0x89, 0x14, 0x8f, 0xc3,
];

#[test]
fn a_crc32_loop_of_which_only_the_low_part_is_summed_reads_no_unassigned_local() {
    let printed = render(&CRC32_LOW_HALF_UNROLLED);
    assert!(printed.contains("crc32("), "{printed}");
    assert_eq!(
        locals_never_assigned(&printed),
        Vec::<String>::new(),
        "{printed}"
    );
}
