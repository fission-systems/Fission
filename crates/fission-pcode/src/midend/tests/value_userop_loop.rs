//! A value user operation such as `crc32` stays a `CALLOTHER`, so a loop
//! around one is built as it is when the operation is not classed. Rewritten to
//! arithmetic, the loop was admitted to scalar SSA emission, which printed a
//! lane of the checksum from a local nothing assigns, or a parameter declared
//! 32 bits wide under a shift of its upper half.

use super::unrolled_remainder_loop::{lift_x86_64, locals_never_assigned};
use super::*;

const X86_64: &str = "x86:LE:64:default";

/// Renders `code` with the language's user operations named, and classed when
/// `classify` as the decompiler hands them to the builder.
fn render(code: &[u8], classify: bool) -> String {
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
    if classify {
        options.userop_classes = fission_sleigh::runtime::userop_classes(X86_64, &userops).into();
    }
    options.userops = userops.into();
    render_mlil_preview(&pcode, "f", 0x1000, &options).expect("renders")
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
/// Only the low half of the checksum is read; its upper half is carried to the
/// next iteration.
const CRC32_LOW_HALF_UNROLLED: [u8; 95] = [
    0x85, 0xf6, 0x74, 0x0e, 0x41, 0x89, 0xf0, 0x83, 0xfe, 0x01, 0x75, 0x09, 0x31, 0xc9, 0x31, 0xc0,
    0xeb, 0x38, 0x31, 0xc0, 0xc3, 0x44, 0x89, 0xc6, 0x83, 0xe6, 0xfe, 0x31, 0xc9, 0x31, 0xc0, 0x90,
    0xf2, 0x0f, 0x38, 0xf0, 0x14, 0x8f, 0x44, 0x0f, 0xb7, 0xca, 0x41, 0x01, 0xc1, 0x89, 0x14, 0x8f,
    0xf2, 0x0f, 0x38, 0xf0, 0x54, 0x8f, 0x04, 0x0f, 0xb7, 0xc2, 0x44, 0x01, 0xc8, 0x89, 0x54, 0x8f,
    0x04, 0x48, 0x83, 0xc1, 0x02, 0x48, 0x39, 0xce, 0x75, 0xd6, 0x41, 0xf6, 0xc0, 0x01, 0x74, 0x0e,
    0xf2, 0x0f, 0x38, 0xf0, 0x14, 0x8f, 0x0f, 0xb7, 0xf2, 0x01, 0xf0, 0x89, 0x14, 0x8f, 0xc3,
];

/// `gcc -Os` (x86-64 ELF) for `uint64_t f(uint64_t a, uint8_t *b, uint32_t n)`:
/// `for (...) a = _mm_crc32_u8((uint32_t)a, b[i]);` followed by
/// `return (uint32_t)(a >> 32) + (uint8_t)a;`. The loop writes only the low
/// half, and with `n == 0` the upper half returned is the caller's.
const CRC32_UPPER_HALF_RETURNED: [u8; 35] = [
    0x31, 0xc0, 0x39, 0xd0, 0x73, 0x0d, 0xf2, 0x0f, 0x38, 0xf0, 0x3c, 0x06, 0x48, 0xff, 0xc0, 0x89,
    0xff, 0xeb, 0xef, 0x48, 0x89, 0xf8, 0x40, 0x0f, 0xb6, 0xff, 0x48, 0xc1, 0xe8, 0x20, 0x01, 0xf8,
    0x89, 0xc0, 0xc3,
];

#[test]
fn a_value_user_operation_in_a_loop_does_not_change_how_the_loop_reads() {
    for code in [&CRC32_LOW_HALF_UNROLLED[..], &CRC32_UPPER_HALF_RETURNED[..]] {
        let printed = render(code, true);
        assert!(printed.contains("crc32("), "{printed}");
        assert_eq!(
            locals_never_assigned(&printed),
            Vec::<String>::new(),
            "{printed}"
        );
        assert_eq!(printed, render(code, false));
    }
}
