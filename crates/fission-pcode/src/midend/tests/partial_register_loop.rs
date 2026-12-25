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

/// The declared type of parameter `index` of `f`.
fn parameter_type(printed: &str, index: usize) -> String {
    let header = printed
        .lines()
        .find(|line| line.contains(" f("))
        .unwrap_or_else(|| panic!("no header:\n{printed}"));
    let parameters = header.split_once(" f(").expect("header").1;
    let parameter = parameters
        .split([',', ')'])
        .nth(index)
        .unwrap_or_else(|| panic!("no parameter {index}:\n{printed}"));
    let (ty, _name) = parameter.trim().rsplit_once(' ').expect("type and name");
    ty.to_string()
}

/// `gcc -Os` (x86-64 ELF) for `uint64_t f(uint64_t a, uint8_t *b, uint32_t n)`:
/// `for (...) a = _mm_crc32_u8((uint32_t)a, b[i]);` followed by
/// `return (uint32_t)(a >> 32) + (uint8_t)a;`. The loop writes only the low
/// half, and with `n == 0` the upper half returned is the caller's.
const CRC32_UPPER_HALF_RETURNED: [u8; 35] = [
    0x31, 0xc0, 0x39, 0xd0, 0x73, 0x0d, 0xf2, 0x0f, 0x38, 0xf0, 0x3c, 0x06, 0x48, 0xff, 0xc0, 0x89,
    0xff, 0xeb, 0xef, 0x48, 0x89, 0xf8, 0x40, 0x0f, 0xb6, 0xff, 0x48, 0xc1, 0xe8, 0x20, 0x01, 0xf8,
    0x89, 0xc0, 0xc3,
];

/// The same function with `a = (uint32_t)a * 33 ^ b[i];` in the loop.
const SUM_UPPER_HALF_RETURNED: [u8; 36] = [
    0x31, 0xc0, 0x39, 0xd0, 0x73, 0x0e, 0x6b, 0xff, 0x21, 0x0f, 0xb6, 0x0c, 0x06, 0x48, 0xff, 0xc0,
    0x31, 0xcf, 0xeb, 0xee, 0x48, 0x89, 0xf8, 0x40, 0x0f, 0xb6, 0xff, 0x48, 0xc1, 0xe8, 0x20, 0x01,
    0xf8, 0x89, 0xc0, 0xc3,
];

/// The `crc32` loop followed by `b[0] = a >> 40; return (uint8_t)a;`.
const CRC32_UPPER_HALF_STORED: [u8; 33] = [
    0x31, 0xc0, 0x39, 0xd0, 0x73, 0x0d, 0xf2, 0x0f, 0x38, 0xf0, 0x3c, 0x06, 0x48, 0xff, 0xc0, 0x89,
    0xff, 0xeb, 0xef, 0x48, 0x89, 0xf8, 0x48, 0xc1, 0xe8, 0x28, 0x88, 0x06, 0x40, 0x0f, 0xb6, 0xc7,
    0xc3,
];

/// Bits of a parameter's upper half that a shift moves into a returned or
/// stored value are a use of them: the parameter is 64 bits wide, not a
/// 32-bit one shifted by 32 or more.
#[test]
fn a_parameter_whose_upper_half_is_returned_or_stored_after_a_loop_is_64_bits_wide() {
    for code in [
        &CRC32_UPPER_HALF_RETURNED[..],
        &SUM_UPPER_HALF_RETURNED[..],
        &CRC32_UPPER_HALF_STORED[..],
    ] {
        let printed = render(code);
        assert!(parameter_type(&printed, 0).contains("long"), "{printed}");
        assert_eq!(
            locals_never_assigned(&printed),
            Vec::<String>::new(),
            "{printed}"
        );
    }
}

/// Bits of a lane of the low word moved down and stored are bits of a 32-bit
/// value: `b[0] = c >> 8; return (uint8_t)c;` after the `LOW_HALF` loop keeps
/// `c` 32 bits wide.
#[test]
fn a_lane_of_the_low_word_that_is_stored_does_not_widen_the_parameter() {
    let mut code = LOW_HALF[..37].to_vec();
    // mov eax, edx; shr eax, 8; mov [rdi], al; movzx eax, dl; ret
    code.extend([
        0x89, 0xd0, 0xc1, 0xe8, 0x08, 0x88, 0x07, 0x0f, 0xb6, 0xc2, 0xc3,
    ]);
    let printed = render(&code);
    let third = parameter_type(&printed, 2);
    assert!(!third.contains("long"), "{printed}");
}
