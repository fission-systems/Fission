//! A global written on both sides of a branch and read back after the join.
//!
//! SLEIGH lifts `mov dword [rip + g], 5` to a write of a RAM varnode, not to a
//! `Store`. The join of that varnode is memory: each write has to stay a store
//! the caller can see, and the read after the join has to look at the global,
//! which a store through a pointer in between may have changed.

use super::unrolled_remainder_loop::lift_x86_64;
use super::*;

/// `gcc 13 -O0`:
///
/// ```c
/// int g;
/// int f(int v, int *p) { if (v > 9) g = 5; else g = 6; *p = 9; return g; }
/// ```
const WRITE_IN_BOTH_ARMS: [u8; 57] = [
    0x55, // push rbp
    0x48, 0x89, 0xe5, // mov rbp, rsp
    0x89, 0x7d, 0xfc, // mov [rbp - 4], edi
    0x48, 0x89, 0x75, 0xf0, // mov [rbp - 0x10], rsi
    0x83, 0x7d, 0xfc, 0x09, // cmp dword [rbp - 4], 9
    0x7e, 0x0c, // jle +0xc
    0xc7, 0x05, 0x29, 0x2e, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, // mov dword [g], 5
    0xeb, 0x0a, // jmp +0xa
    0xc7, 0x05, 0x1d, 0x2e, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, // mov dword [g], 6
    0x48, 0x8b, 0x45, 0xf0, // mov rax, [rbp - 0x10]
    0xc7, 0x00, 0x09, 0x00, 0x00, 0x00, // mov dword [rax], 9
    0x8b, 0x05, 0x0d, 0x2e, 0x00, 0x00, // mov eax, [g]
    0x5d, // pop rbp
    0xc3, // ret
];

#[test]
fn a_global_written_in_both_arms_keeps_its_stores_and_is_read_from_memory() {
    let pcode = lift_x86_64(&WRITE_IN_BOTH_ARMS, 0x11d4);
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.image_base = 0;
    options.sections = vec![(0x4000, 0x5000)];
    options.global_names.insert(0x4018, "g".to_string());
    options.global_sizes.insert(0x4018, 4);

    let printed = render_mlil_preview(&pcode, "f", 0x11d4, &options).expect("render");

    for store in ["g = 5;", "g = 6;"] {
        assert!(
            printed.contains(store),
            "the caller no longer sees `{store}`:\n{printed}"
        );
    }
    assert!(
        printed.contains("return g;"),
        "`*p = 9` may write `g`, so the result is a read of `g`:\n{printed}"
    );
}
