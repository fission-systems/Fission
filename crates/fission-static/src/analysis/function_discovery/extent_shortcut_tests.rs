//! What answers for the dispatch resolver without lifting the whole function
//! answers as it does.

use fission_loader::loader::LoadedBinary;

use super::extent_tests::{aarch64_binary_with_data, read_near_and_whole, x86_binary_with_section};

/// A dispatch bounded by the branch to it, with `between` after that branch.
/// The byte table leads to four returns.
fn guarded_from_afar(between: &[u32]) -> LoadedBinary {
    let past = between.len() as u32;
    let mut words = vec![
        0x7100_0c1f,                     // cmp w0, #3
        0x5400_0009 | ((past + 1) << 5), // b.ls D
    ];
    words.extend(between);
    let table = 0x1000 - 4 * (words.len() as u32 + 1);
    words.extend([
        0x1000_00a9,                      // D: adr x9, the word past the br
        0x1000_0008 | ((table / 4) << 5), // adr x8, 0x1000 past the text start
        0x3860_490a,                      // ldrb w10, [x8, w0, uxtw]
        0x8b0a_0929,                      // add x9, x9, x10, lsl #2
        0xd61f_0120,                      // br x9
    ]);
    words.extend([RET; 6]);
    aarch64_binary_with_data(&words, &[0, 1, 2, 3])
}

const RET: u32 = 0xd65f_03c0;
const NOP: u32 = 0xd503_201f;

/// The resolver reads on past a trap and past a call that does not return, so
/// what follows one is a second way into the dispatch, across padding too. A
/// bound that covers one way in bounds nothing.
#[test]
fn code_a_walk_stops_short_of_is_a_way_into_a_dispatch() {
    const BL: u32 = 0x9400_0000; // bl to itself: a callee, whatever it does
    for between in [
        &[BL][..],
        &[BL, NOP],
        &[0xd420_0020],      // brk #1
        &[0xd420_0020, NOP], // brk #1; nop
        &[0x0000_0000],      // udf #0
    ] {
        let (near, whole) = read_near_and_whole(&guarded_from_afar(between));
        assert!(whole.is_empty(), "{between:x?}: {whole:x?}");
        assert_eq!(near, None, "{between:x?}");
    }
    let (near, whole) = read_near_and_whole(&guarded_from_afar(&[RET]));
    assert_eq!(whole.len(), 1);
    assert_eq!(near, Some(whole));
}

/// The same on x86-64, where each trap lifts differently: `hlt` jumps to itself,
/// `int3` returns, and `ud2` jumps the resolver does not know where, which takes
/// every bound with it.
#[test]
fn an_x86_trap_is_what_its_lift_makes_it() {
    let read = |between: &[u8]| {
        let mut code = vec![0x48, 0x83, 0xff, 0x03, 0x76, between.len() as u8]; // cmp rdi, 3; jbe D
        code.extend(between);
        let at = code.len() as i32;
        code.extend([0x4c, 0x8d, 0x05]); // D: lea r8, [rip+table]
        code.extend((0x1000 - (at + 7)).to_le_bytes());
        code.extend([0x41, 0x0f, 0xb6, 0x04, 0x38]); // movzx eax, byte [r8+rdi]
        code.extend([0x4c, 0x8d, 0x0d, 5, 0, 0, 0]); // lea r9, [the first case]
        code.extend([0x4c, 0x01, 0xc8, 0xff, 0xe0]); // add rax, r9; jmp rax
        code.extend([0xc3; 4]);
        read_near_and_whole(&x86_binary_with_section(
            &[(0, &code)],
            ".rodata",
            &[0, 1, 2, 3],
            false,
        ))
    };
    let call = [0xe8, 0xf5, 0xff, 0xff, 0xff]; // call the function itself
    let padded = [&call[..], &[0x66, 0x90]].concat();
    for between in [&[0x0f, 0x0b][..], &call, &padded] {
        let (near, whole) = read(between);
        assert!(whole.is_empty(), "{between:x?}: {whole:x?}");
        assert_eq!(near, None, "{between:x?}");
    }
    for between in [&[0xc3][..], &[0xf4], &[0xcc], &[0xcc, 0x90]] {
        let (near, whole) = read(between);
        assert_eq!(whole.len(), 1, "{between:x?}");
        assert_eq!(near, Some(whole), "{between:x?}");
    }
}

/// A call into the function's own body starts a block there and is no way into
/// it for the resolver, so what the ways in agree on still holds.
#[test]
fn a_call_into_the_body_does_not_hide_a_constant() {
    let binary = aarch64_binary_with_data(
        &[
            0x9400_0003, // bl D
            0x5280_0040, // mov w0, #2
            0x3500_0041, // cbnz w1, G
            NOP,         // D
            0x7100_0c1f, // G: cmp w0, #3
            0x5400_00c8, // b.hi, to a return
            0x1000_00a9, // adr x9, the word past the br
            0x1000_7f28, // adr x8, 0x1000 past the text start
            0x3860_490a, // ldrb w10, [x8, w0, uxtw]
            0x8b0a_0929, // add x9, x9, x10, lsl #2
            0xd61f_0120, // br x9
            RET,
            RET,
            RET,
            RET,
        ],
        &[0, 1, 2, 3],
    );
    let (near, whole) = read_near_and_whole(&binary);
    assert!(whole.is_empty(), "{whole:x?}");
    assert_eq!(near, None);
}

/// Where a table read past its end leads to bytes that are no instruction, the
/// resolver's next lift fails, and it stays with what it has read.
#[test]
fn a_table_that_leads_to_no_instruction_keeps_its_targets() {
    // jmp [rdi*8 + 0x402000]; ret; (bad); ret
    let code = [0xff, 0x24, 0xfd, 0x00, 0x20, 0x40, 0x00, 0xc3, 0x06, 0xc3];
    let table: Vec<u8> = [0x40_1007u64, 0x40_1008, 0]
        .iter()
        .flat_map(|case| case.to_le_bytes())
        .collect();
    let binary = x86_binary_with_section(&[(0, &code)], ".rodata", &table, false);
    let (near, whole) = read_near_and_whole(&binary);
    assert_eq!(whole.len(), 1);
    assert_eq!(near, Some(whole));
}
