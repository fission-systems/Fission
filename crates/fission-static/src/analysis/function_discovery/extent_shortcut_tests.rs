//! What answers for the dispatch resolver without lifting the whole function
//! answers as it does.

use std::collections::BTreeSet;

use fission_loader::loader::LoadedBinary;

use super::extent::{Extent, has_unreadable_dispatch, nearby_dispatches, walk_extent};
use super::extent_tests::{
    aarch64_binary_with_data, read_near_and_whole, with_context, x86_binary_with_section,
};
use crate::analysis::jump_tables::resolve_function_dispatches;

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

/// A path that leaves the base unknown says nothing when the branch it takes is
/// on a constant: the resolver does not follow it, and reads the table.
#[test]
fn a_path_that_cannot_run_makes_no_table_unreadable() {
    let read = |condition: &[u8]| {
        let mut code = condition.to_vec();
        code.extend([0x85, 0xf6, 0x74, 0x07]); // test esi, esi; je D
        code.extend([0x48, 0x8d, 0x15]); // lea rdx, [rip+table]
        code.extend((0x1000 - (code.len() as i32 + 4)).to_le_bytes());
        // D: movsxd rax, [rdx+rdi*4]; add rax, rdx; jmp rax
        code.extend([0x48, 0x63, 0x04, 0xba, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
        let table: Vec<u8> = [0i32, 1, 2]
            .map(|case| case + code.len() as i32 - 0x1000)
            .into_iter()
            .chain([i32::MAX])
            .flat_map(i32::to_le_bytes)
            .collect();
        code.extend([0xc3; 3]);
        let binary = x86_binary_with_section(&[(0, &code)], ".rodata", &table, false);
        let unreadable = with_context(&binary, &[0], &[], |cx, text| {
            let walk = walk_extent(cx, text, &BTreeSet::new(), None);
            has_unreadable_dispatch(cx, text, &walk, usize::MAX)
        });
        (unreadable, read_near_and_whole(&binary).1.len())
    };
    assert_eq!(read(&[0xbe, 1, 0, 0, 0]), (false, 1), "mov esi, 1");
    assert_eq!(read(&[0x8b, 0x75, 0xf8]), (true, 0), "mov esi, [rbp-8]");
}

/// `mov ecx, 0; test ecx, ecx`, then `count` branches to `exit` that are never
/// taken, each decided by the first two instructions.
fn never_taken(code: &mut Vec<u8>, count: usize, exit: usize) {
    code.extend([0xb9, 0, 0, 0, 0, 0x85, 0xc9]);
    for _ in 0..count {
        branch(code, 0x85, exit);
    }
}

/// A conditional jump to offset `to`.
fn branch(code: &mut Vec<u8>, condition: u8, to: usize) {
    code.extend([0x0f, condition]);
    let next = code.len() as i32 + 4;
    code.extend((to as i32 - next).to_le_bytes());
}

/// Reading the paths to all of a function's dispatches has one limit. Past it
/// the shortcut cannot tell, and the resolver is asked.
#[test]
fn paths_to_dispatches_are_read_only_so_far() {
    // mov rax, [rdi]; add rax, rsi; jmp rax
    const DISPATCH: &[u8] = &[0x48, 0x8b, 0x07, 0x48, 0x01, 0xf0, 0xff, 0xe0];
    const BRANCHES: usize = 150;
    let unreadable = |dead: usize| {
        // test rdx, rdx; je LIVE -- the dispatch there has an unknown base.
        // Those before it have too, on a path that a constant rules out.
        let exit = 3 + 6 + 7 + 6 * BRANCHES + 6;
        let live = exit + 1 + 5 + dead * 13 + 1;
        let mut code = vec![0x48, 0x85, 0xd2];
        branch(&mut code, 0x84, live);
        never_taken(&mut code, BRANCHES, exit);
        branch(&mut code, 0x85, exit + 1);
        code.push(0xc3);
        code.push(0xe8); // call 0xf00
        code.extend((0xf00 - (code.len() as i32 + 4)).to_le_bytes());
        for _ in 0..dead {
            code.extend([0x48, 0x85, 0xf6, 0x74, 0x08]); // test rsi, rsi; je past it
            code.extend(DISPATCH);
        }
        code.push(0xc3);
        assert_eq!(code.len(), live);
        code.extend(DISPATCH);
        let binary =
            x86_binary_with_section(&[(0, &code), (0xf00, &[0xc3])], ".rodata", &[], false);
        with_context(&binary, &[0], &[], |cx, text| {
            let walk = walk_extent(cx, text, &BTreeSet::new(), None);
            assert_eq!(walk.awaited_jumps.len(), dead + 1);
            has_unreadable_dispatch(cx, text, &walk, usize::MAX)
        })
    };
    assert!(unreadable(2));
    assert!(!unreadable(28));
}

/// The same where the code nearby is read: the way to the two blocks has to
/// run, and finding out is given up past the limit.
#[test]
fn a_long_way_to_a_nearby_table_is_left_to_the_resolver() {
    let read = |branches: usize| {
        let exit = 7 + 6 * branches + 4 + 6;
        let mut code = Vec::new();
        never_taken(&mut code, branches, exit);
        code.extend([0x48, 0x83, 0xff, 0x03]); // cmp rdi, 3
        branch(&mut code, 0x86, exit + 1); // jbe D
        code.push(0xc3);
        code.extend([0x4c, 0x8d, 0x05]); // D: lea r8, [rip+table]
        code.extend((0x1000 - (code.len() as i32 + 4)).to_le_bytes());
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
    let (near, whole) = read(10);
    assert_eq!(whole.len(), 1);
    assert_eq!(near, Some(whole));
    let (near, whole) = read(600);
    assert_eq!(whole.len(), 1);
    assert_eq!(near, None);
}

/// How often each shortcut answered.
#[derive(Default, Debug)]
struct Said {
    near: usize,
    unreadable: usize,
}

/// Hold each shortcut's answer for the function at `.text`'s start against the
/// resolver's.
fn check(binary: &LoadedBinary, no_return: &[u64], said: &mut Said) {
    with_context(binary, &[0], &[], |cx, text| {
        let no_return: BTreeSet<u64> = no_return.iter().map(|offset| text + offset).collect();
        let walk = walk_extent(cx, text, &no_return, None);
        if walk.awaited_jumps.is_empty() {
            return;
        }
        let registers = fission_cspec::register_namer_for_binary(cx.binary);
        let whole =
            resolve_function_dispatches(cx.binary, cx.frontend, &registers, text, usize::MAX);
        let walked = whole
            .as_ref()
            .map(|known| walk_extent(cx, text, &no_return, Some(known)));
        if has_unreadable_dispatch(cx, text, &walk, usize::MAX) {
            said.unreadable += 1;
            let extent = walked.as_ref().map_or(walk.extent, |walk| walk.extent);
            assert!(matches!(extent, Extent::Open(_)), "unreadable: {walked:x?}");
        }
        if let Some((known, followed)) = nearby_dispatches(cx, text, &no_return, usize::MAX) {
            said.near += 1;
            let whole = whole.expect("the function lifts");
            assert_eq!(known.targets, whole.targets);
            assert_eq!(Some(followed), walked);
        }
    });
}

/// Pieces of code put together at random.
struct Pieces(u64);

impl Pieces {
    /// xorshift64*.
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % bound
    }

    fn one<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

/// The table's page, past `.text`'s start.
const DATA: i64 = 0x1000;

/// x86-64: pieces of a few instructions, each with a label, and two dispatches
/// among them in any order. Returns the image and its callees that never return.
fn random_x86(pieces: &mut Pieces) -> (LoadedBinary, Vec<u64>) {
    const PLAIN: &[&[u8]] = &[
        &[0xbe, 1, 0, 0, 0],       // mov esi, 1
        &[0xbf, 2, 0, 0, 0],       // mov edi, 2
        &[0x31, 0xf6],             // xor esi, esi
        &[0x85, 0xf6],             // test esi, esi
        &[0x48, 0x8b, 0x75, 0xf8], // mov rsi, [rbp-8]
        &[0x48, 0x8b, 0x55, 0xf0], // mov rdx, [rbp-16]
        &[0x48, 0xff, 0xcf],       // dec rdi
        &[0x0f, 0x44, 0xf1],       // cmove esi, ecx
        &[0x90],                   // nop
        &[0xf3, 0xaa],             // rep stosb
        &[0x0f, 0x05],             // syscall
    ];
    const ENDS: &[&[u8]] = &[
        &[0xc3],
        &[0x0f, 0x0b],
        &[0xf4],
        &[0xcc],
        &[0xc3],
        &[],
        &[0x06],
    ];
    let count = 5 + pieces.below(6);
    let mut code: Vec<u8> = Vec::new();
    let mut labels = Vec::new();
    // Where a rel32 goes, and the label it names.
    let mut relocations: Vec<(usize, usize)> = Vec::new();
    let to_data = |code: &mut Vec<u8>, opcode: &[u8], offset: i64| {
        code.extend(opcode);
        code.extend(((DATA + offset - code.len() as i64 - 4) as i32).to_le_bytes());
    };
    for _ in 0..count {
        labels.push(code.len());
        for _ in 0..pieces.below(3) {
            code.extend(pieces.one(PLAIN));
        }
        match pieces.below(9) {
            0 | 1 => {
                // jcc
                code.extend([0x0f, pieces.one(&[0x84, 0x85, 0x86, 0x87])]);
                relocations.push((code.len(), pieces.below(count)));
                code.extend([0; 4]);
            }
            2 => {
                code.push(pieces.one(&[0xe8, 0xe9]));
                // Label `count` is a callee.
                let to = if code.ends_with(&[0xe8]) {
                    count + pieces.below(2)
                } else {
                    0
                };
                let to = if to == 0 || pieces.below(8) == 0 {
                    pieces.below(count)
                } else {
                    to
                };
                relocations.push((code.len(), to));
                code.extend([0; 4]);
            }
            3 => {
                // movsxd rax, [rdx+rdi*4]; add rax, rdx; jmp rax
                if pieces.below(3) > 0 {
                    to_data(&mut code, &[0x48, 0x8d, 0x15], 0);
                }
                if pieces.below(3) == 0 {
                    code.extend([0x85, 0xf6, 0x74, 0x00]); // test esi, esi; je here
                }
                code.extend([0x48, 0x63, 0x04, 0xba, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
            }
            4 | 5 => {
                // cmp rdi, 3; ja/jbe, then a byte table
                code.extend([
                    0x48,
                    0x83,
                    0xff,
                    0x03,
                    0x0f,
                    pieces.one(&[0x87, 0x87, 0x86]),
                ]);
                relocations.push((code.len(), pieces.below(count)));
                code.extend([0; 4]);
                if pieces.below(3) == 0 {
                    labels.push(code.len());
                    labels.swap_remove(pieces.below(labels.len() - 1));
                }
                to_data(&mut code, &[0x4c, 0x8d, 0x05], 0x40);
                code.extend([0x41, 0x0f, 0xb6, 0x04, 0x38]);
                code.extend([0x4c, 0x8d, 0x0d]);
                code.extend((-(code.len() as i32) - 4).to_le_bytes());
                code.extend([0x4c, 0x01, 0xc8, 0xff, 0xe0]);
            }
            6 => {
                // jmp [rdi*8 + table]
                code.extend([0xff, 0x24, 0xfd, 0x80, 0x20, 0x40, 0x00]);
            }
            _ => code.extend(pieces.one(ENDS)),
        }
    }
    code.push(0xc3);
    // One callee returns, one does not.
    let callees = [0x800, 0x820];
    for (at, label) in relocations {
        let to = labels.get(label).copied().unwrap_or(callees[label % 2]);
        code[at..at + 4].copy_from_slice(&(to as i32 - at as i32 - 4).to_le_bytes());
    }
    // Now and then a table is read past its end, into an instruction.
    let astray = |pieces: &mut Pieces| pieces.below(6).saturating_sub(4) * pieces.below(6);
    let mut data = vec![0xff; 0xc0];
    for entry in 0..3 {
        let case = pieces.one(&labels) + astray(pieces);
        let displacement = (case as i64 - DATA) as i32;
        data[entry * 4..][..4].copy_from_slice(&displacement.to_le_bytes());
        let case = (pieces.one(&labels) + astray(pieces)) as u64 + 0x40_1000;
        data[0x80 + entry * 8..][..8].copy_from_slice(&case.to_le_bytes());
    }
    for entry in &mut data[0x40..0x44] {
        *entry = pieces.one(&labels).min(255) as u8;
    }
    let binary = x86_binary_with_section(
        &[(0, &code), (0x800, &[0xc3]), (0x820, &[0xeb, 0xfe])],
        ".rodata",
        &data,
        false,
    );
    (binary, vec![0x820])
}

/// AArch64, the same way.
fn random_aarch64(pieces: &mut Pieces) -> (LoadedBinary, Vec<u64>) {
    const PLAIN: &[u32] = &[
        0x5280_0021, // mov w1, #1
        0x5280_0040, // mov w0, #2
        0x5280_0001, // mov w1, #0
        0xf940_03e1, // ldr x1, [sp]
        0xf940_07e0, // ldr x0, [sp, #8]
        0x5100_0400, // sub w0, w0, #1
        0x1a82_0021, // csel w1, w1, w2, eq
        NOP,
        0x1000_0009, // adr x9, here
        0xd400_0001, // svc #0
    ];
    const ENDS: &[u32] = &[RET, RET, 0xd420_0020, 0, NOP, 0xffff_ffff];
    let count = 5 + pieces.below(6);
    let mut words: Vec<u32> = Vec::new();
    let mut labels = Vec::new();
    // A branch, the label it names, and where its offset goes.
    let mut relocations: Vec<(usize, usize, u32, u32)> = Vec::new();
    for _ in 0..count {
        labels.push(words.len());
        for _ in 0..pieces.below(3) {
            words.push(pieces.one(PLAIN));
        }
        match pieces.below(9) {
            0 | 1 => {
                // b.eq, b.ne, cbz w1, cbnz w1
                let branch = pieces.one(&[0x5400_0000, 0x5400_0001, 0x3400_0001, 0x3500_0001]);
                relocations.push((words.len(), pieces.below(count), 5, 0x7_ffff));
                words.push(branch);
            }
            2 => {
                let to = count + pieces.below(2);
                let to = if pieces.below(8) == 0 {
                    pieces.below(count)
                } else {
                    to
                };
                relocations.push((words.len(), to, 0, 0x3ff_ffff));
                words.push(0x9400_0000); // bl
            }
            3 => {
                relocations.push((words.len(), pieces.below(count), 0, 0x3ff_ffff));
                words.push(0x1400_0000); // b
            }
            4..=6 => {
                // cmp w0, #3; b.hi/b.ls, then a byte table
                words.push(0x7100_0c1f);
                let branch = pieces.one(&[0x5400_0008, 0x5400_0008, 0x5400_0009]);
                relocations.push((words.len(), pieces.below(count), 5, 0x7_ffff));
                words.push(branch);
                if pieces.below(3) == 0 {
                    labels.push(words.len());
                    labels.swap_remove(pieces.below(labels.len() - 1));
                }
                let back = (-(words.len() as i32)) as u32;
                words.push(0x1000_0009 | ((back & 0x7_ffff) << 5)); // adr x9, the start
                let table = (DATA as u32) / 4 - words.len() as u32;
                words.push(0x1000_0008 | (table << 5));
                words.extend([0x3860_490a, 0x8b0a_0929, 0xd61f_0120]);
            }
            _ => words.push(pieces.one(ENDS)),
        }
    }
    words.push(RET);
    let callees = [words.len(), words.len() + 1];
    words.extend([RET, 0x1400_0000]); // and b to itself
    for (at, label, shift, mask) in relocations {
        let to = labels.get(label).copied().unwrap_or(callees[label % 2]);
        let offset = (to as i32 - at as i32) as u32;
        words[at] |= (offset & mask) << shift;
    }
    let table: Vec<u8> = (0..4).map(|_| pieces.one(&labels) as u8).collect();
    let binary = aarch64_binary_with_data(&words, &table);
    (binary, vec![callees[1] as u64 * 4])
}

/// A shortcut may answer only what the resolver does, on any code: functions
/// put together at random say so on each instruction set, and that the
/// shortcuts do answer.
#[test]
fn shortcuts_agree_with_the_resolver_on_random_code() {
    let said = |random: fn(&mut Pieces) -> (LoadedBinary, Vec<u64>)| {
        let mut said = Said::default();
        for seed in 1..=400u64 {
            let (binary, no_return) = random(&mut Pieces(seed * 0x9e37_79b9));
            check(&binary, &no_return, &mut said);
        }
        said
    };
    let x86 = said(random_x86);
    assert!(x86.near > 20 && x86.unreadable > 10, "{x86:?}");
    let aarch64 = said(random_aarch64);
    assert!(aarch64.near > 0, "{aarch64:?}");
}
