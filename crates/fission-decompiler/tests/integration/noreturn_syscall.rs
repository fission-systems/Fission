//! `exit` and `exit_group` made as direct system calls end the function, in
//! what is lifted and in what is printed, but only in a program for the system
//! those numbers belong to.

use fission_decompiler::{
    RustSleighDecompileConfig, decompile_with_rust_sleigh, lift_function_pcode,
};
use fission_loader::loader::LoadedBinary;
use std::collections::BTreeSet;

const IMAGE: u64 = 0x40_0000;
const CODE: u64 = 0x200;
const ENTRY: u64 = IMAGE + CODE;

const EXIT: u8 = 60;
const EXIT_GROUP: u8 = 231;
const WRITE: u8 = 1;

/// A C library's system-call stub: `mov rax,number; syscall; jb 1f; ret;
/// 1: mov rax,-1; ret`. The BSDs report an error in the carry flag.
fn stub(number: u8) -> Vec<u8> {
    let mut code = vec![0x48, 0xc7, 0xc0, number, 0, 0, 0, 0x0f, 0x05];
    code.extend_from_slice(&[0x72, 0x01, 0xc3]);
    code.extend_from_slice(&[0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xc3]);
    code
}

/// A static x86-64 program that is only `code`, with `osabi` in its header
/// and, for `note_owner`, that system's ident note.
fn program(code: &[u8], osabi: u8, note_owner: Option<&str>) -> LoadedBinary {
    let mut note = Vec::new();
    if let Some(owner) = note_owner {
        for word in [owner.len() as u32 + 1, 4, 1] {
            note.extend_from_slice(&word.to_le_bytes());
        }
        note.extend_from_slice(owner.as_bytes());
        note.push(0);
        note.resize(note.len().next_multiple_of(4), 0);
        note.extend_from_slice(&[0; 4]);
    }
    let size = CODE + code.len() as u64;
    let note_at = 64 + 2 * 56;

    let mut image = b"\x7fELF".to_vec();
    image.extend_from_slice(&[2, 1, 1, osabi, 0, 0, 0, 0, 0, 0, 0, 0]);
    let halves = |image: &mut Vec<u8>, values: &[u16]| {
        for value in values {
            image.extend_from_slice(&value.to_le_bytes());
        }
    };
    halves(&mut image, &[2, 62]); // ET_EXEC, EM_X86_64
    image.extend_from_slice(&1u32.to_le_bytes());
    for value in [ENTRY, 64, 0] {
        image.extend_from_slice(&value.to_le_bytes());
    }
    image.extend_from_slice(&0u32.to_le_bytes());
    halves(
        &mut image,
        &[64, 56, 1 + u16::from(!note.is_empty()), 0, 0, 0],
    );
    for (kind, flags, offset, size, align) in [
        (1u32, 5u32, 0u64, size, 0x1000u64),   // PT_LOAD, r-x
        (4, 4, note_at, note.len() as u64, 4), // PT_NOTE, r--
    ] {
        image.extend_from_slice(&kind.to_le_bytes());
        image.extend_from_slice(&flags.to_le_bytes());
        for value in [offset, IMAGE + offset, IMAGE + offset, size, size, align] {
            image.extend_from_slice(&value.to_le_bytes());
        }
    }
    assert_eq!(image.len() as u64, note_at);
    image.extend_from_slice(&note);
    image.resize(CODE as usize, 0);
    image.extend_from_slice(code);
    LoadedBinary::from_bytes(image, "stub".into()).expect("ELF image")
}

/// Offsets in the stub of the instructions the decompiler lifts.
fn lifted(binary: &LoadedBinary) -> Vec<u64> {
    let lifted = lift_function_pcode(binary, ENTRY).expect("lift");
    let addresses: BTreeSet<u64> = lifted
        .pcode
        .blocks
        .iter()
        .flat_map(|block| &block.ops)
        .map(|op| op.address - ENTRY)
        .collect();
    addresses.into_iter().collect()
}

const WHOLE_STUB: [u64; 6] = [0, 7, 9, 11, 12, 19];

#[test]
fn an_exit_system_call_ends_a_linux_function() {
    for number in [EXIT, EXIT_GROUP] {
        for osabi in [0, 3] {
            let binary = program(&stub(number), osabi, None);
            assert_eq!(lifted(&binary), [0, 7], "{number}, OSABI {osabi}");
        }
    }
    assert_eq!(lifted(&program(&stub(WRITE), 0, None)), WHOLE_STUB);
}

/// The same bytes in a program for another system make some other call, which
/// returns: its error path stays in the function.
#[test]
fn the_same_numbers_return_on_another_system() {
    for number in [EXIT, EXIT_GROUP] {
        let freebsd = program(&stub(number), 9, None);
        assert_eq!(lifted(&freebsd), WHOLE_STUB, "{number}, FreeBSD");
        for owner in ["NetBSD", "OpenBSD", "DragonFly"] {
            let binary = program(&stub(number), 0, Some(owner));
            assert_eq!(lifted(&binary), WHOLE_STUB, "{number}, {owner}");
        }
    }
}

/// Another path reaches the system call past the number's `mov`, through a
/// pushed address and a `ret`: there it is `write`, which returns.
#[test]
fn a_path_that_enters_after_the_number_keeps_the_rest() {
    let mut code = vec![0x85, 0xff, 0x74, 0x0b]; // test edi,edi; je 1f
    code.extend_from_slice(&[0xb8, WRITE, 0, 0, 0]); // mov eax,1
    code.push(0x68); // push 2f
    code.extend_from_slice(&(ENTRY as u32 + 20).to_le_bytes());
    code.push(0xc3); // ret
    code.extend_from_slice(&[0xb8, EXIT, 0, 0, 0]); // 1: mov eax,60
    code.extend_from_slice(&[0x0f, 0x05]); // 2: syscall
    code.extend_from_slice(&[0x89, 0xf8, 0xc3]); // mov eax,edi; ret
    let lifted = lifted(&program(&code, 0, None));
    assert_eq!(lifted, [0, 2, 4, 9, 14, 15, 20, 22, 24]);
}

/// The statements printed for the function at the entry.
fn printed(code: &[u8]) -> Vec<String> {
    let config = RustSleighDecompileConfig::cli_defaults();
    let binary = program(code, 0, None);
    let printed = decompile_with_rust_sleigh(&binary, ENTRY, "f", &config, None, None)
        .expect("decompile")
        .code;
    let lines = printed.lines().map(str::trim);
    lines
        .skip_while(|line| *line != "{")
        .map(str::to_owned)
        .collect()
}

fn count(statements: &[String], text: &str) -> usize {
    statements.iter().filter(|line| line.contains(text)).count()
}

/// Whether every system call is the last statement of its path.
fn every_exit_is_last(statements: &[String]) -> bool {
    let mut pairs = statements.windows(2);
    pairs.all(|pair| !pair[0].contains("syscall(") || pair[1] == "return;")
}

/// `if (a == 99) cold(); exit();`, with the cold path laid out after the
/// system call and jumping back to it. Read as falling through, the exit ran
/// into the cold path and the two made a loop.
#[test]
fn an_exit_does_not_run_into_the_cold_path_laid_out_after_it() {
    let mut code = vec![0x83, 0xff, 0x63, 0x74, 0x08]; // cmp edi,99; je 2f
    code.extend_from_slice(&[0xb8, EXIT, 0, 0, 0, 0x0f, 0x05]); // 1: exit
    code.push(0xc3); // ret, which nothing reaches
    code.extend_from_slice(&[0xe8, 0x02, 0, 0, 0, 0xeb, 0xf1]); // 2: call 3f; jmp 1b
    code.extend_from_slice(&[0x8d, 0x47, 0x01, 0xc3]); // 3: lea eax,[rdi+1]; ret
    let statements = printed(&code);
    assert_eq!(count(&statements, "sub_400214("), 1, "{statements:#?}");
    assert_eq!(count(&statements, "syscall("), 1, "{statements:#?}");
    assert_eq!(count(&statements, "goto"), 0, "{statements:#?}");
    assert!(every_exit_is_last(&statements), "{statements:#?}");
}

/// `if (a == 1) exit(); if (a == 2) callee();`, where the exit is right
/// before the call: only the second path makes it.
#[test]
fn an_exit_does_not_run_into_the_path_after_it() {
    let mut code = vec![0x83, 0xff, 0x01, 0x74, 0x06]; // cmp edi,1; je 1f
    code.extend_from_slice(&[0x83, 0xff, 0x02, 0x74, 0x08, 0xc3]); // cmp edi,2; je 2f; ret
    code.extend_from_slice(&[0xb8, EXIT_GROUP, 0, 0, 0, 0x0f, 0x05]); // 1: exit_group
    code.extend_from_slice(&[0xe8, 0x01, 0, 0, 0, 0xc3]); // 2: call 3f; ret
    code.extend_from_slice(&[0x8d, 0x47, 0x01, 0xc3]); // 3: lea eax,[rdi+1]; ret
    let statements = printed(&code);
    assert_eq!(count(&statements, "sub_400218("), 1, "{statements:#?}");
    assert_eq!(count(&statements, "syscall("), 1, "{statements:#?}");
    assert!(every_exit_is_last(&statements), "{statements:#?}");
}
