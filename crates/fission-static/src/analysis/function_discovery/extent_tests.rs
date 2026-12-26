//! The extent walk on synthetic code. Every address given to a walk and
//! returned by it is an offset from the start of `.text`, where it begins.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fission_core::architecture::ArchitectureDescriptor;
use fission_loader::loader::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo,
};
use fission_sleigh::runtime::RuntimeSleighFrontend;

use super::control_flow_scan::scan_executable_sections;
use super::discover_functions_with_runtime;
use super::extent::{
    Extent, OpenReason, Walk, WalkContext, Walls, compute_extents, has_unreadable_dispatch,
    nearby_dispatches, publish_extents, publishes_sizes, walk_extent,
};
use super::ranges::executable_ranges;
use super::targets::ThunkAbi;
use super::tests::{pe64_executable_shell, sleigh_runtime_discovery_lock};
use crate::analysis::jump_tables::{FunctionDispatches, resolve_function_dispatches};

/// Sweep `binary` and give `run` what a walk of it reads, and its text start.
pub(super) fn with_context<R>(
    binary: &LoadedBinary,
    firm: &[u64],
    inferred: &[u64],
    run: impl FnOnce(&WalkContext<'_>, u64) -> R,
) -> R {
    let _guard = sleigh_runtime_discovery_lock();
    let text = binary
        .sections
        .iter()
        .find(|section| section.is_executable)
        .expect("executable section")
        .virtual_address;
    let rebase = |offsets: &[u64]| {
        offsets
            .iter()
            .map(|offset| text + offset)
            .collect::<Vec<_>>()
    };
    let (firm, inferred) = (rebase(firm), rebase(inferred));
    let frontend = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().expect("load spec"))
        .expect("frontend");
    // As discovery sets it up: a call target may be an import thunk.
    let decodes = scan_executable_sections(binary, &frontend)
        .decodes
        .with_thunk_probe(ThunkAbi::for_binary(binary));
    let ranges = executable_ranges(binary);
    let context = WalkContext {
        binary,
        frontend: &frontend,
        decodes: &decodes,
        executable_ranges: &ranges,
        walls: Walls {
            firm: &firm,
            inferred: &inferred,
        },
    };
    run(&context, text)
}

/// `walk` with every address as an offset from `text`.
fn rebased(mut walk: Walk, text: u64) -> Walk {
    for block in &mut walk.blocks {
        *block = (block.0 - text, block.1 - text);
    }
    for call in &mut walk.calls {
        *call = call.wrapping_sub(text);
    }
    if let Extent::Closed { end } = &mut walk.extent {
        *end -= text;
    }
    walk
}

/// Sweep `binary` and walk the function at its text start.
fn walk_text(binary: &LoadedBinary, firm: &[u64], inferred: &[u64], no_return: &[u64]) -> Walk {
    with_context(binary, firm, inferred, |context, text| {
        let no_return: BTreeSet<u64> = no_return.iter().map(|offset| text + offset).collect();
        rebased(walk_extent(context, text, &no_return, None), text)
    })
}

/// Sweep `binary` and walk the functions at the `firm` and `inferred` starts
/// together.
fn compute_text(binary: &LoadedBinary, firm: &[u64], inferred: &[u64]) -> BTreeMap<u64, Walk> {
    let starts: Vec<u64> = firm.iter().chain(inferred).copied().collect();
    compute_starts(binary, &starts, firm, inferred)
}

/// [`compute_text`], for the functions at `starts` alone: the others are read
/// only as far as these depend on them.
fn compute_starts(
    binary: &LoadedBinary,
    starts: &[u64],
    firm: &[u64],
    inferred: &[u64],
) -> BTreeMap<u64, Walk> {
    with_context(binary, firm, inferred, |context, text| {
        let starts: Vec<u64> = starts.iter().map(|offset| text + offset).collect();
        let mut functions: Vec<u64> = firm
            .iter()
            .chain(inferred)
            .map(|offset| text + offset)
            .collect();
        functions.sort_unstable();
        compute_extents(context, &starts, &functions)
            .into_iter()
            .map(|(entry, walk)| (entry - text, rebased(walk, text)))
            .collect()
    })
}

/// An x86-64 image whose `.text` is `int3` except where `code` places bytes.
fn x86_binary(code: &[(usize, &[u8])]) -> LoadedBinary {
    let mut binary = pe64_executable_shell();
    let text = Arc::make_mut(&mut binary.data).to_mut_vec();
    for &(offset, bytes) in code {
        text[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
    binary
}

fn walk_of(code: &[(usize, &[u8])], firm: &[u64], inferred: &[u64]) -> Walk {
    walk_text(&x86_binary(code), firm, inferred, &[])
}

fn section(virtual_address: u64, size: u64) -> SectionInfo {
    SectionInfo {
        name: ".text".to_string(),
        virtual_address,
        virtual_size: size,
        file_offset: 0,
        file_size: size,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    }
}

/// [`x86_binary`] with a writable, non-executable `.data` one page past
/// `.text`, holding `data` at its start.
fn x86_binary_with_data(code: &[(usize, &[u8])], data: &[u8]) -> LoadedBinary {
    x86_binary_with_section(code, ".data", data, true)
}

/// [`x86_binary`] with a read-only `.rodata` at the same place, holding the
/// jump table of `cases`, each an offset into `.text`.
fn x86_binary_with_table(code: &[(usize, &[u8])], cases: &[u64]) -> LoadedBinary {
    let table: Vec<u8> = cases
        .iter()
        .flat_map(|case| (0x40_1000 + case).to_le_bytes())
        .collect();
    x86_binary_with_section(code, ".rodata", &table, false)
}

pub(super) fn x86_binary_with_section(
    code: &[(usize, &[u8])],
    name: &str,
    data: &[u8],
    is_writable: bool,
) -> LoadedBinary {
    let mut bytes = vec![0xcc; 0x1000];
    for &(offset, code) in code {
        bytes[offset..offset + code.len()].copy_from_slice(code);
    }
    bytes.extend_from_slice(data);
    bytes.resize(0x2000, 0);
    LoadedBinaryBuilder::new("unit.bin".to_string(), DataBuffer::Heap(bytes))
        .format("PE")
        .image_base(0x40_0000)
        .entry_point(0x40_1000)
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_section(section(0x40_1000, 0x1000))
        .add_section(SectionInfo {
            name: name.to_string(),
            virtual_address: 0x40_2000,
            virtual_size: 0x1000,
            file_offset: 0x1000,
            file_size: 0x1000,
            is_executable: false,
            is_readable: true,
            is_writable,
        })
        .build()
        .expect("synthetic binary")
}

/// A relocatable ELF x86-64 object whose `.text` is `call abort; ret`, with
/// `abort` undefined.
fn elf_object_calling_abort() -> LoadedBinary {
    const CODE: &[u8] = &[0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3];
    const SECTION_NAMES: &[u8] = b"\0.text\0.rela.text\0.symtab\0.strtab\0.shstrtab\0";
    // At the call's displacement: R_X86_64_PLT32 against symbol 1, addend -4.
    let relocation: Vec<u8> = [1u64, (1 << 32) | 4, -4i64 as u64]
        .iter()
        .flat_map(|field| field.to_le_bytes())
        .collect();
    // The null symbol, then `abort`: global, untyped, undefined.
    let mut symbols = [0u8; 48];
    symbols[24..28].copy_from_slice(&1u32.to_le_bytes());
    symbols[28] = 0x10;
    // sh_name, sh_type, sh_flags, sh_link, sh_info, sh_entsize, contents
    let sections: [(u32, u32, u64, u32, u32, u64, &[u8]); 5] = [
        (1, 1, 0x6, 0, 0, 0, CODE),
        (7, 4, 0, 3, 1, 24, &relocation),
        (18, 2, 0, 4, 1, 24, &symbols),
        (26, 3, 0, 0, 0, 0, b"\0abort\0"),
        (34, 3, 0, 0, 0, 0, SECTION_NAMES),
    ];

    let mut bytes = vec![0u8; 64];
    let mut headers = vec![0u8; 64];
    for (name, kind, flags, link, info, entry_size, contents) in sections {
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        let offset = bytes.len() as u64;
        bytes.extend_from_slice(contents);
        headers.extend_from_slice(&name.to_le_bytes());
        headers.extend_from_slice(&kind.to_le_bytes());
        // sh_flags, sh_addr, sh_offset, sh_size
        for field in [flags, 0, offset, contents.len() as u64] {
            headers.extend_from_slice(&field.to_le_bytes());
        }
        headers.extend_from_slice(&link.to_le_bytes());
        headers.extend_from_slice(&info.to_le_bytes());
        // sh_addralign, sh_entsize
        for field in [1, entry_size] {
            headers.extend_from_slice(&u64::to_le_bytes(field));
        }
    }
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    let section_headers = bytes.len() as u64;
    bytes.extend_from_slice(&headers);

    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes()); // e_type: ET_REL
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes()); // e_machine: x86-64
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    bytes[40..48].copy_from_slice(&section_headers.to_le_bytes()); // e_shoff
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    bytes[60..62].copy_from_slice(&6u16.to_le_bytes()); // e_shnum
    bytes[62..64].copy_from_slice(&5u16.to_le_bytes()); // e_shstrndx
    LoadedBinary::from_bytes(bytes, "extent-object.o".to_string()).expect("relocatable object")
}

/// An ARMv8-A image holding `code`, entered in Thumb state when `thumb`.
fn arm_binary(code: &[u8], thumb: bool) -> LoadedBinary {
    const TEXT: u64 = 0x1_0000;
    LoadedBinaryBuilder::new(
        "extent-arm.bin".to_string(),
        DataBuffer::Heap(code.to_vec()),
    )
    .format("ELF")
    .entry_point(TEXT | u64::from(thumb))
    .arch_spec("ARM:LE:32:v8")
    .architecture(ArchitectureDescriptor {
        processor: "ARM".into(),
        endian: "little".into(),
        bitness: 32,
        variant: "v8".into(),
        abi: None,
        raw_machine: "EM_ARM".into(),
    })
    .add_section(section(TEXT, code.len() as u64))
    .build()
    .expect("synthetic ARM binary")
}

fn walk_arm(code: &[u8], thumb: bool, no_return: &[u64]) -> Walk {
    walk_text(&arm_binary(code, thumb), &[], &[], no_return)
}

pub(super) fn arm_words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn closed(end: u64) -> Extent {
    Extent::Closed { end }
}

#[test]
fn a_return_closes() {
    let walk = walk_of(&[(0, &[0xc3])], &[], &[]);
    assert_eq!(walk.extent, closed(1));
    assert!(walk.may_return);
}

#[test]
fn filler_between_blocks_is_bridged() {
    // test eax,eax; jne +8; ret; ... ret
    let walk = walk_of(
        &[(0, &[0x85, 0xc0, 0x75, 0x08, 0xc3]), (12, &[0xc3])],
        &[],
        &[],
    );
    assert_eq!(walk.extent, closed(13));
    assert_eq!(walk.blocks, [(0, 5), (12, 13)]);
}

#[test]
fn code_in_a_gap_is_not_bridged() {
    let walk = walk_of(
        &[
            (0, &[0x85, 0xc0, 0x75, 0x08, 0xc3]),
            (5, &[0x11; 7]),
            (12, &[0xc3]),
        ],
        &[],
        &[],
    );
    assert_eq!(walk.extent, Extent::Open(OpenReason::CodePastGap));
    assert!(walk.may_return);
}

/// A tail no path reaches that jumps back into the body belongs to the
/// function: what is left after a call that does not return, say.
#[test]
fn a_tail_that_jumps_back_into_the_body_is_open() {
    // xor eax,eax; test edi,edi; jne 7; ret; call 256; jmp 2
    let code: &[u8] = &[
        0x31, 0xc0, 0x85, 0xff, 0x75, 0x01, 0xc3, 0xe8, 0xf4, 0x00, 0x00, 0x00, 0xeb, 0xf4,
    ];
    let walk = walk_text(&x86_binary(&[(0, code)]), &[], &[], &[256]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::OwnCodePastEnd));
    // ret -- jmp 0: a jump to the entry is another function's tail call
    let walk = walk_of(&[(0, &[0xc3, 0xeb, 0xfd])], &[], &[]);
    assert_eq!(walk.extent, closed(1));
}

/// Only the unwind tables lead to a landing pad. The call it makes to resume
/// the unwinder says it follows the function it belongs to, unless a return
/// comes first.
#[test]
fn a_landing_pad_past_the_end_is_open() {
    let open = Extent::Open(OpenReason::OwnCodePastEnd);
    // ret -- mov rbx,rax; call 16 -- and `ret` in place of the mov
    let pad: &[u8] = &[0xc3, 0x48, 0x89, 0xc3, 0xe8, 0x07, 0x00, 0x00, 0x00];
    let after_a_return: &[u8] = &[0xc3, 0xc3, 0xe8, 0x09, 0x00, 0x00, 0x00];
    // ret -- add al,al, which begins with a zero byte; call 16
    let zero_led: &[u8] = &[0xc3, 0x00, 0xc0, 0xe8, 0x08, 0x00, 0x00, 0x00];
    let resume = "libgcc_s.so.1!_Unwind_Resume";
    for (code, slot, firm, inferred, extent) in [
        (pad, resume, &[][..], &[][..], open),
        (pad, "libc.so.6!puts", &[], &[], closed(1)),
        (after_a_return, resume, &[], &[], closed(1)),
        (zero_led, resume, &[], &[], open),
        // A start a scan inferred on the pad explains nothing; a firm one does.
        (pad, resume, &[], &[1], open),
        (pad, resume, &[1], &[], closed(1)),
    ] {
        // 16: jmp [rip+0xfea], whose slot is at 4096, in .data
        let thunk: &[u8] = &[0xff, 0x25, 0xea, 0x0f, 0x00, 0x00];
        let mut binary = x86_binary_with_data(&[(0, code), (16, thunk)], &[]);
        binary.iat_symbols.insert(0x40_2000, slot.to_string());
        let walk = walk_text(&binary, firm, inferred, &[]);
        assert_eq!(
            walk.extent, extent,
            "{code:x?} {slot} {firm:?} {inferred:?}"
        );
    }
}

#[test]
fn a_jump_to_a_start_is_a_tail_call() {
    let walk = walk_of(&[(0, &[0xeb, 0x10]), (18, &[0xc3])], &[18], &[]);
    assert_eq!(walk.extent, closed(2));
    assert!(walk.may_return);
    assert_eq!(walk.calls, [18]);
}

#[test]
fn falling_into_a_start_is_open() {
    let walk = walk_of(&[(0, &[0x90]), (1, &[0xc3])], &[1], &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::FallsIntoStart));
    assert!(walk.may_return);
}

#[test]
fn an_edge_to_an_inferred_start_is_open() {
    let walk = walk_of(&[(0, &[0x75, 0x0e, 0xc3]), (16, &[0xc3])], &[], &[16]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::ReachesInferredStart));
}

#[test]
fn an_undecodable_byte_is_open() {
    let walk = walk_of(&[(0, &[0x06])], &[], &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::DecodeFailure));
}

#[test]
fn an_endless_loop_closes() {
    let walk = walk_of(&[(0, &[0xeb, 0xfe])], &[], &[]);
    assert_eq!(walk.extent, closed(2));
    assert!(!walk.may_return);
}

#[test]
fn a_trap_ends_the_path() {
    let walk = walk_of(&[(0, &[0x0f, 0x0b, 0xc3])], &[], &[]);
    assert_eq!(walk.extent, closed(2));
    assert!(!walk.may_return);
}

#[test]
fn falling_past_nops_after_a_call_is_open() {
    let walk = walk_of(
        &[
            (0, &[0xe8, 0xfb, 0x00, 0x00, 0x00]),
            (5, &[0x90; 11]),
            (16, &[0xc3]),
        ],
        &[],
        &[],
    );
    assert_eq!(walk.extent, Extent::Open(OpenReason::FallsPastFiller));
}

#[test]
fn a_branch_target_after_nops_is_not() {
    let walk = walk_of(
        &[
            (0, &[0x75, 0x0e, 0xe8, 0xf9, 0x00, 0x00, 0x00]),
            (7, &[0x90; 9]),
            (16, &[0xc3]),
        ],
        &[],
        &[],
    );
    assert_eq!(walk.extent, closed(17));
}

#[test]
fn a_nop_before_an_epilogue_is_code() {
    // call; nop; leave; ret
    let walk = walk_of(
        &[(0, &[0xe8, 0xfb, 0x00, 0x00, 0x00, 0x90, 0xc9, 0xc3])],
        &[],
        &[],
    );
    assert_eq!(walk.extent, closed(8));
}

#[test]
fn a_rep_prefix_is_not_a_jump() {
    // rep movsb; ret
    let walk = walk_of(&[(0, &[0xf3, 0xa4, 0xc3])], &[], &[]);
    assert_eq!(walk.extent, closed(3));
}

#[test]
fn a_get_pc_call_is_not_a_call() {
    let walk = walk_of(&[(0, &[0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3])], &[], &[]);
    assert_eq!(walk.extent, closed(6));
    assert!(walk.calls.is_empty(), "{:?}", walk.calls);
}

#[test]
fn a_cold_fragment_is_not_in_the_extent() {
    let walk = walk_of(
        &[(0, &[0x75, 0x1e, 0xc3]), (16, &[0xc3]), (32, &[0xeb, 0xe0])],
        &[16],
        &[],
    );
    assert_eq!(walk.extent, closed(3));
}

/// `jmp [rip+x]` decodes with its memory slot as the direct target. A walk
/// told nothing about the function's dispatches explains no indirect jump.
#[test]
fn an_indirect_jump_is_open() {
    for jump in [&[0xff, 0x25, 0x00, 0x00, 0x00, 0x00][..], &[0xff, 0xe0]] {
        let walk = walk_of(&[(0, jump)], &[], &[]);
        assert_eq!(
            walk.extent,
            Extent::Open(OpenReason::UnresolvedDispatch),
            "{jump:x?}"
        );
    }
}

#[test]
fn a_call_to_a_non_returning_target_ends_the_path() {
    let binary = x86_binary(&[(0, &[0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3])]);
    let walk = walk_text(&binary, &[], &[], &[256]);
    assert_eq!(walk.extent, closed(5));
    assert!(!walk.may_return);
    assert_eq!(walk.calls, [256]);
}

/// A call through memory records the slot it reads, so an import that does not
/// return is named by its slot.
#[test]
fn a_call_through_a_non_returning_slot_ends_the_path() {
    // call [rip+0xfa]; ret
    let binary = x86_binary(&[(0, &[0xff, 0x15, 0xfa, 0x00, 0x00, 0x00, 0xc3])]);
    let walk = walk_text(&binary, &[], &[], &[256]);
    assert_eq!(walk.extent, closed(6));
    assert_eq!(walk.calls, [256]);
}

#[test]
fn a_conditional_jump_to_a_start_is_a_tail_call() {
    let walk = walk_of(&[(0, &[0x75, 0x0e, 0xc3]), (16, &[0xc3])], &[16], &[]);
    assert_eq!(walk.extent, closed(3));
    assert_eq!(walk.calls, [16]);
}

#[test]
fn a_jump_past_the_next_start_is_a_tail_call() {
    let walk = walk_of(
        &[(0, &[0xeb, 0x1e]), (16, &[0xc3]), (32, &[0xc3])],
        &[16],
        &[],
    );
    assert_eq!(walk.extent, closed(2));
    assert_eq!(walk.calls, [32]);
}

#[test]
fn a_start_inside_an_instruction_is_open() {
    let walk = walk_of(&[(0, &[0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3])], &[2], &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::FallsIntoStart));
}

/// Only the code past the padding branches to itself, so nothing vouches for
/// it being part of this function.
#[test]
fn a_loop_head_after_padding_does_not_vouch_for_itself() {
    let walk = walk_of(
        &[
            (0, &[0xe8, 0xfb, 0x00, 0x00, 0x00]),
            (5, &[0x90; 11]),
            (16, &[0x75, 0xfe, 0xc3]),
        ],
        &[],
        &[],
    );
    assert_eq!(walk.extent, Extent::Open(OpenReason::FallsPastFiller));
}

/// x86 has no literal pools: an address taken right after a function (a
/// callback, say) is not the function's data.
#[test]
fn data_an_x86_function_points_at_is_not_a_literal_pool() {
    // lea rax,[rip+1]; ret; the address loaded is the byte after the `ret`.
    let walk = walk_of(
        &[(0, &[0x48, 0x8d, 0x05, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3])],
        &[],
        &[],
    );
    assert_eq!(walk.extent, closed(8));
}

fn i386_binary(code: Vec<u8>) -> LoadedBinary {
    let size = code.len() as u64;
    LoadedBinaryBuilder::new("extent-i386.bin".to_string(), DataBuffer::Heap(code))
        .format("PE")
        .image_base(0x400000)
        .entry_point(0x401000)
        .arch_spec("x86:LE:32:default")
        .is_64bit(false)
        .add_section(section(0x401000, size))
        .build()
        .expect("synthetic i386 binary")
}

/// What gas pads 32-bit x86 with besides `nop`: `mov esi, esi` and `lea`
/// forms that leave their register as it was.
const I386_PADDING: [&[u8]; 9] = [
    &[0x89, 0xf6],
    &[0x8d, 0x76, 0x00],
    &[0x8d, 0x74, 0x26, 0x00],
    &[0x2e, 0x8d, 0x74, 0x26, 0x00],
    &[0x8d, 0xb6, 0x00, 0x00, 0x00, 0x00],
    &[0x8d, 0xbf, 0x00, 0x00, 0x00, 0x00],
    &[0x8d, 0xb4, 0x26, 0x00, 0x00, 0x00, 0x00],
    &[0x8d, 0xbc, 0x27, 0x00, 0x00, 0x00, 0x00],
    &[0x2e, 0x8d, 0xb4, 0x26, 0x00, 0x00, 0x00, 0x00],
];

#[test]
fn i386_padding_between_blocks_is_bridged() {
    for padding in I386_PADDING {
        // test eax,eax; jne over the padding; ret; <padding>; ret
        let mut code = vec![0x85, 0xc0, 0x75, 1 + padding.len() as u8, 0xc3];
        code.extend_from_slice(padding);
        code.push(0xc3);
        let end = code.len() as u64;
        let walk = walk_text(&i386_binary(code), &[], &[], &[]);
        assert_eq!(walk.extent, closed(end), "{padding:x?}");
    }
}

#[test]
fn falling_past_i386_padding_after_a_call_is_open() {
    // call; 11 bytes of padding up to the boundary; ret
    let mut code = vec![0xe8, 0xfb, 0x00, 0x00, 0x00];
    code.extend_from_slice(I386_PADDING[6]);
    code.extend_from_slice(I386_PADDING[2]);
    code.push(0xc3);
    let walk = walk_text(&i386_binary(code), &[], &[], &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::FallsPastFiller));
}

/// An x86-64 image whose `.text` is `code`, however long.
fn x86_text(code: Vec<u8>) -> LoadedBinary {
    let size = code.len() as u64;
    LoadedBinaryBuilder::new("long.bin".to_string(), DataBuffer::Heap(code))
        .format("PE")
        .image_base(0x400000)
        .entry_point(0x401000)
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_section(section(0x401000, size))
        .build()
        .expect("synthetic binary")
}

#[test]
fn a_function_past_the_instruction_limit_is_open() {
    let mut bytes = vec![0x90; 0x5000];
    bytes[0x4fff] = 0xc3;
    let binary = x86_text(bytes);
    let walk = walk_text(&binary, &[], &[], &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::InstructionLimit));
}

#[test]
fn a_thumb_literal_pool_is_in_the_extent() {
    // ldr r0, [pc, #0]; bx lr; .word 0x12345678
    let code = [0x00, 0x48, 0x70, 0x47, 0x78, 0x56, 0x34, 0x12];
    let walk = walk_arm(&code, true, &[]);
    assert_eq!(walk.extent, closed(8));
    assert_eq!(walk.blocks, [(0, 4)]);
}

/// Thumb-1 has no `nop`: the assembler aligns a pool with `mov r8, r8`.
#[test]
fn a_thumb_pool_after_mov_r8_r8_is_in_the_extent() {
    // ldr r0, [pc, #4]; adds r0, #0; bx lr; mov r8, r8; .word 0x12345678
    let code = [
        0x01, 0x48, 0x00, 0x30, 0x70, 0x47, 0xc0, 0x46, 0x78, 0x56, 0x34, 0x12,
    ];
    let walk = walk_arm(&code, true, &[]);
    assert_eq!(walk.extent, closed(12));
}

/// The sweep reads this image in ARM state, so only the walk sees the Thumb
/// function's literal load.
#[test]
fn a_thumb_pool_is_found_in_an_arm_image() {
    // ldr r0, [pc, #0]; bx lr; .word 0x12345678
    let mut binary = arm_binary(&[0x00, 0x48, 0x70, 0x47, 0x78, 0x56, 0x34, 0x12], false);
    let text = binary.sections[0].virtual_address;
    binary.mark_low_bit_mode_start(text);
    let walk = walk_text(&binary, &[], &[], &[]);
    assert_eq!(walk.extent, closed(8));
}

#[test]
fn a_predicated_return_falls_through() {
    // cmp r0, #0; bxeq lr; mov r0, #1; bx lr
    let code = arm_words(&[0xe350_0000, 0x012f_ff1e, 0xe3a0_0001, 0xe12f_ff1e]);
    let walk = walk_arm(&code, false, &[]);
    assert_eq!(walk.extent, closed(16));
}

#[test]
fn a_return_in_an_it_block_falls_through() {
    // cmp r0, #0; it eq; bxeq lr; movs r0, #1; bx lr
    let code = [0x00, 0x28, 0x08, 0xbf, 0x70, 0x47, 0x01, 0x20, 0x70, 0x47];
    let walk = walk_arm(&code, true, &[]);
    assert_eq!(walk.extent, closed(10));
}

#[test]
fn a_trap_in_an_it_block_falls_through() {
    // cmp r0, #0; it eq; udfeq #0; bx lr
    let code = [0x00, 0x28, 0x08, 0xbf, 0x00, 0xde, 0x70, 0x47];
    let walk = walk_arm(&code, true, &[]);
    assert_eq!(walk.extent, closed(8));
    assert!(walk.may_return);
}

#[test]
fn a_predicated_non_returning_call_falls_through() {
    // cmp r0, #0; bleq +0x100; bx lr
    let code = arm_words(&[0xe350_0000, 0x0b00_003d, 0xe12f_ff1e]);
    let walk = walk_arm(&code, false, &[256]);
    assert_eq!(walk.extent, closed(12));
    assert_eq!(walk.calls, [256]);
}

/// A big-endian PowerPC image holding `words`.
fn powerpc_binary(words: &[u32]) -> LoadedBinary {
    const TEXT: u64 = 0x1000;
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
    let size = code.len() as u64;
    LoadedBinaryBuilder::new("extent-ppc.bin".to_string(), DataBuffer::Heap(code))
        .format("ELF")
        .entry_point(TEXT)
        .arch_spec("PowerPC:BE:32:default")
        .architecture(ArchitectureDescriptor {
            processor: "PowerPC".into(),
            endian: "big".into(),
            bitness: 32,
            variant: "default".into(),
            abi: None,
            raw_machine: "EM_PPC".into(),
        })
        .add_section(section(TEXT, size))
        .build()
        .expect("synthetic PowerPC binary")
}

#[test]
fn a_conditional_return_falls_through_on_powerpc() {
    // cmpwi r3, 0; beqlr; li r3, 1; blr
    let binary = powerpc_binary(&[0x2c03_0000, 0x4d82_0020, 0x3860_0001, 0x4e80_0020]);
    let walk = walk_text(&binary, &[], &[], &[]);
    assert_eq!(walk.extent, closed(16));
}

/// `ldreq pc, [pc]` is a conditional jump whose decoded target is the slot it
/// loads, not where it goes.
#[test]
fn a_conditional_load_into_pc_is_indirect() {
    // ldreq pc, [pc]; bx lr; .word (reads as `bx lr`)
    let code = arm_words(&[0x059f_f000, 0xe12f_ff1e, 0xe12f_ff1e]);
    let walk = walk_arm(&code, false, &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::UnresolvedDispatch));
}

/// What MSVC pads i386 loops with besides `nop`.
const MSVC_I386_PADDING: [&[u8]; 5] = [
    &[0x8b, 0xff],
    &[0x8d, 0x49, 0x00],
    &[0x8d, 0x64, 0x24, 0x00],
    &[0x8d, 0x9b, 0x00, 0x00, 0x00, 0x00],
    &[0x8d, 0xa4, 0x24, 0x00, 0x00, 0x00, 0x00],
];

#[test]
fn msvc_padding_between_blocks_is_bridged() {
    for padding in MSVC_I386_PADDING {
        // test eax,eax; jne over the padding; ret; <padding>; ret
        let mut code = vec![0x85, 0xc0, 0x75, 1 + padding.len() as u8, 0xc3];
        code.extend_from_slice(padding);
        code.push(0xc3);
        let end = code.len() as u64;
        let walk = walk_text(&i386_binary(code), &[], &[], &[]);
        assert_eq!(walk.extent, closed(end), "{padding:x?}");
    }
}

/// `mov edi, edi` also starts a hot-patchable function, so a call's
/// fall-through is not carried past it.
#[test]
fn a_hot_patch_prologue_is_not_call_padding() {
    // nine nops; call; mov edi, edi; ret
    let mut code = vec![0x90; 9];
    code.extend_from_slice(&[0xe8, 0xf2, 0x00, 0x00, 0x00, 0x8b, 0xff, 0xc3]);
    let walk = walk_text(&i386_binary(code), &[], &[], &[]);
    assert_eq!(walk.extent, closed(17));
}

/// The decoder names only the first word of a literal, and none for `vldr`.
#[test]
fn every_word_of_a_wide_literal_is_in_the_extent() {
    // vldr d0, [pc] and ldrd r0, r1, [pc], each before `bx lr` and two words
    for load in [0xed9f_0b00u32, 0xe1cf_00d0] {
        let code = arm_words(&[load, 0xe12f_ff1e, 0x1122_3344, 0x5566_7788]);
        let walk = walk_arm(&code, false, &[]);
        assert_eq!(walk.extent, closed(16), "{load:x}");
    }
}

#[test]
fn a_thumb_vldr_literal_is_found_in_an_arm_image() {
    // vldr d0, [pc, #4]; bx lr; nop; .word; .word
    let code = [
        0x9f, 0xed, 0x01, 0x0b, 0x70, 0x47, 0x00, 0xbf, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66,
        0x55,
    ];
    let mut binary = arm_binary(&code, false);
    let text = binary.sections[0].virtual_address;
    binary.mark_low_bit_mode_start(text);
    let walk = walk_text(&binary, &[], &[], &[]);
    assert_eq!(walk.extent, closed(16));
}

fn aarch64_binary(words: &[u32]) -> LoadedBinary {
    let code = arm_words(words);
    let size = code.len() as u64;
    LoadedBinaryBuilder::new("extent-a64.bin".to_string(), DataBuffer::Heap(code))
        .format("ELF")
        .entry_point(0x1000)
        .arch_spec("AARCH64:LE:64:v8A")
        .is_64bit(true)
        .add_section(section(0x1000, size))
        .build()
        .expect("synthetic AArch64 binary")
}

/// [`aarch64_binary`] with a read-only `.rodata` one page past `.text`.
pub(super) fn aarch64_binary_with_data(words: &[u32], data: &[u8]) -> LoadedBinary {
    let mut bytes = arm_words(words);
    let size = bytes.len() as u64;
    bytes.resize(0x1000, 0);
    bytes.extend(data);
    LoadedBinaryBuilder::new("extent-a64.bin".to_string(), DataBuffer::Heap(bytes))
        .format("ELF")
        .entry_point(0x1000)
        .arch_spec("AARCH64:LE:64:v8A")
        .is_64bit(true)
        .add_section(section(0x1000, size))
        .add_section(SectionInfo {
            name: ".rodata".to_string(),
            virtual_address: 0x2000,
            virtual_size: data.len() as u64,
            file_offset: 0x1000,
            file_size: data.len() as u64,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("synthetic AArch64 binary")
}

#[test]
fn every_word_of_a_wide_literal_is_in_the_extent_on_aarch64() {
    // ldr x0, #8 and ldr q0, #8, each before `ret` and the literal
    for (load, words) in [(0x5800_0040u32, 2), (0x9c00_0040, 4)] {
        let mut code = vec![load, 0xd65f_03c0];
        code.extend(std::iter::repeat_n(0x1122_3344, words));
        let end = 4 * code.len() as u64;
        let walk = walk_text(&aarch64_binary(&code), &[], &[], &[]);
        assert_eq!(walk.extent, closed(end), "{load:x}");
    }
}

/// A debugger resumes `int3` and `brk`, and an interrupt ends `hlt`: code
/// right after one may run.
#[test]
fn a_trap_that_can_resume_before_code_is_open() {
    // int3; ret -- and sti; hlt; ret
    for code in [&[0xcc, 0xc3][..], &[0xfb, 0xf4, 0xc3]] {
        let walk = walk_of(&[(0, code)], &[], &[]);
        assert_eq!(
            walk.extent,
            Extent::Open(OpenReason::TrapMayResume),
            "{code:x?}"
        );
        assert!(walk.may_return, "{code:x?}");
    }
}

#[test]
fn a_brk_before_code_is_open_on_aarch64() {
    // brk #0; ret
    let binary = aarch64_binary(&[0xd420_0000, 0xd65f_03c0]);
    let walk = walk_text(&binary, &[], &[], &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::TrapMayResume));
}

#[test]
fn a_trap_that_can_resume_closes_when_nothing_follows() {
    let closes = |walk: Walk, end: u64, case: &str| assert_eq!(walk.extent, closed(end), "{case}");
    // hlt; nop padding up to the next function
    let walk = walk_of(&[(0, &[0xf4]), (1, &[0x90; 15]), (16, &[0xc3])], &[], &[]);
    assert!(!walk.may_return);
    closes(walk, 1, "nop padding");
    // The same, where a scan saw the next function start.
    closes(
        walk_of(&[(0, &[0xf4]), (1, &[0x90; 15]), (16, &[0xc3])], &[], &[16]),
        1,
        "nop padding up to an inferred start",
    );
    closes(
        walk_of(&[(0, &[0xf4, 0xc3])], &[1], &[]),
        1,
        "another start",
    );
    // jne +1; int3; ret
    let walk = walk_of(&[(0, &[0x75, 0x01, 0xcc, 0xc3])], &[], &[]);
    closes(walk, 4, "code another path reads");
    closes(
        walk_of(&[(0, &[0xf4, 0x00, 0x00])], &[], &[]),
        1,
        "zero fill",
    );
    let walk = walk_text(&i386_binary(vec![0xf4]), &[], &[], &[]);
    closes(walk, 1, "the end of the section");
    let walk = walk_text(&aarch64_binary(&[0xd420_0000, 0]), &[], &[], &[]);
    closes(walk, 4, "a zero word");
}

/// Padding after a resumable trap explains nothing by itself: what lies past
/// the whole run has to.
#[test]
fn code_past_padding_after_a_resumable_trap_is_open() {
    let mut aligned_trap = [0x90; 17];
    aligned_trap[15] = 0xcc;
    aligned_trap[16] = 0xc3;
    let cases: [&[u8]; 4] = [
        &[0xcc, 0x90, 0xc3],       // int3; nop; ret
        &[0xcc, 0xcc, 0xc3],       // int3; int3; ret
        &[0xf4, 0x90, 0x90, 0xc3], // hlt; nop; nop; ret
        // 15 nops; int3; 16: ret -- on a boundary, but with no padding
        &aligned_trap,
    ];
    let extents = cases.map(|code| walk_of(&[(0, code)], &[], &[]).extent);
    assert_eq!(extents, [Extent::Open(OpenReason::TrapMayResume); 4]);
}

#[test]
fn a_callee_with_a_nop_after_its_trap_does_not_cut_the_caller() {
    // call 16; ret -- 16: int3; nop; ret
    let binary = x86_binary(&[
        (0, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
        (16, &[0xcc, 0x90, 0xc3]),
    ]);
    let walks = compute_text(&binary, &[0, 16], &[]);
    assert_eq!(walks[&0].extent, closed(6));
    assert!(walks[&0].may_return);
}

/// Where every instruction is on a function boundary, padding that ends on one
/// says nothing.
#[test]
fn a_nop_after_a_brk_explains_nothing_on_aarch64() {
    // brk #0; nop; ret
    let binary = aarch64_binary(&[0xd420_0000, 0xd503_201f, 0xd65f_03c0]);
    let walk = walk_text(&binary, &[], &[], &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::TrapMayResume));
    assert!(walk.may_return);
    // The run is still passed: a start past it explains it.
    let walk = walk_text(&binary, &[8], &[], &[]);
    assert_eq!(walk.extent, closed(4));
}

/// One walk reads only so much padding. Without a limit, functions that share a
/// long run of it would each read all of it. Where the limit cuts a scan, what
/// lies past the padding is unknown, and the extent open.
#[test]
fn padding_past_the_limit_leaves_the_extent_open() {
    // hlt; int3 padding; the next function
    let after_a_trap = |run: usize| {
        let mut code = vec![0xf4];
        code.resize(1 + run, 0xcc);
        code.push(0xc3);
        walk_text(&x86_text(code), &[1 + run as u64], &[], &[]).extent
    };
    assert_eq!(after_a_trap(100), closed(1));
    assert_eq!(
        after_a_trap(0x2000),
        Extent::Open(OpenReason::TrapMayResume)
    );

    // jne L; hlt; int3 padding; L: hlt; int3 padding; the next function
    let after_two_traps = |run: usize| {
        let mut code = vec![0x0f, 0x85];
        code.extend((run as i32 + 1).to_le_bytes());
        for _ in 0..2 {
            code.push(0xf4);
            code.resize(code.len() + run, 0xcc);
        }
        let next = code.len() as u64;
        code.push(0xc3);
        walk_text(&x86_text(code), &[next], &[], &[]).extent
    };
    assert_eq!(after_two_traps(100), closed(108));
    assert_eq!(
        after_two_traps(3000),
        Extent::Open(OpenReason::TrapMayResume),
        "the limit is on all the scans of a walk together"
    );

    // jne L; call 0; nop padding up to a boundary; L: ret
    let after_a_call = |to: usize| {
        let mut code = vec![0x0f, 0x85];
        code.extend((to as i32 - 6).to_le_bytes());
        code.extend([0xe8, 0xf5, 0xff, 0xff, 0xff]);
        code.resize(to, 0x90);
        code.push(0xc3);
        walk_text(&x86_text(code), &[], &[], &[]).extent
    };
    assert_eq!(after_a_call(0x20), closed(0x21));
    assert_eq!(
        after_a_call(0x2000),
        Extent::Open(OpenReason::FallsPastFiller)
    );

    // bl 0; zero words; ret: a literal may lie past the zeros
    let before_zeros = |words: usize| {
        let mut code = vec![0x9400_0000];
        code.resize(1 + words, 0);
        code.push(0xd65f_03c0);
        walk_text(&aarch64_binary(&code), &[], &[], &[]).extent
    };
    assert_eq!(before_zeros(4), closed(8));
    assert_eq!(
        before_zeros(0x800),
        Extent::Open(OpenReason::FallsIntoLiteralPool)
    );
}

/// Code cannot fall into data: a call just before a literal pool did not
/// return, whether or not the walk knows its target.
#[test]
fn a_call_before_a_literal_pool_is_open() {
    // ldr r0, [pc]; bl +0x100; .word (reads as `mov r0, #0`); bx lr
    let code = arm_words(&[0xe59f_0000, 0xeb00_003d, 0xe3a0_0000, 0xe12f_ff1e]);
    let walk = walk_arm(&code, false, &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::FallsIntoLiteralPool));
}

#[test]
fn a_call_before_a_zero_padded_literal_pool_is_open() {
    // ldr r0, [pc, #4]; bl +0x100; .short 0; .word 0x12345678; bx lr
    let code = [
        0x01, 0x48, 0x00, 0xf0, 0x7d, 0xf8, 0x00, 0x00, 0x78, 0x56, 0x34, 0x12, 0x70, 0x47,
    ];
    let walk = walk_arm(&code, true, &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::FallsIntoLiteralPool));
}

/// An instruction may begin with a zero byte: only one that is zero all
/// through is fill.
#[test]
fn a_trap_before_an_instruction_starting_with_zero_is_open() {
    // brk #0; mov w0, #0; ret
    let binary = aarch64_binary(&[0xd420_0000, 0x5280_0000, 0xd65f_03c0]);
    let walk = walk_text(&binary, &[], &[], &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::TrapMayResume));
}

/// x86 has no literal pools, so the address an instruction takes may be a
/// label the walk has not reached.
#[test]
fn a_trap_before_a_label_whose_address_is_taken_is_open() {
    // lea rax, [rip+1]; int3; label: ret
    let code: &[u8] = &[0x48, 0x8d, 0x05, 0x01, 0x00, 0x00, 0x00, 0xcc, 0xc3];
    let walk = walk_of(&[(0, code)], &[], &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::TrapMayResume));
}

#[test]
fn x86_bytes_an_instruction_points_at_do_not_bridge_a_gap() {
    // lea rax, [rip+5]; jne +7; ret; nop; nop; <4 bytes the lea names>; ret
    let walk = walk_of(
        &[
            (
                0,
                &[0x48, 0x8d, 0x05, 0x05, 0x00, 0x00, 0x00, 0x75, 0x07, 0xc3],
            ),
            (10, &[0x90, 0x90, 0x11, 0x11, 0x11, 0x11, 0xc3]),
        ],
        &[],
        &[],
    );
    assert_eq!(walk.extent, Extent::Open(OpenReason::CodePastGap));
}

#[test]
fn a_call_to_an_endless_function_ends_the_caller() {
    // call 16; three bytes of something else -- 16: jmp 16
    let binary = x86_binary(&[
        (0, &[0xe8, 0x0b, 0x00, 0x00, 0x00]),
        (5, &[0x11; 3]),
        (16, &[0xeb, 0xfe]),
    ]);
    let walks = compute_text(&binary, &[0, 16], &[]);
    assert_eq!(walks[&0].extent, closed(5));
    assert!(!walks[&0].may_return);
    assert!(!walks[&16].may_return);
}

#[test]
fn a_returning_callee_keeps_the_fall_through() {
    // call 16; ret -- 16: ret
    let binary = x86_binary(&[(0, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]), (16, &[0xc3])]);
    let walks = compute_text(&binary, &[0, 16], &[]);
    assert_eq!(walks[&0].extent, closed(6));
    assert!(walks[&0].may_return);
}

/// The caller of a caller is walked again too, across a tail call.
#[test]
fn not_returning_propagates_through_calls_and_tail_calls() {
    // call 16; ret -- 16: jmp 32 -- 32: jmp 32
    let binary = x86_binary(&[
        (0, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
        (16, &[0xeb, 0x0e]),
        (32, &[0xeb, 0xfe]),
    ]);
    let walks = compute_text(&binary, &[0, 16, 32], &[]);
    assert_eq!(walks[&0].extent, closed(5));
    assert!(walks.values().all(|walk| !walk.may_return), "{walks:?}");
}

/// What a start's extent depends on is found from it alone, through calls and
/// tail calls, and nothing else is walked.
#[test]
fn a_callee_read_on_demand_still_cuts_its_caller() {
    // call 16; ret -- 16: jmp 32 -- 32: jmp 32 -- 48: ret
    let binary = x86_binary(&[
        (0, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
        (16, &[0xeb, 0x0e]),
        (32, &[0xeb, 0xfe]),
        (48, &[0xc3]),
    ]);
    let walks = compute_starts(&binary, &[0], &[0, 16, 32, 48], &[]);
    assert_eq!(walks.keys().collect::<Vec<_>>(), [&0]);
    assert_eq!(walks[&0].extent, closed(5));
    assert!(!walks[&0].may_return);
}

/// The only return of 16 is past a call to 32, whose only return is past a call
/// back to 16. No path shows that either returns, and neither is proven not to.
#[test]
fn callees_that_wait_for_each_other_may_return() {
    // call 16; ret -- 16: call 32; ret -- 32: call 16; ret
    let binary = x86_binary(&[
        (0, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
        (16, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
        (32, &[0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3]),
    ]);
    let walks = compute_starts(&binary, &[0], &[0, 16, 32], &[]);
    assert_eq!(walks[&0].extent, closed(6));
    assert!(walks[&0].may_return);
}

/// A callee is read past the calls that return, however many it takes, and one
/// that does not return on one path may on another.
#[test]
fn a_callee_that_returns_past_its_calls_keeps_the_fall_through() {
    // call 16; ret -- 16: je 23; call 64 -- 23: call 48; call 48; ret
    // 48: ret -- 64: jmp 64
    let binary = x86_binary(&[
        (0, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
        (16, &[0x74, 0x05, 0xe8, 0x29, 0x00, 0x00, 0x00]),
        (23, &[0xe8, 0x14, 0x00, 0x00, 0x00]),
        (28, &[0xe8, 0x0f, 0x00, 0x00, 0x00, 0xc3]),
        (48, &[0xc3]),
        (64, &[0xeb, 0xfe]),
    ]);
    let walks = compute_starts(&binary, &[0], &[0, 16, 48, 64], &[]);
    assert_eq!(walks[&0].extent, closed(6));
}

/// An indirect jump may return wherever it goes, so the callee's dispatches are
/// not asked for.
#[test]
fn a_callee_that_leaves_through_an_indirect_jump_may_return() {
    // call 16; ret -- 16: jmp rax
    let binary = x86_binary(&[
        (0, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
        (16, &[0xff, 0xe0]),
    ]);
    let walks = compute_starts(&binary, &[0], &[0, 16], &[]);
    assert_eq!(walks[&0].extent, closed(6));
}

/// Each start asked for alone gets what it gets with all of them.
#[test]
fn an_extent_does_not_depend_on_the_other_starts_asked_for() {
    // 0: call 16; ret -- 16: call 32; ret -- 32: je 0; call 48; nops up to 48
    // 48: call 64; jmp 0 -- 64: jmp 80 -- 80: jmp 80 -- 96: call 80; call 0; ret
    // 112: call 32; int3
    let binary = x86_binary(&[
        (0, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
        (16, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
        (32, &[0x74, 0xde, 0xe8, 0x09, 0x00, 0x00, 0x00]),
        (39, &[0x90; 9]),
        (48, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xeb, 0xc9]),
        (64, &[0xeb, 0x0e]),
        (80, &[0xeb, 0xfe]),
        (96, &[0xe8, 0xeb, 0xff, 0xff, 0xff]),
        (101, &[0xe8, 0x96, 0xff, 0xff, 0xff, 0xc3]),
        (112, &[0xe8, 0xab, 0xff, 0xff, 0xff]),
    ]);
    let starts = [0, 16, 32, 48, 64, 80, 96, 112];
    let together = compute_text(&binary, &starts, &[]);
    // 48 stops at its call, and so does 96.
    assert_eq!(together[&48].extent, closed(53));
    assert_eq!(together[&96].extent, closed(101));
    for start in starts {
        let alone = compute_starts(&binary, &[start], &starts, &[]);
        assert_eq!(alone[&start], together[&start], "{start}");
    }
}

/// Open until the callee is known: the code past the padding is unlisted, so
/// the caller's end is at the call, not past it.
#[test]
fn a_call_that_does_not_return_before_padding_ends_at_the_call() {
    // call 32; nops up to 16; an unlisted `ret` -- 32: jmp 32
    let binary = x86_binary(&[
        (0, &[0xe8, 0x1b, 0x00, 0x00, 0x00]),
        (5, &[0x90; 11]),
        (16, &[0xc3]),
        (32, &[0xeb, 0xfe]),
    ]);
    let walks = compute_text(&binary, &[0, 32], &[]);
    assert_eq!(walks[&0].extent, closed(5));
    assert!(!walks[&0].may_return);
}

/// A call through an import slot is matched by the slot's name.
#[test]
fn a_call_to_an_import_that_does_not_return_ends_the_caller() {
    // call [rip+0xffa]; ret -- the slot is at 4096, in .data
    let mut binary = x86_binary_with_data(&[(0, &[0xff, 0x15, 0xfa, 0x0f, 0x00, 0x00, 0xc3])], &[]);
    binary
        .iat_symbols
        .insert(0x40_2000, "KERNEL32.dll!ExitProcess".to_string());
    let walks = compute_text(&binary, &[0], &[]);
    assert_eq!(walks[&0].extent, closed(6));
    assert!(!walks[&0].may_return);
}

/// No entry is listed for the thunk, so only what it jumps to says.
#[test]
fn a_call_to_a_thunk_of_an_import_that_does_not_return_ends_the_caller() {
    // call 16; ret -- 16: jmp [rip+0xfea], whose slot is at 4096, in .data
    let code: &[(usize, &[u8])] = &[
        (0, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
        (16, &[0xff, 0x25, 0xea, 0x0f, 0x00, 0x00]),
    ];
    let mut binary = x86_binary_with_data(code, &[]);
    binary
        .iat_symbols
        .insert(0x40_2000, "KERNEL32.dll!ExitProcess".to_string());
    let walks = compute_text(&binary, &[0], &[]);
    assert_eq!(walks[&0].extent, closed(5));
    assert!(!walks[&0].may_return);
}

/// A relocatable object has no import slots: the loader gives its external
/// symbol a stand-in address and lists it as an import there.
#[test]
fn a_call_to_an_external_of_a_relocatable_object_is_matched_by_name() {
    let binary = elf_object_calling_abort();
    let external = binary
        .functions
        .iter()
        .find(|function| function.name == "abort")
        .expect("abort");
    assert!(external.is_import);
    assert!(!binary.iat_symbols.contains_key(&external.address));
    let walks = compute_text(&binary, &[0], &[]);
    assert_eq!(walks[&0].extent, closed(5));
    assert!(!walks[&0].may_return);
}

/// What a data slot holds now says nothing about what a call through it
/// reaches later.
#[test]
fn a_call_through_a_data_slot_keeps_the_fall_through() {
    // call [rip+0xffa]; ret -- the slot is at 4096, in .data
    let code: &[(usize, &[u8])] = &[(0, &[0xff, 0x15, 0xfa, 0x0f, 0x00, 0x00, 0xc3])];

    // It holds the address of `abort`.
    let mut pointer = x86_binary_with_data(code, &0x40_1100_u64.to_le_bytes());
    pointer
        .global_symbols
        .insert(0x40_1100, "abort".to_string());
    // A relocation there names `abort`.
    let mut relocation = x86_binary_with_data(code, &[]);
    relocation
        .relocation_symbols
        .insert(0x40_2000, "abort".to_string());

    let extents = [pointer, relocation].map(|binary| compute_text(&binary, &[0], &[])[&0].extent);
    assert_eq!(extents, [closed(7); 2]);
}

/// A scan-inferred start may be where an `int3` resumes, so it must not end
/// the callee there and cut the caller short.
#[test]
fn only_a_firm_start_after_a_resumable_trap_ends_the_caller() {
    // call 16; ret -- 16: int3 -- 17: ret
    let binary = x86_binary(&[
        (0, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
        (16, &[0xcc, 0xc3]),
    ]);
    let walks = compute_text(&binary, &[0, 16], &[17]);
    assert_eq!(walks[&0].extent, closed(6));
    assert!(walks[&0].may_return);
    assert_eq!(walks[&16].extent, Extent::Open(OpenReason::TrapMayResume));

    let walks = compute_text(&binary, &[0, 16, 17], &[]);
    assert_eq!(walks[&0].extent, closed(5));
    assert!(!walks[&0].may_return);
}

/// A chain of calls ending in a loop: each round learns one more of them.
#[test]
fn extents_do_not_depend_on_the_thread_count() {
    const FUNCTIONS: u64 = 32;
    let last = 16 * (FUNCTIONS - 1);
    // call the next; ret
    let mut code: Vec<(usize, &[u8])> = (0..last)
        .step_by(16)
        .map(|at| (at as usize, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3][..]))
        .collect();
    code.push((last as usize, &[0xeb, 0xfe]));
    let binary = x86_binary(&code);
    let entries: Vec<u64> = (0..FUNCTIONS).map(|index| 16 * index).collect();
    let walks = |threads: usize| {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .expect("rayon pool");
        pool.install(|| compute_text(&binary, &entries, &[]))
    };
    let one = walks(1);
    assert_eq!(one.len(), entries.len());
    assert_eq!(one[&0].extent, closed(5));
    assert_eq!(walks(4), one);
}

/// An inferred start may be wrong, and then a jump past it stays in the
/// function: the extent is open, not cut there.
#[test]
fn a_jump_past_an_inferred_start_is_open() {
    for (branch, firm) in [
        // jne 16; ret -- and jmp 16
        (&[0x75, 0x0e, 0xc3][..], &[][..]),
        (&[0xeb, 0x0e], &[]),
        // jne 32; ret -- and jmp 32: past a firm start too, but second
        (&[0x75, 0x1e, 0xc3], &[16]),
        (&[0xeb, 0x1e], &[16]),
    ] {
        // 8: the inferred start -- 16: ret -- 32: ret
        let code = [(0, branch), (8, &[0xc3]), (16, &[0xc3]), (32, &[0xc3])];
        let walk = walk_of(&code, firm, &[8]);
        assert_eq!(
            walk.extent,
            Extent::Open(OpenReason::ReachesInferredStart),
            "{branch:x?}"
        );
    }
}

/// A jump that lands on a firm start, or passes one first, leaves the function
/// whatever an inferred start says.
#[test]
fn a_firm_start_still_makes_a_jump_a_tail_call() {
    for (firm, inferred) in [(&[32][..], &[8][..]), (&[8], &[16])] {
        // jmp 32 -- 32: ret
        let walk = walk_of(&[(0, &[0xeb, 0x1e]), (32, &[0xc3])], firm, inferred);
        assert_eq!(walk.extent, closed(2), "{firm:?} {inferred:?}");
        assert_eq!(walk.calls, [32]);
    }
}

/// The branch to 48 passes a firm start first, yet what it reaches lies past
/// the inferred start at 40: it is neither left out of the end nor a tail call.
#[test]
fn code_read_past_an_inferred_start_is_not_left_out() {
    // jne 48, and jmp 48
    for branch in [&[0x75, 0x2e, 0xc3][..], &[0xeb, 0x2e]] {
        // 0: the branch -- 32: jne 0; ret -- 40: ret -- 48: ret
        let binary = x86_binary(&[
            (0, branch),
            (32, &[0x75, 0xde, 0xc3]),
            (40, &[0xc3]),
            (48, &[0xc3]),
        ]);
        let walks = compute_text(&binary, &[16, 32], &[40]);
        assert_eq!(
            walks[&32].extent,
            Extent::Open(OpenReason::ReachesInferredStart),
            "{branch:x?}"
        );
    }
}

/// A pattern can match inside a literal pool.
#[test]
fn a_literal_pool_across_an_inferred_start_is_open() {
    // ldr r0, [pc, #0]; bx lr; .word 0x12345678, an inferred start on it
    let code = [0x00, 0x48, 0x70, 0x47, 0x78, 0x56, 0x34, 0x12];
    let walk = walk_text(&arm_binary(&code, true), &[], &[4], &[]);
    assert_eq!(walk.extent, Extent::Open(OpenReason::ReachesInferredStart));
}

/// The walk of the function at offset 0 of `binary`, its dispatches resolved.
fn compute_first(binary: &LoadedBinary) -> Walk {
    compute_text(binary, &[0], &[])[&0].clone()
}

fn compute_of(code: &[u8]) -> Walk {
    compute_first(&x86_binary(&[(0, code)]))
}

const UNRESOLVED: Extent = Extent::Open(OpenReason::UnresolvedDispatch);

#[test]
fn a_register_tail_jump_closes() {
    // jmp rax
    let walk = compute_of(&[0xff, 0xe0]);
    assert_eq!(walk.extent, closed(2));
    assert!(walk.may_return);
}

#[test]
fn a_virtual_tail_jump_closes() {
    // jmp [rax+0x10]
    assert_eq!(compute_of(&[0xff, 0x60, 0x10]).extent, closed(3));
}

/// Arithmetic in an address is not arithmetic on the target: the vtable is a
/// loaded pointer, not a loaded offset.
#[test]
fn a_tail_call_through_a_loaded_vtable_closes() {
    // mov rax, [rdi]; jmp [rax+0x10]
    let walk = compute_of(&[0x48, 0x8b, 0x07, 0xff, 0x60, 0x10]);
    assert_eq!(walk.extent, closed(6));
}

#[test]
fn an_unbounded_table_jump_is_open() {
    // jmp [rdi*8 + 0x402000]
    let walk = compute_of(&[0xff, 0x24, 0xfd, 0x00, 0x20, 0x40, 0x00]);
    assert_eq!(walk.extent, UNRESOLVED);
}

#[test]
fn an_unresolved_relative_table_is_open() {
    // movsxd rax, [rdx+rdi*4]; add rax, rdx; jmp rax
    let walk = compute_of(&[0x48, 0x63, 0x04, 0xba, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
    assert_eq!(walk.extent, UNRESOLVED);
}

/// The base of a table of displacements must be a constant on every path. One
/// path on which it is loaded, or left by a call, or the caller's, is enough to
/// say so without lifting the function, and lifting it must agree.
#[test]
fn a_table_whose_base_no_path_fixes_is_not_resolved() {
    let ret: (usize, &[u8]) = (0x40, &[0xc3]);
    let unreadable = |code: &[u8]| {
        let binary = x86_binary(&[(0, code), ret]);
        with_context(&binary, &[0, 0x40], &[], |cx, text| {
            let walk = walk_extent(cx, text, &BTreeSet::new(), None);
            let [jump] = walk.awaited_jumps[..] else {
                panic!("one jump awaited: {walk:?}");
            };
            let unreadable = has_unreadable_dispatch(cx, text, &walk, 0x40);
            if unreadable {
                let registers = fission_cspec::register_namer_for_binary(cx.binary);
                let known =
                    resolve_function_dispatches(cx.binary, cx.frontend, &registers, text, 0x40)
                        .expect("the function lifts");
                assert!(!known.targets.contains_key(&jump) && !known.is_tail_call(jump));
            }
            unreadable
        })
    };
    // movsxd rcx, [rax+rdi*4]; add rax, rcx; jmp rax
    let dispatch = [0x48, 0x63, 0x0c, 0xb8, 0x48, 0x01, 0xc8, 0xff, 0xe0];
    // test edi, edi; je over the dispatch, to a ret
    let guarded = [&[0x85, 0xff, 0x74, 0x09], &dispatch[..], &[0xc3]].concat();
    let after = |setup: &[u8], rest: &[u8]| unreadable(&[setup, rest].concat());
    let load: &[u8] = &[0x48, 0x8b, 0x45, 0xf8]; // mov rax, [rbp-8]
    let call: &[u8] = &[0xe8, 0x3b, 0x00, 0x00, 0x00]; // call 0x40
    let constant: &[u8] = &[0x48, 0x8d, 0x05, 0x00, 0x10, 0x00, 0x00]; // lea rax, [rip+0x1000]
    let add: &[u8] = &[0x48, 0x83, 0xc0, 0x10]; // add rax, 0x10

    assert!(unreadable(&dispatch), "the caller's");
    assert!(after(load, &dispatch) && after(load, &guarded), "loaded");
    assert!(after(call, &guarded), "left by a call");
    assert!(after(&[call, add].concat(), &guarded), "and moved");

    assert!(!after(constant, &dispatch) && !after(constant, &guarded));
    // The resolver reads the dispatch's own block past a call.
    assert!(!after(call, &dispatch));
    // mov rax, [rdi*8 + 0x402000]; jmp rax: no base to be unknown.
    assert!(!unreadable(&[
        0x48, 0x8b, 0x04, 0xfd, 0x00, 0x20, 0x40, 0x00, 0xff, 0xe0
    ]));
    // jmp rax: a tail call.
    assert!(!unreadable(&[0xff, 0xe0]));
}

#[test]
fn a_target_loaded_from_two_registers_is_open() {
    // mov rax, [rdx+rdi]; jmp rax
    let walk = compute_of(&[0x48, 0x8b, 0x04, 0x3a, 0xff, 0xe0]);
    assert_eq!(walk.extent, UNRESOLVED);
}

/// A target stored and loaded again is not followed back to its table: that it
/// comes from the frame is what says it may be a label.
#[test]
fn a_spilled_computed_goto_is_open() {
    // mov rbp, rsp; mov rax, [rdi*8 + 0x402000]; mov [rbp-8], rax;
    // mov rax, [rbp-8]; jmp rax; then the two labels, ret and ret
    let walk = compute_of(&[
        0x48, 0x89, 0xe5, 0x48, 0x8b, 0x04, 0xfd, 0x00, 0x20, 0x40, 0x00, 0x48, 0x89, 0x45, 0xf8,
        0x48, 0x8b, 0x45, 0xf8, 0xff, 0xe0, 0xc3, 0xc3,
    ]);
    assert_eq!(walk.extent, UNRESOLVED);
}

/// A target that neither a table nor the stack explains makes a tail call only
/// where nothing can follow the jump: it may be a label kept elsewhere.
#[test]
fn a_tail_call_before_unexplained_code_is_open() {
    // jmp rax; ret
    let walk = compute_of(&[0xff, 0xe0, 0xc3]);
    assert_eq!(walk.extent, UNRESOLVED);
}

/// A target loaded from the stack may be a label the function put there, so
/// aligned code behind the jump does not make it a tail call.
#[test]
fn a_target_loaded_from_the_stack_is_open() {
    let extents = [
        // jmp [rsp + 8]
        &[0xff, 0x64, 0x24, 0x08][..],
        // mov rax, [rsp + 8]; jmp rax
        &[0x48, 0x8b, 0x44, 0x24, 0x08, 0xff, 0xe0],
        // mov rax, [rbp - 8]; test esi, esi; je 9; nop -- 9: jmp rax
        &[
            0x48, 0x8b, 0x45, 0xf8, 0x85, 0xf6, 0x74, 0x01, 0x90, 0xff, 0xe0,
        ],
    ]
    .map(|jump| compute_first(&x86_binary(&[(0, jump), (16, &[0xc3])])).extent);
    assert_eq!(extents, [UNRESOLVED, UNRESOLVED, UNRESOLVED]);
}

/// Only the target's own slot counts: a pointer reloaded from the stack and
/// then read through is a virtual call's object.
#[test]
fn a_virtual_tail_call_on_a_reloaded_object_closes() {
    // mov rax, [rsp + 8]; jmp [rax + 0x10]
    let walk = compute_of(&[0x48, 0x8b, 0x44, 0x24, 0x08, 0xff, 0x60, 0x10]);
    assert_eq!(walk.extent, closed(8));
}

/// A later write of some of the register's bytes leaves the rest loaded.
#[test]
fn a_partly_overwritten_table_entry_is_open() {
    // mov rax, [rdi*8 + 0x402000]; mov al, cl; jmp rax
    let walk = compute_of(&[
        0x48, 0x8b, 0x04, 0xfd, 0x00, 0x20, 0x40, 0x00, 0x88, 0xc8, 0xff, 0xe0,
    ]);
    assert_eq!(walk.extent, UNRESOLVED);
}

/// A lift that stops at its budget has not seen all that leads to the jumps it
/// did reach.
#[test]
fn a_lift_cut_short_explains_no_tail_call() {
    // test esi, esi; je 6; jmp rax -- 6: call 0x4200; nops -- 0x4200: jmp 0x4200
    let mut bytes = vec![0x90; 0x5000];
    bytes[..11].copy_from_slice(&[
        0x85, 0xf6, 0x74, 0x02, 0xff, 0xe0, 0xe8, 0xf5, 0x41, 0x00, 0x00,
    ]);
    bytes[0x4200..0x4202].copy_from_slice(&[0xeb, 0xfe]);
    let binary = LoadedBinaryBuilder::new("long.bin".to_string(), DataBuffer::Heap(bytes))
        .format("PE")
        .image_base(0x400000)
        .entry_point(0x401000)
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_section(section(0x401000, 0x5000))
        .build()
        .expect("synthetic binary");
    let walks = compute_text(&binary, &[0, 0x4200], &[]);
    assert_eq!(walks[&0].extent, UNRESOLVED);
}

/// The load is a block or two before the jump that uses it.
#[test]
fn an_indexed_load_before_the_jump_block_is_open() {
    // mov rax, [rdi*8 + 0x402000]; test esi, esi; je +1; nop; jmp rax
    let walk = compute_of(&[
        0x48, 0x8b, 0x04, 0xfd, 0x00, 0x20, 0x40, 0x00, 0x85, 0xf6, 0x74, 0x01, 0x90, 0xff, 0xe0,
    ]);
    assert_eq!(walk.extent, UNRESOLVED);
}

/// The add is in the jump's block and the load before it: the loaded value is
/// still an offset.
#[test]
fn an_offset_loaded_before_the_jump_block_is_open() {
    // movsxd rax, [rdx]; test esi, esi; je +1; nop; add rax, rdx; jmp rax
    let walk = compute_of(&[
        0x48, 0x63, 0x02, 0x85, 0xf6, 0x74, 0x01, 0x90, 0x48, 0x01, 0xd0, 0xff, 0xe0,
    ]);
    assert_eq!(walk.extent, UNRESOLVED);
}

#[test]
fn a_pointer_loaded_before_the_jump_block_closes() {
    // mov rax, [rdi]; test esi, esi; je +1; nop; jmp rax
    let walk = compute_of(&[0x48, 0x8b, 0x07, 0x85, 0xf6, 0x74, 0x01, 0x90, 0xff, 0xe0]);
    assert_eq!(walk.extent, closed(10));
}

/// Further back than the search goes, what a register holds is unknown. One
/// that nothing writes is still a parameter.
#[test]
fn a_definition_past_the_search_depth_is_open() {
    // test esi, esi; je +1; nop -- forty times over
    let blocks = [0x85, 0xf6, 0x74, 0x01, 0x90].repeat(40);
    let jump: &[u8] = &[0xff, 0xe0];
    // mov rax, [rdi]
    let loaded = [&[0x48, 0x8b, 0x07][..], &blocks, jump].concat();
    assert_eq!(compute_of(&loaded).extent, UNRESOLVED);
    let parameter = [&blocks[..], jump].concat();
    assert_eq!(compute_of(&parameter).extent, closed(202));
}

/// `cmp edi, 3; ja 18; mov edi, edi; jmp [rdi*8 + 0x402000]`, then the four
/// cases of [`CASES`] and the default, each a `ret`.
const SWITCH: &[u8] = &[
    0x83, 0xff, 0x03, 0x77, 0x0d, 0x89, 0xff, 0xff, 0x24, 0xfd, 0x00, 0x20, 0x40, 0x00, 0xc3, 0xc3,
    0xc3, 0xc3, 0xc3,
];
const CASES: [u64; 4] = [14, 15, 16, 17];

#[test]
fn a_bounded_switch_closes_over_its_cases() {
    let walk = compute_first(&x86_binary_with_table(&[(0, SWITCH)], &CASES));
    assert_eq!(walk.extent, closed(19));
    assert_eq!(walk.blocks, [(0, 19)]);
    assert!(walk.may_return);
}

/// The reader stops at the first entry outside the function and keeps those
/// before it, so the cases after it are code nothing here reaches.
#[test]
fn a_table_cut_short_does_not_close_the_switch() {
    // [`SWITCH`] with the default ahead of the cases, and a third entry that
    // leads out of the section.
    let mut code = SWITCH.to_vec();
    code[4] = 0x09;
    let binary = x86_binary_with_table(&[(0, &code)], &[15, 16, 0x1800, 18]);
    let cut_short = Extent::Open(OpenReason::CodePastGap);
    assert_eq!(compute_first(&binary).extent, cut_short);
    // A sweep would take a dropped case for a function of its own.
    assert_eq!(compute_text(&binary, &[0], &[17])[&0].extent, cut_short);
}

/// The reader may have dropped the one case that returns, so a function that
/// followed a table is never taken to return nowhere.
#[test]
fn a_followed_switch_may_return() {
    // [`SWITCH`] with a `ud2` for the default and for every case, and at 32 a
    // caller: call 0; ret
    let mut code = SWITCH[..14].to_vec();
    code[4] = 0x09;
    code.extend([0x0f, 0x0b].repeat(5));
    let caller = [0xe8, 0xdb, 0xff, 0xff, 0xff, 0xc3];
    let binary = x86_binary_with_table(&[(0, &code), (32, &caller)], &[16, 18, 20, 22]);
    let walks = compute_text(&binary, &[0, 32], &[]);
    assert_eq!(walks[&0].extent, closed(24));
    assert!(walks[&0].may_return);
    assert_eq!(walks[&32].extent, closed(38));
}

#[test]
fn a_switch_before_a_firm_start_closes() {
    let binary = x86_binary_with_table(&[(0, SWITCH), (32, &[0xc3])], &CASES);
    let walks = compute_text(&binary, &[0, 32], &[]);
    assert_eq!(walks[&0].extent, closed(19));
}

/// A table's targets are jumped to like any other, so an inferred start among
/// them bounds nothing.
#[test]
fn a_case_at_an_inferred_start_is_open() {
    let binary = x86_binary_with_table(&[(0, SWITCH)], &CASES);
    let walks = compute_text(&binary, &[0], &[16]);
    assert_eq!(
        walks[&0].extent,
        Extent::Open(OpenReason::ReachesInferredStart)
    );
}

/// The switch is walked again once its case's callee turns out not to return,
/// with the dispatches resolved the first time.
#[test]
fn a_switch_walked_again_keeps_its_cases() {
    // cmp edi, 1; ja 14; mov edi, edi; jmp [rdi*8 + 0x402000] -- 14: ret
    // 15: call 32 -- 20: ret -- 32: jmp 32
    let code: &[(usize, &[u8])] = &[
        (
            0,
            &[
                0x83, 0xff, 0x01, 0x77, 0x09, 0x89, 0xff, 0xff, 0x24, 0xfd, 0x00, 0x20, 0x40, 0x00,
                0xc3,
            ],
        ),
        (15, &[0xe8, 0x0c, 0x00, 0x00, 0x00, 0xc3]),
        (32, &[0xeb, 0xfe]),
    ];
    let binary = x86_binary_with_table(code, &[15, 20]);
    let walks = compute_text(&binary, &[0, 32], &[]);
    assert_eq!(walks[&0].extent, closed(21));
    assert_eq!(walks[&0].calls, [32]);
    assert!(!walks[&32].may_return);
}

/// The lift starts at the entry, so it says nothing of a jump in code before
/// it: that one is not taken for a tail call.
#[test]
fn an_indirect_jump_the_lift_never_reached_is_open() {
    // 0: jmp [rdi*8 + 0x402000] -- 16: jne 0; ret
    let binary = x86_binary(&[
        (0, &[0xff, 0x24, 0xfd, 0x00, 0x20, 0x40, 0x00]),
        (16, &[0x75, 0xee, 0xc3]),
    ]);
    let walks = compute_text(&binary, &[16], &[]);
    assert_eq!(walks[&16].extent, UNRESOLVED);
}

#[test]
fn a_tail_call_through_a_vtable_closes_on_aarch64() {
    // ldr x1, [x0]; ldr x2, [x1, #16]; br x2
    let walk = compute_first(&aarch64_binary(&[0xf940_0001, 0xf940_0822, 0xd61f_0040]));
    assert_eq!(walk.extent, closed(12));
}

#[test]
fn a_target_loaded_from_the_stack_is_open_on_aarch64() {
    // ldr x16, [sp, #8]; br x16 -- 8, a firm start: ret
    let binary = aarch64_binary(&[0xf940_07f0, 0xd61f_0200, 0xd65f_03c0]);
    assert_eq!(compute_text(&binary, &[0, 8], &[])[&0].extent, UNRESOLVED);
}

#[test]
fn an_unbounded_table_jump_is_open_on_aarch64() {
    // ldr x1, [x2, x0, lsl #3]; br x1
    let walk = compute_first(&aarch64_binary(&[0xf860_7841, 0xd61f_0020]));
    assert_eq!(walk.extent, UNRESOLVED);
}

#[test]
fn a_target_loaded_from_two_registers_is_open_on_powerpc() {
    // lwzx r9, r3, r4; mtctr r9; bctr
    let walk = compute_first(&powerpc_binary(&[0x7d23_202e, 0x7d29_03a6, 0x4e80_0420]));
    assert_eq!(walk.extent, UNRESOLVED);
}

/// Thumb's frame register is not one the namer lists for ARM; its definition
/// leads to the stack pointer all the same.
#[test]
fn a_target_loaded_through_a_thumb_frame_register_is_open() {
    // add r7, sp, #0; ldr r3, [r7, #4]; mov pc, r3 -- 6, a firm start: bx lr
    let code = [0x00, 0xaf, 0x7b, 0x68, 0x9f, 0x46, 0x70, 0x47];
    let walks = compute_text(&arm_binary(&code, true), &[0, 6], &[]);
    assert_eq!(walks[&0].extent, UNRESOLVED);
}

#[test]
fn a_tail_call_through_a_vtable_closes_on_arm() {
    // ldr r3, [r0]; ldr r3, [r3, #8]; bx r3
    let code = arm_words(&[0xe590_3000, 0xe593_3008, 0xe12f_ff13]);
    let walk = compute_first(&arm_binary(&code, false));
    assert_eq!(walk.extent, closed(12));
}

/// What the code near the dispatches of the function at `.text`'s start says
/// their targets are, and what lifting the whole function does.
pub(super) fn read_near_and_whole(
    binary: &LoadedBinary,
) -> (Option<BTreeMap<u64, Vec<u64>>>, BTreeMap<u64, Vec<u64>>) {
    with_context(binary, &[0], &[], |cx, text| {
        let nothing = BTreeSet::new();
        let walk = walk_extent(cx, text, &nothing, None);
        assert!(!walk.awaited_jumps.is_empty(), "{walk:?}");
        let near = nearby_dispatches(cx, text, &nothing, usize::MAX);
        let registers = fission_cspec::register_namer_for_binary(cx.binary);
        let whole =
            resolve_function_dispatches(cx.binary, cx.frontend, &registers, text, usize::MAX)
                .expect("the function lifts");
        if let Some((known, followed)) = &near {
            assert_eq!(*followed, walk_extent(cx, text, &nothing, Some(known)));
        }
        (near.map(|(known, _)| known.targets), whole.targets)
    })
}

/// The second dispatch is in a case of the first, so it is met only once the
/// first is read.
#[test]
fn tables_named_in_their_own_blocks_are_read_without_the_function() {
    // jmp [rdi*8 + 0x402000]; cases: jmp [rsi*8 + 0x402020], ret, ret
    let code = [
        0xff, 0x24, 0xfd, 0x00, 0x20, 0x40, 0x00, 0xff, 0x24, 0xf5, 0x20, 0x20, 0x40, 0x00, 0xc3,
        0xc3,
    ];
    let mut tables = [0u64; 6];
    (tables[0], tables[1]) = (0x40_1007, 0x40_100e);
    (tables[4], tables[5]) = (0x40_100e, 0x40_100f);
    let tables: Vec<u8> = tables.iter().flat_map(|case| case.to_le_bytes()).collect();
    let binary = x86_binary_with_section(&[(0, &code)], ".rodata", &tables, false);
    let (near, whole) = read_near_and_whole(&binary);
    assert_eq!(whole.len(), 2);
    assert_eq!(near, Some(whole));
}

/// A table read past its end leads into the middle of an instruction. That
/// changes nothing for a dispatch whose own block names its table.
#[test]
fn a_table_that_leads_into_an_instruction_is_read_as_far_as_the_resolver_reads_it() {
    // jmp [rdi*8 + 0x402000]; mov eax, 1; ret; ret
    let code = [
        0xff, 0x24, 0xfd, 0x00, 0x20, 0x40, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3,
    ];
    let read = |cases| read_near_and_whole(&x86_binary_with_table(&[(0, &code)], cases));
    let (near, whole) = read(&[7, 13, 0x1800]);
    assert_eq!(near, Some(whole));
    // 9 is `add [rax], al`, inside the `mov`.
    let (near, whole) = read(&[7, 13, 9, 0x1800]);
    assert_eq!(whole.len(), 1);
    assert_eq!(near, Some(whole));
}

/// `lea rdx, [rip+table]` before a branch into the dispatch: its own block does
/// not name the table, and another way in might bring another.
#[test]
fn a_table_named_further_back_takes_the_whole_function() {
    // lea rdx, [rip+0xff9]; L: test esi, esi; je D; dec esi; jmp L;
    // D: jmp [rdx+rdi*8]; ret; ret
    let code = [
        0x48, 0x8d, 0x15, 0xf9, 0x0f, 0x00, 0x00, 0x85, 0xf6, 0x74, 0x04, 0xff, 0xce, 0xeb, 0xf8,
        0xff, 0x24, 0xfa, 0xc3, 0xc3,
    ];
    let (near, whole) = read_near_and_whole(&x86_binary_with_table(&[(0, &code)], &[18, 19]));
    assert_eq!(whole.len(), 1);
    assert_eq!(near, None);
}

/// A byte table is read against the bound the block before the dispatch puts on
/// its index, as long as that block is the only way in.
#[test]
fn a_narrow_table_is_read_with_the_block_that_bounds_it() {
    const RET: u32 = 0xd65f_03c0;
    let read = |words: &[u32]| {
        let binary = aarch64_binary_with_data(words, &[0, 1, 2, 3]);
        read_near_and_whole(&binary)
    };
    let mut words = [
        0x7100_0c1f, // cmp w0, #3
        0x5400_0148, // b.hi 0x2c
        0x1000_00a9, // adr x9, 0x1c
        0x1000_7fa8, // adr x8, 0x1000 past the text start
        0x3860_490a, // ldrb w10, [x8, w0, uxtw]
        0x8b0a_0929, // add x9, x9, x10, lsl #2
        0xd61f_0120, // br x9
        RET,
        RET,
        RET,
        RET,
        RET,
    ];
    let (near, whole) = read(&words);
    assert_eq!(whole[&0x1018], [0x101c, 0x1020, 0x1024, 0x1028]);
    assert_eq!(near, Some(whole));

    // b 0x8: the first case comes back past the bound.
    words[7] = 0x17ff_fffb;
    let (near, whole) = read(&words);
    assert!(whole.is_empty());
    assert_eq!(near, None);

    // The dispatch is where the bound's branch goes, not what follows it.
    let mut apart = [
        0x7100_0c1f, // cmp w0, #3
        0x5400_0069, // b.ls 0x10
        RET,
        RET,
        0x1000_00a9, // adr x9, 0x24
        0x1000_7f68, // adr x8, 0x1000 past the text start
        0x3860_490a, // ldrb w10, [x8, w0, uxtw]
        0x8b0a_0929, // add x9, x9, x10, lsl #2
        0xd61f_0120, // br x9
        RET,
        RET,
        RET,
        RET,
    ];
    let (near, whole) = read(&apart);
    assert_eq!(whole[&0x1020], [0x1024, 0x1028, 0x102c, 0x1030]);
    assert_eq!(near, Some(whole));
    // b.hi 0x10: what goes there is what the bound keeps out.
    apart[1] = 0x5400_0068;
    let (near, whole) = read(&apart);
    assert!(whole.is_empty());
    assert_eq!(near, None);
}

/// A table jump a condition skips goes on to the default case too.
#[test]
fn a_predicated_table_jump_falls_through() {
    // cmp r0, #1; ldrls pc, [pc, r0, lsl #2]; bx lr; bx lr; bx lr
    let code = arm_words(&[
        0xe350_0001,
        0x979f_f100,
        0xe12f_ff1e,
        0xe12f_ff1e,
        0xe12f_ff1e,
    ]);
    let walk = with_context(&arm_binary(&code, false), &[], &[], |context, text| {
        let mut dispatches = FunctionDispatches::default();
        dispatches
            .targets
            .insert(text + 4, vec![text + 12, text + 16]);
        let walk = walk_extent(context, text, &BTreeSet::new(), Some(&dispatches));
        rebased(walk, text)
    });
    assert_eq!(walk.extent, closed(20));
}

/// One row for each condition a published size has to meet.
#[test]
fn publish_writes_only_proven_sizes() {
    let function = |address, size| FunctionInfo {
        address,
        size,
        ..Default::default()
    };
    let functions = vec![
        function(0x100, 0),
        function(0x200, 0), // open
        function(0x300, 3), // stated
        FunctionInfo {
            origin: Some(FunctionInfo::SCAN_INFERRED_ORIGIN.to_string()),
            ..function(0x400, 0)
        },
        FunctionInfo {
            is_import: true,
            ..function(0x500, 0)
        },
        function(0x600, 0x20), // stated, and covers the next two
        function(0x608, 0),
        function(0x620, 0), // starts where that extent ends
        function(0x700, 8), // one start, stated in this row
        function(0x700, 0), // and not in this one
    ];
    let walk = |extent| Walk {
        blocks: Vec::new(),
        calls: Vec::new(),
        may_return: true,
        awaited_jumps: Vec::new(),
        extent,
    };
    let walks: BTreeMap<u64, Walk> = functions
        .iter()
        .map(|function| {
            let extent = if function.address == 0x200 {
                Extent::Open(OpenReason::DecodeFailure)
            } else {
                closed(function.address + 0x10)
            };
            (function.address, walk(extent))
        })
        .collect();
    let sizes = |functions: &[FunctionInfo]| -> Vec<u64> {
        functions.iter().map(|function| function.size).collect()
    };

    let mut unverified = functions.clone();
    assert_eq!(publish_extents(&mut unverified, &walks, false), (8, 1));
    assert_eq!(sizes(&unverified), sizes(&functions));

    let mut published = functions;
    assert_eq!(publish_extents(&mut published, &walks, true), (8, 1));
    assert_eq!(sizes(&published), [0x10, 0, 3, 0, 0, 0x20, 0, 0x10, 8, 0]);
}

#[test]
fn only_measured_isas_publish() {
    let publishes = |language: &str| {
        let binary =
            LoadedBinaryBuilder::new("unit.bin".to_string(), DataBuffer::Heap(vec![0; 16]))
                .format("ELF")
                .arch_spec(language)
                .build()
                .expect("synthetic binary");
        publishes_sizes(&binary)
    };
    for language in [
        "x86:LE:32:default",
        "x86:LE:64:default",
        "AARCH64:LE:64:v8A",
        "ARM:LE:32:v8",
    ] {
        assert!(publishes(language), "{language}");
    }
    for language in [
        "MIPS:BE:32:default",
        "sparc:BE:32:default",
        "x86:LE:16:Real Mode",
    ] {
        assert!(!publishes(language), "{language}");
    }
}

/// `call 16; ret` -- 16: `xor eax, eax; xor ecx, ecx; ret`. Discovery keeps a
/// call target only when it has three instructions.
fn x86_caller_and_callee() -> LoadedBinary {
    x86_binary(&[
        (0, &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]),
        (16, &[0x31, 0xc0, 0x31, 0xc9, 0xc3]),
    ])
}

#[test]
fn discovery_gives_a_called_function_its_size() {
    let _guard = sleigh_runtime_discovery_lock();
    let mut binary = x86_caller_and_callee();
    let report = discover_functions_with_runtime(&mut binary);

    let callee = binary
        .function_at_exact(0x40_1010)
        .expect("called function");
    assert_eq!(callee.size, 5);
    assert!(report.extent_closed_count > 0, "{report:?}");
}

/// Its end is known, and nothing that takes a size calls it.
#[test]
fn a_function_whose_size_is_stated_is_not_walked() {
    let _guard = sleigh_runtime_discovery_lock();
    let walked = |caller_size: u64| {
        let mut binary = x86_caller_and_callee();
        binary.functions.push(FunctionInfo {
            name: "caller".to_string(),
            address: 0x40_1000,
            size: caller_size,
            ..Default::default()
        });
        binary.rebuild_function_indices();
        let report = discover_functions_with_runtime(&mut binary);
        report.extent_closed_count + report.extent_open_count
    };
    assert_eq!(walked(0), walked(6) + 1);
}

#[test]
fn published_sizes_cover_no_other_start() {
    let _guard = sleigh_runtime_discovery_lock();
    let mut binary = x86_caller_and_callee();
    discover_functions_with_runtime(&mut binary);

    assert!(binary.functions.iter().any(|function| function.size > 0));
    for function in &binary.functions {
        let inside = binary.functions.iter().find(|other| {
            other.address > function.address && other.address < function.address + function.size
        });
        assert!(inside.is_none(), "{inside:?} inside {function:?}");
    }
}

/// Nothing says whether an address of an interworking image is ARM or Thumb,
/// and the decompiler may still read it as Thumb: an ARM reading's end would
/// cut that short.
#[test]
fn an_arm_start_of_unsettled_mode_gets_no_size() {
    const TEXT: u64 = 0x1_0000;
    // bl 16; bx lr; nop; nop -- 16: mov r0, #0; mov r1, #0; bx lr
    let code = arm_words(&[
        0xeb00_0002,
        0xe12f_ff1e,
        0xe1a0_0000,
        0xe1a0_0000,
        0xe3a0_0000,
        0xe3a0_1000,
        0xe12f_ff1e,
    ]);
    let callee_size = |thumb_elsewhere: bool| {
        let mut binary = arm_binary(&code, false);
        if thumb_elsewhere {
            binary.mark_low_bit_mode_start(TEXT + 0x100);
        }
        discover_functions_with_runtime(&mut binary);
        binary
            .function_at_exact(TEXT + 16)
            .expect("called function")
            .size
    };
    let _guard = sleigh_runtime_discovery_lock();
    assert_eq!(callee_size(false), 12);
    assert_eq!(callee_size(true), 0);
}

/// The loader's row for a Thumb entry point keeps the mode bit, and no
/// instruction starts at that address.
#[test]
fn an_address_carrying_the_mode_bit_gets_no_size() {
    const TEXT: u64 = 0x1_0000;
    let _guard = sleigh_runtime_discovery_lock();
    // From offset 1 these bytes read as `bx lr`.
    let mut binary = arm_binary(&[0x00, 0x70, 0x47, 0x00], true);
    binary.functions.push(FunctionInfo {
        name: "_start".to_string(),
        address: TEXT | 1,
        ..Default::default()
    });
    binary.rebuild_function_indices();
    discover_functions_with_runtime(&mut binary);

    let entry = binary.function_at_exact(TEXT | 1).expect("entry row");
    assert_eq!(entry.size, 0);
}

/// An ARM image holding a Thumb `bx lr` at its entry and `function` 0x100
/// bytes on.
fn arm_image_with(function: &[u8], thumb_entry: bool) -> LoadedBinary {
    let mut code = vec![0; 0x100];
    code[..2].copy_from_slice(&[0x70, 0x47]);
    code.extend_from_slice(function);
    arm_binary(&code, thumb_entry)
}

/// The size discovery gives the function [`arm_image_with`] placed, listed
/// without one.
fn size_after_discovery(mut binary: LoadedBinary) -> u64 {
    const FUNCTION: u64 = 0x1_0100;
    binary.functions.push(FunctionInfo {
        name: "placed".to_string(),
        address: FUNCTION,
        ..Default::default()
    });
    binary.rebuild_function_indices();
    discover_functions_with_runtime(&mut binary);
    binary
        .function_at_exact(FUNCTION)
        .expect("placed function")
        .size
}

/// An unmarked address of a Thumb-entry image is Thumb only by default. Read
/// that way, these ARM instructions (`moveq r0, r0; ldr r0, [r1, r2]; bx lr`)
/// end after 8 bytes, on a `b` back into the image.
#[test]
fn an_unmarked_arm_function_in_a_thumb_image_gets_no_size() {
    let code = arm_words(&[0x01a0_0000, 0xe791_0002, 0xe12f_ff1e]);
    let _guard = sleigh_runtime_discovery_lock();
    assert_eq!(size_after_discovery(arm_image_with(&code, false)), 12);
    assert_eq!(size_after_discovery(arm_image_with(&code, true)), 0);
}

#[test]
fn a_marked_thumb_function_gets_its_size() {
    // movs r0, #0; movs r1, #0; bx lr
    let code = [0x00, 0x20, 0x00, 0x21, 0x70, 0x47];
    let mut binary = arm_image_with(&code, true);
    binary.mark_low_bit_mode_start(0x1_0100);
    let _guard = sleigh_runtime_discovery_lock();
    assert_eq!(size_after_discovery(binary), 6);
}
