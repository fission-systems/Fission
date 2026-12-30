//! The executable sections read two ways: as the flow projection the
//! control-flow facts take, and as the full index.

use super::code::{SWEEP_OFFERED, SWEEPS};
use super::*;
use crate::analysis::control_flow_facts::{control_flow_facts_for, reference_index};
use fission_loader::loader::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo,
};

const TEXT: u64 = 0x401000;
const RODATA: u64 = 0x402000;
const DATA: u64 = 0x403000;

/// `mov esi, RODATA`: a data reference by immediate.
const LOAD: u64 = TEXT;
/// `call CALLEE`.
const CALL: u64 = TEXT + 0x05;
/// `je CALL_BEHIND`.
const BRANCH: u64 = TEXT + 0x0a;
/// `jmp BEHIND`.
const JUMP: u64 = TEXT + 0x0c;
/// `call +0`, with the function `behind` laid out right after it.
const CALL_BEHIND: u64 = TEXT + 0x0e;
const BEHIND: u64 = TEXT + 0x13;
/// `call +0; pop rax`: the get-PC idiom, no function after it.
const GET_PC: u64 = TEXT + 0x14;
const AFTER_GET_PC: u64 = TEXT + 0x19;
/// `lea rax, [rip + ..]` of `RODATA + 8`: a data reference by displacement.
const LEA: u64 = TEXT + 0x1b;
const CALLEE: u64 = TEXT + 0x30;

/// The bytes of an ELF64 header before the sections: enough for the reference
/// scan to apply to the image.
const HEADER: usize = 0x40;

/// An x86-64 image with everything the index reads off an instruction and the
/// flow projection does not, a byte nothing decodes from, and a pointer slot
/// in a data section.
pub(in crate::analysis) fn mixed_code_fixture(hash: &str) -> LoadedBinary {
    let mut image = vec![0x90u8; 0x40];
    let code: [(u64, &[u8]); 12] = [
        (LOAD, &[0xbe, 0x00, 0x20, 0x40, 0x00]),
        (CALL, &[0xe8, 0x26, 0x00, 0x00, 0x00]),
        (BRANCH, &[0x74, 0x02]),
        (JUMP, &[0xeb, 0x05]),
        (CALL_BEHIND, &[0xe8, 0x00, 0x00, 0x00, 0x00]),
        (BEHIND, &[0xc3]),
        (GET_PC, &[0xe8, 0x00, 0x00, 0x00, 0x00]),
        (AFTER_GET_PC, &[0x58]),
        // Not an instruction in 64-bit mode.
        (TEXT + 0x1a, &[0x06]),
        (LEA, &[0x48, 0x8d, 0x05, 0xe6, 0x0f, 0x00, 0x00]),
        (TEXT + 0x22, &[0xc3]),
        (CALLEE, &[0xc3]),
    ];
    for (address, bytes) in code {
        let at = usize::try_from(address - TEXT).expect("offset");
        image[at..at + bytes.len()].copy_from_slice(bytes);
    }
    // .rodata: sixteen bytes that are no pointer.
    image.extend_from_slice(b"hello\0\0\0");
    image.extend_from_slice(&[0u8; 8]);
    // .data: a pointer to `callee`, then a null one.
    image.extend_from_slice(&CALLEE.to_le_bytes());
    image.extend_from_slice(&[0u8; 8]);
    let mut header = [0u8; HEADER];
    header[..6].copy_from_slice(b"\x7fELF\x02\x01");
    header[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    header[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    header[60..62].copy_from_slice(&1u16.to_le_bytes()); // e_shnum
    image.splice(0..0, header);

    let section =
        |name: &str, address: u64, offset: u64, size: u64, executable, writable| SectionInfo {
            name: name.to_string(),
            virtual_address: address,
            virtual_size: size,
            file_offset: HEADER as u64 + offset,
            file_size: size,
            is_executable: executable,
            is_readable: true,
            is_writable: writable,
        };
    let function = |name: &str, address: u64, size: u64| FunctionInfo {
        name: name.to_string(),
        address,
        size,
        ..Default::default()
    };
    let mut binary =
        LoadedBinaryBuilder::new("shared-sweep.bin".to_string(), DataBuffer::Heap(image))
            .format("ELF")
            .arch_spec("x86:LE:64:default")
            .is_64bit(true)
            .image_base(0x400000)
            .entry_point(TEXT)
            .add_section(section(".text", TEXT, 0, 0x40, true, false))
            .add_section(section(".rodata", RODATA, 0x40, 0x10, false, false))
            .add_section(section(".data", DATA, 0x50, 0x10, false, true))
            .add_function(function("main", TEXT, 0x23))
            .add_function(function("behind", BEHIND, 1))
            .add_function(function("callee", CALLEE, 1))
            .build()
            .expect("shared-sweep fixture");
    binary.hash = hash.to_string();
    binary
}

fn frontend_of(binary: &LoadedBinary) -> RuntimeSleighFrontend {
    RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().expect("load spec"))
        .expect("x86-64 runtime frontend")
}

/// Lifted instructions the last sweep this thread started was offered.
pub(in crate::analysis) fn sweep_offered() -> usize {
    SWEEP_OFFERED.with(std::cell::Cell::get)
}

fn from(db: &XrefDatabase, address: u64) -> Vec<(u64, XrefType)> {
    db.get_refs_from(address)
        .iter()
        .map(|xref| (xref.to_addr, xref.xref_type))
        .collect()
}

fn sources_of(db: &XrefDatabase, address: u64) -> Vec<u64> {
    db.get_refs_to(address)
        .iter()
        .map(|xref| xref.from_addr)
        .collect()
}

#[test]
fn the_full_index_and_the_flow_projection_read_the_same_code_differently() {
    let binary = mixed_code_fixture("shared-sweep-index");
    let frontend = frontend_of(&binary);
    let (index, coverage) = XrefDatabase::build_from_binary_with_coverage(&binary);

    let mut flow = Vec::new();
    visit_code_flow_xrefs(&binary, &frontend, |xref| flow.push(xref));

    // What makes the two readings differ is all in the image: references into
    // data sections, which the flow projection does not carry, ...
    assert_eq!(from(&index, LOAD), [(RODATA, XrefType::Data)]);
    assert_eq!(from(&index, LEA), [(RODATA + 8, XrefType::Data)]);
    assert!(flow.iter().all(|xref| xref.xref_type != XrefType::Data));
    // ... and a `call +0` that reaches a function entry, which is a call only
    // to a reader that knows the entries.
    assert_eq!(from(&index, CALL_BEHIND), [(BEHIND, XrefType::Call)]);
    assert_eq!(from(&index, GET_PC), [(AFTER_GET_PC, XrefType::Jump)]);
    let flow_from = |address: u64| -> Vec<(u64, XrefType)> {
        flow.iter()
            .filter(|xref| xref.from_addr == address)
            .map(|xref| (xref.to_addr, xref.xref_type))
            .collect()
    };
    assert_eq!(flow_from(CALL_BEHIND), [(BEHIND, XrefType::Jump)]);
    assert_eq!(flow_from(BRANCH), [(CALL_BEHIND, XrefType::Jump)]);

    // Order is part of the index: sweep order under one address, and the
    // code's references before the pointer slots'.
    assert_eq!(sources_of(&index, BEHIND), [JUMP, CALL_BEHIND]);
    assert_eq!(sources_of(&index, CALLEE), [CALL, DATA]);

    // The byte nothing decodes from is reported.
    assert_eq!(
        coverage
            .omissions
            .get(&XrefOmissionReason::UndecodedExecutableRanges),
        Some(&1)
    );
    assert_eq!(
        (coverage.undecoded_ranges, coverage.undecoded_bytes),
        (1, 1)
    );

    // With one more function where the get-PC `call +0` falls through to,
    // that call is a call to the index too.
    let mut grown = binary.clone();
    grown.functions.push(FunctionInfo {
        name: "after_get_pc".to_string(),
        address: AFTER_GET_PC,
        size: 1,
        ..Default::default()
    });
    grown.rebuild_function_indices();
    let grown_index = XrefDatabase::build_from_binary(&grown);
    assert_eq!(from(&grown_index, GET_PC), [(AFTER_GET_PC, XrefType::Call)]);
}

fn sweeps() -> usize {
    SWEEPS.with(std::cell::Cell::get)
}

#[test]
fn the_facts_sweep_hands_the_full_index_the_code_it_read() {
    let binary = mixed_code_fixture("shared-sweep-collected");
    let (expected, expected_coverage) = XrefDatabase::build_from_binary_with_coverage(&binary);

    // Whoever asks for the facts first, the sweep that assembles them keeps
    // what the index reads.
    control_flow_facts_for(&binary);
    let before = sweeps();
    let (index, coverage) = reference_index(&binary);

    assert_eq!(sweeps(), before, "the index swept the code again");
    assert_eq!(index.refs_to, expected.refs_to);
    assert_eq!(index.refs_from, expected.refs_from);
    assert_eq!(index.total_refs(), expected.total_refs());
    assert_eq!(coverage, expected_coverage);
    // Handed over once: the facts cache does not keep a second copy.
    let before = sweeps();
    let (again, _) = reference_index(&binary);
    assert_eq!(sweeps(), before + 1);
    assert_eq!(again.refs_to, expected.refs_to);
}

#[test]
fn a_changed_program_is_not_served_the_collected_references() {
    let binary = mixed_code_fixture("shared-sweep-changed");
    control_flow_facts_for(&binary);

    // The same function list, so the same facts slot, but `behind` is now an
    // import: the get-PC question has a different answer for the index.
    let mut imported = binary.clone();
    imported.functions[1].is_import = true;
    imported.rebuild_function_indices();
    let before = sweeps();
    let (index, _) = reference_index(&imported);
    assert_eq!(sweeps(), before + 1);
    assert_eq!(from(&index, CALL_BEHIND), [(BEHIND, XrefType::Jump)]);

    // The program the references were collected from still has them.
    let before = sweeps();
    let (index, _) = reference_index(&binary);
    assert_eq!(sweeps(), before);
    assert_eq!(from(&index, CALL_BEHIND), [(BEHIND, XrefType::Call)]);
}
