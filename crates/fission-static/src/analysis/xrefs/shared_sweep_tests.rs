//! One sweep of the executable sections, read two ways as it goes: as the flow
//! projection the control-flow facts take, and as the full index. An index
//! built from that second reading is the index a sweep of its own builds.

use super::code::{CODE_SWEEPS, SWEEP_OFFERED, visit_code_flow_xrefs_indexing};
use super::*;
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
pub(in crate::analysis) const GET_PC: u64 = TEXT + 0x14;
pub(in crate::analysis) const AFTER_GET_PC: u64 = TEXT + 0x19;
/// `lea rax, [rip + ..]` of `RODATA + 8`: a data reference by displacement.
const LEA: u64 = TEXT + 0x1b;
const CALLEE: u64 = TEXT + 0x30;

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

    let section =
        |name: &str, address: u64, offset: u64, size: u64, executable, writable| SectionInfo {
            name: name.to_string(),
            virtual_address: address,
            virtual_size: size,
            file_offset: offset,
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

/// Sweeps of the executable sections this thread has started.
pub(in crate::analysis) fn code_sweeps() -> usize {
    CODE_SWEEPS.with(std::cell::Cell::get)
}

/// Lifted instructions the last sweep this thread started was offered.
pub(in crate::analysis) fn sweep_offered() -> usize {
    SWEEP_OFFERED.with(std::cell::Cell::get)
}

/// Both indexes hold the same xrefs under the same addresses in the same
/// order, and hand them out in the same order: the call graph reads an index
/// front to back.
pub(in crate::analysis) fn assert_same_index(left: &XrefDatabase, right: &XrefDatabase) {
    assert_eq!(left.refs_to, right.refs_to);
    assert_eq!(left.refs_from, right.refs_from);
    assert_eq!(left.total_count, right.total_count);
    assert_eq!(
        left.iter().collect::<Vec<_>>(),
        right.iter().collect::<Vec<_>>()
    );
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
fn an_index_built_from_the_flow_sweep_is_the_index_a_second_sweep_builds() {
    let binary = mixed_code_fixture("shared-sweep-index");
    let frontend = frontend_of(&binary);
    let (swept, swept_coverage) = XrefDatabase::build_from_binary_with_coverage(&binary);

    let mut flow = Vec::new();
    let scan = visit_code_flow_xrefs_indexing(&binary, &frontend, None, |xref| flow.push(xref));
    let (from_scan, scan_coverage) =
        XrefDatabase::from_indexed_scan(&binary, scan, XrefDatabase::disassembly_coverage(&binary));

    assert_same_index(&from_scan, &swept);
    assert_eq!(scan_coverage, swept_coverage);

    // Keeping the index's reading does not change the flow projection.
    let mut alone = Vec::new();
    visit_code_flow_xrefs(&binary, &frontend, |xref| alone.push(xref));
    assert_eq!(flow, alone);

    // What makes the two readings differ is all in the image: references into
    // data sections, which the flow projection does not carry, ...
    assert_eq!(from(&swept, LOAD), [(RODATA, XrefType::Data)]);
    assert_eq!(from(&swept, LEA), [(RODATA + 8, XrefType::Data)]);
    assert!(flow.iter().all(|xref| xref.xref_type != XrefType::Data));
    // ... and a `call +0` that reaches a function entry, which is a call only
    // to a reader that knows the entries.
    assert_eq!(from(&swept, CALL_BEHIND), [(BEHIND, XrefType::Call)]);
    assert_eq!(from(&swept, GET_PC), [(AFTER_GET_PC, XrefType::Jump)]);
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
    assert_eq!(sources_of(&swept, BEHIND), [JUMP, CALL_BEHIND]);
    assert_eq!(sources_of(&swept, CALLEE), [CALL, DATA]);

    // The byte nothing decodes from is reported either way.
    assert_eq!(
        swept_coverage
            .omissions
            .get(&XrefOmissionReason::UndecodedExecutableRanges),
        Some(&1)
    );
    assert_eq!(
        (
            swept_coverage.undecoded_ranges,
            swept_coverage.undecoded_bytes
        ),
        (1, 1)
    );
}

/// A scan is an index of the program state it was taken from. Given one of
/// another state, the build sweeps for itself.
#[test]
fn a_scan_of_another_program_state_is_swept_again() {
    let binary = mixed_code_fixture("shared-sweep-stale");
    let frontend = frontend_of(&binary);
    let scan_of =
        |binary: &LoadedBinary| visit_code_flow_xrefs_indexing(binary, &frontend, None, |_| ());

    // The same program with one more function, where the get-PC `call +0`
    // falls through to: to the index, that call is now a call.
    let mut grown = binary.clone();
    grown.functions.push(FunctionInfo {
        name: "after_get_pc".to_string(),
        address: AFTER_GET_PC,
        size: 1,
        ..Default::default()
    });
    grown.rebuild_function_indices();
    let stale = scan_of(&binary);
    assert!(stale.is_of(&binary) && !stale.is_of(&grown));

    let before = code_sweeps();
    let from_stale = XrefDatabase::build_from_binary_or_scan(&grown, Some(stale));
    assert_eq!(code_sweeps() - before, 1, "not the index of this state");
    let swept = XrefDatabase::build_from_binary(&grown);
    assert_same_index(&from_stale, &swept);
    assert_eq!(from(&swept, GET_PC), [(AFTER_GET_PC, XrefType::Call)]);
    assert_eq!(
        from(&XrefDatabase::build_from_binary(&binary), GET_PC),
        [(AFTER_GET_PC, XrefType::Jump)]
    );

    // A scan of this state is its index, with no sweep.
    let current = scan_of(&grown);
    let before = code_sweeps();
    let from_current = XrefDatabase::build_from_binary_or_scan(&grown, Some(current));
    assert_eq!(code_sweeps(), before);
    assert_same_index(&from_current, &swept);

    // No scan: swept here.
    let before = code_sweeps();
    assert_same_index(
        &XrefDatabase::build_from_binary_or_scan(&grown, None),
        &swept,
    );
    assert_eq!(code_sweeps() - before, 1);
}

/// The same comparison on a real program, with the sweep taken as FID takes
/// it: from the cold assembly of the control-flow facts, served by the
/// instructions the no-return pass lifted.
#[test]
#[ignore = "local real-input diagnostic; not a timing control or CI fixture"]
fn shared_sweep_index_local_real_input_probe() {
    let input = std::env::var("FISSION_SHARED_SWEEP_PROBE_INPUT").expect("explicit local input");
    let mut binary = LoadedBinary::from_file(input).expect("load");
    crate::analysis::discover_functions_with_runtime(&mut binary);

    let scan = crate::analysis::control_flow_facts::prepare_fid(&binary)
        .code_scan
        .expect("a cold assembly keeps its sweep");
    let recorded = scan.xrefs.len();
    let before = code_sweeps();
    let from_scan = XrefDatabase::build_from_binary_or_scan(&binary, Some(scan));
    assert_eq!(code_sweeps(), before, "taken from the scan");
    let swept = XrefDatabase::build_from_binary(&binary);
    assert_same_index(&from_scan, &swept);
    eprintln!(
        "functions={} code_xrefs={} index_xrefs={}",
        binary.functions.len(),
        recorded,
        swept.total_refs()
    );
}
