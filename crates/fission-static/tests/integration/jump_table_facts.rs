//! Table-driven `switch` targets reach static facts and xrefs.
//!
//! The oracle is the assembly source (`fixtures/x64_jump_table.S`): the four
//! `.Lcase*` instructions, located in the checked-in ELF with
//! `llvm-objdump -d`. The decompiler is not consulted.

use std::path::Path;

use fission_loader::loader::{DataBuffer, LoadedBinary, LoadedBinaryBuilder, SectionInfo};
use fission_static::analysis::build_xref_index;
use fission_static::analysis::function_control_flow_facts_batch;
use fission_static::analysis::jump_tables::jump_table_edges_for;
use fission_static::analysis::xref_coverage::XrefAnalysisLayer;
use fission_static::analysis::xref_index::{XrefKind, XrefSourceLayer};

const DISPATCH: u64 = 0x20_1132;
const PLAIN: u64 = 0x20_1165;
/// The `jmp rax` that reads the table.
const JMP: u64 = 0x20_1145;
/// `.Lcase0` .. `.Lcase3`.
const CASES: [u64; 4] = [0x20_1147, 0x20_114d, 0x20_1153, 0x20_1159];

fn load_fixture() -> LoadedBinary {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_jump_table.elf");
    LoadedBinary::from_file(&path).unwrap_or_else(|err| panic!("load {}: {err}", path.display()))
}

#[test]
fn the_dispatch_has_exactly_its_four_case_targets() {
    let edges = jump_table_edges_for(&load_fixture());
    assert_eq!(edges.len(), 1, "only `dispatch` has a table: {edges:x?}");
    assert_eq!(edges[&JMP], CASES.to_vec());
}

#[test]
fn per_function_facts_list_the_cases_of_the_function_that_holds_the_dispatch() {
    let binary = load_fixture();
    let facts = function_control_flow_facts_batch(&binary, &[DISPATCH, PLAIN], 0x4000);
    assert_eq!(facts[0].indirect_targets, CASES.to_vec());
    assert!(facts[1].indirect_targets.is_empty(), "{:x?}", facts[1]);
}

#[test]
fn xrefs_give_the_dispatch_outgoing_and_each_case_an_incoming_jump() {
    let index = build_xref_index(&load_fixture(), true);
    let layer = index
        .analysis
        .layers
        .iter()
        .find(|l| l.layer == XrefAnalysisLayer::JumpTable)
        .expect("jump_table coverage entry");
    assert_eq!(layer.records_emitted, CASES.len());
    assert_eq!(layer.omitted_units, 0, "{layer:?}");

    for case in CASES {
        let into: Vec<_> = index
            .refs
            .iter()
            .filter(|r| {
                r.kind == XrefKind::Jump
                    && r.evidence.layer == XrefSourceLayer::JumpTable
                    && r.target.address == Some(case)
            })
            .collect();
        assert_eq!(into.len(), 1, "case {case:#x}");
        assert_eq!(into[0].source.address, JMP);
    }
}

/// `lea rbx,[table]; cmp edi,1; ja default; mov eax,edi;
/// movsxd rax,[rbx+rax*4]; add rax,rbx; jmp rax; case0: (invalid at 0x1017);
/// case1: ret; default: ret`, with the two-entry table in `.rodata`.
fn switch_with_an_invalid_case() -> LoadedBinary {
    let code: &[u8] = &[
        0x48, 0x8d, 0x1d, 0xf9, 0x0f, 0x00, 0x00, 0x83, 0xff, 0x01, 0x77, 0x0d, 0x89, 0xf8, 0x48,
        0x63, 0x04, 0x83, 0x48, 0x01, 0xd8, 0xff, 0xe0, 0x06, 0xc3, 0xc3,
    ];
    let table: Vec<u8> = [0x1017_i32, 0x1018]
        .iter()
        .flat_map(|case| (case - 0x2000).to_le_bytes())
        .collect();
    let load_spec = fission_core::architecture::BinaryLoadSpec::new(
        "ELF",
        0x1000,
        "x86:LE:64:default",
        "gcc",
        "test",
    );
    let mut data = code.to_vec();
    data.resize(0x40, 0);
    data.extend_from_slice(&table);
    let section = |name: &str, address: u64, offset: u64, size: usize, code: bool| SectionInfo {
        name: name.to_string(),
        virtual_address: address,
        virtual_size: size as u64,
        file_offset: offset,
        file_size: size as u64,
        is_executable: code,
        is_readable: true,
        is_writable: false,
    };
    LoadedBinaryBuilder::new("switch.elf".to_string(), DataBuffer::Heap(data))
        .format("ELF")
        .is_64bit(true)
        .entry_point(0x1000)
        .load_spec(load_spec)
        .add_function(fission_loader::loader::FunctionInfo {
            name: "dispatch".to_string(),
            address: 0x1000,
            size: code.len() as u64,
            ..Default::default()
        })
        .add_section(section(".text", 0x1000, 0, code.len(), true))
        .add_section(section(".rodata", 0x2000, 0x40, table.len(), false))
        .build()
        .expect("fixture")
}

/// The base is set outside the dispatch block, so the table is only good on a
/// finished CFG. A case that does not lift leaves none, as in the decompiler.
#[test]
fn a_table_that_cannot_be_checked_on_a_whole_function_is_not_reported() {
    let edges = jump_table_edges_for(&switch_with_an_invalid_case());
    assert!(edges.is_empty(), "{edges:x?}");
}
