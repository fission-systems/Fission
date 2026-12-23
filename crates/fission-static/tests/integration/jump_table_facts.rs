//! Table-driven `switch` targets reach static facts and xrefs.
//!
//! The oracle is the assembly source (`fixtures/x64_jump_table.S`): the four
//! `.Lcase*` instructions, located in the checked-in ELF with
//! `llvm-objdump -d`. The decompiler is not consulted.

use std::path::Path;

use fission_loader::loader::LoadedBinary;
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
