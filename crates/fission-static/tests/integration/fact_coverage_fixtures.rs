//! Per-function control-flow facts on a real, checked-in image.
//!
//! The unit tests beside `control_flow_facts` build `LoadedBinary` values and
//! `ControlFlowFacts` by hand. This one loads an ELF from disk and runs the
//! whole path a decode uses: loader, SLEIGH code-flow xref sweep, no-return
//! analysis, and the per-function slice.
//!
//! The oracle is the assembly source, not a decompiler: every expected
//! address below is an instruction of `fixtures/x64_cfg_facts.S`, located in
//! the checked-in `fixtures/x64_cfg_facts.elf` (`llvm-objdump -d`), and the
//! comments name the source line each one comes from.

use std::path::Path;

use fission_loader::loader::LoadedBinary;
use fission_static::analysis::control_flow_facts::{
    FunctionControlFlowFacts, control_flow_facts_for,
};

const CLASSIFY: u64 = 0x20_1122;
const HELPER: u64 = 0x20_113e;
const FATAL: u64 = 0x20_1142;

fn load_fixture() -> LoadedBinary {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_cfg_facts.elf");
    LoadedBinary::from_file(&path).unwrap_or_else(|err| panic!("load {}: {err}", path.display()))
}

fn function_max_bytes(binary: &LoadedBinary, entry: u64) -> usize {
    let func = binary
        .function_at_exact(entry)
        .unwrap_or_else(|| panic!("no function at {entry:#x}"));
    assert!(
        func.size > 0,
        "{entry:#x}: the fixture gives every function a size"
    );
    func.size as usize
}

fn facts_for(binary: &LoadedBinary, entry: u64) -> FunctionControlFlowFacts {
    control_flow_facts_for(binary).facts_for_function(
        binary,
        entry,
        function_max_bytes(binary, entry),
    )
}

#[test]
fn fact_coverage_fixtures_match_control_flow_facts() {
    let binary = load_fixture();
    let cases = [
        (
            "classify",
            FunctionControlFlowFacts {
                function_address: CLASSIFY,
                // `.L` labels never reach the symbol table: the entry only.
                labels: vec![CLASSIFY],
                flow_edges: vec![
                    (0x20_1124, 0x20_1139), // js .Lneg
                    (0x20_112a, 0x20_1131), // jge .Ldone
                    (0x20_112f, 0x20_1128), // jmp .Lloop (backward)
                ],
                // No relocations in the image.
                indirect_targets: vec![],
                // `call fatal`; `call helper` (0x201133) returns and is absent.
                noreturn_callsites: vec![0x20_1139],
            },
        ),
        (
            "helper",
            FunctionControlFlowFacts {
                function_address: HELPER,
                labels: vec![HELPER],
                flow_edges: vec![],
                indirect_targets: vec![],
                noreturn_callsites: vec![],
            },
        ),
        (
            "fatal",
            FunctionControlFlowFacts {
                function_address: FATAL,
                labels: vec![FATAL],
                flow_edges: vec![(0x20_1144, FATAL)], // jmp fatal
                indirect_targets: vec![],
                noreturn_callsites: vec![],
            },
        ),
    ];
    for (name, expected) in cases {
        assert_eq!(
            facts_for(&binary, expected.function_address),
            expected,
            "{name}"
        );
    }
}
