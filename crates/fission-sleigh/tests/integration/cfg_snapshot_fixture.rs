//! Function CFG snapshots on a real, checked-in image.
//!
//! Loads `fission-static/fixtures/x64_cfg_facts.elf`, builds the decode
//! context the way a decode does (`decode_memory_context_for`), lifts one
//! function and compares its address-keyed CFG under each snapshot model.
//!
//! The oracle is the assembly source, `x64_cfg_facts.S` next to the image:
//! every block start and edge below is an instruction there, located with
//! `llvm-objdump -d`. `classify` is
//!
//! ```text
//! 201122: test edi, edi        block A
//! 201124: js   .Lneg           A -> E (taken), A -> B (fallthrough)
//! 201126: xor  eax, eax        block B, falls into C
//! 201128: cmp  eax, edi        block C (.Lloop)
//! 20112a: jge  .Ldone          C -> D (taken), C -> F (fallthrough)
//! 20112c: add  eax, 3          block F
//! 20112f: jmp  .Lloop          F -> C
//! 201131: mov  edi, eax        block D (.Ldone)
//! 201133: call helper          returns
//! 201138: ret                  D exits
//! 201139: call fatal           block E (.Lneg); fatal cannot return,
//!                              so E has no successor
//! ```

use std::path::Path;

use fission_loader::loader::LoadedBinary;
use fission_pcode_ir::cfg::{AddressCfgSnapshot, AddressEdge};
use fission_sleigh::runtime::{
    build_instruction_cfg_snapshot, DecodeContract, InstructionCfgHints, RuntimeSleighFrontend,
};
use fission_static::analysis::control_flow_facts::{decode_memory_context_for, function_max_bytes};

const CLASSIFY: u64 = 0x20_1122;
const B: u64 = 0x20_1126;
const C: u64 = 0x20_1128;
const F: u64 = 0x20_112c;
const D: u64 = 0x20_1131;
const E: u64 = 0x20_1139;

fn lift_function_snapshot(
    binary: &LoadedBinary,
    entry_address: u64,
    model: &str,
) -> AddressCfgSnapshot {
    let load_spec = binary.load_spec().expect("load spec");
    let frontends =
        RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(load_spec).expect("frontends");
    let frontend = frontends.first().expect("frontend candidate");
    let address_state = frontend.normalize_low_bit_code_address(entry_address);
    let decode_entry_address = address_state.address;
    let max_bytes = function_max_bytes(binary, decode_entry_address, 256 * 1024);
    let bytes = binary
        .view_bytes(decode_entry_address, max_bytes)
        .expect("view bytes");
    let memory_context = decode_memory_context_for(binary, decode_entry_address, max_bytes);
    let lifted = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            bytes,
            decode_entry_address,
            DecodeContract::decomp_function(512),
            &memory_context,
            address_state.context_override,
        )
        .expect("lift function");

    match model {
        "pcode_instruction_cfg" => {
            let ops = lifted
                .function
                .blocks
                .iter()
                .flat_map(|block| block.ops.iter().cloned())
                .collect::<Vec<_>>();
            let cfg_hints = InstructionCfgHints::from_memory_context(&memory_context);
            build_instruction_cfg_snapshot(
                decode_entry_address,
                &lifted.reachable_instruction_addresses,
                &lifted.instruction_lengths,
                &ops,
                &lifted.indirect_targets,
                &lifted.inferred_indirect_edges,
                &cfg_hints,
                false,
            )
        }
        "pcode_structuring" => AddressCfgSnapshot::from_pcode_structuring(&lifted.function),
        "pcode_cfg_builder" => AddressCfgSnapshot::from_pcode_cfg_builder(&lifted.function)
            .expect("cfg builder export"),
        other => panic!("unsupported model {other}"),
    }
}

fn edge(from: u64, to: u64) -> AddressEdge {
    AddressEdge { from, to }
}

#[test]
fn classify_cfg_snapshot_matches_its_assembly() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../fission-static/fixtures/x64_cfg_facts.elf");
    let binary = LoadedBinary::from_file(&path)
        .unwrap_or_else(|err| panic!("load {}: {err}", path.display()));

    // The instruction model counts every block without a successor as an
    // exit, so E (it ends in the no-return call) is one. The two p-code
    // models count only a block that ends in RETURN or BRANCHIND
    // (`AddressCfgSnapshot` in fission-pcode-ir), so for them E is not.
    for (model, exit_blocks) in [
        ("pcode_instruction_cfg", vec![D, E]),
        ("pcode_structuring", vec![D]),
        ("pcode_cfg_builder", vec![D]),
    ] {
        let actual = lift_function_snapshot(&binary, CLASSIFY, model);
        assert_eq!(
            actual.function_address, CLASSIFY,
            "{model}: function_address"
        );
        assert_eq!(
            actual.block_starts,
            vec![CLASSIFY, B, C, F, D, E],
            "{model}: block_starts"
        );
        assert_eq!(
            actual.edges,
            vec![
                edge(CLASSIFY, B),
                edge(CLASSIFY, E),
                edge(B, C),
                edge(C, F),
                edge(C, D),
                edge(F, C),
            ],
            "{model}: edges"
        );
        assert_eq!(actual.exit_blocks, exit_blocks, "{model}: exit_blocks");
    }
}
