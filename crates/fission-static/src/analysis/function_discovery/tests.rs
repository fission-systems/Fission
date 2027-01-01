use fission_loader::loader::{
    DataBuffer, FunctionCandidateInfo, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo,
};
use fission_sleigh::runtime::{DecodedInstruction, DecodedReference, RuntimeSleighFrontend};
use std::sync::{Mutex, OnceLock};

use super::discover_functions_with_runtime;
use crate::analysis::function_discovery::ranges::{executable_ranges, is_in_executable_ranges};
use crate::analysis::function_discovery::targets::{
    collect_instruction_targets, discovery_candidate_targets,
};

/// Serialize tests that construct `RuntimeSleighFrontend`; parallel harness runs have flaked
/// when multiple threads initialize/use the same x86-64 decode path concurrently.
pub(super) fn sleigh_runtime_discovery_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(super) fn pe64_executable_shell() -> fission_loader::LoadedBinary {
    LoadedBinaryBuilder::new("unit.bin".to_string(), DataBuffer::Heap(vec![0xcc; 0x1000]))
        .format("PE")
        .image_base(0x400000)
        .entry_point(0x401000)
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x401000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x1000,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("synthetic binary")
}

fn pe64_symbol_seed_shell() -> fission_loader::LoadedBinary {
    let mut bytes = vec![0xcc; 0x1000];
    bytes[0x100] = 0xc3; // RET
    bytes[0x120..0x130].fill(0xff); // executable-section data, not a routine
    bytes[0x140..0x146].copy_from_slice(&[0xff, 0x25, 0xba, 0x01, 0x00, 0x00]);

    let mut binary =
        LoadedBinaryBuilder::new("symbol-seeds.bin".to_string(), DataBuffer::Heap(bytes))
            .format("PE")
            .image_base(0x400000)
            .entry_point(0x401000)
            .arch_spec("x86:LE:64:default")
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x401000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0x1000,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_iat_symbol(0x401300, "example.dll!target".to_string())
            .build()
            .expect("synthetic binary");
    binary.function_candidates = std::sync::Arc::new(vec![
        FunctionCandidateInfo {
            address: 0x401100,
            name: "return_seed".to_string(),
            origin: "synthetic-symbol".to_string(),
            source_section: Some(".text".to_string()),
        },
        FunctionCandidateInfo {
            address: 0x401120,
            name: "data_seed".to_string(),
            origin: "synthetic-symbol".to_string(),
            source_section: Some(".text".to_string()),
        },
        FunctionCandidateInfo {
            address: 0x401140,
            name: "import_seed".to_string(),
            origin: "synthetic-symbol".to_string(),
            source_section: Some(".text".to_string()),
        },
    ]);
    binary
}

const SAMPLE_RIP_TARGET: u64 = 0x401800;

fn call_with_rip_reference() -> DecodedInstruction {
    use fission_sleigh::runtime::{DecodedFlowKind, DecodedReferenceKind};
    DecodedInstruction {
        address: 0x4014ed,
        bytes: vec![0xe8, 0x0e, 0x0d, 0x00, 0x00],
        length: 5,
        mnemonic: "CALL".into(),
        operands_text: String::new(),
        flow_kind: DecodedFlowKind::Call,
        direct_target: None,
        references: vec![DecodedReference {
            target: SAMPLE_RIP_TARGET,
            kind: DecodedReferenceKind::RipRelativeAddress,
            operand_index: 0,
        }],
        pending_context_commits: Vec::new(),
        deferred_call_prefix: false,
    }
}

fn jmp_with_rip_reference_flow_none() -> DecodedInstruction {
    use fission_sleigh::runtime::{DecodedFlowKind, DecodedReferenceKind};
    DecodedInstruction {
        address: 0x4014ed,
        bytes: vec![0xe9, 0x0e, 0x0d, 0x00, 0x00],
        length: 5,
        mnemonic: "JMP".into(),
        operands_text: String::new(),
        flow_kind: DecodedFlowKind::None,
        direct_target: None,
        references: vec![DecodedReference {
            target: SAMPLE_RIP_TARGET,
            kind: DecodedReferenceKind::RipRelativeAddress,
            operand_index: 0,
        }],
        pending_context_commits: Vec::new(),
        deferred_call_prefix: false,
    }
}

#[test]
fn collect_instruction_targets_treats_rip_relative_as_call_on_call_flow() {
    let binary = pe64_executable_shell();
    let mut calls = Vec::new();
    let mut jumps = Vec::new();
    collect_instruction_targets(
        &binary,
        &call_with_rip_reference(),
        &mut calls,
        &mut jumps,
        &mut Vec::new(),
    );
    assert!(calls.contains(&SAMPLE_RIP_TARGET));
    assert!(jumps.is_empty());
}

#[test]
fn collect_instruction_targets_treats_rip_relative_as_jump_for_jmp_mnemonic() {
    let binary = pe64_executable_shell();
    let mut calls = Vec::new();
    let mut jumps = Vec::new();
    collect_instruction_targets(
        &binary,
        &jmp_with_rip_reference_flow_none(),
        &mut calls,
        &mut jumps,
        &mut Vec::new(),
    );
    assert!(calls.is_empty());
    assert!(jumps.contains(&SAMPLE_RIP_TARGET));
}

#[test]
fn discovery_candidate_targets_exclude_jump_only() {
    let calls = vec![0x401000_u64];
    let jumps = vec![0x402200_u64];
    let candidates = discovery_candidate_targets(calls, &jumps);
    assert_eq!(candidates, vec![0x401000]);
    assert!(
        !candidates.contains(&0x402200),
        "Jump targets are no longer blindly accepted"
    );
}

#[test]
fn discover_accepts_call_target_inside_executable_when_not_known() {
    let binary = pe64_executable_shell();
    assert!(!binary.function_addr_index.contains_key(&SAMPLE_RIP_TARGET));

    let mut calls = Vec::new();
    let mut jumps = Vec::new();
    collect_instruction_targets(
        &binary,
        &call_with_rip_reference(),
        &mut calls,
        &mut jumps,
        &mut Vec::new(),
    );

    let candidates = discovery_candidate_targets(calls, &jumps);
    let executable_ranges = executable_ranges(&binary);
    let accepted: Vec<_> = candidates
        .into_iter()
        .filter(|&t| {
            !binary.function_addr_index.contains_key(&t)
                && is_in_executable_ranges(t, &executable_ranges)
        })
        .collect();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0], SAMPLE_RIP_TARGET);
}

#[test]
fn discover_skips_jump_only_even_when_executable() {
    let binary = pe64_executable_shell();
    let mut calls = Vec::new();
    let mut jumps = Vec::new();
    collect_instruction_targets(
        &binary,
        &jmp_with_rip_reference_flow_none(),
        &mut calls,
        &mut jumps,
        &mut Vec::new(),
    );
    let candidates = discovery_candidate_targets(calls, &jumps);
    assert!(candidates.is_empty());
    assert!(binary.functions.is_empty());
}

#[test]
fn discover_excludes_jump_target_inside_executable() {
    let binary = pe64_executable_shell();
    let mut calls = Vec::new();
    let mut jumps = Vec::new();
    collect_instruction_targets(
        &binary,
        &jmp_with_rip_reference_flow_none(),
        &mut calls,
        &mut jumps,
        &mut Vec::new(),
    );
    let candidates = discovery_candidate_targets(calls, &jumps);
    let executable_ranges = executable_ranges(&binary);
    let accepted: Vec<_> = candidates
        .into_iter()
        .filter(|&t| {
            !binary.function_addr_index.contains_key(&t)
                && is_in_executable_ranges(t, &executable_ranges)
        })
        .collect();
    assert_eq!(
        accepted.len(),
        0,
        "Jump targets are no longer blindly accepted"
    );
}

/// Unknown `language_id` must resolve as unsupported **before** mutating discovered functions.
#[test]
fn function_discovery_fails_closed_for_unsupported_runtime() {
    let _guard = sleigh_runtime_discovery_lock();
    let mut binary = LoadedBinaryBuilder::new(
        "missing-runtime.bin".to_string(),
        DataBuffer::Heap(vec![0xcc; 0x20]),
    )
    .format("PE")
    .image_base(0x140000000)
    .entry_point(0x140001000)
    .arch_spec("__NONEXISTENT_SLEIGH_LANGUAGE__:LE:32:default")
    .is_64bit(false)
    .build()
    .expect("builder");

    let report = discover_functions_with_runtime(&mut binary);

    assert!(report.unsupported_runtime);
    assert_eq!(report.accepted_function_count, 0);
    assert!(binary.functions.is_empty());
}

#[test]
fn function_discovery_promotes_only_sleigh_validated_symbol_seeds() {
    let _guard = sleigh_runtime_discovery_lock();
    let mut binary = pe64_symbol_seed_shell();

    let report = discover_functions_with_runtime(&mut binary);

    assert!(!report.unsupported_runtime);
    assert!(binary.function_addr_index.contains_key(&0x401100));
    assert!(binary.function_addr_index.contains_key(&0x401140));
    assert!(!binary.function_addr_index.contains_key(&0x401120));
    assert_eq!(
        binary
            .function_at(0x401100)
            .map(|function| function.name.as_str()),
        Some("return_seed")
    );
    let thunk = binary.function_at(0x401140).expect("import thunk");
    assert!(thunk.is_thunk_like);
    assert_eq!(thunk.name, "target");
    assert_eq!(thunk.kind.as_deref(), Some("import_thunk"));
    assert_eq!(thunk.thunk_target, Some(0x401300));
    assert_eq!(thunk.external_library.as_deref(), Some("example.dll"));
}

/// A 32-bit image whose code calls two linker import thunks
/// (`jmp dword ptr [slot]`, six bytes, one instruction) and one function that
/// merely *starts* with an indirect jump through memory that is no import slot.
///
/// ```text
/// 0x401000  call 0x401100 ; call 0x401106 ; call 0x401200 ; ret
/// 0x401100  jmp [0x402000]      ; slot is the import `example.dll!ReadThing`
/// 0x401106  jmp [0x402004]      ; slot is the import `example.dll!WriteThing`
/// 0x401200  jmp [0x403000]      ; 0x403000 is no import slot
/// ```
fn pe32_import_thunk_shell() -> fission_loader::LoadedBinary {
    let mut bytes = vec![0xcc; 0x1000];
    bytes[0x000..0x00f].copy_from_slice(&[
        0xe8, 0xfb, 0x00, 0x00, 0x00, // call 0x401100
        0xe8, 0xfc, 0x00, 0x00, 0x00, // call 0x401106
        0xe8, 0xf1, 0x01, 0x00, 0x00, // call 0x401200
    ]);
    bytes[0x00f] = 0xc3;
    bytes[0x100..0x106].copy_from_slice(&[0xff, 0x25, 0x00, 0x20, 0x40, 0x00]);
    bytes[0x106..0x10c].copy_from_slice(&[0xff, 0x25, 0x04, 0x20, 0x40, 0x00]);
    bytes[0x200..0x206].copy_from_slice(&[0xff, 0x25, 0x00, 0x30, 0x40, 0x00]);

    LoadedBinaryBuilder::new("import-thunks32.bin".to_string(), DataBuffer::Heap(bytes))
        .format("PE")
        .image_base(0x400000)
        .entry_point(0x401000)
        .arch_spec("x86:LE:32:default")
        .is_64bit(false)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x401000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x1000,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_iat_symbol(0x402000, "example.dll!ReadThing".to_string())
        .add_iat_symbol(0x402004, "example.dll!WriteThing".to_string())
        .build()
        .expect("synthetic binary")
}

#[test]
fn pe32_discovers_called_nop_aligned_leaf_functions() {
    let _guard = sleigh_runtime_discovery_lock();
    let mut bytes = vec![0x90; 0x104];
    bytes[..16].copy_from_slice(&[
        0xe8, 0x1b, 0, 0, 0, // call the one-byte stub
        0xe8, 0x26, 0, 0, 0, // call the four-byte accessor
        0xe8, 0x44, 0, 0, 0, // call into the middle of a MOV immediate
        0xc3,
    ]);
    bytes[0x20] = 0xc3;
    bytes[0x30..0x34].copy_from_slice(&[0x8d, 0x41, 0x0c, 0xc3]);
    bytes[0x40] = 0xc3; // identical alignment, but no reference
    bytes[0x50..0x55].copy_from_slice(&[0xb8, 0xc3, 0x90, 0xc3, 0x90]);
    bytes[0x60..0x69].copy_from_slice(&[
        0xb8, 0x70, 0x10, 0x40, 0, // mov eax, 0x401070
        0xff, 0xd0, // call eax
        0xc3, // ret
        0x90,
    ]);
    bytes[0x70] = 0xc3;
    bytes[0x80..0x83].copy_from_slice(&[0xff, 0xd1, 0xc3]); // call ecx; ret
    bytes[0xff] = 0x0f; // incomplete opcode at end of .text
    bytes[0x100..].copy_from_slice(&0x401040u32.to_le_bytes());
    let mut binary = LoadedBinaryBuilder::new("tiny-leaves.exe".into(), DataBuffer::Heap(bytes))
        .format("PE")
        .image_base(0x400000)
        .entry_point(0x401000)
        .arch_spec("x86:LE:32:default")
        .is_64bit(false)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: 0x401000,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0x100,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_section(SectionInfo {
            name: ".data".into(),
            virtual_address: 0x402000,
            virtual_size: 4,
            file_offset: 0x100,
            file_size: 4,
            is_executable: false,
            is_readable: true,
            is_writable: true,
        })
        .add_function(FunctionInfo {
            name: "indirect_caller".into(),
            address: 0x401060,
            size: 8,
            ..FunctionInfo::default()
        })
        .build()
        .expect("synthetic PE32");

    discover_functions_with_runtime(&mut binary);
    let entries: Vec<_> = binary.functions.iter().map(|f| f.address).collect();
    assert_eq!(binary.function_at_exact(0x401020).map(|f| f.size), Some(1));
    assert_eq!(binary.function_at_exact(0x401030).map(|f| f.size), Some(4));
    assert!(!entries.contains(&0x401053), "entries: {entries:x?}");
    assert!(!entries.contains(&0x401040), "entries: {entries:x?}");

    let ledger = crate::analysis::reconstruction::reconstruction_ledger(&binary).unwrap();
    let json = serde_json::to_value(ledger).unwrap();
    let direct = json["direct_call_gaps"].as_array().unwrap();
    assert_eq!(direct.len(), 1, "{direct:?}");
    assert_eq!(direct[0]["target"]["address"], 0x401053);
    let indirect = json["indirect_calls"].as_array().unwrap();
    assert_eq!(indirect[0]["address"], 0x401065);
    assert_eq!(indirect[0]["value_set_candidates"][0]["address"], 0x401070);
    assert_eq!(
        indirect[0]["value_set_candidates"][0]["classification"],
        "no_exact_entry"
    );
    assert_eq!(indirect[1]["address"], 0x401080);
    assert_eq!(indirect[1]["value_set_candidates"], serde_json::json!([]));
    assert_eq!(
        json["data_pointers_into_code"][0]["source_address"],
        0x402000
    );
    assert_eq!(
        json["data_pointers_into_code"][0]["target"]["address"],
        0x401040
    );
    assert_eq!(json["undecoded_ranges"][0]["address"], 0x4010ff);
    assert_eq!(json["undecoded_ranges"][0]["length"], 1);
    let accessor = &json["functions"][1];
    assert_eq!(accessor["address"], 0x401030);
    assert_eq!(accessor["bytes_hex"], "8d410cc3");
    let lea = accessor["disassembly"][0]["disassembly"].as_str().unwrap();
    assert!(lea.contains("EAX") && lea.contains("ECX"), "{lea}");
    assert_eq!(accessor["disassembly_covers_extent"], true);
    assert_eq!(accessor["verification_status"], "unverified");
}

/// A call target that is one `jmp [import slot]` is a function, named for the
/// import and linked to its slot. It is one instruction, so the routine
/// validator (three instructions minimum) never admits it; the loader's own
/// fact -- the slot is an import -- is what does.
#[test]
fn discovery_recognizes_an_import_thunk_called_from_code() {
    let _guard = sleigh_runtime_discovery_lock();
    let mut binary = pe32_import_thunk_shell();

    let report = discover_functions_with_runtime(&mut binary);

    assert!(!report.unsupported_runtime);
    for (address, name, slot) in [
        (0x401100, "ReadThing", 0x402000),
        (0x401106, "WriteThing", 0x402004),
    ] {
        let thunk = binary
            .function_at_exact(address)
            .unwrap_or_else(|| panic!("thunk at {address:#x} was not recognized"));
        assert!(thunk.is_thunk_like, "{address:#x}");
        assert_eq!(thunk.name, name);
        assert_eq!(thunk.kind.as_deref(), Some("import_thunk"));
        assert_eq!(thunk.thunk_target, Some(slot));
        assert_eq!(thunk.external_library.as_deref(), Some("example.dll"));
        assert!(!thunk.is_import, "a thunk is code, not the import entry");
    }
}

/// Negative control: a function that starts with `jmp [mem]` to an address no
/// import owns is not a thunk -- and, being one instruction, not a function.
#[test]
fn discovery_does_not_treat_a_jump_through_a_non_import_slot_as_a_thunk() {
    let _guard = sleigh_runtime_discovery_lock();
    let mut binary = pe32_import_thunk_shell();

    let report = discover_functions_with_runtime(&mut binary);

    // The sweep did reach the non-import jump as a call target, so its absence
    // below is a decision and not a function nobody looked at.
    assert_eq!(report.call_target_count, 3);
    assert!(
        binary
            .function_at_exact(0x401200)
            .is_none_or(|function| !function.is_thunk_like && function.thunk_target.is_none()),
        "{:?}",
        binary.function_at_exact(0x401200)
    );
}

#[test]
fn discovery_keeps_known_call_targets_and_still_promotes_unknown_targets() {
    let _guard = sleigh_runtime_discovery_lock();
    let mut binary = pe64_executable_shell();
    // Two direct calls, to 0x401020 and 0x401040, followed by a return.
    binary
        .patch_bytes(0, &[0xe8, 0x1b, 0, 0, 0, 0xe8, 0x36, 0, 0, 0, 0xc3])
        .unwrap();
    for offset in [0x20, 0x40] {
        // push rbp; mov rbp, rsp; pop rbp; ret
        binary
            .patch_bytes(offset, &[0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3])
            .unwrap();
    }
    binary.functions.push(fission_loader::FunctionInfo {
        address: 0x401020,
        size: 6,
        name: "known_callee".into(),
        ..Default::default()
    });
    binary.rebuild_function_indices();

    let report = discover_functions_with_runtime(&mut binary);

    assert_eq!(report.call_target_count, 2);
    assert_eq!(report.accepted_function_count, 1);
    let known = binary.function_at(0x401020).unwrap();
    assert_eq!(known.name, "known_callee");
    assert_eq!(known.size, 6);
    assert!(binary.function_at(0x401040).is_some());
}

/// Twenty "known" (symbol-seeded) functions share an identical two-instruction
/// prologue (`push r15; push r14`), separated by `0xcc` padding, plus one more
/// identically shaped function in the same padding pattern that nothing
/// references. A scanner that trusted the binary's own recurring prologue shape
/// would recover it; discovery deliberately does not (see
/// `recurring_prologue_in_padding_gap_is_not_guessed`).
fn pe64_aif_gap_shell() -> (fission_loader::LoadedBinary, u64) {
    const FUNC_BYTES: [u8; 5] = [0x41, 0x57, 0x41, 0x56, 0xc3]; // push r15; push r14; ret
    const STRIDE: u64 = 9; // 5-byte body + 4-byte 0xcc pad
    const KNOWN_COUNT: usize = 20;
    const BASE: u64 = 0x401000;

    let mut bytes = vec![0xcc_u8; 0x1000];
    for slot in 0..=KNOWN_COUNT {
        let offset = (slot as u64 * STRIDE) as usize;
        bytes[offset..offset + FUNC_BYTES.len()].copy_from_slice(&FUNC_BYTES);
    }
    let hidden_address = BASE + (KNOWN_COUNT as u64) * STRIDE;

    let mut binary = LoadedBinaryBuilder::new("aif-gap.bin".to_string(), DataBuffer::Heap(bytes))
        .format("PE")
        .image_base(0x400000)
        .entry_point(BASE)
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: BASE,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x1000,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("synthetic binary");

    binary.function_candidates = std::sync::Arc::new(
        (0..KNOWN_COUNT)
            .map(|slot| FunctionCandidateInfo {
                address: BASE + (slot as u64) * STRIDE,
                name: format!("known_{slot}"),
                origin: "synthetic-symbol".to_string(),
                source_section: Some(".text".to_string()),
            })
            .collect(),
    );

    (binary, hidden_address)
}

#[test]
fn recurring_prologue_in_padding_gap_is_not_guessed() {
    let _guard = sleigh_runtime_discovery_lock();
    let (mut binary, hidden_address) = pe64_aif_gap_shell();

    discover_functions_with_runtime(&mut binary);

    assert!(
        !binary.function_addr_index.contains_key(&hidden_address),
        "a function nothing references is not promoted on prologue shape alone: \
         on 224 stripped benchmark binaries the self-calibrating prologue scanner \
         added 6 addresses and none was a benchmark target"
    );
}

#[test]
fn validate_after_condition_handles_section_start_defined_ptr_and_padding() {
    use super::ghidra_patterns::matches_pattern_after_condition;

    let mut bytes = vec![0x00; 0x100];
    bytes[0x10] = 0x90; // NOP padding before 0x401011
    bytes[0x20] = 0xcc; // INT3 padding before 0x401021
    bytes[0x30] = 0x55; // non-padding code byte before 0x401031
    let binary = LoadedBinaryBuilder::new("after.bin".to_string(), DataBuffer::Heap(bytes))
        .format("PE")
        .image_base(0x400000)
        .entry_point(0x401000)
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x401000,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0x100,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("synthetic binary");
    let exec_ranges = executable_ranges(&binary);
    let mut refs = std::collections::HashSet::new();
    refs.insert(0x401050);

    // `after="defined"` must accept the start of an executable section
    assert!(matches_pattern_after_condition(
        &binary,
        0x401000,
        "defined",
        &exec_ranges,
        Some(&refs)
    ));
    // `after="ptr"` requires a pointer/reference targeting `addr`
    assert!(matches_pattern_after_condition(
        &binary,
        0x401050,
        "ptr",
        &exec_ranges,
        Some(&refs)
    ));
    assert!(!matches_pattern_after_condition(
        &binary,
        0x401054,
        "ptr",
        &exec_ranges,
        Some(&refs)
    ));
    // `after="data"` accepts 0x00, 0x90, and 0xcc alignment padding
    assert!(matches_pattern_after_condition(
        &binary,
        0x401011,
        "data",
        &exec_ranges,
        Some(&refs)
    ));
    assert!(matches_pattern_after_condition(
        &binary,
        0x401021,
        "data",
        &exec_ranges,
        Some(&refs)
    ));
    assert!(!matches_pattern_after_condition(
        &binary,
        0x401031,
        "data",
        &exec_ranges,
        Some(&refs)
    ));
}

#[test]
fn instruction_coverage_merges_overlapping_and_adjacent_intervals() {
    use super::instruction_boundaries::InstructionCoverage;
    use std::collections::HashSet;

    // Simulate overlapping instruction disassemblies:
    // Inst 1: [0x1000, 0x1005)
    // Inst 2: [0x1002, 0x1006)
    // Inst 3: [0x1010, 0x1014)
    // Inst 4: [0x1014, 0x1018)  (adjacent)
    let raw = vec![
        (0x1000, 0x1005),
        (0x1002, 0x1006),
        (0x1010, 0x1014),
        (0x1014, 0x1018),
    ];
    let known = HashSet::from([0x1000]);
    let coverage = InstructionCoverage::from_raw_boundaries(raw, known);

    // Verify merged intervals:
    // [0x1000, 0x1006) and [0x1010, 0x1018)
    assert_eq!(coverage.intervals(), &[(0x1000, 0x1006), (0x1010, 0x1018)]);

    // Instruction starts and interior bytes are covered.
    assert!(coverage.covers(0x1000));
    assert!(coverage.covers(0x1001));
    assert!(coverage.covers(0x1002));
    assert!(coverage.covers(0x1005));
    assert!(!coverage.covers(0x1006));
    assert!(!coverage.covers(0x1009));
    assert!(coverage.covers(0x1010));
    assert!(coverage.covers(0x1014));
    assert!(coverage.covers(0x1017));
    assert!(!coverage.covers(0x1018));
}

#[test]
fn walk_function_boundaries_stops_at_tail_call_to_known_function() {
    let _guard = sleigh_runtime_discovery_lock();
    use super::instruction_boundaries::walk_function_boundaries;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    use fission_sleigh::runtime::RuntimeSleighFrontend;
    use std::collections::HashSet;

    // Layout:
    // Func 1:
    // 0x401000: jmp +0x10 -> 0x401012 (eb 10) - tail call to Func 2!
    // Func 2:
    // 0x401012: nop (90)
    // 0x401013: ret (c3)
    let mut bytes = vec![0xcc_u8; 0x1000];
    bytes[0] = 0xeb;
    bytes[1] = 0x10;
    bytes[0x12] = 0x90;
    bytes[0x13] = 0xc3;

    let binary = LoadedBinaryBuilder::new("tailcall-test.bin".to_string(), DataBuffer::Heap(bytes))
        .format("PE")
        .image_base(0x400000)
        .entry_point(0x401000)
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x401000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x1000,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("synthetic binary");

    let load_spec = binary.load_spec().expect("load spec");
    let frontend = RuntimeSleighFrontend::new_for_load_spec(load_spec).expect("frontend");

    // 0x401012 is known as a separate function!
    let known_functions = HashSet::from([0x401000, 0x401012]);
    let boundaries = walk_function_boundaries(
        &binary,
        &frontend,
        0x401000,
        &known_functions,
        &executable_ranges(&binary),
        &super::coverage_decode::DecodeCache::empty(),
    );
    let sweep = super::control_flow_scan::scan_executable_sections(&binary, &frontend);
    let entry_bytes = binary.view_bytes(0x401000, 15).unwrap();
    assert!(sweep.decodes.get(0x401000, entry_bytes, None).is_some());
    assert_eq!(
        walk_function_boundaries(
            &binary,
            &frontend,
            0x401000,
            &known_functions,
            &executable_ranges(&binary),
            &sweep.decodes,
        ),
        boundaries
    );

    assert!(
        boundaries.contains(&(0x401000, 0x401002)),
        "should contain initial jmp"
    );
    assert!(
        !boundaries.iter().any(|&(s, _)| s >= 0x401012),
        "must NOT envelope tail call target function"
    );
}

#[test]
fn walk_function_boundaries_coalesces_fallthrough_without_covering_a_branch_gap() {
    use super::instruction_boundaries::walk_function_boundaries;
    use fission_sleigh::runtime::RuntimeSleighFrontend;
    use std::collections::HashSet;
    use std::sync::Arc;

    let _guard = sleigh_runtime_discovery_lock();
    let mut binary = pe64_executable_shell();
    let start = binary.entry_point;
    let text = Arc::make_mut(&mut binary.data).to_mut_vec();
    // test eax,eax; jne +8; ret. The other return skips seven padding bytes.
    text[..5].copy_from_slice(&[0x85, 0xc0, 0x75, 0x08, 0xc3]);
    text[12] = 0xc3;
    let frontend = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().unwrap()).unwrap();
    let intervals = walk_function_boundaries(
        &binary,
        &frontend,
        start,
        &HashSet::from([start]),
        &executable_ranges(&binary),
        &super::coverage_decode::DecodeCache::empty(),
    );
    assert_eq!(intervals, [(start, start + 5), (start + 12, start + 13)]);
}

#[test]
fn walk_function_boundaries_terminates_on_noreturn_call() {
    let _guard = sleigh_runtime_discovery_lock();
    use super::instruction_boundaries::walk_function_boundaries;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    use fission_sleigh::runtime::RuntimeSleighFrontend;
    use std::collections::HashSet;

    // Layout:
    // 0x401000: call 0x401020 (e8 1b 00 00 00) -> calls ExitProcess
    // 0x401005: nop (90)  <-- dead code / data / next function; should NOT be enveloped!
    // 0x401006: ret (c3)
    // 0x401020: jmp [rip + 0x2fe0] -> IAT slot 0x404006 (ff 25 e0 2f 00 00)
    let mut bytes = vec![0xcc_u8; 0x1000];
    // call 0x401020 (rel = 0x401020 - 0x401005 = 0x1b)
    bytes[0] = 0xe8;
    bytes[1] = 0x1b;
    bytes[2] = 0x00;
    bytes[3] = 0x00;
    bytes[4] = 0x00;
    // dead code after noreturn:
    bytes[5] = 0x90; // NOP
    bytes[6] = 0xc3; // RET

    let binary = LoadedBinaryBuilder::new("noreturn-test.bin".to_string(), DataBuffer::Heap(bytes))
        .format("PE")
        .image_base(0x400000)
        .entry_point(0x401000)
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x401000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x1000,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_iat_symbol(0x401020, "KERNEL32.DLL!ExitProcess".to_string())
        .build()
        .expect("synthetic binary");

    let load_spec = binary.load_spec().expect("load spec");
    let frontend = RuntimeSleighFrontend::new_for_load_spec(load_spec).expect("frontend");

    let known_functions = HashSet::from([0x401000]);
    let boundaries = walk_function_boundaries(
        &binary,
        &frontend,
        0x401000,
        &known_functions,
        &executable_ranges(&binary),
        &super::coverage_decode::DecodeCache::empty(),
    );

    assert!(
        boundaries.contains(&(0x401000, 0x401005)),
        "should contain noreturn call instruction"
    );
    assert!(
        !boundaries.iter().any(|&(s, _)| s >= 0x401005),
        "must NOT fall through past noreturn call"
    );
}

fn arm_mixed_mode_fixture(name: &str) -> fission_loader::LoadedBinary {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-loader/fixtures")
        .join(name);
    fission_loader::LoadedBinary::from_file(&path).expect("load mixed ARM/Thumb fixture")
}

#[test]
fn a_thumb_pattern_hit_in_a_stripped_mixed_image_is_found_and_recorded_as_thumb() {
    // arm_a/b/c are ARM and thumb_a/b/c are Thumb; no symbols survive. The ARM
    // prologue patterns find the ARM functions. `thumb_c` opens `push {..., lr}`
    // and matches a Thumb pattern, which sets TMode: validated as ARM it is
    // rejected, validated as Thumb it is a function start.
    let mut binary = arm_mixed_mode_fixture("arm_mixed_mode_stripped.elf");
    assert!(binary.inner().low_bit_mode_starts.is_empty());
    discover_functions_with_runtime(&mut binary);
    let thumb_c = 0x201f4;
    assert!(
        binary.functions.iter().any(|f| f.address == thumb_c),
        "thumb_c was not discovered"
    );
    assert!(binary.runs_in_low_bit_mode(thumb_c));
    // The ARM functions found by the same scan stay ARM.
    for arm in [0x20140, 0x201b0, 0x20214] {
        assert!(!binary.runs_in_low_bit_mode(arm), "{arm:#x}");
    }
}

#[test]
fn a_stripped_thumb_entry_image_finds_its_other_functions_as_thumb() {
    // An ARMv7-A image with a Thumb entry and no symbols: nothing marks its
    // other functions. Read as ARM, the calls between them are never seen.
    const TEXT: u64 = 0x10000;
    let mut code = [0u16; 32];
    // 0x10000: push {r4,lr}; bl 0x10010; b .
    code[0..4].copy_from_slice(&[0xb510, 0xf000, 0xf805, 0xe7fe]);
    // 0x10010: push {r4,lr}; bl 0x10020; movs r0,#0; pop {r4,pc}
    code[8..13].copy_from_slice(&[0xb510, 0xf000, 0xf805, 0x2000, 0xbd10]);
    // 0x10020: movs r0,#7; movs r1,#1; adds r0,r0,r1; bx lr
    code[16..20].copy_from_slice(&[0x2007, 0x2101, 0x1840, 0x4770]);
    let bytes: Vec<u8> = code.iter().flat_map(|half| half.to_le_bytes()).collect();
    let size = bytes.len() as u64;
    let mut binary =
        LoadedBinaryBuilder::new("thumb-entry.bin".to_string(), DataBuffer::Heap(bytes))
            .format("ELF")
            .entry_point(TEXT | 1)
            .arch_spec("ARM:LE:32:v8")
            .architecture(fission_core::architecture::ArchitectureDescriptor {
                processor: "ARM".into(),
                endian: "little".into(),
                bitness: 32,
                variant: "v8".into(),
                abi: None,
                raw_machine: "EM_ARM".into(),
            })
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: TEXT,
                virtual_size: size,
                file_offset: 0,
                file_size: size,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("synthetic ARM binary");

    let _guard = sleigh_runtime_discovery_lock();
    discover_functions_with_runtime(&mut binary);
    let frontend = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().expect("load spec"))
        .expect("ARM runtime");
    let found: Vec<u64> = binary.functions.iter().map(|f| f.address).collect();
    for address in [TEXT + 0x10, TEXT + 0x20] {
        assert!(
            found.contains(&address),
            "{address:#x} was not discovered: {found:x?}"
        );
        assert_eq!(
            crate::analysis::decode_context_for_address(&binary, &frontend, address, None),
            frontend.low_bit_code_mode_override(),
            "{address:#x} does not decode as Thumb"
        );
    }
}

#[test]
fn a_symbol_marked_thumb_function_decodes_as_thumb_not_as_arm() {
    // thumb_a at 0x20188: the same bytes read as ARM are nonsense (this is what
    // decompiled to calls into unmapped addresses before the mode was kept).
    let binary = arm_mixed_mode_fixture("arm_mixed_mode.elf");
    let frontend = fission_sleigh::runtime::RuntimeSleighFrontend::new_for_load_spec(
        binary.load_spec().expect("load spec"),
    )
    .expect("ARM runtime");
    let address = 0x20188;
    let bytes = binary.view_bytes(address, 16).expect("bytes");
    let mnemonics = |decoded: Vec<fission_sleigh::runtime::DecodedInstruction>| {
        decoded
            .into_iter()
            .map(|instruction| instruction.mnemonic)
            .collect::<Vec<_>>()
    };

    let as_arm = mnemonics(
        frontend
            .decode_window_no_pcode(bytes, address, 3)
            .expect("arm"),
    );
    let thumb_context = frontend.low_bit_code_mode_override();
    let as_thumb = mnemonics(
        frontend
            .decode_window_no_pcode_in_context(bytes, address, 3, thumb_context)
            .expect("thumb"),
    );
    assert_ne!(
        as_arm, as_thumb,
        "the two readings must differ for this to prove anything"
    );

    let context = crate::analysis::decode_context_for_address(&binary, &frontend, address, None);
    let chosen = mnemonics(
        frontend
            .decode_window_no_pcode_in_context(bytes, address, 3, context)
            .expect("chosen"),
    );
    assert_eq!(chosen, as_thumb);

    // An ARM function of the same image still decodes as ARM.
    let arm_address = 0x201b0;
    let arm_bytes = binary.view_bytes(arm_address, 16).expect("bytes");
    let context =
        crate::analysis::decode_context_for_address(&binary, &frontend, arm_address, None);
    assert!(context.is_none());
    let arm_chosen = frontend
        .decode_window_no_pcode_in_context(arm_bytes, arm_address, 3, context)
        .expect("arm function");
    let arm_plain = frontend
        .decode_window_no_pcode(arm_bytes, arm_address, 3)
        .expect("arm function plain");
    assert_eq!(mnemonics(arm_chosen), mnemonics(arm_plain));
}

#[test]
fn a_code_pointer_with_the_mode_bit_set_is_a_thumb_function_start() {
    // `fn_table` in .rodata holds 0x20249: thumb_d (0x20248) with the ABI's
    // Thumb bit. The scan strips the bit to find the function, validates it in
    // Thumb, and says it is one.
    let binary = arm_mixed_mode_fixture("arm_mixed_mode_stripped.elf");
    let frontend = fission_sleigh::runtime::RuntimeSleighFrontend::new_for_load_spec(
        binary.load_spec().expect("load spec"),
    )
    .expect("ARM runtime");
    let executable_ranges = super::ranges::executable_ranges(&binary);
    // The functions thumb_d calls are already known, as they would be from
    // earlier scans.
    let known: std::collections::HashSet<u64> = [0x20140, 0x20188, 0x201b0].into();
    let found = super::data_references::scan_data_code_pointers(
        &binary,
        &frontend,
        &executable_ranges,
        &known,
        None,
        &super::coverage_decode::DecodeCache::empty(),
    );
    let thumb_d = found
        .iter()
        .find(|start| start.address == 0x20248)
        .unwrap_or_else(|| panic!("thumb_d was not found among {found:?}"));
    assert!(thumb_d.low_bit_mode);
    assert!(
        found.iter().all(|start| start.address & 1 == 0),
        "no returned address keeps the mode bit: {found:?}"
    );
}

/// A boundary probe looks at the two bytes ending at the last non-padding byte
/// before a candidate. When that byte opens a section, the byte before it is the
/// last one of the previous section, so the window comes back one byte long.
/// The probe must read it as "no indirect jump here", not index past it.
#[test]
fn strict_boundary_probe_survives_a_window_cut_by_the_section_start() {
    use super::instruction_boundaries::is_plausible_function_boundary;

    let mut bytes = vec![0xcc_u8; 0x20];
    bytes[0x0f] = 0xff; // last byte of the first section: an `FF` opcode with no ModRM in reach
    bytes[0x10] = 0x55; // first byte of the second section, `push rbp`
    let section = |name: &str, va: u64, file_offset: u64| SectionInfo {
        name: name.to_string(),
        virtual_address: va,
        virtual_size: 0x10,
        file_offset,
        file_size: 0x10,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    };
    let binary = LoadedBinaryBuilder::new("split-text.bin".to_string(), DataBuffer::Heap(bytes))
        .format("ELF")
        .image_base(0x400000)
        .entry_point(0x401000)
        .arch_spec("x86:LE:64:default")
        .architecture(fission_core::architecture::ArchitectureDescriptor {
            processor: "x86".into(),
            endian: "little".into(),
            bitness: 64,
            variant: "default".into(),
            abi: None,
            raw_machine: "x86_64".into(),
        })
        .add_section(section(".text", 0x401000, 0))
        .add_section(section(".text.cold", 0x401010, 0x10))
        .build()
        .expect("synthetic binary");

    assert!(!is_plausible_function_boundary(&binary, None, 0x401011));
}

#[test]
fn scan_data_references_decodes_big_endian_pointers() {
    let mut bytes = vec![0u8; 0x200];
    // .text at 0x1000..0x1020:
    //   0x1000: blr (0x4e80_0020) -- known callee & strict terminator before 0x1004
    //   0x1004: bl 0x1000 (0x4bff_fffd) -- call to known function so `has_call_to_valid` holds
    //   0x1008: blr (0x4e80_0020)
    bytes[0x00..0x04].copy_from_slice(&0x4e80_0020u32.to_be_bytes());
    bytes[0x04..0x08].copy_from_slice(&0x4bff_fffdu32.to_be_bytes());
    bytes[0x08..0x0c].copy_from_slice(&0x4e80_0020u32.to_be_bytes());
    // .rodata at 0x2000: big-endian pointer to 0x1004
    bytes[0x100..0x104].copy_from_slice(&0x1004u32.to_be_bytes());

    let binary = LoadedBinaryBuilder::new("be_data_ref.elf".to_string(), DataBuffer::Heap(bytes))
        .format("ELF")
        .entry_point(0x1000)
        .arch_spec("PowerPC:BE:32:default")
        .architecture(fission_core::architecture::ArchitectureDescriptor {
            processor: "PowerPC".into(),
            endian: "big".into(),
            bitness: 32,
            variant: "default".into(),
            abi: None,
            raw_machine: "EM_PPC".into(),
        })
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x20,
            file_offset: 0,
            file_size: 0x20,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_section(SectionInfo {
            name: ".rodata".to_string(),
            virtual_address: 0x2000,
            virtual_size: 0x20,
            file_offset: 0x100,
            file_size: 0x20,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("be ELF");

    let frontend = fission_sleigh::runtime::RuntimeSleighFrontend::new_for_load_spec(
        binary.load_spec().expect("load spec"),
    )
    .expect("PowerPC runtime");
    let executable_ranges = super::ranges::executable_ranges(&binary);
    let known: std::collections::HashSet<u64> = [0x1000].into();
    let found = super::data_references::scan_data_code_pointers(
        &binary,
        &frontend,
        &executable_ranges,
        &known,
        None,
        &super::coverage_decode::DecodeCache::empty(),
    );
    assert!(
        found.iter().any(|s| s.address == 0x1004),
        "expected big-endian .rodata pointer 0x1004 in {found:?}"
    );
}

#[test]
fn the_executable_sweep_finds_the_same_targets_at_every_rayon_pool_size() {
    // The sweep splits each section into chunks and decodes them in parallel,
    // each from its own first byte, so the partition decides what it finds.
    // It must not follow the pool size. This image is sized so that the old
    // `total / (4 * threads)` rule made 65,537-byte chunks at one thread: on
    // Thumb, which steps by two bytes, the chunks starting at odd addresses
    // decoded nothing real, and one thread found half the calls three did.
    use fission_loader::loader::types::ArchitectureDescriptor;
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    const TEXT: u64 = 0x0800_0000;
    const SIZE: usize = 4 * 65_537;
    // `bl` to the next instruction (T1: S=0, J1=J2=1, imm=0), so every
    // instruction has a call target of its own.
    let bytes: Vec<u8> = std::iter::repeat([0x00, 0xf0, 0x00, 0xf8])
        .take(SIZE / 4)
        .flatten()
        .collect();
    let binary = LoadedBinaryBuilder::new("thumb-sweep.bin".to_string(), DataBuffer::Heap(bytes))
        .format("ELF")
        .entry_point(TEXT | 1) // Thumb entry in an explicit M-profile image
        .arch_spec("ARM:LE:32:v8-m")
        .architecture(ArchitectureDescriptor {
            processor: "ARM".to_string(),
            endian: "little".to_string(),
            bitness: 32,
            variant: "v8-m".to_string(),
            abi: None,
            raw_machine: "EM_ARM".to_string(),
        })
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: TEXT,
            virtual_size: SIZE as u64,
            file_offset: 0,
            file_size: SIZE as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("Thumb image");

    let _guard = sleigh_runtime_discovery_lock();
    let frontend = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().expect("load spec"))
        .expect("ARM runtime");
    let sweep = |threads: usize| {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .expect("rayon pool");
        let found =
            pool.install(|| super::control_flow_scan::scan_executable_sections(&binary, &frontend));
        (
            found.decoded_instruction_count,
            found.call_targets,
            found.jump_targets,
            found.jump_edges,
        )
    };
    let one = sweep(1);
    let expected: Vec<u64> = (1..=SIZE as u64 / 4).map(|i| TEXT + 4 * i).collect();
    let missed: Vec<_> = expected
        .iter()
        .filter(|t| one.1.binary_search(t).is_err())
        .collect();
    let extra: Vec<_> = one
        .1
        .iter()
        .filter(|t| expected.binary_search(t).is_err())
        .collect();
    assert!(
        missed.is_empty() && extra.is_empty(),
        "one thread: {} calls missed (first {:x?}), {} extra (first {:x?})",
        missed.len(),
        missed.first(),
        extra.len(),
        extra.first()
    );
    assert!(
        one == sweep(3),
        "one and three threads found different targets"
    );
}

/// Candidate validation takes an instruction the sweep decoded from the same
/// bytes in the same context instead of decoding it again, and only then.
#[test]
fn candidate_validation_reuses_a_swept_instruction_only_in_the_sweeps_context() {
    use super::candidate_validation::validate_subroutine_candidate_in_context;
    use super::coverage_decode::{DecodeCache, SweptInstruction, SweptRun};
    use fission_sleigh::runtime::{PackedContextOverride, RuntimeSleighFrontend};
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;

    let _guard = sleigh_runtime_discovery_lock();
    let mut binary = pe64_executable_shell();
    let entry = binary.entry_point;
    // jmp far outside the image: decoded, the candidate is invalid.
    Arc::make_mut(&mut binary.data).to_mut_vec()[..5]
        .copy_from_slice(&[0xe9, 0x00, 0x00, 0x00, 0x40]);
    let frontend = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().unwrap()).unwrap();
    let window = binary.view_bytes(entry, 15).unwrap();
    // A sentinel the sweep "decoded" there: a one-byte return.
    let ret = frontend
        .decode_single_no_pcode(&[0xc3], entry, None)
        .unwrap();
    let sentinel = SweptInstruction::from_decoded(&ret).unwrap();
    let run = || {
        let mut run = SweptRun::new(entry, window);
        run.push(entry, window.as_ptr() as usize, 1, &sentinel);
        vec![run]
    };
    let validate = |decodes: &DecodeCache| {
        validate_subroutine_candidate_in_context(
            &binary,
            &frontend,
            entry,
            1,
            4000,
            true,
            &HashSet::new(),
            &mut HashMap::new(),
            None,
            None,
            decodes,
        )
        .0
    };

    assert!(
        !validate(&DecodeCache::empty()),
        "the jmp out of the image is invalid"
    );
    let same_context = DecodeCache::new(None, run(), 0);
    assert!(validate(&same_context), "the swept return is used");
    assert_eq!(same_context.decode_count(), 0, "and nothing is decoded");
    let other_context = DecodeCache::new(Some(PackedContextOverride::default()), run(), 0);
    assert!(
        !validate(&other_context),
        "a sweep in another context is not used"
    );
    assert_eq!(other_context.decode_count(), 1);
}

/// The swept record keeps only what its two readers use; both views it gives
/// back match what they computed from the full instruction.
#[test]
fn a_swept_instruction_gives_validation_and_coverage_the_same_view_as_the_decode() {
    use super::coverage_decode::{CoverageInstruction, SweptInstruction};
    use fission_sleigh::runtime::{DecodedFlowKind, DecodedReferenceKind, RuntimeSleighFrontend};

    let _guard = sleigh_runtime_discovery_lock();
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    // call rel32; call [rip+x]; jne rel8; mov rax,[rip+x]; jmp rel8; nop; ret
    let bytes = [
        0xe8, 0x10, 0x00, 0x00, 0x00, 0xff, 0x15, 0x20, 0x00, 0x00, 0x00, 0x75, 0x02, 0x48, 0x8b,
        0x05, 0x30, 0x00, 0x00, 0x00, 0xeb, 0x00, 0x90, 0xc3,
    ];
    let decoded = frontend
        .decode_window_no_pcode(&bytes, 0x401000, usize::MAX)
        .unwrap();
    assert_eq!(decoded.len(), 7);
    let kinds: Vec<DecodedFlowKind> = decoded.iter().map(|i| i.flow_kind).collect();
    assert!(kinds.contains(&DecodedFlowKind::Call));
    assert!(kinds.contains(&DecodedFlowKind::ConditionalJump));
    for inst in &decoded {
        let swept = SweptInstruction::from_decoded(inst).unwrap();
        assert_eq!(
            swept.coverage(),
            CoverageInstruction::from_decoded(inst),
            "{inst:?}"
        );
        // What candidate validation computed from the full instruction.
        let call_target = (inst.flow_kind == DecodedFlowKind::Call)
            .then(|| {
                inst.direct_target.or_else(|| {
                    inst.references.iter().find_map(|r| match r.kind {
                        DecodedReferenceKind::CallTarget
                        | DecodedReferenceKind::RipRelativeAddress => Some(r.target),
                        _ => None,
                    })
                })
            })
            .flatten();
        assert_eq!(swept.call_target(), call_target, "{inst:?}");
        assert_eq!(swept.length as usize, inst.length);
        assert_eq!(swept.direct_target, inst.direct_target);
        assert_eq!(
            swept.mnemonic_rejected,
            inst.mnemonic.is_empty() || inst.mnemonic.to_lowercase() == "invalid"
        );
    }
}

/// A swept row comes back as the instruction it packed, targets included, and
/// only to a decode at the same address reading the same bytes in place.
#[test]
fn a_swept_run_gives_back_each_instruction_it_packed_and_only_from_its_own_bytes() {
    use super::coverage_decode::{DecodeCache, SweptInstruction, SweptRun};
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    let _guard = sleigh_runtime_discovery_lock();
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").unwrap();
    // call rel32; call [rip+x]; jne rel8; mov rax,[rip+x]; jmp rel8; nop; ret
    let bytes = [
        0xe8, 0x10, 0x00, 0x00, 0x00, 0xff, 0x15, 0x20, 0x00, 0x00, 0x00, 0x75, 0x02, 0x48, 0x8b,
        0x05, 0x30, 0x00, 0x00, 0x00, 0xeb, 0x00, 0x90, 0xc3,
    ];
    let decoded = frontend
        .decode_window_no_pcode_with_read_prefixes(&bytes, 0x401000, usize::MAX, None, true)
        .unwrap();
    assert_eq!(decoded.len(), 7);
    let mut run = SweptRun::new(0x401000, &bytes);
    let mut offset = 0;
    for (inst, prefix) in &decoded {
        let swept = SweptInstruction::from_decoded(inst).unwrap();
        run.push(
            inst.address,
            bytes.as_ptr() as usize + offset,
            prefix.unwrap(),
            &swept,
        );
        offset += inst.length;
    }
    let cache = DecodeCache::new(None, vec![run], 0);
    assert_eq!(cache.len(), 7);
    let mut offset = 0;
    for (inst, prefix) in &decoded {
        let window = &bytes[offset..];
        assert_eq!(
            cache.get(inst.address, window, None),
            SweptInstruction::from_decoded(inst),
            "{inst:?}"
        );
        let short = &window[..prefix.unwrap() - 1];
        assert_eq!(cache.get(inst.address, short, None), None, "read past it");
        let copy = window.to_vec();
        assert_eq!(cache.get(inst.address, &copy, None), None, "other bytes");
        offset += inst.length;
    }
    assert_eq!(
        cache.get(0x401001, &bytes[1..], None),
        None,
        "mid-instruction"
    );
    assert_eq!(cache.decode_count(), 0);
}

/// Function discovery decodes each instruction about once.
///
/// The sweep decodes the executable bytes, and every later pass -- candidate
/// validation for each scanner, the coverage walk, the boundary and
/// contiguity checks -- reads the sweep's instructions instead of decoding
/// them again. Before they shared one cache, this Go binary took 138,722
/// decodes for 125,564 swept instructions (the data-pointer validation and the
/// later coverage walks decoded on their own), and a large x86-64 image 5.8
/// decodes per swept instruction.
#[test]
fn function_discovery_decodes_each_instruction_about_once() {
    let _guard = sleigh_runtime_discovery_lock();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-loader/fixtures/go_hello_linux_amd64.elf");
    let mut binary = fission_loader::LoadedBinary::from_file(&path).unwrap();
    let report = super::discover_functions_with_runtime(&mut binary);
    let swept = report.decoded_instruction_count;
    assert!(swept > 100_000, "{report:?}");
    assert!(report.accepted_function_count > 0, "{report:?}");
    assert!(
        report.decode_count <= swept + swept / 50,
        "{} decodes for {swept} swept instructions",
        report.decode_count
    );
}

/// Outside the sweep, which fills it, every decode in function discovery asks
/// [`DecodeCache`](super::coverage_decode::DecodeCache): a pass that called the
/// frontend itself would decode the image again, unseen by the decode count.
#[test]
fn every_discovery_decode_after_the_sweep_goes_through_the_decode_cache() {
    let sources = [
        (
            "candidate_validation.rs",
            include_str!("candidate_validation.rs"),
        ),
        ("data_references.rs", include_str!("data_references.rs")),
        ("ghidra_patterns.rs", include_str!("ghidra_patterns.rs")),
        (
            "instruction_boundaries.rs",
            include_str!("instruction_boundaries.rs"),
        ),
        ("load_config.rs", include_str!("load_config.rs")),
        ("msvc_eh.rs", include_str!("msvc_eh.rs")),
        ("pipeline.rs", include_str!("pipeline.rs")),
        ("ranges.rs", include_str!("ranges.rs")),
        ("tail_calls.rs", include_str!("tail_calls.rs")),
        ("targets.rs", include_str!("targets.rs")),
        ("thumb.rs", include_str!("thumb.rs")),
    ];
    let mut offenders = Vec::new();
    for (name, source) in sources {
        let code = source.split("#[cfg(test)]\nmod tests").next().unwrap();
        // Join method chains split across lines, and drop comments.
        let code: String = code
            .lines()
            .map(|line| line.split("//").next().unwrap().trim())
            .collect::<Vec<_>>()
            .join("\n")
            .replace("\n.", ".");
        for (at, _) in code.match_indices(".decode_") {
            let method = code[at + 1..]
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap();
            if !code[at + 1 + method.len()..].starts_with('(') {
                continue; // a field, such as `decode_count`
            }
            let receiver = code[..at]
                .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap();
            if receiver != "decodes" {
                offenders.push(format!("{name}: {receiver}.{method}("));
            }
        }
    }
    assert!(offenders.is_empty(), "{offenders:#?}");
}

/// ARM words, little-endian, for the synthetic PLT below.
fn arm_words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// `add ip, pc, #0; add ip, ip, #0x1000; ldr pc, [ip, #4]!` -- GNU ld's ARM
/// PLT entry. At `stub` it jumps through the slot `stub + 8 + 0x1004`.
const ARM_PLT_STUB: [u32; 3] = [0xe28f_c600, 0xe28c_ca01, 0xe5bc_f004];
const ARM_MOV_R0_5: u32 = 0xe3a0_0005;

/// A synthetic ARM ELF image with four runs in `.plt` at 0x10000:
/// a PLT stub for `puts`; a wrapper that sets `r0` and then jumps through
/// `system`'s slot; a stub whose slot carries no import relocation; and a
/// Thumb entry into a stub for `free`.
fn arm_plt_shell(entry_point: u64) -> fission_loader::LoadedBinary {
    let mut words = Vec::new();
    words.extend(ARM_PLT_STUB); // 0x10000 -> slot 0x1100c
    words.push(0); // 0x1000c
    words.push(ARM_MOV_R0_5); // 0x10010
    words.extend(ARM_PLT_STUB); // 0x10014 -> slot 0x11020
    words.extend([0, 0, 0, 0]); // 0x10020..0x10030
    words.extend(ARM_PLT_STUB); // 0x10030 -> slot 0x1103c (no relocation)
    words.push(0); // 0x1003c
    words.push(0x46c0_4778); // 0x10040: Thumb `bx pc; nop`, into ARM at 0x10044
    words.extend(ARM_PLT_STUB); // 0x10044 -> slot 0x11050
    let mut bytes = arm_words(&words);
    bytes.resize(0x100, 0);
    LoadedBinaryBuilder::new("arm-plt.bin".to_string(), DataBuffer::Heap(bytes))
        .format("ELF")
        .image_base(0x10000)
        .entry_point(entry_point)
        .arch_spec("ARM:LE:32:v8")
        .architecture(fission_core::architecture::ArchitectureDescriptor {
            processor: "ARM".into(),
            endian: "little".into(),
            bitness: 32,
            variant: "v8".into(),
            abi: None,
            raw_machine: "ARM".into(),
        })
        .is_64bit(false)
        .add_section(SectionInfo {
            name: ".plt".to_string(),
            virtual_address: 0x10000,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0x100,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_iat_symbol(0x1100c, "puts".to_string())
        .add_iat_symbol(0x11020, "system".to_string())
        .add_iat_symbol(0x11050, "free".to_string())
        .build()
        .expect("synthetic ARM binary")
}

fn import_thunk_slot_at(binary: &fission_loader::LoadedBinary, address: u64) -> Option<u64> {
    use super::targets::{ThunkAbi, import_thunk_slot};
    let frontend = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().expect("load spec"))
        .expect("frontend");
    let abi = ThunkAbi::for_binary(binary);
    import_thunk_slot(
        binary,
        &frontend,
        &abi,
        address,
        &super::coverage_decode::DecodeCache::empty(),
    )
    .map(|(slot, _)| slot)
}

/// The slot comes out of the lifted p-code of all three instructions: the
/// first reads the program counter, the last loads through the sum.
#[test]
fn an_arm_plt_stub_is_a_thunk_through_its_jump_slot() {
    let _guard = sleigh_runtime_discovery_lock();
    let binary = arm_plt_shell(0x10000);
    assert_eq!(import_thunk_slot_at(&binary, 0x10000), Some(0x1100c));
}

/// Setting `r0` passes an argument: the run is `system(5)`, not `system`.
/// The same three stub instructions without it are a thunk.
#[test]
fn a_run_that_sets_an_argument_register_before_the_jump_is_not_a_thunk() {
    let _guard = sleigh_runtime_discovery_lock();
    let binary = arm_plt_shell(0x10000);
    assert!(super::targets::ThunkAbi::for_binary(&binary).knows_convention());
    assert_eq!(import_thunk_slot_at(&binary, 0x10010), None);
    assert_eq!(import_thunk_slot_at(&binary, 0x10014), Some(0x11020));
}

/// `push rbp; mov rbp, rsp; nop; nop; ret` at 0x401000 and a thunk to `puts`,
/// `jmp [0x401020]`, at 0x401010.
fn x86_function_and_thunk() -> LoadedBinary {
    let mut code = vec![0x55, 0x48, 0x89, 0xe5, 0x90, 0x90, 0xc3];
    code.resize(0x10, 0xcc);
    code.extend([0xff, 0x25, 0x0a, 0x00, 0x00, 0x00]);
    code.resize(0x40, 0xcc);
    LoadedBinaryBuilder::new("thunk.bin".to_string(), DataBuffer::Heap(code))
        .format("ELF")
        .entry_point(0x40_1000)
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x40_1000,
            virtual_size: 0x40,
            file_offset: 0,
            file_size: 0x40,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_iat_symbol(0x40_1020, "puts".to_string())
        .build()
        .expect("synthetic binary")
}

/// The import slots of the thunks at `addresses`, asked for twice, and how many
/// instructions each time decoded.
fn ask_for_thunks_twice(
    binary: &LoadedBinary,
    addresses: [u64; 2],
    swept: bool,
) -> ([Option<u64>; 2], [usize; 2]) {
    let frontend = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().expect("load spec"))
        .expect("frontend");
    let abi = super::targets::ThunkAbi::for_binary(binary);
    let decodes = if swept {
        super::control_flow_scan::scan_executable_sections(binary, &frontend).decodes
    } else {
        super::coverage_decode::DecodeCache::empty()
    };
    let ask = || {
        let before = decodes.decode_count();
        let slots = addresses.map(|address| {
            super::targets::import_thunk_slot(binary, &frontend, &abi, address, &decodes)
                .map(|(slot, _)| slot)
        });
        (slots, decodes.decode_count() - before)
    };
    let ((first, lifted), (second, again)) = (ask(), ask());
    assert_eq!(first, second);
    (first, [lifted, again])
}

/// Several stages of discovery ask about one address, and most of what they
/// ask about is no thunk.
#[test]
fn an_address_that_is_no_thunk_is_lifted_once() {
    let _guard = sleigh_runtime_discovery_lock();
    let binary = x86_function_and_thunk();
    let (slots, [first, again]) = ask_for_thunks_twice(&binary, [0x40_1000, 0x40_1000], false);
    assert_eq!(slots, [None, None]);
    assert!(first > 0);
    assert_eq!(again, 0);
    let (slots, _) = ask_for_thunks_twice(&binary, [0x40_1010, 0x40_1010], false);
    assert_eq!(slots, [Some(0x40_1020); 2]);
}

/// A start found meanwhile can change the mode an ARM address is read in first,
/// so no answer is kept.
#[test]
fn a_thunk_of_a_two_mode_image_is_lifted_again() {
    let _guard = sleigh_runtime_discovery_lock();
    let (slots, [first, again]) =
        ask_for_thunks_twice(&arm_plt_shell(0x10000), [0x10000, 0x10010], false);
    assert_eq!(slots, [Some(0x1100c), None]);
    assert!(first > 0);
    assert_eq!(again, first);
}

/// What the sweep decoded says that no jump follows an ordinary function's
/// first instructions. Only the thunk is lifted.
#[test]
fn a_swept_run_without_a_jump_is_not_lifted_as_a_thunk() {
    let _guard = sleigh_runtime_discovery_lock();
    let binary = x86_function_and_thunk();
    let (slots, lifted) = ask_for_thunks_twice(&binary, [0x40_1000, 0x40_1000], true);
    assert_eq!((slots, lifted), ([None, None], [0, 0]));
    let (slots, [first, _]) = ask_for_thunks_twice(&binary, [0x40_1000, 0x40_1010], true);
    assert_eq!(slots, [None, Some(0x40_1020)]);
    assert!(first > 0);
}

#[test]
fn a_jump_through_a_slot_without_an_import_relocation_is_not_an_import_thunk() {
    let _guard = sleigh_runtime_discovery_lock();
    let binary = arm_plt_shell(0x10000);
    assert_eq!(import_thunk_slot_at(&binary, 0x10030), None);
}

/// An odd entry point carries Thumb evidence, but the PLT can contain ARM
/// code that a Thumb `blx` enters. The stub is still found in ARM mode.
#[test]
fn an_arm_plt_stub_in_a_thumb_image_is_found_in_arm_mode() {
    let _guard = sleigh_runtime_discovery_lock();
    let binary = arm_plt_shell(0x10001);
    assert!(!binary.executes_thumb());
    assert!(binary.holds_low_bit_mode_code());
    assert_eq!(import_thunk_slot_at(&binary, 0x10000), Some(0x1100c));
    assert_eq!(import_thunk_slot_at(&binary, 0x10010), None);
}

/// A Thumb tail call cannot change mode, so a Thumb-2 image's PLT puts
/// `bx pc; nop` before an ARM stub. The constant jump is followed into the
/// stub, in either image mode.
#[test]
fn a_thumb_entry_into_an_arm_plt_stub_is_a_thunk_through_its_slot() {
    let _guard = sleigh_runtime_discovery_lock();
    for entry_point in [0x10000, 0x10001] {
        let binary = arm_plt_shell(entry_point);
        assert_eq!(
            import_thunk_slot_at(&binary, 0x10040),
            Some(0x11050),
            "entry {entry_point:#x}"
        );
    }
}

/// `-fno-plt` code calls through the GOT directly, so a function can end in
/// the same `jmp [rip+slot]` a thunk is: with `mov edi, 5` before it, it is
/// a wrapper that passes its own argument.
#[test]
fn an_x86_64_jump_through_a_slot_after_setting_an_argument_is_not_a_thunk() {
    let _guard = sleigh_runtime_discovery_lock();
    let mut bytes = vec![0xcc; 0x1000];
    // 0x401140: jmp [rip+0x1ba] -> slot 0x401300
    bytes[0x140..0x146].copy_from_slice(&[0xff, 0x25, 0xba, 0x01, 0x00, 0x00]);
    // 0x401150: mov edi, 5; jmp [rip+0x1a5] -> slot 0x401300
    bytes[0x150..0x155].copy_from_slice(&[0xbf, 0x05, 0x00, 0x00, 0x00]);
    bytes[0x155..0x15b].copy_from_slice(&[0xff, 0x25, 0xa5, 0x01, 0x00, 0x00]);
    let binary = LoadedBinaryBuilder::new("x64-thunk.bin".to_string(), DataBuffer::Heap(bytes))
        .format("ELF")
        .load_spec(fission_core::architecture::BinaryLoadSpec::new(
            "ELF",
            0x400000,
            "x86:LE:64:default",
            "gcc",
            "unit-test",
        ))
        .image_base(0x400000)
        .entry_point(0x401000)
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x401000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0x1000,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_iat_symbol(0x401300, "target".to_string())
        .build()
        .expect("synthetic binary");
    // The System V convention is what rejects the wrapper, not a missing one.
    assert!(super::targets::ThunkAbi::for_binary(&binary).knows_convention());
    assert_eq!(import_thunk_slot_at(&binary, 0x401140), Some(0x401300));
    assert_eq!(import_thunk_slot_at(&binary, 0x401150), None);
}

/// `fission-loader/fixtures/arm_dyn_plt.c`, built ARM and Thumb. Every stub a
/// call or tail call enters is named after the import its slot's
/// `R_ARM_JUMP_SLOT` binds, at the stub's own address. Addresses and names
/// are `llvm-objdump -d`'s `<name@plt>` labels on the call instructions.
/// The Thumb build's calls are `blx` from Thumb functions the ARM-mode sweep
/// cannot read; the coverage walk that decodes them in Thumb sees the calls.
#[test]
fn every_called_arm_plt_stub_is_named_after_its_import() {
    let _guard = sleigh_runtime_discovery_lock();
    let called = [
        (0x458, "strcpy"),
        (0x464, "puts"),
        (0x470, "__cxa_finalize"),
        (0x47c, "system"),
        (0x488, "__stack_chk_fail"),
        (0x494, "__deregister_frame_info"),
        (0x4a0, "__libc_start_main"),
        (0x4ac, "strlen"),
    ];
    for fixture in ["arm_dyn_plt_arm.elf", "arm_dyn_plt_thumb.elf"] {
        let mut binary = arm_mixed_mode_fixture(fixture);
        discover_functions_with_runtime(&mut binary);
        for (address, name) in called {
            let function = binary.function_at(address);
            assert_eq!(
                function.map(|function| function.name.as_str()),
                Some(name),
                "{fixture} {address:#x}"
            );
            let function = function.expect("named above");
            assert!(function.is_thunk_like, "{fixture} {address:#x}");
            assert_eq!(function.kind.as_deref(), Some("import_thunk"));
        }
        // Named, the stub is the no-return import, so a call to it ends its
        // block instead of falling into the literal pool after it.
        let no_return = crate::analysis::noreturn::no_return_functions_for(&binary);
        assert!(no_return.contains(&0x488), "{fixture}: {no_return:?}");
    }
}

/// What the `.data` word of [`a32_pool_image`] points at, and how the code
/// before `h` reads.
#[derive(Clone, Copy)]
struct PoolImage {
    /// `f` loads its pool word PC-relatively; else the word is only bytes.
    load_literal: bool,
    /// The import `f`'s fail block calls through the PLT.
    fail_import: &'static str,
    /// The address the `.data` word holds.
    pointer: u64,
    /// The loop in `h`'s body, if any.
    h_loop: HLoop,
}

/// The loop [`a32_pool_image`] puts in `h`.
#[derive(Clone, Copy)]
enum HLoop {
    None,
    /// A conditional branch back to `h`'s own entry.
    ToEntry,
    /// A rotated loop: `h` jumps to the condition, which branches back to the
    /// loop head at [`POOL_IMAGE_H_LOOP_HEAD`].
    Rotated,
}

const POOL_IMAGE_H: u64 = 0x1_002c;
const POOL_IMAGE_SLOT_WORD: u64 = 0x1_0028;
const POOL_IMAGE_FAIL_BLOCK: u64 = 0x1_0024;
const POOL_IMAGE_H_LOOP_HEAD: u64 = 0x1_0034;
const POOL_IMAGE_G: u64 = 0x1_0040;

/// An A32 image laid out the way GCC lays out stack-protected functions:
///
/// ```text
/// 0x10000 stub: GNU ld PLT entry -> slot 0x1100c (`fail_import`)
/// 0x1000c f:    push {r4, lr}
/// 0x10010       ldr r0, [pc, #0x10]   ; the pool word at 0x10028 (or mov r0, #0)
/// 0x10014       cmp r0, #0
/// 0x10018       bne fail
/// 0x1001c       bl g
/// 0x10020       pop {r4, pc}
/// 0x10024 fail: bl stub               ; f's stack-check failure block
/// 0x10028       .word 0x440           ; f's literal pool: decodes as `andeq`
/// 0x1002c h:    push {r4, lr}         ; named only by the .data word
/// 0x10030       nop                   ; Rotated: b 0x10038
/// 0x10034       bl g                  ; Rotated: the loop head
/// 0x10038       nop                   ; ToEntry: bne h; Rotated: bne 0x10034
/// 0x1003c       pop {r4, pc}
/// 0x10040 g:    mov r0, #0; mov r1, r0; bx lr
/// ```
fn a32_pool_image(image: PoolImage) -> fission_loader::LoadedBinary {
    use fission_loader::loader::types::ArchitectureDescriptor;

    const NOP: u32 = 0xe1a0_0000; // mov r0, r0
    const TEXT: u64 = 0x1_0000;
    const DATA: u64 = 0x2_0000;
    let mut words: Vec<u32> = ARM_PLT_STUB.to_vec(); // 0x10000 -> slot 0x1100c
    words.extend([
        0xe92d_4010, // 0x1000c f: push {r4, lr}
        if image.load_literal {
            0xe59f_0010 // 0x10010 ldr r0, [pc, #0x10]
        } else {
            0xe3a0_0000 // 0x10010 mov r0, #0
        },
        0xe350_0000, // 0x10014 cmp r0, #0
        0x1a00_0001, // 0x10018 bne 0x10024
        0xeb00_0007, // 0x1001c bl g
        0xe8bd_8010, // 0x10020 pop {r4, pc}
        0xebff_fff5, // 0x10024 bl stub
        0x0000_0440, // 0x10028 pool word
        0xe92d_4010, // 0x1002c h: push {r4, lr}
        match image.h_loop {
            HLoop::Rotated => 0xea00_0000, // 0x10030 b 0x10038
            _ => NOP,                      // 0x10030
        },
        0xeb00_0001, // 0x10034 bl g
        match image.h_loop {
            HLoop::None => NOP,            // 0x10038
            HLoop::ToEntry => 0x1aff_fffb, // 0x10038 bne h
            HLoop::Rotated => 0x1aff_fffd, // 0x10038 bne 0x10034
        },
        0xe8bd_8010, // 0x1003c pop {r4, pc}
        0xe3a0_0000, // 0x10040 g: mov r0, #0
        0xe1a0_1000, // 0x10044 mov r1, r0
        0xe12f_ff1e, // 0x10048 bx lr
    ]);
    let text = arm_words(&words);
    let text_size = text.len() as u64;
    let mut bytes = text;
    bytes.resize(0x100, 0);
    bytes.extend((image.pointer as u32).to_le_bytes());
    LoadedBinaryBuilder::new("a32-literal-pool.bin".to_string(), DataBuffer::Heap(bytes))
        .format("ELF")
        .entry_point(TEXT)
        .arch_spec("ARM:LE:32:v8")
        .architecture(ArchitectureDescriptor {
            processor: "ARM".to_string(),
            endian: "little".to_string(),
            bitness: 32,
            variant: "v8".to_string(),
            abi: None,
            raw_machine: "EM_ARM".to_string(),
        })
        .is_64bit(false)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: TEXT,
            virtual_size: text_size,
            file_offset: 0,
            file_size: text_size,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_section(SectionInfo {
            name: ".data".to_string(),
            virtual_address: DATA,
            virtual_size: 4,
            file_offset: 0x100,
            file_size: 4,
            is_executable: false,
            is_readable: true,
            is_writable: true,
        })
        .add_iat_symbol(0x1100c, image.fail_import.to_string())
        .build()
        .expect("A32 image")
}

fn discovered_starts(image: PoolImage) -> Vec<u64> {
    let _guard = sleigh_runtime_discovery_lock();
    let mut binary = a32_pool_image(image);
    discover_functions_with_runtime(&mut binary);
    binary
        .functions
        .iter()
        .map(|function| function.address)
        .collect()
}

const POOL_IMAGE: PoolImage = PoolImage {
    load_literal: true,
    fail_import: "__stack_chk_fail",
    pointer: POOL_IMAGE_H,
    h_loop: HLoop::None,
};

/// A function placed after another's literal pool starts after data, not
/// after a return: the word before `h` is a pool slot that decodes as an
/// ordinary instruction, and the code before the pool ends in a call through
/// the PLT to `__stack_chk_fail`, which does not return. The sweep saw `f`
/// load the word PC-relatively, and the PLT stub's slot names the import, so
/// the boundary check steps over the pool to the call and the `.data` pointer
/// to `h` becomes a function. Stripped ARM firmware put most of its
/// handler-table functions behind exactly this shape, and none were found.
#[test]
fn a_code_pointer_target_after_a_literal_pool_is_a_function_start() {
    let starts = discovered_starts(POOL_IMAGE);
    assert!(starts.contains(&POOL_IMAGE_H), "h not among {starts:x?}");
}

/// Without the PC-relative load, nothing says the word before `h` is data
/// rather than the last instruction of code running into `h`.
#[test]
fn a_word_no_instruction_loads_is_not_taken_for_a_literal_pool() {
    let starts = discovered_starts(PoolImage {
        load_literal: false,
        ..POOL_IMAGE
    });
    assert!(!starts.contains(&POOL_IMAGE_H), "{starts:x?}");
    // The image itself decodes: g is still found from its calls.
    assert!(starts.contains(&POOL_IMAGE_G), "{starts:x?}");
}

/// A call to an import that returns falls through, so the pool after it does
/// not follow the end of `f`'s code and `h` is not proven to start anywhere.
#[test]
fn a_pool_after_a_call_that_returns_does_not_end_the_code_before_it() {
    let starts = discovered_starts(PoolImage {
        fail_import: "puts",
        ..POOL_IMAGE
    });
    assert!(!starts.contains(&POOL_IMAGE_H), "{starts:x?}");
}

/// A word an instruction loads as data is data, whatever it decodes as, and
/// even right after code that does not fall through.
#[test]
fn a_code_pointer_to_a_literal_slot_is_not_a_function_start() {
    let starts = discovered_starts(PoolImage {
        pointer: POOL_IMAGE_SLOT_WORD,
        ..POOL_IMAGE
    });
    assert!(!starts.contains(&POOL_IMAGE_SLOT_WORD), "{starts:x?}");
}

/// `f`'s fail block follows `f`'s return, so it sits where a function could
/// start, but `f` branches to it conditionally: it is a block of `f`. A data
/// word that happens to hold its address does not make it a function.
#[test]
fn a_code_pointer_to_a_conditional_branch_target_is_not_a_function_start() {
    let starts = discovered_starts(PoolImage {
        pointer: POOL_IMAGE_FAIL_BLOCK,
        ..POOL_IMAGE
    });
    assert!(!starts.contains(&POOL_IMAGE_FAIL_BLOCK), "{starts:x?}");
}

/// A conditional branch back to a function's own entry (a loop, or a tail
/// call to itself) goes to a real start: only a forward branch makes its
/// destination a block of the code before it.
#[test]
fn a_code_pointer_to_an_entry_a_loop_branches_back_to_is_a_function_start() {
    let starts = discovered_starts(PoolImage {
        h_loop: HLoop::ToEntry,
        ..POOL_IMAGE
    });
    assert!(starts.contains(&POOL_IMAGE_H), "h not among {starts:x?}");
}

/// A rotated loop's head follows a jump, so it sits where a function could
/// start, and a branch comes back to it from below. But the jump before it
/// goes to that branch's condition: the code before the head enters the loop,
/// so the head is a block of that code, not a start a data word can name.
#[test]
fn a_code_pointer_to_a_rotated_loop_head_is_not_a_function_start() {
    let starts = discovered_starts(PoolImage {
        h_loop: HLoop::Rotated,
        pointer: POOL_IMAGE_H_LOOP_HEAD,
        ..POOL_IMAGE
    });
    assert!(!starts.contains(&POOL_IMAGE_H_LOOP_HEAD), "{starts:x?}");
    // The loop calls g; the image decodes.
    assert!(starts.contains(&POOL_IMAGE_G), "{starts:x?}");
}

/// An A32 literal-pool word the decoder rejects must not make the sweep
/// decode from the middle of words. With a one-byte resync, the pool word
/// `0x0004e2b8` followed by a word whose low byte is `0xeb` reads, one byte
/// on, as `bl` (`0xeb0004e2`) to an address that is not 4-aligned: a branch
/// target in the middle of a real instruction, which candidate validation's
/// offcut check then holds against real functions (NETGEAR RAX50 `upnpd`:
/// 28 of 691 call targets validated). Resyncing on the stream's 4-byte grain
/// finds the real call after the pool and nothing else.
#[test]
fn the_executable_sweep_resyncs_on_the_a32_grain_past_a_literal_pool() {
    use fission_loader::loader::types::ArchitectureDescriptor;
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    const TEXT: u64 = 0x1_0000;
    let mut words: Vec<u32> = vec![
        0xe92d_4010, // 0x10000 push {r4, lr}
        0xeb00_0002, // 0x10004 bl 0x10014
        0xe8bd_8010, // 0x10008 pop {r4, pc}
        0x0004_e2b8, // 0x1000c literal pool: no A32 constructor matches
        0x0000_00eb, // 0x10010 literal pool: decodes (andeq), low byte 0xeb
        0xe92d_4010, // 0x10014 push {r4, lr}
        0xe3a0_0000, // 0x10018 mov r0, #0
        0xe8bd_8010, // 0x1001c pop {r4, pc}
    ];
    // Keep the misaligned `bl` target (0x1139d) inside the section, so only
    // its alignment can exclude it.
    words.resize(0x1400 / 4, 0xe1a0_0000); // mov r0, r0
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let size = bytes.len() as u64;
    let binary = LoadedBinaryBuilder::new("a32-pool.bin".to_string(), DataBuffer::Heap(bytes))
        .format("ELF")
        .entry_point(TEXT)
        .arch_spec("ARM:LE:32:v8")
        .architecture(ArchitectureDescriptor {
            processor: "ARM".to_string(),
            endian: "little".to_string(),
            bitness: 32,
            variant: "v8".to_string(),
            abi: None,
            raw_machine: "EM_ARM".to_string(),
        })
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: TEXT,
            virtual_size: size,
            file_offset: 0,
            file_size: size,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("A32 image");

    let _guard = sleigh_runtime_discovery_lock();
    let frontend = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().expect("load spec"))
        .expect("ARM runtime");
    let found = super::control_flow_scan::scan_executable_sections(&binary, &frontend);
    assert_eq!(found.call_targets, vec![0x1_0014]);
    let misaligned: Vec<_> = found
        .jump_targets
        .iter()
        .filter(|target| *target % 4 != 0)
        .collect();
    assert!(
        misaligned.is_empty(),
        "misaligned jump targets {misaligned:x?}"
    );
}

#[test]
fn discover_functions_names_main_from_libc_start_main_and_skips_interior_pattern_hits() {
    use fission_loader::loader::types::ArchitectureDescriptor;

    const BASE: u64 = 0x100_0000;
    const TEXT: u64 = 0x100_14e0;
    const GOT_SLOT: u64 = 0x100_27a0;
    // _start at 0x10014e0:
    //   10014e0: 48 8d 3d 0b 00 00 00   lea rdi, [rip + 0xb] -> 0x10014f2 (main)
    //   10014e7: ff 15 b3 12 00 00      call qword ptr [rip + 0x12b3] -> 0x10027a0
    //   10014ed: f4                     hlt
    //   10014ee..0x10014f2: cc cc cc cc
    // main at 0x10014f2:
    //   10014f2: 55                     push rbp
    //   10014f3: 48 89 e5               mov rbp, rsp
    //   10014f6: 31 c0                  xor eax, eax
    //   10014f8: 5d                     pop rbp
    //   10014f9: c3                     ret
    // helper at 0x10014fa (with interior callee-saved prologue bytes matching XML patterns):
    //   10014fa: 55                     push rbp
    //   10014fb: 48 89 e5               mov rbp, rsp
    //   10014fe: 41 57                  push r15
    //   1001500: 41 56                  push r14
    //   1001502: 41 55                  push r13
    //   1001504: 41 54                  push r12
    //   1001506: 53                     push rbx
    //   1001507: 5b                     pop rbx
    //   1001508: 41 5c                  pop r12
    //   100150a: 41 5d                  pop r13
    //   100150c: 41 5e                  pop r14
    //   100150e: 41 5f                  pop r15
    //   1001510: 5d                     pop rbp
    //   1001511: c3                     ret
    let text_bytes: Vec<u8> = vec![
        0x48, 0x8d, 0x3d, 0x0b, 0x00, 0x00, 0x00, // lea rdi, [rip + 0xb]
        0xff, 0x15, 0xb3, 0x12, 0x00, 0x00, // call [rip + 0x12b3]
        0xf4, // hlt
        0xcc, 0xcc, 0xcc, 0xcc, // padding
        0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3, // main @ 0x10014f2
        0x55, 0x48, 0x89, 0xe5, // helper @ 0x10014fa
        0x41, 0x57, // 0x10014fe (interior push r15)
        0x41, 0x56, // 0x1001500 (interior push r14)
        0x41, 0x55, // 0x1001502 (interior push r13)
        0x41, 0x54, // 0x1001504 (interior push r12)
        0x53, 0x5b, 0x41, 0x5c, 0x41, 0x5d, 0x41, 0x5e, 0x41, 0x5f, 0x5d, 0xc3,
    ];
    let text_len = text_bytes.len() as u64;
    let mut iat_symbols = std::collections::HashMap::new();
    iat_symbols.insert(GOT_SLOT, "__libc_start_main@GLIBC_2.34".to_string());

    let mut binary = LoadedBinaryBuilder::new(
        "stripped_libc_start.elf".to_string(),
        DataBuffer::Heap(text_bytes),
    )
    .format("ELF64")
    .load_spec(fission_core::architecture::BinaryLoadSpec::new(
        "ELF64",
        BASE,
        "x86:LE:64:default",
        "gcc",
        "unit-test",
    ))
    .image_base(BASE)
    .entry_point(TEXT)
    .architecture(ArchitectureDescriptor {
        processor: "x86".to_string(),
        endian: "little".to_string(),
        bitness: 64,
        variant: "default".to_string(),
        abi: None,
        raw_machine: "EM_X86_64".to_string(),
    })
    .is_64bit(true)
    .add_section(SectionInfo {
        name: ".text".to_string(),
        virtual_address: TEXT,
        virtual_size: text_len,
        file_offset: 0,
        file_size: text_len,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    })
    .add_iat_symbols(iat_symbols)
    .add_function(FunctionInfo {
        name: "_start".to_string(),
        address: TEXT,
        size: 0x12,
        origin: Some("elf-entry".to_string()),
        ..Default::default()
    })
    .build()
    .expect("stripped ELF image");

    let _guard = sleigh_runtime_discovery_lock();
    discover_functions_with_runtime(&mut binary);

    let main_fn = binary
        .functions
        .iter()
        .find(|f| f.name == "main")
        .expect("main recovered from __libc_start_main");
    assert_eq!(main_fn.address, 0x100_14f2);

    for interior in [0x100_14fe, 0x100_1500, 0x100_1502, 0x100_1504] {
        assert!(
            binary.function_at(interior).is_none(),
            "unexpected bogus interior function at {interior:#x}: {:?}",
            binary.functions
        );
    }
}

/// `main` of `arm_dyn_plt.c` in the Thumb build starts at 0x710, right after
/// `copy_and_print`'s `blx __stack_chk_fail`, a `nop` and a 12-byte literal
/// pool: no instruction boundary the plausibility check recognises comes
/// before it. A pattern hit there is a real function, so the walk of the
/// function before it must not swallow it.
#[test]
fn a_pattern_hit_after_a_no_return_call_and_a_literal_pool_is_kept() {
    let _guard = sleigh_runtime_discovery_lock();
    let mut binary = arm_mixed_mode_fixture("arm_dyn_plt_thumb.elf");
    discover_functions_with_runtime(&mut binary);
    assert!(
        binary.function_at(0x710).is_some(),
        "main at 0x710 was dropped: {:x?}",
        binary
            .functions
            .iter()
            .map(|f| (f.address, f.name.as_str()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn resolve_pc_rel_pair_target_pairs_riscv_auipc_jalr_and_jr() {
    use super::control_flow_scan::resolve_pc_rel_pair_target;

    let make_inst = |addr: u64, mnemonic: &str, word: u32| DecodedInstruction {
        address: addr,
        bytes: word.to_le_bytes().to_vec(),
        length: 4,
        mnemonic: mnemonic.to_string(),
        operands_text: String::new(),
        flow_kind: fission_sleigh::runtime::DecodedFlowKind::Call,
        direct_target: None,
        references: Vec::new(),
        pending_context_commits: Vec::new(),
        deferred_call_prefix: false,
    };

    // `0x11e10: auipc ra, 0x0; 0x11e14: jalr ra, ra, -0xc8` -> call 0x11d48
    let mut state = None;
    assert_eq!(
        resolve_pc_rel_pair_target(&make_inst(0x11e10, "auipc", 0x0000_0097), &mut state),
        None
    );
    assert_eq!(
        resolve_pc_rel_pair_target(&make_inst(0x11e14, "jalr", 0xf380_80e7), &mut state),
        Some((0x11d48, true))
    );

    // `0x11d40: auipc t1, 0x0; 0x11d44: jr 0x2a6(t1)` -> jump 0x11fe6
    assert_eq!(
        resolve_pc_rel_pair_target(&make_inst(0x11d40, "auipc", 0x0000_0317), &mut state),
        None
    );
    assert_eq!(
        resolve_pc_rel_pair_target(&make_inst(0x11d44, "jr", 0x2a63_0067), &mut state),
        Some((0x11fe6, false))
    );

    // Mismatched register clears the pair without producing a target.
    assert_eq!(
        resolve_pc_rel_pair_target(&make_inst(0x11e10, "auipc", 0x0000_0097), &mut state),
        None
    );
    assert_eq!(
        resolve_pc_rel_pair_target(&make_inst(0x11e14, "jalr", 0x0003_00e7), &mut state),
        None
    );
}

/// What the sweep that function discovery starts from finds in `words`, the
/// stripped RV64 `.text` of an image at 0x10000: the call targets inside the
/// image, and the jump edges into it. (A `jalr 12(ra)` on its own also reports
/// its immediate, which discovery drops because no code lies there.)
fn riscv_sweep(words: &[u32]) -> (Vec<u64>, Vec<(u64, u64)>) {
    use fission_loader::loader::types::ArchitectureDescriptor;

    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let size = bytes.len() as u64;
    let binary = LoadedBinaryBuilder::new("rv64.bin".to_string(), DataBuffer::Heap(bytes))
        .format("ELF")
        .entry_point(RISCV_TEXT)
        .is_64bit(true)
        .arch_spec("RISCV:LE:64:default")
        .architecture(ArchitectureDescriptor {
            processor: "RISCV".to_string(),
            endian: "little".to_string(),
            bitness: 64,
            variant: "default".to_string(),
            abi: None,
            raw_machine: "EM_RISCV".to_string(),
        })
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: RISCV_TEXT,
            virtual_size: size,
            file_offset: 0,
            file_size: size,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("RV64 image");
    let _guard = sleigh_runtime_discovery_lock();
    let frontend = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().expect("load spec"))
        .expect("RISC-V runtime");
    let found = super::control_flow_scan::scan_executable_sections(&binary, &frontend);
    let inside = |target: &u64| (RISCV_TEXT..RISCV_TEXT + size).contains(target);
    let calls = found.call_targets.into_iter().filter(|t| inside(t));
    let jumps = found.jump_edges.into_iter().filter(|(_, t)| inside(t));
    (calls.collect(), jumps.collect())
}

const RISCV_TEXT: u64 = 0x1_0000;
const RISCV_NOP: u32 = 0x0000_0013;
const RISCV_RET: u32 = 0x0000_8067;
/// `auipc ra, 0`
const RISCV_AUIPC_RA: u32 = 0x0000_0097;
/// `auipc t1, 0`
const RISCV_AUIPC_T1: u32 = 0x0000_0317;

/// The linked forms of `call f` and of the tail call `tail f`.
#[test]
fn the_executable_sweep_finds_the_target_of_a_riscv_call_pair() {
    let (calls, jumps) = riscv_sweep(&[
        RISCV_AUIPC_RA,
        0x0140_80e7, // jalr 20(ra)
        RISCV_NOP,
        RISCV_AUIPC_T1,
        0x0083_0067, // jr 8(t1)
        RISCV_RET,   // both callees
    ]);
    assert_eq!(calls, [RISCV_TEXT + 20]);
    assert_eq!(jumps, [(RISCV_TEXT + 16, RISCV_TEXT + 20)]);
}

/// The unlinked form, in a relocatable object: both immediates are zero until
/// the relocation is applied, so the pair spells its own address. That is
/// inside the caller, not a function.
#[test]
fn the_executable_sweep_refuses_an_unrelocated_riscv_pair() {
    let (calls, jumps) = riscv_sweep(&[
        RISCV_NOP,
        RISCV_AUIPC_RA,
        0x0000_80e7, // jalr ra
        RISCV_AUIPC_T1,
        0x0003_0067, // jr t1
        RISCV_RET,
    ]);
    assert!(calls.is_empty(), "{calls:x?}");
    assert!(jumps.is_empty(), "{jumps:x?}");
}

/// Bytes no instruction decodes from part an `auipc` from a `jalr`: nothing
/// says the second runs after the first.
#[test]
fn the_executable_sweep_does_not_pair_across_undecodable_bytes() {
    let (calls, _) = riscv_sweep(&[
        RISCV_AUIPC_RA,
        0xffff_ffff, // no instruction
        0x0100_80e7, // jalr 16(ra)
        RISCV_RET,
        RISCV_NOP,
        RISCV_RET,
    ]);
    assert!(calls.is_empty(), "{calls:x?}");
}
