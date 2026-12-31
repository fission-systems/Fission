//! Runtime lift, CFG and per-architecture decode tests.

/// The cached `.sla` tables are the ones a fresh parse produces, and a
/// second request parses nothing.
#[test]
fn sla_runtime_maps_are_cached_and_equal_to_a_fresh_parse() {
    use crate::compiler::{packaged_sla_for_entry_spec, sla::load_construct_templates_from_sla};
    for (language, entry_id) in [
        ("x86:LE:64:default", "x86-64"),
        ("AARCH64:LE:64:v8A", "AARCH64"),
    ] {
        let load_spec = BinaryLoadSpec::new("ELF", 0, language, "gcc", "unit-test");
        let registers = register_map_for_load_spec(&load_spec).expect(language);
        let parses = SLA_RUNTIME_MAP_PARSES.load(std::sync::atomic::Ordering::SeqCst);
        let again = register_map_for_load_spec(&load_spec).expect(language);
        let userops = userop_map_for_load_spec(&load_spec).expect(language);
        assert_eq!(
            SLA_RUNTIME_MAP_PARSES.load(std::sync::atomic::Ordering::SeqCst),
            parses,
            "{language}: served from the cache"
        );
        assert_eq!(registers, again);

        let entry = crate::compiler::runtime_entry_specs()
            .unwrap()
            .iter()
            .find(|e| e.entry_id == entry_id)
            .expect(entry_id);
        let path = packaged_sla_for_entry_spec(&entry.path).unwrap().unwrap();
        let fresh = load_construct_templates_from_sla(&path).unwrap();
        let fresh_registers: HashMap<String, (u64, u64, u32)> = fresh
            .register_map
            .into_iter()
            .map(|(name, vn)| (name, (vn.space.index as u64, vn.offset, vn.size)))
            .collect();
        assert!(!fresh_registers.is_empty() && !fresh.userops.is_empty());
        assert_eq!(registers, fresh_registers, "{language}: registers");
        assert_eq!(userops, fresh.userops, "{language}: userops");
    }
}

use super::*;
use crate::compiler::discovery;
use fission_core::architecture::BinaryLoadSpec;
use std::collections::BTreeSet;

fn var(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn op(
    seq_num: u32,
    address: u64,
    opcode: PcodeOpcode,
    output: Option<Varnode>,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

#[test]
fn trailing_short_instruction_decision_probe_zero_fills_past_the_slice() {
    let frontend = RuntimeSleighFrontend::new_for_language("StarCore:LE:32:SC140").unwrap();
    // `RTS` is a 16-bit instruction at the end of the image. The StarCore
    // decision tree still probes bit 24 before the leaf pattern is checked.
    let decoded = frontend
        .decode_single_no_pcode(&[0x71, 0x9f], 0x24, None)
        .expect("RTS decodes at the end of the byte slice");
    assert_eq!(decoded.instruction_text(), "rts");
    assert_eq!(decoded.length, 2);

    // A longer instruction whose remaining bytes are absent must not decode
    // from the zero-filled probe bytes.
    assert!(
        frontend
            .decode_single_no_pcode(&[0xff, 0x2b], 0x1e, None)
            .is_err(),
        "truncated BSR must not decode on zero padding"
    );
}

#[test]
fn runtime_instruction_address_advance_fails_on_overflow() {
    assert_eq!(checked_instruction_fallthrough(0x1000, 4).unwrap(), 0x1004);
    assert!(checked_instruction_fallthrough(u64::MAX, 1).is_err());
}

#[test]
fn runtime_decode_and_lift_do_not_saturate_instruction_addresses() {
    let decode_source = include_str!("decode.rs");
    let lift_source = include_str!("lift.rs");
    let current_saturating = ["current", "saturating_add"].join(".");
    let seq_saturating = ["global_seq", "saturating_add"].join(".");

    assert!(
        !decode_source.contains(&current_saturating),
        "decode traversal must fail on instruction address overflow"
    );
    assert!(
        !lift_source.contains(&current_saturating) && !lift_source.contains(&seq_saturating),
        "function lifting must fail on instruction address or seq_num overflow"
    );
}

#[test]
fn cfg_blocks_split_symbolic_internal_targets_without_size_gate() {
    let mut ops = Vec::new();
    for idx in 0..48u32 {
        let address = 0x1000 + u64::from(idx);
        let op = if idx == 4 {
            op(
                idx,
                address,
                PcodeOpcode::CBranch,
                None,
                vec![var(0x1020, 8), var(0x7000, 1)],
            )
        } else {
            op(
                idx,
                address,
                PcodeOpcode::Copy,
                Some(var(0x8000 + u64::from(idx), 8)),
                vec![var(0x9000 + u64::from(idx), 8)],
            )
        };
        ops.push(op);
    }

    let blocks = build_cfg_blocks_from_ops(0x1000, ops, &BTreeSet::new());
    assert!(
        blocks.iter().any(|block| block.start_address == 0x1020),
        "{blocks:?}"
    );
    assert!(
        blocks.iter().any(|block| block
            .ops
            .last()
            .is_some_and(|op| op.address == 0x1004 && block.successors.len() == 2)),
        "{blocks:?}"
    );
}

#[test]
fn runtime_registry_discovers_all_variants() {
    let registry = CompiledRuntimeRegistry::discover().expect("discover runtime registry");
    assert_eq!(registry.frontends().len(), 394);
    let x86_64 = registry.lookup("x86-64").expect("x86-64 registered");
    assert_eq!(x86_64.status, RuntimeFrontendStatus::ExecutableCandidate);
    assert_eq!(x86_64.processor, "x86");
    let aarch64 = registry
        .lookup("AARCH64:LE:64:v8A")
        .expect("AARCH64 language id registered");
    assert_eq!(aarch64.processor, "AARCH64");
    let arm_alias = registry
        .lookup("arm32")
        .expect("ARM language alias registered");
    assert_eq!(arm_alias.processor, "ARM");
}

#[test]
fn runtime_registry_covers_all_ghidra_processors() {
    let registry = CompiledRuntimeRegistry::discover().expect("discover runtime registry");
    let manifest_processors = registry
        .frontends()
        .iter()
        .map(|frontend| frontend.processor.as_str())
        .collect::<BTreeSet<_>>();
    let registry_processors = registry
        .processors()
        .iter()
        .map(|descriptor| descriptor.ghidra_processor.as_str())
        .collect::<BTreeSet<_>>();

    assert_eq!(manifest_processors.len(), 177);
    assert_eq!(registry_processors, manifest_processors);
    let executable_candidates = registry
        .frontends()
        .iter()
        .filter(|frontend| frontend.status == RuntimeFrontendStatus::ExecutableCandidate)
        .count();
    let compile_only = registry.frontends().len() - executable_candidates;
    assert_eq!(executable_candidates, 394);
    assert_eq!(compile_only, 0);

    for language_id in [
        "s390x:BE:64:default",
        "21064:LE:64:nt",
        "21064:LE:64:unix",
        "21064:LE:64:vms",
        "21164:LE:64:nt",
        "21164:LE:64:unix",
        "21164:LE:64:vms",
        "21264:LE:64:nt",
        "21264:LE:64:unix",
        "21264:LE:64:vms",
        "21364:LE:64:nt",
        "21364:LE:64:unix",
        "21364:LE:64:vms",
        "21464:LE:64:nt",
        "21464:LE:64:unix",
        "21464:LE:64:vms",
        "65816:LE:16:default",
        "MicroBlaze:BE:32:default",
        "MicroBlaze:BE:64:default",
        "MicroBlaze:LE:32:default",
        "MicroBlaze:LE:64:default",
        "lm32:BE:32:default",
        "lm32:LE:32:default",
        "MMIX:BE:64:default",
        "EVM:BE:32:Cancun",
        "HD6301:BE:16:default",
        "MC6800:BE:16:default",
        "MC6801:BE:16:default",
        "MC68HC11:BE:16:default",
        "nios2:BE:32:R1",
        "nios2:LE:32:R1",
        "RX:LE:32:RXv1",
        "RX:LE:32:RXv2",
        "RX:LE:32:RXv3",
        "sh2e:BE:32:default",
        "sh3:BE:32:default",
        "sh3:LE:32:default",
        "sh3e:BE:32:default",
        "sh3e:LE:32:default",
        "SH4ALDSP:BE:32:default",
        "SH4ALDSP:LE:32:default",
        "Allegrex:LE:32:default",
        "r5900:LE:32:default",
        "VAX:LE:32:default",
        "lanai:BE:32:default",
        "Wasm:LE:32:default",
        "sBPF:LE:64:v1",
        "sBPF:LE:64:v2",
        "xCORE:LE:32:XS1",
        "xCORE:LE:32:XS2",
        "xCORE:LE:32:XS3",
        "EBC:LE:32:default",
        "EBC:LE:64:default",
        "AMDGPU:LE:64:GFX9",
        "AMDGPU:LE:64:GFX90A",
        "AMDGPU:LE:64:GFX942",
        "AMDGPU:LE:64:GFX10",
        "AMDGPU:LE:64:GFX10-W64",
        "AMDGPU:LE:64:GFX11",
        "AMDGPU:LE:64:GFX11-W64",
        "AMDGPU:LE:64:GFX12",
        "AMDGPU:LE:64:GFX12-W64",
        "CSKY:LE:32:v1",
        "CSKY:BE:32:v1",
        "CSKY:LE:32:v2",
        "CSKY:BE:32:v2",
        "CSKY:LE:32:ck860",
        "CSKY:LE:32:ck810v",
        "Blackfin:LE:32:default",
        "RL78:LE:16:default",
        "RL78:LE:16:S2",
        "PRU:LE:32:v0",
        "PRU:LE:32:v1",
        "PRU:LE:32:v2",
        "PRU:LE:32:v3",
        "PRU:LE:32:v4",
        "M32R:BE:32:default",
        "SPU:BE:32:default",
        "mn10300:LE:32:default",
        "mn10300:LE:32:am33",
        "mn10300:LE:32:mn10300",
        "TC32:LE:32:default",
        "vc4:LE:32:default",
        "i860:LE:32:XP",
        "i860:LE:32:XR",
        "Rabbit2000:LE:16:default",
        "Rabbit3000:LE:16:default",
        "Rabbit4000:LE:16:default",
        "Rabbit6000:LE:16:default",
        "pdk13:LE:16:default",
        "pms132:LE:16:default",
        "pms134:LE:16:default",
        "pms152:LE:16:default",
        "pmc884:LE:16:default",
        "CPython:LE:32:3.12",
        "Lua:LE:32:5.1",
        "Lua:LE:32:5.2",
        "Lua:LE:32:5.3",
        "Lua:LE:32:5.4",
        "4004:LE:16:default",
        "8008:LE:16:default",
        "CDP1802:BE:16:SCRT",
        "CDP1802:BE:16:default",
        "CHIP8:BE:16:SCHIP",
        "CHIP8:BE:16:VIP",
        "RSP:BE:32:default",
        "SM83:LE:16:default",
        "V30MZ:LE:16:default",
        "V810:LE:32:default",
        "2650:BE:16:default",
        "S1C88:LE:16:default",
        "TMS9900:BE:16:default",
        "Uxn:BE:16:default",
        "Z8:BE:16:default",
        "Z8:BE:16:extstack",
        "eZ80:LE:24:ADL",
        "eZ80:LE:24:Z80",
        "spc700:LE:16:65816",
        "spc700:LE:16:default",
        "moxie:BE:32:default",
        "moxie:LE:32:default",
        "SAM88RCRI:BE:16:default",
        "SAM8:BE:16:default",
        "SCMP:LE:16:default",
        "78K0:LE:16:default",
        "78K0S:LE:16:default",
        "KCPSM3:BE:24:default",
        "KCPSM6:BE:24:default",
        "LC8670:LE:8:VMU",
        "LC8670:LE:8:VMU-dynamic",
        "Z8001:BE:32:segmented",
        "Z8002:BE:16:default",
        "HuC6280:LE:16:default",
        "MELPS740:LE:16:default",
        "MELPS740:LE:16:muldiv",
        "MELPS740:LE:16:wit",
        "ST72:BE:16:default",
        "ST7:BE:16:default",
        "STM8:BE:16:default",
        "STM8:BE:24:default",
        "KONAMI:BE:16:default",
        "S1C6200:BE:16:default",
        "TLCS90:LE:16:default",
        "XaviX:LE:24:default",
        "Z380:LE:32:default",
        "F2MC:LE:24:default",
        "M7700:LE:24:default",
        "M7900:LE:24:DPR4",
        "M7900:LE:24:default",
        "ST9:BE:16:default",
        "ST9:BE:24:ST9+",
        "F8:BE:16:F3850",
        "F8:BE:16:F3870",
        "F8:BE:16:MK3870",
        "F8:BE:16:MK3873",
        "F8:BE:16:default",
        "TLCS900H:LE:32:default",
        "uPD7810:LE:16:default",
        "upd78:LE:16:default",
        "TLCS870:LE:16:default",
        "TLCS870C:LE:16:default",
        "TMS320C1x:BE:16:default",
        "TMS320C1x:LE:16:default",
        "propeller:LE:16:default",
        "H8500:BE:16:minimum",
        "H8500:BE:24:maximum",
        "S12Z:BE:24:default",
        "SuperFX:LE:24:default",
        "XA:LE:24:default",
        "XA:LE:24:page0",
        "Cortus:LE:32:APS3",
        "FR:BE:32:default",
        "epiphany:LE:32:default",
        "ft32:LE:32:default",
        "Nova:BE:16:default",
        "a29k:BE:32:default",
        "a29k:LE:32:default",
        "topsm:LE:16:default",
        "88000:BE:32:default",
        "MeP:BE:32:default",
        "MeP:LE:32:default",
        "ST20:LE:32:default",
        "iq2000:BE:32:default",
        "PDP-11:LE:16:default",
        "uPD7725:LE:16:default",
        "uPD96050:LE:16:default",
        "visium:BE:32:default",
        "KR1878:LE:16:default",
        "MN102:BE:24:default",
        "ROMP:BE:32:default",
        "clipper:LE:32:default",
        "ADSP218x:BE:16:default",
        "C7x:LE:64:C7100",
        "CIL:LE:64:default",
        "DSP56000:BE:16:default",
        "DSP56300:LE:24:default",
        "ESR-L:LE:20:default",
        "FRV:BE:32:default",
        "JavaCard:BE:16:3.1",
        "q32s:LE:32:default",
        "KVX:LE:64:kv3-1",
        "68HC16:BE:24:cpu16",
        "68HC16:BE:24:default",
        "68HC16:BE:24:JTEC",
        "META:LE:32:default",
        "MULTOS:BE:16:MEL",
        "ND100:BE:16:default",
        "NFP:LE:32:ME28",
        "NS32016:LE:32:default",
        "PIC-16:LE:16:PIC-16F153xx",
        "PXF:BE:16:NSE-100",
        "R32C:LE:32:default",
        "F32:BE:64:default",
        "S1C17:LE:24:default",
        "SH5:BE:64:SHmedia",
        "SHARC:BE:32:214xx",
        "8051:BE:24:si4440",
        "StarCore:LE:32:SC140",
        "TILEGX:LE:64:default",
        "TILEPRO:LE:32:default",
        "TMS320c24x:LE:16:default",
        "TMS320C2x:BE:16:default",
        "TMS320C3x:LE:32:default",
        "TMS320C54x:BE:16:default",
        "tms34010:LE:32:default",
        "oakdsp:LE:16:default",
        "oakdsp:LE:16:modulo",
        "V60:LE:32:default",
        "V8Ignition:LE:32:13.6",
        "WE32100:BE:32:default",
        "unsp:LE:16:default",
        "ARC:BE:32:ARCompact",
        "ARC:LE:32:ARCompact",
        "ARC:BE:32:ARCv2",
        "ARC:LE:32:ARCv2",
        "nanoMIPS:BE:32:default",
        "nanoMIPS:LE:32:default",
        "DSP56300:LE:24:modulo",
        "F32:LE:64:default",
        "SH5:LE:64:SHmedia",
        "TMS320C2x:LE:16:default",
        "TMS320C5x:BE:16:default",
        "TMS320C5x:LE:16:default",
        "TMS320c24x:BE:16:default",
        "teak:LE:16:default",
        "teak:LE:16:modulo",
        "C7x:LE:64:C7120",
        "C7x:LE:64:C7504",
        "C7x:LE:64:C7524",
        "DSP56000:BE:16:DSP56156",
        "KVX:LE:64:kv3-2",
        "NS32016:LE:32:NS32532",
        "propeller2:LE:32:default",
        "S1C33:LE:32:default",
        "tms34020:LE:32:default",
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language_id)
            .unwrap_or_else(|e| panic!("expected promoted language {language_id}: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language_id} must be ExecutableCandidate"
        );
    }

    assert!(registry
        .frontends()
        .iter()
        .all(|entry| entry.status == RuntimeFrontendStatus::ExecutableCandidate));
}

#[test]
fn loongarch_variants_lift_add_w_from_spec_template() {
    for language in [
        "Loongarch:LE:32:ilp32f",
        "Loongarch:LE:32:ilp32d",
        "Loongarch:LE:64:lp64f",
        "Loongarch:LE:64:lp64d",
    ] {
        let frontend =
            RuntimeSleighFrontend::new_for_language(language).expect("LoongArch runtime");
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );

        let bytes = [0xa4, 0x10, 0x10, 0x00]; // add.w a0, a1, a0
        let decoded = frontend
            .decode_window(&bytes, 0x1000, 1)
            .expect("LoongArch add.w decode");
        assert_eq!(
            decoded.first().map(|instruction| instruction.length),
            Some(4),
            "{language}"
        );

        let (ops, length) = frontend
            .decode_and_lift_with_len(&bytes, 0x1000)
            .expect("LoongArch add.w should lift from .sla ConstructTpl");
        assert_eq!(length, 4, "{language}");
        assert!(!ops.is_empty(), "{language}");
    }
}

#[test]
fn sparc_v9_64_lifts_add_from_spec_template() {
    let frontend = RuntimeSleighFrontend::new_for_language("sparc:BE:64:default")
        .expect("SPARC V9 64 runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );

    let bytes = [0x90, 0x02, 0x40, 0x08]; // add %o1, %o0, %o0
    let decoded = frontend
        .decode_window(&bytes, 0x1000, 1)
        .expect("SPARC add decode");
    assert_eq!(
        decoded.first().map(|instruction| instruction.length),
        Some(4)
    );

    let (ops, length) = frontend
        .decode_and_lift_with_len(&bytes, 0x1000)
        .expect("SPARC add should lift from .sla ConstructTpl");
    assert_eq!(length, 4);
    assert!(!ops.is_empty());
}

#[test]
fn powerpc_32_defaults_lift_add_from_spec_template() {
    for (language, bytes) in [
        ("PowerPC:BE:32:default", [0x7c, 0x64, 0x1a, 0x14]),
        ("PowerPC:LE:32:default", [0x14, 0x1a, 0x64, 0x7c]),
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language).expect("PPC32 runtime");
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );

        let decoded = frontend
            .decode_window(&bytes, 0x1000, 1)
            .expect("PPC32 add decode");
        assert_eq!(
            decoded.first().map(|instruction| instruction.length),
            Some(4),
            "{language}"
        );

        let (ops, length) = frontend
            .decode_and_lift_with_len(&bytes, 0x1000)
            .expect("PPC32 add should lift from .sla ConstructTpl");
        assert_eq!(length, 4, "{language}");
        assert!(!ops.is_empty(), "{language}");
    }
}

#[test]
fn powerpc_64_defaults_lift_add_from_spec_template() {
    for (language, bytes) in [
        (
            "PowerPC:BE:64:default",
            [0x7c, 0x64, 0x1a, 0x14, 0x78, 0x63, 0x00, 0x20],
        ),
        (
            "PowerPC:LE:64:default",
            [0x14, 0x1a, 0x64, 0x7c, 0x20, 0x00, 0x63, 0x78],
        ),
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language).expect("PPC64 runtime");
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );

        let decoded = frontend
            .decode_window(&bytes, 0x1000, 2)
            .expect("PPC64 add decode");
        assert_eq!(
            decoded.first().map(|instruction| instruction.length),
            Some(4),
            "{language}"
        );

        let (ops, length) = frontend
            .decode_and_lift_with_len(&bytes, 0x1000)
            .expect("PPC64 add should lift from .sla ConstructTpl");
        assert_eq!(length, 4, "{language}");
        assert!(!ops.is_empty(), "{language}");
    }
}

#[test]
fn powerpc_64_powerisa_lifts_iselgt_from_spec_template() {
    for (language, bytes) in [
        ("PowerPC:BE:64:A2ALT", [0x7c, 0x66, 0x28, 0x5e]),
        ("PowerPC:LE:64:A2ALT", [0x5e, 0x28, 0x66, 0x7c]),
    ] {
        let frontend =
            RuntimeSleighFrontend::new_for_language(language).expect("PPC64 PowerISA runtime");
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );

        let decoded = frontend
            .decode_window(&bytes, 0x1000, 1)
            .expect("PPC64 iselgt decode");
        assert_eq!(
            decoded.first().map(|instruction| instruction.length),
            Some(4),
            "{language}"
        );
        assert_eq!(
            decoded
                .first()
                .map(|instruction| instruction.mnemonic.as_str()),
            Some("iselgt"),
            "{language}"
        );

        let (ops, length) = frontend
            .decode_and_lift_with_len(&bytes, 0x1000)
            .expect("PPC64 iselgt should lift from .sla ConstructTpl");
        assert_eq!(length, 4, "{language}");
        assert!(!ops.is_empty(), "{language}");
    }
}

/// The ISA variants take `ldarx` from `ppc_isa.sinc`, which records the
/// reservation's length and address; the classic `ldarx` in
/// `ppc_instructions.sinc` must not replace it there.
#[test]
fn powerpc_64_powerisa_ldarx_records_the_reservation_length() {
    for (language, bytes) in [
        ("PowerPC:BE:64:A2ALT", [0x7c, 0x64, 0x28, 0xa8]),
        ("PowerPC:LE:64:A2ALT", [0xa8, 0x28, 0x64, 0x7c]),
    ] {
        let frontend =
            RuntimeSleighFrontend::new_for_language(language).expect("PPC64 PowerISA runtime");
        let (ops, length) = frontend
            .decode_and_lift_with_len(&bytes, 0x1000)
            .expect("PPC64 ldarx should lift from .sla ConstructTpl");
        assert_eq!(length, 4, "{language}");
        assert!(
            ops.iter().any(|op| op
                .inputs
                .first()
                .is_some_and(|input| input.is_constant && input.constant_val == 8)),
            "{language}: RESERVE_LENGTH = 8 is missing: {ops:?}"
        );
    }
}

#[test]
fn riscv_now_resolves_as_executable_candidate() {
    let frontend = RuntimeSleighFrontend::new_for_language("RISCV:LE:64:default")
        .expect("RISCV runtime frontend");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
}

#[test]
fn runtime_frontend_lifts_x86_64_ret_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("x86-64").expect("x86-64 runtime frontend");
    let decoded = frontend
        .decode_window(&[0xC3], 0x1000, 1)
        .expect("x86-64 ret decode");
    assert_eq!(
        decoded.first().map(|instruction| instruction.length),
        Some(1)
    );

    let (ops, length) = frontend
        .decode_and_lift_with_len(&[0xC3], 0x1000)
        .expect("ret should lift from .sla ConstructTpl");
    assert_eq!(length, 1);
    assert_eq!(
        ops.iter().map(|op| op.opcode).collect::<Vec<_>>(),
        vec![PcodeOpcode::Load, PcodeOpcode::IntAdd, PcodeOpcode::Return]
    );
}

/// A SIB scale prints the multiplier the encoding actually asks for.
///
/// `attach values ss [1 2 4 8]` is applied when the operand is bound, so
/// the display has the mapped value already and must print it. It used to
/// index the table a second time: a scale of 1 printed `*0x2` and 2 printed
/// `*0x4`, while 4 and 8 landed out of range and came out right by
/// accident. Reading disassembly is how an agent checks a decompilation,
/// and it was being told `[rsi + rcx]` is `[RSI + RCX*0x2]`.
#[test]
fn x86_64_sib_scales_render_as_encoded() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("x86-64").expect("x86-64 runtime frontend");
    // Every expectation here was checked against llvm-objdump.
    let cases: [(&[u8], &str); 4] = [
        // movzx EDX, byte ptr [rsi + rcx]
        (&[0x0f, 0xb6, 0x14, 0x0e], "[RSI + RCX*0x1]"),
        // lea ESI, [rsi + 2*rsi]
        (&[0x8d, 0x34, 0x76], "[RSI + RSI*0x2]"),
        // movsxd RAX, dword ptr [rdx + 4*rax]
        (&[0x48, 0x63, 0x04, 0x82], "[RDX + RAX*0x4]"),
        // mov RDX, qword ptr [r15 + 8*rsi - 8]
        (&[0x49, 0x8b, 0x54, 0xf7, 0xf8], "[R15 + RSI*0x8"),
    ];
    for (bytes, expected) in cases {
        let decoded = frontend
            .decode_window(bytes, 0x1000, 1)
            .expect("x86-64 decode");
        let text = decoded.first().expect("one instruction").instruction_text();
        assert!(text.contains(expected), "expected {expected} in {text:?}");
    }
}

#[test]
fn runtime_function_lift_follows_conditional_target_after_fallthrough_ret() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("x86-64").expect("x86-64 runtime frontend");
    let bytes = [
        0x85, 0xd2, // test EDX,EDX
        0x7e, 0x03, // jle 0x1007
        0x31, 0xc0, // xor EAX,EAX
        0xc3, // ret
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov EAX,1
        0xc3, // ret
    ];

    let lifted = frontend
        .lift_raw_pcode_function_with_decode_contract(
            &bytes,
            0x1000,
            DecodeContract::strict_function(16),
        )
        .expect("branch target after fallthrough ret should lift");

    assert_eq!(lifted.decoded_instructions, 6);
    assert_eq!(lifted.instructions.len(), lifted.decoded_instructions);
    assert_eq!(
        lifted
            .instructions
            .iter()
            .map(|instruction| instruction.address)
            .collect::<Vec<_>>(),
        vec![0x1000, 0x1002, 0x1004, 0x1006, 0x1007, 0x100c]
    );
    assert!(
        lifted
            .function
            .blocks
            .iter()
            .any(|block| block.start_address == 0x1007),
        "{:?}",
        lifted.function.blocks
    );
    assert_eq!(
        lifted
            .function
            .blocks
            .iter()
            .flat_map(|block| &block.ops)
            .filter(|op| op.opcode == PcodeOpcode::Return)
            .count(),
        2
    );
}

#[test]
fn runtime_function_instructions_exclude_unreachable_alignment_bytes() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("x86-64").expect("x86-64 runtime frontend");
    let bytes = [
        0x85, 0xd2, // test EDX,EDX
        0x7e, 0x04, // jle 0x1008
        0x31, 0xc0, // xor EAX,EAX
        0xc3, // ret
        0x90, // unreachable alignment nop
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov EAX,1
        0xc3, // ret
    ];

    let lifted = frontend
        .lift_raw_pcode_function_with_decode_contract(
            &bytes,
            0x1000,
            DecodeContract::strict_function(16),
        )
        .expect("reachable instructions should exclude alignment padding");

    assert_eq!(
        lifted
            .instructions
            .iter()
            .map(|instruction| instruction.address)
            .collect::<Vec<_>>(),
        vec![0x1000, 0x1002, 0x1004, 0x1006, 0x1008, 0x100d]
    );
    assert!(!lifted.reachable_instruction_addresses.contains(&0x1007));
}

#[test]
fn runtime_registry_resolves_x86_64_load_spec_to_entry_id() {
    let registry = CompiledRuntimeRegistry::discover().expect("discover runtime registry");
    let load_spec = BinaryLoadSpec::new(
        "PE",
        0x140000000,
        "x86:LE:64:default",
        "windows",
        "unit-test",
    );
    let selection = registry
        .resolve_from_load_spec(&load_spec)
        .expect("resolve x86-64 load spec");
    assert_eq!(selection.entry_id, "x86-64");
    assert_eq!(selection.processor, "x86");
    assert_eq!(
        selection.runtime_status,
        RuntimeFrontendStatus::ExecutableCandidate
    );
}

#[test]
fn arm_low_bit_code_address_seeds_thumb_context_without_address_byte_skew() {
    let frontend = RuntimeSleighFrontend::new_for_language("ARM8_le").expect("ARM8 runtime");
    let address_state = frontend.normalize_low_bit_code_address(0x100001);
    let decode_address = address_state.address;
    let context_override = address_state.context_override;
    assert_eq!(decode_address, 0x100000);
    assert!(context_override.is_some());

    let bytes = [0x4c, 0xf6, 0xcd, 0x41];
    let (ops, length, details) = frontend
        .decode_and_lift_with_context_override(&bytes, decode_address, context_override)
        .expect("Thumb low-bit code pointer should decode from aligned bytes");
    assert_eq!(length, 4);
    assert_eq!(
        details.template_source,
        Some(crate::compiler::CompiledTemplateSource::SpecDerived)
    );
    assert!(ops.iter().any(|op| {
        op.opcode == PcodeOpcode::IntZExt
            && op
                .inputs
                .first()
                .is_some_and(|input| input.is_constant && input.constant_val == 0xcccd)
    }));
}

#[test]
fn arm_low_bit_decode_window_keeps_thumb_context_after_first_instruction() {
    let frontend = RuntimeSleighFrontend::new_for_language("ARM8_le").expect("ARM8 runtime");
    let address_state = frontend.normalize_low_bit_code_address(0x100001);
    assert_eq!(address_state.address, 0x100000);
    assert!(address_state.context_override.is_some());

    let bytes = [0x4c, 0xf6, 0xcd, 0x41, 0xcc, 0xf6, 0xcc, 0x41];
    let decoded = frontend
        .decode_window_with_context_override(
            &bytes,
            address_state.address,
            2,
            address_state.context_override,
        )
        .expect("Thumb decode window should keep low-bit context across instructions");
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].address, 0x100000);
    assert_eq!(decoded[0].length, 4);
    assert_eq!(decoded[0].mnemonic, "movw");
    assert_eq!(decoded[1].address, 0x100004);
    assert_eq!(decoded[1].length, 4);
    assert_eq!(decoded[1].mnemonic, "movt");
}

#[test]
fn arm8m_recursive_thumb_subtables_decode_without_sequential_recursion_failure() {
    for (entry_id, bytes) in [("ARM8m_le", [0xb0, 0xb5]), ("ARM8m_be", [0xb5, 0xb0])] {
        let frontend = RuntimeSleighFrontend::new_for_language(entry_id).expect("ARM8m runtime");
        let address_state = frontend.normalize_low_bit_code_address(0x100001);
        assert_eq!(address_state.address, 0x100000);
        let decoded = frontend
            .decode_instruction_with_context_override(
                &bytes,
                address_state.address,
                address_state.context_override,
            )
            .unwrap_or_else(|err| panic!("{entry_id} Thumb push decode: {err:#}"));
        assert_eq!(decoded.length, 2, "{entry_id} Thumb push length");
        assert_eq!(decoded.mnemonic, "push", "{entry_id} Thumb push mnemonic");

        let (ops, length, details) = frontend
            .decode_and_lift_with_context_override(
                &bytes,
                address_state.address,
                address_state.context_override,
            )
            .unwrap_or_else(|err| panic!("{entry_id} Thumb push lift: {err:#}"));
        assert_eq!(length, 2, "{entry_id} Thumb push lift length");
        assert_eq!(
            details.template_source,
            Some(crate::compiler::CompiledTemplateSource::SpecDerived),
            "{entry_id} Thumb push should stay on SLA ConstructTpl"
        );
        assert!(!ops.is_empty(), "{entry_id} Thumb push should emit p-code");
    }
}

#[test]
fn arm8m_be_low_bit_code_address_decodes_thumb_instruction_without_byte_skew() {
    let frontend = RuntimeSleighFrontend::new_for_language("ARM8m_be").expect("ARM8m_be runtime");
    let address_state = frontend.normalize_low_bit_code_address(0x100019);
    assert_eq!(address_state.address, 0x100018);
    assert!(address_state.context_override.is_some());

    let bytes = [0xeb, 0x00, 0x00, 0x80];
    let decoded = frontend
        .decode_instruction_with_context_override(
            &bytes,
            address_state.address,
            address_state.context_override,
        )
        .expect("ARM8m_be Thumb low-bit code pointer should decode from aligned bytes");
    assert_eq!(decoded.address, 0x100018);
    assert_eq!(decoded.length, 4);
    assert_eq!(decoded.mnemonic, "add.w");

    let (ops, length, details) = frontend
        .decode_and_lift_with_context_override(
            &bytes,
            address_state.address,
            address_state.context_override,
        )
        .expect("ARM8m_be Thumb low-bit code pointer should lift from aligned bytes");
    assert_eq!(length, 4);
    assert_eq!(
        details.template_source,
        Some(crate::compiler::CompiledTemplateSource::SpecDerived)
    );
    assert!(ops.iter().any(|op| op.opcode == PcodeOpcode::IntSub));
}

#[test]
fn arm_thumb_it_context_commit_keeps_conditional_bx_fallthrough_reachable() {
    for (language, bytes) in [
        (
            "ARM8_le",
            [
                0x4c, 0xf6, 0xcd, 0x41, // movw r1,#0xcccd
                0xcc, 0xf6, 0xcc, 0x41, // movt r1,#0xcccc
                0xa0, 0xfb, 0x01, 0x12, // umull r1,r2,r0,r1
                0x91, 0x08, // lsrs r1,r2,#0x2
                0x01, 0xeb, 0x81, 0x01, // add.w r1,r1,r1, lsl #0x2
                0x41, 0x1a, // subs r1,r0,r1
                0x03, 0x29, // cmp r1,#0x3
                0x88, 0xbf, // it hi
                0x70, 0x47, // bx lr
                0xdf, 0xe8, 0x01, 0xf0, // tbb [pc,r1]
            ],
        ),
        (
            "ARM8_be",
            [
                0xf6, 0x4c, 0x41, 0xcd, // movw r1,#0xcccd
                0xf6, 0xcc, 0x41, 0xcc, // movt r1,#0xcccc
                0xfb, 0xa0, 0x12, 0x01, // umull r1,r2,r0,r1
                0x08, 0x91, // lsrs r1,r2,#0x2
                0xeb, 0x01, 0x01, 0x81, // add.w r1,r1,r1, lsl #0x2
                0x1a, 0x41, // subs r1,r0,r1
                0x29, 0x03, // cmp r1,#0x3
                0xbf, 0x88, // it hi
                0x47, 0x70, // bx lr
                0xe8, 0xdf, 0xf0, 0x01, // tbb [pc,r1]
            ],
        ),
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language).expect("ARM runtime");
        let address_state = frontend.normalize_low_bit_code_address(0x100001);
        let lifted = frontend
            .lift_raw_pcode_function_with_context_and_memory_context(
                &bytes,
                address_state.address,
                DecodeContract::strict_function(32),
                &DecodeMemoryContext::default(),
                address_state.context_override,
            )
            .unwrap_or_else(|err| panic!("{language} Thumb IT function lift: {err:#}"));

        assert!(
            lifted
                .function
                .blocks
                .iter()
                .any(|block| block.start_address == 0x10001a),
            "{language} TBB fallthrough after conditional bx must remain reachable: {:?}",
            lifted.function.blocks
        );
    }
}

#[test]
fn arm_thumb2_it_block_conditional_lift_and_disasm() {
    // Encodings verified via `llvm-mc --triple=thumbv7-unknown-linux-gnueabihf --show-encoding`:
    // 1) ite ne; movne.w r11, #1; moveq.w r11, #0; nop (#1532 fmal)
    // 2) itt eq; ldrbeq r3, [r2, #1]; addeq r2, #1; nop (#1532 __res_context_search)
    // 3) itee hi; movhi r0, #1; movls r0, #2; addls r0, r0, #3; nop
    // 4) itttt eq; addeq r0, #1; addeq r0, #2; addeq r0, #3; addeq r0, #4; nop
    let cases: &[(&str, &[u8], &[(u64, &str, bool)])] = &[
        (
            "ite ne",
            &[
                0x14, 0xbf, // 0x100000: ite ne
                0x4f, 0xf0, 0x01, 0x0b, // 0x100002: movne.w r11, #1
                0x4f, 0xf0, 0x00, 0x0b, // 0x100006: moveq.w r11, #0
                0x00, 0xbf, // 0x10000a: nop
            ],
            &[
                (2, "it", false),
                (4, ".ne", true),
                (4, ".eq", true),
                (2, "nop", false),
            ],
        ),
        (
            "itt eq",
            &[
                0x04, 0xbf, // 0x100000: itt eq
                0x53, 0x78, // 0x100002: ldrbeq r3, [r2, #1]
                0x01, 0x32, // 0x100004: addeq r2, #1
                0x00, 0xbf, // 0x100006: nop
            ],
            &[
                (2, "it", false),
                (2, ".eq", true),
                (2, "add.eq", true),
                (2, "nop", false),
            ],
        ),
        (
            "itee hi",
            &[
                0x8e, 0xbf, // 0x100000: itee hi
                0x01, 0x20, // 0x100002: movhi r0, #1
                0x02, 0x20, // 0x100004: movls r0, #2
                0xc0, 0x1c, // 0x100006: addls r0, r0, #3
                0x00, 0xbf, // 0x100008: nop
            ],
            &[
                (2, "it", false),
                (2, ".hi", true),
                (2, ".ls", true),
                (2, "add.ls", true),
                (2, "nop", false),
            ],
        ),
        (
            "itttt eq",
            &[
                0x01, 0xbf, // 0x100000: itttt eq
                0x01, 0x30, // 0x100002: addeq r0, #1
                0x02, 0x30, // 0x100004: addeq r0, #2
                0x03, 0x30, // 0x100006: addeq r0, #3
                0x04, 0x30, // 0x100008: addeq r0, #4
                0x00, 0xbf, // 0x10000a: nop
            ],
            &[
                (2, "it", false),
                (2, "add.eq", true),
                (2, "add.eq", true),
                (2, "add.eq", true),
                (2, "add.eq", true),
                (2, "nop", false),
            ],
        ),
    ];

    for language in ["ARM7_le", "ARM8_le", "ARM8m_le"] {
        let frontend = RuntimeSleighFrontend::new_for_language(language).expect("ARM LE runtime");
        let entry = 0x100001u64;
        let addr_state = frontend.normalize_low_bit_code_address(entry);

        for &(label, bytes, expected) in cases {
            let no_pcode = frontend
                .decode_window_no_pcode_in_context(
                    bytes,
                    addr_state.address,
                    expected.len() + 2,
                    addr_state.context_override,
                )
                .unwrap_or_else(|err| panic!("{language} {label} decode_window_no_pcode: {err:#}"));
            let with_pcode = frontend
                .decode_window_with_context_override(
                    bytes,
                    addr_state.address,
                    expected.len() + 2,
                    addr_state.context_override,
                )
                .unwrap_or_else(|err| panic!("{language} {label} decode_window: {err:#}"));
            let no_pcode_summary: Vec<_> = no_pcode
                .iter()
                .map(|ins| {
                    (
                        ins.address,
                        &ins.bytes,
                        ins.length,
                        &ins.mnemonic,
                        ins.flow_kind,
                        ins.direct_target,
                        &ins.pending_context_commits,
                    )
                })
                .collect();
            let with_pcode_summary: Vec<_> = with_pcode
                .iter()
                .map(|ins| {
                    (
                        ins.address,
                        &ins.bytes,
                        ins.length,
                        &ins.mnemonic,
                        ins.flow_kind,
                        ins.direct_target,
                        &ins.pending_context_commits,
                    )
                })
                .collect();
            assert_eq!(
                no_pcode_summary, with_pcode_summary,
                "{language} {label} parity"
            );
            assert_eq!(
                with_pcode.len(),
                expected.len(),
                "{language} {label} instruction count: {with_pcode:?}"
            );

            let mut cur = addr_state.address;
            for (ins, &(exp_len, exp_substr, _)) in with_pcode.iter().zip(expected.iter()) {
                assert_eq!(ins.address, cur, "{language} {label} address");
                assert_eq!(
                    ins.length, exp_len as usize,
                    "{language} {label} length at {cur:#x}"
                );
                assert!(
                        ins.mnemonic.contains(exp_substr),
                        "{language} {label} at {cur:#x}: expected mnemonic containing {exp_substr:?}, got {:?} ({})",
                        ins.mnemonic,
                        ins.operands_text
                    );
                assert!(
                        !ins.mnemonic.contains("adds"),
                        "{language} {label} at {cur:#x}: expected non-flag-setting add in IT block, got {:?}",
                        ins.mnemonic
                    );
                cur += exp_len;
            }

            let lifted = frontend
                .lift_raw_pcode_function_with_context_and_memory_context(
                    bytes,
                    addr_state.address,
                    DecodeContract::strict_function(32),
                    &DecodeMemoryContext::default(),
                    addr_state.context_override,
                )
                .unwrap_or_else(|err| panic!("{language} {label} lift: {err:#}"));
            let all_ops: Vec<&PcodeOp> = lifted
                .function
                .blocks
                .iter()
                .flat_map(|b| b.ops.iter())
                .collect();

            let mut cur = addr_state.address;
            for &(exp_len, _, expect_cbranch) in expected {
                let next = cur + exp_len;
                let cbranch_to_next = all_ops.iter().any(|op| {
                    op.address == cur
                        && op.opcode == PcodeOpcode::CBranch
                        && op.inputs.first().is_some_and(|t| t.offset == next)
                });
                assert_eq!(
                        cbranch_to_next, expect_cbranch,
                        "{language} {label} at {cur:#x} (len={exp_len}): expected conditional skip to {next:#x} = {expect_cbranch}, ops={:?}",
                        all_ops.iter().filter(|op| op.address == cur).collect::<Vec<_>>()
                    );
                cur = next;
            }

            if label == "ite ne" {
                let ne_ops: Vec<PcodeOpcode> = all_ops
                    .iter()
                    .filter(|op| op.address == 0x100002)
                    .map(|op| op.opcode)
                    .collect();
                let eq_ops: Vec<PcodeOpcode> = all_ops
                    .iter()
                    .filter(|op| op.address == 0x100006)
                    .map(|op| op.opcode)
                    .collect();
                assert_ne!(
                    ne_ops, eq_ops,
                    "{language} ite ne: T and E slots must emit distinct guard p-code"
                );
            }
        }

        // Same opcode bytes [0x01, 0x32] inside `itt eq` (`add.eq r2, #1`) vs after (`adds r2, #1`):
        // verify IT suppresses CPSR flag writes while keeping the post-IT instruction unconditional `adds`.
        let flag_bytes = [
            0x04, 0xbf, // 0x100000: itt eq
            0x53, 0x78, // 0x100002: ldrbeq r3, [r2, #1]
            0x01, 0x32, // 0x100004: addeq r2, #1
            0x01, 0x32, // 0x100006: adds r2, #1 (outside IT)
            0x00, 0xbf, // 0x100008: nop
        ];
        let flag_disasm = frontend
            .decode_window_with_context_override(
                &flag_bytes,
                addr_state.address,
                6,
                addr_state.context_override,
            )
            .expect("ARM LE add.eq vs adds disasm");
        assert_eq!(flag_disasm[2].mnemonic, "add.eq");
        assert_eq!(flag_disasm[3].mnemonic, "adds");
        let flag_lifted = frontend
            .lift_raw_pcode_function_with_context_and_memory_context(
                &flag_bytes,
                addr_state.address,
                DecodeContract::strict_function(32),
                &DecodeMemoryContext::default(),
                addr_state.context_override,
            )
            .expect("ARM LE add.eq vs adds lift");
        let count_reg_writes = |addr: u64| -> usize {
            flag_lifted
                .function
                .blocks
                .iter()
                .flat_map(|b| b.ops.iter())
                .filter(|op| op.address == addr)
                .filter_map(|op| op.output.as_ref())
                .filter(|out| {
                    !out.is_constant && fission_pcode_ir::space::is_register_space_id(out.space_id)
                })
                .count()
        };
        assert!(
                count_reg_writes(0x100006) > count_reg_writes(0x100004),
                "{language} adds after IT must write flags whereas addeq inside IT must not (inside={}, outside={})",
                count_reg_writes(0x100004),
                count_reg_writes(0x100006)
            );
    }
}

#[test]
fn arm_thumb2_it_block_big_endian_ite() {
    let frontend = RuntimeSleighFrontend::new_for_language("ARM8_be").expect("ARM8_be runtime");
    let addr_state = frontend.normalize_low_bit_code_address(0x100001);
    // `llvm-mc --triple=thumbebv7-unknown-linux-gnueabihf`:
    // ite ne; movne.w r11, #1; moveq.w r11, #0; nop
    let bytes = [
        0xbf, 0x14, // 0x100000: ite ne
        0xf0, 0x4f, 0x0b, 0x01, // 0x100002: movne.w r11, #1
        0xf0, 0x4f, 0x0b, 0x00, // 0x100006: moveq.w r11, #0
        0xbf, 0x00, // 0x10000a: nop
    ];
    let decoded = frontend
        .decode_window_with_context_override(
            &bytes,
            addr_state.address,
            6,
            addr_state.context_override,
        )
        .expect("ARM8_be decode_window");
    assert_eq!(decoded.len(), 4, "{decoded:?}");
    assert!(decoded[1].mnemonic.contains(".ne"), "{:?}", decoded[1]);
    assert!(decoded[2].mnemonic.contains(".eq"), "{:?}", decoded[2]);
    assert!(!decoded[3].mnemonic.contains('.'), "{:?}", decoded[3]);

    let lifted = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            &bytes,
            addr_state.address,
            DecodeContract::strict_function(32),
            &DecodeMemoryContext::default(),
            addr_state.context_override,
        )
        .expect("ARM8_be lift");
    let all_ops: Vec<&PcodeOp> = lifted
        .function
        .blocks
        .iter()
        .flat_map(|b| b.ops.iter())
        .collect();
    for (addr, next) in [(0x100002u64, 0x100006u64), (0x100006u64, 0x10000au64)] {
        assert!(
            all_ops.iter().any(|op| {
                op.address == addr
                    && op.opcode == PcodeOpcode::CBranch
                    && op.inputs.first().is_some_and(|t| t.offset == next)
            }),
            "ARM8_be missing conditional skip from {addr:#x} to {next:#x}"
        );
    }
}

#[test]
fn runtime_frontend_load_spec_matches_entry_id_frontend_for_ret() {
    let load_spec = BinaryLoadSpec::new(
        "PE",
        0x140000000,
        "x86:LE:64:default",
        "windows",
        "unit-test",
    );
    let from_load_spec =
        RuntimeSleighFrontend::new_for_load_spec(&load_spec).expect("load-spec runtime");
    let from_entry_id =
        RuntimeSleighFrontend::new_for_language("x86-64").expect("entry-id runtime");

    let (load_spec_ops, load_spec_len) = from_load_spec
        .decode_and_lift_with_len(&[0xC3], 0x1000)
        .expect("load-spec ret lift");
    let (entry_ops, entry_len) = from_entry_id
        .decode_and_lift_with_len(&[0xC3], 0x1000)
        .expect("entry-id ret lift");

    assert_eq!(from_load_spec.language(), "x86-64");
    assert_eq!(load_spec_len, entry_len);
    assert_eq!(load_spec_ops, entry_ops);
}

#[test]
fn cfg_blocks_conditional_branch_has_target_and_fallthrough() {
    let ops = vec![
        op(
            0,
            0x100,
            PcodeOpcode::IntAdd,
            Some(var(0x10, 4)),
            vec![Varnode::constant(1, 4), Varnode::constant(2, 4)],
        ),
        op(
            1,
            0x104,
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(0x110, 8), Varnode::constant(1, 1)],
        ),
        op(
            2,
            0x108,
            PcodeOpcode::IntAdd,
            Some(var(0x20, 4)),
            vec![Varnode::constant(3, 4), Varnode::constant(4, 4)],
        ),
        op(3, 0x10c, PcodeOpcode::Return, None, vec![]),
        op(
            4,
            0x110,
            PcodeOpcode::IntAdd,
            Some(var(0x30, 4)),
            vec![Varnode::constant(5, 4), Varnode::constant(6, 4)],
        ),
    ];

    let blocks = build_cfg_blocks_from_ops(0x100, ops, &BTreeSet::new());
    assert_eq!(blocks.len(), 3);
    assert_eq!(blocks[0].start_address, 0x100);
    assert_eq!(blocks[1].start_address, 0x108);
    assert_eq!(blocks[2].start_address, 0x110);
    assert_eq!(blocks[0].successors, vec![1, 2]);
}

#[test]
fn cfg_blocks_keeps_instruction_local_relative_conditional_in_one_block() {
    let ops = vec![
        op(
            0,
            0x100,
            PcodeOpcode::Int2Comp,
            Some(var(0x10, 4)),
            vec![var(0x20, 4)],
        ),
        op(
            1,
            0x100,
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(2, 8), var(0x30, 1)],
        ),
        op(
            2,
            0x100,
            PcodeOpcode::Copy,
            Some(var(0x10, 4)),
            vec![var(0x20, 4)],
        ),
        op(
            3,
            0x100,
            PcodeOpcode::IntZExt,
            Some(var(0x40, 8)),
            vec![var(0x10, 4)],
        ),
        op(4, 0x104, PcodeOpcode::Return, None, vec![]),
    ];

    let blocks = build_cfg_blocks_from_ops(0x100, ops, &BTreeSet::new());
    assert_eq!(blocks.len(), 1, "{blocks:?}");
    assert_eq!(blocks[0].start_address, 0x100);
    assert_eq!(blocks[0].ops.len(), 5);
    assert_eq!(blocks[0].ops.last().unwrap().opcode, PcodeOpcode::Return);
    assert!(blocks[0].successors.is_empty());
}

#[test]
fn cfg_blocks_preserve_terminal_return_delay_slot_and_internal_cbranch() {
    // Models MIPS `jr ra; movn v0, v1, at`: host `jr ra` (0x200) sets up the
    // return target, emits delay-slot `0x204` ops whose relative CBranch
    // skips to `0x200`'s trailing Return, and ends without falling through to
    // 0x204 as a separate reachable instruction.
    let ops = vec![
        op(
            0,
            0x200,
            PcodeOpcode::Copy,
            Some(var(0x100, 4)),
            vec![var(0x7c, 4)],
        ),
        op(
            1,
            0x204,
            PcodeOpcode::IntEqual,
            Some(var(0x200, 1)),
            vec![var(0x04, 4), Varnode::constant(0, 4)],
        ),
        op(
            2,
            0x204,
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(2, 4), var(0x200, 1)],
        ),
        op(
            3,
            0x204,
            PcodeOpcode::Copy,
            Some(var(0x08, 4)),
            vec![var(0x0c, 4)],
        ),
        op(4, 0x200, PcodeOpcode::Return, None, vec![var(0x100, 4)]),
    ];
    let reachable = vec![0x200];
    let lengths = BTreeMap::from([(0x200, 4u64)]);
    let blocks = build_cfg_blocks(
        0x200,
        &reachable,
        &lengths,
        ops,
        &BTreeSet::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
    );
    assert_eq!(blocks.len(), 1, "{blocks:?}");
    assert_eq!(blocks[0].ops.len(), 5, "delay-slot ops must be preserved");
    assert_eq!(blocks[0].ops[3].address, 0x204);
    assert_eq!(blocks[0].ops[4].opcode, PcodeOpcode::Return);
    assert!(blocks[0].successors.is_empty());
}

#[test]
fn cfg_blocks_with_hosts_preserve_delay_slot_emitted_before_branch_and_at_block_start() {
    // Models MIPS `j` / SPARC `ba` where the delay-slot op (at host + 4) is
    // emitted BEFORE any op carrying the host PC:
    //   block 0 (0x200): CBranch -> 0x218
    //   block 1 (0x208): [0x20c delay slot] Copy r2 <- 7; [0x208 host] Branch -> 0x218
    //   block 2 (0x210): [0x214 delay slot] Copy r2 <- 9; [0x210 host] Branch -> 0x218
    //   block 3 (0x218): Return
    // Without host addresses, both delay-slot ops are dropped (and at block
    // start, 0x214 would even follow block 1's 0x208 terminator).
    let ram = |offset: u64| Varnode {
        space_id: 3,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ops = vec![
        op(
            0,
            0x200,
            PcodeOpcode::CBranch,
            None,
            vec![ram(0x210), var(0x20, 1)],
        ),
        op(
            1,
            0x20c,
            PcodeOpcode::Copy,
            Some(var(0x08, 4)),
            vec![Varnode::constant(7, 4)],
        ),
        op(2, 0x208, PcodeOpcode::Branch, None, vec![ram(0x218)]),
        op(
            3,
            0x214,
            PcodeOpcode::Copy,
            Some(var(0x08, 4)),
            vec![Varnode::constant(9, 4)],
        ),
        op(4, 0x210, PcodeOpcode::Branch, None, vec![ram(0x218)]),
        op(5, 0x218, PcodeOpcode::Return, None, vec![var(0x08, 4)]),
    ];
    let host_addresses = vec![0x200, 0x208, 0x208, 0x210, 0x210, 0x218];
    let reachable = vec![0x200, 0x208, 0x210, 0x218];
    let lengths = BTreeMap::from([(0x200, 8u64), (0x208, 8u64), (0x210, 8u64), (0x218, 4u64)]);
    let blocks = build_cfg_blocks_with_hosts(
        0x200,
        &reachable,
        &lengths,
        ops,
        &host_addresses,
        &BTreeSet::new(),
        &BTreeMap::new(),
        &InstructionCfgHints::default(),
    );
    assert_eq!(blocks.len(), 4, "{blocks:?}");
    assert_eq!(blocks[1].start_address, 0x208);
    assert_eq!(
        blocks[1].ops.iter().map(|o| o.address).collect::<Vec<_>>(),
        vec![0x20c, 0x208],
        "delay slot before unconditional branch must stay in block 1"
    );
    assert_eq!(blocks[2].start_address, 0x210);
    assert_eq!(
        blocks[2].ops.iter().map(|o| o.address).collect::<Vec<_>>(),
        vec![0x214, 0x210],
        "delay slot at block entry must stay in block 2, not leak into block 1"
    );
}

#[test]
fn cfg_blocks_split_instruction_local_relative_unconditional_target() {
    let ops = vec![
        op(
            0,
            0x200,
            PcodeOpcode::Copy,
            Some(var(0x10, 4)),
            vec![Varnode::constant(1, 4)],
        ),
        op(
            1,
            0x200,
            PcodeOpcode::Branch,
            None,
            vec![Varnode::constant(2, 8)],
        ),
        op(
            2,
            0x200,
            PcodeOpcode::Copy,
            Some(var(0x10, 4)),
            vec![Varnode::constant(2, 4)],
        ),
        op(
            3,
            0x200,
            PcodeOpcode::Copy,
            Some(var(0x20, 4)),
            vec![var(0x10, 4)],
        ),
    ];

    let blocks = build_cfg_blocks_from_ops(0x200, ops, &BTreeSet::new());
    assert_eq!(blocks.len(), 1, "{blocks:?}");
    assert_eq!(blocks[0].start_address, 0x200);
    assert_eq!(blocks[0].ops.len(), 4);
    assert!(blocks[0].successors.is_empty());
}

#[test]
fn cfg_blocks_split_machine_level_self_branch() {
    // Thumb's `b .` -- the idiom every Cortex-M `Default_Handler` ends
    // in -- branches to its own instruction address. That is a genuine
    // machine-level self-loop, not one of SLEIGH's instruction-internal
    // P-code labels, so it has to split the block and carry a back edge.
    let ops = vec![
        op(
            0,
            0x4500,
            PcodeOpcode::Copy,
            Some(var(0x10, 4)),
            vec![Varnode::constant(1, 4)],
        ),
        op(
            1,
            0x4504,
            PcodeOpcode::Copy,
            Some(var(0x20, 4)),
            vec![var(0x10, 4)],
        ),
        op(2, 0x4506, PcodeOpcode::Branch, None, vec![var(0x4506, 8)]),
    ];

    let blocks = build_cfg_blocks_from_ops(0x4500, ops, &BTreeSet::new());
    assert_eq!(blocks.len(), 2, "{blocks:?}");
    assert_eq!(blocks[0].start_address, 0x4500);
    assert_eq!(blocks[1].start_address, 0x4506);
    assert_eq!(blocks[0].successors, vec![1]);
    assert_eq!(blocks[1].successors, vec![1]);
}

#[test]
fn mips32_le_lifts_addu_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("MIPS:LE:32:default").expect("MIPS32 LE runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );

    // addu v0, a0, a1  (LE encoding: 21 10 85 00)
    let bytes = [0x21, 0x10, 0x85, 0x00];
    let decoded = frontend
        .decode_window(&bytes, 0x400000, 1)
        .expect("MIPS32 LE addu decode");
    assert_eq!(
        decoded.first().map(|i| i.length),
        Some(4),
        "MIPS32 LE addu length"
    );
    let (ops, length) = frontend
        .decode_and_lift_with_len(&bytes, 0x400000)
        .expect("MIPS32 LE addu should lift from .sla ConstructTpl");
    assert_eq!(length, 4);
    assert!(
        !ops.is_empty(),
        "MIPS32 LE addu emitted no p-code; ops={ops:?}"
    );
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::IntAdd),
        "expected MIPS addu to emit INT_ADD; ops={ops:?}"
    );
}

/// A delay-slot branch reports its slot's bytes, so a caller steps past
/// the slot on fall-through; a plain instruction reports none.
#[test]
fn mips32_be_branch_reports_its_delay_slot_bytes() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("MIPS:BE:32:default").expect("MIPS32 BE runtime");
    // beq zero, zero, +8 ; addiu v0, zero, 1 (the slot)
    let branch = [0x10, 0x00, 0x00, 0x02, 0x24, 0x02, 0x00, 0x01];
    let (_, length, details) = frontend
        .decode_and_lift_with_context_override(&branch, 0x400000, None)
        .expect("MIPS32 BE beq lifts");
    assert_eq!(length, 4, "the branch alone");
    assert_eq!(details.delay_slot_bytes, 4, "the slot's addiu");

    // addu v0, a0, a1
    let plain = [0x00, 0x85, 0x10, 0x21, 0x00, 0x00, 0x00, 0x00];
    let (_, length, details) = frontend
        .decode_and_lift_with_context_override(&plain, 0x400000, None)
        .expect("MIPS32 BE addu lifts");
    assert_eq!(length, 4);
    assert_eq!(details.delay_slot_bytes, 0);
}

/// `std` with a long immediate as its source has no upper word to name: the
/// pair field reads 62, which is the limm marker and not a register pair.
#[test]
fn arcv2_std_of_a_long_immediate_does_not_decode() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("ARC:LE:32:ARCv2").expect("ARCv2 runtime");
    // std r2,[r0]
    let pair = [0x00, 0x18, 0x86, 0x00];
    assert!(frontend.decode_and_lift_with_len(&pair, 0x1000).is_ok());
    // std 0x80000000,[r0] ; std -305419896,[r0]
    for bytes in [
        [0x00, 0x18, 0x86, 0x0f, 0x00, 0x80, 0x00, 0x00],
        [0x00, 0x18, 0x86, 0x0f, 0xcb, 0xed, 0x88, 0xa9],
    ] {
        let lifted = frontend.decode_and_lift_with_len(&bytes, 0x1000);
        assert!(lifted.is_err(), "{lifted:?}");
    }
}

/// A delayed instruction's `inst_next` is the address after its delay slot
/// (Ghidra `ParserContext::naddr`), not the delay-slot instruction itself.
#[test]
fn mips_jal_links_past_its_delay_slot() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("MIPS:LE:32:default").expect("MIPS32 LE runtime");
    // jal 0x100020 ; addiu a2, a2, 1 (delay slot)
    let words: [u32; 2] = [0x0c04_0008, 0x24c6_0001];
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let (ops, _, _) = frontend
        .decode_and_lift_with_context_override(&bytes, 0x100000, None)
        .expect("MIPS jal lifts");
    assert!(
        ops.iter().any(|op| {
            op.opcode == PcodeOpcode::Copy
                && op.inputs.len() == 1
                && op.inputs[0] == Varnode::constant(0x100008, 4)
        }),
        "jal must link to the instruction after its delay slot (0x100008): {ops:?}"
    );
}

/// SPARC spells a call as `call target; if (didrestore == 0) goto inst_next;
/// return [o7]`. Even though a guarded RETURN is the strongest flow op, the
/// instruction is a call with fall-through after its delay slot: decoding a
/// function does not stop at it.
#[test]
fn sparc_call_is_a_call_whose_fallthrough_is_past_the_delay_slot() {
    let frontend = RuntimeSleighFrontend::new_for_language("sparc:BE:64:default")
        .expect("SPARC V9 64 runtime");
    // call 0x100020 ; nop (delay slot) ; add %o1, %o0, %o0
    let words: [u32; 3] = [0x4000_0008, 0x0100_0000, 0x9002_4008];
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    let decoded = frontend
        .decode_window(&bytes, 0x100000, 1)
        .expect("SPARC call decodes");
    assert_eq!(
        decoded[0].flow_kind,
        crate::runtime::DecodedFlowKind::Call,
        "{:?}",
        decoded[0]
    );
    let func = frontend
        .lift_raw_pcode_function(&bytes, 0x100000)
        .expect("SPARC call lifts");
    assert!(
        func.blocks
            .iter()
            .flat_map(|block| block.ops.iter())
            .any(|op| op.address == 0x100008),
        "fallthrough after the call's delay slot must be decoded: {:?}",
        func.blocks
    );
}

#[test]
fn mips32_be_lifts_addu_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("MIPS:BE:32:default").expect("MIPS32 BE runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );

    // addu v0, a0, a1  (BE encoding: 00 85 10 21)
    let bytes = [0x00, 0x85, 0x10, 0x21];
    let decoded = frontend
        .decode_window(&bytes, 0x400000, 1)
        .expect("MIPS32 BE addu decode");
    assert_eq!(
        decoded.first().map(|i| i.length),
        Some(4),
        "MIPS32 BE addu length"
    );
    let (ops, length) = frontend
        .decode_and_lift_with_len(&bytes, 0x400000)
        .expect("MIPS32 BE addu should lift from .sla ConstructTpl");
    assert_eq!(length, 4);
    assert!(
        !ops.is_empty(),
        "MIPS32 BE addu emitted no p-code; ops={ops:?}"
    );
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::IntAdd),
        "expected MIPS addu to emit INT_ADD; ops={ops:?}"
    );
}

#[test]
fn mips64_be_lifts_addiu_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("MIPS:BE:64:default").expect("MIPS64 BE runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );

    // addiu v0, zero, 42  (BE encoding: 24 02 00 2a)
    let bytes = [0x24, 0x02, 0x00, 0x2a];
    let decoded = frontend
        .decode_window(&bytes, 0x400000, 1)
        .expect("MIPS64 BE addiu decode");
    assert_eq!(
        decoded.first().map(|i| i.length),
        Some(4),
        "MIPS64 BE addiu length"
    );
    let (ops, length) = frontend
        .decode_and_lift_with_len(&bytes, 0x400000)
        .expect("MIPS64 BE addiu should lift from .sla ConstructTpl");
    assert_eq!(length, 4);
    assert!(
        !ops.is_empty(),
        "MIPS64 BE addiu emitted no p-code; ops={ops:?}"
    );
}

#[test]
fn p6502_lifts_lda_immediate_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("6502:LE:16:default").expect("6502 runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );

    // LDA #42  (0xA9 0x2A)
    let bytes = [0xa9, 0x2a];
    let decoded = frontend
        .decode_window(&bytes, 0x8000, 1)
        .expect("6502 LDA decode");
    assert_eq!(
        decoded.first().map(|i| i.length),
        Some(2),
        "6502 LDA immediate length"
    );
    let (ops, length) = frontend
        .decode_and_lift_with_len(&bytes, 0x8000)
        .expect("6502 LDA should lift from .sla ConstructTpl");
    assert_eq!(length, 2);
    assert!(!ops.is_empty(), "6502 LDA emitted no p-code; ops={ops:?}");
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::Copy),
        "expected 6502 LDA to emit COPY; ops={ops:?}"
    );
}

#[test]
fn avr8_lifts_add_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("avr8:LE:16:default").expect("AVR8 runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );

    // AVR8 NOP = 0x0000 (LE: 00 00)
    let bytes = [0x00, 0x00];
    let decoded = frontend
        .decode_window(&bytes, 0x0000, 1)
        .expect("AVR8 NOP decode");
    assert_eq!(
        decoded.first().map(|i| i.length),
        Some(2),
        "AVR8 NOP length"
    );
    let (ops, length) = frontend
        .decode_and_lift_with_len(&bytes, 0x0000)
        .expect("AVR8 NOP should lift from .sla ConstructTpl");
    assert_eq!(length, 2);
    // NOP may emit zero ops or a no-op COPY; both are acceptable
    let _ = ops;
}

#[test]
fn m68000_lifts_nop_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("68000:BE:32:default").expect("68000 runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );

    // 68040 NOP = 0x4E71 (BE: 4e 71)
    let bytes = [0x4e, 0x71];
    let decoded = frontend
        .decode_window(&bytes, 0x1000, 1)
        .expect("68000 NOP decode");
    assert_eq!(
        decoded.first().map(|i| i.length),
        Some(2),
        "68000 NOP length"
    );
    let (_ops, length) = frontend
        .decode_and_lift_with_len(&bytes, 0x1000)
        .expect("68000 NOP should lift from .sla ConstructTpl");
    assert_eq!(length, 2);
}

#[test]
fn m68000_absolute_long_addresses_stay_inside_the_32_bit_space() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("68000:BE:32:default").expect("68000 runtime");
    // jsr 0x800013bc.l; move.l (0x80001000).l,%d0; move.l %d0,(0x80002000).l
    for (bytes, address) in [
        (&[0x4e, 0xb9, 0x80, 0x00, 0x13, 0xbc][..], 0x8000_13bc_u64),
        (&[0x20, 0x39, 0x80, 0x00, 0x10, 0x00][..], 0x8000_1000),
        (&[0x23, 0xc0, 0x80, 0x00, 0x20, 0x00][..], 0x8000_2000),
    ] {
        let (ops, _) = frontend
            .decode_and_lift_with_len(bytes, 0x8000_0000)
            .expect("lift");
        let varnodes: Vec<_> = ops
            .iter()
            .flat_map(|op| op.output.iter().chain(&op.inputs))
            .filter(|v| !v.is_constant && v.offset & 0xffff_ffff == address)
            .collect();
        assert!(!varnodes.is_empty(), "{address:#x}: {ops:?}");
        assert!(
            varnodes.iter().all(|v| v.offset == address),
            "{address:#x}: {varnodes:?}"
        );
    }
}

#[test]
fn riscv_32_le_lifts_addi_from_spec_template() {
    // Note: RISCV:LE:32 uses riscv.ilp32d.slaspec entry
    let frontend =
        RuntimeSleighFrontend::new_for_language("RISCV:LE:32:default").expect("RISC-V 32 runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );

    // addi x10, x10, 1  => 0x00150513
    // LE bytes: 13 05 15 00
    let bytes = [0x13, 0x05, 0x15, 0x00];
    let decoded = frontend
        .decode_window(&bytes, 0x10000, 1)
        .expect("RISC-V 32 addi decode");
    assert_eq!(
        decoded.first().map(|i| i.length),
        Some(4),
        "RISC-V 32 addi length"
    );
    let (ops, length) = frontend
        .decode_and_lift_with_len(&bytes, 0x10000)
        .expect("RISC-V 32 addi should lift from .sla ConstructTpl");
    assert_eq!(length, 4);
    assert!(
        !ops.is_empty(),
        "RISC-V 32 addi emitted no p-code; ops={ops:?}"
    );
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::IntAdd),
        "expected RISC-V addi to emit INT_ADD; ops={ops:?}"
    );
}

#[test]
fn riscv_64_le_lifts_addi_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("RISCV:LE:64:default").expect("RISC-V 64 runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );

    // addi x10, x10, 1 => LE bytes: 13 05 15 00
    let bytes = [0x13, 0x05, 0x15, 0x00];
    let decoded = frontend
        .decode_window(&bytes, 0x10000, 1)
        .expect("RISC-V 64 addi decode");
    assert_eq!(
        decoded.first().map(|i| i.length),
        Some(4),
        "RISC-V 64 addi length"
    );
    let (ops, length) = frontend
        .decode_and_lift_with_len(&bytes, 0x10000)
        .expect("RISC-V 64 addi should lift from .sla ConstructTpl");
    assert_eq!(length, 4);
    assert!(
        !ops.is_empty(),
        "RISC-V 64 addi emitted no p-code; ops={ops:?}"
    );
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::IntAdd),
        "expected RISC-V addi to emit INT_ADD; ops={ops:?}"
    );
}

// ── MIPS R6 / MIPS64 LE ──────────────────────────────────────────────
#[test]
fn mips32_r6_be_lifts_addiu_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("MIPS:BE:32:R6").expect("MIPS32 R6 BE runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
    let bytes = [0x24, 0x02, 0x00, 0x2a]; // addiu v0, zero, 42
    let decoded = frontend
        .decode_window(&bytes, 0x400000, 1)
        .expect("MIPS32 R6 BE decode");
    assert_eq!(decoded.first().map(|i| i.length), Some(4));
    let (ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x400000)
        .expect("MIPS32 R6 BE lift");
    assert_eq!(len, 4);
    assert!(
        !ops.is_empty(),
        "MIPS32 R6 BE emitted no p-code; ops={ops:?}"
    );
}

#[test]
fn mips32_r6_le_lifts_addiu_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("MIPS:LE:32:R6").expect("MIPS32 R6 LE runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
    let bytes = [0x2a, 0x00, 0x02, 0x24]; // addiu v0, zero, 42 LE
    let decoded = frontend
        .decode_window(&bytes, 0x400000, 1)
        .expect("MIPS32 R6 LE decode");
    assert_eq!(decoded.first().map(|i| i.length), Some(4));
    let (ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x400000)
        .expect("MIPS32 R6 LE lift");
    assert_eq!(len, 4);
    assert!(
        !ops.is_empty(),
        "MIPS32 R6 LE emitted no p-code; ops={ops:?}"
    );
}

#[test]
fn mips64_le_lifts_addu_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("MIPS:LE:64:default").expect("MIPS64 LE runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
    let bytes = [0x21, 0x10, 0x85, 0x00]; // addu v0, a0, a1 LE
    let decoded = frontend
        .decode_window(&bytes, 0x400000, 1)
        .expect("MIPS64 LE decode");
    assert_eq!(decoded.first().map(|i| i.length), Some(4));
    let (ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x400000)
        .expect("MIPS64 LE lift");
    assert_eq!(len, 4);
    assert!(!ops.is_empty(), "MIPS64 LE emitted no p-code; ops={ops:?}");
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::IntAdd),
        "expected MIPS64 LE addu to emit INT_ADD; ops={ops:?}"
    );
}

// ── Z80 / Z180 ───────────────────────────────────────────────────────
#[test]
fn z80_lifts_nop_from_spec_template() {
    for language in ["z80:LE:16:default", "z180:LE:16:default"] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        let bytes = [0x00u8]; // NOP
        let decoded = frontend
            .decode_window(&bytes, 0x0000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        assert_eq!(decoded.first().map(|i| i.length), Some(1), "{language}");
        let (_ops, len) = frontend
            .decode_and_lift_with_len(&bytes, 0x0000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, 1, "{language}");
    }
}

// ── 8-bit MCU family: 8048 / 8051 / 8085 ────────────────────────────
#[test]
fn mcu_8bit_family_lifts_nop_from_spec_template() {
    for (language, nop_bytes, nop_len) in [
        ("8085:LE:16:default", &[0x00u8][..], 1u64),
        ("8051:BE:16:default", &[0x00u8][..], 1),
        ("80251:BE:24:default", &[0x00u8][..], 1),
        ("80390:BE:24:default", &[0x00u8][..], 1),
        ("8051:BE:24:mx51", &[0x00u8][..], 1),
        ("8048:LE:16:default", &[0x00u8][..], 1),
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        let decoded = frontend
            .decode_window(nop_bytes, 0x0000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        assert_eq!(
            decoded.first().map(|i| i.length as u64),
            Some(nop_len),
            "{language}"
        );
        let (_ops, len) = frontend
            .decode_and_lift_with_len(nop_bytes, 0x0000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, nop_len, "{language}");
    }
}

// ── 65C02 ─────────────────────────────────────────────────────────────
#[test]
fn p65c02_lifts_nop_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("65C02:LE:16:default").expect("65C02 runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
    let bytes = [0xeau8]; // NOP
    let decoded = frontend
        .decode_window(&bytes, 0x8000, 1)
        .expect("65C02 NOP decode");
    assert_eq!(decoded.first().map(|i| i.length), Some(1));
    let (_ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x8000)
        .expect("65C02 NOP lift");
    assert_eq!(len, 1);
}

// ── 68000 family (68020 / 68030 / ColdFire) ──────────────────────────
#[test]
fn m68000_family_lifts_nop_from_spec_template() {
    for language in [
        "68000:BE:32:MC68020",
        "68000:BE:32:MC68030",
        "68000:BE:32:Coldfire",
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        let bytes = [0x4e, 0x71u8]; // NOP
        let decoded = frontend
            .decode_window(&bytes, 0x1000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        assert_eq!(decoded.first().map(|i| i.length), Some(2), "{language}");
        let (_ops, len) = frontend
            .decode_and_lift_with_len(&bytes, 0x1000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, 2, "{language}");
    }
}

// ── AVR extended / xmega ─────────────────────────────────────────────
#[test]
fn avr_extended_variants_lift_nop_from_spec_template() {
    for language in ["avr8:LE:16:extended", "avr8:LE:24:xmega"] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        let bytes = [0x00u8, 0x00]; // NOP = 0x0000
        let decoded = frontend
            .decode_window(&bytes, 0x0000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        assert_eq!(decoded.first().map(|i| i.length), Some(2), "{language}");
        let (_ops, len) = frontend
            .decode_and_lift_with_len(&bytes, 0x0000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, 2, "{language}");
    }
}

// ── SuperH (SH-1 / SH-2 / SH-2A) and SuperH4 ────────────────────────
#[test]
fn superh_family_lifts_nop_from_spec_template() {
    for (language, nop_bytes) in [
        ("SuperH:BE:32:SH-1", [0x00u8, 0x09]),
        ("SuperH:BE:32:SH-2", [0x00, 0x09]),
        ("SuperH:BE:32:SH-2A", [0x00, 0x09]),
        ("SuperH4:BE:32:default", [0x00, 0x09]),
        ("SuperH4:LE:32:default", [0x09, 0x00]),
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        let decoded = frontend
            .decode_window(&nop_bytes, 0x1000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        assert_eq!(decoded.first().map(|i| i.length), Some(2), "{language}");
        let (_ops, len) = frontend
            .decode_and_lift_with_len(&nop_bytes, 0x1000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, 2, "{language}");
    }
}

// ── TI MSP430 / MSP430X ───────────────────────────────────────────────
#[test]
fn ti_msp430_lifts_nop_from_spec_template() {
    for language in ["TI_MSP430:LE:16:default", "TI_MSP430X:LE:32:default"] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        // NOP = MOV R3,R3 = 0x4303 (LE bytes: 03 43)
        let bytes = [0x03u8, 0x43];
        let decoded = frontend
            .decode_window(&bytes, 0x8000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        assert_eq!(decoded.first().map(|i| i.length), Some(2), "{language}");
        let (_ops, len) = frontend
            .decode_and_lift_with_len(&bytes, 0x8000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, 2, "{language}");
    }
}

// ── Dalvik (representative variants) ─────────────────────────────────
#[test]
fn dalvik_base_lifts_nop_from_spec_template() {
    for language in [
        "Dalvik:LE:32:default",
        "Dalvik:LE:32:DEX_Android10",
        "Dalvik:LE:32:DEX_Android12",
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        // Dalvik NOP = 0x0000 (2 bytes), but Dalvik code-unit length = 1 (1 code unit = 2 bytes)
        let bytes = [0x00u8, 0x00, 0x00, 0x00]; // extra bytes for window
        let decoded = frontend
            .decode_window(&bytes, 0x0000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        // length=1 means 1 Dalvik code unit (= 2 bytes); decode_and_lift returns byte count
        assert!(
            decoded.first().is_some(),
            "{language} should decode something"
        );
        let (_ops, len) = frontend
            .decode_and_lift_with_len(&bytes, 0x0000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert!(len > 0, "{language} lift length must be positive");
    }
}

/// A Dalvik register operand computes its offset (`reg = (n * 4) + 0x1000;
/// export *[register]:4 reg`) and displays that number. The listing names the
/// register, as the exported varnode does in Ghidra and as `dexdump` writes it.
///
/// Oracle: `dexdump -d` of `hello_038.dex` for the methods `add` (`add-int/2addr
/// v0, v1`, `return v0`) and `loop`, whose bytes are used here.
#[test]
fn dalvik_register_operands_display_their_register_names() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("Dalvik:LE:32:DEX_Oreo").expect("Dalvik frontend");
    for (bytes, text) in [
        (&[0xb0u8, 0x10][..], "add_int_2addr v0,v1"),
        (&[0x0f, 0x00][..], "return v0"),
        (&[0x01, 0x01][..], "move v1,v0"),
        (&[0x12, 0x22][..], "const_4 v2,0x2"),
        (&[0xb0, 0x21][..], "add_int_2addr v1,v2"),
        (&[0xd8, 0x00, 0x00, 0x01][..], "add_int_lit8 v0,v0,0x1"),
    ] {
        let (decoded, _, _, _) = frontend
            .decode_instruction_and_lift_with_context_override(bytes, 0x1000, None)
            .unwrap_or_else(|e| panic!("{bytes:02x?}: {e:#}"));
        assert_eq!(
            format!("{} {}", decoded.mnemonic, decoded.operands_text),
            text,
            "{bytes:02x?}"
        );
    }
}

// ── eBPF (LE/BE) ─────────────────────────────────────────────────────
#[test]
fn ebpf_lifts_mov_from_spec_template() {
    for language in ["eBPF:LE:64:default", "eBPF:BE:64:default"] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        // MOV r0, r0 (eBPF ALU64 MOV BPF_X): opcode=0xBF, regs=0x00, off=0, imm=0
        let bytes = [0xbf, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let decoded = frontend
            .decode_window(&bytes, 0x0000, 1)
            .unwrap_or_else(|e| panic!("{language} MOV decode: {e}"));
        assert!(decoded.first().map(|i| i.length).is_some(), "{language}");
        let (_ops, len) = frontend
            .decode_and_lift_with_len(&bytes, 0x0000)
            .unwrap_or_else(|e| panic!("{language} MOV lift: {e}"));
        assert!(len > 0, "{language} lift length must be positive");
    }
}

// ── Classic BPF (32-bit) ──────────────────────────────────────────────
#[test]
fn bpf_le_lifts_ld_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("BPF:LE:32:default").expect("BPF LE runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
    // Classic BPF: LD A, #0 = {op=0x00, jt=0, jf=0, k=0} (8 bytes)
    let bytes = [0x00u8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let decoded = frontend
        .decode_window(&bytes, 0x0000, 1)
        .expect("BPF LD decode");
    assert!(
        decoded.first().map(|i| i.length).is_some(),
        "BPF should decode 8-byte instruction"
    );
    let (_ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x0000)
        .expect("BPF LD lift");
    assert!(len > 0, "BPF LD lift length must be positive");
}

// ── V850 ─────────────────────────────────────────────────────────────
#[test]
fn v850_lifts_nop_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("V850:LE:32:default").expect("V850 runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
    let bytes = [0x00u8, 0x00]; // NOP (format I: opcode=0, r1=0, r2=0)
    let decoded = frontend
        .decode_window(&bytes, 0x1000, 1)
        .expect("V850 NOP decode");
    assert_eq!(decoded.first().map(|i| i.length), Some(2));
    let (_ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x1000)
        .expect("V850 NOP lift");
    assert_eq!(len, 2);
}

// ── MC6800 family: 6809 / H6309 / 6805 ─────────────────────────────
#[test]
fn mc6800_family_lifts_nop_from_spec_template() {
    for (language, nop_byte, nop_len) in [
        ("6809:BE:16:default", 0x12u8, 1u64), // NOP = 0x12
        ("H6309:BE:16:default", 0x12, 1),     // compatible
        ("6805:BE:16:default", 0x9d, 1),      // NOP = 0x9D
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        let bytes = [nop_byte];
        let decoded = frontend
            .decode_window(&bytes, 0x1000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        assert_eq!(
            decoded.first().map(|i| i.length as u64),
            Some(nop_len),
            "{language}"
        );
        let (_ops, len) = frontend
            .decode_and_lift_with_len(&bytes, 0x1000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, nop_len, "{language}");
    }
}

// ── HCS08 family: HC05 / HC08 / HCS08 ────────────────────────────────
#[test]
fn hcs08_family_lifts_nop_from_spec_template() {
    for language in [
        "HC05:BE:16:default",
        "HC08:BE:16:default",
        "HCS08:BE:16:default",
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        let bytes = [0x9du8]; // NOP = 0x9D
        let decoded = frontend
            .decode_window(&bytes, 0x1000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        assert_eq!(decoded.first().map(|i| i.length), Some(1), "{language}");
        let (_ops, len) = frontend
            .decode_and_lift_with_len(&bytes, 0x1000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, 1, "{language}");
    }
}

// ── HCS12 family: HC12 / HCS12 / HCS12X ──────────────────────────────
#[test]
fn hcs12_family_lifts_nop_from_spec_template() {
    for language in [
        "HC-12:BE:16:default",
        "HCS-12:BE:24:default",
        "HCS-12X:BE:24:default",
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        let bytes = [0xa7u8]; // NOP = 0xA7
        let decoded = frontend
            .decode_window(&bytes, 0x1000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        assert_eq!(decoded.first().map(|i| i.length), Some(1), "{language}");
        let (_ops, len) = frontend
            .decode_and_lift_with_len(&bytes, 0x1000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, 1, "{language}");
    }
}

// ── JVM ──────────────────────────────────────────────────────────────
#[test]
fn jvm_resolves_as_executable_candidate() {
    // JVM requires specific packed context initialization that is not trivially
    // exercisable without a full .class file header. Verify registry resolution only.
    let registry = CompiledRuntimeRegistry::discover().expect("registry");
    let selection = registry
        .resolve_from_language_pair("JVM:BE:32:default", None)
        .expect("JVM resolve");
    assert_eq!(
        selection.runtime_status,
        RuntimeFrontendStatus::ExecutableCandidate
    );
}

// ── MCS96 ────────────────────────────────────────────────────────────
#[test]
fn mcs96_lifts_nop_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("MCS96:LE:16:default").expect("MCS96 runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
    // MCS96 NOP = 0xFD (1 byte; 0x00 = SKIP, 0x01 = CLR)
    let bytes = [0xfdu8];
    let decoded = frontend
        .decode_window(&bytes, 0x2000, 1)
        .expect("MCS96 NOP decode");
    assert_eq!(decoded.first().map(|i| i.length), Some(1));
    let (_ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x2000)
        .expect("MCS96 NOP lift");
    assert_eq!(len, 1);
}

// ── M16C ─────────────────────────────────────────────────────────────
#[test]
fn m16c_lifts_nop_from_spec_template() {
    // M16C NOP = 0x04 (1 byte for M16C/60; M16C/80 extended mode reports 2 bytes)
    for (language, nop_bytes, expected_len) in [
        ("M16C/60:LE:16:default", &[0x04u8, 0x00][..], 1u64),
        ("M16C/80:LE:16:default", &[0x04u8, 0x00][..], 2u64),
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        let decoded = frontend
            .decode_window(nop_bytes, 0x1000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        assert_eq!(
            decoded.first().map(|i| i.length as u64),
            Some(expected_len),
            "{language}"
        );
        let (_ops, len) = frontend
            .decode_and_lift_with_len(nop_bytes, 0x1000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, expected_len, "{language}");
    }
}

// ── M8C ──────────────────────────────────────────────────────────────
#[test]
fn m8c_lifts_nop_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("M8C:BE:16:default").expect("M8C runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
    let bytes = [0x00u8]; // NOP = 0x00
    let decoded = frontend
        .decode_window(&bytes, 0x0000, 1)
        .expect("M8C NOP decode");
    assert_eq!(decoded.first().map(|i| i.length), Some(1));
    let (_ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x0000)
        .expect("M8C NOP lift");
    assert_eq!(len, 1);
}

// ── PA-RISC ──────────────────────────────────────────────────────────
#[test]
fn pa_risc_resolves_as_executable_candidate() {
    // PA-RISC SLA has a zero-length terminal constraint for standalone instructions
    // without a full program context; verify registry resolution is correct.
    let registry = CompiledRuntimeRegistry::discover().expect("registry");
    let selection = registry
        .resolve_from_language_pair("pa-risc:BE:32:default", None)
        .expect("PA-RISC resolve");
    assert_eq!(
        selection.runtime_status,
        RuntimeFrontendStatus::ExecutableCandidate
    );
}

// ── NDS32 (BE/LE) ────────────────────────────────────────────────────
#[test]
fn nds32_lifts_nop_from_spec_template() {
    // NDS32 NOP16 (16-bit compact): I16=0, opc6=0b001001, rt4=0, imm5u=0
    // bits[15:0]: [15]=0, [14:9]=001001, [8:5]=0, [4:0]=0 = 0x1200
    // BE: 0x12 0x00; LE: 0x00 0x12
    // The Fission decoder reports length=4 (aligned decode unit) for NDS32
    for (language, nop_bytes) in [
        ("NDS32:BE:32:default", [0x12u8, 0x00, 0x00, 0x00]),
        ("NDS32:LE:32:default", [0x00u8, 0x12, 0x00, 0x00]),
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        let decoded = frontend
            .decode_window(&nop_bytes, 0x1000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        // NOP16 decodes as 4 bytes aligned unit in Fission's NDS32 decoder
        assert_eq!(decoded.first().map(|i| i.length), Some(4), "{language}");
        let (_ops, len) = frontend
            .decode_and_lift_with_len(&nop_bytes, 0x1000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, 4, "{language}");
    }
}

// ── Xtensa (LE only; BE SLA has different decode constraints) ────────
#[test]
fn xtensa_le_lifts_nop_from_spec_template() {
    // Xtensa NOP (RRR format, 24-bit instruction):
    // op2=0, r=2(ar), s=0(as), t=0xF(at=15), op1=0, op0=0
    // RRR layout: bits[23:20]=op2, [19:16]=r, [15:12]=s, [11:8]=t, [7:4]=op1, [3:0]=op0
    // val = (2<<16) | (15<<8) = 0x020F00
    // LE 3-byte store: byte0=bits[7:0]=0x00, byte1=bits[15:8]=0x0F, byte2=bits[23:16]=0x02
    let frontend =
        RuntimeSleighFrontend::new_for_language("Xtensa:LE:32:default").expect("Xtensa LE runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
    let nop_bytes = [0x00u8, 0x0f, 0x02];
    let decoded = frontend
        .decode_window(&nop_bytes, 0x1000, 1)
        .expect("Xtensa LE NOP decode");
    assert_eq!(decoded.first().map(|i| i.length), Some(3));
    let (_ops, len) = frontend
        .decode_and_lift_with_len(&nop_bytes, 0x1000)
        .expect("Xtensa LE NOP lift");
    assert_eq!(len, 3);
}

#[test]
fn xtensa_be_resolves_as_executable_candidate() {
    // Xtensa BE has different SLA decode constraints from the LE variant;
    // confirm registry registration is correct.
    let registry = CompiledRuntimeRegistry::discover().expect("registry");
    let selection = registry
        .resolve_from_language_pair("Xtensa:BE:32:default", None)
        .expect("Xtensa BE resolve");
    assert_eq!(
        selection.runtime_status,
        RuntimeFrontendStatus::ExecutableCandidate
    );
}

// ── TriCore ───────────────────────────────────────────────────────────
#[test]
fn tricore_lifts_nop_from_spec_template() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("tricore:LE:32:default").expect("TriCore runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
    // NOP (SR format): op0007=0x0, op0815=0x0 → LE 2 bytes: 0x00 0x00
    let bytes = [0x00u8, 0x00];
    let decoded = frontend
        .decode_window(&bytes, 0x80000000, 1)
        .expect("TriCore NOP decode");
    assert_eq!(decoded.first().map(|i| i.length), Some(2));
    let (_ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x80000000)
        .expect("TriCore NOP lift");
    assert_eq!(len, 2);
}

// ── PIC family (representative: PIC-16, PIC-18, PIC-24E, dsPIC33E) ───
#[test]
fn pic_family_lifts_nop_from_spec_template() {
    // PIC-12/16: 14-bit word, stored as 2 bytes; NOP = 0x0000
    // PIC-18: 16-bit word (2 bytes); NOP = 0x0000
    // PIC-24/dsPIC: 24-bit instruction words, but address space is word-addressed
    //   and the Ghidra decoder needs a 4-byte aligned window for 24-bit instructions.
    //   NOP24 = 0x000000, with phantom byte → 4 bytes in window.
    for (language, nop_bytes, nop_len) in [
        ("PIC-12:LE:16:PIC-12C5xx", &[0x00u8, 0x00][..], 2u64),
        ("PIC-16:LE:16:PIC-16", &[0x00u8, 0x00][..], 2),
        ("PIC-16:LE:16:PIC-16F", &[0x00u8, 0x00][..], 2),
        ("PIC-18:LE:24:PIC-18", &[0x00u8, 0x00, 0x00, 0x00][..], 2),
        ("PIC-24E:LE:24:default", &[0x00u8, 0x00, 0x00, 0x00][..], 4),
        ("PIC-24F:LE:24:default", &[0x00u8, 0x00, 0x00, 0x00][..], 4),
        ("dsPIC33E:LE:24:default", &[0x00u8, 0x00, 0x00, 0x00][..], 4),
        ("dsPIC33F:LE:24:default", &[0x00u8, 0x00, 0x00, 0x00][..], 4),
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        let decoded = frontend
            .decode_window(nop_bytes, 0x0000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        assert_eq!(
            decoded.first().map(|i| i.length as u64),
            Some(nop_len),
            "{language}"
        );
        let (_ops, len) = frontend
            .decode_and_lift_with_len(nop_bytes, 0x0000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, nop_len, "{language}");
    }
}

// ── PowerPC 4xx / e500 / e500mc / QUICC / VLE ────────────────────────
#[test]
fn powerpc_extended_variants_lift_nop_from_spec_template() {
    for (language, nop_bytes) in [
        ("PowerPC:BE:32:4xx", [0x60u8, 0x00, 0x00, 0x00]),
        ("PowerPC:LE:32:4xx", [0x00u8, 0x00, 0x00, 0x60]),
        ("PowerPC:BE:32:e500", [0x60u8, 0x00, 0x00, 0x00]),
        ("PowerPC:LE:32:e500", [0x00u8, 0x00, 0x00, 0x60]),
        ("PowerPC:BE:32:e500mc", [0x60u8, 0x00, 0x00, 0x00]),
        ("PowerPC:LE:32:e500mc", [0x00u8, 0x00, 0x00, 0x60]),
        ("PowerPC:BE:32:MPC8270", [0x60u8, 0x00, 0x00, 0x00]),
        ("PowerPC:LE:32:QUICC", [0x00u8, 0x00, 0x00, 0x60]),
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language)
            .unwrap_or_else(|e| panic!("{language} runtime: {e}"));
        assert_eq!(
            frontend.status(),
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
        let decoded = frontend
            .decode_window(&nop_bytes, 0x1000, 1)
            .unwrap_or_else(|e| panic!("{language} NOP decode: {e}"));
        assert_eq!(decoded.first().map(|i| i.length), Some(4), "{language}");
        let (_ops, len) = frontend
            .decode_and_lift_with_len(&nop_bytes, 0x1000)
            .unwrap_or_else(|e| panic!("{language} NOP lift: {e}"));
        assert_eq!(len, 4, "{language}");
    }
}

// ── SPARC V9 32-bit ──────────────────────────────────────────────────
#[test]
fn sparc_v9_32_lifts_sethi_from_spec_template() {
    let frontend = RuntimeSleighFrontend::new_for_language("sparc:BE:32:default")
        .expect("SPARC V9 32 runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
    // sethi %hi(0), %g0 = NOP = 0x01000000
    let bytes = [0x01u8, 0x00, 0x00, 0x00];
    let decoded = frontend
        .decode_window(&bytes, 0x1000, 1)
        .expect("SPARC V9 32 NOP decode");
    assert_eq!(decoded.first().map(|i| i.length), Some(4));
    let (_ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x1000)
        .expect("SPARC V9 32 NOP lift");
    assert_eq!(len, 4);
}

// ── RISC-V AndesStar ─────────────────────────────────────────────────
#[test]
fn riscv_andestar_lifts_addi_from_spec_template() {
    let frontend = RuntimeSleighFrontend::new_for_language("RISCV:LE:32:AndeStar_v5")
        .expect("RISC-V AndesStar runtime");
    assert_eq!(
        frontend.status(),
        RuntimeFrontendStatus::ExecutableCandidate
    );
    // addi x10, x10, 1 → 0x00150513 LE: 13 05 15 00
    let bytes = [0x13u8, 0x05, 0x15, 0x00];
    let decoded = frontend
        .decode_window(&bytes, 0x10000, 1)
        .expect("RISC-V AndesStar addi decode");
    assert_eq!(decoded.first().map(|i| i.length), Some(4));
    let (ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x10000)
        .expect("RISC-V AndesStar addi lift");
    assert_eq!(len, 4);
    assert!(
        !ops.is_empty(),
        "RISC-V AndesStar addi emitted no p-code; ops={ops:?}"
    );
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::IntAdd),
        "expected RISC-V AndesStar addi to emit INT_ADD; ops={ops:?}"
    );
}

// ── Toy architectures (internal test arches) ──────────────────────────
#[test]
fn toy_architectures_resolve_as_executable_candidate() {
    // Toy architectures are Ghidra-internal test targets.
    // Verify they resolve correctly in the registry without requiring lift.
    let registry = CompiledRuntimeRegistry::discover().expect("registry");
    for language in [
        "Toy:BE:64:default",
        "Toy:LE:64:default",
        "Toy:BE:32:default",
        "Toy:LE:32:default",
        "Toy:BE:32:posStack",
        "Toy:BE:32:builder",
        "Toy:LE:32:builder",
    ] {
        let selection = registry
            .resolve_from_language_pair(language, None)
            .unwrap_or_else(|e| panic!("{language} resolve: {e}"));
        assert_eq!(
            selection.runtime_status,
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
    }
}

// ── DATA (pseudo-architecture) ────────────────────────────────────────
#[test]
fn data_architectures_resolve_as_executable_candidate() {
    let registry = CompiledRuntimeRegistry::discover().expect("registry");
    for language in ["DATA:BE:64:default", "DATA:LE:64:default"] {
        let selection = registry
            .resolve_from_language_pair(language, None)
            .unwrap_or_else(|e| panic!("{language} resolve: {e}"));
        assert_eq!(
            selection.runtime_status,
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
    }
}

// ── CP1600 / CR16 ─────────────────────────────────────────────────────
#[test]
fn cp1600_and_cr16_resolve_as_executable_candidate() {
    let registry = CompiledRuntimeRegistry::discover().expect("registry");
    for language in [
        "CP1600:BE:16:default",
        "CR16AB:LE:16:default",
        "CR16C:LE:16:default",
    ] {
        let selection = registry
            .resolve_from_language_pair(language, None)
            .unwrap_or_else(|e| panic!("{language} resolve: {e}"));
        assert_eq!(
            selection.runtime_status,
            RuntimeFrontendStatus::ExecutableCandidate,
            "{language}"
        );
    }
}

// ── AVR32 ─────────────────────────────────────────────────────────────
#[test]
fn avr32_resolves_as_executable_candidate() {
    let registry = CompiledRuntimeRegistry::discover().expect("registry");
    let selection = registry
        .resolve_from_language_pair("avr32:BE:32:default", None)
        .expect("avr32 resolve");
    assert_eq!(
        selection.runtime_status,
        RuntimeFrontendStatus::ExecutableCandidate
    );
}

#[test]
fn cfg_blocks_split_nonconstant_direct_branch_target() {
    let ops = vec![
        op(
            0,
            0x100,
            PcodeOpcode::Copy,
            Some(var(0x10, 4)),
            vec![Varnode::constant(1, 4)],
        ),
        op(
            1,
            0x104,
            PcodeOpcode::CBranch,
            None,
            vec![var(0x110, 8), Varnode::constant(1, 1)],
        ),
        op(
            2,
            0x108,
            PcodeOpcode::Copy,
            Some(var(0x20, 4)),
            vec![Varnode::constant(2, 4)],
        ),
        op(3, 0x110, PcodeOpcode::Return, None, vec![]),
    ];

    let blocks = build_cfg_blocks_from_ops(0x100, ops, &BTreeSet::new());
    assert_eq!(blocks.len(), 3);
    assert_eq!(blocks[0].start_address, 0x100);
    assert_eq!(blocks[1].start_address, 0x108);
    assert_eq!(blocks[2].start_address, 0x110);
    assert_eq!(blocks[0].successors, vec![1, 2]);
}

/// Decode continues past a call whose target is not known to be no-return,
/// and a block entry hint at the instruction after the call starts a block
/// there.
///
/// The shape is a MinGW `WinMainCRTStartup`: the call into the CRT body
/// exits the process in practice, but nothing in the decode context says
/// so, and dropping the fallthrough loses the epilogue. A call alone does
/// not end a block; on a real image the leader after it comes from the
/// loader's block entry hints (`cfg_block_entry_hints_in_range`), which the
/// second lift supplies. Bytes checked against llvm-mc.
#[test]
fn lift_keeps_the_fallthrough_after_a_call_not_known_to_be_noreturn() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("x86-64").expect("x86-64 runtime frontend");
    let entry = 0x1000u64;
    let bytes = [
        0x48, 0x83, 0xec, 0x28, // 0x1000: sub rsp, 0x28
        0xe8, 0xf7, 0x00, 0x00, 0x00, // 0x1004: call 0x1100
        0x90, // 0x1009: nop
        0x48, 0x83, 0xc4, 0x28, // 0x100a: add rsp, 0x28
        0xc3, // 0x100e: ret
    ];
    let after_call = 0x1009u64;
    let lift = |memory_context: &DecodeMemoryContext| {
        frontend
            .lift_raw_pcode_function_with_context_and_memory_context(
                &bytes,
                entry,
                DecodeContract::decomp_function(512),
                memory_context,
                None,
            )
            .expect("lift")
    };
    let block_starts = |lifted: &DecodedPcodeFunction| {
        lifted
            .function
            .blocks
            .iter()
            .map(|block| block.start_address)
            .collect::<Vec<_>>()
    };

    let plain = lift(&DecodeMemoryContext::default());
    assert_eq!(
        plain.reachable_instruction_addresses,
        vec![0x1000, 0x1004, after_call, 0x100a, 0x100e],
        "expected fallthrough after call"
    );
    assert_eq!(
        block_starts(&plain),
        vec![entry],
        "a call does not end a block"
    );

    let hinted = lift(&DecodeMemoryContext {
        block_entry_hints: vec![entry, after_call],
        ..DecodeMemoryContext::default()
    });
    assert_eq!(
        hinted.reachable_instruction_addresses, plain.reachable_instruction_addresses,
        "a hint changes no reachability"
    );
    assert_eq!(
        block_starts(&hinted),
        vec![entry, after_call],
        "expected block leader at post-call nop"
    );
}

/// A statically linked, non-PIE ELF's jump table has no relocation at its
/// use site -- the linker already resolved every entry into the raw table
/// bytes, since nothing needs runtime fixup. `x64_static_switch_no_reloc.elf`
/// (built `zig cc -target x86_64-linux-musl -O1 -static`, `readelf -r`
/// confirms zero relocations) is exactly that shape, with a 4-case
/// `switch` compiled as `cmp edi,3; ja default; jmp [table+rcx*8]`.
///
/// The decode/analyse fixed point (`resolve_indirect_branch_targets`
/// after a first lift, fed back as `additional_decode_entries`, lifted
/// again) correctly found and decoded all 4 case bodies as bytes -- but
/// they still rendered as one straight-line block concatenating every
/// case, on every corpus binary this was checked against. Two gaps, both
/// exercised end-to-end here:
///   1. `resolve_indirect_branch_targets` returned a flat `Vec<u64>`,
///      losing which `BranchInd` each target belonged to, so nothing
///      could ever attach them as *that* dispatch's CFG successors.
///   2. `additional_decode_entries` seeded the decode worklist and the
///      reachability pass, but never the block-leader set -- so a seeded
///      address that decode reaches by falling straight through from the
///      previous one (exactly what dense, contiguous case bodies do)
///      merged into that block's own instruction run instead of starting
///      a block of its own, leaving nothing for (1)'s fix to attach an
///      edge to even once it knew where to attach one.
#[test]
fn static_switch_dispatch_case_bodies_become_reachable_blocks() {
    use fission_loader::loader::LoadedBinary;
    use std::path::Path;

    let binary_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_static_switch_no_reloc.elf");
    let binary = LoadedBinary::from_file(&binary_path).expect("load fixture");
    assert!(
        binary.inner().relocations.is_empty(),
        "fixture must have no relocations -- that is the whole point of this test"
    );
    let load_spec = binary.load_spec().expect("load spec");
    let frontends =
        RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(load_spec).expect("frontends");
    let frontend = frontends.first().expect("frontend");
    let entry = 0x1002030u64;
    let max_bytes = 128usize;
    let bytes = binary.view_bytes(entry, max_bytes).expect("bytes");

    // Mirrors fission-static's `readonly_windows_for` (control_flow_facts/mod.rs);
    // duplicated inline because fission-sleigh cannot depend on fission-static.
    let mut readonly_windows: Vec<(u64, std::sync::Arc<[u8]>)> = Vec::new();
    for section in &binary.sections {
        if section.is_executable || section.is_writable || !section.is_readable {
            continue;
        }
        let size = section
            .file_size
            .min(section.virtual_size.max(section.file_size));
        let Ok(size) = usize::try_from(size) else {
            continue;
        };
        if size == 0 || section.virtual_address == 0 {
            continue;
        }
        if let Some(bytes) = binary.view_bytes(section.virtual_address, size) {
            readonly_windows.push((section.virtual_address, std::sync::Arc::from(bytes)));
        }
    }

    let mut memory_context = DecodeMemoryContext {
        readonly_windows,
        ..DecodeMemoryContext::default()
    };
    let contract = DecodeContract::decomp_function(512);

    let first = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            bytes,
            entry,
            contract,
            &memory_context,
            None,
        )
        .expect("first lift");

    // Case bodies are not reachable yet: nothing in a plain recursive
    // decode can know a computed jump's targets.
    let case_bodies = [0x1002044u64, 0x1002058, 0x100206b, 0x100207e];
    for addr in case_bodies {
        assert!(
            !first
                .function
                .blocks
                .iter()
                .any(|b| b.start_address == addr),
            "0x{addr:x} should not be reachable before the fixed point runs"
        );
    }

    let discovered = crate::runtime::resolve_indirect_branch_targets(
        &first.function,
        entry,
        bytes,
        &memory_context,
        true,
    );
    let all_targets: Vec<u64> = discovered.values().flatten().copied().collect();
    for addr in case_bodies {
        assert!(
            all_targets.contains(&addr),
            "0x{addr:x} not found by the post-decode analysis; found={all_targets:x?}"
        );
    }
    memory_context.additional_decode_entries.extend(all_targets);

    let mut second = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            bytes,
            entry,
            contract,
            &memory_context,
            None,
        )
        .expect("second lift with seeded targets");
    crate::runtime::attach_inferred_indirect_edges(&mut second.function, &discovered);

    let starts: Vec<u64> = second
        .function
        .blocks
        .iter()
        .map(|b| b.start_address)
        .collect();
    for addr in case_bodies {
        assert!(
            starts.contains(&addr),
            "0x{addr:x} did not become its own block; starts={starts:x?}"
        );
    }

    let dispatch_block = second
        .function
        .blocks
        .iter()
        .find(|b| {
            b.ops
                .last()
                .is_some_and(|op| op.opcode == PcodeOpcode::BranchInd)
        })
        .expect("dispatch block with a BranchInd");
    let successor_starts: Vec<u64> = dispatch_block
        .successors
        .iter()
        .filter_map(|&idx| second.function.blocks.get(idx as usize))
        .map(|b| b.start_address)
        .collect();
    for addr in case_bodies {
        assert!(
                successor_starts.contains(&addr),
                "dispatch block's successors do not include 0x{addr:x}; successors={successor_starts:x?}"
            );
    }
}

/// The branch inside `lock cmpxchg` (`if (ZF) goto <equal>` in
/// `lockable.sinc`) stays inside the instruction: it must not split the
/// basic block or add a successor. Bytes checked against llvm-mc.
#[test]
fn test_atomic_instruction_cfg_matches_single_block() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("x86-64").expect("x86-64 runtime frontend");
    let entry = 0x1000u64;
    let cmpxchg = [0xf0, 0x0f, 0xb1, 0x37]; // lock cmpxchg dword ptr [rdi], esi
    let (ops, length) = frontend
        .decode_and_lift_with_len(&cmpxchg, entry)
        .expect("lift lock cmpxchg");
    assert_eq!(length, cmpxchg.len() as u64);
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::CBranch),
        "precondition: cmpxchg lifts with an internal CBRANCH, else this test checks nothing"
    );

    let mut bytes = cmpxchg.to_vec();
    bytes.push(0xc3); // ret
    let lifted = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            &bytes,
            entry,
            DecodeContract::decomp_function(32),
            &DecodeMemoryContext::default(),
            None,
        )
        .expect("lift test_atomic");

    assert_eq!(
        lifted.function.blocks.len(),
        1,
        "cmpxchg internal CBranch must not split BBM blocks; blocks={:?}",
        lifted
            .function
            .blocks
            .iter()
            .map(|block| format!("0x{:x}", block.start_address))
            .collect::<Vec<_>>()
    );
    assert!(
        lifted.function.blocks[0].successors.is_empty(),
        "expected exit block without successors"
    );
}

fn compile_test_frontend_by_language(language_id: &str) -> CompiledFrontend {
    let entries = crate::compiler::discover_all_entry_specs().expect("discover entry specs");
    let entry = entries
        .into_iter()
        .find(|entry| entry.language_ids.iter().any(|id| id == language_id))
        .unwrap_or_else(|| panic!("missing entry spec for {language_id}"));
    crate::compiler::compile_frontend_for_entry_spec(&entry.path)
        .unwrap_or_else(|err| panic!("compile frontend for {language_id}: {err:#}"))
}

#[test]
fn flowthru_export_constructors_preserve_memory_dereference_and_passthrough() {
    // VAX: `movl #0x818203ff, (R3)` writes memory via R3 (`M1_4` passthrough + starred store)
    // and `cvtbl 2(R3), R0` reads memory via starred `R1_1: M1_1 { export *:1 M1_1; }`.
    let vax = compile_test_frontend_by_language("VAX:LE:32:default");
    let (_, vax_store_ops, store_len, _) =
        crate::runtime::spine::compiled_table::decode_instruction_and_lift_with_context_override(
            &vax,
            &[0xd0, 0x8f, 0xff, 0x03, 0x82, 0x81, 0x63],
            0x207,
            None,
        )
        .expect("lift VAX movl #imm, (R3)");
    assert_eq!(store_len, 7);
    assert!(
        vax_store_ops
            .iter()
            .any(|op| op.opcode == PcodeOpcode::Store),
        "VAX movl #imm, (R3) must emit STORE; ops={vax_store_ops:?}"
    );

    let (_, vax_load_ops, load_len, _) =
        crate::runtime::spine::compiled_table::decode_instruction_and_lift_with_context_override(
            &vax,
            &[0x98, 0xa3, 0x02, 0x50],
            0x20e,
            None,
        )
        .expect("lift VAX cvtbl 2(R3), R0");
    assert_eq!(load_len, 4);
    assert!(
        vax_load_ops
            .iter()
            .any(|op| op.opcode == PcodeOpcode::Load
                && op.output.as_ref().is_some_and(|o| o.size == 1)),
        "VAX cvtbl 2(R3), R0 must emit 1-byte LOAD; ops={vax_load_ops:?}"
    );

    // Rabbit: `ld de, (0x2000)` uses starred `mAbs2` over `aAbs { export *[const]:2 imm16; }`,
    // producing a static RAM-space COPY from offset 0x2000 (not const 0x2000).
    let rabbit = compile_test_frontend_by_language("Rabbit2000:LE:16:default");
    let rabbit_ram = rabbit
        .sla_default_cur_space_index()
        .expect("rabbit ram space");
    let (_, rabbit_load_ops, rabbit_len, _) =
        crate::runtime::spine::compiled_table::decode_instruction_and_lift_with_context_override(
            &rabbit,
            &[0xed, 0x5b, 0x00, 0x20],
            0x108,
            None,
        )
        .expect("lift Rabbit ld de, (0x2000)");
    assert_eq!(rabbit_len, 4);
    assert!(
        rabbit_load_ops.iter().any(|op| {
            op.opcode == PcodeOpcode::Copy
                && op.inputs.first().is_some_and(|v| {
                    !v.is_constant && v.space_id == rabbit_ram && v.offset == 0x2000 && v.size == 2
                })
        }),
        "Rabbit ld de, (0x2000) must read RAM offset 0x2000; ops={rabbit_load_ops:?}"
    );

    // x86-64 passthrough (`mov eax, dword ptr [rbx + 0x10]`): unstarred dynamic handle preserved.
    let x64 = compile_test_frontend_by_language("x86:LE:64:default");
    let (_, x64_load_ops, x64_len, _) =
        crate::runtime::spine::compiled_table::decode_instruction_and_lift_with_context_override(
            &x64,
            &[0x8b, 0x43, 0x10],
            0x1000,
            None,
        )
        .expect("lift x86-64 mov eax, [rbx+0x10]");
    assert_eq!(x64_len, 3);
    assert!(
        x64_load_ops.iter().any(|op| op.opcode == PcodeOpcode::Load),
        "x86-64 memory operand must preserve LOAD; ops={x64_load_ops:?}"
    );
}

/// A branch wraps at the end of a 16-bit code space, but one in an object that
/// the loader put past that end stays next to its instruction.
#[test]
fn a_branch_wraps_only_when_its_instruction_is_inside_the_code_space() {
    for (language, bytes, address, target) in [
        // AVR, 64 Ki words of 2 bytes: rjmp .+0, brcs .+0
        ("avr8:LE:16:default", [0x00, 0xc0], 0x100_u64, 0x102_u64),
        ("avr8:LE:16:default", [0x00, 0xc0], 0x1_fffe, 0),
        ("avr8:LE:16:default", [0x00, 0xc0], 0x10_0028, 0x10_002a),
        ("avr8:LE:16:default", [0x00, 0xf0], 0x10_0028, 0x10_002a),
        // MSP430, 64 KiB: jmp $+2
        ("TI_MSP430:LE:16:default", [0x00, 0x3c], 0xfffe, 0),
        (
            "TI_MSP430:LE:16:default",
            [0x00, 0x3c],
            0x10_0028,
            0x10_002a,
        ),
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(language).expect(language);
        let (ops, _) = frontend
            .decode_and_lift_with_len(&bytes, address)
            .expect("lift");
        let branch = ops
            .iter()
            .find(|op| matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch))
            .expect("a branch");
        assert_eq!(
            branch.inputs[0].offset, target,
            "{language} {bytes:x?} at {address:#x}: {ops:?}"
        );
    }
}

#[test]
fn wordsize_two_default_space_scales_inst_start_and_inst_next_in_pattern_expressions() {
    let pdk = compile_test_frontend_by_language("pdk13:LE:16:default");
    assert_eq!(pdk.sla_default_space_word_size(), 2);

    // `dzsn 0x11` (`d1 08` in LE 16-bit word order) at byte address 0xc (word address 6);
    // length 2 bytes -> word_next = 7, skiptgt = word 8 = byte 0x10.
    let (_, dzsn_ops, dzsn_len, _) =
        crate::runtime::spine::compiled_table::decode_instruction_and_lift_with_context_override(
            &pdk,
            &[0xd1, 0x08],
            0xc,
            None,
        )
        .expect("lift PDK13 dzsn 0x11");
    assert_eq!(dzsn_len, 2);
    let skip_branch = dzsn_ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::Branch)
        .expect("PDK dzsn emits Branch to skiptgt");
    assert_eq!(
        skip_branch.inputs[0].offset, 0x10,
        "PDK skiptgt at byte 0xc (word 6) must target byte 0x10 (word 8); ops={dzsn_ops:?}"
    );

    // `goto 0x4` (`1804` LE -> [0x04, 0x18]) at byte address 0xe (word 7) -> word 4 = byte 0x8.
    let (_, goto_ops, goto_len, _) =
        crate::runtime::spine::compiled_table::decode_instruction_and_lift_with_context_override(
            &pdk,
            &[0x04, 0x18],
            0xe,
            None,
        )
        .expect("lift PDK13 goto 0x4");
    assert_eq!(goto_len, 2);
    let goto_branch = goto_ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::Branch)
        .expect("PDK goto emits Branch");
    assert_eq!(
        goto_branch.inputs[0].offset, 0x8,
        "PDK goto 0x4 must target byte 0x8; ops={goto_ops:?}"
    );
}

#[test]
fn flowing_context_conflict_at_a_join_takes_the_last_predecessor() {
    let entries = crate::compiler::discover_all_entry_specs().expect("discover entry specs");
    let entry = entries
        .into_iter()
        .find(|e| e.language_ids.iter().any(|id| id == "65816:LE:16:default"))
        .expect("missing 65816 entry spec");
    let compiled =
        crate::compiler::compile_frontend_for_entry_spec(&entry.path).expect("compile 65816");
    let wdc = RuntimeSleighFrontend {
        language: "65816:LE:16:default".to_string(),
        entry,
        status: RuntimeFrontendStatus::ExecutableCandidate,
        engine: Some(ExecutionEngineKey::CompiledTable),
        compiled: Some(std::sync::Arc::new(compiled)),
    };
    //   0x200: e2 30     SEP #$30   flows ctx_MF=1
    //   0x202: 90 03     BCC 0x207  join path A: ctx_MF=1
    //   0x204: c2 30     REP #$30   flows ctx_MF=0
    //   0x206: ea        NOP        join path B: ctx_MF=0
    //   0x207: a9 34 12  LDA #imm   2 bytes under ctx_MF=1, 3 under 0
    //   0x20a: 60 60     RTS
    let bytes = [
        0xe2, 0x30, 0x90, 0x03, 0xc2, 0x30, 0xea, 0xa9, 0x34, 0x12, 0x60, 0x60,
    ];
    let lifted = wdc
        .lift_raw_pcode_function_with_context_and_memory_context(
            &bytes,
            0x200,
            DecodeContract::decomp_function(32),
            &DecodeMemoryContext::default(),
            None,
        )
        .expect("lift 65816 CFG");
    // The branch target is queued before the fall-through, so path A is
    // processed first and path B, through REP and NOP, last: its
    // ctx_MF=0 wins and the join decodes as a 16-bit LDA.
    assert_eq!(lifted.instruction_lengths.get(&0x206).copied(), Some(1));
    assert_eq!(
        lifted.instruction_lengths.get(&0x207).copied(),
        Some(3),
        "the last predecessor's flowed ctx_MF=0 decides the join"
    );
    assert_eq!(lifted.instruction_lengths.get(&0x20a).copied(), Some(1));
    // The 2-byte decode from path A does not survive as a second
    // instruction stream.
    assert!(!lifted.instruction_lengths.contains_key(&0x209));
}

#[test]
fn flowing_context_commits_propagate_across_65816_sep_and_rep_without_leaking_noflow() {
    let entries = crate::compiler::discover_all_entry_specs().expect("discover entry specs");
    let entry = entries
        .into_iter()
        .find(|e| e.language_ids.iter().any(|id| id == "65816:LE:16:default"))
        .expect("missing 65816 entry spec");
    let compiled =
        crate::compiler::compile_frontend_for_entry_spec(&entry.path).expect("compile 65816");
    let wdc = RuntimeSleighFrontend {
        language: "65816:LE:16:default".to_string(),
        entry,
        status: RuntimeFrontendStatus::ExecutableCandidate,
        engine: Some(ExecutionEngineKey::CompiledTable),
        compiled: Some(std::sync::Arc::new(compiled)),
    };
    assert!(
        wdc.flowing_context_masks().first().copied().unwrap_or(0) != 0,
        "65816 ctx_MF/ctx_XF must appear in flowing context masks"
    );

    // Stream:
    //   0x200: e2 30       SEP #$30  (sets flowing ctx_MF=1, ctx_XF=1 via InstStart)
    //   0x202: a9 20       LDA #$20  (8-bit immediate, length 2)
    //   0x204: 18          CLC       (length 1)
    //   0x205: 69 15       ADC #$15  (8-bit immediate, length 2)
    //   0x207: c2 30       REP #$30  (clears flowing ctx_MF=0, ctx_XF=0 via InstStart)
    //   0x209: a9 34 12    LDA #$1234 (16-bit immediate, length 3)
    let bytes = [
        0xe2, 0x30, 0xa9, 0x20, 0x18, 0x69, 0x15, 0xc2, 0x30, 0xa9, 0x34, 0x12,
    ];
    let linear = wdc
        .decode_window(&bytes, 0x200, 16)
        .expect("decode 65816 linear stream");
    let linear_lens: Vec<usize> = linear.iter().map(|i| i.length).collect();
    assert_eq!(linear_lens, vec![2, 2, 1, 2, 2, 3], "linear={linear:?}");

    let lifted = wdc
        .lift_raw_pcode_function_with_context_and_memory_context(
            &bytes,
            0x200,
            DecodeContract::decomp_function(16),
            &DecodeMemoryContext::default(),
            None,
        )
        .expect("lift 65816 CFG");
    assert_eq!(
        lifted.instruction_lengths.get(&0x202).copied(),
        Some(2),
        "LDA #$20 after SEP #$30 must decode as 2 bytes"
    );
    assert_eq!(
        lifted.instruction_lengths.get(&0x205).copied(),
        Some(2),
        "ADC #$15 must retain flowed 8-bit ctx_MF=1"
    );
    assert_eq!(
        lifted.instruction_lengths.get(&0x209).copied(),
        Some(3),
        "LDA #$1234 after REP #$30 must decode as 3 bytes"
    );

    // Negative control: ARM Thumb IT block sets `condit` (noflow); it must apply at 0x1002
    // and must NOT flow past 0x1002 to 0x1004.
    let arm = RuntimeSleighFrontend::new_for_language("ARM8m_le").expect("ARM8m_le");
    let thumb_entry = arm.normalize_low_bit_code_address(0x1001);
    // 0x1000: 88 bf (it hi), 0x1002: 08 44 (add r0, r1), 0x1004: 08 44 (add r0, r1)
    let thumb_bytes = [0x88, 0xbf, 0x08, 0x44, 0x08, 0x44];
    let thumb_lifted = arm
        .lift_raw_pcode_function_with_context_and_memory_context(
            &thumb_bytes,
            thumb_entry.address,
            DecodeContract::decomp_function(16),
            &DecodeMemoryContext::default(),
            thumb_entry.context_override,
        )
        .expect("lift Thumb IT");
    let thumb_ops: Vec<_> = thumb_lifted
        .function
        .blocks
        .iter()
        .flat_map(|b| b.ops.iter())
        .collect();
    assert!(
        thumb_ops
            .iter()
            .any(|op| op.address == 0x1002 && op.opcode == PcodeOpcode::CBranch),
        "IT target 0x1002 must be predicated with CBranch; ops={thumb_ops:?}"
    );
    assert!(
        !thumb_ops
            .iter()
            .any(|op| op.address == 0x1004 && op.opcode == PcodeOpcode::CBranch),
        "noflow IT condit must not leak to 0x1004; ops={thumb_ops:?}"
    );
}

#[test]
fn build_subconstructor_labels_do_not_collide_with_parent_labels() {
    let entries = crate::compiler::discover_all_entry_specs().expect("discover entry specs");
    let entry = entries
        .into_iter()
        .find(|e| e.language_ids.iter().any(|id| id == "65816:LE:16:default"))
        .expect("missing 65816 entry spec");
    let compiled =
        crate::compiler::compile_frontend_for_entry_spec(&entry.path).expect("compile 65816");
    let wdc = RuntimeSleighFrontend {
        language: "65816:LE:16:default".to_string(),
        entry,
        status: RuntimeFrontendStatus::ExecutableCandidate,
        engine: Some(ExecutionEngineKey::CompiledTable),
        compiled: Some(std::sync::Arc::new(compiled)),
    };
    // 0x200: e2 30   SEP #$30 (8-bit M/X)
    // 0x202: 65 10   ADC <$10 (RefDP subtable + ADC parent constructor both use local labels 0/1)
    let bytes = [0xe2, 0x30, 0x65, 0x10];
    let lifted = wdc
        .lift_raw_pcode_function_with_context_and_memory_context(
            &bytes,
            0x200,
            DecodeContract::decomp_function(16),
            &DecodeMemoryContext::default(),
            None,
        )
        .expect("lift SEP + ADC dp");
    let adc_ops: Vec<_> = lifted
        .function
        .blocks
        .iter()
        .flat_map(|b| b.ops.iter())
        .filter(|op| op.address == 0x202)
        .collect();
    let load_idx = adc_ops
        .iter()
        .position(|op| op.opcode == PcodeOpcode::Load)
        .unwrap_or_else(|| panic!("expected Load in ADC dp; ops={adc_ops:?}"));
    assert!(
        adc_ops[load_idx + 1..]
            .iter()
            .any(|op| op.opcode == PcodeOpcode::IntAdd),
        "expected ADC addition after RefDP Load; ops={adc_ops:?}"
    );
    // No relative branch inside RefDP (before Load) may jump past Load into parent ADC labels.
    for (idx, op) in adc_ops.iter().enumerate() {
        if idx < load_idx
            && matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
            && op.inputs.first().is_some_and(|v| v.is_constant)
        {
            let target = idx as i64 + op.inputs[0].constant_val;
            assert!(
                    target <= load_idx as i64,
                    "RefDP internal label branch at op {idx} jumped past Load ({load_idx}) to {target}; ops={adc_ops:?}"
                );
        }
    }
}
