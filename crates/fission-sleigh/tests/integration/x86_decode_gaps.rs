//! x86-64 decode gaps found by comparing Fission's SLEIGH decode with iced-x86 over system
//! libraries, and the encodings (from GNU `as`/`objdump` and iced-x86) that now decode.
//! Each test fails against the spec without the matching edit (`ia.sinc`, `fma.sinc`,
//! `avx512.sinc`); see the change log in `specs/README.md`.
//!
//! Encodings are mechanical evidence of the decode (length, mnemonic, operand order). The FMA4
//! p-code is checked for structure (which element is a subtract, what the destination keeps),
//! not against hardware: no FMA4 CPU was available.

use fission_pcode_ir::{PcodeOp, PcodeOpcode};
use fission_sleigh::runtime::{DecodedInstruction, RuntimeSleighFrontend};

const X64: &str = "x86:LE:64:default";

fn frontend() -> RuntimeSleighFrontend {
    RuntimeSleighFrontend::new_for_language(X64).expect("x86-64 frontend")
}

/// Decode one instruction from `bytes` followed by zero padding.
fn decode(bytes: &[u8]) -> DecodedInstruction {
    let mut window = bytes.to_vec();
    window.extend_from_slice(&[0u8; 16]);
    let decoded = frontend()
        .decode_window(&window, 0x1000, 1)
        .unwrap_or_else(|err| panic!("decode {bytes:02x?}: {err:#}"));
    decoded.into_iter().next().expect("one instruction")
}

fn lift(bytes: &[u8]) -> Vec<PcodeOp> {
    let mut window = bytes.to_vec();
    window.extend_from_slice(&[0u8; 16]);
    frontend()
        .decode_and_lift_with_len(&window, 0x1000)
        .unwrap_or_else(|err| panic!("lift {bytes:02x?}: {err:#}"))
        .0
}

fn count(ops: &[PcodeOp], opcode: PcodeOpcode) -> usize {
    ops.iter().filter(|op| op.opcode == opcode).count()
}

/// Operands with spacing and case removed, to compare with `objdump -M intel`.
fn operands(inst: &DecodedInstruction) -> String {
    inst.operands_text.replace(' ', "").to_lowercase()
}

#[test]
fn prefetch_hints_keep_their_names() {
    // `0F 18 /0..3` with a memory operand are PREFETCHNTA/T0/T1/T2, not the reserved-NOP
    // that `0F 18..1F` otherwise decodes to.
    for (bytes, name) in [
        (&[0x0f, 0x18, 0x06][..], "prefetchnta"),
        (&[0x0f, 0x18, 0x0e][..], "prefetcht0"),
        (&[0x0f, 0x18, 0x16][..], "prefetcht1"),
        (&[0x0f, 0x18, 0x1e][..], "prefetcht2"),
        (&[0x0f, 0x18, 0x4e, 0x40][..], "prefetcht0"),
        (&[0x66, 0x0f, 0x18, 0x0e][..], "prefetcht0"),
        (&[0x48, 0x0f, 0x18, 0x0e][..], "prefetcht0"),
    ] {
        let inst = decode(bytes);
        assert_eq!(inst.mnemonic.to_lowercase(), name, "{bytes:02x?}");
        assert_eq!(inst.length, bytes.len(), "{bytes:02x?}");
    }
}

#[test]
fn reserved_nops_next_to_prefetch_stay_nops() {
    // /4../7 with memory, and every register form, are still hint NOPs, as are `0F 19..1F`.
    for bytes in [
        &[0x0f, 0x18, 0x26][..],
        &[0x0f, 0x18, 0xc8][..],
        &[0x0f, 0x19, 0x00][..],
        &[0x0f, 0x1f, 0x00][..],
    ] {
        let inst = decode(bytes);
        assert!(
            inst.mnemonic.to_lowercase().starts_with("nop"),
            "{bytes:02x?} decoded as {}",
            inst.mnemonic
        );
        assert_eq!(inst.length, bytes.len(), "{bytes:02x?}");
    }
}

#[test]
fn a_rex_before_another_rex_is_ignored() {
    // Only the REX nearest the opcode counts (Intel SDM Vol. 2A, 2.2.1.1).
    let push = decode(&[0x41, 0x45, 0x53]);
    assert_eq!(
        (push.mnemonic.to_lowercase(), push.length),
        ("push".into(), 3)
    );
    assert_eq!(operands(&push), "r11");

    let mov = decode(&[0x40, 0x41, 0x48, 0x89, 0xe5]);
    assert_eq!((mov.mnemonic.to_lowercase(), mov.length), ("mov".into(), 5));
    assert_eq!(operands(&mov), "rbp,rsp");

    // The first REX's W does not survive: `48 41 c7 00 ..` is a 32-bit store through R8.
    let store = decode(&[0x48, 0x41, 0xc7, 0x00, 0x01, 0x00, 0x00, 0x00]);
    assert_eq!(store.length, 8);
    assert!(
        store.operands_text.to_lowercase().starts_with("dword ptr"),
        "{}",
        store.operands_text
    );
}

#[test]
fn fma4_decodes_with_four_operands() {
    for (bytes, name, ops) in [
        (
            &[0xc4, 0xe3, 0xe9, 0x5c, 0xcc, 0x30][..],
            "vfmaddsubps",
            "xmm1,xmm2,xmm3,xmm4",
        ),
        (
            &[0xc4, 0xe3, 0xed, 0x5d, 0xcc, 0x30][..],
            "vfmaddsubpd",
            "ymm1,ymm2,ymm3,ymm4",
        ),
        (
            &[0xc4, 0xe3, 0xe9, 0x5e, 0xcc, 0x30][..],
            "vfmsubaddps",
            "xmm1,xmm2,xmm3,xmm4",
        ),
        (
            &[0xc4, 0x43, 0xad, 0x5d, 0xcc, 0xb0][..],
            "vfmaddsubpd",
            "ymm9,ymm10,ymm11,ymm12",
        ),
        (
            &[0xc4, 0xe3, 0xf9, 0x6b, 0xc2, 0x10][..],
            "vfmaddsd",
            "xmm0,xmm0,xmm1,xmm2",
        ),
        (
            &[0xc4, 0xe3, 0xf9, 0x6a, 0xc2, 0x10][..],
            "vfmaddss",
            "xmm0,xmm0,xmm1,xmm2",
        ),
        (
            &[0xc4, 0x63, 0xe9, 0x6f, 0xcb, 0x90][..],
            "vfmsubsd",
            "xmm9,xmm2,xmm9,xmm3",
        ),
    ] {
        let inst = decode(bytes);
        assert_eq!(inst.mnemonic.to_lowercase(), name, "{bytes:02x?}");
        assert_eq!(inst.length, bytes.len(), "{bytes:02x?}");
        assert_eq!(operands(&inst), ops, "{bytes:02x?}");
    }
    // VEX.W picks which of the last two operands is the memory one; the length is the same.
    let w0 = decode(&[0xc4, 0x63, 0x69, 0x5e, 0x08, 0x40]);
    assert_eq!(
        (w0.mnemonic.to_lowercase(), w0.length),
        ("vfmsubaddps".into(), 6)
    );
    assert!(
        operands(&w0).starts_with("xmm9,xmm2,xmmwordptr[rax],xmm4"),
        "{}",
        operands(&w0)
    );
    let w1 = decode(&[0xc4, 0xe3, 0xe9, 0x5e, 0x08, 0x30]);
    assert!(
        operands(&w1).ends_with(",xmmwordptr[rax]"),
        "{}",
        operands(&w1)
    );
}

#[test]
fn fma4_addsub_alternates_subtract_and_add() {
    // vfmaddsubps ymm: even elements a*b - c, odd elements a*b + c.
    let ops = lift(&[0xc4, 0xe3, 0xed, 0x5d, 0xcc, 0x30]); // vfmaddsubpd ymm, 4 elements
    assert_eq!(count(&ops, PcodeOpcode::FloatMult), 4);
    assert_eq!(count(&ops, PcodeOpcode::FloatSub), 2);
    assert_eq!(count(&ops, PcodeOpcode::FloatAdd), 2);
    let arith: Vec<_> = ops
        .iter()
        .filter(|op| matches!(op.opcode, PcodeOpcode::FloatSub | PcodeOpcode::FloatAdd))
        .map(|op| op.opcode)
        .collect();
    assert_eq!(
        arith,
        [
            PcodeOpcode::FloatSub,
            PcodeOpcode::FloatAdd,
            PcodeOpcode::FloatSub,
            PcodeOpcode::FloatAdd
        ]
    );

    // vfmsubaddps: the other way round, starting with an add.
    let ops = lift(&[0xc4, 0xe3, 0xe9, 0x5e, 0xcc, 0x30]);
    let first = ops
        .iter()
        .find(|op| matches!(op.opcode, PcodeOpcode::FloatSub | PcodeOpcode::FloatAdd))
        .expect("an add or subtract");
    assert_eq!(first.opcode, PcodeOpcode::FloatAdd);
}

#[test]
fn fma4_scalar_computes_one_element_and_writes_the_whole_register() {
    let ops = lift(&[0xc4, 0xe3, 0xf9, 0x6b, 0xc2, 0x10]); // vfmaddsd xmm0,xmm0,xmm1,xmm2
    assert_eq!(count(&ops, PcodeOpcode::FloatMult), 1);
    assert_eq!(count(&ops, PcodeOpcode::FloatAdd), 1);
    // The destination is built from a zeroed 16-byte temporary, then zero-extended to ZMM.
    assert!(ops.iter().any(|op| op.opcode == PcodeOpcode::IntZExt));
    assert_eq!(ops[0].opcode, PcodeOpcode::Copy, "temporary starts at zero");
}

/// The instruction `bytes` decode to, if any.
fn try_decode(bytes: &[u8]) -> Option<DecodedInstruction> {
    let mut window = bytes.to_vec();
    window.extend_from_slice(&[0u8; 16]);
    frontend()
        .decode_window(&window, 0x1000, 1)
        .ok()
        .and_then(|decoded| decoded.into_iter().next())
}

fn assert_rejected(bytes: &[u8]) {
    if let Some(inst) = try_decode(bytes) {
        panic!(
            "{bytes:02x?} is #UD but decodes as {} {}",
            inst.mnemonic, inst.operands_text
        );
    }
}

#[test]
fn fma4_scalar_forms_need_the_vex_prefix() {
    // The same opcodes behind an EVEX prefix (map 0F3A, pp = 66) are not instructions.
    for opcode in [0x6a, 0x6b, 0x6e, 0x6f, 0x7a, 0x7b, 0x7e, 0x7f] {
        assert_rejected(&[0x62, 0xf3, 0x7d, 0x08, opcode, 0xc2, 0x10]);
        assert_rejected(&[0x62, 0xf3, 0xfd, 0x08, opcode, 0xc2, 0x10]);
    }
}

#[test]
fn xop_maps_need_the_xop_prefix() {
    // VEX (C4) reserves maps 8-10, so the XOP encodings behind it are not instructions.
    assert_rejected(&[0xc4, 0xe8, 0x78, 0xc2, 0xec, 0x0e]);
    assert_rejected(&[0xc4, 0xe9, 0x68, 0x98, 0xcb]);
    assert_rejected(&[0xc4, 0xea, 0x78, 0x10, 0xc1, 0x34, 0x12, 0x00, 0x00]);
}

#[test]
fn slwpcb_zero_extends_its_32_bit_destination() {
    // slwpcb ebx: a 32-bit register write in 64-bit mode clears bits 63:32 of RBX.
    const RBX: u64 = 0x18;
    let ops = lift(&[0x8f, 0xe9, 0x78, 0x12, 0xcb]);
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::IntZExt
            && op
                .output
                .as_ref()
                .is_some_and(|out| out.offset == RBX && out.size == 8)),
        "{ops:#?}"
    );
}

#[test]
fn evex_broadcast_from_a_general_register_names_its_source() {
    for (bytes, name, ops) in [
        (
            &[0x62, 0xf2, 0x7d, 0x08, 0x7a, 0xc8][..],
            "vpbroadcastb",
            "xmm1,eax",
        ),
        (
            &[0x62, 0xf2, 0x7d, 0xc9, 0x7a, 0xc8][..],
            "vpbroadcastb",
            "zmm1{k1}{z},eax",
        ),
        (
            &[0x62, 0xf2, 0x7d, 0x0a, 0x7b, 0xca][..],
            "vpbroadcastw",
            "xmm1{k2},edx",
        ),
        (
            &[0x62, 0xf2, 0x7d, 0x2b, 0x7c, 0xc9][..],
            "vpbroadcastd",
            "ymm1{k3},ecx",
        ),
        (
            &[0x62, 0xf2, 0xfd, 0x08, 0x7c, 0xc8][..],
            "vpbroadcastq",
            "xmm1,rax",
        ),
        (
            &[0x62, 0xd2, 0xfd, 0x4f, 0x7c, 0xcc][..],
            "vpbroadcastq",
            "zmm1{k7},r12",
        ),
    ] {
        let inst = decode(bytes);
        assert_eq!(inst.mnemonic.to_lowercase(), name, "{bytes:02x?}");
        assert_eq!(inst.length, bytes.len(), "{bytes:02x?}");
        assert_eq!(operands(&inst), ops, "{bytes:02x?}");
    }
}

#[test]
fn evex_broadcast_from_a_general_register_copies_the_source_to_every_lane() {
    // vpbroadcastq xmm1, rax: two 8-byte lanes, each a copy of RAX (register offset 0).
    let ops = lift(&[0x62, 0xf2, 0xfd, 0x08, 0x7c, 0xc8]);
    let from_rax = ops
        .iter()
        .filter(|op| {
            op.opcode == PcodeOpcode::Copy
                && op.inputs.len() == 1
                && op.inputs[0].offset == 0
                && op.inputs[0].size == 8
        })
        .count();
    assert_eq!(
        from_rax, 1,
        "the source is read once into a temporary: {ops:#?}"
    );
    let lane_copies = ops
        .iter()
        .filter(|op| {
            op.opcode == PcodeOpcode::Copy && op.output.as_ref().is_some_and(|o| o.size == 8)
        })
        .count();
    assert!(lane_copies >= 3, "temporary plus two lane writes: {ops:#?}");
}

#[test]
fn scalar_vex_ignores_the_l_bit() {
    // VEX.LIG: the hardware ignores L for scalar operations, so L = 1 still decodes.
    for (bytes, name) in [
        (&[0xc5, 0x2f, 0x58, 0xd1][..], "vaddsd"),
        (&[0xc5, 0x96, 0x5e, 0x39][..], "vdivss"),
        (&[0xc5, 0xce, 0x5a, 0xff][..], "vcvtss2sd"),
        (&[0xc4, 0xe1, 0xfb, 0x2a, 0xc0][..], "vcvtsi2sd"),
        (&[0xc5, 0xfc, 0x2e, 0xc1][..], "vucomiss"),
    ] {
        let inst = decode(bytes);
        assert_eq!(inst.mnemonic.to_lowercase(), name, "{bytes:02x?}");
        assert_eq!(inst.length, bytes.len(), "{bytes:02x?}");
    }
}

#[test]
fn xop_prefix_decodes_and_pop_is_unaffected() {
    for (bytes, name, ops) in [
        (
            &[0x8f, 0xe8, 0x78, 0xc2, 0xec, 0x0e][..],
            "vprotd",
            "xmm5,xmm4,0xe",
        ),
        (
            &[0x8f, 0xe8, 0x68, 0xa2, 0xcb, 0x40][..],
            "vpcmov",
            "xmm1,xmm2,xmm3,xmm4",
        ),
        (
            &[0x8f, 0xe8, 0x6c, 0xa2, 0xcc, 0x30][..],
            "vpcmov",
            "ymm1,ymm2,ymm4,ymm3",
        ),
        (
            &[0x8f, 0xe8, 0x68, 0xa3, 0xcb, 0x40][..],
            "vpperm",
            "xmm1,xmm2,xmm3,xmm4",
        ),
        (
            &[0x8f, 0xe8, 0x68, 0x95, 0xcb, 0x40][..],
            "vpmacsww",
            "xmm1,xmm2,xmm3,xmm4",
        ),
        (
            &[0x8f, 0xe8, 0x68, 0xcc, 0xcb, 0x00][..],
            "vpcomltb",
            "xmm1,xmm2,xmm3",
        ),
        (
            &[0x8f, 0xe8, 0x68, 0xec, 0xcb, 0x04][..],
            "vpcomequb",
            "xmm1,xmm2,xmm3",
        ),
        (
            &[0x8f, 0xe8, 0x68, 0xef, 0xcb, 0x07][..],
            "vpcomtrueuq",
            "xmm1,xmm2,xmm3",
        ),
        (
            &[0x8f, 0xe9, 0x68, 0x98, 0xcb][..],
            "vpshab",
            "xmm1,xmm3,xmm2",
        ),
        (
            &[0x8f, 0xe9, 0x60, 0x98, 0xca][..],
            "vpshab",
            "xmm1,xmm2,xmm3",
        ),
        (
            &[0x8f, 0xe9, 0x78, 0xd3, 0xcb][..],
            "vphaddubq",
            "xmm1,xmm3",
        ),
        (&[0x8f, 0xe9, 0x7c, 0x80, 0xcb][..], "vfrczps", "ymm1,ymm3"),
        (&[0x8f, 0xe9, 0x78, 0x83, 0xcb][..], "vfrczsd", "xmm1,xmm3"),
    ] {
        let inst = decode(bytes);
        assert_eq!(inst.mnemonic.to_lowercase(), name, "{bytes:02x?}");
        assert_eq!(inst.length, bytes.len(), "{bytes:02x?}");
        assert_eq!(operands(&inst), ops, "{bytes:02x?}");
    }
    // `8F /0` is still POP: its ModRM reg field is 0, so the XOP map bits never reach 8.
    let pop = decode(&[0x8f, 0xc0]);
    assert_eq!((pop.mnemonic.to_lowercase(), pop.length), ("pop".into(), 2));
    let pop_mem = decode(&[0x8f, 0x00]);
    assert_eq!(
        (pop_mem.mnemonic.to_lowercase(), pop_mem.length),
        ("pop".into(), 2)
    );
}

#[test]
fn xop_rotate_and_shift_semantics_have_the_expected_shape() {
    // vprotd xmm5, xmm4, 14: four lanes, each (x << k) | (x >> (32 - k)) with k = imm & 31.
    let ops = lift(&[0x8f, 0xe8, 0x78, 0xc2, 0xec, 0x0e]);
    assert_eq!(count(&ops, PcodeOpcode::IntLeft), 4);
    assert_eq!(count(&ops, PcodeOpcode::IntRight), 4);
    assert_eq!(count(&ops, PcodeOpcode::IntOr), 4);

    // vpshab: sixteen byte lanes, each a left shift and an arithmetic right shift picked by the
    // sign of the count byte (slice writes add more IntLeft, so only a lower bound there).
    let ops = lift(&[0x8f, 0xe9, 0x68, 0x98, 0xcb]);
    assert!(count(&ops, PcodeOpcode::IntLeft) >= 16);
    assert_eq!(count(&ops, PcodeOpcode::IntSRight), 16);
    // vpshlb is the same with a logical right shift: no arithmetic shift at all.
    let ops = lift(&[0x8f, 0xe9, 0x68, 0x94, 0xcb]);
    assert!(count(&ops, PcodeOpcode::IntLeft) >= 16);
    assert_eq!(count(&ops, PcodeOpcode::IntSRight), 0);
}

#[test]
fn xop_compare_and_horizontal_ops_have_the_expected_shape() {
    // vpcomltb compares signed (a < b and b < a per lane); vpcomltub compares unsigned.
    let signed = lift(&[0x8f, 0xe8, 0x68, 0xcc, 0xcb, 0x00]);
    assert_eq!(count(&signed, PcodeOpcode::IntSLess), 32);
    assert_eq!(count(&signed, PcodeOpcode::IntEqual), 16);
    let unsigned = lift(&[0x8f, 0xe8, 0x68, 0xec, 0xcb, 0x00]);
    assert_eq!(count(&unsigned, PcodeOpcode::IntLess), 32);
    assert_eq!(count(&unsigned, PcodeOpcode::IntSLess), 0);

    // vphaddbw: eight word lanes, each the sum of two sign-extended bytes.
    let ops = lift(&[0x8f, 0xe9, 0x78, 0xc1, 0xcb]);
    assert_eq!(count(&ops, PcodeOpcode::IntSExt), 16);
    assert_eq!(count(&ops, PcodeOpcode::IntAdd), 8);
    // vphaddubw widens by zero extension; vphsubbw subtracts.
    let ops = lift(&[0x8f, 0xe9, 0x78, 0xd1, 0xcb]);
    assert_eq!(count(&ops, PcodeOpcode::IntZExt), 16 + 1);
    let ops = lift(&[0x8f, 0xe9, 0x78, 0xe1, 0xcb]);
    assert_eq!(count(&ops, PcodeOpcode::IntSub), 8);

    // vpcmov: (a & c) | (b & ~c), once.
    let ops = lift(&[0x8f, 0xe8, 0x68, 0xa2, 0xcb, 0x40]);
    assert_eq!(count(&ops, PcodeOpcode::IntAnd), 2);
    assert_eq!(count(&ops, PcodeOpcode::IntNegate), 1);
    assert_eq!(count(&ops, PcodeOpcode::IntOr), 1);
}

#[test]
fn xop_compare_predicate_is_imm8_bits_2_0() {
    // AMD APM Vol. 4 (VPCOMB and siblings): imm8[2:0] is the comparison type, and no listed
    // exception depends on the upper bits (Bochs masks the byte with 7).
    for high in [0x08u8, 0xf8] {
        for predicate in 0..8u8 {
            let plain = [0x8f, 0xe8, 0x68, 0xec, 0xcb, predicate];
            let with_high = [0x8f, 0xe8, 0x68, 0xec, 0xcb, predicate | high];
            assert_eq!(
                decode(&with_high).mnemonic,
                decode(&plain).mnemonic,
                "imm8 {:#04x}",
                predicate | high
            );
            assert_eq!(
                format!("{:?}", lift(&with_high)),
                format!("{:?}", lift(&plain)),
                "imm8 {:#04x}",
                predicate | high
            );
        }
    }
}

#[test]
fn tbm_bextr_immediate_and_lwp_decode_with_the_right_names_and_lengths() {
    // (bytes, length, mnemonic, operands), as GNU objdump prints them.
    let cases: &[(&[u8], usize, &str)] = &[
        (&[0x8f, 0xe9, 0x78, 0x01, 0xc9], 5, "blcfill"),
        (&[0x8f, 0xe9, 0xf8, 0x01, 0x0a], 5, "blcfill"),
        (&[0x8f, 0xe9, 0x78, 0x01, 0xd1], 5, "blsfill"),
        (&[0x8f, 0xe9, 0xe0, 0x01, 0xd9], 5, "blcs"),
        (&[0x8f, 0xe9, 0x78, 0x01, 0xe1], 5, "tzmsk"),
        (&[0x8f, 0xc9, 0xa0, 0x01, 0xec], 5, "blcic"),
        (&[0x8f, 0xe9, 0x78, 0x01, 0x36], 5, "blsic"),
        (&[0x8f, 0xc9, 0xb8, 0x01, 0xf9], 5, "t1mskc"),
        (&[0x8f, 0xe9, 0x78, 0x02, 0xc9], 5, "blcmsk"),
        (&[0x8f, 0xe9, 0x78, 0x02, 0xf1], 5, "blci"),
        (
            &[0x8f, 0xea, 0x78, 0x10, 0xc1, 0x34, 0x12, 0x00, 0x00],
            9,
            "bextr",
        ),
        (
            &[0x8f, 0xea, 0xf8, 0x10, 0xc1, 0x34, 0x12, 0x00, 0x00],
            9,
            "bextr",
        ),
        (&[0x8f, 0xe9, 0x78, 0x12, 0xc0], 5, "llwpcb"),
        (&[0x8f, 0xc9, 0xf8, 0x12, 0xc1], 5, "llwpcb"),
        (&[0x8f, 0xe9, 0x78, 0x12, 0xcb], 5, "slwpcb"),
        (
            &[0x8f, 0xea, 0x78, 0x12, 0xc1, 0x78, 0x56, 0x34, 0x12],
            9,
            "lwpins",
        ),
        (
            &[0x8f, 0xea, 0x30, 0x12, 0x0a, 0x01, 0x00, 0x00, 0x00],
            9,
            "lwpval",
        ),
    ];
    for (bytes, len, name) in cases {
        let inst = decode(bytes);
        assert_eq!(inst.length, *len, "{name}: length");
        assert_eq!(inst.mnemonic.to_lowercase(), *name, "{bytes:02x?}");
    }
    // The register operands follow the assembly order: `blcfill eax, ecx` writes EAX (vvvv) from ECX.
    assert_eq!(
        operands(&decode(&[0x8f, 0xe9, 0x78, 0x01, 0xc9])).to_lowercase(),
        "eax,ecx"
    );
    assert_eq!(
        operands(&decode(&[
            0x8f, 0xea, 0x78, 0x10, 0xc1, 0x34, 0x12, 0x00, 0x00
        ]))
        .to_lowercase(),
        "eax,ecx,0x1234"
    );
}

#[test]
fn tbm_and_bextr_immediate_semantics_have_the_expected_shape() {
    // blcfill: s & (s + 1), CF = (s == -1); blsfill: s | (s - 1), CF = (s == 0).
    let ops = lift(&[0x8f, 0xe9, 0x78, 0x01, 0xc9]);
    assert_eq!(count(&ops, PcodeOpcode::IntAdd), 1);
    assert_eq!(count(&ops, PcodeOpcode::IntAnd), 1);
    assert_eq!(count(&ops, PcodeOpcode::IntSub), 0);
    let ops = lift(&[0x8f, 0xe9, 0x78, 0x01, 0xd1]);
    assert_eq!(count(&ops, PcodeOpcode::IntSub), 1);
    assert_eq!(count(&ops, PcodeOpcode::IntOr), 1);
    // tzmsk: ~s & (s - 1).
    let ops = lift(&[0x8f, 0xe9, 0x78, 0x01, 0xe1]);
    assert_eq!(count(&ops, PcodeOpcode::IntNegate), 1);
    assert_eq!(count(&ops, PcodeOpcode::IntAnd), 1);
    assert_eq!(count(&ops, PcodeOpcode::IntSub), 1);
    // bextr: (src >> start) & ((1 << len) - 1), clearing CF and OF.
    let ops = lift(&[0x8f, 0xea, 0x78, 0x10, 0xc1, 0x34, 0x12, 0x00, 0x00]);
    assert_eq!(count(&ops, PcodeOpcode::IntRight), 1);
    assert_eq!(count(&ops, PcodeOpcode::IntLeft), 1);
    assert_eq!(count(&ops, PcodeOpcode::IntAnd), 1);
    // lwpval/llwpcb are opaque but keep every operand.
    let ops = lift(&[0x8f, 0xea, 0x30, 0x12, 0x0a, 0x01, 0x00, 0x00, 0x00]);
    assert_eq!(count(&ops, PcodeOpcode::CallOther), 1);
}

/// The destination of the only branch in `bytes`, lifted at `address`.
fn branch_destination(bytes: &[u8], address: u64) -> fission_pcode_ir::Varnode {
    let (ops, _) = frontend()
        .decode_and_lift_with_len(bytes, address)
        .unwrap_or_else(|err| panic!("lift {bytes:02x?}: {err:#}"));
    let mut branches = ops.iter().filter(|op| {
        matches!(
            op.opcode,
            PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::Call
        )
    });
    let destination = branches.next().expect("a branch").inputs[0].clone();
    assert!(branches.next().is_none(), "one branch in {ops:?}");
    destination
}

/// SDM, JMP/Jcc/CALL: the target is `RIP + SignExtend(rel)`, modulo 2^64. The last 64 KiB of
/// the address space used to be read as p-code labels: `jmp -12` at 2 became a branch over zero
/// p-code operations, to itself.
#[test]
fn a_direct_branch_into_the_last_64_kib_goes_to_an_address() {
    for (bytes, address, target) in [
        (&[0xEB, 0xF4][..], 2, 0xFFFF_FFFF_FFFF_FFF8), // jmp -12
        (&[0x7F, 0xF4][..], 2, 0xFFFF_FFFF_FFFF_FFF8), // jg -12
        (&[0xEB, 0xFD][..], 0, 0xFFFF_FFFF_FFFF_FFFF), // jmp -3
        (
            &[0xE9, 0xFB, 0xFF, 0xFE, 0xFF][..],
            0,
            0xFFFF_FFFF_FFFF_0000,
        ), // jmp -0x10005
        (
            &[0xE9, 0xFC, 0xFF, 0xFE, 0xFF][..],
            0,
            0xFFFF_FFFF_FFFF_0001,
        ), // jmp -0x10004
        (
            &[0xE8, 0xF3, 0xFF, 0xFF, 0xFF][..],
            0,
            0xFFFF_FFFF_FFFF_FFF8,
        ), // call -13
    ] {
        let destination = branch_destination(bytes, address);
        assert_eq!(destination.offset, target, "{bytes:02x?} at {address}");
        assert!(!destination.is_constant, "{bytes:02x?}: {destination:?}");
        let low = branch_destination(&[0xEB, 0x10], 0x1000);
        assert_eq!(destination.space_id, low.space_id, "{bytes:02x?}");
    }

    // A label inside an instruction is still a distance in the constant space.
    let ops = lift(&[0x0F, 0xBC, 0xC1]); // bsf eax, ecx
    let labels = ops
        .iter()
        .filter(|op| matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch));
    assert!(labels.clone().count() > 1);
    for branch in labels {
        let destination = &branch.inputs[0];
        assert!(destination.is_constant && destination.constant_val != 0);
        assert_eq!(destination.space_id, 0);
    }
}
