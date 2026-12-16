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
