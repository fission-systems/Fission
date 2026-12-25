//! VEX.256 `VAESENC`/`VAESENCLAST`/`VAESDEC`/`VAESDECLAST` and `VPCLMULQDQ`,
//! and the VEX (AVX-IFMA) `VPMADD52LUQ`/`VPMADD52HUQ`, which had no
//! constructor and so did not decode (Intel SDM Vol. 2C). The encodings are
//! `llvm-mc`'s. Each test fails against the spec without
//! `scripts/sleigh/apply_x86_vex_wide_crypto_ifma.py`.
//!
//! What the instructions compute is checked by execution in
//! `fission-emulator`'s `vex_wide_crypto_ifma` tests.

use fission_pcode_ir::space::is_unique_space_id;
use fission_pcode_ir::{PcodeOp, PcodeOpcode};
use fission_sleigh::runtime::RuntimeSleighFrontend;

/// The ops of `bytes`, which must decode as one instruction of that length.
fn lift(language: &str, bytes: &[u8]) -> Vec<PcodeOp> {
    let mut window = bytes.to_vec();
    window.extend_from_slice(&[0u8; 16]);
    let (ops, length) = RuntimeSleighFrontend::new_for_language(language)
        .expect("frontend")
        .decode_and_lift_with_len(&window, 0x1000)
        .unwrap_or_else(|err| panic!("{language}: lift {bytes:02x?}: {err:#}"));
    assert_eq!(length as usize, bytes.len(), "{language}: {bytes:02x?}");
    assert_temporaries_are_written_whole(&ops, bytes);
    ops
}

/// The decompiler drops a value that is written in parts and then read whole,
/// so each temporary read must lie inside what one earlier op wrote.
fn assert_temporaries_are_written_whole(ops: &[PcodeOp], bytes: &[u8]) {
    let mut written: Vec<(u64, u64)> = Vec::new();
    for op in ops {
        for input in &op.inputs {
            if !input.is_constant && is_unique_space_id(input.space_id) {
                let end = input.offset + u64::from(input.size);
                assert!(
                    written
                        .iter()
                        .any(|&(start, to)| start <= input.offset && end <= to),
                    "{bytes:02x?} reads {input:?}, which no single op wrote: {op:?}"
                );
            }
        }
        if let Some(out) = op.output.as_ref() {
            if is_unique_space_id(out.space_id) {
                written.push((out.offset, out.offset + u64::from(out.size)));
            }
        }
    }
}

fn count(ops: &[PcodeOp], opcode: PcodeOpcode) -> usize {
    ops.iter().filter(|op| op.opcode == opcode).count()
}

#[test]
fn vex_256_aes_rounds_decode_as_one_round_per_lane() {
    for bytes in [
        // vaesenc ymm1, ymm2, ymm3
        &[0xc4, 0xe2, 0x6d, 0xdc, 0xcb][..],
        // vaesenclast ymm9, ymm10, ymm11
        &[0xc4, 0x42, 0x2d, 0xdd, 0xcb],
        // vaesdec ymm1, ymm2, [rdi]
        &[0xc4, 0xe2, 0x6d, 0xde, 0x0f],
        // vaesdeclast ymm1, ymm2, [rsp+0x20]
        &[0xc4, 0xe2, 0x6d, 0xdf, 0x4c, 0x24, 0x20],
    ] {
        let ops = lift("x86:LE:64:default", bytes);
        assert_eq!(count(&ops, PcodeOpcode::CallOther), 2, "{bytes:02x?}");
    }
    // The 32-bit build decodes it too: vaesenc ymm1, ymm2, ymm3
    lift("x86:LE:32:default", &[0xc4, 0xe2, 0x6d, 0xdc, 0xcb]);
}

#[test]
fn vex_256_carry_less_multiply_decodes_with_explicit_pcode() {
    for (bytes, reads_memory) in [
        // vpclmulqdq ymm1, ymm2, ymm3, 0x11
        (&[0xc4, 0xe3, 0x6d, 0x44, 0xcb, 0x11][..], false),
        // vpclmulqdq ymm12, ymm2, [rax+rcx*4+0x40], 0x01
        (&[0xc4, 0x63, 0x6d, 0x44, 0x64, 0x88, 0x40, 0x01], true),
    ] {
        let ops = lift("x86:LE:64:default", bytes);
        assert_eq!(count(&ops, PcodeOpcode::CallOther), 0, "{bytes:02x?}");
        assert!(count(&ops, PcodeOpcode::IntXor) >= 2, "{bytes:02x?}");
        assert_eq!(
            count(&ops, PcodeOpcode::Load) > 0,
            reads_memory,
            "{bytes:02x?}"
        );
    }
    lift("x86:LE:32:default", &[0xc4, 0xe3, 0x6d, 0x44, 0xcb, 0x11]);
}

#[test]
fn avx_ifma_multiplies_and_adds_each_quadword() {
    for (bytes, quadwords) in [
        // {vex} vpmadd52luq xmm1, xmm2, xmm3
        (&[0xc4, 0xe2, 0xe9, 0xb4, 0xcb][..], 2),
        // {vex} vpmadd52huq xmm1, xmm2, [rdi]
        (&[0xc4, 0xe2, 0xe9, 0xb5, 0x0f], 2),
        // {vex} vpmadd52luq ymm1, ymm2, [rdi+0x40]
        (&[0xc4, 0xe2, 0xed, 0xb4, 0x4f, 0x40], 4),
        // {vex} vpmadd52huq ymm14, ymm15, ymm8
        (&[0xc4, 0x42, 0x85, 0xb5, 0xf0], 4),
    ] {
        let ops = lift("x86:LE:64:default", bytes);
        assert_eq!(count(&ops, PcodeOpcode::CallOther), 0, "{bytes:02x?}");
        assert_eq!(count(&ops, PcodeOpcode::IntMult), quadwords, "{bytes:02x?}");
    }
    lift("x86:LE:32:default", &[0xc4, 0xe2, 0xed, 0xb4, 0xcb]);
}
