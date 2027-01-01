//! Regression tests for the non-Thumb effects of propagating subtable
//! parser context back to the parent walker (#1567 / #1589):
//!
//! 1. x86-64 AVX-512 EVEX `disp8*N` scaling across vector lengths, element
//!    sizes, broadcast (`EVEX.b`), and negative displacements, compared against
//!    `llvm-mc`.
//! 2. `globalset` inside subtables for ARM (`HAddr24` on `blx`), Hexagon
//!    (`Uimm32_1627_0013_6`, `EndPacket`, and `immext`), and PA-RISC
//!    (`ShiftCondNullify`).
//!
//! Commit timing follows Ghidra `ParserContext::addCommit`: each `globalset`
//! snapshots the committed context bits when it is evaluated, before later
//! context ops in the same constructor restore temporary fields.

use fission_pcode_ir::PcodeOpcode;
use fission_sleigh::runtime::{PackedContextOverride, RuntimeSleighFrontend};

fn has_const_add_displacement(ops: &[fission_pcode_ir::PcodeOp], expected_disp: i64) -> bool {
    let expected_u64 = expected_disp as u64;
    ops.iter().any(|op| {
        op.opcode == PcodeOpcode::IntAdd
            && op
                .inputs
                .iter()
                .any(|vn| vn.is_constant && vn.offset == expected_u64)
    })
}

fn override_from_commits(
    commits: &[(u64, u32, u32, u32)],
    target_addr: u64,
) -> Option<PackedContextOverride> {
    let mut ctx = PackedContextOverride::default();
    let mut any = false;
    for &(addr, word_idx, mask, value) in commits {
        if addr == target_addr {
            ctx.merge_commit_word(word_idx, mask, value)
                .expect("merge commit word");
            any = true;
        }
    }
    any.then_some(ctx)
}

#[test]
fn x86_64_evex_disp8_scaling_matches_llvm_mc() {
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").expect("x86-64 runtime");

    // Encodings verified with:
    //   llvm-mc --triple=x86_64 -mattr=+avx512f,+avx512vl --show-encoding
    // Every positive case encodes disp8 = 0x01; only the vector length / tuple
    // type N in the EVEX subtable determines the scaled byte offset.
    let cases: &[(&str, &[u8], i64, &str)] = &[
        (
            "{evex} vmovss 4(%rax), %xmm0 (N=4)",
            &[0x62, 0xf1, 0x7e, 0x08, 0x10, 0x40, 0x01],
            4,
            "+ 0x4]",
        ),
        (
            "vaddps 4(%rax){1to16}, %zmm1, %zmm0 (EVEX.b broadcast N=4)",
            &[0x62, 0xf1, 0x74, 0x58, 0x58, 0x40, 0x01],
            4,
            "+ 0x4]",
        ),
        (
            "vpmovdb %xmm0, 4(%rax) (QVM 128-bit, N=4)",
            &[0x62, 0xf2, 0x7e, 0x08, 0x31, 0x40, 0x01],
            4,
            "+ 0x4]",
        ),
        (
            "{evex} vmovsd 8(%rax), %xmm0 (N=8)",
            &[0x62, 0xf1, 0xff, 0x08, 0x10, 0x40, 0x01],
            8,
            "+ 0x8]",
        ),
        (
            "vaddpd 8(%rax){1to8}, %zmm1, %zmm0 (EVEX.b broadcast N=8)",
            &[0x62, 0xf1, 0xf5, 0x58, 0x58, 0x40, 0x01],
            8,
            "+ 0x8]",
        ),
        (
            "{evex} vcvtps2ph $0, %xmm0, 8(%rax) (HVM 128-bit, N=8)",
            &[0x62, 0xf3, 0x7d, 0x08, 0x1d, 0x40, 0x01, 0x00],
            8,
            "+ 0x8]",
        ),
        (
            "vpmovdb %ymm0, 8(%rax) (QVM 256-bit, N=8)",
            &[0x62, 0xf2, 0x7e, 0x28, 0x31, 0x40, 0x01],
            8,
            "+ 0x8]",
        ),
        (
            "vmovdqu32 16(%rax), %xmm0 (FullMem 128-bit, N=16)",
            &[0x62, 0xf1, 0x7e, 0x08, 0x6f, 0x40, 0x01],
            16,
            "+ 0x10]",
        ),
        (
            "{evex} vcvtps2ph $0, %ymm0, 16(%rax) (HVM 256-bit, N=16)",
            &[0x62, 0xf3, 0x7d, 0x28, 0x1d, 0x40, 0x01, 0x00],
            16,
            "+ 0x10]",
        ),
        (
            "vpmovdb %zmm0, 16(%rax) (QVM 512-bit, N=16)",
            &[0x62, 0xf2, 0x7e, 0x48, 0x31, 0x40, 0x01],
            16,
            "+ 0x10]",
        ),
        (
            "vmovdqu32 32(%rax), %ymm0 (FullMem 256-bit, N=32)",
            &[0x62, 0xf1, 0x7e, 0x28, 0x6f, 0x40, 0x01],
            32,
            "+ 0x20]",
        ),
        (
            "{evex} vcvtps2ph $0, %zmm0, 32(%rax) (HVM 512-bit, N=32)",
            &[0x62, 0xf3, 0x7d, 0x48, 0x1d, 0x40, 0x01, 0x00],
            32,
            "+ 0x20]",
        ),
        (
            "vmovdqu32 64(%rax), %zmm0 (FullMem 512-bit, N=64)",
            &[0x62, 0xf1, 0x7e, 0x48, 0x6f, 0x40, 0x01],
            64,
            "+ 0x40]",
        ),
        (
            "vmovdqu32 -64(%rax), %zmm0 (signed negative disp8*64)",
            &[0x62, 0xf1, 0x7e, 0x48, 0x6f, 0x40, 0xff],
            -64,
            "+ 0xffffffffffffffc0]",
        ),
    ];

    for &(desc, bytes, expected_disp, expected_text_fragment) in cases {
        let decoded = frontend
            .decode_window(bytes, 0x1000, 1)
            .unwrap_or_else(|err| panic!("decode failed for {desc}: {err:#}"));
        assert_eq!(decoded.len(), 1, "{desc}: decoded count");
        let ins = &decoded[0];
        assert_eq!(ins.length, bytes.len(), "{desc}: instruction length");
        assert!(
            ins.operands_text
                .to_ascii_lowercase()
                .contains(&expected_text_fragment.to_ascii_lowercase()),
            "{desc}: expected operands containing {expected_text_fragment:?}, got `{}` (full `{}`)",
            ins.operands_text,
            ins.instruction_text(),
        );

        let (ops, lifted_len) = frontend
            .decode_and_lift_with_len(bytes, 0x1000)
            .unwrap_or_else(|err| panic!("lift failed for {desc}: {err:#}"));
        assert_eq!(lifted_len as usize, bytes.len(), "{desc}: lifted length");
        assert!(
            has_const_add_displacement(&ops, expected_disp),
            "{desc}: expected IntAdd effective address constant {expected_disp} ({:#x}) in ops: {ops:#?}",
            expected_disp as u64
        );
        if expected_disp != 1 {
            assert!(
                !has_const_add_displacement(&ops, 1),
                "{desc}: unscaled raw disp8 constant +1 leaked into effective-address IntAdd"
            );
        }
    }
}

/// EVEX.L'L = 11 is reserved for a memory operand (Intel SDM Vol. 2A, EVEX
/// vector length: 11b raises #UD), and `evexDisp8N` (`ia.sinc`) has no row
/// for `evexL=3`, so a memory form with L'L = 11 and EVEX.b = 0 matches no
/// constructor. An operand such as
/// `XmmReg2_m128_m32bcst: m128 is m128 & evexDisp8N { export m128; }` must
/// resolve `evexDisp8N` like every other operand; replacing the constructor
/// with its `m128` child skipped it and accepted these encodings.
#[test]
fn x86_64_evex_reserved_vector_length_memory_forms_are_refused() {
    let frontend = RuntimeSleighFrontend::new_for_language("x86-64").expect("x86-64 runtime");
    // Memory forms whose EVEX P2 byte has L'L = 11 and b = 0.
    let reserved: &[&[u8]] = &[
        &[0x62, 0xe1, 0x24, 0x6f, 0x5a, 0x8e, 0xb5, 0xf8, 0xb4, 0x86],
        &[0x62, 0x71, 0xae, 0xe6, 0xe6, 0x8d, 0xcd, 0xd8, 0xcf, 0x29],
        &[
            0x2e, 0x62, 0x83, 0x3c, 0x69, 0x66, 0x86, 0x1e, 0x4c, 0x9f, 0x40, 0x8f,
        ],
        &[0x2e, 0x62, 0xc5, 0x3c, 0xe8, 0x5d, 0x14, 0x0b],
    ];
    for bytes in reserved {
        assert!(
            frontend.decode_and_lift_with_len(bytes, 0x1000).is_err(),
            "{bytes:02x?}: EVEX.L'L = 11 memory form lifted"
        );
    }
    // The first encoding with L'L = 10 (512-bit) is valid and lifts whole.
    let valid = [0x62, 0xe1, 0x24, 0x4f, 0x5a, 0x8e, 0xb5, 0xf8, 0xb4, 0x86];
    let (_, len) = frontend
        .decode_and_lift_with_len(&valid, 0x1000)
        .expect("EVEX.L'L = 10 memory form lifts");
    assert_eq!(len as usize, valid.len());
}

#[test]
fn arm_blx_haddr24_subtable_globalset_commits_thumb_mode() {
    let frontend = RuntimeSleighFrontend::new_for_language("ARM8_le").expect("ARM8_le runtime");

    // Verified with `llvm-mc --triple=armv7 --show-encoding`:
    //   blx #32 -> [0x08, 0x00, 0x00, 0xfa] (reloc = 0x1008 + 0x20 = 0x1028)
    let blx_bytes = [0x08u8, 0x00, 0x00, 0xfa];
    let decoded_blx = frontend
        .decode_window(&blx_bytes, 0x1000, 1)
        .expect("decode ARM blx #32");
    assert_eq!(decoded_blx.len(), 1);
    let blx = &decoded_blx[0];
    assert_eq!(blx.length, 4);
    assert!(
        blx.mnemonic.eq_ignore_ascii_case("blx"),
        "expected blx mnemonic, got {}",
        blx.instruction_text()
    );
    assert_eq!(blx.direct_target, Some(0x1028));
    // `HAddr24` (`ARMinstructions.sinc:772-774`) sets `TMode=1; globalset(reloc, TMode);`.
    let has_tmode_commit =
        blx.pending_context_commits
            .iter()
            .any(|&(target, word_idx, mask, value)| {
                target == 0x1028
                    && word_idx == 0
                    && (mask & 0x8000_0000) != 0
                    && (value & 0x8000_0000) != 0
            });
    assert!(
        has_tmode_commit,
        "ARM blx must emit HAddr24 globalset commit setting TMode=1 at 0x1028; commits={:?}",
        blx.pending_context_commits
    );

    // Apply the committed context at 0x1028 and verify Thumb instruction decoding activates.
    // Verified with `llvm-mc --triple=thumbv7 --show-encoding`: `movs r0, #1` -> [0x01, 0x20]
    let target_ctx = override_from_commits(&blx.pending_context_commits, 0x1028)
        .expect("context override for 0x1028");
    let thumb_movs = [0x01u8, 0x20];
    let decoded_thumb = frontend
        .decode_window_with_context_override(&thumb_movs, 0x1028, 1, Some(target_ctx))
        .expect("decode Thumb target using committed context");
    assert_eq!(decoded_thumb.len(), 1);
    assert_eq!(
        decoded_thumb[0].length,
        2,
        "target at 0x1028 must decode as 16-bit Thumb instruction, got `{}`",
        decoded_thumb[0].instruction_text()
    );

    // Halfword-aligned BLX target (`H=1`): `0x1008 + 0x20 + 2 = 0x102a`
    let blx_h1_bytes = [0x08u8, 0x00, 0x00, 0xfb];
    let decoded_h1 = frontend
        .decode_window(&blx_h1_bytes, 0x1000, 1)
        .expect("decode ARM blx #34 (H=1)");
    assert_eq!(decoded_h1[0].direct_target, Some(0x102a));
    assert!(
        decoded_h1[0]
            .pending_context_commits
            .iter()
            .any(|&(target, word_idx, mask, value)| {
                target == 0x102a
                    && word_idx == 0
                    && (mask & 0x8000_0000) != 0
                    && (value & 0x8000_0000) != 0
            }),
        "ARM blx H=1 must commit TMode=1 at 0x102a; commits={:?}",
        decoded_h1[0].pending_context_commits
    );

    // Negative control: ARM `bl #32` (`[0x08, 0x00, 0x00, 0xeb]`) uses `Addr24` without `globalset`.
    let bl_bytes = [0x08u8, 0x00, 0x00, 0xeb];
    let decoded_bl = frontend
        .decode_window(&bl_bytes, 0x1000, 1)
        .expect("decode ARM bl #32");
    assert_eq!(decoded_bl[0].direct_target, Some(0x1028));
    assert!(
        !decoded_bl[0]
            .pending_context_commits
            .iter()
            .any(|&(target, _, _, _)| target == 0x1028),
        "ARM bl (Addr24) must not commit TMode at target; commits={:?}",
        decoded_bl[0].pending_context_commits
    );
}

#[test]
fn hexagon_subtable_globalset_propagates_packet_context() {
    let frontend = RuntimeSleighFrontend::new_for_language("hexagon").expect("hexagon runtime");

    // Verified with `llvm-mc --triple=hexagon -mattr=+v65 --show-encoding`:
    //   {
    //     r5 = add(r1, ##0x123456)
    //     memw(r2+#0) = r5.new
    //   }
    // First two packet words:
    //   0x1000: immext(#0x123440)         = [0xd1, 0x48, 0x01, 0x00]
    //   0x1004: r5 = add(r1, ##0x123456)  = [0xc5, 0x42, 0x01, 0xb0]
    // `hexagon.sinc:1702-1707` sets
    // `tmpCtx2 = packetOffset; packetOffset = packetOffset + 1;
    // globalset(inst_next, packetOffset); packetOffset = tmpCtx2;` inside a
    // phase-0 `:^instruction` wrapper. The wrapper must stay in the parse tree
    // and the commit must capture `packetOffset + 1` at the globalset, not the
    // restored final context; this test covers the subtable `EndPacket` commits
    // across words 0 and 1.
    let packet_prefix = [
        0xd1u8, 0x48, 0x01, 0x00, // word 0: immext
        0xc5, 0x42, 0x01, 0xb0, // word 1: add
    ];
    let decoded = frontend
        .decode_window(&packet_prefix, 0x1000, 2)
        .expect("decode Hexagon immext + add packet prefix");
    assert_eq!(decoded.len(), 2, "expected 2 instructions in packet prefix");
    let immext_text = decoded[0].instruction_text().to_ascii_lowercase();
    assert!(
        immext_text.contains("immext") && immext_text.contains("0x123440"),
        "expected Hexagon immext #0x123440 at 0x1000, got `{}`",
        decoded[0].instruction_text()
    );

    // Word 0 (`immext`): root constructor commits `immext`/`immexted` (word 0),
    // `Uimm32_1627_0013_6` subtable commits `xreg = 1` (word 1 mask `0xf8`), and
    // `EndPacket` subtable commits `packetBits = 0x4000_0008` (word 1 mask
    // `0xffff_ffff`) to 0x1004 (`hexagon.sinc:1908,5984,5987`).
    assert!(
        decoded[0]
            .pending_context_commits
            .contains(&(0x1004, 1, 0xf8, 0x8)),
        "Hexagon word 0 Uimm32_1627_0013_6 subtable must commit xreg=1 at 0x1004; commits={:?}",
        decoded[0].pending_context_commits
    );
    assert!(
        decoded[0]
            .pending_context_commits
            .contains(&(0x1004, 1, 0xffff_ffff, 0x4000_0008)),
        "Hexagon word 0 EndPacket subtable must commit packetBits at 0x1004; commits={:?}",
        decoded[0].pending_context_commits
    );

    // Word 1 must see the extended immediate `0x123456` from `immext`.
    let add_text = decoded[1].instruction_text().to_ascii_lowercase();
    assert!(
        add_text.contains("add")
            && add_text.contains("r5")
            && add_text.contains("r1")
            && add_text.contains("0x123456"),
        "expected Hexagon `add R5,R1,##0x123456` at 0x1004, got `{}`",
        decoded[1].instruction_text()
    );

    // Word 1 (`EndPacket` subtable) must commit `packetBits` (`nreg0` + `xreg`, word 1) to 0x1008.
    let has_word2_subtable_commit =
        decoded[1]
            .pending_context_commits
            .iter()
            .any(|&(target, word_idx, mask, value)| {
                target == 0x1008 && word_idx == 1 && mask == 0xffff_ffff && value != 0
            });
    assert!(
        has_word2_subtable_commit,
        "Hexagon word 1 EndPacket subtable must commit packetBits at 0x1008; commits={:?}",
        decoded[1].pending_context_commits
    );
}

#[test]
fn hexagon_packet_decodes_conditional_add_and_crossbuild_flow() {
    let frontend = RuntimeSleighFrontend::new_for_language("hexagon").expect("hexagon runtime");

    // Six words of one Hexagon execute packet (the closed-form sum loop):
    //   0x200f0 add R1,R0,#-1
    //   0x200f4 cmp.gt P0,R0,#-1
    //   0x200f8 mpyu R3R2,R0,R1
    //   0x200fc lsr R3R2,R3R2,#1
    //   0x20100 add.if(p0) R0,R0,R2
    //   0x20104 assign.if(!p0) R0,#0 ; jumpr LR
    // The last word crossbuilds the packet start at 0x200f0, earlier than its
    // own decode address; p-code emission needs the packet bytes as its window
    // and the earlier words' commit snapshot (`packetOffset`/`packetBits`).
    let packet = [
        0xe1u8, 0x7f, 0xe0, 0xbf, // 0x200f0
        0xe0, 0xff, 0x60, 0x75, // 0x200f4
        0x02, 0xc1, 0x40, 0xe5, // 0x200f8
        0x22, 0xc1, 0x02, 0x80, // 0x200fc
        0x00, 0x42, 0x00, 0xfb, // 0x20100
        0xc0, 0x3f, 0x70, 0x5a, // 0x20104
    ];

    let decoded = frontend
        .decode_window(&packet, 0x200f0, 6)
        .expect("decode Hexagon sum-loop packet");
    assert_eq!(decoded.len(), 6, "all six packet words must decode");
    let add_cond = decoded[4].instruction_text().to_ascii_lowercase();
    assert!(
        add_cond.contains("add.if"),
        "expected conditional add at 0x20100, got `{}`",
        decoded[4].instruction_text()
    );
    let tail = decoded[5].instruction_text().to_ascii_lowercase();
    assert!(
        tail.contains("assign.if") && tail.contains("jumpr"),
        "expected duplex tail at 0x20104, got `{}`",
        decoded[5].instruction_text()
    );

    let lifted = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            &packet,
            0x200f0,
            fission_sleigh::runtime::DecodeContract::decomp_function(64),
            &Default::default(),
            None,
        )
        .expect("lift Hexagon sum-loop packet p-code");
    let ops: Vec<_> = lifted
        .function
        .blocks
        .iter()
        .flat_map(|block| block.ops.iter())
        .collect();
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::CBranch),
        "conditional add packet must emit CBranch p-code; ops={ops:#?}"
    );
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::Return),
        "packet tail must emit Return p-code; ops={ops:#?}"
    );
    // Cross-built FLOW executes as the packet tail, not as a separate earlier
    // word: every control op must carry the tail instruction address so the
    // CFG groups the whole packet instead of splitting it.
    for op in ops.iter().filter(|op| {
        matches!(
            op.opcode,
            PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::BranchInd | PcodeOpcode::Call
        )
    }) {
        assert_eq!(
            op.address, 0x20104,
            "cross-built control op must belong to packet tail 0x20104; op={op:#?}"
        );
    }
}

#[test]
fn hexagon_crossbuild_relative_call_uses_its_target_words_context() {
    let frontend = RuntimeSleighFrontend::new_for_language("hexagon").expect("hexagon runtime");

    // Hexagon execute packet at 0x20190:
    //   0x20190 call 0x200f0
    //   0x20194 r16 = r0
    //   0x20198 memd(r29+#-0x10) = r17:16; allocframe(#0x8)
    // The call's relative target is `encoded_offset + packet_start`, where the
    // packet start is `inst_start - 4 * packetOffset` at the call word. The
    // last word crossbuilds the call: binding it with the last word's
    // context (packetOffset=2, later immext state) would shift the target.
    let packet = [
        0xb0u8, 0x7f, 0xff, 0x5b, // 0x20190 call 0x200f0
        0x10, 0x40, 0x60, 0x70, // 0x20194 r16 = r0
        0x10, 0x1c, 0xf4, 0xeb, // 0x20198 memd/allocframe, packet tail
    ];
    let lifted = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            &packet,
            0x20190,
            fission_sleigh::runtime::DecodeContract::decomp_function(32),
            &Default::default(),
            None,
        )
        .expect("lift Hexagon packet with relative call");
    let call_target = lifted
        .function
        .blocks
        .iter()
        .flat_map(|block| &block.ops)
        .find(|op| op.opcode == PcodeOpcode::Call)
        .and_then(|op| op.inputs.first())
        .map(|vn| vn.offset);
    assert_eq!(
        call_target,
        Some(0x200f0),
        "cross-built call target must use the call word's packet context"
    );
}

#[test]
fn hexagon_hardware_loop_latch_resolves_constant_loop_start() {
    let frontend = RuntimeSleighFrontend::new_for_language("hexagon").expect("hexagon runtime");

    // `dot` from the cross-arch sample: the loop0 setup writes SA0 = 0x20170
    // through a copy chain, and the endloop latch branches indirectly through
    // SA0. The latch must resolve to a CFG edge back to the loop header block.
    let code = [
        0x00u8, 0x40, 0x42, 0x75, // 0x20160 p0 = cmp.gt(r2,#0); r3 = r0
        0x03, 0x40, 0x60, 0x70, // 0x20164
        0xc7, 0x3f, 0x00, 0x48, // 0x20168 r0 = #0; if (!p0.new) jumpr r31
        0x08, 0xc0, 0x02, 0x60, // 0x2016c
        0x22, 0x40, 0x83, 0x9b, // 0x20170 loop body
        0x24, 0xc0, 0x81, 0x9b, // 0x20174
        0x00, 0x82, 0x04, 0xef, // 0x20178
        0x00, 0xc0, 0x00, 0x7f, // 0x2017c loop tail (endloop0 + nop?)
        0x00, 0xc0, 0x9f, 0x52, // 0x20180 return
    ];
    let lifted = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            &code,
            0x20160,
            fission_sleigh::runtime::DecodeContract::decomp_function(64),
            &Default::default(),
            None,
        )
        .expect("lift Hexagon hardware-loop function");
    let header = lifted
        .function
        .blocks
        .iter()
        .find(|block| block.start_address == 0x20170)
        .expect("constant BranchInd target must become a loop-header block");
    let latch = lifted
        .function
        .blocks
        .iter()
        .find(|block| {
            block
                .ops
                .iter()
                .any(|op| op.opcode == PcodeOpcode::BranchInd && op.address == 0x2017c)
        })
        .expect("loop latch block with BranchInd");
    assert!(
        latch.successors.contains(&header.index),
        "loop latch successors {:?} must include loop header block {}; blocks={:#?}",
        latch.successors,
        header.index,
        lifted
            .function
            .blocks
            .iter()
            .map(|b| (b.index, b.start_address, &b.successors))
            .collect::<Vec<_>>()
    );
}

#[test]
fn parisc_shift_cond_nullify_subtable_globalset_guards_next_instruction() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("pa-risc32be").expect("pa-risc32be runtime");

    // Per `crates/fission-sleigh/specs/languages/PA-RISC/pa-riscInstructions.sinc:1125`
    // and `pa-risc.sinc:1435-1439`:
    //   SHRPW^SEDCondSym R1, R2, SAR, RT is
    //     opfam=0x34 (bits 26..31) | reg2 (21..25) | reg1 (16..20)
    //     | c (13..15) | subop1012=0 (10..12) | bits59=0 (5..9) | RT (0..4)
    // Big-endian instruction word:
    //   c=1 (`SHRPW,=`): opfam=0x34, R2=2, R1=1, c=1, subop=0, bits59=0, RT=3 -> 0xd041_2003
    //   c=0 (`SHRPW`):   same with c=0                                         -> 0xd041_0003
    // Followed by `SHRPW r0, r0, SAR, r0`                                    -> 0xd000_0000
    let shrpw_eq_and_next = [0xd0u8, 0x41, 0x20, 0x03, 0xd0, 0x00, 0x00, 0x00];
    let shrpw_never_and_next = [0xd0u8, 0x41, 0x00, 0x03, 0xd0, 0x00, 0x00, 0x00];

    let decoded_eq = frontend
        .decode_window(&shrpw_eq_and_next, 0x1000, 2)
        .expect("decode PA-RISC SHRPW,= pair");
    assert_eq!(decoded_eq.len(), 2);
    assert!(
        decoded_eq[0].mnemonic.eq_ignore_ascii_case("shrpw,="),
        "expected PA-RISC `shrpw,=` mnemonic, got `{}`",
        decoded_eq[0].instruction_text()
    );
    // `ShiftCondNullify` (`pa-risc.sinc:1436`) sets bit 4 (`nullifyEnable`,
    // mask `0x0800_0000` in MSB-first context word 0) and calls `globalset(inst_next, nullifyEnable)`.
    assert!(
        decoded_eq[0]
            .pending_context_commits
            .contains(&(0x1004, 0, 0x0800_0000, 0x0800_0000)),
        "PA-RISC SHRPW,= must emit ShiftCondNullify globalset(inst_next, nullifyEnable) commit at 0x1004; commits={:?}",
        decoded_eq[0].pending_context_commits
    );

    let decoded_never = frontend
        .decode_window(&shrpw_never_and_next, 0x1000, 2)
        .expect("decode PA-RISC SHRPW c=0 control pair");
    assert_eq!(decoded_never.len(), 2);
    assert!(
        !decoded_never[0]
            .pending_context_commits
            .iter()
            .any(|&(target, _, mask, _)| target == 0x1004 && mask != 0),
        "PA-RISC SHRPW c=0 must not commit nullifyEnable at 0x1004; commits={:?}",
        decoded_never[0].pending_context_commits
    );

    // Lifting the following instruction (`0x1004`) with the committed context
    // must take the `nullifyEnable=1` root rule (`pa-risc.sinc:440-448`), emitting
    // `if (wasNullified) goto <skip>;` (`PcodeOpcode::CBranch`), whereas `c=0` emits none.
    let next_ctx = override_from_commits(&decoded_eq[0].pending_context_commits, 0x1004)
        .expect("nullifyEnable context override");
    let (_, ops_nullifiable, len_nullifiable, _) = frontend
        .decode_instruction_and_lift_with_context_override(
            &shrpw_eq_and_next[4..8],
            0x1004,
            Some(next_ctx),
        )
        .expect("lift PA-RISC next instruction under nullifyEnable=1");
    assert_eq!(len_nullifiable, 4);
    assert!(
        ops_nullifiable
            .iter()
            .any(|op| op.opcode == PcodeOpcode::CBranch),
        "PA-RISC inst_next under nullifyEnable=1 must emit CBranch guard (`pa-risc.sinc:444`); ops={ops_nullifiable:#?}"
    );

    let (_, ops_plain, len_plain, _) = frontend
        .decode_instruction_and_lift_with_context_override(
            &shrpw_never_and_next[4..8],
            0x1004,
            None,
        )
        .expect("lift PA-RISC control next instruction under nullifyEnable=0");
    assert_eq!(len_plain, 4);
    assert!(
        !ops_plain.iter().any(|op| op.opcode == PcodeOpcode::CBranch),
        "PA-RISC inst_next under nullifyEnable=0 control must not emit CBranch guard; ops={ops_plain:#?}"
    );
}

/// GSU branches leave the ALT, TO, FROM and WITH prefixes in force: they commit the prefix state
/// to `inst_next`, which is their delay slot. The state is `noflow`, so nothing else carries it
/// there.
#[test]
fn superfx_branch_commits_reach_its_delay_slot() {
    let frontend =
        RuntimeSleighFrontend::new_for_language("SuperFX:LE:24:default").expect("SuperFX runtime");
    // ALT1; BRA +4; $51, which is ADD R1, or ADC R1 after ALT1.
    let code = [0x3d, 0x05, 0x04, 0x51, 0x01, 0x01, 0x01, 0x01];
    let decoded = frontend.decode_window(&code, 0x1000, 1).expect("decode");
    let alt1 = override_from_commits(&decoded[0].pending_context_commits, 0x1001)
        .expect("ALT1 commits its state to the branch");
    for (context, adds_carry) in [(None, false), (Some(alt1), true)] {
        let (_, ops, length, _) = frontend
            .decode_instruction_and_lift_with_context_override(&code[1..], 0x1001, context)
            .expect("lift BRA and its delay slot");
        assert_eq!(length, 2);
        assert_eq!(
            ops.iter()
                .any(|op| op.opcode == PcodeOpcode::IntZExt && op.inputs[0].size == 1),
            adds_carry,
            "{ops:#?}"
        );
    }
}
