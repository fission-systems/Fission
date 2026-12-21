use super::*;
use std::collections::HashMap;

pub(super) fn var(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: 1,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

pub(super) fn op(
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
fn conditional_terminal_instruction_preserves_instruction_fallthrough() {
    let ops = vec![
        op(
            0,
            0x1000,
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(2, 8), var(0x20, 1)],
        ),
        op(1, 0x1000, PcodeOpcode::Return, None, vec![var(0x10, 4)]),
    ];

    assert!(instruction_cbranch_exits_to_fallthrough(&ops, 0x1004));
}

#[test]
fn conditional_terminal_instruction_keeps_internal_branch_local() {
    let ops = vec![
        op(
            0,
            0x1000,
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(1, 8), var(0x20, 1)],
        ),
        op(1, 0x1000, PcodeOpcode::Return, None, vec![var(0x10, 4)]),
    ];

    assert!(!instruction_cbranch_exits_to_fallthrough(&ops, 0x1004));
}

#[test]
fn conditional_terminal_instruction_handles_single_terminal_without_length_fallback() {
    let ops = vec![op(0, 0x1000, PcodeOpcode::Return, None, vec![var(0x10, 4)])];

    assert!(!instruction_cbranch_exits_to_fallthrough(&ops, 0x1004));
}

#[test]
fn aarch64_madd_lift_preserves_addend_dataflow() {
    let frontend = RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
    let bytes = [0x00, 0x20, 0x0a, 0x1b];
    let (ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x100034)
        .expect("decode madd");

    assert_eq!(len, 4);
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::IntMult),
        "MADD must multiply the first two operands"
    );
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::IntAdd),
        "MADD must add the accumulator operand"
    );
}

/// The float-rounding p-code operations an AArch64 instruction word lifts to.
fn aarch64_fcvt_rounding_ops(word: u32) -> Vec<PcodeOpcode> {
    let frontend = RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
    let (ops, len) = frontend
        .decode_and_lift_with_len(&word.to_le_bytes(), 0x100000)
        .unwrap_or_else(|error| panic!("lift {word:#010x}: {error:#}"));
    assert_eq!(len, 4);
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::FloatTrunc),
        "{word:#010x} must still convert to an integer: {ops:#?}"
    );
    ops.iter()
        .map(|op| op.opcode)
        .filter(|opcode| {
            matches!(
                opcode,
                PcodeOpcode::FloatFloor | PcodeOpcode::FloatCeil | PcodeOpcode::FloatRound
            )
        })
        .collect()
}

#[test]
fn aarch64_fcvt_rounding_mode_selects_the_float_rounding_operation() {
    use PcodeOpcode::{FloatCeil, FloatFloor};
    // `fcvt<mode>s w0, s0` (scalar, single precision to 32-bit integer) and
    // `fcvt<mode>s s0, s0` (the SIMD scalar form), one word per rounding mode.
    // Upstream lifts every mode to a bare `trunc`; only round-toward-zero is.
    // Ties to even (N) and ties away (A) are exact (#1056): N floors the
    // operand and half the floor (the parity test), A floors |x|.
    let cases: [(&str, u32, &[PcodeOpcode]); 10] = [
        ("fcvtms w0, s0", 0x1e30_0000, &[FloatFloor]),
        ("fcvtps w0, s0", 0x1e28_0000, &[FloatCeil]),
        ("fcvtns w0, s0", 0x1e20_0000, &[FloatFloor, FloatFloor]),
        ("fcvtas w0, s0", 0x1e24_0000, &[FloatFloor]),
        ("fcvtzs w0, s0", 0x1e38_0000, &[]),
        ("fcvtms s0, s0", 0x5e21_b800, &[FloatFloor]),
        ("fcvtps s0, s0", 0x5ea1_a800, &[FloatCeil]),
        ("fcvtns s0, s0", 0x5e21_a800, &[FloatFloor, FloatFloor]),
        ("fcvtas s0, s0", 0x5e21_c800, &[FloatFloor]),
        ("fcvtzs s0, s0", 0x5ea1_b800, &[]),
    ];
    for (name, word, expected) in cases {
        assert_eq!(
            aarch64_fcvt_rounding_ops(word),
            expected,
            "{name} ({word:#010x})"
        );
    }
}

#[test]
fn aarch64_fcvt_vector_rounds_every_lane() {
    use PcodeOpcode::{FloatCeil, FloatFloor};
    // `fcvtms v0.4s, v0.4s` and `fcvtps v0.4s, v0.4s`: one rounding per lane.
    assert_eq!(
        aarch64_fcvt_rounding_ops(0x4e21_b800),
        [FloatFloor; 4],
        "fcvtms v0.4s"
    );
    assert_eq!(
        aarch64_fcvt_rounding_ops(0x4ea1_a800),
        [FloatCeil; 4],
        "fcvtps v0.4s"
    );
}

/// Every float operation an AArch64 instruction word lifts to, in p-code order.
fn aarch64_float_ops(word: u32) -> Vec<PcodeOpcode> {
    let frontend = RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
    let (ops, len) = frontend
        .decode_and_lift_with_len(&word.to_le_bytes(), 0x100000)
        .unwrap_or_else(|error| panic!("lift {word:#010x}: {error:#}"));
    assert_eq!(len, 4);
    ops.iter()
        .map(|op| op.opcode)
        .filter(|opcode| {
            matches!(
                opcode,
                PcodeOpcode::FloatFloor
                    | PcodeOpcode::FloatCeil
                    | PcodeOpcode::FloatRound
                    | PcodeOpcode::FloatTrunc
                    | PcodeOpcode::FloatInt2Float
            )
        })
        .collect()
}

#[test]
fn aarch64_frint_rounds_to_a_float_not_to_an_integer() {
    use PcodeOpcode::{FloatCeil, FloatFloor, FloatRound};
    // `frint<mode> s0, s0`. FRINT rounds to an integral *float*; upstream lifted
    // every mode to FLOAT_TRUNC, a float-to-integer conversion. Ties to even
    // (N, and I/X under the default FPCR) is built from floor(x) and an
    // evenness test on floor(floor(x) / 2); toward zero picks ceil or floor
    // by the sign, so no mode goes through an integer (#1064).
    let cases: [(&str, u32, &[PcodeOpcode]); 7] = [
        ("frintm s0, s0", 0x1e25_4000, &[FloatFloor]),
        ("frintp s0, s0", 0x1e24_c000, &[FloatCeil]),
        ("frintn s0, s0", 0x1e24_4000, &[FloatFloor, FloatFloor]),
        ("frinta s0, s0", 0x1e26_4000, &[FloatRound]),
        ("frinti s0, s0", 0x1e27_c000, &[FloatFloor, FloatFloor]),
        ("frintx s0, s0", 0x1e27_4000, &[FloatFloor, FloatFloor]),
        ("frintz s0, s0", 0x1e25_c000, &[FloatFloor, FloatCeil]),
    ];
    for (name, word, expected) in cases {
        assert_eq!(aarch64_float_ops(word), expected, "{name} ({word:#010x})");
    }
}

#[test]
fn aarch64_frint_vector_rounds_every_lane() {
    use PcodeOpcode::{FloatCeil, FloatFloor};
    // `frintm v0.4s, v0.4s`, `frintp v0.4s, v0.4s`, `frintz v0.4s, v0.4s`.
    assert_eq!(
        aarch64_float_ops(0x4e21_9800),
        [FloatFloor; 4],
        "frintm v0.4s"
    );
    assert_eq!(
        aarch64_float_ops(0x4ea1_8800),
        [FloatCeil; 4],
        "frintp v0.4s"
    );
    assert_eq!(
        aarch64_float_ops(0x4ea1_9800),
        [FloatFloor, FloatCeil].repeat(4),
        "frintz v0.4s"
    );
}

/// The 64-bit register value an AArch64 load word leaves behind when its
/// memory read returns `loaded`. Only the ops that carry the loaded value
/// (`Load`, `Copy`, `IntSExt`, `IntZExt`) are evaluated; the value is the
/// last 8-byte register written from it, so a pre/post-index writeback of
/// the base (an `IntAdd` of an unknown register) does not count.
fn aarch64_loaded_register_value(word: u32, loaded: u64) -> u64 {
    let frontend = RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
    let (ops, len) = frontend
        .decode_and_lift_with_len(&word.to_le_bytes(), 0x100000)
        .unwrap_or_else(|error| panic!("lift {word:#010x}: {error:#}"));
    assert_eq!(len, 4);
    let mask = |size: u32| u64::MAX >> (64 - 8 * size.min(8));
    let key = |vn: &Varnode| (vn.space_id, vn.offset, vn.size);
    let mut known = HashMap::new();
    let mut written = None;
    for op in &ops {
        let Some(out) = &op.output else { continue };
        let input = op.inputs.first().and_then(|vn| {
            if vn.is_constant {
                Some(vn.offset & mask(vn.size))
            } else {
                known.get(&key(vn)).copied()
            }
        });
        let value = match (op.opcode, input) {
            (PcodeOpcode::Load, _) => loaded & mask(out.size),
            (PcodeOpcode::Copy | PcodeOpcode::IntZExt, Some(v)) => v & mask(out.size),
            (PcodeOpcode::IntSExt, Some(v)) => {
                let bits = 64 - 8 * op.inputs[0].size;
                (((v << bits) as i64 >> bits) as u64) & mask(out.size)
            }
            _ => {
                known.remove(&key(out));
                continue;
            }
        };
        known.insert(key(out), value);
        if fission_pcode_ir::space::is_register_space_id(out.space_id) && out.size == 8 {
            written = Some(value);
        }
    }
    written.unwrap_or_else(|| panic!("{word:#010x} writes no X register: {ops:#?}"))
}

#[test]
fn aarch64_signed_byte_and_halfword_loads_into_w_zero_the_upper_half() {
    // The W forms sign-extend to 32 bits and, like every W write, zero
    // bits 63:32 (Arm ARM: `X[t, 32] = SignExtend(data, 32)`). Upstream
    // sign-extended to 64 bits, and zero-extended the ldursb/ldtrsb byte.
    // Values checked on an Apple M4 by running each instruction natively.
    let w_forms: [(&str, u32, u64, u64); 12] = [
        ("ldrsb w0, [x1]", 0x39c0_0020, 0x80, 0xffff_ff80),
        ("ldrsh w0, [x1]", 0x79c0_0020, 0x8000, 0xffff_8000),
        ("ldursb w0, [x1]", 0x38c0_0020, 0x80, 0xffff_ff80),
        ("ldursh w0, [x1]", 0x78c0_0020, 0x8000, 0xffff_8000),
        ("ldrsb w0, [x1, #1]!", 0x38c0_1c20, 0x80, 0xffff_ff80),
        ("ldrsh w0, [x1, #2]!", 0x78c0_2c20, 0x8000, 0xffff_8000),
        ("ldrsb w0, [x1], #1", 0x38c0_1420, 0x80, 0xffff_ff80),
        ("ldrsh w0, [x1], #2", 0x78c0_2420, 0x8000, 0xffff_8000),
        ("ldtrsb w0, [x1]", 0x38c0_0820, 0x80, 0xffff_ff80),
        ("ldtrsh w0, [x1]", 0x78c0_0820, 0x8000, 0xffff_8000),
        ("ldrsb w0, [x1, x2]", 0x38e2_6820, 0x80, 0xffff_ff80),
        ("ldrsh w0, [x1, x2]", 0x78e2_6820, 0x8000, 0xffff_8000),
    ];
    // The X forms sign-extend to 64 bits and are unchanged.
    let x_forms: [(&str, u32, u64, u64); 4] = [
        ("ldrsb x0, [x1]", 0x3980_0020, 0x80, 0xffff_ffff_ffff_ff80),
        ("ldrsh x0, [x1]", 0x7980_0020, 0x8000, 0xffff_ffff_ffff_8000),
        ("ldursb x0, [x1]", 0x3880_0020, 0x80, 0xffff_ffff_ffff_ff80),
        (
            "ldrsw x0, [x1]",
            0xb980_0020,
            0x8000_0000,
            0xffff_ffff_8000_0000,
        ),
    ];
    for (name, word, loaded, expected) in w_forms.into_iter().chain(x_forms) {
        assert_eq!(
            aarch64_loaded_register_value(word, loaded),
            expected,
            "{name} ({word:#010x}) loading {loaded:#x}"
        );
    }
    // A positive value is unchanged by either extension.
    assert_eq!(aarch64_loaded_register_value(0x79c0_0020, 0x7fff), 0x7fff);
}

#[test]
fn aarch64_ands_immediate_decodes_repeated_high_bit_mask() {
    let frontend = RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
    // `ands x5, x3, #0xCCCCCCCCCCCCCCCC` uses a mask assembled by
    // multiplying a 32-bit word by 0x1_0000_0001 in the SLA pattern.
    let bytes = [0x65, 0xe4, 0x02, 0xf2];
    let (ops, len) = frontend
        .decode_and_lift_with_len(&bytes, 0x100000)
        .expect("decode and lift AArch64 ANDS immediate");

    assert_eq!(len, 4);
    assert!(ops.iter().any(|op| op.opcode == PcodeOpcode::IntAnd));
    assert!(
        ops.iter().flat_map(|op| &op.inputs).any(|input| {
            input.is_constant && input.size == 8 && input.offset == 0xCCCC_CCCC_CCCC_CCCC
        }),
        "expected lifted p-code to retain the full repeated mask: {ops:#?}"
    );
}

#[test]
fn aarch64_udiv_madd_function_lift_preserves_accumulator_path() {
    let frontend = RuntimeSleighFrontend::new_for_language("AARCH64").expect("AARCH64 frontend");
    let bytes = [
        0xa8, 0x99, 0x99, 0x52, 0x49, 0x01, 0x80, 0x52, 0x2a, 0xa7, 0x80, 0x52, 0x88, 0x99, 0xb9,
        0x72, 0x08, 0x7c, 0xa8, 0x9b, 0x08, 0xfd, 0x63, 0xd3, 0x08, 0x81, 0x09, 0x1b, 0xe9, 0xdd,
        0x97, 0x52, 0xa9, 0xd5, 0xbb, 0x72, 0x09, 0x00, 0x09, 0x4a, 0x08, 0x05, 0x00, 0x11, 0x28,
        0x09, 0xc8, 0x1a, 0x09, 0x6c, 0x89, 0x13, 0x08, 0x20, 0x0a, 0x1b, 0xea, 0x1d, 0x80, 0x52,
        0xaa, 0x15, 0xa0, 0x72, 0x0a, 0x00, 0x0a, 0x4a, 0x29, 0x01, 0x0a, 0x0b, 0x08, 0x01, 0x00,
        0x4a, 0x00, 0x7d, 0x09, 0x1b, 0x08, 0x00, 0x00, 0x90, 0x00, 0x01, 0x00, 0xb9, 0xc0, 0x03,
        0x5f, 0xd6,
    ];
    let function = frontend
        .lift_raw_pcode_function(&bytes, 0x100000)
        .expect("lift function");

    assert!(function.blocks.iter().any(|block| {
        block
            .ops
            .iter()
            .any(|op| op.address == 0x100034 && op.opcode == PcodeOpcode::IntAdd)
    }));
}

#[test]
fn template_source_evidence_key_names_sla_construct_tpl() {
    assert_eq!(
        template_source_evidence_key(crate::compiler::CompiledTemplateSource::SpecDerived),
        "sla_construct_tpl"
    );
}

#[test]
fn internal_byte_offsets_use_checked_width_conversions() {
    assert_eq!(internal_byte_offset(0x1000, 4, 0x1002), Some(2));
    assert_eq!(internal_byte_offset(0x1000, 4, 0x1004), None);
    assert_eq!(internal_byte_offset(u64::MAX - 1, 4, u64::MAX), Some(1));
    assert_eq!(checked_slice_end(usize::MAX, 1, usize::MAX), None);
}

#[test]
fn const_eval_rejects_oversized_left_shift_counts() {
    let output = var(0x10, 8);
    let left_shift = op(
        0,
        0x1000,
        PcodeOpcode::IntLeft,
        Some(output.clone()),
        vec![
            Varnode::constant(1, 8),
            Varnode::constant(i64::from(u32::MAX) + 1, 8),
        ],
    );
    let defs = HashMap::from([(output.clone(), &left_shift)]);

    assert_eq!(eval_const_expr(&output, &defs, 0), None);
}

#[test]
fn delay_slot_lifting_preserves_ops_and_resolves_internal_labels() {
    for (lang_id, bytes, expected_op) in [
        (
            "MIPS:BE:32:default",
            [0x03u8, 0xe0, 0x00, 0x08, 0x00, 0xa4, 0x10, 0x21],
            PcodeOpcode::IntAdd,
        ),
        (
            "MIPS:LE:32:default",
            [0x08u8, 0x00, 0xe0, 0x03, 0x21, 0x10, 0xa4, 0x00],
            PcodeOpcode::IntAdd,
        ),
        (
            "MIPS:BE:32:default",
            [0x03u8, 0xe0, 0x00, 0x08, 0x00, 0x23, 0x10, 0x0a],
            PcodeOpcode::CBranch,
        ),
        (
            "sparc:BE:32:default",
            [0x81u8, 0xc3, 0xe0, 0x08, 0x90, 0x02, 0x40, 0x08],
            PcodeOpcode::IntAdd,
        ),
        (
            "sparc:BE:32:default",
            [0x81u8, 0xc3, 0xe0, 0x08, 0x91, 0x66, 0x80, 0x0a],
            PcodeOpcode::CBranch,
        ),
    ] {
        let frontend = RuntimeSleighFrontend::new_for_language(lang_id)
            .unwrap_or_else(|e| panic!("init {lang_id}: {e}"));
        let func = frontend
            .lift_raw_pcode_function(&bytes, 0x100000)
            .unwrap_or_else(|e| panic!("lift {lang_id}: {e}"));
        assert!(
            func.blocks
                .iter()
                .flat_map(|b| b.ops.iter())
                .any(|op| op.opcode == expected_op),
            "{lang_id} delay slot op {:?} missing in {:?}",
            expected_op,
            func.blocks
        );
    }
}

/// Alpha `lda r1, 16(r31)` exports `*[const]:8 val` (`disp_regz`): the
/// value, not memory at it. The lifter lowers the dereference, so no
/// consumer sees a LOAD from the const space (the emulator refuses one).
#[test]
fn alpha_lda_with_the_zero_register_lowers_its_const_dereference() {
    // lda r1, 0x10(r31) ; ret
    let bytes: Vec<u8> = [0x203f_0010u32, 0x6bfa_8001]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let frontend =
        RuntimeSleighFrontend::new_for_language("21264:LE:64:unix").expect("init 21264:LE:64:unix");
    let func = frontend
        .lift_raw_pcode_function(&bytes, 0x100000)
        .expect("lift lda");
    let ops: Vec<_> = func.blocks.iter().flat_map(|b| b.ops.iter()).collect();
    assert!(
        !ops.iter().any(|op| op.opcode == PcodeOpcode::Load
            && op
                .inputs
                .first()
                .is_some_and(|v| v.is_constant && v.constant_val == 0)),
        "lda must not emit a Load from the const space: {ops:?}"
    );
    assert!(
        ops.iter()
            .any(|op| op.address == 0x100000 && op.opcode == PcodeOpcode::Copy),
        "lda copies its value: {ops:?}"
    );
}

/// A conditional branch with a delay slot falls through past the slot
/// (MIPS32 Vol. II, BEQ: the target is taken "after the instruction in the
/// delay slot is executed"; the not-taken path continues after the slot).
/// The branch's p-code already holds the slot's ops, so the slot must not
/// also be lifted as the fall-through's first instruction: that ran it
/// twice on the not-taken path (`a2 + 4` printed for `a2 + 3`).
#[test]
fn conditional_branch_falls_through_past_its_delay_slot() {
    // beq a0,a1,+0x18 ; addiu a2,a2,1 (slot) ; addiu v0,a2,2 ; jr ra ; nop
    // nop ; jr ra ; addiu v0,a2,4 (slot)
    let words: [u32; 8] = [
        0x1085_0005,
        0x24c6_0001,
        0x24c2_0002,
        0x03e0_0008,
        0,
        0,
        0x03e0_0008,
        0x24c2_0004,
    ];
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let frontend = RuntimeSleighFrontend::new_for_language("MIPS:LE:32:default")
        .expect("init MIPS:LE:32:default");
    let func = frontend
        .lift_raw_pcode_function(&bytes, 0x100000)
        .expect("lift beq");
    let starts: Vec<u64> = func.blocks.iter().map(|b| b.start_address).collect();
    assert!(
        !starts.contains(&0x100004),
        "slot lifted as a block: {starts:x?}"
    );
    assert!(
        starts.contains(&0x100008),
        "no fall-through block: {starts:x?}"
    );
    let slot_adds = func
        .blocks
        .iter()
        .flat_map(|b| b.ops.iter())
        .filter(|op| {
            op.opcode == PcodeOpcode::IntAdd
                && op.output.as_ref() == op.inputs.first()
                && op
                    .inputs
                    .get(1)
                    .is_some_and(|v| v.is_constant && v.constant_val == 1)
        })
        .count();
    assert_eq!(
        slot_adds, 1,
        "the slot's addiu runs once: {:?}",
        func.blocks
    );
}

#[test]
fn ppc64_rldic_const_deref_and_isel_lift_cleanly() {
    // rldic 4, 4, 63, 0 (BE) followed by blr
    let be = RuntimeSleighFrontend::new_for_language("PowerPC:BE:64:default")
        .expect("init PowerPC:BE:64:default");
    let be_func = be
        .lift_raw_pcode_function(&[0x78, 0x84, 0xf8, 0x0a, 0x4e, 0x80, 0x00, 0x20], 0x100000)
        .expect("lift rldic");
    let ops: Vec<_> = be_func.blocks.iter().flat_map(|b| b.ops.iter()).collect();
    assert!(
        !ops.iter().any(|op| op.opcode == PcodeOpcode::Load
            && op
                .inputs
                .first()
                .is_some_and(|v| v.is_constant && v.constant_val == 0)),
        "rldic must not emit Load from const space: {ops:?}"
    );

    // iselgt 3, 4, 5 (LE) followed by blr
    let le = RuntimeSleighFrontend::new_for_language("PowerPC:LE:64:default")
        .expect("init PowerPC:LE:64:default");
    let le_func = le
        .lift_raw_pcode_function(&[0x5e, 0x28, 0x64, 0x7c, 0x20, 0x00, 0x80, 0x4e], 0x100000)
        .expect("lift iselgt");
    assert!(
        le_func
            .blocks
            .iter()
            .flat_map(|b| b.ops.iter())
            .any(|op| op.opcode == PcodeOpcode::CBranch),
        "iselgt should lift conditional branch semantics"
    );
}

#[test]
fn loongarch64_rotate_and_shift64_use_logical_rotate_and_6bit_mask() {
    let la64 = RuntimeSleighFrontend::new_for_language("Loongarch:LE:64:lp64d")
        .expect("init Loongarch:LE:64:lp64d");
    // rotri.w $a2, $a0, 25 ; ret
    let rotri = la64
        .lift_raw_pcode_function(&[0x86, 0xe4, 0x4c, 0x00, 0x20, 0x00, 0x00, 0x4c], 0x100000)
        .expect("lift rotri.w");
    let rotri_ops: Vec<_> = rotri.blocks.iter().flat_map(|b| b.ops.iter()).collect();
    assert!(
        rotri_ops
            .iter()
            .any(|op| op.opcode == PcodeOpcode::IntRight),
        "rotri.w must use logical right shift: {rotri_ops:?}"
    );
    assert!(
        !rotri_ops
            .iter()
            .any(|op| op.opcode == PcodeOpcode::IntSRight),
        "rotri.w must not use arithmetic right shift: {rotri_ops:?}"
    );

    // srli.d $a0, $a0, 37 ; ret -> 0x00459484 (LE: 84 94 45 00)
    let srli = la64
        .lift_raw_pcode_function(&[0x84, 0x94, 0x45, 0x00, 0x20, 0x00, 0x00, 0x4c], 0x100000)
        .expect("lift srli.d");
    let srli_ops: Vec<_> = srli.blocks.iter().flat_map(|b| b.ops.iter()).collect();
    assert!(
        srli_ops.iter().any(|op| op
            .inputs
            .iter()
            .any(|v| v.is_constant && v.constant_val == 0x3f)),
        "srli.d must mask imm10_6 with 0x3f: {srli_ops:?}"
    );
}
