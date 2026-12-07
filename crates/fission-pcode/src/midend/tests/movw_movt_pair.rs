//! `movw rd,#lo; movt rd,#hi` (#2060): the pair must reach every reader as the
//! one 32-bit constant, never as the movw half and never as a narrower type.
use super::*;
use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;

fn rd() -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x18,
        size: 4,
        is_constant: false,
        constant_val: 0,
    }
}

fn pcode_op(
    seq: u32,
    opcode: PcodeOpcode,
    output: Option<Varnode>,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode,
        address: 0x1000 + u64::from(seq),
        output,
        inputs,
        asm_mnemonic: None,
    }
}

/// `rd = zext(lo)` then `rd = (zext(hi) << 16) | (rd & 0xffff)` as lifted from
/// the SLEIGH `movw`/`movt`, starting at sequence number `seq`.
fn movw_movt(seq: u32, lo: i64, hi: i64) -> Vec<PcodeOp> {
    let t = |offset| uniq(offset, 4);
    let (hi_t, shifted, low_t) = (t(0x100), t(0x108), t(0x110));
    vec![
        pcode_op(seq, PcodeOpcode::IntZExt, Some(rd()), vec![cst(lo, 2)]),
        pcode_op(
            seq + 1,
            PcodeOpcode::IntZExt,
            Some(hi_t.clone()),
            vec![cst(hi, 2)],
        ),
        pcode_op(
            seq + 2,
            PcodeOpcode::IntLeft,
            Some(shifted.clone()),
            vec![hi_t, cst(16, 4)],
        ),
        pcode_op(
            seq + 3,
            PcodeOpcode::IntAnd,
            Some(low_t.clone()),
            vec![rd(), cst(0xffff, 4)],
        ),
        pcode_op(
            seq + 4,
            PcodeOpcode::IntOr,
            Some(rd()),
            vec![shifted, low_t],
        ),
    ]
}

/// `push {rd}`: the entry value of a callee-saved register is read by a store,
/// which keeps the register out of SSA emission (it is not a formal parameter).
fn spill_entry_value() -> PcodeOp {
    pcode_op(
        100,
        PcodeOpcode::Store,
        None,
        vec![cst(0, 8), cst(0x7000, 8), rd()],
    )
}

/// A later block reads the register, as `ldr rX, [rd, #0x10]` does.
#[test]
fn movw_movt_value_reaches_a_reader_in_a_later_block() {
    let mut ops0 = vec![spill_entry_value()];
    ops0.extend(movw_movt(0, 0x835c, 0x6));
    ops0.push(pcode_op(5, PcodeOpcode::Branch, None, vec![cst(0x2000, 8)]));
    let addr = uniq(0x118, 4);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: ops0,
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x2000,
                successors: vec![],
                ops: vec![
                    pcode_op(
                        6,
                        PcodeOpcode::IntAdd,
                        Some(addr.clone()),
                        vec![rd(), cst(0x10, 4)],
                    ),
                    pcode_op(7, PcodeOpcode::Return, None, vec![cst(0, 8), addr]),
                ],
            },
        ],
    };
    let code = render_mlil_preview(&func, "movw_movt", 0x1000, &preview_options())
        .expect("preview render");
    // 0x6835c + 0x10 = 0x6836c = 426860. The movw half alone is 33628 + 16.
    // Mechanical guard only (accepts the folded or the unfolded, still
    // value-correct form): the hand-built p-code renders correctly on the
    // base too (the failing rows are real binaries, see the PR), so this
    // is not the regression test for the name sharing. That is the
    // `partial_update_through_temps_*` test in materialize/mod_tests.rs.
    assert!(
        code.contains("426860") || code.contains("(393216 | 33628 % 65536) + 16"),
        "reader must see 0x6835c (+0x10), got:\n{code}"
    );
}

/// A returned movw/movt pair is a 32-bit value: the function must not be typed
/// from the 16-bit movw constant.
#[test]
fn returned_movw_movt_pair_is_not_narrowed_to_its_movw_half() {
    let mut ops0 = vec![spill_entry_value()];
    ops0.extend(movw_movt(0, 0x4104, 0x6));
    ops0.push(pcode_op(5, PcodeOpcode::Branch, None, vec![cst(0x2000, 8)]));
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: ops0,
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x2000,
                successors: vec![],
                ops: vec![pcode_op(
                    6,
                    PcodeOpcode::Return,
                    None,
                    vec![cst(0, 8), rd()],
                )],
            },
        ],
    };
    let code = render_mlil_preview(&func, "movw_movt_ret", 0x1000, &preview_options())
        .expect("preview render");
    assert!(
        code.contains("409860"),
        "expected 0x64104 (mechanical guard; passes on base too):\n{code}"
    );
    assert!(
        !code.contains("short"),
        "return value was typed from the 16-bit half:\n{code}"
    );
}
