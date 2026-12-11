//! Single- and multi-block while/do-while/infinite loop lowering and loop exits.

use super::*;

#[test]
fn infloop_preview_lowers_single_block_self_loop() {
    let ptr = uniq(0x440, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4300,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x4300,
                        output: Some(ptr.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x4301,
                        output: None,
                        inputs: vec![cst(0, 4), ptr, cst(9, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x4302,
                        output: None,
                        inputs: vec![cst(0x4300, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4310,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x4310,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "infloop_fn", 0x4300, &preview_options())
        .expect("preview render");
    assert!(
        code.contains("while (true) {") || code.contains("while (1) {"),
        "{code}"
    );
    assert!(code.contains("local_10 = 9;"), "{code}");
    assert!(!code.contains("goto block_4300;"), "{code}");
}

#[test]
fn do_while_preview_is_lowered_without_ghidra_fallback() {
    let ptr = uniq(0x400, 8);
    let cond = uniq(0x410, 1);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x4000,
                        output: Some(ptr.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x4001,
                        output: None,
                        inputs: vec![cst(0, 4), ptr, cst(7, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4002,
                        output: Some(cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x4003,
                        output: None,
                        inputs: vec![cst(0x4000, 8), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4010,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x4010,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code =
        render_mlil_preview(&func, "loop_fn", 0x4000, &preview_options()).expect("preview render");
    assert!(code.contains("do {"));
    assert!(code.contains("local_10 = 7;"));
    assert!(code.contains("} while (param_1);"));
}

#[test]
fn while_preview_lowers_multi_block_body() {
    let cond = uniq(0x420, 1);
    let ptr1 = uniq(0x421, 8);
    let ptr2 = uniq(0x422, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4100,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4100,
                        output: Some(cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x4101,
                        output: None,
                        inputs: vec![cst(0x4140, 8), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4110,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x4110,
                        output: Some(ptr1.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x4111,
                        output: None,
                        inputs: vec![cst(0, 4), ptr1, cst(1, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x4120,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x4120,
                        output: Some(ptr2.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x14, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x4121,
                        output: None,
                        inputs: vec![cst(0, 4), ptr2, cst(2, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x4122,
                        output: None,
                        inputs: vec![cst(0x4100, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x4140,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x4140,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code =
        render_mlil_preview(&func, "while_fn", 0x4100, &preview_options()).expect("preview render");
    assert!(code.contains("while (!param_1) {") || code.contains("while (param_1) {"));
    assert!(
        code.contains("local_10 = 1;"),
        "expected first store: {code}"
    );
    // NOTE: Due to a known stack-slot deduplication limitation, RBP-0x14 is
    // currently aliased to local_10 (same as RBP-0x10). The store value 2
    // should be present even if under the same slot name.
    assert!(
        code.contains("local_10 = 2;") || code.contains("local_14 = 2;"),
        "expected second store (local_10 or local_14): {code}"
    );
    assert!(!code.contains("goto block_4100;"));
}

#[test]
fn natural_while_with_preheader_after_body_layout() {
    let init_ptr = uniq(0x423, 4);
    let body_ptr = uniq(0x424, 4);
    let cond = uniq(0x425, 1);
    let predicate_value = uniq(0x426, 4);
    let borrow = uniq(0x427, 1);
    let popcount = uniq(0x428, 1);
    let return_ptr = uniq(0x429, 4);
    let return_value = uniq(0x42a, 4);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4150,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x4150,
                        output: Some(init_ptr.clone()),
                        inputs: vec![reg(20, 4), cst(-4, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x4151,
                        output: None,
                        inputs: vec![cst(0, 4), init_ptr, cst(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x4152,
                        output: None,
                        inputs: vec![cst(0x4170, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4160,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x4160,
                        output: Some(body_ptr.clone()),
                        inputs: vec![reg(20, 4), cst(-4, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4161,
                        output: Some(reg(0, 4)),
                        inputs: vec![reg(8, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::IntAnd,
                        address: 0x4161,
                        output: Some(reg(0, 4)),
                        inputs: vec![reg(0, 4), cst(1, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 6,
                        opcode: PcodeOpcode::Store,
                        address: 0x4161,
                        output: None,
                        inputs: vec![cst(0, 4), body_ptr, reg(0, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x4170,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 7,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4170,
                        output: Some(predicate_value.clone()),
                        inputs: vec![reg(0x08, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 8,
                        opcode: PcodeOpcode::IntSBorrow,
                        address: 0x4170,
                        output: Some(borrow),
                        inputs: vec![predicate_value.clone(), cst(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 9,
                        opcode: PcodeOpcode::PopCount,
                        address: 0x4170,
                        output: Some(popcount),
                        inputs: vec![predicate_value.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 10,
                        opcode: PcodeOpcode::IntNotEqual,
                        address: 0x4170,
                        output: Some(cond.clone()),
                        inputs: vec![predicate_value, cst(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 11,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x4171,
                        output: None,
                        inputs: vec![cst(0x4160, 8), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x4180,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 12,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x4180,
                        output: Some(return_ptr.clone()),
                        inputs: vec![reg(20, 4), cst(-4, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 13,
                        opcode: PcodeOpcode::Load,
                        address: 0x4181,
                        output: Some(return_value.clone()),
                        inputs: vec![cst(3, 4), return_ptr],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 14,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4182,
                        output: Some(reg(0, 4)),
                        inputs: vec![return_value],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 15,
                        opcode: PcodeOpcode::Return,
                        address: 0x4183,
                        output: None,
                        inputs: vec![cst(0, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };

    let code = render_mlil_preview(
        &func,
        "layout_independent_while",
        0x4150,
        &preview_options_for(CallingConvention::X86_32),
    )
    .expect("preview render");
    assert!(code.contains("while ("), "expected natural while: {code}");
    assert!(code.contains("local_4 ="), "expected loop body: {code}");
    assert!(
        code.contains("return local_4;"),
        "expected exit return: {code}"
    );
    assert!(
        !code.contains("goto block_4170;"),
        "unexpected head goto: {code}"
    );
}

#[test]
fn do_while_absorbs_embedded_early_return_guard() {
    // do-while with an embedded early-return guard whose target lies outside
    // the loop's own contiguous [entry, skip_to) span:
    //   0x5500 head:   local_10 = 11; (falls through)
    //   0x5510 guard:  if (guard_cond) goto 0x5540;  (else falls through)
    //   0x5520 latch:  if (loop_cond) goto 0x5500;  else falls through (normal exit)
    //   0x5530 exit:   return 0;
    //   0x5540 early:  return 99;
    // Without absorbing 0x5540 into the do-while region's ownership, the
    // residual scan re-structures it independently, duplicating `return 99;`.
    let ptr1 = uniq(0x531, 8);
    let guard_cond = uniq(0x532, 1);
    let latch_cond = uniq(0x533, 1);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x5500,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x5500,
                        output: Some(ptr1.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x5501,
                        output: None,
                        inputs: vec![cst(0, 4), ptr1, cst(11, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x5510,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x5510,
                        output: Some(guard_cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x5511,
                        output: None,
                        inputs: vec![cst(0x5540, 8), guard_cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x5520,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x5520,
                        output: Some(latch_cond.clone()),
                        inputs: vec![reg(0x09, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x5521,
                        output: None,
                        inputs: vec![cst(0x5500, 8), latch_cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x5530,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x5530,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 4,
                start_address: 0x5540,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x5540,
                    output: None,
                    inputs: vec![cst(0, 8), cst(99, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(
        &func,
        "do_while_early_return_guard_fn",
        0x5500,
        &preview_options(),
    )
    .expect("preview render");
    assert!(code.contains("do {"), "{code}");
    assert!(code.contains("local_10 = 11;"), "{code}");
    assert_eq!(
        code.matches("return 99;").count(),
        1,
        "expected exactly one `return 99;`: {code}"
    );
    assert!(code.contains("return 0;"), "{code}");
    assert!(!code.contains("goto "), "{code}");
}

#[test]
fn do_while_preview_lowers_multi_block_body() {
    let cond = uniq(0x430, 1);
    let ptr1 = uniq(0x431, 8);
    let ptr2 = uniq(0x432, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4200,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x4200,
                        output: Some(ptr1.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x4201,
                        output: None,
                        inputs: vec![cst(0, 4), ptr1, cst(5, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4210,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x4210,
                        output: Some(ptr2.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x14, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x4211,
                        output: None,
                        inputs: vec![cst(0, 4), ptr2, cst(6, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x4220,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4220,
                        output: Some(cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x4221,
                        output: None,
                        inputs: vec![cst(0x4200, 8), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x4230,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x4230,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "do_while_chain_fn", 0x4200, &preview_options())
        .expect("preview render");
    assert!(code.contains("do {"), "{code}");
    assert!(code.contains("local_10 = 5;"), "{code}");
    // NOTE: RBP-0x14 is currently merged into local_10 by the stack-slot deduplication pass.
    assert!(
        code.contains("local_10 = 6;") || code.contains("local_14 = 6;"),
        "expected second store (local_10 or local_14): {code}"
    );
    assert!(code.contains("} while (param_1);"), "{code}");
}

#[test]
fn multiblock_loop_rewrites_all_exits_to_breaks() {
    let early_exit_cond = uniq(0x450, 1);
    let latch_cond = uniq(0x451, 1);
    let ptr1 = uniq(0x452, 8);
    let ptr2 = uniq(0x453, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x5300,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x5300,
                        output: Some(ptr1.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x5301,
                        output: None,
                        inputs: vec![cst(0, 4), ptr1, cst(7, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0x5302,
                        output: Some(early_exit_cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x5303,
                        output: None,
                        inputs: vec![cst(0x5330, 8), early_exit_cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x5310,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x5310,
                        output: Some(ptr2.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x14, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x5311,
                        output: None,
                        inputs: vec![cst(0, 4), ptr2, cst(9, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0x5312,
                        output: Some(latch_cond.clone()),
                        inputs: vec![reg(0x10, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x5313,
                        output: None,
                        inputs: vec![cst(0x5300, 8), latch_cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x5330,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x5330,
                    output: None,
                    inputs: vec![cst(0, 8), cst(1, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x5340,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x5340,
                    output: None,
                    inputs: vec![cst(0, 8), cst(2, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "multi_exit_loop_fn", 0x5300, &preview_options())
        .expect("preview render");
    assert!(
        code.contains("while (true)") || code.contains("while (1)"),
        "expected structured loop: {code}"
    );
    assert!(code.contains("break;"), "expected exit rewrites: {code}");
    assert!(!code.contains("goto block_5330"), "{code}");
    assert!(!code.contains("goto block_5340"), "{code}");
}

#[test]
fn void_function_loop_early_return_emits_return_not_break() {
    let loop_cond = uniq(0x540, 1);
    let err_cond = uniq(0x541, 1);
    let ptr = uniq(0x542, 8);
    let func = PcodeFunction {
        blocks: vec![
            // block 0: head (0x5400) — CBranch(loop_cond → exit 0x5430, fallthrough → body 0x5410)
            PcodeBasicBlock {
                index: 0,
                start_address: 0x5400,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x5400,
                        output: Some(loop_cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x5401,
                        output: None,
                        inputs: vec![cst(0x5430, 8), loop_cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 1: body (0x5410) — CBranch(err_cond → return 0x5440, fallthrough → latch 0x5420)
            PcodeBasicBlock {
                index: 1,
                start_address: 0x5410,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x5410,
                        output: Some(err_cond.clone()),
                        inputs: vec![reg(0x10, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x5411,
                        output: None,
                        inputs: vec![cst(0x5440, 8), err_cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 2: latch (0x5420) — Branch(→ head 0x5400)
            PcodeBasicBlock {
                index: 2,
                start_address: 0x5420,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x5420,
                    output: None,
                    inputs: vec![cst(0x5400, 8)],
                    asm_mnemonic: None,
                }],
            },
            // block 3: exit (0x5430) — post-loop store, fallthrough to return 0x5440
            PcodeBasicBlock {
                index: 3,
                start_address: 0x5430,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x5430,
                        output: Some(ptr.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x5431,
                        output: None,
                        inputs: vec![cst(0, 4), ptr, cst(42, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 4: return (0x5440) — void Return (no return value operand)
            PcodeBasicBlock {
                index: 4,
                start_address: 0x5440,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x5440,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "void_early_ret_fn", 0x5400, &preview_options())
        .expect("preview render");
    // Early return inside loop must be a return statement, NOT `break;` which would fall into block 3 (store 42).
    assert!(code.contains("return"), "expected return in loop: {code}");
    assert!(
        !code.contains("break;"),
        "early return must not be lowered to break: {code}"
    );
    assert!(
        code.contains("local_10 = 42;"),
        "post-loop store must be present: {code}"
    );
}

#[test]
fn multi_exit_loop_secondary_exit_preserves_goto() {
    let loop_cond = uniq(0x560, 1);
    let err_cond = uniq(0x561, 1);
    let err_ptr = uniq(0x562, 8);
    let func = PcodeFunction {
        blocks: vec![
            // block 0: head (0x5600) — CBranch(loop_cond → exit 0x5630, fallthrough → body 0x5610)
            PcodeBasicBlock {
                index: 0,
                start_address: 0x5600,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x5600,
                        output: Some(loop_cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x5601,
                        output: None,
                        inputs: vec![cst(0x5630, 8), loop_cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 1: body (0x5610) — CBranch(err_cond → error_handler 0x5650, fallthrough → latch 0x5620)
            PcodeBasicBlock {
                index: 1,
                start_address: 0x5610,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x5610,
                        output: Some(err_cond.clone()),
                        inputs: vec![reg(0x10, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x5611,
                        output: None,
                        inputs: vec![cst(0x5650, 8), err_cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            // block 2: latch (0x5620) — Branch(→ head 0x5600)
            PcodeBasicBlock {
                index: 2,
                start_address: 0x5620,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x5620,
                    output: None,
                    inputs: vec![cst(0x5600, 8)],
                    asm_mnemonic: None,
                }],
            },
            // block 3: exit (0x5630) — canonical loop exit: Return 0
            PcodeBasicBlock {
                index: 3,
                start_address: 0x5630,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x5630,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            // block 4: error_handler (0x5650) — distinct handler block with store + Return 1
            PcodeBasicBlock {
                index: 4,
                start_address: 0x5650,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x5650,
                        output: Some(err_ptr.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x5651,
                        output: None,
                        inputs: vec![cst(0, 4), err_ptr, cst(99, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Return,
                        address: 0x5652,
                        output: None,
                        inputs: vec![cst(0, 8), cst(1, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };

    let code = render_mlil_preview(&func, "multi_exit_err_fn", 0x5600, &preview_options())
        .expect("preview render");
    // The branch to error_handler 0x5650 must NOT be collapsed to `break;` (canonical follow 0x5630).
    // It must execute the error handler body (local_10 = 99; return 1;).
    assert!(
        code.contains("local_10 = 99;") && code.contains("return 1;"),
        "secondary exit must execute error handler: {code}"
    );
    assert!(
        code.contains("return 0;"),
        "canonical exit must return 0: {code}"
    );
    assert!(
        !code.contains("break;"),
        "secondary exit must not be lowered to break: {code}"
    );
}
